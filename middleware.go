package honeypot

import (
	"context"
	"net/http"

	laravel "go.laravel.com"
	"go.laravel.com/event"
	"go.laravel.com/inertia"
	"go.laravel.com/web"
)

// ProtectAgainstSpam rejects form submissions that look like spam. Attach it
// to the routes (or route groups) that receive protected forms:
//
//	route.Post("/contact", contact.Store).Middleware(honeypot.ProtectAgainstSpam{})
//
// It checks requests that send input (every method but GET, HEAD, and
// OPTIONS), dispatches [SpamDetected] for each one it rejects, and answers
// as HONEYPOT_RESPOND_WITH says. Because it reads the request's body, attach
// it to routes or groups rather than to the global middleware.
type ProtectAgainstSpam struct{}

// Handle checks the request's input before passing it on.
func (ProtectAgainstSpam) Handle(r *web.Request, next web.Next) *web.Response {
	h := From(r)
	if !h.cfg.Enabled {
		return next(r)
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return next(r)
	}

	input, err := r.Bind[map[string]any]()
	if err != nil {
		// Input the request can't bind is the handler's to reject.
		return next(r)
	}
	reason := h.Check(r, input)
	if reason == "" {
		return next(r)
	}

	spam := SpamDetected{
		Reason:    reason,
		Method:    r.Method,
		Path:      r.URL.Path,
		IP:        r.IP(),
		UserAgent: r.Header.Get("User-Agent"),
	}
	if err := event.Dispatch(r, spam); err != nil {
		laravel.Report(r, err)
	}

	return h.respond(r, spam)
}

// respond returns the response to a rejected submission.
func (h *Honeypot) respond(r *web.Request, spam SpamDetected) *web.Response {
	if h.cfg.Respond != nil {
		return h.cfg.Respond(r, spam)
	}
	if h.cfg.RespondWith == RespondBlank {
		return web.HTML("")
	}

	return web.Fail(&SpamError{Reason: spam.Reason})
}

// ShareWithInertia shares fresh honeypot fields with every Inertia page as
// the honeypot prop, so Inertia forms can send them. Append it after
// inertia.Middleware, since it needs the Inertia state that middleware adds:
//
//	m.Web.Append(inertia.Middleware{Share: share}, honeypot.ShareWithInertia{})
//
// Or return [Prop] from your own share function instead.
type ShareWithInertia struct{}

// Handle shares the honeypot prop before passing the request on.
func (ShareWithInertia) Handle(r *web.Request, next web.Next) *web.Response {
	inertia.Share(r, "honeypot", Prop())

	return next(r)
}

// Prop returns the honeypot prop for an Inertia share function, computed
// only when a page renders:
//
//	func share(r *web.Request) (inertia.Props, error) {
//		return inertia.Props{
//			"honeypot": honeypot.Prop(),
//		}, nil
//	}
func Prop() *inertia.Prop {
	return inertia.Lazy(func(ctx context.Context) (Fields, error) {
		return From(ctx).Fields(ctx)
	})
}
