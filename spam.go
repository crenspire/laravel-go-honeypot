package honeypot

import (
	"net/http"
)

// SpamDetected is the event the middleware dispatches for each submission it
// rejects. Listen for it to log or count spam:
//
//	laravel.Listen(func(ctx context.Context, e honeypot.SpamDetected) error {
//		slog.WarnContext(ctx, "Spam blocked.", "reason", e.Reason, "ip", e.IP)
//		return nil
//	})
type SpamDetected struct {
	// Reason is why the submission was rejected.
	Reason Reason
	// Method is the request's HTTP method, such as POST.
	Method string
	// Path is the request's path, such as /contact.
	Path string
	// IP is the client's IP address.
	IP string
	// UserAgent is the client's User-Agent header.
	UserAgent string
}

// SpamError is the error a rejected submission fails with when
// HONEYPOT_RESPOND_WITH is 422.
type SpamError struct {
	// Reason is why the submission was rejected.
	Reason Reason
}

// Error describes the rejection without telling a bot how it was caught.
func (*SpamError) Error() string { return "The submission looks like spam." }

// StatusCode returns 422 Unprocessable Content.
func (*SpamError) StatusCode() int { return http.StatusUnprocessableEntity }
