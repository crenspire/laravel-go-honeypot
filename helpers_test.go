package honeypot_test

import (
	"net/url"
	"regexp"
	"testing"
	"testing/fstest"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/inertia"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/crenspire/laravel-go-honeypot"
)

var views = fstest.MapFS{
	"contact.html": {Data: []byte(`<form method="POST" action="/contact">{{csrfField}}{{honeypot}}<input name="message"></form>`)},
}

func newApp(t testing.TB, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	return laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{honeypot.New()},
		Views:    views,
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(inertia.Middleware{Version: func(*web.Request) string { return "v1" }}, honeypot.ShareWithInertia{})
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/contact", func(r *web.Request) *web.Response { return web.View("contact", nil) })
				route.Post("/contact", func(r *web.Request) *web.Response { return web.Text("sent") }).
					Middleware(honeypot.ProtectAgainstSpam{})
				route.Inertia("/inertia/contact", "Contact")
			},
		},
	}, with...)
}

var inputName = regexp.MustCompile(`<input (?:id="[^"]*" )?name="([^"]+)" type="text" value="([^"]*)"`)

// renderedFields returns the honeypot fields of the contact form: the
// honeypot field's name, and the timestamp field's name and value.
func renderedFields(t testing.TB, client *laraveltest.Client) (string, string, string) {
	t.Helper()

	body := client.Get("/contact").AssertOK().Body
	matches := inputName.FindAllStringSubmatch(body, -1)
	if len(matches) != 2 {
		t.Fatalf("expected the honeypot fields in:\n%s", body)
	}

	return matches[0][1], matches[1][1], matches[1][2]
}

func form(pairs ...string) url.Values {
	values := url.Values{"message": {"Hello"}}
	for i := 0; i+1 < len(pairs); i += 2 {
		values.Set(pairs[i], pairs[i+1])
	}

	return values
}
