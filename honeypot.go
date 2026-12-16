// Package honeypot protects a Laravel Go application's forms from spam bots,
// in the spirit of spatie/laravel-honeypot.
//
// Each protected form carries two hidden fields: a honeypot field with a
// randomized name that people never see (so only bots fill it in), and an
// encrypted timestamp of when the form was rendered. The [ProtectAgainstSpam]
// middleware rejects a submission whose honeypot is filled, whose timestamp
// is missing or tampered with, or that arrives faster than a person could
// fill in the form.
//
// Add the fields to an html/template form with the honeypot helper:
//
//	<form method="POST" action="/contact">
//	    {{csrfField}}
//	    {{honeypot}}
//	    <!-- ... -->
//	</form>
//
// and protect the route that receives it:
//
//	route.Post("/contact", contact.Store).Middleware(honeypot.ProtectAgainstSpam{})
package honeypot

import (
	"context"
	"fmt"
	"html/template"
	"regexp"
	"slices"
	"strings"

	laravel "go.laravel.com"
	"go.laravel.com/web"
)

// Ways to answer a submission that looks like spam, the values of
// HONEYPOT_RESPOND_WITH.
const (
	// RespondUnprocessable fails the request with a 422 [*SpamError], which
	// an application's error handler may render as it likes.
	RespondUnprocessable = "422"
	// RespondBlank answers with an empty 200 page, so the bot can't tell that
	// it was caught.
	RespondBlank = "blank"
)

// Config is the package's settings.
type Config struct {
	// Enabled turns the protection on. When off, the helper renders nothing
	// and the middleware lets every request through. HONEYPOT_ENABLED sets
	// it, and it is on unless set.
	Enabled bool
	// NamePrefix starts the honeypot field's name. With RandomizeName on,
	// the field is named NamePrefix_ followed by random characters.
	// HONEYPOT_NAME_PREFIX sets it, and it is my_name unless set.
	NamePrefix string
	// RandomizeName adds random characters to the honeypot field's name on
	// every render, so bots can't learn to skip it. HONEYPOT_RANDOMIZE sets
	// it, and it is on unless set.
	RandomizeName bool
	// ValidFromName names the field holding the encrypted timestamp.
	// HONEYPOT_VALID_FROM_NAME sets it, and it is valid_from unless set.
	ValidFromName string
	// Seconds is how long after rendering a form may be submitted.
	// HONEYPOT_SECONDS sets it, and it is 1 unless set. Zero turns off the
	// timing check.
	Seconds int
	// RespondWith is how the middleware answers spam: [RespondUnprocessable]
	// or [RespondBlank]. HONEYPOT_RESPOND_WITH sets it (422, blank, or 200 as
	// another name for blank), and it is 422 unless set.
	RespondWith string
	// RequireOnAllForms makes the middleware reject submissions that don't
	// carry the honeypot fields at all. Otherwise a form without them passes,
	// so one middleware may guard forms with and without the fields.
	// HONEYPOT_REQUIRE_ON_ALL_FORMS sets it, and it is off unless set.
	RequireOnAllForms bool
	// Respond, when set, builds the response to spam instead of RespondWith.
	Respond func(r *web.Request, spam SpamDetected) *web.Response
}

// fieldName is what a form field name may hold, so that the helper never
// has to escape it.
var fieldName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)

// Honeypot is the package. Install it with laravel.Options.Packages.
type Honeypot struct {
	configure []func(cfg *Config)
	cfg       Config
}

// New returns the package. Each configure function changes the settings that
// the package read from the environment:
//
//	honeypot.New(func(cfg *honeypot.Config) {
//		cfg.Seconds = 3
//	})
func New(configure ...func(cfg *Config)) *Honeypot {
	return &Honeypot{configure: configure}
}

// Register installs the package in an application.
func (h *Honeypot) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := Config{
		Enabled:           env.Bool("HONEYPOT_ENABLED", true),
		NamePrefix:        env.String("HONEYPOT_NAME_PREFIX", "my_name"),
		RandomizeName:     env.Bool("HONEYPOT_RANDOMIZE", true),
		ValidFromName:     env.String("HONEYPOT_VALID_FROM_NAME", "valid_from"),
		Seconds:           env.Int("HONEYPOT_SECONDS", 1),
		RespondWith:       env.String("HONEYPOT_RESPOND_WITH", RespondUnprocessable),
		RequireOnAllForms: env.Bool("HONEYPOT_REQUIRE_ON_ALL_FORMS", false),
	}
	for _, change := range h.configure {
		change(&cfg)
	}
	if cfg.RespondWith == "200" {
		cfg.RespondWith = RespondBlank
	}

	switch {
	case !fieldName.MatchString(cfg.NamePrefix):
		return fmt.Errorf("honeypot: the field name prefix %q must start with a letter and hold only letters, digits, _ and -: set HONEYPOT_NAME_PREFIX", cfg.NamePrefix)
	case !fieldName.MatchString(cfg.ValidFromName):
		return fmt.Errorf("honeypot: the timestamp field name %q must start with a letter and hold only letters, digits, _ and -: set HONEYPOT_VALID_FROM_NAME", cfg.ValidFromName)
	case cfg.ValidFromName == cfg.NamePrefix || strings.HasPrefix(cfg.ValidFromName, cfg.NamePrefix+"_"):
		return fmt.Errorf("honeypot: the timestamp field %q would look like a honeypot field: give HONEYPOT_VALID_FROM_NAME a name that doesn't start with %q", cfg.ValidFromName, cfg.NamePrefix)
	case cfg.Seconds < 0:
		return fmt.Errorf("honeypot: HONEYPOT_SECONDS is %d, but may not be negative", cfg.Seconds)
	case !slices.Contains([]string{RespondUnprocessable, RespondBlank}, cfg.RespondWith):
		return fmt.Errorf("honeypot: HONEYPOT_RESPOND_WITH is %q, but must be 422 or blank", cfg.RespondWith)
	}
	h.cfg = cfg

	app.Services(h)
	app.ViewFuncs(func(ctx context.Context) template.FuncMap {
		return template.FuncMap{
			"honeypot":       func() (template.HTML, error) { return h.HTML(ctx) },
			"honeypotFields": func() (Fields, error) { return h.Fields(ctx) },
		}
	})

	return nil
}

// Config returns the settings the package registered with.
func (h *Honeypot) Config() Config {
	return h.cfg
}

// From returns the Honeypot that ctx's application installed. It panics if
// the application didn't list the package in laravel.Options.Packages.
func From(ctx context.Context) *Honeypot {
	return laravel.ServicesOf[*Honeypot](ctx)
}
