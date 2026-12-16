package honeypot_test

import (
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/eventtest"
	"go.laravel.com/laraveltest"

	"github.com/crenspire/laravel-go-honeypot"
)

func TestTheHelperRendersHiddenFields(t *testing.T) {
	client := newApp(t)

	name, validFrom, encrypted := renderedFields(t, client)

	if !strings.HasPrefix(name, "my_name_") || len(name) <= len("my_name_") {
		t.Fatalf("got the honeypot field %q, want my_name_ and random characters", name)
	}
	if validFrom != "valid_from" || encrypted == "" {
		t.Fatalf("got the timestamp field %q=%q", validFrom, encrypted)
	}
	client.Get("/contact").AssertSee(`style="display:none"`)
}

func TestEachRenderRandomizesTheName(t *testing.T) {
	client := newApp(t)

	first, _, _ := renderedFields(t, client)
	second, _, _ := renderedFields(t, client)

	if first == second {
		t.Fatalf("both renders named the field %q", first)
	}
}

func TestAPersonsSubmissionPasses(t *testing.T) {
	client := newApp(t)
	name, validFrom, encrypted := renderedFields(t, client)
	client.Travel(2 * time.Second)

	client.Post("/contact", form(name, "", validFrom, encrypted)).AssertOK().AssertSee("sent")
}

func TestAFilledHoneypotIsRejected(t *testing.T) {
	client := newApp(t)
	events := eventtest.New(client)
	name, validFrom, encrypted := renderedFields(t, client)
	client.Travel(2 * time.Second)

	client.Post("/contact", form(name, "Buy now", validFrom, encrypted)).AssertUnprocessable()

	events.AssertDispatched(func(e honeypot.SpamDetected) bool {
		return e.Reason == honeypot.Filled && e.Path == "/contact" && e.Method == "POST"
	})
}

func TestASubmissionFasterThanAPersonIsRejected(t *testing.T) {
	client := newApp(t, laraveltest.Env(map[string]string{"HONEYPOT_SECONDS": "5"}))
	events := eventtest.New(client)
	name, validFrom, encrypted := renderedFields(t, client)
	client.Travel(2 * time.Second)

	client.Post("/contact", form(name, "", validFrom, encrypted)).AssertUnprocessable()

	events.AssertDispatched(func(e honeypot.SpamDetected) bool { return e.Reason == honeypot.TooFast })
}

func TestATamperedTimestampIsRejected(t *testing.T) {
	client := newApp(t)
	events := eventtest.New(client)
	name, validFrom, _ := renderedFields(t, client)

	client.Post("/contact", form(name, "", validFrom, "1700000000000")).AssertUnprocessable()
	client.Post("/contact", form(name, "")).AssertUnprocessable()

	events.AssertDispatchedTimes[honeypot.SpamDetected](2)
	events.AssertDispatched(func(e honeypot.SpamDetected) bool { return e.Reason == honeypot.InvalidTimestamp })
}

func TestAFormWithoutTheFieldsPassesUnlessRequired(t *testing.T) {
	newApp(t).Post("/contact", form()).AssertOK()

	newApp(t, laraveltest.Env(map[string]string{"HONEYPOT_REQUIRE_ON_ALL_FORMS": "true"})).
		Post("/contact", form()).
		AssertUnprocessable()
}

func TestSpamCanGetABlankPage(t *testing.T) {
	client := newApp(t, laraveltest.Env(map[string]string{"HONEYPOT_RESPOND_WITH": "blank"}))
	name, validFrom, encrypted := renderedFields(t, client)
	client.Travel(2 * time.Second)

	res := client.Post("/contact", form(name, "spam", validFrom, encrypted)).AssertOK()
	if res.Body != "" {
		t.Fatalf("got the body %q, want an empty page", res.Body)
	}
}

func TestTurningItOffRendersNothingAndAcceptsEverything(t *testing.T) {
	client := newApp(t, laraveltest.Env(map[string]string{"HONEYPOT_ENABLED": "false"}))

	client.Get("/contact").AssertOK().AssertDontSee("valid_from")
	client.Post("/contact", form("my_name_abc", "spam")).AssertOK()
}

func TestInertiaPagesShareTheFields(t *testing.T) {
	client := newApp(t)

	client.WithHeader("X-Inertia", "true").
		WithHeader("X-Inertia-Version", "v1").
		WithHeader("X-Requested-With", "XMLHttpRequest").
		Get("/inertia/contact").
		AssertOK().
		AssertInertia("Contact").
		AssertProp("honeypot.enabled", true).
		AssertProp("honeypot.validFromFieldName", "valid_from")
}

func TestAnInertiaFormSubmissionIsChecked(t *testing.T) {
	client := newApp(t)
	fields, err := honeypot.From(client.Context()).Fields(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	client.Travel(2 * time.Second)

	client.PostJSON("/contact", map[string]any{
		"message":                 "Hello",
		fields.NameFieldName:      "",
		fields.ValidFromFieldName: fields.EncryptedValidFrom,
	}).AssertOK()

	client.PostJSON("/contact", map[string]any{
		"message":                 "Hello",
		fields.NameFieldName:      "bot",
		fields.ValidFromFieldName: fields.EncryptedValidFrom,
	}).AssertUnprocessable()
}

func TestAnInvalidResponseSettingStopsTheApplication(t *testing.T) {
	_, err := laravel.New(laravel.Options{
		Config:   laraveltest.Config(),
		Env:      config.NewEnv(map[string]string{"HONEYPOT_RESPOND_WITH": "teapot"}),
		Packages: []laravel.Package{honeypot.New()},
	})

	if err == nil || !strings.Contains(err.Error(), "must be 422 or blank") {
		t.Fatalf("got %v, want an error about HONEYPOT_RESPOND_WITH", err)
	}
}
