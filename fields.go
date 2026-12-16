package honeypot

import (
	"context"
	"crypto/rand"
	"html/template"
	"strconv"
	"strings"

	"go.laravel.com/crypt"
	"go.laravel.com/date"
)

// Fields are the names and value of a form's hidden honeypot fields, for
// forms whose markup you write yourself, such as Inertia forms. Their JSON
// names match spatie/laravel-honeypot's, so its front-end examples work:
//
//	{"enabled": true, "nameFieldName": "my_name_X7KQ2M", "validFromFieldName": "valid_from", "encryptedValidFrom": "eyJpdiI6..."}
type Fields struct {
	// Enabled reports whether the protection is on. When off, a form may
	// leave the fields out.
	Enabled bool `json:"enabled"`
	// NameFieldName names the honeypot field, which the form sends empty.
	NameFieldName string `json:"nameFieldName"`
	// ValidFromFieldName names the field that sends EncryptedValidFrom.
	ValidFromFieldName string `json:"validFromFieldName"`
	// EncryptedValidFrom is the encrypted time the fields were made.
	EncryptedValidFrom string `json:"encryptedValidFrom"`
}

// Fields returns fresh fields for one form, encrypting the current time with
// the application's key.
func (h *Honeypot) Fields(ctx context.Context) (Fields, error) {
	fields := Fields{Enabled: h.cfg.Enabled, NameFieldName: h.cfg.NamePrefix, ValidFromFieldName: h.cfg.ValidFromName}
	if !h.cfg.Enabled {
		return fields, nil
	}
	if h.cfg.RandomizeName {
		fields.NameFieldName += "_" + strings.ToLower(rand.Text()[:12])
	}
	encrypted, err := crypt.EncryptString(ctx, strconv.FormatInt(date.Now(ctx).UnixMilli(), 10))
	if err != nil {
		return Fields{}, err
	}
	fields.EncryptedValidFrom = encrypted

	return fields, nil
}

// HTML returns the hidden fields as markup for an html/template form. Views
// call it as {{honeypot}}. It returns nothing while the protection is off.
func (h *Honeypot) HTML(ctx context.Context) (template.HTML, error) {
	fields, err := h.Fields(ctx)
	if err != nil || !fields.Enabled {
		return "", err
	}

	name := template.HTMLEscapeString(fields.NameFieldName)
	var b strings.Builder
	b.WriteString(`<div id="` + name + `_wrap" style="display:none" aria-hidden="true">`)
	b.WriteString(`<input id="` + name + `" name="` + name + `" type="text" value="" autocomplete="nope" tabindex="-1">`)
	b.WriteString(`<input name="` + template.HTMLEscapeString(fields.ValidFromFieldName) + `" type="text" value="` +
		template.HTMLEscapeString(fields.EncryptedValidFrom) + `" autocomplete="off" tabindex="-1">`)
	b.WriteString(`</div>`)

	return template.HTML(b.String()), nil
}
