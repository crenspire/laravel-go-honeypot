package honeypot

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/date"
)

// Reason is why a submission looks like spam.
type Reason string

// The reasons a submission is rejected.
const (
	// Filled means the honeypot field has a value, which only bots give it.
	Filled Reason = "filled"
	// TooFast means the form came back sooner than HONEYPOT_SECONDS after it
	// was rendered.
	TooFast Reason = "too_fast"
	// InvalidTimestamp means the timestamp field is missing, or can't be
	// decrypted with the application's key.
	InvalidTimestamp Reason = "invalid_timestamp"
	// Missing means the submission has no honeypot fields at all, while
	// HONEYPOT_REQUIRE_ON_ALL_FORMS is on.
	Missing Reason = "missing"
)

// Check inspects a submission's input and returns why it looks like spam,
// or "" when it doesn't. The middleware calls it, and you may call it
// yourself for input that doesn't pass through the middleware.
func (h *Honeypot) Check(ctx context.Context, input map[string]any) Reason {
	if !h.cfg.Enabled {
		return ""
	}

	honeypot, found := h.honeypotValue(input)
	validFrom, hasValidFrom := input[h.cfg.ValidFromName]
	if !found && !hasValidFrom {
		if h.cfg.RequireOnAllForms {
			return Missing
		}

		return ""
	}
	if honeypot != "" {
		return Filled
	}

	payload, ok := validFrom.(string)
	if !hasValidFrom || !ok || payload == "" {
		return InvalidTimestamp
	}
	decrypted, err := crypt.DecryptString(ctx, payload)
	if err != nil {
		return InvalidTimestamp
	}
	millis, err := strconv.ParseInt(decrypted, 10, 64)
	if err != nil {
		return InvalidTimestamp
	}
	rendered := time.UnixMilli(millis)
	if date.Now(ctx).Sub(rendered) < time.Duration(h.cfg.Seconds)*time.Second {
		return TooFast
	}

	return ""
}

// honeypotValue returns the value of the honeypot field in input, and
// whether input has one. With several candidates, a filled one wins.
func (h *Honeypot) honeypotValue(input map[string]any) (string, bool) {
	value, found := "", false
	for key, raw := range input {
		if key == h.cfg.ValidFromName || !h.isHoneypotField(key) {
			continue
		}
		found = true
		if text := stringOf(raw); text != "" {
			value = text
		}
	}

	return value, found
}

// isHoneypotField reports whether key names a honeypot field.
func (h *Honeypot) isHoneypotField(key string) bool {
	if key == h.cfg.NamePrefix {
		return true
	}

	return h.cfg.RandomizeName && strings.HasPrefix(key, h.cfg.NamePrefix+"_")
}

// stringOf returns a field's value as text, "" for an empty or null value.
func stringOf(value any) string {
	switch value := value.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(value)
	default:
		return fmt.Sprint(value)
	}
}
