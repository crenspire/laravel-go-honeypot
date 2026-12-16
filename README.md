# Honeypot

<!-- crenspire:header -->
[![Go Reference](https://pkg.go.dev/badge/github.com/crenspire/laravel-go-honeypot.svg)](https://pkg.go.dev/github.com/crenspire/laravel-go-honeypot) ![Laravel Go 0.3](https://img.shields.io/badge/Laravel%20Go-0.3-ff2d20) ![Go 1.27+](https://img.shields.io/badge/go-1.27%2B-00add8) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Also available for Laravel Rust: [crenspire/laravel-rust-honeypot](https://github.com/crenspire/laravel-rust-honeypot).

<!-- crenspire:docs -->
**Documentation:** [crenspire.github.io/laravel-go-honeypot](https://crenspire.github.io/laravel-go-honeypot/)

Protect the forms of your [Laravel Go](https://laravel.com/go) application from spam bots, in the spirit of `spatie/laravel-honeypot`.

> [!NOTE]
> Laravel Go is in beta (0.x). This package targets `go.laravel.com` v0.3 and may need changes when the framework releases breaking changes.

- [How it works](#how-it-works)
- [Installation](#installation)
- [Configuration](#configuration)
- [Protecting forms](#protecting-forms)
- [Inertia](#inertia)
- [Responding to spam](#responding-to-spam)
- [Testing](#testing)
- [Roadmap](#roadmap)

## How it works

Each protected form carries two hidden fields: a honeypot field with a randomized name (`my_name_x7kq2mfa...`) that people never see, so only bots fill it in, and `valid_from`, the time the form was rendered, encrypted with your `APP_KEY`. The `honeypot.ProtectAgainstSpam` middleware rejects a submission whose honeypot is filled, whose timestamp is missing or tampered with, or that arrives sooner than `HONEYPOT_SECONDS` after the form was rendered.

## Installation

```shell
go get github.com/crenspire/laravel-go-honeypot
```

```go
import "github.com/crenspire/laravel-go-honeypot"

Packages: []laravel.Package{honeypot.New()},
```

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `HONEYPOT_ENABLED` | `true` | Turn the protection on or off. |
| `HONEYPOT_NAME_PREFIX` | `my_name` | The start of the honeypot field's name. |
| `HONEYPOT_RANDOMIZE` | `true` | Add random characters to the name on every render. |
| `HONEYPOT_VALID_FROM_NAME` | `valid_from` | The name of the encrypted timestamp field. |
| `HONEYPOT_SECONDS` | `1` | How long after rendering a form may be submitted. `0` turns the timing check off. |
| `HONEYPOT_RESPOND_WITH` | `422` | `422` fails the request with `honeypot.SpamError`; `blank` (or `200`) answers with an empty page. |
| `HONEYPOT_REQUIRE_ON_ALL_FORMS` | `false` | Reject submissions without the honeypot fields. |

## Protecting forms

Add the fields to a form with the `honeypot` view function, and attach the middleware to the route that receives it:

```html
<form method="POST" action="{{route "contact.store"}}">
    {{csrfField}}
    {{honeypot}}
    <!-- ... -->
</form>
```

```go
route.Post("/contact", contact.Store).Name("contact.store").Middleware(honeypot.ProtectAgainstSpam{})
```

To write the markup yourself, `{{with honeypotFields}}` gives you `.NameFieldName`, `.ValidFromFieldName`, and `.EncryptedValidFrom`. Keep the honeypot field hidden with CSS rather than `type="hidden"`, which some bots skip. The middleware checks every method but `GET`, `HEAD`, and `OPTIONS`; it reads the request's body, so attach it to routes or groups, not to the global middleware.

## Inertia

Share fresh fields with every page by appending `honeypot.ShareWithInertia` after Inertia's middleware, or by returning `honeypot.Prop()` from your share function:

```go
m.Web.Append(inertia.Middleware{Share: share}, honeypot.ShareWithInertia{})
```

Pages receive a `honeypot` prop shaped like spatie's (`enabled`, `nameFieldName`, `validFromFieldName`, `encryptedValidFrom`). Send the two fields with the form:

```tsx
const { honeypot } = usePage().props
const form = useForm({
    message: '',
    [honeypot.nameFieldName]: '',
    [honeypot.validFromFieldName]: honeypot.encryptedValidFrom,
})
```

## Responding to spam

Each rejected submission dispatches `honeypot.SpamDetected`, holding the `Reason` (`filled`, `too_fast`, `invalid_timestamp`, or `missing`), method, path, IP address, and user agent:

```go
laravel.Listen(func(ctx context.Context, e honeypot.SpamDetected) error {
	slog.WarnContext(ctx, "Spam blocked.", "reason", e.Reason, "ip", e.IP)
	return nil
})
```

With `HONEYPOT_RESPOND_WITH=422`, the request fails with a `*honeypot.SpamError`, which your error handler's `Render` may answer as you like. For full control, set `Config.Respond`. To check input that doesn't pass through the middleware, call `honeypot.From(ctx).Check(ctx, input)`.

## Testing

Your feature tests render the form, then [travel](https://laravel.com/go/docs/testing#time-travel) past `HONEYPOT_SECONDS` before submitting it, or turn the protection off with `laraveltest.Env(map[string]string{"HONEYPOT_ENABLED": "false"})`. Run the package's own tests with `go mod tidy && go test ./...`.

## Roadmap

- A per-route timing override.
- Spam counting with the rate limiter.

## More packages

This package is one of crenspire's community packages for Laravel Go. See them all at [github.com/crenspire](https://github.com/crenspire).

## License

MIT. See [LICENSE](LICENSE).
