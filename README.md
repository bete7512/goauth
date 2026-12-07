<div align="center">

# GoAuth

### Authentication library for Go (Golang): user accounts in your own app, without a separate auth server

Sign-up, login, password reset, 2FA, "Sign in with Google", passkeys, organizations, roles and an admin console.<br>
One Go library, inside your own server, on your own database.

[![Go Reference](https://pkg.go.dev/badge/github.com/bete7512/goauth.svg)](https://pkg.go.dev/github.com/bete7512/goauth)
[![Go Report Card](https://goreportcard.com/badge/github.com/bete7512/goauth)](https://goreportcard.com/report/github.com/bete7512/goauth)
[![Go Version](https://img.shields.io/github/go-mod/go-version/bete7512/goauth)](https://go.dev/)
[![License](https://img.shields.io/github/license/bete7512/goauth)](LICENSE)

[Documentation](https://goauth.beteg.dev) · [Quick start](#quick-start) · [Modules](#modules) · [Is it right for you?](#is-goauth-right-for-you) · [Examples](#examples)

</div>

---

GoAuth adds accounts to the Go server you already have. Give it a PostgreSQL, MySQL or SQLite database, mount its routes next to yours, and wrap your own handlers in `a.RequireAuth(...)`. There is no extra service to deploy, no third party holding your users, and no price per user.

<a href="https://goauth.beteg.dev/docs/modules/ui">
  <img src="docs/public/img/console-users.png" alt="GoAuth admin console: the users list, with search, bulk actions and CSV export" width="900">
</a>

## Quick start

You need Go 1.27+ and a C compiler (the SQLite driver uses cgo).

```bash
mkdir hello-auth && cd hello-auth && go mod init hello-auth
go get github.com/bete7512/goauth@v0.3.0
```

`main.go`:

```go
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"

	"github.com/bete7512/goauth/pkg/adapters/stdhttp"
	"github.com/bete7512/goauth/pkg/auth"
	"github.com/bete7512/goauth/pkg/config"
	"github.com/bete7512/goauth/pkg/types"
	"github.com/bete7512/goauth/storage"
)

func main() {
	// 1. Give GoAuth a database.
	store, err := storage.NewGormStorage(storage.GormConfig{
		Dialect: types.DialectTypeSqlite,
		DSN:     "auth.db",
	})
	if err != nil {
		log.Fatal(err)
	}

	// 2. Configure it.
	a, err := auth.New(&config.Config{
		Storage:   store,
		BasePath:  "/auth",
		Migration: config.MigrationConfig{Auto: true}, // create the tables at startup
		Core:      &config.CoreConfig{},
		Security: types.SecurityConfig{
			JwtSecretKey:  "change-me-to-a-32-char-secret!!!",
			EncryptionKey: "change-me-to-a-32-char-key!!!!!!",
			// Cookies are Secure by default; allow plain HTTP only on localhost.
			Session: types.SessionConfig{AllowInsecureCookies: true},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

	// 3. Start it. Optional modules go in a.Use(...) calls before this line.
	if err := a.Initialize(context.Background()); err != nil {
		log.Fatal(err)
	}

	// 4. Mount GoAuth's routes next to your own.
	mux := http.NewServeMux()
	mux.Handle("GET /hello", a.RequireAuth(http.HandlerFunc(hello)))

	log.Fatal(http.ListenAndServe(":8080", stdhttp.Register(mux, a)))
}

// hello only runs for signed-in users.
func hello(w http.ResponseWriter, r *http.Request) {
	user, _ := types.PrincipalFromContext(r.Context())
	fmt.Fprintf(w, "hello, %s\n", user.UserID)
}
```

Run it with `go mod tidy && go run .`, then in another terminal:

```bash
curl -X POST localhost:8080/auth/signup -d '{"email":"ada@example.com","password":"S3cure-pass!"}'
curl -X POST localhost:8080/auth/login  -d '{"email":"ada@example.com","password":"S3cure-pass!"}'
curl localhost:8080/hello -H "Authorization: Bearer <access_token>"   # hello, 01a1e48d-…
```

With no modules registered you get the defaults: accounts and passwords (Core), JWT access tokens with rotating refresh tokens (Stateless) and rate limiting. The [Quick Start guide](https://goauth.beteg.dev/docs/quickstart) has the production-shaped version and the full endpoint list.

## Modules

Everything beyond sign-up and login is a module you switch on with one `Use()` call.

| Module | What it adds | Stability |
|---|---|---|
| [Core](https://goauth.beteg.dev/docs/modules/core) | Sign-up, profile, password reset, email and phone verification. Always on. | Stable |
| [Stateless](https://goauth.beteg.dev/docs/modules/stateless) | JWT access tokens with rotating refresh tokens. The default. | Stable |
| [Session](https://goauth.beteg.dev/docs/modules/session) | Server-side sessions with a device list users can revoke. | Stable |
| [OAuth](https://goauth.beteg.dev/docs/modules/oauth) | Google, GitHub, Microsoft, Discord, or your own provider. | Stable |
| [Magic Link](https://goauth.beteg.dev/docs/modules/magiclink) | Passwordless login by emailed link or code. | Stable |
| [Passkeys](https://goauth.beteg.dev/docs/modules/passkeys) | WebAuthn login: Touch ID, Face ID, security keys. | Experimental |
| [SAML](https://goauth.beteg.dev/docs/modules/saml) | SAML 2.0 single sign-on with Okta, Entra ID, Keycloak. | Experimental |
| [Two-Factor](https://goauth.beteg.dev/docs/modules/twofactor) | Authenticator apps (TOTP) and backup codes. | Stable |
| [Rate Limit](https://goauth.beteg.dev/docs/modules/ratelimit) | Per-IP and per-account limits. On by default. | Stable |
| [Captcha](https://goauth.beteg.dev/docs/modules/captcha) | reCAPTCHA v3 or Cloudflare Turnstile. | Stable |
| [CSRF](https://goauth.beteg.dev/docs/modules/csrf) | Double-submit cookie protection. | Stable |
| [Audit](https://goauth.beteg.dev/docs/modules/audit) | A security event trail. | Stable |
| [Organization](https://goauth.beteg.dev/docs/modules/organization) | Multi-tenant organizations with members, roles and invitations. | Experimental |
| [Team](https://goauth.beteg.dev/docs/modules/team) | Nested teams inside organizations. | Experimental |
| [RBAC](https://goauth.beteg.dev/docs/modules/rbac) | Roles and permission checks for your own routes. | Experimental |
| [Invitation](https://goauth.beteg.dev/docs/modules/invitation) | Platform-wide invitations, for apps without organizations. | Experimental |
| [Admin](https://goauth.beteg.dev/docs/modules/admin) | User management API for super admins. | Experimental |
| [UI](https://goauth.beteg.dev/docs/modules/ui) | The admin console, plus optional sign-in and account pages. | Stable |
| [Notification](https://goauth.beteg.dev/docs/modules/notification) | Email and SMS through Resend, SendGrid, SMTP or Twilio. | Stable |
| [Identity Provider](https://goauth.beteg.dev/docs/modules/idp) | OpenID Connect provider: "Sign in with YourApp". | Experimental |
| [GraphQL](https://goauth.beteg.dev/docs/modules/graphql) | One GraphQL endpoint over the routes of every registered module. | Experimental |

Experimental modules work and are tested, but their API and schema may change before 1.0. Session and Stateless are mutually exclusive.

```go
// Before a.Initialize(). Use returns an error, so check it.
a.Use(twofactor.New(&config.TwoFactorConfig{Issuer: "YourApp"})) // authenticator-app 2FA
a.Use(ui.New(&ui.Config{Path: "/admin"}))                        // admin console at /admin
```

Modules are imported from `github.com/bete7512/goauth/pkg/modules/<name>`. Each has a page on the [docs site](https://goauth.beteg.dev) with its configuration, endpoints and errors.

## Works with your router

```go
stdhttp.Register(mux, a)          // net/http
ginadapter.Register(router, a)    // Gin
chiadapter.Register(router, a)    // Chi
fiberadapter.Register(app, a)     // Fiber
```

The Gin, Chi and Fiber adapters are separate Go modules (`go get github.com/bete7512/goauth/pkg/adapters/ginadapter@v0.3.0`). For anything else, `a.Routes()` returns every route's method, path and handler.

## More

- **Events.** `a.On(types.EventAfterSignup, handler)`. `before.*` hooks can reject the operation; `after.*` hooks run on a worker pool, or on your own backend (NATS, Redis, Kafka).
- **Storage.** PostgreSQL, MySQL and SQLite through GORM, or implement `types.Storage`. Migrations are embedded: apply them at startup or write them out as SQL files. See [Storage](https://goauth.beteg.dev/docs/storage) and [Migrations](https://goauth.beteg.dev/docs/migrations).
- **Token signing.** HS256 by default; RS256, ES256 or post-quantum ML-DSA with a JWKS endpoint. See the [security guide](https://goauth.beteg.dev/docs/security).
- **TypeScript client.** Generated from the OpenAPI specs with `make sdk`. See [`clients/ts`](./clients/ts).
- **Your own module.** Implement `config.Module`. The [core module](internal/modules/core/module.go) is the reference.

## Is GoAuth right for you?

| | What you run | Where users live | What it costs you |
|---|---|---|---|
| **Hosted service** (Auth0, Clerk, WorkOS) | Nothing | The vendor's cloud | Usually a price per active user |
| **Identity server** (Keycloak, Ory, Zitadel) | A second service and its database | That service | Deploying, upgrading and monitoring it |
| **Write it yourself** | Your app | Your database | Your time, and every edge case is yours |
| **GoAuth** | Your app | Your database | Free (MIT), and you keep its version up to date |

Pick something else if you need a frozen 1.0 API, a vendor with an audit report or an SLA, or one central login for services that are not written in Go. GoAuth is pre-1.0, has not had an independent security audit, and is maintained by one developer. The [comparison page](https://goauth.beteg.dev/docs/comparison) goes through the alternatives one by one.

## Security defaults

On without any configuration:

- Passwords are hashed with bcrypt. Requests are rate limited, and an account locks for 15 minutes after 5 wrong passwords.
- A wrong password, a locked account and an unknown email all get the same answer.
- Reset, verification, magic-link and refresh tokens are stored only as digests, and refresh tokens rotate.
- A password change, ban or revoked session takes effect on the next request.
- Cookies are `Secure` and `HttpOnly`. TOTP secrets and stored provider tokens are encrypted with AES-256-GCM.

Read the [security guide](https://goauth.beteg.dev/docs/security) and the [production checklist](https://goauth.beteg.dev/docs/production) before real users sign in. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Examples

| | |
|---|---|
| [`examples/rbac`](examples/rbac) | Organizations, nested teams, permission checks and the admin console. Runs in memory: `cd examples && go run ./rbac`. |
| [`examples/idp`](examples/idp) | GoAuth as an OpenID Connect provider, tested against Grafana and oauth2-proxy. |
| [`examples/main.go`](examples/main.go) | One server using most modules, with PostgreSQL and a NATS event backend. |
| [`demo/`](demo) | A Next.js frontend that talks to the API. |

## Development

```bash
make build   # compile everything
make test    # unit tests
make check   # everything CI runs except the database contract tests
```

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).

## Project status

`v0.3.0` is the current release, and every release before it is retracted because of known security issues. Before 1.0, a minor release may contain breaking changes; the [CHANGELOG](CHANGELOG.md) lists them first. If something is confusing, broken or missing, please [open an issue](https://github.com/bete7512/goauth/issues).

## License

MIT. See [LICENSE](LICENSE).
