package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/bete7512/goauth/internal/modules/idp"
	"github.com/bete7512/goauth/internal/modules/organization"
	"github.com/bete7512/goauth/internal/modules/rbac"
	"github.com/bete7512/goauth/internal/modules/team"
	"github.com/bete7512/goauth/internal/modules/ui"
	"github.com/bete7512/goauth/pkg/adapters/stdhttp"
	"github.com/bete7512/goauth/pkg/auth"
	"github.com/bete7512/goauth/pkg/config"
	"github.com/bete7512/goauth/pkg/modules/admin"
	"github.com/bete7512/goauth/pkg/modules/audit"
	"github.com/bete7512/goauth/pkg/modules/graphql"
	"github.com/bete7512/goauth/pkg/modules/invitation"
	"github.com/bete7512/goauth/pkg/modules/magiclink"
	"github.com/bete7512/goauth/pkg/modules/notification"
	"github.com/bete7512/goauth/pkg/modules/notification/senders"
	"github.com/bete7512/goauth/pkg/modules/oauth"
	"github.com/bete7512/goauth/pkg/modules/session"
	"github.com/bete7512/goauth/pkg/modules/twofactor"
	"github.com/bete7512/goauth/pkg/types"
	"github.com/bete7512/goauth/storage"
	"github.com/joho/godotenv"
)

func main() {
	// Create storage instance using factory
	// Option 1: Use built-in GORM storage
	store, err := storage.NewGormStorage(storage.GormConfig{
		Dialect:      types.DialectTypePostgres,
		DSN:          "host=localhost user=postgres password=password dbname=authdb1 port=5432 sslmode=disable",
		LogLevel:     "warn",
		MaxOpenConns: 25,
		MaxIdleConns: 5,
	})
	if err != nil {
		log.Fatalf("Failed to create storage: %v", err)
	}
	defer store.Close()

	natsBackend, err := NewNATSJetStreamBackend(context.Background(), &NATSConfig{
		URL:      "nats://localhost:4222",
		Username: "admin",
		Password: "123456",
	})
	if err != nil {
		log.Fatalf("Failed to create NATS backend: %v", err)
	}
	// Create auth instance
	authInstance, err := auth.New(&config.Config{
		Storage:      store,
		AsyncBackend: natsBackend,
		Security: types.SecurityConfig{
			JwtSecretKey:  "your-secret-key-change-in-production",
			EncryptionKey: "your-encryption-key-change-in-production",
			Session: types.SessionConfig{
				Name:                 "session_token",
				SessionTTL:           30 * 24 * time.Hour,
				AccessTokenTTL:       15 * time.Minute,
				RefreshTokenTTL:      7 * 24 * time.Hour,
				AllowInsecureCookies: true, // this example serves plain HTTP on localhost; remove in production
			},
			PasswordPolicy: types.PasswordPolicy{
				MinLength:        4,
				MaxLength:        16,
				RequireUppercase: false,
				RequireSpecial:   false,
			},
		},
		Migration: config.MigrationConfig{
			Auto:      true,
			OutputDir: ".examples/",
		},
		APIURL:   "http://localhost:8080",
		BasePath: "/api/v1",
		Core: &config.CoreConfig{
			RequireEmailVerification: true,  // Enable email verification
			RequirePhoneVerification: false, // Disable phone verification
			RequireUserName:          false, // Username is optional
			RequirePhoneNumber:       false, // Phone number is optional
			UniquePhoneNumber:        true,  // Phone numbers must be unique
		},
		FrontendConfig: &config.FrontendConfig{
			URL:                     "http://localhost:3000",
			Domain:                  "localhost",
			ResetPasswordPath:       "/reset-password",
			VerifyEmailCallbackPath: "/verify-email",
			LoginPath:               "/login",
			SignupPath:              "/signup",
			LogoutPath:              "/logout",
			ProfilePath:             "/profile",
			ChangePasswordPath:      "/change-password",
		},
	})
	if err != nil {
		log.Fatalf("Failed to create auth: %v", err)
	}

	if err := godotenv.Load(); err != nil {
		log.Println("No .env file found, relying on environment variables")
	}

	resendAPIKey := os.Getenv("RESEND_API_KEY")
	if resendAPIKey == "" {
		log.Fatal("RESEND_API_KEY is not set")
	}
	gql := graphql.New(&graphql.Config{
		Path: "/graphql",
		// The console, at {BasePath}/graphql/console, shows the schema, so it
		// needs introspection too. Both are for development: leave them
		// off where not everyone who can reach the endpoint may see the
		// schema.
		Introspection: true,
		Console:       true,

		// Rename a field, or leave routes out:
		//   Names:   map[types.RouteName]string{"core.me": "viewer"},
		//   Exclude: []types.RouteName{"admin.users.delete"},
	})
	authInstance.Use(gql)

	mustUse(authInstance.Use(notification.New(
		&notification.Config{
			EnableWelcomeEmail:        true,
			EnablePasswordChangeAlert: true,
			EmailSender: senders.NewResendEmailSender(
				&senders.ResendConfig{
					APIKey:          resendAPIKey,
					DefaultFrom:     "goauth@beteg.dev",
					DefaultFromName: "Goauth",
				},
			),
			Branding: &notification.Branding{
				AppName:      "Go Auth",
				LogoURL:      "https://www.syncore-labs.com/logo.svg",
				PrimaryColor: "#006266",
				TextColor:    "#000",
				ContactEmail: "bete@goauth.io",
				DomainName:   "goauth.io",
			},
		},
	)))

	mustUse(authInstance.Use(magiclink.New(&config.MagicLinkModuleConfig{
		CallbackURL:  "http://localhost:3000",
		TokenExpiry:  time.Hour,
		AutoRegister: true,
	})))
	// --- Option 1: Session-based auth (uncomment to use) ---
	mustUse(authInstance.Use(session.New(&config.SessionModuleConfig{
		EnableSessionManagement: true,
		Strategy:                types.SessionStrategyCookieCache,
		CookieEncoding:          types.CookieEncodingCompact,
		CookieCacheTTL:          time.Hour,
		SensitivePaths:          []string{"admin/*"},
		SlidingExpiration:       true,
		UpdateAge:               30 * time.Minute,
	})))

	mustUse(authInstance.Use(organization.New(&organization.Config{})))
	authInstance.Use(ui.New(
		&ui.Config{
			Path: "/admin",
		},
	))
	authInstance.Use(
		idp.New(&config.IDPModuleConfig{
			SigningKey: config.IDPSigningKey{
				// Generated with: openssl genrsa -out idp-signing-key.pem 2048
				// Relative to the working directory (run from examples/).
				PrivateKeyFile: "idp-signing-key.pem",
			},
		}),
	)

	authInstance.Use(rbac.New(&rbac.Config{}))
	authInstance.Use(team.New(&team.Config{}))
	// // csrf (HMAC-based double-submit cookie pattern)
	// go.Use(csrf.New(&config.CSRFModuleConfig{
	// 	TokenExpiry: 2 * time.Hour,
	// 	Secure:      false, // set true in production
	// 	SameSite:    http.SameSiteLaxMode,
	// }))

	// Captcha protection using Cloudflare Turnstile test keys (always passes)
	// To test failure: change SiteKey to "2x00000000000000000000AB" and SecretKey to "2x0000000000000000000000000000000AB"
	// To use Google reCAPTCHA v3: set Provider to types.CaptchaProviderGoogle, add your keys, and set ScoreThreshold

	// authInstance.Use(captcha.New(&config.CaptchaModuleConfig{
	// 	Provider:      types.CaptchaProviderCloudflare,
	// 	SiteKey:       "1x00000000000000000000AA",            // Cloudflare test key (always passes)
	// 	SecretKey:     "1x0000000000000000000000000000000AA",  // Cloudflare test secret (always passes)
	// 	ApplyToRoutes: []types.RouteName{types.RouteSignup, types.RouteLogin},
	// }))
	mustUse(authInstance.Use(admin.New(&admin.Config{})))
	// Pass nil to use default config which enables all event tracking
	mustUse(authInstance.Use(audit.New(nil)))
	mustUse(authInstance.Use(invitation.New(&invitation.Config{
		CallbackURL: "http://localhost:3000/accept",
	})))

	// Register custom hooks (user-defined)
	authInstance.On(types.EventSendMagicLink, func(ctx context.Context, e *types.Event) error {
		switch v := e.Data.(type) {

		case json.RawMessage:
			log.Printf("raw json: %s", string(v))

		case []byte:
			log.Printf("raw bytes: %s", string(v))

		default:
			log.Printf("unexpected data type: %T", v)
		}
		return nil
	})

	authInstance.On(types.EventBeforeLogin, func(ctx context.Context, e *types.Event) error {
		// time.Sleep(10 * time.Second)
		log.Println("beforelogin....................")
		return nil
	})
	authInstance.On(types.EventAfterLogin, func(ctx context.Context, e *types.Event) error {
		// time.Sleep(10 * time.Second)
		log.Println("afterelogin....................")
		return nil
	})

	// OAuth provider configuration
	oauthConfigs := map[string]*config.OAuthProviderConfig{
		"google": {
			Enabled:      true,
			ClientID:     os.Getenv("GOOGLE_CLIENT_ID"),
			ClientSecret: os.Getenv("GOOGLE_CLIENT_SECRET"),
			Scopes:       []string{"openid", "email", "profile"}, // Optional - uses defaults if empty
			RedirectURL:  "http://localhost:3000",
		},
	}

	mustUse(authInstance.Use(oauth.New(&config.OAuthModuleConfig{
		Providers:              oauthConfigs,
		AllowSignup:            true, // Allow creating new users via OAuth
		AllowAccountLinking:    true, // Allow linking OAuth to existing accounts with same email
		TrustEmailVerification: true, // Trust OAuth provider's email verification
		StateTTL:               10 * time.Minute,
	})))

	mustUse(authInstance.Use(twofactor.New(&config.TwoFactorConfig{
		Issuer: "goauth.beteg.dev",
	})))

	// Initialize after all modules are registered
	if err := authInstance.Initialize(context.Background()); err != nil {
		log.Fatalf("Failed to initialize auth: %v", err)
	}

	// Enable OpenAPI after initialization
	if err := authInstance.OpenAPI(
		types.OpenAPIConfig{
			Title:       "GoAuth Docs",
			Description: "GoAuth Documentation",
			Version:     "1.0.0",
			Path:        "/api/v1/docs",
			Servers: []types.OpenAPIServer{
				{URL: "http://localhost:8089", Description: "Development Server"},
				{URL: "https://goauth.com", Description: "Production Server"},
			},
		},
	); err != nil {
		log.Fatalf("Failed to enable openapi: %v", err)
	}
	// --- Framework Integration via Adapters ---
	//
	// Each adapter is a separate Go module. Import only the one you need:
	//
	// net/http (stdlib):
	mux := http.NewServeMux()
	handler := stdhttp.Register(mux, authInstance)
	handler = CORSMiddleware(handler, []string{"*"})
	handler = LoggingMiddleware(handler)
	addr := ":8089"
	log.Println("Server running on " + addr)
	log.Fatal(http.ListenAndServe(addr, handler))

	//
	// Gin:
	//   import "github.com/bete7512/goauth/pkg/adapters/ginadapter"
	// r := gin.Default()
	// ginadapter.Register(r, authInstance)
	// r.Run(":8080")
	//
	// Chi:
	//   import "github.com/bete7512/goauth/pkg/adapters/chiadapter"
	//   r := chi.NewRouter()
	//   chiadapter.Register(r, authInstance)
	//   http.ListenAndServe(":8080", r)
	//
	// Fiber:
	//   import "github.com/bete7512/goauth/pkg/adapters/fiberadapter"
	//   app := fiber.New()
	//   fiberadapter.Register(app, authInstance)
	//   app.Listen(":8080")
}

// CORSMiddleware handles CORS headers and OPTIONS preflight requests.
// Apply this BEFORE the mux so that OPTIONS requests are handled before
// Go 1.22 ServeMux rejects them for not matching a method-specific route.
func CORSMiddleware(next http.Handler, allowedOrigins []string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		for _, o := range allowedOrigins {
			if o == "*" || o == origin {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Captcha-Token, X-CSRF-Token")
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				break
			}
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// statusWriter wraps http.ResponseWriter to capture the status code.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func mustUse(err error) {
	if err != nil {
		log.Fatalf("Failed to register module: %v", err)
	}
}

func LoggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w, status: 200}
		startTime := time.Now()
		next.ServeHTTP(sw, r)
		duration := time.Since(startTime)
		log.Printf("method=%s status=%d path=%s ip=%s duration=%s",
			r.Method,
			sw.status,
			r.URL.RequestURI(),
			r.RemoteAddr,
			duration,
		)
	})
}
