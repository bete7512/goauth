// Command gql is a runnable example of GoAuth's graphql module: accounts,
// organizations and user administration through one GraphQL endpoint,
// http://localhost:8080/auth/graphql.
//
// Run it from the examples directory:
//
//	go run ./gql              # serve, with the console at /auth/graphql/console
//	go run ./gql -schema      # print the schema (SDL) and exit
//	NO_CONSOLE=1 go run ./gql # as in production: no console, no introspection
//
// Two accounts are created at start: admin@example.com (a super admin) and
// demo@example.com, both with the password "demo-password". Everything is
// kept in memory, so the example forgets its data when it stops.
//
// The REST routes stay where they are (/auth/login, /auth/me, ...): the
// GraphQL fields run those same routes, with the same checks and limits.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"

	"github.com/bete7512/goauth/pkg/adapters/stdhttp"
	"github.com/bete7512/goauth/pkg/auth"
	"github.com/bete7512/goauth/pkg/config"
	"github.com/bete7512/goauth/pkg/modules/admin"
	"github.com/bete7512/goauth/pkg/modules/graphql"
	"github.com/bete7512/goauth/pkg/modules/organization"
	"github.com/bete7512/goauth/pkg/types"
	"github.com/bete7512/goauth/storage"
)

// The accounts the example creates.
const (
	adminEmail   = "admin@example.com"
	demoEmail    = "demo@example.com"
	demoPassword = "demo-password"
)

// settings are what differ between a run and a test.
type settings struct {
	Origin string
	DSN    string
	// Console turns on the console and introspection.
	Console bool
	// RateLimit nil keeps GoAuth's default rules.
	RateLimit *config.RateLimitModuleConfig
}

// app is the example's server.
type app struct {
	auth    *auth.Auth
	gql     *graphql.Module
	store   types.Storage
	handler http.Handler
}

// newApp builds GoAuth with the graphql module and creates the two accounts.
func newApp(ctx context.Context, s settings) (*app, error) {
	store, err := storage.NewGormStorage(storage.GormConfig{
		Dialect:      types.DialectTypeSqlite,
		DSN:          s.DSN,
		LogLevel:     "silent",
		MaxOpenConns: 1,
	})
	if err != nil {
		return nil, fmt.Errorf("storage: %w", err)
	}
	a, err := auth.New(&config.Config{
		Storage:   store,
		APIURL:    s.Origin,
		BasePath:  "/auth",
		Core:      &config.CoreConfig{},
		Migration: config.MigrationConfig{Auto: true},
		RateLimit: s.RateLimit,
		Security: types.SecurityConfig{
			// Demo values. Load real secrets from the environment.
			JwtSecretKey:  "gql-example-jwt-secret-change-me-32ch",
			EncryptionKey: "gql-example-encryption-key-32chr",
		},
	})
	if err != nil {
		return nil, fmt.Errorf("auth: %w", err)
	}

	// The schema offers the routes of the modules registered here, and only
	// those: with admin and organization registered, it has adminUsersList,
	// orgCreate and the rest; without them, it does not.
	gql := graphql.New(&graphql.Config{
		Path: "/graphql",
		// The console, at {BasePath}/graphql/console (here /auth/graphql/console), shows the schema, so it
		// needs introspection too. Both are for development: leave them
		// off where not everyone who can reach the endpoint may see the
		// schema.
		Introspection: s.Console,
		Console:       s.Console,

		// Rename a field, or leave routes out:
		//   Names:   map[types.RouteName]string{"core.me": "viewer"},
		//   Exclude: []types.RouteName{"admin.users.delete"},
	})
	for _, module := range []config.Component{admin.New(nil), organization.New(nil), gql} {
		if err := a.Use(module); err != nil {
			_ = a.Close()
			return nil, err
		}
	}
	if err := a.Initialize(ctx); err != nil {
		_ = a.Close()
		return nil, fmt.Errorf("initialize: %w", err)
	}

	mux := http.NewServeMux()
	stdhttp.Register(mux, a)
	out := &app{auth: a, gql: gql, store: store, handler: mux}
	if err := out.seed(ctx); err != nil {
		_ = a.Close()
		return nil, err
	}
	return out, nil
}

// seed creates the two accounts through the ordinary signup route, called in
// process, and makes the first a super admin, which no route can do.
func (a *app) seed(ctx context.Context) error {
	for _, email := range []string{adminEmail, demoEmail} {
		name := strings.Split(email, "@")[0]
		body := fmt.Sprintf(`{"email":%q,"password":%q,"name":%q}`, email, demoPassword, name)
		request := httptest.NewRequest(http.MethodPost, "/auth/signup", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		a.handler.ServeHTTP(response, request)
		if response.Code != http.StatusCreated {
			return fmt.Errorf("seed %s: signup answered %d: %s", email, response.Code, response.Body.String())
		}
	}
	users := a.store.Core().Users()
	user, err := users.FindByEmail(ctx, adminEmail)
	if err != nil {
		return fmt.Errorf("seed: %w", err)
	}
	user.IsSuperAdmin = true
	return users.Update(ctx, user)
}

func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func main() {
	printSchema := flag.Bool("schema", false, "print the GraphQL schema and exit")
	flag.Parse()

	port := envOr("PORT", "8080")
	origin := "http://localhost:" + port
	a, err := newApp(context.Background(), settings{
		Origin:  origin,
		DSN:     "file:goauth-gql-example?mode=memory&cache=shared",
		Console: os.Getenv("NO_CONSOLE") == "",
	})
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = a.auth.Close() }()

	if *printSchema {
		fmt.Print(a.gql.SDL())
		return
	}

	log.Printf("GraphQL:       %s/auth/graphql (POST, application/json)", origin)
	if os.Getenv("NO_CONSOLE") == "" {
		log.Printf("Console:       %s/auth/graphql/console", origin)
	}
	log.Printf("Accounts:      %s (super admin), %s; password %q", adminEmail, demoEmail, demoPassword)
	log.Fatal(http.ListenAndServe("localhost:"+port, a.handler))
}
