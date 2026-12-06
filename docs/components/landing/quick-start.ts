// The landing page's complete program. docs/scripts/check-api.mjs compiles it
// against this checkout, so keep it a whole, valid main package.
export const mainGo = `package main

import (
    "context"
    "fmt"
    "log"
    "net/http"
    "os"

    "github.com/bete7512/goauth/pkg/adapters/stdhttp"
    "github.com/bete7512/goauth/pkg/auth"
    "github.com/bete7512/goauth/pkg/config"
    "github.com/bete7512/goauth/pkg/types"
    "github.com/bete7512/goauth/storage"
)

func main() {
    // 1. Your database
    store, err := storage.NewGormStorage(storage.GormConfig{
        Dialect: types.DialectTypeSqlite,
        DSN:     "auth.db",
    })
    if err != nil {
        log.Fatal(err)
    }

    // 2. Your configuration
    a, err := auth.New(&config.Config{
        Storage:   store,
        BasePath:  "/auth",
        Migration: config.MigrationConfig{Auto: true},
        Core:      &config.CoreConfig{},
        Security: types.SecurityConfig{
            JwtSecretKey:  os.Getenv("JWT_SECRET_KEY"),
            EncryptionKey: os.Getenv("ENCRYPTION_KEY"),
            Session:       types.SessionConfig{AllowInsecureCookies: true}, // localhost
        },
    })
    if err != nil {
        log.Fatal(err)
    }
    defer a.Close()

    // 3. Start it
    if err := a.Initialize(context.Background()); err != nil {
        log.Fatal(err)
    }

    // 4. Your routes, next to /auth/signup, /auth/login and the rest
    mux := http.NewServeMux()
    mux.Handle("GET /me", a.RequireAuth(http.HandlerFunc(me)))
    log.Fatal(http.ListenAndServe(":8080", stdhttp.Register(mux, a)))
}

func me(w http.ResponseWriter, r *http.Request) {
    user, _ := types.PrincipalFromContext(r.Context())
    fmt.Fprintf(w, "hello, %s\\n", user.UserID)
}`;

// What running the program above answers, shortened.
export const transcript = [
  { prompt: true, text: "curl -X POST localhost:8080/auth/signup \\" },
  {
    prompt: false,
    text: `  -d '{"email":"ada@example.com","password":"S3cure-pass!"}'`,
  },
  { prompt: false, text: "201 Created", result: true },
  { prompt: true, text: "curl -X POST localhost:8080/auth/login -d '{…}'" },
  {
    prompt: false,
    text: '{"data":{"access_token":"eyJhbGci…","refresh_token":"eyJhbGci…"}}',
    result: true,
  },
  {
    prompt: true,
    text: 'curl localhost:8080/me -H "Authorization: Bearer eyJhbGci…"',
  },
  {
    prompt: false,
    text: "hello, 01a24d24-abf9-7977-abb9-dd3b438d33a0",
    result: true,
  },
];

// The part of the program the landing page shows: database, configuration,
// start. Cut from mainGo, so the compiled program and the excerpt never drift.
const setupStart = mainGo.indexOf("    // 1. Your database");
const setupEnd = mainGo.indexOf("    // 4. ");
export const setupGo = mainGo
  .slice(setupStart, setupEnd)
  .trimEnd()
  .split("\n")
  .map((line) => line.replace(/^ {4}/, ""))
  .join("\n");
