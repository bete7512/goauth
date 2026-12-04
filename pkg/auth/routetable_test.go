package auth_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/bete7512/goauth/pkg/auth"
	"github.com/bete7512/goauth/pkg/config"
	"github.com/bete7512/goauth/pkg/types"
	storage "github.com/bete7512/goauth/storage/gorm"
	"github.com/stretchr/testify/require"
)

type outerKey struct{}

// binder is a module that serves its "test.inner" route from inside its
// "test.outer" route, as the graphql module does.
type binder struct {
	component
	table   config.RouteTable
	bindErr error
	seen    map[string]any
	serve   func(w http.ResponseWriter, r *http.Request) error
}

func (b *binder) BindRoutes(_ context.Context, table config.RouteTable) error {
	b.table = table
	return b.bindErr
}

func (b *binder) Middlewares() []config.MiddlewareConfig {
	return []config.MiddlewareConfig{{
		Name:     "test.outer.only",
		Priority: 10,
		ApplyTo:  []types.RouteName{"test.outer"},
		Middleware: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), outerKey{}, "outer")))
			})
		},
	}}
}

type admissions struct {
	mu     sync.Mutex
	names  []string
	refuse string
}

func (a *admissions) Acquire(_ context.Context, name string) (func(), error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.names = append(a.names, name)
	if name == a.refuse {
		return nil, errors.New("refused")
	}
	return func() {}, nil
}

func newBinder(t *testing.T, refuse string) (*binder, *admissions, http.Handler) {
	t.Helper()
	admission := &admissions{refuse: refuse}
	store, err := storage.NewStorage(storage.Config{Dialect: types.DialectTypeSqlite, DSN: ":memory:"})
	require.NoError(t, err)
	a, err := auth.New(&config.Config{
		Storage:               store,
		Security:              types.SecurityConfig{JwtSecretKey: "01234567890123456789012345678901", EncryptionKey: "01234567890123456789012345678901"},
		Admission:             admission,
		MaxConcurrentRequests: 1,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = a.Close() })
	b := &binder{seen: map[string]any{}}
	b.name = "test"
	b.routes = []config.RouteInfo{
		{Name: "test.outer", Path: "/outer", Method: http.MethodPost, Handler: func(w http.ResponseWriter, r *http.Request) {
			if err := b.serve(w, r); err != nil {
				b.seen["error"] = err
			}
		}},
		{Name: "test.inner", Path: "/inner", Method: http.MethodGet, Handler: func(w http.ResponseWriter, r *http.Request) {
			b.seen["route"] = r.Context().Value(types.RouteNameKey)
			b.seen["outer"] = r.Context().Value(outerKey{})
			if b.seen["nested"] == nil {
				b.seen["nested"] = b.table.Serve(httptest.NewRecorder(), r, "test.inner")
			}
			w.WriteHeader(http.StatusTeapot)
		}},
	}
	require.NoError(t, a.Use(b))
	require.NoError(t, a.Initialize(context.Background()))
	mux := http.NewServeMux()
	for _, route := range a.Routes() {
		mux.Handle(route.Method+" "+route.Path, route.Handler)
	}
	return b, admission, mux
}

func call(handler http.Handler) {
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/auth/outer", nil))
}

func TestRouteTableServesInsideARoute(t *testing.T) {
	b, admission, handler := newBinder(t, "")
	var status int
	b.serve = func(_ http.ResponseWriter, r *http.Request) error {
		inner := httptest.NewRequest(http.MethodGet, "/inner", nil).WithContext(r.Context())
		recorder := httptest.NewRecorder()
		err := b.table.Serve(recorder, inner, "test.inner")
		status = recorder.Code
		return err
	}
	call(handler)
	require.Nil(t, b.seen["error"])
	require.Equal(t, http.StatusTeapot, status)
	require.Equal(t, "test.inner", b.seen["route"], "the inner route runs under its own name")
	require.Nil(t, b.seen["outer"], "what the outer route's middleware stored must not reach the inner route")
	require.ErrorContains(t, b.seen["nested"].(error), "cannot serve another")
	require.Equal(t, []string{"test.outer", "test.inner"}, admission.names, "each inner route is admitted, and the single request slot is not taken twice")

	var names []string
	for _, route := range b.table.Routes() {
		names = append(names, route.Name)
		require.Nil(t, route.Handler)
	}
	require.Contains(t, names, "test.inner")
	_, err := b.table.OpenAPIDocument()
	require.NoError(t, err)
}

func TestRouteTableRefusesOutsideARoute(t *testing.T) {
	b, _, _ := newBinder(t, "")
	err := b.table.Serve(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/inner", nil), "test.inner")
	require.ErrorContains(t, err, "outside a route")
	require.Nil(t, b.seen["route"])
}

func TestRouteTableUnknownRoute(t *testing.T) {
	b, _, handler := newBinder(t, "")
	b.serve = func(w http.ResponseWriter, r *http.Request) error {
		return b.table.Serve(w, httptest.NewRequest(http.MethodGet, "/x", nil).WithContext(r.Context()), "test.missing")
	}
	call(handler)
	require.ErrorContains(t, b.seen["error"].(error), "no route named")
}

func TestRouteTableAdmissionRefusal(t *testing.T) {
	b, _, handler := newBinder(t, "test.inner")
	var status int
	b.serve = func(_ http.ResponseWriter, r *http.Request) error {
		recorder := httptest.NewRecorder()
		err := b.table.Serve(recorder, httptest.NewRequest(http.MethodGet, "/inner", nil).WithContext(r.Context()), "test.inner")
		status = recorder.Code
		return err
	}
	call(handler)
	require.Nil(t, b.seen["error"])
	require.Equal(t, http.StatusServiceUnavailable, status)
	require.Nil(t, b.seen["route"], "a refused route does not run")
}

func TestRouteTableBindErrorFailsInitialize(t *testing.T) {
	a, _ := newAuth(t)
	b := &binder{bindErr: errors.New("no schema")}
	b.name = "test"
	require.NoError(t, a.Use(b))
	require.ErrorContains(t, a.Initialize(context.Background()), "no schema")
}
