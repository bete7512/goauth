package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/bete7512/goauth/internal/docs/openapi"
	"github.com/bete7512/goauth/pkg/config"
	"github.com/bete7512/goauth/pkg/types"
)

// routeScope is stored in the context of every request a route serves. It
// keeps the request's context as the host's router gave it, so that a route
// served through RouteTable.Serve starts from that context and not from what
// the outer route's middleware added.
type routeScope struct {
	base context.Context
	// inner marks a route served through RouteTable.Serve.
	inner bool
}

type routeScopeKey struct{}

// chain returns the route's handler with its middleware applied: the global
// middleware and the middleware the route names.
func (a *Auth) chain(route config.RouteInfo) http.Handler {
	return a.middlewareManager.ApplyWithRouteMiddlewares(route.Name, http.HandlerFunc(route.Handler), route.Middlewares)
}

// serveRoute runs a route's middleware-wrapped handler with what every route
// gets once it is admitted: the operation observer, the body size limit and
// the route name in the context.
func (a *Auth) serveRoute(w http.ResponseWriter, r *http.Request, name string, handler http.Handler, scope *routeScope) {
	start := time.Now()
	if a.config.Observer != nil {
		observed := &observedResponse{ResponseWriter: w}
		w = observed
		defer func() {
			a.config.Observer.ObserveOperation(r.Context(), name, time.Since(start), observed.status > 0 && observed.status < 400)
		}()
	}
	r.Body = http.MaxBytesReader(w, r.Body, a.config.MaxRequestBodyBytes)
	ctx := context.WithValue(scope.base, routeScopeKey{}, scope)
	ctx = context.WithValue(ctx, types.RouteNameKey, name)
	handler.ServeHTTP(w, r.WithContext(ctx))
}

// admit asks the host's AdmissionController, when there is one, to admit an
// operation.
func (a *Auth) admit(ctx context.Context, operation string) (func(), error) {
	if a.config.Admission == nil {
		return func() {}, nil
	}
	release, err := a.config.Admission.Acquire(ctx, operation)
	if err != nil {
		return nil, err
	}
	return func() {
		if release != nil {
			release()
		}
	}, nil
}

// routeTable is the config.RouteTable given to RouteTableBinder modules.
type routeTable struct {
	auth     *Auth
	routes   []config.RouteInfo
	handlers map[string]http.Handler
}

var _ config.RouteTable = (*routeTable)(nil)

func (a *Auth) bindRoutes(ctx context.Context) error {
	table := &routeTable{auth: a, handlers: make(map[string]http.Handler, len(a.routes))}
	for _, route := range a.routes {
		table.handlers[route.Name] = a.chain(route)
		listed := route
		listed.Handler = nil
		listed.Middlewares = append([]types.MiddlewareName(nil), route.Middlewares...)
		table.routes = append(table.routes, listed)
	}
	for _, name := range a.moduleOrder {
		binder, ok := a.modules[name].(config.RouteTableBinder)
		if !ok {
			continue
		}
		if err := binder.BindRoutes(ctx, table); err != nil {
			return fmt.Errorf("failed to bind routes for module %s: %w", name, err)
		}
	}
	return nil
}

func (t *routeTable) Routes() []config.RouteInfo {
	out := make([]config.RouteInfo, len(t.routes))
	for i, route := range t.routes {
		out[i] = route
		out[i].Middlewares = append([]types.MiddlewareName(nil), route.Middlewares...)
	}
	return out
}

func (t *routeTable) OpenAPIDocument() ([]byte, error) {
	a := t.auth
	modules := make([]config.Module, 0, len(a.moduleOrder))
	for _, name := range a.moduleOrder {
		modules = append(modules, a.modules[name])
	}
	return openapi.NewGenerator(modules, types.OpenAPIConfig{Title: "GoAuth", Version: "1"}).MergeEnabledModules()
}

var (
	errServeOutsideRoute = errors.New("RouteTable.Serve called outside a route: pass a request carrying the context of the request being served")
	errServeNested       = errors.New("a route served through RouteTable.Serve cannot serve another")
)

func (t *routeTable) Serve(w http.ResponseWriter, r *http.Request, name string) error {
	a := t.auth
	if !a.initialized.Load() {
		return errors.New("authentication unavailable")
	}
	outer, _ := r.Context().Value(routeScopeKey{}).(*routeScope)
	if outer == nil {
		return errServeOutsideRoute
	}
	if outer.inner {
		return errServeNested
	}
	handler, ok := t.handlers[name]
	if !ok {
		return fmt.Errorf("no route named %q", name)
	}
	release, err := a.admit(r.Context(), name)
	if err != nil {
		http.Error(w, "authentication capacity exceeded", http.StatusServiceUnavailable)
		return nil
	}
	defer release()
	a.serveRoute(w, r, name, handler, &routeScope{base: outer.base, inner: true})
	return nil
}
