package config

import (
	"context"
	"net/http"
)

// RouteTable is the application's final route table. A module that
// implements RouteTableBinder receives it once every module has initialized,
// for example to serve the routes through another protocol.
type RouteTable interface {
	// Routes returns every registered route as the host mounts it: Path
	// includes BasePath unless the route is Absolute. Handler is nil; run a
	// route with Serve, which applies everything the route's guard applies.
	Routes() []RouteInfo

	// OpenAPIDocument returns the OpenAPI document of the registered
	// modules, as Auth.GenerateOpenAPIDocs builds it. Its paths are relative
	// to BasePath, except those of Absolute routes.
	OpenAPIDocument() ([]byte, error)

	// Serve runs the named route for r as the host's router would: the
	// route's middleware (authentication, CSRF, rate limits, captcha), the
	// host's AdmissionController and OperationObserver for that route, and
	// the request body limit. Its answer is written to w.
	//
	// Serve is for a module that carries several route calls in one HTTP
	// request. It must be called while that module's own route is serving,
	// with r carrying that request's context or one derived from it: the
	// outer request already holds the request slot, so Serve takes no second
	// one. r's context is replaced by the outer request's context as the
	// host's router gave it, so nothing the outer route's middleware stored
	// reaches the route. A route served this way cannot serve another.
	//
	// The caller builds r: method, URL path and query, headers, body, and
	// path parameters set with SetPathValue. Serve returns an error, and
	// writes nothing, when no route has that name or when it is not called
	// inside a route; an admission refusal is written to w as the route's
	// guard writes it.
	Serve(w http.ResponseWriter, r *http.Request, name string) error
}

// RouteTableBinder is implemented by a module that needs the final route
// table. Initialize calls BindRoutes after every module has initialized and
// the routes are built, and before it returns; an error fails Initialize.
type RouteTableBinder interface {
	BindRoutes(ctx context.Context, table RouteTable) error
}

// BindRoutes forwards to the component when it implements RouteTableBinder.
func (a componentAdapter) BindRoutes(ctx context.Context, table RouteTable) error {
	if m, ok := a.Component.(RouteTableBinder); ok {
		return m.BindRoutes(ctx, table)
	}
	return nil
}
