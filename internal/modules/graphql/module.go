// Package graphql serves GoAuth's routes through one GraphQL endpoint.
//
// The schema is built when Initialize finishes, from the OpenAPI document of
// the modules that are registered: each eligible route becomes a root field
// (GET on Query, every other method on Mutation). A field runs its route
// through config.RouteTable.Serve, with the route's own middleware, rate
// limits, hooks and checks, so GraphQL offers nothing the REST routes do not.
package graphql

import (
	"context"
	_ "embed"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/bete7512/goauth/internal/docs/openapi"
	"github.com/bete7512/goauth/internal/middleware"
	"github.com/bete7512/goauth/internal/modules/csrf"
	"github.com/bete7512/goauth/internal/modules/graphql/handlers"
	"github.com/bete7512/goauth/internal/modules/graphql/schema"
	"github.com/bete7512/goauth/internal/modules/graphql/services"
	"github.com/bete7512/goauth/pkg/config"
	"github.com/bete7512/goauth/pkg/types"
)

//go:embed docs/openapi.yml
var openapiSpec []byte

// Module is the graphql module.
type Module struct {
	config  config.GraphQLModuleConfig
	deps    config.ModuleDependencies
	service atomic.Pointer[services.GraphQLService]
	handler *handlers.Handler
	console atomic.Pointer[handlers.Console]
}

var (
	_ config.Module           = (*Module)(nil)
	_ config.RouteTableBinder = (*Module)(nil)
)

// New creates the graphql module. Pass nil for the defaults.
func New(cfg *config.GraphQLModuleConfig) *Module {
	return &Module{config: cfg.WithDefaults()}
}

// Name returns the module name.
func (m *Module) Name() string { return string(types.GraphQLModule) }

// Init checks the configuration. The schema is built in BindRoutes, once
// every module's routes exist.
func (m *Module) Init(_ context.Context, deps config.ModuleDependencies) error {
	if err := m.config.Validate(); err != nil {
		return err
	}
	m.deps = deps
	m.handler = &handlers.Handler{Service: m.current, Logger: deps.Logger}
	return nil
}

func (m *Module) current() services.GraphQLService {
	if service := m.service.Load(); service != nil {
		return *service
	}
	return nil
}

// BindRoutes builds the schema from the registered routes.
func (m *Module) BindRoutes(_ context.Context, table config.RouteTable) error {
	spec, err := table.OpenAPIDocument()
	if err != nil {
		return fmt.Errorf("graphql: %w", err)
	}
	doc, err := openapi.ParseDocument(spec)
	if err != nil {
		return fmt.Errorf("graphql: %w", err)
	}
	base := ""
	if m.deps.Config != nil {
		base = strings.TrimRight(m.deps.Config.BasePath, "/")
	}
	var routes []schema.Route
	for _, route := range table.Routes() {
		specPath := route.Path
		if !route.Absolute {
			specPath = strings.TrimPrefix(specPath, base)
		}
		routes = append(routes, schema.Route{Name: route.Name, Method: route.Method, Path: route.Path, SpecPath: specPath})
	}
	names := make(map[string]string, len(m.config.Names))
	for route, name := range m.config.Names {
		names[string(route)] = name
	}
	model, err := schema.Build(doc, routes, schema.Options{
		Include: patterns(m.config.Include),
		Exclude: patterns(m.config.Exclude),
		Names:   names,
		Match:   func(pattern, route string) bool { return middleware.MatchPattern(types.RouteName(pattern), route) },
	})
	if err != nil {
		return err
	}
	service, err := services.NewGraphQLService(table, model, services.Limits{
		MaxQueryBytes:     m.config.MaxQueryBytes,
		MaxTokens:         m.config.MaxTokens,
		MaxDepth:          m.config.MaxDepth,
		MaxFields:         m.config.MaxFields,
		MaxQueryFields:    m.config.MaxQueryFields,
		MaxMutationFields: m.config.MaxMutationFields,
		MaxResponseBytes:  m.config.MaxResponseBytes,
	}, m.config.Introspection, m.deps.Logger)
	if err != nil {
		return err
	}
	if m.deps.Logger != nil {
		for _, skipped := range model.Skipped {
			m.deps.Logger.Debug("graphql: route not offered", "route", skipped.Route, "reason", skipped.Reason)
		}
		m.deps.Logger.Info("graphql: schema built", "fields", len(model.Fields), "skipped", len(model.Skipped))
	}
	var stored services.GraphQLService = service
	if m.config.Console {
		console, err := handlers.NewConsole(m.consoleSettings(table, base))
		if err != nil {
			return err
		}
		m.console.Store(console)
	}
	m.service.Store(&stored)
	return nil
}

// consoleSettings are the paths the console page uses, and the csrf
// module's token route and header when it is registered.
func (m *Module) consoleSettings(table config.RouteTable, base string) handlers.ConsoleSettings {
	// Validate checked the URL in Init.
	origin, _ := config.ConsoleCDNOrigin(m.config.ConsoleCDN)
	settings := handlers.ConsoleSettings{
		Endpoint:  base + m.config.Path,
		AssetBase: base + m.config.Path + "/console/assets/",
		CDN:       m.config.ConsoleCDN,
		CDNOrigin: origin,
	}
	if m.deps.Lookup == nil {
		return settings
	}
	registered, ok := m.deps.Lookup(string(types.CSRFModule))
	if !ok {
		return settings
	}
	module, ok := registered.(*csrf.CSRFModule)
	if !ok {
		return settings
	}
	for _, route := range table.Routes() {
		if route.Name == string(types.RouteCSRFToken) {
			settings.CSRFURL = route.Path
			settings.CSRFHeader = csrf.HeaderNameOf(module)
		}
	}
	return settings
}

// servePage runs one of the console's handlers once the page is built.
func (m *Module) servePage(serve func(*handlers.Console, http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		console := m.console.Load()
		if console == nil {
			http.Error(w, "the GraphQL console is not ready", http.StatusServiceUnavailable)
			return
		}
		serve(console, w, r)
	}
}

func patterns(names []types.RouteName) []string {
	out := make([]string, len(names))
	for i, name := range names {
		out[i] = string(name)
	}
	return out
}

// SDL returns the schema in GraphQL's schema definition language, for code
// generators and documentation. It is empty before Initialize.
func (m *Module) SDL() string {
	if service := m.current(); service != nil {
		return service.SDL()
	}
	return ""
}

// Routes returns the endpoint and, with Console, the console's page and
// files.
func (m *Module) Routes() []config.RouteInfo {
	if m.handler == nil {
		return nil
	}
	routes := []config.RouteInfo{{
		Name:    string(types.RouteGraphQL),
		Path:    m.config.Path,
		Method:  http.MethodPost,
		Handler: m.handler.Execute,
	}}
	if m.config.Console {
		routes = append(routes,
			config.RouteInfo{Name: string(types.RouteGraphQLConsole), Path: m.config.Path + "/console", Method: http.MethodGet, Handler: m.servePage((*handlers.Console).Page)},
			config.RouteInfo{Name: string(types.RouteGraphQLConsoleAsset), Path: m.config.Path + "/console/assets/{file}", Method: http.MethodGet, Handler: m.servePage((*handlers.Console).Asset)},
		)
	}
	return routes
}

// Middlewares returns nil: every field runs its own route's middleware.
func (m *Module) Middlewares() []config.MiddlewareConfig { return nil }

// RegisterHooks registers nothing: hooks fire in the routes the fields call.
func (m *Module) RegisterHooks(types.EventBus) error { return nil }

// Dependencies returns nil: the module offers whatever is registered.
func (m *Module) Dependencies() []string { return nil }

// OpenAPISpecs returns the endpoint's OpenAPI document.
func (m *Module) OpenAPISpecs() []byte { return openapiSpec }

// Migrations returns nil: the module stores nothing.
func (m *Module) Migrations() types.ModuleMigrations { return nil }

// ServiceOf returns the module's service, or nil before Initialize. It is a
// function so that it is reachable only from inside GoAuth.
func ServiceOf(m *Module) services.GraphQLService { return m.current() }
