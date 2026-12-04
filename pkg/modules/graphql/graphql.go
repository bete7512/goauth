// Package graphql exposes the graphql module: one GraphQL endpoint for the
// routes of the registered modules. Import this package instead of
// internal/modules/graphql.
//
//	gql := graphql.New(nil)
//	a.Use(gql)
//	// after Initialize: gql.SDL() is the schema, for code generators.
//
// Each root field runs the route it names with that route's own middleware,
// rate limits and hooks. Only the modules registered with Use appear.
package graphql

import (
	internal "github.com/bete7512/goauth/internal/modules/graphql"
	"github.com/bete7512/goauth/pkg/config"
)

// Module is the graphql module. Keep the value to read its schema with SDL.
type Module = internal.Module

// Config is the configuration for the graphql module.
type Config = config.GraphQLModuleConfig

// New creates the graphql module. Pass nil for the defaults.
func New(cfg *Config) *Module {
	return internal.New(cfg)
}
