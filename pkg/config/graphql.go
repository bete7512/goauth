package config

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/bete7512/goauth/pkg/types"
)

// Defaults of GraphQLModuleConfig.
const (
	DefaultGraphQLPath              = "/graphql"
	DefaultGraphQLConsoleCDN        = "https://cdn.jsdelivr.net/npm"
	DefaultGraphQLMaxQueryBytes     = 16 << 10
	DefaultGraphQLMaxTokens         = 2000
	DefaultGraphQLMaxDepth          = 15
	DefaultGraphQLMaxFields         = 500
	DefaultGraphQLMaxQueryFields    = 10
	DefaultGraphQLMaxMutationFields = 1
	DefaultGraphQLMaxResponseBytes  = 2 << 20
)

// GraphQLModuleConfig configures the graphql module. The zero value is the
// production setting: every eligible route of the registered modules is
// offered, introspection is off, and the limits below take their defaults.
type GraphQLModuleConfig struct {
	// Path is where the endpoint is mounted, under BasePath. Default
	// "/graphql".
	Path string

	// Include, when not empty, offers only the routes whose names match one
	// of these patterns ("core.*", "org.members.list").
	Include []types.RouteName
	// Exclude removes the routes whose names match one of these patterns.
	// It wins over Include.
	Exclude []types.RouteName
	// Names renames fields: route name → GraphQL field name. Use it when two
	// routes would get the same name, or to choose your own.
	Names map[types.RouteName]string

	// Introspection answers __schema and __type queries and suggests field
	// names in error messages. It is off by default, as the OpenAPI document
	// is: turn it on in development, or export the schema with the module's
	// SDL method for code generators.
	Introspection bool

	// Console serves GraphiQL, the usual GraphQL IDE, at Path + "/console":
	// an editor with completion, a documentation explorer, variables and
	// headers. It needs Introspection, since it shows the schema. Requests
	// go to the endpoint like any client's, with the browser's cookies and
	// the CSRF token when the csrf module is registered; GraphiQL keeps
	// nothing in the browser's storage. Off by default; turn it on in
	// development, or only where everyone who can reach it may see the
	// schema.
	Console bool
	// ConsoleCDN is where the console loads GraphiQL and React from:
	// a base URL under which "graphiql@4.1.2/..." and "react@18.3.1/..."
	// resolve as on npm CDNs. Default "https://cdn.jsdelivr.net/npm". Every
	// file is pinned by its integrity hash, so a mirror of your own (for a
	// network without internet access) must serve the same bytes.
	ConsoleCDN string

	// MaxQueryBytes caps the length of the query text. Default 16 KiB.
	MaxQueryBytes int
	// MaxTokens caps the number of lexical tokens in the query. Default 2000.
	MaxTokens int
	// MaxDepth caps how deeply selections nest, fragments included.
	// Default 15.
	MaxDepth int
	// MaxFields caps the number of fields an operation selects once its
	// fragments are expanded. Default 500.
	MaxFields int
	// MaxQueryFields caps how many routes one query calls. Default 10.
	MaxQueryFields int
	// MaxMutationFields caps how many routes one mutation calls. Default 1,
	// so that one HTTP request cannot carry several sign-in attempts or
	// several changes; raise it only if your clients need to batch changes.
	MaxMutationFields int
	// MaxResponseBytes caps how much of one route's answer is read. A larger
	// answer is an error for that field. Default 2 MiB.
	MaxResponseBytes int
}

// WithDefaults returns a copy with every unset field given its default.
func (c *GraphQLModuleConfig) WithDefaults() GraphQLModuleConfig {
	out := GraphQLModuleConfig{}
	if c != nil {
		out = *c
		out.Include = append([]types.RouteName(nil), c.Include...)
		out.Exclude = append([]types.RouteName(nil), c.Exclude...)
		if c.Names != nil {
			out.Names = make(map[types.RouteName]string, len(c.Names))
			for route, name := range c.Names {
				out.Names[route] = name
			}
		}
	}
	defaults := []struct {
		value *int
		def   int
	}{
		{&out.MaxQueryBytes, DefaultGraphQLMaxQueryBytes},
		{&out.MaxTokens, DefaultGraphQLMaxTokens},
		{&out.MaxDepth, DefaultGraphQLMaxDepth},
		{&out.MaxFields, DefaultGraphQLMaxFields},
		{&out.MaxQueryFields, DefaultGraphQLMaxQueryFields},
		{&out.MaxMutationFields, DefaultGraphQLMaxMutationFields},
		{&out.MaxResponseBytes, DefaultGraphQLMaxResponseBytes},
	}
	for _, d := range defaults {
		if *d.value == 0 {
			*d.value = d.def
		}
	}
	if out.Path == "" {
		out.Path = DefaultGraphQLPath
	}
	if out.ConsoleCDN == "" {
		out.ConsoleCDN = DefaultGraphQLConsoleCDN
	}
	out.ConsoleCDN = strings.TrimRight(out.ConsoleCDN, "/")
	return out
}

// Validate reports a configuration the module cannot run with.
func (c *GraphQLModuleConfig) Validate() error {
	if !strings.HasPrefix(c.Path, "/") || strings.ContainsAny(c.Path, "{}?# ") {
		return ErrConfig(fmt.Sprintf("graphql: Path %q must start with / and contain no {, }, ?, # or spaces", c.Path))
	}
	if c.Console && !c.Introspection {
		return ErrConfig("graphql: Console shows the schema, so it needs Introspection: set both")
	}
	if c.Console {
		if _, err := ConsoleCDNOrigin(c.ConsoleCDN); err != nil {
			return err
		}
	}
	limits := map[string]int{
		"MaxQueryBytes": c.MaxQueryBytes, "MaxTokens": c.MaxTokens, "MaxDepth": c.MaxDepth, "MaxFields": c.MaxFields,
		"MaxQueryFields": c.MaxQueryFields, "MaxMutationFields": c.MaxMutationFields, "MaxResponseBytes": c.MaxResponseBytes,
	}
	for name, value := range limits {
		if value < 0 {
			return ErrConfig(fmt.Sprintf("graphql: %s must not be negative", name))
		}
	}
	return nil
}

// ConsoleCDNOrigin checks a ConsoleCDN URL and returns its origin, for the
// console's Content-Security-Policy. It must be https, or http on a
// loopback host, with no credentials, query or fragment.
func ConsoleCDNOrigin(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	invalid := func(reason string) (string, error) {
		return "", ErrConfig(fmt.Sprintf("graphql: ConsoleCDN %q %s", raw, reason))
	}
	switch {
	case err != nil || parsed.Host == "" || parsed.Opaque != "":
		return invalid("must be an absolute URL")
	case parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || strings.ContainsAny(raw, "'\"; ,"):
		return invalid("must have no credentials, query, fragment, quotes, spaces, commas or semicolons")
	case parsed.Scheme == "https":
	case parsed.Scheme == "http" && (parsed.Hostname() == "localhost" || parsed.Hostname() == "127.0.0.1" || parsed.Hostname() == "::1"):
	default:
		return invalid("must use https (http only on localhost)")
	}
	return parsed.Scheme + "://" + parsed.Host, nil
}
