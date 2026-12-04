package graphql

import (
	"context"
	"testing"

	"github.com/bete7512/goauth/pkg/config"
	"github.com/bete7512/goauth/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestModuleContract(t *testing.T) {
	var _ config.Module = New(nil)
	m := New(nil)
	require.Equal(t, string(types.GraphQLModule), m.Name())
	require.Equal(t, config.DefaultGraphQLPath, m.config.Path)
	require.Equal(t, config.DefaultGraphQLMaxMutationFields, m.config.MaxMutationFields)
	require.False(t, m.config.Introspection)
	require.NotEmpty(t, m.OpenAPISpecs())
	require.Empty(t, m.SDL(), "no schema before Initialize")
}

func TestInitRefusesBadConfig(t *testing.T) {
	for _, cfg := range []*config.GraphQLModuleConfig{
		{Path: "graphql"},
		{Path: "/graphql/{x}"},
		{MaxDepth: -1},
		{MaxMutationFields: -5},
		{Console: true},
	} {
		err := New(cfg).Init(context.Background(), config.ModuleDependencies{})
		require.Error(t, err, "%+v", cfg)
		require.True(t, config.IsConfigErr(err))
	}
}

func TestConfigIsCopied(t *testing.T) {
	cfg := &config.GraphQLModuleConfig{Exclude: []types.RouteName{"admin.*"}, Names: map[types.RouteName]string{"core.me": "viewer"}}
	m := New(cfg)
	cfg.Exclude[0] = "nothing"
	cfg.Names["core.me"] = "changed"
	require.Equal(t, types.RouteName("admin.*"), m.config.Exclude[0])
	require.Equal(t, "viewer", m.config.Names["core.me"])
}

func TestConsoleCDNIsChecked(t *testing.T) {
	for _, cdn := range []string{"http://cdn.example.com/npm", "ftp://x/npm", "https://cdn.example.com/npm?x=1", "https://u:p@cdn.example.com", "https://cdn.example.com/a b", "https://cdn.example.com/'unsafe-inline'", "/npm"} {
		err := New(&config.GraphQLModuleConfig{Console: true, Introspection: true, ConsoleCDN: cdn}).Init(context.Background(), config.ModuleDependencies{})
		require.Error(t, err, cdn)
	}
	for _, cdn := range []string{"", "https://mirror.example.com/npm/", "http://localhost:8081/npm"} {
		require.NoError(t, New(&config.GraphQLModuleConfig{Console: true, Introspection: true, ConsoleCDN: cdn}).Init(context.Background(), config.ModuleDependencies{}), cdn)
	}
}
