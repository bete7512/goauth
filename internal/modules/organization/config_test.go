package organization

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfig_MemberRolesDefaults(t *testing.T) {
	cfg := &Config{}
	cfg.applyDefaults()
	require.NoError(t, cfg.validate())
	assert.Equal(t, []string{"member"}, cfg.MemberRoles)
	assert.Equal(t, "member", cfg.DefaultMemberRole)

	cfg = &Config{MemberRoles: []string{"viewer", "developer"}}
	cfg.applyDefaults()
	require.NoError(t, cfg.validate())
	assert.Equal(t, "viewer", cfg.DefaultMemberRole, "the lowest role is the default")
}

func TestConfig_MemberRolesCopied(t *testing.T) {
	roles := []string{"viewer", "developer"}
	module := New(&Config{MemberRoles: roles, DefaultMemberRole: "developer"})
	roles[0] = "admin"
	assert.Equal(t, []string{"viewer", "developer"}, RolesOf(module).MemberRoles())
	assert.Equal(t, "developer", RolesOf(module).Default())
	assert.Equal(t, []string{"member"}, RolesOf(nil).MemberRoles())
}

func TestConfig_MemberRolesRefused(t *testing.T) {
	for name, cfg := range map[string]Config{
		"reserved owner":   {MemberRoles: []string{"viewer", "owner"}},
		"reserved admin":   {MemberRoles: []string{"admin"}},
		"duplicate":        {MemberRoles: []string{"viewer", "viewer"}},
		"uppercase":        {MemberRoles: []string{"Viewer"}},
		"empty key":        {MemberRoles: []string{""}},
		"too long":         {MemberRoles: []string{"a123456789a123456789a123456789a123456789a123456789x"}},
		"unknown default":  {MemberRoles: []string{"viewer"}, DefaultMemberRole: "developer"},
		"default is admin": {MemberRoles: []string{"viewer"}, DefaultMemberRole: "admin"},
	} {
		cfg := cfg
		cfg.applyDefaults()
		assert.Error(t, cfg.validate(), name)
	}
}
