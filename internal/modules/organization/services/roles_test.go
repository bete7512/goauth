package services

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRoles_DefaultRanking(t *testing.T) {
	var roles Roles
	assert.Equal(t, []string{"member"}, roles.MemberRoles())
	assert.Equal(t, "member", roles.Default())
	assert.Equal(t, []string{"member", "admin"}, roles.Grantable())
	assert.Equal(t, 1, roles.Rank("member"))
	assert.Equal(t, 2, roles.Rank("admin"))
	assert.Equal(t, 3, roles.Rank("owner"))
	assert.Equal(t, 0, roles.Rank("viewer"))
	assert.Equal(t, "owner, admin or member", roles.describeAll())
}

func TestRoles_ConfiguredRanking(t *testing.T) {
	roles := NewRoles([]string{"viewer", "developer"}, "")
	assert.Equal(t, "viewer", roles.Default(), "the lowest role is the default")
	assert.Equal(t, []string{"viewer", "developer", "admin"}, roles.Grantable())
	assert.Equal(t, 1, roles.Rank("viewer"))
	assert.Equal(t, 2, roles.Rank("developer"))
	assert.Equal(t, 3, roles.Rank("admin"))
	assert.Equal(t, 4, roles.Rank("owner"))
	assert.False(t, roles.Valid("member"), "member is not configured")
	assert.False(t, roles.CanGrant("owner"))
	assert.True(t, roles.CanGrant("admin"))
	assert.Equal(t, "admin, developer or viewer", roles.describeGrantable())
}

func TestRoles_Manages(t *testing.T) {
	roles := NewRoles([]string{"viewer", "developer"}, "developer")
	for _, c := range []struct {
		actor, target string
		manages       bool
	}{
		{"owner", "admin", true},
		{"owner", "owner", false},
		{"admin", "developer", true},
		{"admin", "viewer", true},
		{"admin", "admin", false},
		{"admin", "owner", false},
		{"admin", "member", true}, // no longer configured: ranks lowest, so it can be fixed
		{"developer", "viewer", false},
		{"member", "viewer", false},
		{"", "viewer", false},
	} {
		assert.Equal(t, c.manages, roles.Manages(c.actor, c.target), "%s manages %s", c.actor, c.target)
	}
}
