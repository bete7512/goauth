package organization

import (
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/bete7512/goauth/pkg/types"
)

// Config holds configuration for the organization module.
type Config struct {
	// AutoCreateOrg creates a default org when a user signs up.
	AutoCreateOrg bool

	// DefaultOrgNamePattern is a simple pattern for auto-created org names.
	// Supports {name}, {email}, {username} placeholders.
	// Default: "{name}'s workspace"
	DefaultOrgNamePattern string

	// MaxMembersPerOrg limits members per org. -1 = unlimited (default).
	MaxMembersPerOrg int

	// InvitationExpiry is how long invitation tokens remain valid.
	// Default: 7 days.
	InvitationExpiry time.Duration

	// InvitationCallbackURL is the frontend URL for invitation acceptance.
	// Token appended as query param: {URL}?token=xxx
	// If empty, the accept endpoint returns JSON response.
	InvitationCallbackURL string

	// MemberRoles are the application's own membership roles below admin,
	// lowest first, for example []string{"viewer", "developer"}. A member
	// holds exactly one role: owner, admin or one of these. Default:
	// []string{"member"}.
	//
	// The order is a ranking. Owners and admins invite, change and remove
	// only people ranked below them, and grant only roles below their own.
	// Owner and admin keep their meaning in this module; these roles give no
	// rights here. With the rbac module's Organizations option each one is a
	// built-in organization role, whose grants come from the role with the
	// same key in rbac.Config.Roles.
	//
	// Keys are 1 to 50 lowercase letters, digits, '_' or '-'; "owner" and
	// "admin" are reserved. Changing the list does not change existing
	// memberships: move members off a role before removing it, because a
	// member whose role is not listed cannot select the organization.
	MemberRoles []string

	// DefaultMemberRole is the role of an invitation that names none. It
	// must be one of MemberRoles. Default: the first, lowest, of them.
	DefaultMemberRole string
}

// defaultMemberRole is the only member role when MemberRoles is not set.
const defaultMemberRole = string(types.OrgRoleMember)

var memberRoleKey = regexp.MustCompile(`^[a-z0-9_-]{1,50}$`)

func (c *Config) applyDefaults() {
	if c.DefaultOrgNamePattern == "" {
		c.DefaultOrgNamePattern = "{name}'s workspace"
	}
	if c.MaxMembersPerOrg == 0 {
		c.MaxMembersPerOrg = -1
	}
	if c.InvitationExpiry == 0 {
		c.InvitationExpiry = 7 * 24 * time.Hour
	}
	// Copied, so that the application changing its slice later changes
	// nothing here.
	c.MemberRoles = slices.Clone(c.MemberRoles)
	if len(c.MemberRoles) == 0 {
		c.MemberRoles = []string{defaultMemberRole}
	}
	if c.DefaultMemberRole == "" {
		c.DefaultMemberRole = c.MemberRoles[0]
	}
}

// validate checks the member roles. It runs after applyDefaults.
func (c *Config) validate() error {
	seen := make(map[string]bool, len(c.MemberRoles))
	for _, role := range c.MemberRoles {
		if !memberRoleKey.MatchString(role) {
			return fmt.Errorf("member role %q must be 1 to 50 lowercase letters, digits, '_' or '-'", role)
		}
		if role == string(types.OrgRoleOwner) || role == string(types.OrgRoleAdmin) {
			return fmt.Errorf("member role %q is reserved: owner and admin are built in", role)
		}
		if seen[role] {
			return fmt.Errorf("member role %q is listed more than once", role)
		}
		seen[role] = true
	}
	if !seen[c.DefaultMemberRole] {
		return fmt.Errorf("default member role %q is not one of MemberRoles", c.DefaultMemberRole)
	}
	return nil
}
