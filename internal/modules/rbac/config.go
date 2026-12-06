package rbac

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/bete7512/goauth/internal/modules/rbac/access"
	"github.com/bete7512/goauth/internal/modules/rbac/services"
	"github.com/bete7512/goauth/pkg/types"
)

// Types shared with callbacks and role definitions.
type (
	// Role is a named set of grants defined in code.
	Role = access.Role
	// ScopeType says where a role applies.
	ScopeType = access.ScopeType
	// Check describes one authorization decision; every callback receives it.
	Check = access.Check
	// Condition is a rule of the application's own attached to one check.
	Condition = access.Condition
	// Decision is what a Decide callback returns: Keep, Allow() or Deny(reason).
	Decision = access.Decision
	// DecideFunc sees every decision and may keep, allow or deny it.
	DecideFunc = access.DecideFunc
)

// Scopes a role can be limited to. The zero value allows both.
const (
	ScopeGlobal = access.ScopeGlobal
	ScopeOrg    = access.ScopeOrg
	ScopeTeam   = access.ScopeTeam
)

// Keep leaves a decision as the roles and conditions reached it.
var Keep = access.Keep

// Allow grants a request whatever the roles said.
func Allow() Decision { return access.Allow() }

// Deny refuses a request. The reason is returned to the caller.
func Deny(reason string) Decision { return access.Deny(reason) }

// Permissions lists, per resource, the actions the application checks. It is
// only needed for Strict mode; without it permissions are declared where
// they are used.
type Permissions map[string][]string

// Default limits. They bound how much one check has to read.
const (
	DefaultMaxRolesPerScope = 100
	DefaultMaxGrantsPerRole = 100
	DefaultMaxRolesPerUser  = 20
)

// Config holds configuration for the rbac module. The zero value works:
// permissions are declared where they are used, and the only roles are the
// built-in ones.
type Config struct {
	// Organizations turns on roles inside organizations. It requires the
	// organization module: a member's membership role (owner, admin, or one
	// of the organization module's MemberRoles, by default member) becomes a
	// built-in role, and custom roles can be created and assigned per
	// organization. When false, every role is application-wide.
	Organizations bool

	// Teams turns on roles inside teams. It requires Organizations and the
	// team module. A role held on a team applies to that team and every team
	// beneath it, and an organization's roles apply in all its teams. A
	// team's leads hold the built-in "lead" role there (every permission of
	// the application's own, like an organization admin) and plain members
	// the "member" role (nothing); define roles with those keys and
	// ScopeTeam to change what they grant. The organization's custom roles
	// can be assigned in its teams.
	Teams bool

	// Roles are roles defined in code. They can be assigned but not changed
	// through the API. A role that applies to organizations and has the key
	// of a membership role ("owner", "admin", or one of the organization
	// module's MemberRoles, by default "member") replaces what that
	// membership role grants; it is held through membership and never
	// assigned. A member role without such a role grants nothing.
	Roles []Role

	// Permissions and Strict give a fixed catalog. With Strict set, a
	// permission that is not listed here panics when a route is wired and is
	// refused when checked from code.
	Permissions Permissions
	Strict      bool

	// Decide, when set, sees every decision after roles and conditions and
	// may keep, allow or deny it. A callback that panics denies.
	Decide DecideFunc

	// OnDeny, when set, writes the response for a refused request instead of
	// the default 403.
	OnDeny func(w http.ResponseWriter, r *http.Request, c Check)

	// MaxRolesPerScope limits the custom roles of one organization, and of
	// the application. Default: 100.
	MaxRolesPerScope int
	// MaxGrantsPerRole limits the grants of one custom role. Default: 100.
	MaxGrantsPerRole int
	// MaxRolesPerUser limits the roles assigned to one user in one scope.
	// Default: 20.
	MaxRolesPerUser int

	// Storage replaces the storage backend's rbac store.
	Storage types.RBACStorage
}

func (c *Config) applyDefaults() {
	if c.MaxRolesPerScope <= 0 {
		c.MaxRolesPerScope = DefaultMaxRolesPerScope
	}
	if c.MaxGrantsPerRole <= 0 {
		c.MaxGrantsPerRole = DefaultMaxGrantsPerRole
	}
	if c.MaxRolesPerUser <= 0 {
		c.MaxRolesPerUser = DefaultMaxRolesPerUser
	}
}

// Grants of the roles that exist without any configuration.
var (
	superAdminGrants = []string{access.Wildcard, access.ReservedNamespace + ".*:*"}
	ownerGrants      = []string{access.Wildcard, access.ReservedNamespace + ".*:*"}
	// An organization admin may do anything with the application's own
	// resources and may see roles, but handing roles out stays with the
	// owner, as making admins does in the organization module.
	adminGrants = []string{access.Wildcard, access.PermRolesRead, access.PermAssignmentsRead}
	// A team lead may do anything with the application's own resources in
	// the team and beneath it; GoAuth's own permissions stay with the
	// organization.
	teamLeadGrants = []string{access.Wildcard}
)

// roleTable builds the roles defined in code, by scope and key, from the
// built-in ones and the configured ones. memberRoles are the organization
// module's membership roles below admin; empty means "member".
func (c *Config) roleTable(memberRoles []string) (map[access.ScopeType]map[string]access.Role, error) {
	table := map[access.ScopeType]map[string]access.Role{
		access.ScopeGlobal: {
			access.RoleSuperAdmin: {
				Key:         access.RoleSuperAdmin,
				Name:        "Super admin",
				Description: "Every user with the super admin flag. Holds every permission everywhere.",
				Scope:       access.ScopeGlobal,
				Grants:      superAdminGrants,
			},
		},
		access.ScopeOrg:  {},
		access.ScopeTeam: {},
	}
	if c.Teams {
		if !c.Organizations {
			return nil, fmt.Errorf("the Teams option needs Organizations")
		}
		table[access.ScopeTeam] = map[string]access.Role{
			access.RoleTeamLead:   {Key: access.RoleTeamLead, Name: "Team lead", Description: "Leads of the team or of a team above it.", Scope: access.ScopeTeam, Grants: teamLeadGrants},
			access.RoleTeamMember: {Key: access.RoleTeamMember, Name: "Team member", Description: "Every other member of the team.", Scope: access.ScopeTeam, Grants: []string{}},
		}
	}
	if c.Organizations {
		table[access.ScopeOrg] = map[string]access.Role{
			access.RoleOwner: {Key: access.RoleOwner, Name: "Owner", Description: "The organization's owner.", Scope: access.ScopeOrg, Grants: ownerGrants},
			access.RoleAdmin: {Key: access.RoleAdmin, Name: "Admin", Description: "Organization members with the admin role.", Scope: access.ScopeOrg, Grants: adminGrants},
		}
		if len(memberRoles) == 0 {
			memberRoles = []string{access.RoleMember}
		}
		for _, key := range memberRoles {
			if key == access.RoleSuperAdmin || key == access.RoleOwner || key == access.RoleAdmin || !services.ValidRoleKey(key) {
				return nil, fmt.Errorf("the organization module's member role %q cannot be a role: the key is reserved or malformed", key)
			}
			// Keys are lowercase ASCII, so the first byte is the first letter.
			name := strings.ToUpper(key[:1]) + key[1:]
			role := access.Role{Key: key, Name: name, Description: "Organization members with the " + key + " role.", Scope: access.ScopeOrg, Grants: []string{}}
			if key == access.RoleMember && len(memberRoles) == 1 {
				role.Name, role.Description = "Member", "Every other organization member."
			}
			table[access.ScopeOrg][key] = role
		}
	}

	seen := map[access.ScopeType]map[string]bool{access.ScopeGlobal: {}, access.ScopeOrg: {}, access.ScopeTeam: {}}
	for _, role := range c.Roles {
		if !services.ValidRoleKey(role.Key) {
			return nil, fmt.Errorf("role key %q must be 1 to 64 lowercase letters, digits, '_' or '-'", role.Key)
		}
		if role.Key == access.RoleSuperAdmin {
			return nil, fmt.Errorf("role key %q is reserved for users with the super admin flag", role.Key)
		}
		grants, err := access.ParseSet(role.Grants)
		if err != nil {
			return nil, fmt.Errorf("role %q: %w", role.Key, err)
		}
		role.Grants = grants.Strings()
		if role.Name == "" {
			role.Name = role.Key
		}

		var scopes []access.ScopeType
		switch role.Scope {
		case access.ScopeAny:
			scopes = []access.ScopeType{access.ScopeGlobal}
			if c.Organizations {
				scopes = append(scopes, access.ScopeOrg)
			}
			if c.Teams {
				scopes = append(scopes, access.ScopeTeam)
			}
		case access.ScopeGlobal:
			scopes = []access.ScopeType{access.ScopeGlobal}
		case access.ScopeOrg:
			if !c.Organizations {
				return nil, fmt.Errorf("role %q is limited to organizations, but Organizations is off", role.Key)
			}
			scopes = []access.ScopeType{access.ScopeOrg}
		case access.ScopeTeam:
			if !c.Teams {
				return nil, fmt.Errorf("role %q is limited to teams, but Teams is off", role.Key)
			}
			scopes = []access.ScopeType{access.ScopeTeam}
		default:
			return nil, fmt.Errorf("role %q has unknown scope %q", role.Key, role.Scope)
		}
		for _, scope := range scopes {
			if seen[scope][role.Key] {
				return nil, fmt.Errorf("role %q is defined more than once for the %s scope", role.Key, scope)
			}
			seen[scope][role.Key] = true
			table[scope][role.Key] = role
		}
	}
	return table, nil
}

// declared returns the permissions listed in Permissions, validated.
func (c *Config) declared() ([]string, error) {
	var permissions []string
	for resource, actions := range c.Permissions {
		for _, action := range actions {
			permission := resource + ":" + action
			if err := validateHostPermission(permission); err != nil {
				return nil, err
			}
			permissions = append(permissions, permission)
		}
	}
	return permissions, nil
}

// validateHostPermission checks a permission declared by the application:
// well formed, and outside GoAuth's own namespace.
func validateHostPermission(permission string) error {
	if err := access.ValidatePermission(permission); err != nil {
		return err
	}
	resource, _, _ := cut(permission)
	if access.IsReserved(resource) {
		return fmt.Errorf("permission %q uses the reserved %q namespace", permission, access.ReservedNamespace)
	}
	return nil
}
