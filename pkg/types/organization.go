package types

// OrgRole represents a user's role within an organization: owner, admin, or
// one of the organization module's member roles (Config.MemberRoles, by
// default only "member").
type OrgRole string

// Built-in organization roles. OrgRoleMember is the member role used when
// the organization module's Config.MemberRoles is not set.
const (
	OrgRoleOwner  OrgRole = "owner"
	OrgRoleAdmin  OrgRole = "admin"
	OrgRoleMember OrgRole = "member"
)

// OrgInfo represents organization membership info returned in login responses.
// This allows the client to display an org switcher without decoding the JWT.
type OrgInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
	Role string `json:"role"`
}

// HasMinimumRole checks if the given role meets or exceeds the required minimum.
// Role hierarchy: owner > admin > member. It knows only the built-in roles:
// with the organization module's Config.MemberRoles set, use it only to
// require admin or owner, or check permissions with the rbac module.
func HasMinimumRole(role string, minRole OrgRole) bool {
	if !IsValidOrgRole(role) || !IsValidOrgRole(string(minRole)) {
		return false
	}
	roleWeight := map[string]int{
		string(OrgRoleOwner):  3,
		string(OrgRoleAdmin):  2,
		string(OrgRoleMember): 1,
	}
	return roleWeight[role] >= roleWeight[string(minRole)]
}

// IsValidOrgRole returns true if the role string is a built-in org role. A
// configured member role other than "member" is not one.
func IsValidOrgRole(role string) bool {
	switch OrgRole(role) {
	case OrgRoleOwner, OrgRoleAdmin, OrgRoleMember:
		return true
	}
	return false
}
