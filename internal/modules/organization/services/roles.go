package services

import (
	"slices"
	"strings"

	"github.com/bete7512/goauth/pkg/types"
)

// Roles ranks the membership roles of the organization module: the
// application's own member roles, lowest first, then admin, then owner. The
// zero value has the single member role "member".
type Roles struct {
	member      []string
	defaultRole string
}

// NewRoles returns the ranking of the given member roles, lowest first.
// defaultRole is the role of an invitation that names none; empty means the
// lowest member role. The configuration validates both.
func NewRoles(memberRoles []string, defaultRole string) Roles {
	return Roles{member: slices.Clone(memberRoles), defaultRole: defaultRole}
}

// MemberRoles returns the roles below admin, lowest first.
func (r Roles) MemberRoles() []string {
	if len(r.member) == 0 {
		return []string{string(types.OrgRoleMember)}
	}
	return slices.Clone(r.member)
}

// Default returns the role of an invitation that names none.
func (r Roles) Default() string {
	if r.defaultRole != "" {
		return r.defaultRole
	}
	return r.MemberRoles()[0]
}

// Grantable returns the roles an invitation or a role change can give, lowest
// first: the member roles, then admin. Ownership moves only by transfer.
func (r Roles) Grantable() []string {
	return append(r.MemberRoles(), string(types.OrgRoleAdmin))
}

// Rank returns a role's place in the ranking, from 1 for the lowest member
// role up to the owner, or 0 for a role that is not configured.
func (r Roles) Rank(role string) int {
	members := r.MemberRoles()
	switch role {
	case string(types.OrgRoleOwner):
		return len(members) + 2
	case string(types.OrgRoleAdmin):
		return len(members) + 1
	}
	return slices.Index(members, role) + 1
}

// Valid reports whether role is owner, admin or a configured member role.
func (r Roles) Valid(role string) bool {
	return r.Rank(role) > 0
}

// CanGrant reports whether role can be given by an invitation or a role
// change: admin or a member role.
func (r Roles) CanGrant(role string) bool {
	return r.Valid(role) && role != string(types.OrgRoleOwner)
}

// Manages reports whether a member holding actor may invite, change or
// remove someone holding target, or give target to someone: the actor must
// be an admin or the owner and rank above target. A target role that is no
// longer configured ranks lowest, so that its holders can be moved or removed.
func (r Roles) Manages(actor, target string) bool {
	rank := r.Rank(actor)
	return rank >= r.Rank(string(types.OrgRoleAdmin)) && rank > r.Rank(target)
}

// describeGrantable lists the roles that can be given, highest first, for
// an error message: "admin, developer or viewer".
func (r Roles) describeGrantable() string {
	return describe(r.Grantable())
}

// describeAll lists every role, highest first: "owner, admin or member".
func (r Roles) describeAll() string {
	return describe(append(r.Grantable(), string(types.OrgRoleOwner)))
}

// describe lists roles given lowest first, highest first.
func describe(lowestFirst []string) string {
	roles := slices.Clone(lowestFirst)
	slices.Reverse(roles)
	if len(roles) == 1 {
		return roles[0]
	}
	return strings.Join(roles[:len(roles)-1], ", ") + " or " + roles[len(roles)-1]
}
