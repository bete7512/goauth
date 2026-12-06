---
id: organization
title: Organization
seoTitle: "Multi-tenant organizations in Go (B2B SaaS)"
description: "Multi-tenant organizations for Go SaaS apps with GoAuth: workspaces, owner and admin plus your own member roles, invitations, org switching and org JWTs."
keywords: ["golang multi tenant", "go organizations", "b2b saas auth go", "workspace management go", "multi tenancy golang"]
sidebar_label: Organization
sidebar_position: 12
---

# Organization Module

> **Experimental.** This module works and is tested, but its API and schema may change before 1.0.

The Organization module adds multi-tenant organization support to your Go application, the usual shape of a B2B SaaS. It provides a complete workspace/team management system with role-based access control, invitation workflows, and organization-scoped middleware. Users can create organizations, invite members, assign roles, and switch between organizations. Explicitly selecting an organization adds its context to the authentication grant.

## Capabilities

- **Multi-Organization Membership** — Users can belong to multiple organizations simultaneously. Each membership has an independent role.
- **Role Hierarchy** — Each member holds one role: `owner` (full control, can delete org), `admin` (manage members and invitations), or one of the application's own member roles below admin (by default only `member`; for example `viewer` and `developer`, see [Member roles](#member-roles)). Membership is checked by middleware and privileged changes by services. Unrecognized role strings receive no privileges.
- **Invitation Flow** — Invite users by email with a role assignment. Invitations have configurable expiry (default: 7 days), support accept/decline actions, and can be cancelled by org admins. Optional frontend callback URL for invitation acceptance.
- **Organization Switching** — Users switch their active organization via `POST /org/switch`. The active org is embedded in JWT claims, and GoAuth rechecks current organization and membership state when validating credentials. Scope application queries using a verified principal.
- **Org-Scoped JWT Claims** — The auth interceptor (priority 50) adds `active_org_id` and `org_role` only when an organization was selected. There is no automatic first-organization selection or `org_memberships` claim.
- **Auto-Create on Signup** — When `AutoCreateOrg: true`, a default organization is automatically created for every new user. The org name supports placeholders: `{name}`, `{email}`, `{username}`.
- **Organization Context Middleware** — The `org.auth` middleware (priority 45) extracts `{orgId}` from the URL, verifies the user is a member, and injects the org context for handlers.
- **Member Management** — List, view, update roles, and remove members. Owners and admins can manage the membership roster.
- **Organization CRUD** — Create, read, update, and delete organizations. Includes slug generation for URL-safe identifiers and optional metadata (JSON) and logo URL fields.
- **Configurable Member Limits** — Set `MaxMembersPerOrg` to enforce organization size limits. Use `-1` for unlimited (default).

## Registration

```go
import (
    "time"

    "github.com/bete7512/goauth/pkg/modules/organization"
)

if err := a.Use(organization.New(&organization.Config{
    AutoCreateOrg:         true,
    DefaultOrgNamePattern: "{name}'s workspace",
    MaxMembersPerOrg:      50,
    InvitationExpiry:      7 * 24 * time.Hour,
    InvitationCallbackURL: "http://localhost:3000/invite",
})); err != nil {
    return err
}

// Or with defaults (no auto-create, unlimited members, 7-day invitations)
if err := a.Use(organization.New(nil)); err != nil {
    return err
}
```

## Configuration

```go
// organization.Config is a type alias for the internal config.
type Config struct {
    // Create a default org when a user signs up (default: false)
    AutoCreateOrg bool

    // Pattern for auto-created org names.
    // Supports {name}, {email}, {username} placeholders.
    // Default: "{name}'s workspace"
    DefaultOrgNamePattern string

    // Maximum members per organization. -1 = unlimited (default).
    MaxMembersPerOrg int

    // How long invitation tokens remain valid (default: 7 days)
    InvitationExpiry time.Duration

    // Frontend URL for invitation acceptance.
    // Token appended as query param: {URL}?token=xxx
    // If empty, the accept endpoint returns JSON response.
    InvitationCallbackURL string

    // The application's own membership roles below admin, lowest first.
    // Default: []string{"member"}. See "Member roles".
    MemberRoles []string

    // The role of an invitation that names none. One of MemberRoles.
    // Default: the first, lowest, of them.
    DefaultMemberRole string
}
```

`Init` refuses a member role that is not 1 to 50 lowercase letters, digits, `_` or `-`, the reserved keys `owner` and `admin`, a role listed twice, and a `DefaultMemberRole` that is not listed.

## Endpoints

### User-level routes (no org context)

These routes require authentication (`core.auth` middleware) but do not require an organization context.

| Method | Path                         | Route Name                 | Description                      |
|--------|------------------------------|----------------------------|----------------------------------|
| POST   | `/org`                       | `org.create`               | Create a new organization        |
| GET    | `/org/my`                    | `org.my`                   | List organizations for current user |
| POST   | `/org/switch`                | `org.switch`               | Switch active organization       |
| GET    | `/org/my/invitations`        | `org.my.invitations`       | List pending invitations for current user |

### Public routes (no auth required)

The accept and decline endpoints are public. The invitation token proves acceptance. New users provide name + password to create an account during acceptance. Shared authentication completion then applies current eligibility and 2FA policy; a response may contain `challenges` instead of credentials.

| Method | Path                         | Route Name                 | Description                      |
|--------|------------------------------|----------------------------|----------------------------------|
| POST   | `/org/invitations/accept`    | `org.invitations.accept`   | Accept an invitation (creates user if needed) |
| POST   | `/org/invitations/decline`   | `org.invitations.decline`  | Decline an invitation            |

### Organization-scoped routes

These routes require both authentication and the `org.auth` middleware, which validates organization membership and injects the org context.

| Method | Path                                  | Route Name                 | Description                      |
|--------|---------------------------------------|----------------------------|----------------------------------|
| GET    | `/org/{orgId}`                        | `org.get`                  | Get organization details         |
| PUT    | `/org/{orgId}`                        | `org.update`               | Update organization              |
| DELETE | `/org/{orgId}`                        | `org.delete`               | Delete organization              |
| GET    | `/org/{orgId}/members`                | `org.members.list`         | List organization members        |
| GET    | `/org/{orgId}/members/{userId}`       | `org.members.get`          | Get a specific member            |
| PUT    | `/org/{orgId}/members/{userId}`       | `org.members.update`       | Update member role               |
| DELETE | `/org/{orgId}/members/{userId}`       | `org.members.remove`       | Remove a member                  |
| POST   | `/org/{orgId}/invite`                 | `org.invite`               | Send an invitation               |
| GET    | `/org/{orgId}/invitations`            | `org.invitations.list`     | List invitations for the org     |
| DELETE | `/org/{orgId}/invitations/{invId}`    | `org.invitations.cancel`   | Cancel a pending invitation      |

## Roles

| Role     | Description                                                |
|----------|------------------------------------------------------------|
| `owner`  | Full control. Created automatically when a user creates an org. Can delete the org and manage all members. |
| `admin`  | Can manage members ranked below admin, and invitations. Cannot delete the org. |
| `member` | The default member role: basic access, can view org details and member list. Replaced by `MemberRoles` when set. |

### Member roles

`MemberRoles` lets the application define its own roles below admin, the way GitHub ranks Read, Triage and Write below Admin. Each member holds exactly one role, stored on the membership row, so narrowing someone from `developer` to `viewer` is one change of that row:

```go
a.Use(organization.New(&organization.Config{
    MemberRoles:       []string{"viewer", "developer"}, // lowest first
    DefaultMemberRole: "developer",                     // for invitations that name no role
}))
```

The ranking is `viewer` < `developer` < `admin` < `owner`, and these rules apply everywhere a role changes:

| Action | Owner | Admin |
|--------|-------|-------|
| Invite at a role | `admin` or any member role | a member role |
| Change a member's role | anyone but the owner, to `admin` or any member role | a member ranked below admin, to a member role |
| Remove a member | anyone but the owner | a member ranked below admin, or themselves |

A member role gives no rights in this module: only owners and admins manage the organization. What a member role allows in the application comes from the [rbac module](./rbac.md): with `Organizations: true`, every member role is a built-in organization role, held through membership and never assigned, whose grants come from the rbac role with the same key:

```go
a.Use(rbac.New(&rbac.Config{Organizations: true, Roles: []rbac.Role{
    {Key: "viewer", Scope: rbac.ScopeOrg, Grants: []string{"*:read"}},
    {Key: "developer", Scope: rbac.ScopeOrg, Grants: []string{"*:read", "delivery:replay"}},
}}))
```

A member role without such an rbac role grants nothing. Roles that can be held side by side, such as `billing`, belong in rbac as assigned roles, not in `MemberRoles`.

**Changing the list.** Existing memberships and pending invitations are not rewritten. Before removing or renaming a role, move its members to another role (for example with an `UPDATE organization_members SET role = ...`). Until then a member whose role is not listed holds no rights, cannot select the organization (switching to it fails, and so does refreshing credentials that select it), and can only be moved or removed; an invitation naming such a role cannot be accepted. `types.HasMinimumRole` and `types.IsValidOrgRole` know only the built-in roles: use them to require admin or owner, and rbac permissions for anything finer.

## Models

### Organization

| Field      | Type       | Description                              |
|------------|------------|------------------------------------------|
| `ID`       | `string`   | UUID primary key                         |
| `Name`     | `string`   | Organization name                        |
| `Slug`     | `string`   | URL-safe unique identifier               |
| `OwnerID`  | `string`   | UUID of the user who owns the org        |
| `LogoURL`  | `string`   | Optional logo URL                        |
| `Metadata` | `string`   | Optional JSON metadata                   |
| `Active`   | `bool`     | Whether the org is active (default: true)|
| `CreatedAt`| `time.Time`| Creation timestamp                       |
| `UpdatedAt`| `*time.Time`| Last update timestamp                   |

### OrganizationMember

| Field      | Type       | Description                              |
|------------|------------|------------------------------------------|
| `ID`       | `string`   | UUID primary key                         |
| `OrgID`    | `string`   | Organization UUID                        |
| `UserID`   | `string`   | User UUID                                |
| `Role`     | `string`   | `owner`, `admin`, or a member role (default `member`) |
| `JoinedAt` | `time.Time`| When the user joined                     |
| `UpdatedAt`| `*time.Time`| Last update timestamp                   |

### OrgInvitation

Table: `org_invitations`

| Field       | Type        | Description                              |
|-------------|-------------|------------------------------------------|
| `ID`        | `string`    | UUID primary key                         |
| `OrgID`     | `string`    | Organization UUID                        |
| `Email`     | `string`    | Invitee email address                    |
| `Role`      | `string`    | Role assigned on acceptance              |
| `InviterID` | `string`    | UUID of the user who sent the invitation |
| `Token`     | `string`    | Unique invitation token (not exposed in JSON) |
| `Status`    | `string`    | `pending`, `accepted`, `declined`, or `expired` |
| `ExpiresAt` | `time.Time` | When the invitation expires              |
| `CreatedAt` | `time.Time` | Creation timestamp                       |
| `AcceptedAt`| `*time.Time`| When the invitation was accepted         |

## Middleware

The module registers an `org.auth` middleware (priority 45, below auth at 50). This middleware is not global -- it is applied per-route via the route's `Middlewares` field on all organization-scoped routes.

The middleware:
1. Extracts `{orgId}` from the URL path
2. Verifies the authenticated user is a member of that organization
3. Injects the organization context for handlers to use

## Auth Interceptor

The organization module registers an auth interceptor (priority 50) that enriches JWT claims on login with:

- `active_org_id` — the explicitly selected organization
- `org_role` — the user’s current role in that active organization, which may be one of the configured member roles

The interceptor validates that the organization is active, the user is still a member, and the member's role is configured. Switching requires an authenticated principal, preserves the original authentication time and verified methods, and runs shared completion before issuing replacement access and refresh credentials. The current switch handler requires a completed result; it does not return a new challenge continuation.

## Events

| Event                      | Fired When                          |
|----------------------------|-------------------------------------|
| `org.created`              | Organization is created             |
| `org.updated`              | Organization is updated             |
| `org.deleted`              | Organization is deleted             |
| `org.member.added`         | A member is added to an org         |
| `org.member.removed`       | A member is removed from an org     |
| `org.member.role.changed`  | A member's role is changed          |
| `org.invitation.sent`      | An invitation is sent               |
| `org.invitation.accepted`  | An invitation is accepted           |
| `org.invitation.declined`  | An invitation is declined           |
| `org.switched`             | A user switches active organization |

## Hooks

When `AutoCreateOrg` is `true`, the module subscribes to `EventAfterSignup` and creates an organization asynchronously using `DefaultOrgNamePattern`. Do not assume the organization exists by the time the signup response arrives.

## Extensibility

### Custom Storage

Supply organization storage through `Config.Storage.Organization()`. The constructor has no custom-storage argument. Invitation acceptance needs a shared transaction across user and organization repositories; see [Storage](../storage.md).

### Event Hooks

Subscribe to organization events for custom logic (e.g., provisioning resources when an org is created, notifying members when roles change):

```go
a.On(types.EventOrgCreated, func(ctx context.Context, e *types.Event) error {
    // Provision workspace resources, create default channels, etc.
    return nil
})

a.On(types.EventOrgMemberAdded, func(ctx context.Context, e *types.Event) error {
    // Send welcome message, grant access to shared resources, etc.
    return nil
})
```

## Dependencies

- **Core module** (auto-registered)
