package services

import (
	"context"
	"errors"

	"github.com/bete7512/goauth/internal/modules/organization/handlers/dto"
	"github.com/bete7512/goauth/pkg/config"
	"github.com/bete7512/goauth/pkg/models"
	"github.com/bete7512/goauth/pkg/types"
)

type MemberService interface {
	ListMembers(ctx context.Context, orgID string, opts models.MemberListOpts) ([]*dto.MemberWithUser, int64, *types.GoAuthError)
	GetMember(ctx context.Context, orgID, userID string) (*dto.MemberWithUser, *types.GoAuthError)
	UpdateRole(ctx context.Context, orgID, targetUserID string, newRole types.OrgRole, actorID string) *types.GoAuthError
	RemoveMember(ctx context.Context, orgID, targetUserID, actorID string) *types.GoAuthError
}

type memberService struct {
	deps       config.ModuleDependencies
	memberRepo models.OrganizationMemberRepository
	orgRepo    models.OrganizationRepository
	userRepo   models.UserRepository
	maxMembers int
	roles      Roles
}

// NewMemberService creates the service behind the member routes. roles ranks
// the membership roles; its zero value has only owner, admin and member.
func NewMemberService(deps config.ModuleDependencies, memberRepo models.OrganizationMemberRepository, orgRepo models.OrganizationRepository, userRepo models.UserRepository, maxMembers int, roles Roles) *memberService {
	return &memberService{deps: deps, memberRepo: memberRepo, orgRepo: orgRepo, userRepo: userRepo, maxMembers: maxMembers, roles: roles}
}

func (s *memberService) ListMembers(ctx context.Context, orgID string, opts models.MemberListOpts) ([]*dto.MemberWithUser, int64, *types.GoAuthError) {
	members, total, err := s.memberRepo.ListByOrg(ctx, orgID, opts)
	if err != nil {
		return nil, 0, types.NewInternalError("failed to list members").Wrap(err)
	}

	result := make([]*dto.MemberWithUser, 0, len(members))
	for _, m := range members {
		mwu := &dto.MemberWithUser{OrganizationMember: *m}
		user, err := s.userRepo.FindByID(ctx, m.UserID)
		if err == nil && user != nil {
			user.PasswordHash = ""
			mwu.User = user
		}
		result = append(result, mwu)
	}

	return result, total, nil
}

func (s *memberService) GetMember(ctx context.Context, orgID, userID string) (*dto.MemberWithUser, *types.GoAuthError) {
	member, err := s.memberRepo.FindByOrgAndUser(ctx, orgID, userID)
	if err != nil {
		if errors.Is(err, models.ErrNotFound) {
			return nil, types.NewOrgMemberNotFoundError()
		}
		return nil, types.NewInternalError("failed to find member").Wrap(err)
	}

	mwu := &dto.MemberWithUser{OrganizationMember: *member}
	user, err := s.userRepo.FindByID(ctx, member.UserID)
	if err == nil && user != nil {
		user.PasswordHash = ""
		mwu.User = user
	}

	return mwu, nil
}

func (s *memberService) UpdateRole(ctx context.Context, orgID, targetUserID string, newRole types.OrgRole, actorID string) *types.GoAuthError {
	role := string(newRole)
	if !s.roles.Valid(role) {
		return types.NewValidationError("invalid role: must be " + s.roles.describeAll())
	}

	// Get org to check ownership
	org, err := s.orgRepo.FindByID(ctx, orgID)
	if err != nil {
		if errors.Is(err, models.ErrNotFound) {
			return types.NewOrgNotFoundError()
		}
		return types.NewInternalError("failed to get organization").Wrap(err)
	}

	// Cannot change owner's role
	if targetUserID == org.OwnerID && newRole != types.OrgRoleOwner {
		return types.NewOrgCannotRemoveOwnerError()
	}
	// Ownership is represented by Organization.OwnerID. Role edits cannot
	// transfer it.
	if actorID == "" || (newRole == types.OrgRoleOwner && targetUserID != org.OwnerID) {
		return types.NewOrgInsufficientRoleError()
	}

	member, err := s.memberRepo.FindByOrgAndUser(ctx, orgID, targetUserID)
	if err != nil {
		if errors.Is(err, models.ErrNotFound) {
			return types.NewOrgMemberNotFoundError()
		}
		return types.NewInternalError("failed to find member").Wrap(err)
	}
	// The owner changes anyone's role. Anyone else must be an admin who
	// ranks above both the member's current role and the new one.
	if actorID != org.OwnerID {
		actor, err := s.memberRepo.FindByOrgAndUser(ctx, orgID, actorID)
		if err != nil || actor == nil || !s.roles.Manages(actor.Role, member.Role) || !s.roles.Manages(actor.Role, role) {
			return types.NewOrgInsufficientRoleError()
		}
	}
	if member.Role == role {
		return nil
	}

	member.Role = role
	if err := s.memberRepo.Update(ctx, member); err != nil {
		return types.NewInternalError("failed to update member role").Wrap(err)
	}

	_ = s.deps.Events.EmitAsync(ctx, types.EventOrgMemberRoleChanged, &types.OrgMemberEventData{
		OrgID: orgID, OrgName: org.Name, UserID: targetUserID, Role: role, ActorID: actorID,
	})

	return nil
}

func (s *memberService) RemoveMember(ctx context.Context, orgID, targetUserID, actorID string) *types.GoAuthError {
	org, err := s.orgRepo.FindByID(ctx, orgID)
	if err != nil {
		if errors.Is(err, models.ErrNotFound) {
			return types.NewOrgNotFoundError()
		}
		return types.NewInternalError("failed to get organization").Wrap(err)
	}

	// Cannot remove owner
	if targetUserID == org.OwnerID {
		return types.NewOrgCannotRemoveOwnerError()
	}

	target, err := s.memberRepo.FindByOrgAndUser(ctx, orgID, targetUserID)
	if err != nil {
		if errors.Is(err, models.ErrNotFound) {
			return types.NewOrgMemberNotFoundError()
		}
		return types.NewInternalError("failed to find member").Wrap(err)
	}
	if actorID == "" {
		return types.NewOrgInsufficientRoleError()
	}
	if actorID != org.OwnerID && actorID != targetUserID {
		actor, err := s.memberRepo.FindByOrgAndUser(ctx, orgID, actorID)
		if err != nil || actor == nil || !s.roles.Manages(actor.Role, target.Role) {
			return types.NewOrgInsufficientRoleError()
		}
	}

	if err := s.memberRepo.DeleteByOrgAndUser(ctx, orgID, targetUserID); err != nil {
		return types.NewInternalError("failed to remove member").Wrap(err)
	}

	_ = s.deps.Events.EmitAsync(ctx, types.EventOrgMemberRemoved, &types.OrgMemberEventData{
		OrgID: orgID, OrgName: org.Name, UserID: targetUserID, ActorID: actorID,
	})

	return nil
}
