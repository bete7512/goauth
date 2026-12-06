package services

import (
	"context"
	"errors"
	"github.com/bete7512/goauth/internal/operation"
	"github.com/bete7512/goauth/internal/security"
	"time"

	"github.com/bete7512/goauth/internal/modules/organization/handlers/dto"
	"github.com/bete7512/goauth/pkg/config"
	"github.com/bete7512/goauth/pkg/models"
	"github.com/bete7512/goauth/pkg/types"
	"github.com/google/uuid"
)

// OrgAcceptResult holds the outcome of accepting an org invitation.
type OrgAcceptResult struct {
	User      *models.User
	Member    *models.OrganizationMember
	IsNewUser bool
}

type InvitationService interface {
	Invite(ctx context.Context, orgID string, req *dto.InviteRequest, inviterID string) (*models.OrgInvitation, *types.GoAuthError)
	ListInvitations(ctx context.Context, orgID string, opts models.OrgInvitationListOpts) ([]*models.OrgInvitation, int64, *types.GoAuthError)
	CancelInvitation(ctx context.Context, orgID, invID string) *types.GoAuthError
	AcceptInvitation(ctx context.Context, token, name, password string) (*OrgAcceptResult, *types.GoAuthError)
	DeclineInvitation(ctx context.Context, token string) *types.GoAuthError
	ListPendingByEmail(ctx context.Context, email string) ([]*models.OrgInvitation, *types.GoAuthError)
}

type invitationService struct {
	inTransaction    bool
	deps             config.ModuleDependencies
	invitationRepo   models.OrgInvitationRepository
	memberRepo       models.OrganizationMemberRepository
	orgRepo          models.OrganizationRepository
	userRepo         models.UserRepository
	invitationExpiry time.Duration
	callbackURL      string
	maxMembersPerOrg int
	roles            Roles
}

func NewInvitationService(
	deps config.ModuleDependencies,
	invitationRepo models.OrgInvitationRepository,
	memberRepo models.OrganizationMemberRepository,
	orgRepo models.OrganizationRepository,
	userRepo models.UserRepository,
	invitationExpiry time.Duration,
	callbackURL string,
	maxMembersPerOrg int,
	roles Roles,
) *invitationService {
	return &invitationService{
		deps:             deps,
		invitationRepo:   invitationRepo,
		memberRepo:       memberRepo,
		orgRepo:          orgRepo,
		userRepo:         userRepo,
		invitationExpiry: invitationExpiry,
		callbackURL:      callbackURL,
		maxMembersPerOrg: maxMembersPerOrg,
		roles:            roles,
	}
}

func (s *invitationService) Invite(ctx context.Context, orgID string, req *dto.InviteRequest, inviterID string) (*models.OrgInvitation, *types.GoAuthError) {
	return s.invite(ctx, orgID, req, inviterID, true)
}

// invite sends an invitation. checkRank requires the inviter to be the
// owner, or an admin inviting at a role below admin; the administrators'
// service skips it because a super admin may invite anyone to any
// organization.
func (s *invitationService) invite(ctx context.Context, orgID string, req *dto.InviteRequest, inviterID string, checkRank bool) (*models.OrgInvitation, *types.GoAuthError) {
	role := req.Role
	if role == "" {
		role = s.roles.Default()
	}
	if !s.roles.CanGrant(role) {
		return nil, types.NewValidationError("invalid role: invitations can grant " + s.roles.describeGrantable())
	}

	// Check if invitee is already a member (by email lookup)
	// Non-critical lookup: error means user doesn't exist yet, which is fine
	user, _ := s.userRepo.FindByEmail(ctx, req.Email)
	if user != nil {
		// Non-critical lookup: error means no membership, which is expected for new invites
		existingMember, _ := s.memberRepo.FindByOrgAndUser(ctx, orgID, user.ID)
		if existingMember != nil {
			return nil, types.NewOrgMemberExistsError()
		}
	}

	// Check for duplicate pending invitation
	// Non-critical lookup: error means no existing invitation, which is the expected case
	existingInv, _ := s.invitationRepo.FindByOrgAndEmail(ctx, orgID, req.Email)
	if existingInv != nil {
		return nil, types.NewInvitationExistsError()
	}

	// Check member limit
	if s.maxMembersPerOrg > 0 {
		count, err := s.memberRepo.CountByOrg(ctx, orgID)
		if err != nil {
			return nil, types.NewInternalError("failed to count members").Wrap(err)
		}
		if count >= int64(s.maxMembersPerOrg) {
			return nil, types.NewOrgMaxMembersError()
		}
	}

	// Generate token
	token, tokenErr := s.deps.SecurityManager.GenerateRandomToken(32)
	if tokenErr != nil {
		return nil, types.NewInternalError("failed to generate invitation token").Wrap(tokenErr)
	}

	org, err := s.orgRepo.FindByID(ctx, orgID)
	if err != nil {
		if errors.Is(err, models.ErrNotFound) {
			return nil, types.NewOrgNotFoundError()
		}
		return nil, types.NewInternalError("failed to get organization").Wrap(err)
	}
	principal, authenticated := types.PrincipalFromContext(ctx)
	if !authenticated || principal.UserID != inviterID {
		return nil, types.NewOrgInsufficientRoleError()
	}
	if checkRank && inviterID != org.OwnerID {
		actor, err := s.memberRepo.FindByOrgAndUser(ctx, orgID, inviterID)
		if err != nil || actor == nil || !s.roles.Manages(actor.Role, role) {
			return nil, types.NewOrgInsufficientRoleError()
		}
	}

	// Get inviter name (non-critical lookup: inviter name is optional display info)
	inviter, _ := s.userRepo.FindByID(ctx, inviterID)
	inviterName := ""
	if inviter != nil {
		inviterName = inviter.Name
	}

	invitation := &models.OrgInvitation{
		ID:        uuid.Must(uuid.NewV7()).String(),
		OrgID:     orgID,
		Email:     req.Email,
		Role:      role,
		InviterID: inviterID,
		Token:     security.TokenDigest(token),
		Status:    models.InvitationStatusPending,
		ExpiresAt: time.Now().Add(s.invitationExpiry),
		CreatedAt: time.Now(),
	}

	if err := s.invitationRepo.Create(ctx, invitation); err != nil {
		return nil, types.NewInternalError("failed to create invitation").Wrap(err)
	}

	// Build invite link — only when CallbackURL is configured (points to frontend)
	inviteLink := ""
	if s.callbackURL != "" {
		inviteLink = s.callbackURL + "?token=" + token
	}

	_ = s.deps.Events.EmitAsync(ctx, types.EventOrgInvitationSent, &types.OrgInvitationEventData{
		OrgID:       orgID,
		OrgName:     org.Name,
		Email:       req.Email,
		Role:        role,
		InviterID:   inviterID,
		InviterName: inviterName,
		InviteLink:  inviteLink,
		ExpiresAt:   invitation.ExpiresAt,
	})

	return invitation, nil
}

func (s *invitationService) ListInvitations(ctx context.Context, orgID string, opts models.OrgInvitationListOpts) ([]*models.OrgInvitation, int64, *types.GoAuthError) {
	invitations, total, err := s.invitationRepo.ListByOrg(ctx, orgID, opts)
	if err != nil {
		return nil, 0, types.NewInternalError("failed to list invitations").Wrap(err)
	}
	return invitations, total, nil
}

func (s *invitationService) CancelInvitation(ctx context.Context, orgID, invID string) *types.GoAuthError {
	inv, err := s.invitationRepo.FindByID(ctx, invID)
	if err != nil {
		if errors.Is(err, models.ErrNotFound) {
			return types.NewInvitationNotFoundError()
		}
		return types.NewInternalError("failed to find invitation").Wrap(err)
	}
	if inv.OrgID != orgID {
		return types.NewInvitationNotFoundError()
	}
	if err := s.invitationRepo.Delete(ctx, invID); err != nil {
		return types.NewInternalError("failed to cancel invitation").Wrap(err)
	}
	return nil
}

func (s *invitationService) AcceptInvitation(ctx context.Context, token, name, password string) (*OrgAcceptResult, *types.GoAuthError) {
	if !s.inTransaction && s.deps.Storage != nil {
		return operation.Run(ctx, s.deps, func(deps config.ModuleDependencies) (*OrgAcceptResult, *types.GoAuthError) {
			copy := *s
			copy.deps = deps
			copy.inTransaction = true
			copy.invitationRepo = deps.Storage.Organization().Invitations()
			copy.memberRepo = deps.Storage.Organization().Members()
			copy.orgRepo = deps.Storage.Organization().Organizations()
			copy.userRepo = deps.Storage.Core().Users()
			return copy.AcceptInvitation(ctx, token, name, password)
		})
	}

	inv, err := security.FindByTokenDigest(ctx, token, s.invitationRepo.FindByToken)
	if err != nil {
		if errors.Is(err, models.ErrNotFound) {
			return nil, types.NewInvitationNotFoundError()
		}
		return nil, types.NewInternalError("failed to find invitation").Wrap(err)
	}
	if inv.Status != models.InvitationStatusPending {
		return nil, types.NewInvitationNotFoundError()
	}
	if time.Now().After(inv.ExpiresAt) {
		return nil, types.NewInvitationExpiredError()
	}
	// An invitation whose role is no longer configured is refused rather
	// than turned into a membership no role describes.
	if !s.roles.CanGrant(inv.Role) {
		return nil, types.NewOrgInsufficientRoleError()
	}

	// Find or create user
	var user *models.User
	isNewUser := false
	user, _ = s.userRepo.FindByEmail(ctx, inv.Email)

	if user == nil {
		if name == "" || password == "" {
			return nil, types.NewValidationError("name and password are required for new users")
		}
		hashedPassword, hashErr := s.deps.SecurityManager.HashPassword(password)
		if hashErr != nil {
			return nil, types.NewInternalError("failed to hash password").Wrap(hashErr)
		}
		user = &models.User{
			ID:            uuid.Must(uuid.NewV7()).String(),
			Email:         inv.Email,
			Name:          name,
			PasswordHash:  hashedPassword,
			Active:        true,
			EmailVerified: true,
			CreatedAt:     time.Now(),
		}
		if err := s.userRepo.Create(ctx, user); err != nil {
			return nil, types.NewInternalError("failed to create user").Wrap(err)
		}
		isNewUser = true
	}

	// Check not already a member
	existing, _ := s.memberRepo.FindByOrgAndUser(ctx, inv.OrgID, user.ID)
	if existing != nil {
		return nil, types.NewOrgMemberExistsError()
	}

	now := time.Now()
	member := &models.OrganizationMember{
		ID:       uuid.Must(uuid.NewV7()).String(),
		OrgID:    inv.OrgID,
		UserID:   user.ID,
		Role:     inv.Role,
		JoinedAt: now,
	}

	if err := s.memberRepo.Create(ctx, member); err != nil {
		return nil, types.NewInternalError("failed to create membership").Wrap(err)
	}

	inv.Status = models.InvitationStatusAccepted
	inv.AcceptedAt = &now
	if err := s.invitationRepo.Update(ctx, inv); err != nil {
		return nil, types.NewInternalError("failed to update invitation status").Wrap(err)
	}

	org, _ := s.orgRepo.FindByID(ctx, inv.OrgID)
	orgName := ""
	if org != nil {
		orgName = org.Name
	}

	_ = s.deps.Events.EmitAsync(ctx, types.EventOrgInvitationAccepted, &types.OrgMemberEventData{
		OrgID: inv.OrgID, OrgName: orgName, UserID: user.ID, Email: inv.Email, Role: inv.Role,
	})
	_ = s.deps.Events.EmitAsync(ctx, types.EventOrgMemberAdded, &types.OrgMemberEventData{
		OrgID: inv.OrgID, OrgName: orgName, UserID: user.ID, Email: inv.Email, Role: inv.Role,
	})

	return &OrgAcceptResult{User: user, Member: member, IsNewUser: isNewUser}, nil
}

func (s *invitationService) DeclineInvitation(ctx context.Context, token string) *types.GoAuthError {
	inv, err := security.FindByTokenDigest(ctx, token, s.invitationRepo.FindByToken)
	if err != nil {
		if errors.Is(err, models.ErrNotFound) {
			return types.NewInvitationNotFoundError()
		}
		return types.NewInternalError("failed to find invitation").Wrap(err)
	}
	if inv.Status != models.InvitationStatusPending {
		return types.NewInvitationNotFoundError()
	}

	inv.Status = models.InvitationStatusDeclined
	// Write operation, handle the error
	if err := s.invitationRepo.Update(ctx, inv); err != nil {
		return types.NewInternalError("failed to update invitation status").Wrap(err)
	}

	_ = s.deps.Events.EmitAsync(ctx, types.EventOrgInvitationDeclined, &types.OrgInvitationEventData{
		OrgID: inv.OrgID, Email: inv.Email,
	})

	return nil
}

func (s *invitationService) ListPendingByEmail(ctx context.Context, email string) ([]*models.OrgInvitation, *types.GoAuthError) {
	invitations, err := s.invitationRepo.ListPendingByEmail(ctx, email)
	if err != nil {
		return nil, types.NewInternalError("failed to list invitations").Wrap(err)
	}
	return invitations, nil
}
