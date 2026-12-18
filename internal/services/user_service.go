package services

import (
	"context"
	"errors"
	"fmt"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/datatypes"
)

// UserService enforces account invariants such as unique usernames, password
// policy, role validity, and the last-admin guard.
type UserService struct {
	repo           *repository.UserRepository
	txManager      repository.TxManager
	passwordPolicy PasswordPolicy
}

// PasswordPolicy defines the local password requirements for user accounts.
type PasswordPolicy struct {
	MinLength          int
	RequireUppercase   bool
	RequireLowercase   bool
	RequireNumber      bool
	RequireSpecialChar bool
}

// NewUserService returns a user service backed by repo, txManager and passwordPolicy.
func NewUserService(repo *repository.UserRepository, txManager repository.TxManager, passwordPolicy PasswordPolicy) *UserService {
	return &UserService{
		repo:           repo,
		txManager:      txManager,
		passwordPolicy: passwordPolicy,
	}
}

// Validate checks whether password satisfies the configured policy and returns
// a ValidationError for the password field.
func (p PasswordPolicy) Validate(password string) error {
	if utf8.RuneCountInString(password) < p.MinLength {
		return apperrors.Invalid("password", apperrors.CodeTooShort, fmt.Sprintf("must be at least %d characters", p.MinLength))
	}
	if len(password) > config.MaxPasswordBytes {
		return apperrors.Invalid("password", apperrors.CodeTooLong, fmt.Sprintf("must be at most %d bytes", config.MaxPasswordBytes))
	}

	var hasUpper, hasLower, hasNumber, hasSpecial bool
	for _, r := range password {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasNumber = true
		case unicode.IsPunct(r) || unicode.IsSymbol(r):
			hasSpecial = true
		}
	}

	if message := p.firstUnmetRequirement(hasUpper, hasLower, hasNumber, hasSpecial); message != "" {
		return apperrors.Invalid("password", apperrors.CodeInvalidFormat, message)
	}
	return nil
}

func (p PasswordPolicy) firstUnmetRequirement(hasUpper, hasLower, hasNumber, hasSpecial bool) string {
	switch {
	case p.RequireUppercase && !hasUpper:
		return "must contain an uppercase letter"
	case p.RequireLowercase && !hasLower:
		return "must contain a lowercase letter"
	case p.RequireNumber && !hasNumber:
		return "must contain a number"
	case p.RequireSpecialChar && !hasSpecial:
		return "must contain a special character"
	}
	return ""
}

// CreateUserRequest carries the required fields for a local user account.
type CreateUserRequest struct {
	Username string
	FullName string
	Email    string
	Password string
	Role     string
	VoiceID  *int64
	Metadata *datatypes.JSONMap
}

// UpdateUserRequest carries PATCH-style account fields. Nil fields are left
// unchanged; an empty Email clears the stored email.
type UpdateUserRequest struct {
	Username  *string
	FullName  *string
	Email     *string
	Password  *string
	Role      *string
	Metadata  *datatypes.JSONMap
	Suspended *bool
	// VoiceID links the user to a voice; null unlinks.
	VoiceID utils.Optional[int64]
}

// Create validates the password policy and email availability before storing
// a bcrypt password hash; the insert enforces username uniqueness. Request
// binding validates the role.
func (s *UserService) Create(ctx context.Context, req CreateUserRequest) (*models.User, error) {
	if err := s.passwordPolicy.Validate(req.Password); err != nil {
		return nil, err
	}

	var emailValue *string
	if req.Email != "" {
		taken, err := s.repo.IsEmailTaken(ctx, req.Email, nil)
		if err != nil {
			return nil, apperrors.TranslateRepoError("User", apperrors.OpQuery, err)
		}
		if taken {
			return nil, apperrors.Duplicate("User", "email", req.Email)
		}
		emailValue = &req.Email
	}

	hashedPassword, err := hashPassword(req.Password)
	if err != nil {
		return nil, err
	}

	user, err := s.repo.Create(ctx, repository.CreateUserParams{
		Username:     req.Username,
		FullName:     req.FullName,
		Email:        emailValue,
		PasswordHash: hashedPassword,
		Role:         req.Role,
		VoiceID:      req.VoiceID,
		Metadata:     req.Metadata,
	})
	if err != nil {
		if errors.Is(err, repository.ErrDuplicateKey) {
			return nil, apperrors.DuplicateWithCause("User", "username", req.Username, err)
		}
		if errors.Is(err, repository.ErrForeignKeyViolation) {
			return nil, unknownVoice(*req.VoiceID, err)
		}
		return nil, apperrors.TranslateRepoError("User", apperrors.OpCreate, err)
	}

	return user, nil
}

// applyEmailUpdate validates and applies email update.
// Nil skips the field; an empty string clears it to NULL.
func (s *UserService) applyEmailUpdate(
	ctx context.Context, u *repository.UserUpdate, email *string, excludeID int64,
) error {
	if email == nil {
		return nil
	}
	if *email == "" {
		u.ClearEmail = true
		return nil
	}
	taken, err := s.repo.IsEmailTaken(ctx, *email, &excludeID)
	if err != nil {
		return apperrors.TranslateRepoError("User", apperrors.OpQuery, err)
	}
	if taken {
		return apperrors.Duplicate("User", "email", *email)
	}
	u.Email = email
	return nil
}

// applyPasswordUpdate hashes and applies password update.
func (s *UserService) applyPasswordUpdate(updates *repository.UserUpdate, password *string) error {
	if password == nil {
		return nil
	}
	if err := s.passwordPolicy.Validate(*password); err != nil {
		return err
	}
	hashedPassword, err := hashPassword(*password)
	if err != nil {
		return err
	}
	now := time.Now()
	zero := 0
	updates.PasswordHash = &hashedPassword
	updates.PasswordChangedAt = &now
	updates.FailedLoginAttempts = &zero
	updates.ClearLockedUntil = true
	return nil
}

// applyVoiceUpdate links the user to a voice, or unlinks them for null. The
// foreign key checks that the voice exists.
func applyVoiceUpdate(updates *repository.UserUpdate, voiceID utils.Optional[int64]) error {
	switch {
	case voiceID.IsClearing():
		updates.ClearVoiceID = true
	case voiceID.Set && *voiceID.Value < 1:
		return apperrors.Invalid("voice_id", apperrors.CodeOutOfRange, "must be at least 1")
	case voiceID.Set:
		updates.VoiceID = voiceID.Value
	}
	return nil
}

// hashPassword returns the bcrypt hash stored for password.
func hashPassword(password string) (string, error) {
	hashed, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", apperrors.Database("User", "hash", err)
	}
	return string(hashed), nil
}

// Update applies account changes, including suspension, in one write and
// returns the refreshed user. It rejects demoting or suspending the last
// active admin.
func (s *UserService) Update(ctx context.Context, id int64, req *UpdateUserRequest) (*models.User, error) {
	updates := &repository.UserUpdate{
		Username: req.Username,
		FullName: req.FullName,
		Role:     req.Role,
		Metadata: req.Metadata,
	}

	if err := s.applyEmailUpdate(ctx, updates, req.Email, id); err != nil {
		return nil, err
	}
	if err := s.applyPasswordUpdate(updates, req.Password); err != nil {
		return nil, err
	}

	if err := applyVoiceUpdate(updates, req.VoiceID); err != nil {
		return nil, err
	}

	if req.Suspended != nil {
		if *req.Suspended {
			now := time.Now()
			updates.SuspendedAt = &now
		} else {
			updates.ClearSuspendedAt = true
		}
	}

	err := inTransaction(ctx, s.txManager, "User", apperrors.OpUpdate, func(txCtx context.Context) error {
		if err := s.guardLastAdminUpdate(txCtx, id, req); err != nil {
			return err
		}
		if err := s.repo.Update(txCtx, id, updates); err != nil {
			if req.Username != nil && errors.Is(err, repository.ErrDuplicateKey) {
				return apperrors.DuplicateWithCause("User", "username", *req.Username, err)
			}
			if updates.VoiceID != nil && errors.Is(err, repository.ErrForeignKeyViolation) {
				return unknownVoice(*updates.VoiceID, err)
			}
			return apperrors.TranslateRepoErrorWithID("User", id, apperrors.OpUpdate, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	return s.GetByID(ctx, id)
}

// unknownVoice is the 422 for a voice_id the users foreign key refused.
func unknownVoice(id int64, err error) error {
	return apperrors.InvalidWithCause("voice_id", apperrors.CodeNotFound, fmt.Sprintf("no resource with id %d", id), err)
}

// GetByID retrieves a user by their ID.
func (s *UserService) GetByID(ctx context.Context, id int64) (*models.User, error) {
	user, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return nil, apperrors.TranslateRepoError("User", apperrors.OpQuery, err)
	}

	return user, nil
}

// SoftDelete marks a user as deleted. The session middleware then rejects
// their sessions. It rejects deletion of the last active admin.
func (s *UserService) SoftDelete(ctx context.Context, id int64) error {
	return inTransaction(ctx, s.txManager, "User", apperrors.OpDelete, func(txCtx context.Context) error {
		if err := s.requireOtherActiveAdmin(txCtx, id, "delete"); err != nil {
			return err
		}
		if err := s.repo.Delete(txCtx, id); err != nil {
			return apperrors.TranslateRepoErrorWithID("User", id, apperrors.OpDelete, err)
		}
		return nil
	})
}

// guardLastAdminUpdate rejects demoting or suspending the last active admin.
func (s *UserService) guardLastAdminUpdate(ctx context.Context, id int64, req *UpdateUserRequest) error {
	switch {
	case req.Role != nil && *req.Role != string(models.RoleAdmin):
		return s.requireOtherActiveAdmin(ctx, id, "demote")
	case req.Suspended != nil && *req.Suspended:
		return s.requireOtherActiveAdmin(ctx, id, "suspend")
	}
	return nil
}

// requireOtherActiveAdmin returns 409 user.last_admin when id is the only
// active admin, so action on id would leave none. It must run in the same
// transaction as the write: the lock it takes is what serializes the check.
func (s *UserService) requireOtherActiveAdmin(ctx context.Context, id int64, action string) error {
	adminIDs, err := s.repo.LockActiveAdminIDs(ctx)
	if err != nil {
		return apperrors.TranslateRepoError("User", apperrors.OpQuery, err)
	}
	if len(adminIDs) == 1 && adminIDs[0] == id {
		return apperrors.Conflict("user.last_admin", "Cannot "+action+" the last admin user",
			"Give another user the admin role first")
	}
	return nil
}

// List retrieves a paginated list of users with filtering, sorting, and search support.
func (s *UserService) List(
	ctx context.Context, query *repository.ListQuery,
) (*repository.ListResult[models.User], error) {
	result, err := s.repo.List(ctx, query)
	if err != nil {
		return nil, apperrors.TranslateRepoError("User", apperrors.OpQuery, err)
	}

	return result, nil
}
