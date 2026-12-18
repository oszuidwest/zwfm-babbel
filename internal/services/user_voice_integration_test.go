//go:build integration

package services

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
)

func TestUserService_VoiceLink(t *testing.T) {
	db := testutil.OpenIntegrationDB(t)
	service := NewUserService(repository.NewUserRepository(db), repository.NewTxManager(db), PasswordPolicy{})
	suffix := time.Now().UnixNano()

	voice := models.Voice{Name: fmt.Sprintf("Newsreader %d", suffix)}
	if err := db.Create(&voice).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Delete(&models.Voice{}, voice.ID) })

	user, err := service.Create(t.Context(), CreateUserRequest{
		Username: fmt.Sprintf("reader%d", suffix), FullName: "Reader", Password: "Password1",
		Role: string(models.RoleEditor), VoiceID: &voice.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Unscoped().Delete(&models.User{}, user.ID) })
	if user.VoiceID == nil || *user.VoiceID != voice.ID {
		t.Fatalf("created user voice_id = %v, want %d", user.VoiceID, voice.ID)
	}

	missing := int64(999999999)
	_, err = service.Create(t.Context(), CreateUserRequest{
		Username: fmt.Sprintf("other%d", suffix), FullName: "Other", Password: "Password1",
		Role: string(models.RoleEditor), VoiceID: &missing,
	})
	if validation, ok := errors.AsType[*apperrors.ValidationError](err); !ok || validation.Errors[0].Code != apperrors.CodeNotFound {
		t.Fatalf("Create() with an unknown voice error = %v, want voice_id not_found", err)
	}
	_, err = service.Update(t.Context(), user.ID, &UpdateUserRequest{VoiceID: utils.Optional[int64]{Set: true, Value: &missing}})
	if validation, ok := errors.AsType[*apperrors.ValidationError](err); !ok || validation.Errors[0].Code != apperrors.CodeNotFound {
		t.Fatalf("Update() with an unknown voice error = %v, want voice_id not_found", err)
	}

	updated, err := service.Update(t.Context(), user.ID, &UpdateUserRequest{VoiceID: utils.Optional[int64]{Set: true}})
	if err != nil {
		t.Fatal(err)
	}
	if updated.VoiceID != nil {
		t.Fatalf("voice_id after clearing = %d, want null", *updated.VoiceID)
	}

	if _, err := service.Update(t.Context(), user.ID, &UpdateUserRequest{VoiceID: utils.Optional[int64]{Set: true, Value: &voice.ID}}); err != nil {
		t.Fatal(err)
	}
	// Deleting the voice unlinks the user rather than being refused.
	if err := db.Delete(&models.Voice{}, voice.ID).Error; err != nil {
		t.Fatalf("deleting a voice linked to a user: %v", err)
	}
	reread, err := service.GetByID(t.Context(), user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reread.VoiceID != nil {
		t.Fatalf("voice_id after the voice was deleted = %d, want null", *reread.VoiceID)
	}
}
