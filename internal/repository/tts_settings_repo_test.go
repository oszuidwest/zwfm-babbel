package repository

import (
	"errors"
	"testing"
)

func TestTTSSettingsUpdate_BuildUpdateMapPreservesZeroValues(t *testing.T) {
	zero := 0.0
	empty := ""

	updateMap := BuildUpdateMap(&TTSSettingsUpdate{
		Stability:      &zero,
		TTSStylePrefix: &empty,
		ClearSeed:      true,
	})

	expected := map[string]any{
		"stability":        0.0,
		"tts_style_prefix": "",
		"seed":             nil,
	}

	if len(updateMap) != len(expected) {
		t.Fatalf("update map len = %d, want %d: %#v", len(updateMap), len(expected), updateMap)
	}
	for key, want := range expected {
		if got, ok := updateMap[key]; !ok || got != want {
			t.Errorf("updateMap[%q] = %#v, %t; want %#v, true", key, got, ok, want)
		}
	}
}

func TestParseDBError_SQLiteSchemaUnavailable(t *testing.T) {
	if got := ParseDBError(errors.New("no such table: tts_settings")); !errors.Is(got, ErrSchemaUnavailable) {
		t.Fatalf("ParseDBError() = %v, want ErrSchemaUnavailable", got)
	}
}

func TestParseDBError_DoesNotTreatColumnMissingAsSchemaUnavailable(t *testing.T) {
	err := errors.New("Error 1054 (42S22): Unknown column 'tts_style_prefix' doesn't exist")

	got := ParseDBError(err)
	if errors.Is(got, ErrSchemaUnavailable) {
		t.Fatalf("ParseDBError() = %v, should not be ErrSchemaUnavailable", got)
	}
	if got.Error() != err.Error() {
		t.Fatalf("ParseDBError() = %v, want original error message %q", got, err.Error())
	}
}
