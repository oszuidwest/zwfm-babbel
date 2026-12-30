package models

import (
	"encoding/json"
	"testing"
	"time"
)

func TestDateKeepsDay(t *testing.T) {
	date := Date(time.Date(2026, 9, 26, 23, 0, 0, 0, time.FixedZone("west", -7*60*60)))
	if data, err := json.Marshal(date); err != nil || string(data) != `"2026-09-26"` {
		t.Errorf("Marshal = %s, %v; want 2026-09-26", data, err)
	}
	if value, err := date.Value(); err != nil || value != "2026-09-26" {
		t.Errorf("Value = %v, %v; want 2026-09-26", value, err)
	}
}
