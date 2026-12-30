package services

import (
	"testing"
	"time"
)

// Daylight saving time starts at midnight in Santiago, so 2026-09-06 starts at
// 01:00 there.
func TestParseStoryDateWithoutLocalMidnight(t *testing.T) {
	santiago, err := time.LoadLocation("America/Santiago")
	if err != nil {
		t.Fatal(err)
	}
	local := time.Local
	time.Local = santiago
	t.Cleanup(func() { time.Local = local })

	date, err := parseStoryDate("start_date", "2026-09-06")
	if day := date.Format(time.DateOnly); err != nil || day != "2026-09-06" {
		t.Fatalf("parseStoryDate() = %s, %v; want 2026-09-06", day, err)
	}
}
