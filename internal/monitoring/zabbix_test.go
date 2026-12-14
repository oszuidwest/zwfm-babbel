package monitoring

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/notify"
)

func TestPushSendsOneSnapshot(t *testing.T) {
	alerts := func() []notify.ActiveAlert {
		return []notify.ActiveAlert{{Key: "bulletin:station:2", Summary: "No stories available for station 2"}}
	}
	for _, tc := range []struct {
		name     string
		stations []Station
		err      error
		want     string
	}{
		{
			name:     "stations",
			stations: []Station{{ID: 2, Name: "Radio Two", Eligible: 0, LastBulletinAge: -1}},
			want:     `{"stations":[{"id":2,"name":"Radio Two","eligible":0,"last_bulletin_age":-1}],"alerts":[{"key":"bulletin:station:2","summary":"No stories available for station 2"}]}`,
		},
		{
			name:     "no stations",
			stations: []Station{},
			want:     `{"stations":[],"alerts":[{"key":"bulletin:station:2","summary":"No stories available for station 2"}]}`,
		},
		{
			// A database error must not look like stations without stories.
			name:     "database error",
			stations: []Station{{ID: 2, Name: "Radio Two"}},
			err:      errors.New("database down"),
			want:     `{"alerts":[{"key":"bulletin:station:2","summary":"No stories available for station 2"}]}`,
		},
	} {
		var sent []string
		m := &monitor{
			send:     func(_ context.Context, value string) error { sent = append(sent, value); return nil },
			stations: func(context.Context) ([]Station, error) { return tc.stations, tc.err },
			alerts:   alerts,
		}
		m.push(t.Context())
		if len(sent) != 1 || sent[0] != tc.want {
			t.Errorf("%s: sent %q, want %s", tc.name, sent, tc.want)
		}
	}
}

// The template reads the snapshot by key and field name; a rename on either
// side would silently stop the items.
func TestTemplateReadsTheSnapshot(t *testing.T) {
	template, err := os.ReadFile("../../docs/zabbix/template.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"type: TRAP\n          key: " + StatusKey, "$.stations", "$.alerts", "$.id", "$.name", "$.key", "$.summary",
		".eligible.first()", ".last_bulletin_age.first()",
		// The age trigger's window, weekday and -1 clauses.
		`time()>={$BABBEL_BULLETIN_FROM:"{#STATION_ID}"} and time()<{$BABBEL_BULLETIN_UNTIL:"{#STATION_ID}"}`,
		`dayofweek()<={$BABBEL_BULLETIN_LAST_DAY:"{#STATION_ID}"}`, `[{#STATION_ID}])=-1 or`,
		// Both steps: the filter alone reports 0 for an active key.
		"- $.alerts\n                - type: JSONPATH\n                  parameters:\n                    - '$[?(@.key==\"{#KEY}\")].length()'",
	} {
		if !strings.Contains(string(template), want) {
			t.Errorf("template has no %s", want)
		}
	}
}
