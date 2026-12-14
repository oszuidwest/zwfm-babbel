// Package monitoring pushes Babbel's state to Zabbix: every minute one JSON
// snapshot to one trapper item, from which the template in docs/zabbix
// derives the station and alert items itself.
package monitoring

import (
	"context"
	"encoding/json"
	"time"

	"github.com/oszuidwest/zwfm-babbel/internal/notify"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
)

// StatusKey is the trapper item that receives the snapshot. The key and the
// snapshot's field names are a contract with the template.
const StatusKey = "babbel.status"

const (
	interval     = time.Minute
	queryTimeout = 10 * time.Second
)

// Station is one station's state in the snapshot.
type Station struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Eligible   int    `json:"eligible"`
	QueuedJobs int    `json:"queued_jobs"`
	// LastBulletinAge is in seconds, or -1 when the station has none.
	LastBulletinAge int64 `json:"last_bulletin_age"`
}

type snapshot struct {
	// Stations is left out when the database cannot be read, so Zabbix
	// keeps the station items instead of seeing the stations disappear.
	Stations []Station            `json:"stations,omitzero"`
	Alerts   []notify.ActiveAlert `json:"alerts"`
}

type monitor struct {
	send     func(ctx context.Context, value string) error
	stations func(ctx context.Context) ([]Station, error)
	alerts   func() []notify.ActiveAlert
}

// Start sends a first snapshot right away, in the background, and then one
// every minute. It returns the function that stops the loop and waits for it.
func Start(
	send func(ctx context.Context, value string) error,
	stations func(ctx context.Context) ([]Station, error),
	alerts func() []notify.ActiveAlert,
) (stop func()) {
	m := monitor{send: send, stations: stations, alerts: alerts}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			m.push(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

func (m *monitor) push(ctx context.Context) {
	snap := snapshot{Alerts: m.alerts()}
	queryCtx, cancel := context.WithTimeout(ctx, queryTimeout)
	stations, err := m.stations(queryCtx)
	cancel()
	if ctx.Err() != nil {
		return // Babbel stops.
	}
	if err != nil {
		// The snapshot still goes out: Babbel runs. The station items
		// become unsupported until the database answers again.
		logger.Warn("Zabbix status without stations", "error", err)
	} else {
		snap.Stations = stations
	}
	value, err := json.Marshal(snap)
	if err != nil {
		logger.Warn("Zabbix status not encoded", "error", err)
		return
	}
	if err := m.send(ctx, string(value)); err != nil && ctx.Err() == nil {
		logger.Warn("Zabbix send failed", "error", err)
	}
}
