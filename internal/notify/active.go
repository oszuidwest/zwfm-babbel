package notify

import (
	"slices"
	"strings"
)

// ActiveAlert is a condition that met its policy and has not recovered.
// Details stay out: they can hold error text that belongs in the e-mail only.
type ActiveAlert struct {
	Key     string `json:"key"`
	Summary string `json:"summary"`
}

// ActiveAlerts returns the active conditions sorted by key. The state lives
// in memory, so a restart clears it.
func (s *Service) ActiveAlerts() []ActiveAlert {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	alerts := make([]ActiveAlert, 0, len(s.states))
	for key, state := range s.states {
		// A recovery waiting on the in-flight alert e-mail already ended it.
		if state.summary != "" && state.queuedResolve == nil {
			alerts = append(alerts, ActiveAlert{Key: key, Summary: state.summary})
		}
	}
	slices.SortFunc(alerts, func(a, b ActiveAlert) int { return strings.Compare(a.Key, b.Key) })
	return alerts
}
