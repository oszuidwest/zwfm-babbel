package notify

import (
	"encoding/json"
	"os"
	"time"

	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
)

// maxLogBytes is the size at which the alert log moves to a .1 file, which
// replaces the previous one.
const maxLogBytes = 10 << 20

// logRecord is one line of the alert log.
type logRecord struct {
	Time    time.Time `json:"ts"`
	Type    string    `json:"type"` // "alert" or "resolved"
	Key     string    `json:"key"`
	Summary string    `json:"summary"`
}

// record queues a transition of an alert for the process log and the alert
// log. Callers hold stateMu, so the queue keeps the transition order, and
// call writeLogLater after releasing it.
func (s *Service) record(at time.Time, kind, key, summary string) {
	s.logged = append(s.logged, logRecord{Time: at.UTC(), Type: kind, Key: key, Summary: summary})
	s.logNew.Store(true)
}

// writeLogLater writes the queued transitions in the background, so no
// caller, a request or an e-mail worker, waits on stdout or the disk.
func (s *Service) writeLogLater() {
	if s.logNew.CompareAndSwap(true, false) {
		go s.writeLog()
	}
}

// writeLog writes the queued transitions to the process log and the alert
// log. Each call takes the whole queue under logMu, so batches stay in order
// and a call returns only after every transition queued before it is written.
func (s *Service) writeLog() {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	s.stateMu.Lock()
	records := s.logged
	s.logged = nil
	s.stateMu.Unlock()
	for _, r := range records {
		if r.Type == "alert" {
			logger.Error("Alert", "key", r.Key, "summary", r.Summary)
		} else {
			logger.Info("Alert resolved", "key", r.Key, "summary", r.Summary)
		}
		if s.logPath == "" {
			continue
		}
		line, _ := json.Marshal(r) // Strings and a time only.
		if err := appendLine(s.logPath, append(line, '\n')); err != nil {
			logger.Warn("Alert log not written", "path", s.logPath, "error", err)
		}
	}
}

func appendLine(path string, line []byte) error {
	if info, err := os.Stat(path); err == nil && info.Size()+int64(len(line)) > maxLogBytes {
		if err := os.Rename(path, path+".1"); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640) //nolint:gosec // The path is a code constant.
	if err != nil {
		return err
	}
	_, err = f.Write(line)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}
