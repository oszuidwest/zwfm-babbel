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

// record writes a transition of an alert to the process log and queues it
// for the alert log. Callers hold stateMu, so the lines keep the transition
// order, and call writeLog after releasing it.
func (s *Service) record(at time.Time, kind, key, summary string) {
	if kind == "alert" {
		logger.Error("Alert", "key", key, "summary", summary)
	} else {
		logger.Info("Alert resolved", "key", key, "summary", summary)
	}
	if s.logPath == "" {
		return
	}
	line, _ := json.Marshal(logRecord{Time: at.UTC(), Type: kind, Key: key, Summary: summary}) // Strings only.
	s.logged = append(s.logged, append(line, '\n'))
	s.logNew.Store(true)
}

// writeLogLater writes the queued lines in the background, so no caller, a
// request or an e-mail worker, waits on the disk.
func (s *Service) writeLogLater() {
	if s.logNew.CompareAndSwap(true, false) {
		go s.writeLog()
	}
}

// writeLog appends the queued lines to the alert log. Each call takes the
// whole queue under logMu, so batches stay in order and a call returns only
// after every line queued before it is written.
func (s *Service) writeLog() {
	if s.logPath == "" {
		return
	}
	s.logMu.Lock()
	defer s.logMu.Unlock()
	s.stateMu.Lock()
	lines := s.logged
	s.logged = nil
	s.stateMu.Unlock()
	for _, line := range lines {
		if err := appendLine(s.logPath, line); err != nil {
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
