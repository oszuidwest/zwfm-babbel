// Package notify tracks operational alert conditions, records each alert and
// recovery in the log and the alert log, and sends deduplicated alert e-mails
// through Microsoft Graph when delivery is configured.
package notify

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	graphmail "github.com/oszuidwest/zw-graphmail"

	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/pkg/logger"
)

const (
	sendTimeout     = 2 * time.Minute
	maxDetailsBytes = 16 * 1024
)

// Event describes one operational condition. Key must be stable and include
// the affected resource when alerts should be isolated per resource.
type Event struct {
	Key     string
	Summary string
	Details string
	// RequiresThreshold delays delivery until the failure threshold.
	// Its zero value sends on the first occurrence.
	RequiresThreshold bool
}

// Alerter is the shared operational-alert contract used by application layers.
type Alerter interface {
	Alert(context.Context, Event)
	Resolve(context.Context, string, string, string)
}

// Discard drops every event. Use it where notifications are intentionally absent.
var Discard Alerter = discardAlerter{}

// OrDiscard returns Discard when alerts is nil, so constructors can accept an
// optional alerter without repeating the nil guard.
func OrDiscard(alerts Alerter) Alerter {
	if alerts == nil {
		return Discard
	}
	return alerts
}

type discardAlerter struct{}

func (discardAlerter) Alert(context.Context, Event)                    {}
func (discardAlerter) Resolve(context.Context, string, string, string) {}

type mailer interface {
	Send(context.Context, *graphmail.Message) error
}

type alertState struct {
	windowStarted time.Time
	count         int
	lastSent      time.Time
	sendPending   bool
	queuedResolve *queuedResolve
	// summary is the latest summary of an active condition: set from the
	// occurrence that meets the policy until the recovery, whether or not an
	// e-mail went out, and empty while the condition is not active.
	summary string
}

// queuedResolve holds a recovery that arrived while the alert e-mail for the
// same key was still in flight. It is decided once that delivery completes:
// sent after a delivered alert, dropped after a failed one.
type queuedResolve struct {
	ctx     context.Context
	summary string
	details string
	at      time.Time
}

// The alert policy: a thresholded condition alerts at failureThreshold
// occurrences within failureWindow, and an alert e-mail repeats at most once
// per cooldown.
const (
	cooldown         = time.Hour
	failureThreshold = 3
	failureWindow    = 10 * time.Minute
)

// mailAlertKey is active while alert e-mails cannot be sent. It never sends
// an e-mail itself: Zabbix, /health and the alert log show it.
const mailAlertKey = "mail"

// Service applies occurrence thresholds and cooldowns before sending mail.
type Service struct {
	logPath    string
	recipients []string
	mailer     mailer
	now        func() time.Time

	stateMu sync.Mutex
	states  map[string]*alertState
	logged  []logRecord // transitions not yet logged, guarded by stateMu
	logMu   sync.Mutex
	logNew  atomic.Bool // logged has lines no writer has been started for

	workMu   sync.Mutex
	work     sync.WaitGroup
	chains   map[string]chan struct{}
	isClosed bool
}

// New returns a notification service. Empty Graph settings disable delivery.
func New(cfg *config.NotificationConfig) *Service {
	s := &Service{
		now:    time.Now,
		states: make(map[string]*alertState),
		chains: make(map[string]chan struct{}),
	}
	if cfg == nil {
		return s
	}
	s.logPath = cfg.LogPath
	if !cfg.Email.IsComplete() {
		return s
	}
	client, err := graphmail.New(graphmail.Config{
		TenantID:     cfg.Email.TenantID,
		ClientID:     cfg.Email.ClientID,
		ClientSecret: cfg.Email.ClientSecret,
		From:         cfg.Email.FromAddress,
	})
	if err != nil {
		logger.Error("E-mail notifications disabled", "error", err)
		return s
	}
	s.recipients = cfg.Email.RecipientList()
	s.mailer = client
	return s
}

// threshold is the number of occurrences in failureWindow that activates
// the condition.
func (e Event) threshold() int {
	if e.RequiresThreshold {
		return failureThreshold
	}
	return 1
}

// IsConfigured reports whether all Microsoft Graph delivery settings exist.
func (s *Service) IsConfigured() bool { return s != nil && s.mailer != nil }

// Alert records an occurrence and sends only when its policy permits it. The
// condition is tracked without e-mail delivery too, for [Service.ActiveAlerts].
func (s *Service) Alert(ctx context.Context, event Event) {
	if s == nil || event.Key == "" || event.Summary == "" {
		return
	}

	now := s.now()
	defer s.writeLogLater() // after the unlock
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	s.pruneStates(now)
	state := s.states[event.Key]
	if state == nil {
		state = &alertState{windowStarted: now}
		s.states[event.Key] = state
	}
	// A re-occurrence cancels a recovery still waiting on the in-flight alert
	// e-mail: the incident never actually cleared, so the recovery must not go
	// out and this occurrence makes the condition active again.
	if state.queuedResolve != nil {
		state.queuedResolve = nil
		state.windowStarted, state.count = now, event.threshold()-1
	}
	if now.Sub(state.windowStarted) > failureWindow {
		state.windowStarted = now
		state.count = 0
	}
	state.count++
	threshold := event.threshold()
	// Only an occurrence that meets its own policy renames an active alert:
	// one ElevenLabs 429 must not rename an active credentials alert.
	if state.count >= threshold {
		if state.summary == "" {
			s.record(now, "alert", event.Key, event.Summary)
		}
		state.summary = event.Summary
	}
	if !s.IsConfigured() {
		return
	}
	shouldSend := !state.sendPending && state.count >= threshold &&
		(state.lastSent.IsZero() || now.Sub(state.lastSent) >= cooldown)
	if !shouldSend {
		return
	}

	// Enqueue while holding stateMu so the per-key delivery order always
	// matches the state-transition order.
	state.sendPending = true
	subject, body := formatMessage("[ALERT]", event, now, state.count)
	if !s.sendAsync(ctx, event.Key, subject, body, func(err error) { s.finishAlertSend(event.Key, now, err) }) {
		state.sendPending = false
	}
}

// finishAlertSend applies the delivery outcome for an alert key. Success
// starts the cooldown; failure leaves the state
// untouched so the next occurrence retries immediately. A recovery queued
// while the alert was in flight is sent only when the alert was delivered.
func (s *Service) finishAlertSend(key string, sentAt time.Time, sendErr error) {
	defer s.writeLogLater() // after the unlock
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	state := s.states[key]
	if state == nil {
		return
	}
	state.sendPending = false
	if sendErr == nil {
		state.lastSent = sentAt
	}
	resolve := state.queuedResolve
	state.queuedResolve = nil
	if resolve == nil {
		return
	}
	delete(s.states, key)
	if !state.lastSent.IsZero() {
		subject, body := formatMessage("[RESOLVED]", Event{Key: key, Summary: resolve.summary, Details: resolve.details}, resolve.at, 0)
		s.sendAsync(resolve.ctx, key, subject, body, nil)
	}
}

// SendCritical sends a process-lifecycle event before the process exits.
func (s *Service) SendCritical(ctx context.Context, event Event) error {
	if !s.IsConfigured() {
		return nil
	}
	subject, body := formatMessage("[ALERT]", event, s.now(), 1)
	return s.send(ctx, subject, body)
}

// Resolve ends the condition and sends one recovery message only when an
// alert e-mail went out for it.
func (s *Service) Resolve(ctx context.Context, key, summary, details string) {
	if s == nil || key == "" {
		return
	}

	defer s.writeLogLater() // after the unlock
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	state := s.states[key]
	if state == nil {
		return
	}
	if state.summary != "" {
		s.record(s.now(), "resolved", key, summary)
		state.summary = ""
	}
	if state.sendPending {
		// Only the recovery e-mail waits for the alert e-mail in flight.
		state.queuedResolve = &queuedResolve{ctx: ctx, summary: summary, details: details, at: s.now()}
		return
	}
	delete(s.states, key)
	if state.lastSent.IsZero() {
		return
	}

	// Enqueue while holding stateMu: an Alert racing with this Resolve either
	// sees the state and is absorbed, or enqueues its alert after this recovery.
	subject, body := formatMessage("[RESOLVED]", Event{Key: key, Summary: summary, Details: details}, s.now(), 0)
	s.sendAsync(ctx, key, subject, body, nil)
}

// Close waits for in-flight alert e-mails and rejects new background sends.
func (s *Service) Close() {
	if s == nil {
		return
	}
	s.workMu.Lock()
	s.isClosed = true
	s.workMu.Unlock()
	s.work.Wait()
	s.writeLog()
}

// sendAsync queues a bounded background delivery that survives request
// cancellation. Deliveries for the same alert key run in enqueue order, so an
// alert always leaves before the recovery or follow-up alert behind it;
// independent keys deliver concurrently. onDone, when set, receives the
// delivery outcome after the attempt completes. It reports whether the
// delivery was enqueued; a closed service drops it and the caller must undo
// any pending state itself. Callers may hold stateMu: enqueueing never blocks
// and onDone is never invoked synchronously.
func (s *Service) sendAsync(parent context.Context, key, subject, body string, onDone func(error)) bool {
	s.workMu.Lock()
	if s.isClosed {
		s.workMu.Unlock()
		logger.Warn("Notification e-mail dropped because service is closed", "subject", subject)
		return false
	}

	prev := s.chains[key]
	done := make(chan struct{})
	s.chains[key] = done
	s.work.Go(func() {
		defer func() {
			close(done)
			s.workMu.Lock()
			if s.chains[key] == done {
				delete(s.chains, key)
			}
			s.workMu.Unlock()
		}()
		if prev != nil {
			<-prev
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), sendTimeout)
		defer cancel()
		err := s.send(ctx, subject, body)
		if err != nil {
			logger.Error("Failed to send notification e-mail", "error", err, "subject", subject)
		} else {
			logger.Info("Notification e-mail sent", "subject", subject)
		}
		s.trackDelivery(err)
		if onDone != nil {
			onDone(err)
		}
	})
	s.workMu.Unlock()
	return true
}

// trackDelivery keeps mailAlertKey active from a failed alert e-mail until
// the next one that is sent.
func (s *Service) trackDelivery(err error) {
	defer s.writeLogLater() // after the unlock
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	now := s.now()
	switch state := s.states[mailAlertKey]; {
	case err != nil && state == nil:
		const summary = "Alert e-mails cannot be sent"
		s.states[mailAlertKey] = &alertState{windowStarted: now, count: 1, summary: summary}
		s.record(now, "alert", mailAlertKey, summary)
	case err == nil && state != nil:
		delete(s.states, mailAlertKey)
		s.record(now, "resolved", mailAlertKey, "Alert e-mails are sent again")
	}
}

// pruneStates removes conditions that never became active once their failure
// window has passed; such a state has no e-mail in flight or delivered. An
// active condition stays until its recovery.
func (s *Service) pruneStates(now time.Time) {
	for key, state := range s.states {
		// A state with an e-mail in flight may still owe a recovery.
		if state.summary == "" && !state.sendPending && now.Sub(state.windowStarted) > failureWindow {
			delete(s.states, key)
		}
	}
}

// send delegates a formatted message to the configured mail transport.
func (s *Service) send(ctx context.Context, subject, body string) error {
	return s.mailer.Send(ctx, &graphmail.Message{To: s.recipients, Subject: subject, Body: body})
}

// formatMessage renders the shared e-mail layout; count 0 omits the occurrence line.
func formatMessage(prefix string, event Event, timestamp time.Time, count int) (string, string) {
	var body strings.Builder
	fmt.Fprintf(&body, "%s\n\nTimestamp: %s\nAlert key: %s", event.Summary, timestamp.Format(time.RFC3339), event.Key)
	if count > 0 {
		fmt.Fprintf(&body, "\nOccurrences in current window: %d", count)
	}
	if event.Details != "" {
		body.WriteString("\n\n")
		body.WriteString(truncateDetails(event.Details))
	}
	return prefix + " " + event.Summary + " - Babbel", body.String()
}

// truncateDetails caps details that grow with the work, such as joined
// per-record errors, without splitting a UTF-8 character.
func truncateDetails(details string) string {
	if len(details) <= maxDetailsBytes {
		return details
	}
	return strings.ToValidUTF8(details[:maxDetailsBytes], "") + "\n[truncated]"
}

var _ Alerter = (*Service)(nil)
