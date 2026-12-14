package services

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/notify"
	"github.com/oszuidwest/zwfm-babbel/internal/testutil"
	"github.com/oszuidwest/zwfm-babbel/internal/tts"
)

type generateTTSTestContextKey struct{}

func TestComposeTTSText(t *testing.T) {
	tests := []struct {
		name   string
		text   string
		prefix string
		want   string
	}{
		{
			name:   "applies non-empty prefix",
			text:   "Hallo",
			prefix: "[news anchor]",
			want:   "[news anchor]\nHallo",
		},
		{
			name:   "trims blank prefix",
			text:   "Hallo",
			prefix: "  \t\n",
			want:   "Hallo",
		},
		{
			name: "empty prefix",
			text: "Hallo",
			want: "Hallo",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := composeTTSText(tt.text, tt.prefix); got != tt.want {
				t.Fatalf("composeTTSText() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestValidateTTSTextLength(t *testing.T) {
	withinLimit := strings.Repeat("é", tts.MaxInputChars)
	overLimit := withinLimit + "ë"

	if err := validateTTSTextLength(withinLimit); err != nil {
		t.Fatalf("validateTTSTextLength within limit returned error: %v", err)
	}

	err := validateTTSTextLength(overLimit)
	if err == nil {
		t.Fatal("validateTTSTextLength over limit returned nil")
	}

	assertConflict(t, err, "story.tts_text_too_long")
}

func TestValidateStoryTTSPrerequisites(t *testing.T) {
	t.Parallel()

	valid := storyForTTSTest("news")
	tests := []struct {
		name     string
		story    *models.Story
		force    bool
		wantCode string
	}{
		{
			name: "existing audio requires force",
			story: func() *models.Story {
				story := storyForTTSTest("news")
				story.AudioFile = "story.wav"
				return story
			}(),
			wantCode: "story.audio_exists",
		},
		{
			name: "force permits existing audio",
			story: func() *models.Story {
				story := storyForTTSTest("news")
				story.AudioFile = "story.wav"
				return story
			}(),
			force: true,
		},
		{name: "text required", story: storyForTTSTest(""), wantCode: "story.no_text"},
		{
			name:     "voice assignment required",
			story:    &models.Story{Text: "news"},
			wantCode: "story.no_voice",
		},
		{
			name: "loaded voice required",
			story: func() *models.Story {
				story := storyForTTSTest("news")
				story.Voice = nil
				return story
			}(),
			wantCode: "voice.no_elevenlabs_id",
		},
		{
			name: "ElevenLabs id required",
			story: func() *models.Story {
				story := storyForTTSTest("news")
				story.Voice.ElevenLabsVoiceID = nil
				return story
			}(),
			wantCode: "voice.no_elevenlabs_id",
		},
		{name: "all prerequisites satisfied", story: valid},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := validateStoryTTSPrerequisites(tt.story, tt.force)
			if tt.wantCode == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			assertConflict(t, err, tt.wantCode)
		})
	}
}

func TestStoryService_GenerateTTSAppliesPronunciationBeforePrefix(t *testing.T) {
	stopErr := errors.New("stop after capture")
	ttsSvc := &fakeSpeechGenerator{err: stopErr}
	service := newGenerateTTSTestService(
		storyForTTSTest("PSV wint"),
		&models.TTSSettings{
			TTSStylePrefix:         "[news anchor]",
			ApplyTextNormalization: TTSNormalizationAuto,
		},
		[]models.PronunciationRule{rule("PSV", "piː ɛs ʋeː", true, true)},
		ttsSvc,
	)

	ctx := context.WithValue(context.Background(), generateTTSTestContextKey{}, "preserved")
	err := service.GenerateTTS(ctx, 99, false, nil, nil)
	if !errors.Is(err, stopErr) {
		t.Fatalf("GenerateTTS() error = %v, want wrapped stop error", err)
	}
	if ttsSvc.calls != 1 {
		t.Fatalf("GenerateSpeech calls = %d, want 1", ttsSvc.calls)
	}

	wantText := "[news anchor]\n/piː ɛs ʋeː/ wint"
	if ttsSvc.text != wantText {
		t.Fatalf("GenerateSpeech text = %q, want %q", ttsSvc.text, wantText)
	}
	if ttsSvc.ctx == ctx {
		t.Fatal("GenerateSpeech context is original context, want child context with story correlation")
	}
	if got := ttsSvc.ctx.Value(generateTTSTestContextKey{}); got != "preserved" {
		t.Fatalf("GenerateSpeech context preserved value = %v, want preserved", got)
	}
}

func TestStoryService_GenerateTTSValidatesComposedTextBeforeTTS(t *testing.T) {
	ttsSvc := &fakeSpeechGenerator{}
	service := newGenerateTTSTestService(
		storyForTTSTest("PSV"),
		&models.TTSSettings{
			TTSStylePrefix:         "[news anchor]",
			ApplyTextNormalization: TTSNormalizationAuto,
		},
		[]models.PronunciationRule{
			rule("PSV", strings.Repeat("a", tts.MaxInputChars), true, true),
		},
		ttsSvc,
	)

	err := service.GenerateTTS(context.Background(), 99, false, nil, nil)
	assertConflict(t, err, "story.tts_text_too_long")
	if ttsSvc.calls != 0 {
		t.Fatalf("GenerateSpeech calls = %d, want 0", ttsSvc.calls)
	}
}

func TestStoryService_GenerateTTSReportsUnreachableElevenLabsAsUpstream(t *testing.T) {
	transportErr := &tts.TransportError{Err: errors.New("dial tcp: connection refused")}
	service := newGenerateTTSTestService(storyForTTSTest("news"), &models.TTSSettings{}, nil,
		&fakeSpeechGenerator{err: transportErr})
	alerts := &capturingAlerter{}
	service.alerts = alerts

	err := service.GenerateTTS(t.Context(), 99, false, nil, nil)
	assertUpstreamError(t, err, http.StatusBadGateway)
	if !errors.Is(err, transportErr) {
		t.Fatalf("error = %v, want the transport error as cause", err)
	}
	if len(alerts.events) != 1 || alerts.events[0].Key != ttsAlertKey || !alerts.events[0].RequiresThreshold {
		t.Fatalf("alerts = %+v, want a TTS alert requiring a threshold", alerts.events)
	}
}

func TestTTSOptionsFromSettings(t *testing.T) {
	seed := uint32(42)

	options := ttsOptionsFromSettings(&models.TTSSettings{
		Stability:              0.8,
		ApplyTextNormalization: TTSNormalizationAuto,
		Seed:                   &seed,
	})

	if options.Seed == nil || *options.Seed != seed {
		t.Fatalf("seed = %v, want %d", options.Seed, seed)
	}
	if options.ApplyTextNormalization != TTSNormalizationAuto {
		t.Fatalf("normalization = %q, want %q", options.ApplyTextNormalization, TTSNormalizationAuto)
	}
	if options.Stability != 0.8 {
		t.Fatalf("stability = %v, want 0.8", options.Stability)
	}
}

func TestTranslateTTSError(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		assert func(t *testing.T, got error)
	}{
		{
			name: "unauthorized maps to upstream service unavailable",
			err:  &tts.APIError{StatusCode: http.StatusUnauthorized, Body: "bad key"},
			assert: func(t *testing.T, got error) {
				t.Helper()
				assertUpstreamError(t, got, http.StatusServiceUnavailable)
			},
		},
		{
			name: "forbidden maps to upstream service unavailable",
			err:  &tts.APIError{StatusCode: http.StatusForbidden, Body: "forbidden"},
			assert: func(t *testing.T, got error) {
				t.Helper()
				assertUpstreamError(t, got, http.StatusServiceUnavailable)
			},
		},
		{
			name: "voice not found maps to a voice conflict",
			err:  &tts.APIError{StatusCode: http.StatusNotFound, Body: "voice missing"},
			assert: func(t *testing.T, got error) {
				t.Helper()
				assertConflict(t, got, "voice.elevenlabs_not_found")
			},
		},
		{
			name: "rate limited preserves retry after",
			err:  &tts.APIError{StatusCode: http.StatusTooManyRequests, Body: "slow down", RetryAfter: "45"},
			assert: func(t *testing.T, got error) {
				t.Helper()
				var rateLimited *apperrors.RateLimitedError
				if !errors.As(got, &rateLimited) {
					t.Fatalf("error type = %T, want *apperrors.RateLimitedError", got)
				}
				if rateLimited.RetryAfter != "45" {
					t.Fatalf("RetryAfter = %q, want 45", rateLimited.RetryAfter)
				}
			},
		},
		{
			name: "unprocessable maps to upstream bad gateway",
			err:  &tts.APIError{StatusCode: http.StatusUnprocessableEntity, Body: "invalid request"},
			assert: func(t *testing.T, got error) {
				t.Helper()
				assertUpstreamError(t, got, http.StatusBadGateway)
			},
		},
		{
			name: "server error maps to upstream bad gateway",
			err:  &tts.APIError{StatusCode: http.StatusInternalServerError, Body: "upstream failed"},
			assert: func(t *testing.T, got error) {
				t.Helper()
				assertUpstreamError(t, got, http.StatusBadGateway)
			},
		},
		{
			name: "unreachable ElevenLabs maps to upstream bad gateway",
			err:  &tts.TransportError{Err: errors.New("dial tcp: connection refused")},
			assert: func(t *testing.T, got error) {
				t.Helper()
				assertUpstreamError(t, got, http.StatusBadGateway)
			},
		},
		{
			name: "plain error maps to audio error",
			err:  errors.New("encoder failed"),
			assert: func(t *testing.T, got error) {
				t.Helper()
				if _, ok := errors.AsType[*apperrors.AudioError](got); !ok {
					t.Fatalf("error type = %T, want *apperrors.AudioError", got)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The handler logs each translated failure, so GenerateTTS logs nothing.
			service := newGenerateTTSTestService(storyForTTSTest("News"), &models.TTSSettings{}, nil, &fakeSpeechGenerator{err: tt.err})
			logs := testutil.CaptureLogs(t, slog.LevelInfo)
			got := service.GenerateTTS(t.Context(), 99, true, nil, nil)
			if logs.Len() != 0 {
				t.Fatalf("logs = %s, want none", logs)
			}
			if got == nil {
				t.Fatal("translateTTSError returned nil")
			}
			var apiErr *tts.APIError
			if errors.As(tt.err, &apiErr) && !errors.Is(got, tt.err) {
				t.Fatalf("translated error does not wrap original API error: %v", got)
			}
			tt.assert(t, got)
		})
	}
}

func TestStoryServiceAlertTTSError(t *testing.T) {
	tests := []struct {
		name                  string
		err                   error
		canceled              bool // the caller's context is cancelled
		wantSummary           string
		wantRequiresThreshold bool
	}{
		{name: "invalid credentials", err: &tts.APIError{StatusCode: http.StatusUnauthorized}, wantSummary: "ElevenLabs credentials are invalid or expired"},
		{
			name:                  "rate limit",
			err:                   &tts.APIError{StatusCode: http.StatusTooManyRequests},
			wantSummary:           "ElevenLabs quota or rate limit is repeatedly exceeded",
			wantRequiresThreshold: true,
		},
		{
			name:                  "server error",
			err:                   &tts.APIError{StatusCode: http.StatusServiceUnavailable},
			wantSummary:           "ElevenLabs TTS is repeatedly unavailable",
			wantRequiresThreshold: true,
		},
		{name: "request timeout", err: context.DeadlineExceeded, wantSummary: "ElevenLabs TTS is repeatedly unavailable", wantRequiresThreshold: true},
		{name: "voice not found is user error", err: &tts.APIError{StatusCode: http.StatusNotFound}},
		{name: "caller disconnect", err: fmt.Errorf("request: %w", context.Canceled), canceled: true},
		{name: "upstream cancellation", err: context.Canceled, wantSummary: "ElevenLabs TTS is repeatedly unavailable", wantRequiresThreshold: true},
		{
			name: "server error after caller disconnect", err: &tts.APIError{StatusCode: http.StatusServiceUnavailable}, canceled: true,
			wantSummary: "ElevenLabs TTS is repeatedly unavailable", wantRequiresThreshold: true,
		},
		{
			name: "upstream rejects request", err: &tts.APIError{StatusCode: http.StatusUnprocessableEntity},
			wantSummary: "ElevenLabs TTS is repeatedly unavailable", wantRequiresThreshold: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			alerts := &capturingAlerter{}
			service := &StoryService{alerts: alerts}
			ctx, cancel := context.WithCancel(t.Context())
			if tt.canceled {
				cancel()
			}
			defer cancel()
			service.alertTTSError(ctx, 123, tt.err)
			if tt.wantSummary == "" {
				if len(alerts.events) != 0 {
					t.Fatalf("events = %+v, want none", alerts.events)
				}
				return
			}
			if len(alerts.events) != 1 {
				t.Fatalf("event count = %d, want 1", len(alerts.events))
			}
			wantKey := ttsAlertKey
			if !tt.wantRequiresThreshold {
				wantKey = ttsCredentialsAlertKey
			}
			if got := alerts.events[0]; got.Key != wantKey || got.Summary != tt.wantSummary || got.RequiresThreshold != tt.wantRequiresThreshold {
				t.Fatalf("event = %+v, want summary %q RequiresThreshold %t", got, tt.wantSummary, tt.wantRequiresThreshold)
			}
		})
	}
}

type capturingAlerter struct {
	events   []notify.Event
	resolved []string
}

func (a *capturingAlerter) Alert(_ context.Context, event notify.Event) {
	a.events = append(a.events, event)
}

func (a *capturingAlerter) Resolve(_ context.Context, key, _, _ string) {
	a.resolved = append(a.resolved, key)
}

func newGenerateTTSTestService(
	story *models.Story,
	settings *models.TTSSettings,
	rules []models.PronunciationRule,
	ttsSvc *fakeSpeechGenerator,
) *StoryService {
	return &StoryService{
		storyRepo: &fakeStoryRepository{
			story: story,
		},
		ttsSettingsSvc: &fakeTTSSettingsGetter{
			settings: settings,
		},
		pronunciationInjector: NewPronunciationInjector(&fakePronunciationRuleLister{
			rules: rules,
		}),
		ttsSvc: ttsSvc,
		alerts: notify.Discard,
	}
}

func storyForTTSTest(text string) *models.Story {
	voiceID := int64(7)
	elevenLabsVoiceID := "voice-123"
	return &models.Story{
		ID:      99,
		Text:    text,
		VoiceID: &voiceID,
		Voice: &models.Voice{
			ID:                voiceID,
			ElevenLabsVoiceID: &elevenLabsVoiceID,
		},
	}
}

type fakeStoryRepository struct {
	storyRepository
	story *models.Story
	err   error
	calls int
}

func (f *fakeStoryRepository) GetByIDForWrite(context.Context, int64) (*models.Story, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return f.story, nil
}

type fakeTTSSettingsGetter struct {
	settings *models.TTSSettings
	err      error
}

func (f *fakeTTSSettingsGetter) Get(context.Context) (*models.TTSSettings, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.settings, nil
}

type fakeSpeechGenerator struct {
	data  []byte
	ctx   context.Context
	text  string
	voice string
	err   error
	calls int
}

func (f *fakeSpeechGenerator) GenerateSpeech(ctx context.Context, text, voice string, _ tts.Options) ([]byte, error) {
	f.calls++
	f.ctx = ctx
	f.text = text
	f.voice = voice
	if f.err != nil {
		return nil, f.err
	}
	if f.data != nil {
		return f.data, nil
	}
	return []byte("opus"), nil
}

func assertUpstreamError(t *testing.T, got error, wantStatus int) {
	t.Helper()

	var upstream *apperrors.UpstreamError
	if !errors.As(got, &upstream) {
		t.Fatalf("error type = %T, want *apperrors.UpstreamError", got)
	}
	if upstream.Status != wantStatus {
		t.Fatalf("status = %d, want %d", upstream.Status, wantStatus)
	}
}

func assertConflict(t *testing.T, got error, wantCode string) {
	t.Helper()

	conflict, ok := errors.AsType[*apperrors.ConflictError](got)
	if !ok {
		t.Fatalf("error type = %T, want *apperrors.ConflictError", got)
	}
	if conflict.Code != wantCode {
		t.Fatalf("conflict code = %q, want %q", conflict.Code, wantCode)
	}
}
