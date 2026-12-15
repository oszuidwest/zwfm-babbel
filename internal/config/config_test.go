package config

import (
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidateRequiresFFmpeg(t *testing.T) {
	t.Parallel()
	cfg := validTestConfig(t)
	cfg.Audio.FFmpegPath = filepath.Join(t.TempDir(), "missing-ffmpeg")
	assertErrorContains(t, cfg.Validate(), "FFmpeg binary not found", cfg.Audio.FFmpegPath, "install the tool or fix PATH")
}

func TestValidateRequiresFFprobe(t *testing.T) {
	t.Parallel()
	cfg := validTestConfig(t)
	cfg.Audio.FFprobePath = filepath.Join(t.TempDir(), "missing-ffprobe")
	assertErrorContains(t, cfg.Validate(), "FFprobe binary not found", cfg.Audio.FFprobePath, "install the tool or fix PATH")
}

func TestValidateAcceptsAudioTools(t *testing.T) {
	// Keep tests that create executables sequential. A concurrent fork can inherit
	// their writable descriptor and make an immediate exec fail with ETXTBSY.
	tests := []struct {
		name     string
		fromPATH bool
	}{
		{name: "configured absolute paths"},
		{name: "binaries from PATH", fromPATH: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			ffmpegPath := writeVersionExecutable(t, filepath.Join(dir, "ffmpeg"))
			ffprobePath := writeVersionExecutable(t, filepath.Join(dir, "ffprobe"))
			cfg := validConfigWithAudioTools(ffmpegPath, ffprobePath)
			if tt.fromPATH {
				t.Setenv("PATH", dir)
				cfg = validConfigWithAudioTools("ffmpeg", "ffprobe")
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			assertVersionCheckRan(t, ffmpegPath)
			assertVersionCheckRan(t, ffprobePath)
		})
	}
}

func TestLoadFixedAudioSettings(t *testing.T) {
	// The env library treats an empty variable as unset.
	t.Setenv("BABBEL_BULLETIN_RETENTION", "")
	t.Setenv("BABBEL_AUDIO_TRIM_SILENCE_DB", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := AudioConfig{
		FFmpegPath:        "ffmpeg",
		FFprobePath:       "ffprobe",
		ProcessedPath:     "./audio/processed",
		OutputPath:        "./audio/output",
		TempPath:          "./audio/temp",
		BulletinRetention: 336 * time.Hour,
	}
	if cfg.Audio != want {
		t.Fatalf("audio = %+v, want %+v", cfg.Audio, want)
	}
}

func TestLoadTrimSilence(t *testing.T) {
	const key = "BABBEL_AUDIO_TRIM_SILENCE_DB"

	t.Setenv(key, "-50")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Audio.TrimSilenceDB == nil || *cfg.Audio.TrimSilenceDB != -50 {
		t.Fatalf("%s=-50 loaded as %v, want -50", key, cfg.Audio.TrimSilenceDB)
	}
	valid := validTestConfig(t)
	valid.Audio.TrimSilenceDB = cfg.Audio.TrimSilenceDB
	if err := valid.Validate(); err != nil {
		t.Fatalf("Validate with -50 dBFS: %v", err)
	}

	t.Setenv(key, "quiet")
	if _, err := Load(); err == nil {
		t.Fatalf("%s=quiet loaded without error", key)
	}
}

func TestLoadNotificationConfig(t *testing.T) {
	t.Setenv("BABBEL_NOTIFICATIONS_EMAIL_TENANT_ID", "12345678-1234-1234-1234-123456789abc")
	t.Setenv("BABBEL_NOTIFICATIONS_EMAIL_CLIENT_ID", "abcdefab-1234-5678-90ab-abcdefabcdef")
	t.Setenv("BABBEL_NOTIFICATIONS_EMAIL_CLIENT_SECRET", "secret")
	t.Setenv("BABBEL_NOTIFICATIONS_EMAIL_FROM_ADDRESS", "babbel@example.com")
	t.Setenv("BABBEL_NOTIFICATIONS_EMAIL_RECIPIENTS", "admin@example.com,ops@example.com")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Notifications.Email.TenantID; got != "12345678-1234-1234-1234-123456789abc" {
		t.Fatalf("tenant ID = %q", got)
	}
	if got := cfg.Notifications.Email.ClientID; got != "abcdefab-1234-5678-90ab-abcdefabcdef" {
		t.Fatalf("client ID = %q", got)
	}
}

func TestValidateNotifications(t *testing.T) {
	t.Parallel()

	valid := NotificationConfig{
		Email: GraphConfig{
			TenantID:     "12345678-1234-1234-1234-123456789abc",
			ClientID:     "abcdefab-1234-5678-90ab-abcdefabcdef",
			ClientSecret: "secret",
			FromAddress:  "babbel@example.com",
			Recipients:   "admin@example.com,ops@example.com",
		},
	}

	tests := []struct {
		name    string
		mutate  func(*NotificationConfig)
		wantErr string
	}{
		{name: "valid", mutate: func(*NotificationConfig) {}},
		{name: "partial", mutate: func(n *NotificationConfig) { n.Email.ClientSecret = "" }, wantErr: "CLIENT_SECRET is required"},
		{name: "invalid tenant", mutate: func(n *NotificationConfig) { n.Email.TenantID = "tenant" }, wantErr: "TENANT_ID must be a valid GUID"},
		{name: "invalid sender", mutate: func(n *NotificationConfig) { n.Email.FromAddress = "not-an-address" }, wantErr: "FROM_ADDRESS must be a valid e-mail address"},
		{name: "sender display name", mutate: func(n *NotificationConfig) { n.Email.FromAddress = "Babbel <babbel@example.com>" }, wantErr: "FROM_ADDRESS must contain only"},
		{name: "empty recipients", mutate: func(n *NotificationConfig) { n.Email.Recipients = ", " }, wantErr: "must contain at least one"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			notifications := valid
			tt.mutate(&notifications)
			cfg := &Config{Notifications: notifications}
			err := cfg.validateNotifications()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			assertErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestValidateRejectsUnsafeSettings(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{name: "empty database password", mutate: func(cfg *Config) { cfg.Database.Password = "" }, wantErr: "BABBEL_DB_PASSWORD is required"},
		{name: "zero retention", mutate: func(cfg *Config) { cfg.Audio.BulletinRetention = 0 }, wantErr: "BABBEL_BULLETIN_RETENTION must be > 0"},
		{name: "negative retention", mutate: func(cfg *Config) { cfg.Audio.BulletinRetention = -time.Hour }, wantErr: "BABBEL_BULLETIN_RETENTION must be > 0"},
		{name: "trim threshold too high", mutate: func(cfg *Config) { cfg.Audio.TrimSilenceDB = new(-10.0) }, wantErr: "BABBEL_AUDIO_TRIM_SILENCE_DB must be between -90 and -20"},
		{name: "trim threshold too low", mutate: func(cfg *Config) { cfg.Audio.TrimSilenceDB = new(-120.0) }, wantErr: "BABBEL_AUDIO_TRIM_SILENCE_DB must be between -90 and -20"},
		{name: "trim threshold not a number", mutate: func(cfg *Config) { cfg.Audio.TrimSilenceDB = new(math.NaN()) }, wantErr: "BABBEL_AUDIO_TRIM_SILENCE_DB must be between -90 and -20"},
		{
			name: "oidc without redirect url",
			mutate: func(cfg *Config) {
				cfg.Auth.Method = AuthMethodBoth
				cfg.Auth.OIDCProviderURL = "https://example.com"
				cfg.Auth.OIDCClientID = "client-id"
				cfg.Auth.OIDCClientSecret = "client-secret"
			},
			wantErr: "BABBEL_OIDC_REDIRECT_URL required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := validTestConfig(t)
			tt.mutate(cfg)

			assertErrorContains(t, cfg.Validate(), tt.wantErr)
		})
	}
}

func TestValidateRequiresRunnableAudioTools(t *testing.T) {
	// Keep tests that create executables sequential. A concurrent fork can inherit
	// their writable descriptor and make an immediate exec fail with ETXTBSY.
	tests := []struct {
		name         string
		config       *Config
		wantContains []string
	}{
		{
			name: "ffmpeg version check fails",
			config: validConfigWithAudioTools(
				writeFailingVersionExecutable(t, filepath.Join(t.TempDir(), "ffmpeg"), "bad ffmpeg"),
				writeVersionExecutable(t, filepath.Join(t.TempDir(), "ffprobe")),
			),
			wantContains: []string{
				"FFmpeg binary",
				"failed -version check",
				"bad ffmpeg",
				"install the tool or fix PATH",
			},
		},
		{
			name: "ffprobe version check fails",
			config: validConfigWithAudioTools(
				writeVersionExecutable(t, filepath.Join(t.TempDir(), "ffmpeg")),
				writeFailingVersionExecutable(t, filepath.Join(t.TempDir(), "ffprobe"), "bad ffprobe"),
			),
			wantContains: []string{
				"FFprobe binary",
				"failed -version check",
				"bad ffprobe",
				"install the tool or fix PATH",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.config.Validate()
			assertErrorContains(t, err, tt.wantContains...)
		})
	}
}

func TestValidateAllowedOrigins(t *testing.T) {
	t.Parallel()

	valid := []struct {
		name    string
		origins string
	}{
		{name: "empty disables CORS", origins: ""},
		{name: "single origin", origins: "https://app.example.com"},
		{name: "origin with port", origins: "http://localhost:3000"},
		{name: "trailing slash tolerated", origins: "https://app.example.com/"},
		{name: "multiple origins with whitespace", origins: "https://app.example.com, http://localhost:3000"},
	}

	for _, tt := range valid {
		t.Run("valid/"+tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := validTestConfig(t)
			cfg.Server.AllowedOrigins = tt.origins

			if err := cfg.Validate(); err != nil {
				t.Fatalf("unexpected error for origins %q: %v", tt.origins, err)
			}
		})
	}

	invalid := []struct {
		name    string
		origins string
		wantErr string
	}{
		{name: "missing scheme", origins: "app.example.com", wantErr: "missing scheme"},
		{name: "userinfo authority", origins: "https://app.example.com@evil.test", wantErr: "must not contain user information"},
		{name: "path component", origins: "https://app.example.com/callback", wantErr: "without path, query, or fragment"},
		{name: "multiple trailing slashes", origins: "https://app.example.com//", wantErr: "without path, query, or fragment"},
		{name: "query component", origins: "https://app.example.com?next=/x", wantErr: "without path, query, or fragment"},
		{name: "empty query marker", origins: "https://app.example.com?", wantErr: "without path, query, or fragment"},
		{name: "fragment component", origins: "https://app.example.com#frag", wantErr: "without path, query, or fragment"},
		{name: "one bad entry among valid entries", origins: "https://app.example.com, app.example.com", wantErr: "missing scheme"},
	}

	for _, tt := range invalid {
		t.Run("invalid/"+tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := validTestConfig(t)
			cfg.Server.AllowedOrigins = tt.origins

			err := cfg.Validate()
			assertErrorContains(t, err, "BABBEL_ALLOWED_ORIGINS", tt.wantErr)
		})
	}
}

func TestAllowedOriginsAddsFrontendOrigin(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		frontend, extra, origin string
		want                    bool
	}{
		{"https://App.example.com/login", "", "https://app.example.com", true},
		{"https://app.example.com/", "http://localhost:5173", "http://localhost:5173", true},
		{"https://app.example.com/", "http://localhost:5173", "https://app.example.com", true},
		{"http://[::1]:5173/", "", "http://[::1]:5173", true},
		{"", "", "https://app.example.com", false},
	} {
		cfg := &Config{FrontendURL: tt.frontend, Server: ServerConfig{AllowedOrigins: tt.extra}}
		if got := NewOriginChecker(cfg.AllowedOrigins()).Allowed(tt.origin); got != tt.want {
			t.Errorf("frontend %q, extra %q: Allowed(%q) = %v, want %v", tt.frontend, tt.extra, tt.origin, got, tt.want)
		}
	}

	cfg := validTestConfig(t)
	cfg.FrontendURL = "your-frontend.com"
	assertErrorContains(t, cfg.Validate(), "BABBEL_FRONTEND_URL", "missing scheme")
}

func validTestConfig(t *testing.T) *Config {
	t.Helper()

	runnablePath := testRunnablePath(t)
	return validConfigWithAudioTools(runnablePath, runnablePath)
}

func testRunnablePath(t *testing.T) string {
	t.Helper()

	// Reuse an existing executable in parallel config tests instead of creating
	// one that can race with the subprocesses started by Config.Validate.
	path, err := exec.LookPath("true")
	if err != nil {
		t.Fatalf("find test executable: %v", err)
	}
	return path
}

func validConfigWithAudioTools(ffmpegPath, ffprobePath string) *Config {
	return &Config{
		Database: DatabaseConfig{
			Password: "secret",
		},
		Auth: AuthConfig{
			Method: AuthMethodLocal,
		},
		Audio: AudioConfig{
			FFmpegPath:        ffmpegPath,
			FFprobePath:       ffprobePath,
			BulletinRetention: 168 * time.Hour,
		},
		Environment: EnvDevelopment,
	}
}

func writeVersionExecutable(t *testing.T, path string) string {
	t.Helper()

	const script = `#!/bin/sh
if [ "$1" != "-version" ]; then
	echo "expected -version" >&2
	exit 42
fi
printf '%s\n' "$1" > "$0.called"
exit 0
`
	writeExecutable(t, path, script)
	return path
}

func writeFailingVersionExecutable(t *testing.T, path, message string) string {
	t.Helper()

	script := `#!/bin/sh
if [ "$1" != "-version" ]; then
	echo "expected -version" >&2
	exit 42
fi
printf '%s\n' ` + shellSingleQuote(message) + ` >&2
exit 17
`
	writeExecutable(t, path, script)
	return path
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func writeExecutable(t *testing.T, path, contents string) {
	t.Helper()

	// Publish the executable only after its writable file descriptor is closed,
	// so callers cannot execute a partially written script.
	file, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		t.Fatalf("create temporary executable for %s: %v", path, err)
	}
	tempPath := file.Name()
	t.Cleanup(func() { _ = os.Remove(tempPath) })

	if _, err := file.WriteString(contents); err != nil {
		_ = file.Close()
		t.Fatalf("write temporary executable for %s: %v", path, err)
	}

	// #nosec G302 - Test helper makes scripts executable under t.TempDir().
	if err := file.Chmod(0o700); err != nil {
		_ = file.Close()
		t.Fatalf("chmod temporary executable for %s: %v", path, err)
	}

	if err := file.Close(); err != nil {
		t.Fatalf("close temporary executable for %s: %v", path, err)
	}

	if err := os.Rename(tempPath, path); err != nil {
		t.Fatalf("publish executable %s: %v", path, err)
	}
}

func assertVersionCheckRan(t *testing.T, path string) {
	t.Helper()

	// #nosec G304 - Marker path is derived from a test executable written under t.TempDir().
	data, err := os.ReadFile(path + ".called")
	if err != nil {
		t.Fatalf("read version check marker: %v", err)
	}

	if got := strings.TrimSpace(string(data)); got != "-version" {
		t.Fatalf("version check marker = %q, want -version", got)
	}
}

func assertErrorContains(t *testing.T, err error, parts ...string) {
	t.Helper()

	if err == nil {
		t.Fatal("expected error")
	}

	failed := false
	for _, part := range parts {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("expected error to contain %q, got: %v", part, err)
			failed = true
		}
	}

	if failed {
		t.FailNow()
	}
}

func TestLoadHasNoUnsafeDefaults(t *testing.T) {
	// The env library treats an empty variable as unset.
	for _, key := range []string{"BABBEL_ENV", "BABBEL_DB_PASSWORD", "BABBEL_OIDC_REDIRECT_URL"} {
		t.Setenv(key, "")
	}
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Environment != EnvProduction {
		t.Errorf("environment = %q, want production", cfg.Environment)
	}
	if cfg.Database.Password != "" || cfg.Auth.OIDCRedirectURL != "" {
		t.Errorf("password %q and redirect URL %q must have no default", cfg.Database.Password, cfg.Auth.OIDCRedirectURL)
	}
}

func TestLoadFixedTimeouts(t *testing.T) {
	t.Parallel()
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if a, j, tts := cfg.Automation.GenerationTimeout, cfg.BulletinJobs.GenerationTimeout, cfg.TTS.RequestTimeout; a != 120*time.Second || j != 120*time.Second || tts != 60*time.Second {
		t.Fatalf("automation/jobs/tts = %v/%v/%v, want 120s/120s/60s", a, j, tts)
	}
}

func TestLoadDatabaseSettings(t *testing.T) {
	t.Parallel()
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	d := cfg.Database
	if d.MaxOpenConns != 100 || d.ConnMaxLifetime != time.Hour {
		t.Fatalf("open/lifetime = %d/%v, want 100/1h", d.MaxOpenConns, d.ConnMaxLifetime)
	}
	if d.ConnectTimeout != 10*time.Second || d.ReadTimeout != 2*time.Minute || d.WriteTimeout != 2*time.Minute {
		t.Fatalf("timeouts = %v/%v/%v, want 10s/2m/2m", d.ConnectTimeout, d.ReadTimeout, d.WriteTimeout)
	}
	if d.MigrationTimeout != 30*time.Minute {
		t.Fatalf("migration timeout = %v, want 30m", d.MigrationTimeout)
	}
}

func TestValidateZabbix(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg     ZabbixConfig
		wantErr bool
	}{
		"off":                 {ZabbixConfig{}, false},
		"complete":            {ZabbixConfig{Server: "zabbix.example", Host: "babbel"}, false},
		"server without host": {ZabbixConfig{Server: "zabbix.example"}, true},
		"host without server": {ZabbixConfig{Host: "babbel"}, true},
		"port out of range":   {ZabbixConfig{Server: "zabbix.example:70000", Host: "babbel"}, true},
	} {
		cfg := &Config{Zabbix: tc.cfg}
		if err := cfg.validateZabbix(); (err != nil) != tc.wantErr {
			t.Errorf("%s: err = %v, wantErr %v", name, err, tc.wantErr)
		}
	}
}

func TestZabbixAddress(t *testing.T) {
	for server, want := range map[string]string{
		"zabbix.example":       "zabbix.example:10051",
		"zabbix.example:10052": "zabbix.example:10052",
		"192.0.2.1":            "192.0.2.1:10051",
		"2001:db8::1":          "[2001:db8::1]:10051",
		"[2001:db8::1]":        "[2001:db8::1]:10051",
		"[2001:db8::1]:10052":  "[2001:db8::1]:10052",
		"zabbix.example:0":     "",
		"zabbix.example:70000": "",
		"zabbix.example:x":     "",
		"zabbix.example:":      "",
		":10051":               "",
		"zabbix.example:1:2":   "",
	} {
		got, err := (&ZabbixConfig{Server: server}).Address()
		if got != want || (err != nil) != (want == "") {
			t.Errorf("Address(%q) = %q, %v; want %q", server, got, err, want)
		}
	}
}
