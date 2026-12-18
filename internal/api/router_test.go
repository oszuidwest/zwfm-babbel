package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/oszuidwest/zwfm-babbel/internal/api/handlers"
	"github.com/oszuidwest/zwfm-babbel/internal/apperrors"
	"github.com/oszuidwest/zwfm-babbel/internal/auth"
	"github.com/oszuidwest/zwfm-babbel/internal/config"
)

func TestOAuthFrontendOrigins(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{
		FrontendURL: "http://[::1]:5173/login",
		Server:      config.ServerConfig{AllowedOrigins: "https://staging.example.com"},
	}
	origins := buildAuthConfig(cfg).AllowedOrigins
	for _, target := range []string{"http://[::1]:5173/dashboard", "https://staging.example.com/dashboard"} {
		if !config.IsURLAllowedByOrigin(target, origins) {
			t.Errorf("OAuth frontend URL %q rejected by %q", target, origins)
		}
	}
}

func TestCORSMiddlewareAllowOriginHeader(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name           string
		origin         string
		allowedOrigins string
		wantACAO       string
	}{
		{name: "allowed origin with trailing slash in allowlist", origin: "https://app.example.com", allowedOrigins: "https://app.example.com/", wantACAO: "https://app.example.com"},
		{name: "prefix attack rejected", origin: "https://app.example.com.evil.test", allowedOrigins: "https://app.example.com", wantACAO: ""},
		{name: "empty allowlist without origin", origin: "", allowedOrigins: "", wantACAO: ""},
		{name: "empty allowlist rejects origin", origin: "https://app.example.com", allowedOrigins: "", wantACAO: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			recorder := performCORSRequest(t, tt.origin, tt.allowedOrigins)
			if got := recorder.Header().Get("Access-Control-Allow-Origin"); got != tt.wantACAO {
				t.Fatalf("Access-Control-Allow-Origin = %q, want %q", got, tt.wantACAO)
			}
			if got := recorder.Result().Header.Get("Vary"); got != "Origin" {
				t.Fatalf("Vary = %q, want Origin", got)
			}
		})
	}
}

// A cross-origin editor sends If-Match and reads the ETag of a story.
func TestCORSMiddlewareAllowsConditionalStoryWrites(t *testing.T) {
	t.Parallel()
	recorder := performCORSRequest(t, "https://app.example.com", "https://app.example.com")
	if got := recorder.Header().Get("Access-Control-Allow-Headers"); !strings.Contains(got, "If-Match") {
		t.Fatalf("Access-Control-Allow-Headers = %q, want If-Match", got)
	}
	if got := recorder.Header().Get("Access-Control-Expose-Headers"); got != "ETag" {
		t.Fatalf("Access-Control-Expose-Headers = %q, want ETag", got)
	}
}

func performCORSRequest(t *testing.T, origin, allowedOrigins string) *httptest.ResponseRecorder {
	t.Helper()

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(corsMiddleware(&config.Config{
		Server: config.ServerConfig{AllowedOrigins: allowedOrigins},
	}))
	router.GET("/", func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	request.Header.Set("Origin", origin)
	recorder := httptest.NewRecorder()

	router.ServeHTTP(recorder, request)
	return recorder
}

func TestCORSMiddlewareCrossOriginWrites(t *testing.T) {
	t.Parallel()
	const allowed = "https://app.example.com"

	tests := []struct {
		name       string
		method     string
		origin     string
		fetchSite  string
		wantStatus int
	}{
		{name: "other site", method: http.MethodPost, origin: "https://evil.test", fetchSite: "cross-site", wantStatus: 403},
		{name: "unlisted host on the same site", method: http.MethodPost, origin: "https://evil.example.com", fetchSite: "same-site", wantStatus: 403},
		{name: "browser without Sec-Fetch-Site", method: http.MethodPost, origin: "https://evil.test", wantStatus: 403},
		{name: "frontend origin on the same site", method: http.MethodPost, origin: allowed, fetchSite: "same-site", wantStatus: 200},
		{name: "API client without browser headers", method: http.MethodPost, wantStatus: 200},
		{name: "read from another site", method: http.MethodGet, origin: "https://evil.test", fetchSite: "cross-site", wantStatus: 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			gin.SetMode(gin.TestMode)
			router := gin.New()
			router.Use(corsMiddleware(&config.Config{
				FrontendURL: allowed + "/login",
			}))
			router.Any("/", func(c *gin.Context) {
				c.String(http.StatusOK, "reached")
			})

			request := httptest.NewRequestWithContext(t.Context(), tt.method, "/", nil)
			request.Header.Set("Origin", tt.origin)
			request.Header.Set("Sec-Fetch-Site", tt.fetchSite)
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, request)

			if recorder.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", recorder.Code, tt.wantStatus)
			}
			if reached := strings.Contains(recorder.Body.String(), "reached"); reached != (tt.wantStatus == http.StatusOK) {
				t.Fatalf("handler reached = %v; body: %s", reached, recorder.Body.String())
			}
		})
	}
}

// A query string that url.ParseQuery rejects fails with 422 on every route
// except OPTIONS, before a handler can read it with the malformed pairs
// dropped. Well-formed query strings, such as OAuth callback, list and
// automation parameters, reach the handler.
func TestEngineRejectsMalformedQuery(t *testing.T) {
	t.Parallel()
	const origin = "https://app.example.com"
	cfg := &config.Config{
		Server:     config.ServerConfig{AllowedOrigins: origin},
		Auth:       config.AuthConfig{Method: config.AuthMethodLocal},
		Automation: config.AutomationConfig{Key: "expected"},
	}
	authService, err := auth.NewService(buildAuthConfig(cfg), nil)
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}
	gin.SetMode(gin.TestMode)
	router := setupEngine(cfg, authService)
	registerPublicRoutes(router, &routerDeps{automationHandler: handlers.NewAutomationHandler(nil, nil, cfg)})
	router.Any("/probe", func(c *gin.Context) {
		c.String(http.StatusOK, "reached")
	})

	tests := []struct {
		name       string
		method     string
		target     string
		wantStatus int
		wantField  string
	}{
		{name: "invalid escape in page", target: "/probe?page=%ZZ", wantStatus: 422, wantField: "query"},
		{name: "semicolon separator", target: "/probe?limit=5;page=2", wantStatus: 422, wantField: "query"},
		{name: "automation key behind semicolon", target: "/public/stations/1/bulletin.wav?key=expected;max_age=0", wantStatus: 422, wantField: "query"},
		{name: "automation key with invalid escape", target: "/public/stations/1/bulletin.wav?key=%ZZ&max_age=0", wantStatus: 422, wantField: "query"},
		{name: "unmatched route", target: "/missing?page=%ZZ", wantStatus: 422, wantField: "query"},
		{name: "POST", method: http.MethodPost, target: "/probe?page=%ZZ", wantStatus: 422, wantField: "query"},
		{name: "OPTIONS is not checked", method: http.MethodOptions, target: "/probe?page=%ZZ", wantStatus: 204},
		{name: "no query", target: "/probe", wantStatus: 200},
		{name: "OAuth callback parameters", target: "/probe?code=abc&state=x%2By%3D&error=", wantStatus: 200},
		{name: "list parameters", target: "/probe?filter[status]=active&sort=-id&limit=5&trashed=only", wantStatus: 200},
		{name: "escaped semicolon and key without value", target: "/probe?search=a%3Bb+c&flag", wantStatus: 200},
		{name: "invalid automation max_age", target: "/public/stations/1/bulletin.wav?key=expected&max_age=abc", wantStatus: 422, wantField: "max_age"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			method := tt.method
			if method == "" {
				method = http.MethodGet
			}
			request := httptest.NewRequestWithContext(t.Context(), method, tt.target, nil)
			request.Header.Set("Origin", origin)
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, request)

			if recorder.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", recorder.Code, tt.wantStatus, recorder.Body.String())
			}
			// A cross-origin frontend can read the response only with this header.
			if got := recorder.Header().Get("Access-Control-Allow-Origin"); got != origin {
				t.Fatalf("Access-Control-Allow-Origin = %q, want %q", got, origin)
			}
			if got := recorder.Result().Header.Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", got)
			}
			if tt.wantStatus == http.StatusOK && recorder.Body.String() != "reached" {
				t.Fatalf("body = %q, want the handler's response", recorder.Body.String())
			}
			if tt.wantField == "" {
				return
			}
			var body struct {
				Errors []apperrors.FieldError `json:"errors"`
			}
			if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
				t.Fatalf("unmarshal: %v; body: %s", err, recorder.Body.String())
			}
			if len(body.Errors) != 1 || body.Errors[0].Field != tt.wantField || body.Errors[0].Code != apperrors.CodeInvalidFormat || body.Errors[0].Message == "" {
				t.Fatalf("errors = %+v, want one %s/invalid_format with a message", body.Errors, tt.wantField)
			}
		})
	}
}

func TestFixedPasswordPolicy(t *testing.T) {
	t.Parallel()
	for password, valid := range map[string]bool{
		"Abcdefg1": true,
		"Abcdef1":  false,
		"abcdefg1": false,
		"ABCDEFG1": false,
		"Abcdefgh": false,
	} {
		if err := passwordPolicy.Validate(password); (err == nil) != valid {
			t.Errorf("Validate(%q) = %v, want valid = %v", password, err, valid)
		}
	}
}

// TestLoginRateLimit checks that the login route lets a burst of 10 through,
// answers the next one with 429, and lets one more through every 200 ms.
func TestLoginRateLimit(t *testing.T) {
	s, err := auth.NewService(&auth.Config{Method: config.AuthMethodLocal, Session: auth.SessionConfig{CookieName: "session"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		router := gin.New()
		router.Use(s.SessionMiddleware())
		registerAPIRoutes(router, &routerDeps{authService: s, authHandlers: NewAuthHandlers(s, testFrontendURL, nil)})
		login := func(want int) *httptest.ResponseRecorder {
			t.Helper()
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/sessions", strings.NewReader("{}")))
			if rec.Code != want {
				t.Fatalf("status = %d, want %d", rec.Code, want)
			}
			return rec
		}
		for range 10 {
			login(http.StatusUnprocessableEntity)
		}
		rec := login(http.StatusTooManyRequests)
		var problem struct{ Code string }
		if rec.Header().Get("Retry-After") != "1" || json.Unmarshal(rec.Body.Bytes(), &problem) != nil || problem.Code != "login.rate_limited" {
			t.Fatalf("Retry-After = %q, body = %s", rec.Header().Get("Retry-After"), rec.Body)
		}
		time.Sleep(199 * time.Millisecond)
		login(http.StatusTooManyRequests)
		time.Sleep(time.Millisecond)
		login(http.StatusUnprocessableEntity)
		login(http.StatusTooManyRequests)
	})
}
