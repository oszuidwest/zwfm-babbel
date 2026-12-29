// Package api configures HTTP routes and middleware for Babbel.
package api

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/oszuidwest/zwfm-babbel/internal/api/handlers"
	"github.com/oszuidwest/zwfm-babbel/internal/audio"
	"github.com/oszuidwest/zwfm-babbel/internal/auth"
	"github.com/oszuidwest/zwfm-babbel/internal/config"
	"github.com/oszuidwest/zwfm-babbel/internal/models"
	"github.com/oszuidwest/zwfm-babbel/internal/notify"
	"github.com/oszuidwest/zwfm-babbel/internal/repository"
	"github.com/oszuidwest/zwfm-babbel/internal/services"
	"github.com/oszuidwest/zwfm-babbel/internal/tts"
	"github.com/oszuidwest/zwfm-babbel/internal/utils"
	"golang.org/x/time/rate"
	"gorm.io/gorm"
)

type routerDeps struct {
	handlers           *handlers.Handlers
	auditEventsHandler *handlers.AuditEventsHandler
	automationHandler  *handlers.AutomationHandler
	authHandlers       *AuthHandlers
	authService        *auth.Service
	bulletinJobSvc     *services.BulletinJobService
}

// SetupRouter configures routes and returns a bulletin worker for the caller to start.
// alerts must be non-nil.
func SetupRouter(
	db *gorm.DB,
	cfg *config.Config,
	alerts *notify.Service,
) (*gin.Engine, *services.BulletinJobService, error) {
	deps, err := buildDependencies(db, cfg, alerts)
	if err != nil {
		return nil, nil, err
	}

	if cfg.Environment.IsProduction() {
		gin.SetMode(gin.ReleaseMode)
	} else {
		gin.SetMode(gin.DebugMode)
	}

	utils.InitializeValidators()

	r := setupEngine(cfg, deps.authService)
	registerPublicRoutes(r, deps)
	registerAPIRoutes(r, deps)
	registerHealthRoute(r, db, alerts)

	return r, deps.bulletinJobSvc, nil
}

func buildDependencies(db *gorm.DB, cfg *config.Config, alerts notify.Alerter) (*routerDeps, error) {
	txManager := repository.NewTxManager(db)

	stationRepo := repository.NewStationRepository(db)
	voiceRepo := repository.NewVoiceRepository(db)
	userRepo := repository.NewUserRepository(db)
	storyRepo := repository.NewStoryRepository(db)
	bulletinRepo := repository.NewBulletinRepository(db)
	bulletinJobRepo := repository.NewBulletinJobRepository(db)
	stationVoiceRepo := repository.NewStationVoiceRepository(db)
	audioRepo := repository.NewAudioRepository(db)
	assetRepo := repository.NewAssetRepository(db)
	ttsSettingsRepo := repository.NewTTSSettingsRepository(db)
	pronunciationRuleRepo := repository.NewPronunciationRuleRepository(db)

	audioSvc := audio.NewService(cfg)
	ttsSvc := tts.NewService(&cfg.TTS)
	ttsSettingsSvc := services.NewTTSSettingsService(ttsSettingsRepo, txManager)
	pronunciationInjector := services.NewPronunciationInjector(pronunciationRuleRepo)
	pronunciationRulesSvc := services.NewPronunciationRulesService(pronunciationRuleRepo, txManager)

	bulletinSvc := services.NewBulletinService(services.BulletinServiceDeps{
		TxManager:    txManager,
		BulletinRepo: bulletinRepo,
		StationRepo:  stationRepo,
		StoryRepo:    storyRepo,
		AssetRepo:    assetRepo,
		AudioSvc:     audioSvc,
		Config:       cfg,
		Alerts:       alerts,
	})
	bulletinJobSvc := services.NewBulletinJobService(
		bulletinJobRepo,
		bulletinSvc,
		cfg.BulletinJobs,
	)
	storySvc := services.NewStoryService(services.StoryServiceDeps{
		StoryRepo:             storyRepo,
		VoiceRepo:             voiceRepo,
		AudioSvc:              audioSvc,
		TTSSvc:                ttsSvc,
		TTSSettingsSvc:        ttsSettingsSvc,
		PronunciationInjector: pronunciationInjector,
		Config:                cfg,
		Alerts:                alerts,
		TxManager:             txManager,
	})
	stationSvc := services.NewStationService(stationRepo, assetRepo)
	voiceSvc := services.NewVoiceService(voiceRepo)
	userSvc := services.NewUserService(userRepo, txManager, passwordPolicy)
	stationVoiceSvc := services.NewStationVoiceService(services.StationVoiceServiceDeps{
		AssetRepo:        assetRepo,
		TxManager:        txManager,
		StationVoiceRepo: stationVoiceRepo,
		StationRepo:      stationRepo,
		VoiceRepo:        voiceRepo,
	})

	h := handlers.NewHandlers(handlers.HandlersDeps{
		AudioRepo:             audioRepo,
		Config:                cfg,
		BulletinSvc:           bulletinSvc,
		BulletinJobSvc:        bulletinJobSvc,
		StorySvc:              storySvc,
		StationSvc:            stationSvc,
		VoiceSvc:              voiceSvc,
		UserSvc:               userSvc,
		StationVoiceSvc:       stationVoiceSvc,
		AssetSvc:              services.NewAssetService(txManager, assetRepo, audioSvc, cfg),
		TTSSettingsSvc:        ttsSettingsSvc,
		PronunciationRulesSvc: pronunciationRulesSvc,
		TTSEnabled:            ttsSvc != nil,
	})
	automationHandler := handlers.NewAutomationHandler(bulletinSvc, stationSvc, cfg)

	authService, err := auth.NewService(buildAuthConfig(cfg), db)
	if err != nil {
		return nil, fmt.Errorf("failed to create auth service: %w", err)
	}
	return &routerDeps{
		handlers:           h,
		auditEventsHandler: handlers.NewAuditEventsHandler(repository.NewAuditEventRepository(db), authService.EffectivePermissions),
		automationHandler:  automationHandler,
		authHandlers:       NewAuthHandlers(authService, cfg.FrontendURL, h),
		authService:        authService,
		bulletinJobSvc:     bulletinJobSvc,
	}, nil
}

// Repeated failed logins lock a local account for a while.
const (
	maxFailedLogins = 5
	lockoutMinutes  = 15
)

// passwordPolicy is the fixed rule set for new local passwords.
var passwordPolicy = services.PasswordPolicy{
	MinLength:        8,
	RequireUppercase: true,
	RequireLowercase: true,
	RequireNumber:    true,
}

func buildAuthConfig(cfg *config.Config) *auth.Config {
	return &auth.Config{
		Method: cfg.Auth.Method,
		OIDC: auth.OIDCConfig{
			ProviderURL:  cfg.Auth.OIDCProviderURL,
			ClientID:     cfg.Auth.OIDCClientID,
			ClientSecret: cfg.Auth.OIDCClientSecret,
			RedirectURL:  cfg.Auth.OIDCRedirectURL,
			Scopes:       []string{"openid", "profile", "email"},
		},
		Local: auth.LocalConfig{
			Enabled:                cfg.Auth.Method.SupportsLocal(),
			MaxFailedAttempts:      maxFailedLogins,
			LockoutDurationMinutes: lockoutMinutes,
		},
		Session: auth.SessionConfig{
			MaxAge:         86400,
			CookieName:     "babbel_session",
			CookiePath:     "/",
			CookieDomain:   cfg.Auth.CookieDomain,
			CookieSecure:   cfg.Environment.IsProduction(),
			CookieHTTPOnly: true,
		},
		AllowedOrigins: cfg.AllowedOrigins(),
	}
}

func setupEngine(cfg *config.Config, authService *auth.Service) *gin.Engine {
	r := gin.New()
	// Query strings may contain automation API keys.
	r.Use(gin.LoggerWithConfig(gin.LoggerConfig{
		SkipQueryString: true,
		// The container health check calls this all day: log it only when it fails.
		Skip: func(c *gin.Context) bool {
			return c.FullPath() == "/health" && c.Writer.Status() == http.StatusOK
		},
	}))
	r.Use(gin.Recovery())
	r.Use(authService.SessionMiddleware())
	// CORS may abort preflight requests, so set security headers first.
	r.Use(securityHeaders(cfg))
	r.Use(corsMiddleware(cfg))
	// After CORS: OPTIONS requests skip the check, and the 422 carries the
	// CORS headers so a cross-origin frontend can read it.
	r.Use(utils.RejectMalformedQuery)
	return r
}

func registerPublicRoutes(r *gin.Engine, deps *routerDeps) {
	public := r.Group("/public")
	public.GET("/stations/:id/bulletin.wav", deps.automationHandler.GetPublicBulletin)
}

func registerAPIRoutes(r *gin.Engine, deps *routerDeps) {
	v1 := r.Group("/api/v1")

	registerAuthRoutes(v1, deps)

	protected := v1.Group("")
	protected.Use(deps.authService.Middleware())
	protected.GET("/audit-events", deps.auditEventsHandler.List)

	registerSessionRoutes(protected, deps)
	registerStationRoutes(protected, deps)
	registerVoiceRoutes(protected, deps)
	registerStoryRoutes(protected, deps)
	registerUserRoutes(protected, deps)
	registerStationVoiceRoutes(protected, deps)
	registerAssetRoutes(protected, deps)
	registerBulletinRoutes(protected, deps)
	registerTTSSettingsRoutes(protected, deps)
	registerPronunciationRulesRoutes(protected, deps)
}

// loginRateLimit caps login attempts from all clients together. A refused
// login runs bcrypt, so without a cap a flood of logins can fill the CPU.
func loginRateLimit() gin.HandlerFunc {
	limiter := rate.NewLimiter(5, 10)
	return func(c *gin.Context) {
		if !limiter.Allow() {
			c.Header("Retry-After", "1")
			utils.ProblemExtended(c, http.StatusTooManyRequests, "Too many login attempts", "login.rate_limited", "Retry the request later")
			c.Abort()
			return
		}
		c.Next()
	}
}

func registerAuthRoutes(v1 *gin.RouterGroup, deps *routerDeps) {
	v1.GET("/auth/config", deps.authHandlers.GetAuthConfig)
	v1.POST("/sessions", loginRateLimit(), deps.authHandlers.Login)
	// Outside Middleware: logout needs no database.
	v1.DELETE("/sessions/current", deps.authHandlers.Logout)
	v1.POST("/auth/oauth", deps.authHandlers.StartOAuthFlow)
	v1.GET("/auth/oauth/callback", deps.authHandlers.HandleOAuthCallback)
}

func registerSessionRoutes(protected *gin.RouterGroup, deps *routerDeps) {
	protected.GET("/sessions/current", deps.authHandlers.GetCurrentUser)
}

func registerStationRoutes(protected *gin.RouterGroup, deps *routerDeps) {
	h := deps.handlers
	perm := deps.authService.RequirePermission

	protected.GET("/stations", perm(auth.ResourceStations, auth.ActionRead), h.ListStations)
	protected.GET("/stations/:id", perm(auth.ResourceStations, auth.ActionRead), h.GetStation)
	protected.POST("/stations", perm(auth.ResourceStations, auth.ActionWrite), h.CreateStation)
	protected.PUT("/stations/:id", perm(auth.ResourceStations, auth.ActionWrite), h.UpdateStation)
	protected.DELETE("/stations/:id", perm(auth.ResourceStations, auth.ActionWrite), h.DeleteStation)
	protected.GET("/stations/:id/format", perm(auth.ResourceStations, auth.ActionRead), h.GetStationFormat)
	protected.PUT("/stations/:id/format", perm(auth.ResourceStations, auth.ActionWrite), h.SetStationFormat)
	protected.GET("/stations/:id/voice-roster", perm(auth.ResourceStations, auth.ActionRead), h.GetStationRoster)
	protected.PUT("/stations/:id/voice-roster", perm(auth.ResourceStations, auth.ActionWrite), h.SetStationRoster)
}

func registerVoiceRoutes(protected *gin.RouterGroup, deps *routerDeps) {
	h := deps.handlers
	perm := deps.authService.RequirePermission

	protected.GET("/voices", perm(auth.ResourceVoices, auth.ActionRead), h.ListVoices)
	protected.GET("/voices/:id", perm(auth.ResourceVoices, auth.ActionRead), h.GetVoice)
	protected.POST("/voices", perm(auth.ResourceVoices, auth.ActionWrite), h.CreateVoice)
	protected.PUT("/voices/:id", perm(auth.ResourceVoices, auth.ActionWrite), h.UpdateVoice)
	protected.DELETE("/voices/:id", perm(auth.ResourceVoices, auth.ActionWrite), h.DeleteVoice)
}

func registerStoryRoutes(protected *gin.RouterGroup, deps *routerDeps) {
	h := deps.handlers
	perm := deps.authService.RequirePermission

	protected.GET("/stories", perm(auth.ResourceStories, auth.ActionRead), h.ListStories)
	protected.GET("/stories/:id", perm(auth.ResourceStories, auth.ActionRead), h.GetStory)
	protected.GET("/stories/:id/audio", perm(auth.ResourceStories, auth.ActionRead), func(c *gin.Context) {
		h.ServeAudio(c, handlers.AudioConfig{
			TableName:  "stories",
			FilePrefix: "story",
		})
	})
	protected.POST("/stories/:id/audio", perm(auth.ResourceStories, auth.ActionWrite), extendUploadReadDeadline, h.UploadStoryAudio)
	protected.GET("/stories/:id/recordings", perm(auth.ResourceStories, auth.ActionRead), h.ListStoryRecordings)
	protected.POST("/stories/:id/recordings/:voice_id", perm(auth.ResourceStories, auth.ActionWrite), extendUploadReadDeadline, h.UploadStoryRecording)
	protected.GET("/stories/:id/recordings/:voice_id/audio", perm(auth.ResourceStories, auth.ActionRead), h.ServeStoryRecording)
	protected.DELETE("/stories/:id/recordings/:voice_id", perm(auth.ResourceStories, auth.ActionWrite), h.DeleteStoryRecording)
	protected.POST("/stories/:id/tts", perm(auth.ResourceStories, auth.ActionWrite), h.GenerateStoryTTS)
	protected.POST("/stories", perm(auth.ResourceStories, auth.ActionWrite), h.CreateStory)
	protected.PUT("/stories/:id", perm(auth.ResourceStories, auth.ActionWrite), h.UpdateStory)
	protected.DELETE("/stories/:id", perm(auth.ResourceStories, auth.ActionWrite), h.DeleteStory)
	protected.PATCH("/stories/:id", perm(auth.ResourceStories, auth.ActionWrite), h.UpdateStoryStatus)
}

func registerUserRoutes(protected *gin.RouterGroup, deps *routerDeps) {
	h := deps.handlers
	perm := deps.authService.RequirePermission

	protected.GET("/users", perm(auth.ResourceUsers, auth.ActionRead), h.ListUsers)
	protected.GET("/users/:id", perm(auth.ResourceUsers, auth.ActionRead), h.GetUser)
	protected.POST("/users", perm(auth.ResourceUsers, auth.ActionWrite), h.CreateUser)
	protected.PUT("/users/:id", perm(auth.ResourceUsers, auth.ActionWrite), h.UpdateUser)
	protected.DELETE("/users/:id", perm(auth.ResourceUsers, auth.ActionWrite), h.DeleteUser)
	protected.PATCH("/users/:id", perm(auth.ResourceUsers, auth.ActionWrite), h.UpdateUserStatus)
}

// registerAssetRoutes registers the asset routes of stations, under stations
// permissions, and of station-voices, under voices permissions.
func registerAssetRoutes(protected *gin.RouterGroup, deps *routerDeps) {
	h := deps.handlers
	perm := deps.authService.RequirePermission

	for _, scope := range []models.AssetScope{models.AssetScopeStation, models.AssetScopeStationVoice} {
		owner := scope.Owner()
		resource := auth.Resource(owner.Permission)
		read, write := perm(resource, auth.ActionRead), perm(resource, auth.ActionWrite)
		scoped := func(handle func(*gin.Context, models.AssetScope)) gin.HandlerFunc {
			return func(c *gin.Context) { handle(c, scope) }
		}
		base := owner.Route + "/:id/assets"
		protected.GET(base, read, scoped(h.ListAssets))
		protected.GET(base+"/:slot", read, scoped(h.GetAsset))
		protected.POST(base+"/:slot", write, extendUploadReadDeadline, scoped(h.UploadAsset))
		protected.DELETE(base+"/:slot", write, scoped(h.DeleteAsset))
		protected.GET(base+"/:slot/audio", read, scoped(h.ServeAssetAudio))
	}
}

func registerStationVoiceRoutes(protected *gin.RouterGroup, deps *routerDeps) {
	h := deps.handlers
	perm := deps.authService.RequirePermission

	protected.GET("/station-voices", perm(auth.ResourceVoices, auth.ActionRead), h.ListStationVoices)
	protected.GET("/station-voices/:id", perm(auth.ResourceVoices, auth.ActionRead), h.GetStationVoice)
	protected.POST("/station-voices", perm(auth.ResourceVoices, auth.ActionWrite), h.CreateStationVoice)
	protected.DELETE("/station-voices/:id", perm(auth.ResourceVoices, auth.ActionWrite), h.DeleteStationVoice)
}

func registerBulletinRoutes(protected *gin.RouterGroup, deps *routerDeps) {
	h := deps.handlers
	perm := deps.authService.RequirePermission

	protected.GET("/bulletins", perm(auth.ResourceBulletins, auth.ActionRead), h.ListBulletins)
	protected.GET("/bulletin-jobs/:id", perm(auth.ResourceBulletins, auth.ActionRead), h.GetBulletinJob)
	protected.GET("/bulletins/:id", perm(auth.ResourceBulletins, auth.ActionRead), h.GetBulletin)
	protected.POST("/stations/:id/bulletins", perm(auth.ResourceBulletins, auth.ActionGenerate), h.GenerateBulletin)
	protected.GET("/stations/:id/bulletins", perm(auth.ResourceBulletins, auth.ActionRead), h.GetStationBulletins)
	protected.GET("/stations/:id/bulletins/latest", perm(auth.ResourceBulletins, auth.ActionRead), h.GetLatestStationBulletin)
	protected.GET("/bulletins/:id/audio", perm(auth.ResourceBulletins, auth.ActionRead), h.GetBulletinAudio)
	protected.GET("/stories/:id/bulletins", perm(auth.ResourceStories, auth.ActionRead), h.GetStoryBulletinHistory)
	protected.GET("/bulletins/:id/stories", perm(auth.ResourceStories, auth.ActionRead), h.GetBulletinStories)
}

func registerTTSSettingsRoutes(protected *gin.RouterGroup, deps *routerDeps) {
	h := deps.handlers
	perm := deps.authService.RequirePermission

	protected.GET("/settings/tts", perm(auth.ResourceSettingsTTS, auth.ActionRead), h.GetTTSSettings)
	protected.PATCH("/settings/tts", perm(auth.ResourceSettingsTTS, auth.ActionWrite), h.UpdateTTSSettings)
}

func registerPronunciationRulesRoutes(protected *gin.RouterGroup, deps *routerDeps) {
	h := deps.handlers
	perm := deps.authService.RequirePermission

	protected.GET(
		"/settings/tts/pronunciations",
		perm(auth.ResourcePronunciationRules, auth.ActionRead),
		h.GetPronunciationRules,
	)
	protected.PUT(
		"/settings/tts/pronunciations",
		perm(auth.ResourcePronunciationRules, auth.ActionWrite),
		h.UpdatePronunciationRules,
	)
}

// registerHealthRoute serves a database ping and the number of active alerts.
// Only the periodic health service counts a failed ping as an alert.
func registerHealthRoute(r *gin.Engine, db *gorm.DB, alerts *notify.Service) {
	r.GET("/health", func(c *gin.Context) {
		ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
		defer cancel()
		sqlDB, err := db.DB()
		if err == nil {
			err = sqlDB.PingContext(ctx)
		}
		if err != nil {
			utils.ProblemExtended(
				c,
				http.StatusServiceUnavailable,
				"The health check could not connect to the database",
				"health.database_unavailable",
				"Restore the database connection and retry the health check",
			)
			return
		}
		utils.Success(c, handlers.HealthResponse{
			Status:  "ok",
			Service: "babbel-api",
			Alerts:  len(alerts.ActiveAlerts()),
		})
	})
}

func securityHeaders(cfg *config.Config) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Writer.Header().Set("X-Content-Type-Options", "nosniff")
		c.Writer.Header().Set("X-Frame-Options", "DENY")
		c.Writer.Header().Set("X-XSS-Protection", "1; mode=block")
		c.Writer.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		c.Writer.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		// Keep shared caches from serving one user's response to another.
		c.Writer.Header().Set("Cache-Control", "no-store")

		if cfg.Environment.IsProduction() || c.Request.TLS != nil {
			c.Writer.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}

		c.Next()
	}
}

func corsMiddleware(cfg *config.Config) gin.HandlerFunc {
	originChecker := config.NewOriginChecker(cfg.AllowedOrigins())
	crossOrigin := http.NewCrossOriginProtection()

	return func(c *gin.Context) {
		// The CORS headers below depend on the request's Origin.
		c.Writer.Header().Add("Vary", "Origin")
		// An empty allowlist matches no origin, disabling cross-origin access.
		if origin := c.Request.Header.Get("Origin"); originChecker.Allowed(origin) {
			header := c.Writer.Header()
			header.Set("Access-Control-Allow-Origin", origin)
			header.Set("Access-Control-Allow-Credentials", "true")
			header.Set("Access-Control-Allow-Headers",
				"Content-Type, Content-Length, Accept-Encoding, X-CSRF-Token, "+
					"Authorization, accept, origin, Cache-Control, X-Requested-With, If-Match")
			header.Set("Access-Control-Allow-Methods", "POST, OPTIONS, GET, PUT, DELETE, PATCH")
			header.Set("Access-Control-Expose-Headers", "ETag")
		}

		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}

		// A simple POST skips the preflight, so CORS alone does not stop it.
		if err := crossOrigin.Check(c.Request); err != nil && !originChecker.Allowed(c.GetHeader("Origin")) {
			utils.ProblemCustom(c, utils.ProblemTypeInsufficientPermissions, "Insufficient Permissions", http.StatusForbidden, "Cross-origin request rejected")
			c.Abort()
			return
		}

		c.Next()
	}
}
