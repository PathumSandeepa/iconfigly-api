package server

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/access"
	"github.com/PathumSandeepa/iconfigly-api/internal/approval"
	"github.com/PathumSandeepa/iconfigly-api/internal/audit"
	"github.com/PathumSandeepa/iconfigly-api/internal/auth"
	"github.com/PathumSandeepa/iconfigly-api/internal/binding"
	"github.com/PathumSandeepa/iconfigly-api/internal/change"
	"github.com/PathumSandeepa/iconfigly-api/internal/config"
	"github.com/PathumSandeepa/iconfigly-api/internal/configitem"
	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/environment"
	"github.com/PathumSandeepa/iconfigly-api/internal/health"
	"github.com/PathumSandeepa/iconfigly-api/internal/impact"
	"github.com/PathumSandeepa/iconfigly-api/internal/notification"
	"github.com/PathumSandeepa/iconfigly-api/internal/organization"
	"github.com/PathumSandeepa/iconfigly-api/internal/project"
	"github.com/PathumSandeepa/iconfigly-api/internal/resource"
	"github.com/PathumSandeepa/iconfigly-api/internal/runtime"
	"github.com/PathumSandeepa/iconfigly-api/internal/secretprovider"
	"github.com/PathumSandeepa/iconfigly-api/internal/secretref"
	"github.com/PathumSandeepa/iconfigly-api/internal/service"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/crypto"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/httputil"
	"github.com/PathumSandeepa/iconfigly-api/internal/team"
	"github.com/PathumSandeepa/iconfigly-api/internal/telemetry"
	"github.com/PathumSandeepa/iconfigly-api/internal/user"
	"github.com/PathumSandeepa/iconfigly-api/internal/worker"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type serviceCheckerAdapter struct {
	repo service.ServiceRepository
}

func (a *serviceCheckerAdapter) GetByID(ctx context.Context, orgID, projectID, serviceID uuid.UUID) (*binding.ServiceSummary, error) {
	s, err := a.repo.GetByID(ctx, orgID, projectID, serviceID)
	if err != nil {
		return nil, err
	}
	return &binding.ServiceSummary{ID: s.ID, Slug: s.Slug.String(), Name: s.Name}, nil
}

func (a *serviceCheckerAdapter) ListByProject(ctx context.Context, orgID, projectID uuid.UUID) ([]*binding.ServiceSummary, error) {
	list, err := a.repo.ListByProject(ctx, orgID, projectID, nil, "")
	if err != nil {
		return nil, err
	}
	summaries := make([]*binding.ServiceSummary, len(list))
	for i, s := range list {
		summaries[i] = &binding.ServiceSummary{ID: s.ID, Slug: s.Slug.String(), Name: s.Name}
	}
	return summaries, nil
}

type Runtime struct {
	HTTPServer   *http.Server
	OutboxWorker *worker.OutboxWorker
	ExpiryWorker *worker.ExpiryWorker
	DriftWorker  *worker.DriftWorker
}

func New(cfg config.Config, db *pgxpool.Pool, logger *slog.Logger) *http.Server {
	rt, err := buildRuntime(cfg, db, logger, false)
	if err != nil {
		if logger != nil {
			logger.Warn("server runtime initialized with warning", slog.String("error", err.Error()))
		}
	}
	return rt.HTTPServer
}

// NewRuntime wires all HTTP handlers and background workers using shared domain services.
func NewRuntime(cfg config.Config, db *pgxpool.Pool, logger *slog.Logger) (*Runtime, error) {
	return buildRuntime(cfg, db, logger, true)
}

// NewWorkers constructs standalone OutboxWorker and ExpiryWorker instances for cmd/worker.
func NewWorkers(cfg config.Config, db *pgxpool.Pool, logger *slog.Logger) (*worker.OutboxWorker, *worker.ExpiryWorker, error) {
	rt, err := buildRuntime(cfg, db, logger, true)
	if err != nil {
		return nil, nil, err
	}
	return rt.OutboxWorker, rt.ExpiryWorker, nil
}

func buildRuntime(cfg config.Config, db *pgxpool.Pool, logger *slog.Logger, strictCipher bool) (*Runtime, error) {
	mux := http.NewServeMux()

	mockProv := secretprovider.NewMockProvider()
	providers := []secretprovider.SecretProvider{mockProv}
	defaultProviderType := mockProv.Name()
	openBaoConfigured := cfg.OpenBaoAddr != "" && !cfg.OpenBaoToken.IsEmpty()
	if openBaoConfigured {
		openBaoProv, err := secretprovider.NewOpenBaoProvider(cfg.OpenBaoAddr, cfg.OpenBaoToken.Expose(), cfg.OpenBaoTimeout)
		if err != nil {
			if strictCipher {
				return nil, err
			}
			if logger != nil {
				logger.Warn("failed to initialize OpenBao provider; falling back to mock provider", slog.String("error", err.Error()))
			}
		} else {
			providers = append(providers, openBaoProv)
			defaultProviderType = openBaoProv.Name()
		}
	}
	providerRegistry := secretprovider.NewRegistry(defaultProviderType, providers...)

	mux.HandleFunc("GET /health", health.Handler)
	mux.HandleFunc("GET /ready", health.ReadyHandler(db, providerRegistry))

	txManager := database.NewTxManager(db)

	auditRepo := audit.NewPostgresRepository(txManager)
	auditSvc := audit.NewService(auditRepo, txManager)
	auditHandler := audit.NewHandler(auditSvc)
	auditHandler.RegisterRoutes(mux)

	accessRepo := access.NewPostgresRepository(txManager)
	accessReqRepo := access.NewPostgresAccessRequestRepository(txManager)
	accessOutbox := access.NewPostgresOutboxEnqueuer(txManager)
	dynamicLeaseStore := access.NewPostgresDynamicLeaseStore(txManager)
	breakGlassRepo := access.NewPostgresBreakGlassRepository(txManager)
	authorizer := access.NewAuthorizer(accessRepo)
	accessSvc := access.NewServiceWithTemporaryAccess(accessRepo, accessReqRepo, authorizer, auditSvc, accessOutbox, txManager).
		WithDynamicLeases(providerRegistry, dynamicLeaseStore).
		WithBreakGlass(breakGlassRepo, cfg.BreakGlassMaxMinutes)
	accessHandler := access.NewHandler(accessSvc)
	accessHandler.RegisterRoutes(mux)

	orgRepo := organization.NewPostgresRepository(txManager)
	orgSvc := organization.NewService(orgRepo, authorizer, auditSvc, txManager)
	orgHandler := organization.NewHandler(orgSvc)
	orgHandler.RegisterRoutes(mux)

	userRepo := user.NewPostgresRepository(txManager)
	sessionRepo := auth.NewPostgresSessionRepository(txManager)
	tokenRepo := auth.NewPostgresTokenRepository(txManager)
	membershipResolver := auth.NewPostgresMembershipResolver(txManager)

	authSvc := auth.NewService(
		orgRepo,
		userRepo,
		accessRepo,
		sessionRepo,
		tokenRepo,
		membershipResolver,
		auditSvc,
		txManager,
	)
	authHandler := auth.NewHandler(authSvc, userRepo)
	authHandler.RegisterRoutes(mux)

	userSvc := user.NewService(userRepo, authorizer, auditSvc, accessSvc, authSvc, txManager)
	userHandler := user.NewHandler(userSvc)
	userHandler.RegisterRoutes(mux)

	teamRepo := team.NewPostgresRepository(txManager)
	teamSvc := team.NewService(teamRepo, userRepo, authorizer, auditSvc, txManager)
	teamHandler := team.NewHandler(teamSvc)
	teamHandler.RegisterRoutes(mux)

	envRepo := environment.NewPostgresRepository(txManager)
	envSvc := environment.NewService(envRepo, authorizer, auditSvc, txManager)
	envHandler := environment.NewHandler(envSvc)
	envHandler.RegisterRoutes(mux)

	projRepo := project.NewPostgresRepository(txManager)
	projSvc := project.NewService(projRepo, envRepo, authorizer, auditSvc, txManager)
	projHandler := project.NewHandler(projSvc)
	projHandler.RegisterRoutes(mux)

	resRepo := resource.NewPostgresRepository(txManager)
	resSvc := resource.NewService(resRepo, teamRepo, authorizer, auditSvc, txManager)
	resHandler := resource.NewHandler(resSvc)
	resHandler.RegisterRoutes(mux)

	svcRepo := service.NewPostgresRepository(txManager)
	bindingRepo := binding.NewPostgresRepository(txManager)
	bindingSvc := binding.NewService(bindingRepo, &serviceCheckerAdapter{repo: svcRepo}, resRepo, authorizer, auditSvc, txManager)
	bindingHandler := binding.NewHandler(bindingSvc)
	bindingHandler.RegisterRoutes(mux)

	svcSvc := service.NewService(svcRepo, teamRepo, envRepo, bindingRepo, auditRepo, authorizer, auditSvc, txManager)
	svcHandler := service.NewHandler(svcSvc)
	svcHandler.RegisterRoutes(mux)

	configRepo := configitem.NewPostgresRepository(txManager)
	configSvc := configitem.NewService(configRepo, svcRepo, envRepo, authorizer, auditSvc, txManager)
	configHandler := configitem.NewHandler(configSvc)
	configHandler.RegisterRoutes(mux)

	secretRefRepo := secretref.NewPostgresRepository(txManager)
	secretLeaseRepo := secretref.NewPostgresLeaseRepository(txManager)
	secretRefSvc := secretref.NewService(secretRefRepo, envRepo, resRepo, svcRepo, providerRegistry, authorizer, auditSvc, txManager).
		WithLeaseRepository(secretLeaseRepo)
	secretRefHandler := secretref.NewHandler(secretRefSvc)
	secretRefHandler.RegisterRoutes(mux)

	impactRepo := impact.NewPostgresRepository(txManager)
	impactAnalyzer := impact.NewAnalyzer(impactRepo, svcRepo, resRepo, secretRefRepo, envRepo, teamRepo)

	approvalRepo := approval.NewPostgresRepository(txManager)
	approvalSvc := approval.NewService(approvalRepo)

	changeRepo := change.NewPostgresRepository(txManager)
	outboxEnqueuer := change.NewPostgresOutboxEnqueuer(txManager)
	changeSvc := change.NewService(
		changeRepo,
		approvalSvc,
		impactAnalyzer,
		configSvc,
		configRepo,
		resSvc,
		secretRefSvc,
		envRepo,
		authorizer,
		auditSvc,
		outboxEnqueuer,
		txManager,
	)
	changeHandler := change.NewHandler(changeSvc)
	changeHandler.RegisterRoutes(mux)

	var envelopeCipher *crypto.EnvelopeCipher
	var cipherErr error
	if cfg.MasterKeyHex != "" {
		c, err := crypto.NewEnvelopeCipher(cfg.MasterKeyHex)
		if err != nil {
			if strictCipher {
				return nil, err
			}
			cipherErr = err
			if logger != nil {
				logger.Warn("invalid master key hex; envelope encryption disabled", slog.String("error", err.Error()))
			}
		} else {
			envelopeCipher = c
		}
	}

	notifRepo := notification.NewPostgresRepository(txManager)
	notifSvc := notification.NewService(
		notifRepo,
		txManager,
		authorizer,
		teamRepo,
		userRepo,
		auditSvc,
		envelopeCipher,
		notification.NewSMTPSender(cfg.SMTPHost, cfg.SMTPPort, cfg.SMTPFrom),
		notification.NewHTTPWebhookDispatcher(notification.DefaultWebhookTimeout),
		logger,
	)
	notifHandler := notification.NewHandler(notifSvc)
	notifHandler.RegisterRoutes(mux)

	integrationsHandler := NewIntegrationsHandler(authorizer, providerRegistry, openBaoConfigured, cfg)
	integrationsHandler.RegisterRoutes(mux)

	runtimeRepo := runtime.NewPostgresRepository(txManager)
	runtimeSvc := runtime.NewService(runtimeRepo, authorizer, providerRegistry, auditSvc)
	runtimeHandler := runtime.NewHandler(runtimeSvc)
	runtimeHandler.RegisterRoutes(mux)

	telemetryRepo := telemetry.NewPostgresRepository(txManager)
	telemetryOutbox := telemetry.NewPostgresOutboxEnqueuer(txManager)
	telemetrySvc := telemetry.NewService(telemetryRepo, runtimeRepo, authorizer, telemetryOutbox, txManager).
		WithAuditService(auditSvc)
	telemetryHandler := telemetry.NewHandler(telemetrySvc)
	telemetryHandler.RegisterRoutes(mux)

	changeSvc.WithTelemetry(telemetrySvc)

	outboxWorker := worker.NewOutboxWorker(notifSvc, cfg.WorkerPollInterval, 20, logger)
	expiryWorker := worker.NewExpiryWorker(accessSvc, 30*time.Second, logger)
	driftWorker := worker.NewDriftWorker(
		telemetrySvc,
		30*time.Second,
		time.Duration(cfg.HeartbeatStaleSeconds)*time.Second,
		time.Duration(cfg.RolloutStallMinutes)*time.Minute,
		logger,
	)

	handler := httputil.Chain(
		mux,
		httputil.RecoverMiddleware(logger),
		httputil.RequestIDMiddleware,
		httputil.LoggerMiddleware(logger),
		auth.AuthenticateMiddleware(authSvc),
		auth.CSRFMiddleware(),
	)

	return &Runtime{
		HTTPServer: &http.Server{
			Addr:              ":" + cfg.Port,
			Handler:           handler,
			ReadHeaderTimeout: 5 * time.Second,
		},
		OutboxWorker: outboxWorker,
		ExpiryWorker: expiryWorker,
		DriftWorker:  driftWorker,
	}, cipherErr
}
