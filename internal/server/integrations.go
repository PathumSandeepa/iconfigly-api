package server

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/access"
	"github.com/PathumSandeepa/iconfigly-api/internal/config"
	"github.com/PathumSandeepa/iconfigly-api/internal/secretprovider"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/httputil"
)

const integrationProbeTimeout = 2 * time.Second

// OpenBaoIntegrationStatus reports connectivity and mount capabilities for OpenBao.
type OpenBaoIntegrationStatus struct {
	Provider      string            `json:"provider"`
	Configured    bool              `json:"configured"`
	Address       string            `json:"address"`
	Status        string            `json:"status"`
	Healthy       bool              `json:"healthy"`
	Engines       []string          `json:"engines"`
	EnabledMounts map[string]string `json:"enabled_mounts"`
}

// SMTPIntegrationStatus reports connectivity and configuration for SMTP notifications.
type SMTPIntegrationStatus struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	From    string `json:"from"`
	Status  string `json:"status"`
	Healthy bool   `json:"healthy"`
}

// IntegrationsStatus represents the live connectivity status of external control-plane adapters.
type IntegrationsStatus struct {
	OpenBao OpenBaoIntegrationStatus `json:"openbao"`
	SMTP    SMTPIntegrationStatus    `json:"smtp"`
}

type tcpDialFunc func(ctx context.Context, addr string) error

// IntegrationsHandler serves live integration status diagnostics for Phase 3 dashboards.
type IntegrationsHandler struct {
	authorizer        *access.Authorizer
	secretProv        secretprovider.SecretProvider
	openBaoConfigured bool
	openBaoAddr       string
	smtpHost          string
	smtpPort          int
	smtpFrom          string
	dialTCP           tcpDialFunc
}

// NewIntegrationsHandler constructs an IntegrationsHandler wired with the active SecretProvider and config.
func NewIntegrationsHandler(
	authorizer *access.Authorizer,
	secretProv secretprovider.SecretProvider,
	openBaoConfigured bool,
	cfg config.Config,
) *IntegrationsHandler {
	dialer := &net.Dialer{Timeout: integrationProbeTimeout}
	return &IntegrationsHandler{
		authorizer:        authorizer,
		secretProv:        secretProv,
		openBaoConfigured: openBaoConfigured,
		openBaoAddr:       cfg.OpenBaoAddr,
		smtpHost:          cfg.SMTPHost,
		smtpPort:          cfg.SMTPPort,
		smtpFrom:          cfg.SMTPFrom,
		dialTCP: func(ctx context.Context, addr string) error {
			conn, err := dialer.DialContext(ctx, "tcp", addr)
			if err != nil {
				return err
			}
			_ = conn.Close()
			return nil
		},
	}
}

// RegisterRoutes registers integration status HTTP routes on mux.
func (h *IntegrationsHandler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/integrations/status", h.HandleGetStatus)
}

// HandleGetStatus probes OpenBao and SMTP concurrently and returns sanitized health status.
func (h *IntegrationsHandler) HandleGetStatus(w http.ResponseWriter, r *http.Request) {
	actor, ok := access.ActorFromContext(r.Context())
	if !ok {
		httputil.WriteProblem(w, r, apperror.Unauthorized("authentication required"))
		return
	}

	if err := h.authorizer.Require(
		r.Context(),
		actor,
		access.VerbCatalogRead,
		access.NewOrgScope(actor.OrganizationID),
	); err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), integrationProbeTimeout)
	defer cancel()

	var (
		secretErr error
		smtpErr   error
		wg        sync.WaitGroup
	)

	wg.Add(2)
	go func() {
		defer wg.Done()
		if h.secretProv == nil {
			secretErr = apperror.Unavailable("secret provider not configured", nil)
			return
		}
		secretErr = h.secretProv.Ping(ctx)
	}()
	go func() {
		defer wg.Done()
		if h.smtpHost == "" || h.smtpPort <= 0 {
			smtpErr = apperror.Unavailable("smtp not configured", nil)
			return
		}
		smtpErr = h.dialTCP(ctx, net.JoinHostPort(h.smtpHost, strconv.Itoa(h.smtpPort)))
	}()
	wg.Wait()

	providerName := "NONE"
	if h.secretProv != nil {
		providerName = strings.ToUpper(h.secretProv.Name())
	}

	openBaoStatus := "unreachable"
	openBaoHealthy := secretErr == nil && h.secretProv != nil
	if !h.openBaoConfigured && providerName != "OPENBAO" {
		openBaoStatus = "mock"
		if !openBaoHealthy {
			openBaoStatus = "unreachable"
		}
	} else if openBaoHealthy {
		openBaoStatus = "connected"
	}

	smtpStatus := "unreachable"
	smtpHealthy := smtpErr == nil
	if smtpHealthy {
		smtpStatus = "connected"
	}

	resp := IntegrationsStatus{
		OpenBao: OpenBaoIntegrationStatus{
			Provider:   providerName,
			Configured: h.openBaoConfigured,
			Address:    h.openBaoAddr,
			Status:     openBaoStatus,
			Healthy:    openBaoHealthy,
			Engines:    []string{"kv_v2", "database"},
			EnabledMounts: map[string]string{
				"kv_v2":    "secret/",
				"database": "database/",
			},
		},
		SMTP: SMTPIntegrationStatus{
			Host:    h.smtpHost,
			Port:    h.smtpPort,
			From:    h.smtpFrom,
			Status:  smtpStatus,
			Healthy: smtpHealthy,
		},
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[IntegrationsStatus]{Data: resp})
}
