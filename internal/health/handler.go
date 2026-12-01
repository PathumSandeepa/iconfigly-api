package health

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/httputil"
	"github.com/PathumSandeepa/iconfigly-api/internal/version"
)

const readinessTimeout = 2 * time.Second

// Pinger probes the liveness/reachability of an external dependency.
type Pinger interface {
	Ping(ctx context.Context) error
}

// NamedPinger probes a named external dependency (such as OpenBao or MockProvider).
type NamedPinger interface {
	Pinger
	Name() string
}

func Handler(w http.ResponseWriter, r *http.Request) {
	httputil.WriteJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"service": "iconfigly-api",
		"version": version.Current(),
	})
}

// ReadyHandler probes PostgreSQL and the active secret provider concurrently
// within a 2-second timeout, returning 200 OK only when both are reachable.
func ReadyHandler(db Pinger, secretProv NamedPinger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), readinessTimeout)
		defer cancel()

		var (
			dbErr   error
			provErr error
			wg      sync.WaitGroup
		)

		wg.Add(2)
		go func() {
			defer wg.Done()
			if db == nil {
				dbErr = errors.New("database pinger is nil")
				return
			}
			dbErr = db.Ping(ctx)
		}()
		go func() {
			defer wg.Done()
			if secretProv == nil {
				provErr = errors.New("secret provider is nil")
				return
			}
			provErr = secretProv.Ping(ctx)
		}()
		wg.Wait()

		if dbErr != nil {
			httputil.WriteProblem(w, r, apperror.Unavailable("database is not reachable", dbErr))
			return
		}
		if provErr != nil {
			httputil.WriteProblem(w, r, apperror.Unavailable("secret provider is not reachable or sealed", provErr))
			return
		}

		httputil.WriteJSON(w, http.StatusOK, map[string]string{
			"status":          "ready",
			"database":        "connected",
			"secret_provider": strings.ToLower(secretProv.Name()) + ":connected",
		})
	}
}
