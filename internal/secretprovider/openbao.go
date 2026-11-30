package secretprovider

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/redact"
)

const (
	defaultOpenBaoTimeout = 5 * time.Second
	defaultKVV2TTLSeconds = 3600
	rotatedSecretLength   = 32
	rotatedSecretAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+"
)

type parsedOpenBaoURI struct {
	engineType string
	mount      string
	secretPath string
	field      string
	roleName   string
}

// OpenBaoProvider is a production hexagonal adapter communicating with OpenBao's
// Vault-compatible HTTP v1 API using Go's standard library net/http client.
type OpenBaoProvider struct {
	baseURL    string
	token      redact.SecretString
	httpClient *http.Client
}

// NewOpenBaoProvider validates configuration and constructs an OpenBaoProvider.
func NewOpenBaoProvider(baseURL, token string, timeout time.Duration) (*OpenBaoProvider, error) {
	trimmedURL := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmedURL == "" {
		return nil, apperror.Validation("invalid OpenBao base URL", map[string]string{
			"base_url": "is required",
		})
	}
	parsedURL, err := url.Parse(trimmedURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		return nil, apperror.Validation("invalid OpenBao base URL", map[string]string{
			"base_url": "must be a valid http:// or https:// URL",
		})
	}

	if strings.TrimSpace(token) == "" {
		return nil, apperror.Validation("invalid OpenBao token", map[string]string{
			"token": "is required",
		})
	}

	if timeout <= 0 {
		timeout = defaultOpenBaoTimeout
	}

	return &OpenBaoProvider{
		baseURL: trimmedURL,
		token:   redact.NewSecretString(token),
		httpClient: &http.Client{
			Timeout: timeout,
		},
	}, nil
}

// Name returns the canonical provider type identifier ("OPENBAO").
func (p *OpenBaoProvider) Name() string {
	return ProviderTypeOpenBao
}

// String implements fmt.Stringer without exposing the unexported OpenBao token field.
func (p *OpenBaoProvider) String() string {
	return fmt.Sprintf("OpenBaoProvider{baseURL:%s, token:%s}", p.baseURL, redact.RedactedPlaceholder)
}

// GoString implements fmt.GoStringer (%#v) without exposing the unexported OpenBao token field.
func (p *OpenBaoProvider) GoString() string {
	return p.String()
}

// Format implements fmt.Formatter so %+v never falls back to reflecting unexported token fields.
func (p *OpenBaoProvider) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, p.String())
}

// Ping verifies that the OpenBao server is initialized, unsealed, and reachable.
func (p *OpenBaoProvider) Ping(ctx context.Context) error {
	resp, _, err := p.doRequest(ctx, http.MethodGet, "/v1/sys/health", nil)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return apperror.Internal(fmt.Errorf("OpenBao health check returned status %d", resp.StatusCode))
	}
	return nil
}

// ValidateRef enforces canonical OpenBao KV v2 and Database Dynamic Secrets URI formats.
func (p *OpenBaoProvider) ValidateRef(_ context.Context, secretURI string) error {
	_, err := parseOpenBaoURI(secretURI)
	return err
}

// ResolveSecret fetches a version-pinned secret value from OpenBao KV v2 without leaking it.
func (p *OpenBaoProvider) ResolveSecret(ctx context.Context, secretURI string, versionHint int) (*ResolvedSecret, error) {
	parsed, err := parseOpenBaoURI(secretURI)
	if err != nil {
		return nil, err
	}
	if parsed.engineType != EngineTypeKVV2 {
		return nil, apperror.Validation("dynamic database secret refs must be resolved via IssueDynamicLease", map[string]string{
			"secret_uri": "must reference a KV_V2 secret path with #<field>",
		})
	}

	endpoint := fmt.Sprintf("/v1/%s/data/%s", parsed.mount, parsed.secretPath)
	if versionHint > 0 {
		endpoint = fmt.Sprintf("%s?version=%d", endpoint, versionHint)
	}

	resp, body, err := p.doRequest(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, translateOpenBaoError(resp.StatusCode)
	}

	var payload struct {
		Data struct {
			Data     map[string]any `json:"data"`
			Metadata struct {
				Version int `json:"version"`
			} `json:"metadata"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, apperror.Internal(fmt.Errorf("failed to parse OpenBao KV v2 response: %w", err))
	}

	rawFieldVal, exists := payload.Data.Data[parsed.field]
	if !exists || rawFieldVal == nil {
		return nil, apperror.NotFound("secret field in OpenBao")
	}

	strVal := fmt.Sprint(rawFieldVal)
	version := payload.Data.Metadata.Version
	if version < 1 {
		version = max(versionHint, 1)
	}

	return &ResolvedSecret{
		Value:           redact.NewSecretString(strVal),
		Version:         version,
		LeaseTTLSeconds: defaultKVV2TTLSeconds,
		EngineType:      EngineTypeKVV2,
	}, nil
}

// RotateSecret generates a 32-byte cryptographically random secret, preserves sibling fields
// at the KV v2 path, writes the new version to OpenBao, and returns the resulting version number.
func (p *OpenBaoProvider) RotateSecret(ctx context.Context, secretURI string, _ map[string]string) (int, error) {
	parsed, err := parseOpenBaoURI(secretURI)
	if err != nil {
		return 0, err
	}
	if parsed.engineType != EngineTypeKVV2 {
		return 0, apperror.Validation("dynamic database secret refs cannot be rotated via KV v2", map[string]string{
			"secret_uri": "must reference a KV_V2 secret path with #<field>",
		})
	}

	endpoint := fmt.Sprintf("/v1/%s/data/%s", parsed.mount, parsed.secretPath)
	existingData := make(map[string]any)

	getResp, getBody, err := p.doRequest(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	switch getResp.StatusCode {
	case http.StatusOK:
		var existing struct {
			Data struct {
				Data map[string]any `json:"data"`
			} `json:"data"`
		}
		if err := json.Unmarshal(getBody, &existing); err != nil {
			return 0, apperror.Internal(fmt.Errorf("failed to parse existing OpenBao KV v2 secret: %w", err))
		}
		for k, v := range existing.Data.Data {
			existingData[k] = v
		}
	case http.StatusNotFound:
		// Allow initial creation during rotation if the KV path has not been seeded yet.
	default:
		return 0, translateOpenBaoError(getResp.StatusCode)
	}

	newCredential, err := generateRandomCredential(rotatedSecretLength)
	if err != nil {
		return 0, apperror.Internal(fmt.Errorf("failed to generate cryptographic secret: %w", err))
	}
	existingData[parsed.field] = newCredential.Expose()

	postResp, postBody, err := p.doRequest(ctx, http.MethodPost, endpoint, map[string]any{
		"data": existingData,
	})
	if err != nil {
		return 0, err
	}
	if postResp.StatusCode != http.StatusOK && postResp.StatusCode != http.StatusCreated {
		return 0, translateOpenBaoError(postResp.StatusCode)
	}

	var writeResult struct {
		Data struct {
			Version int `json:"version"`
		} `json:"data"`
	}
	if err := json.Unmarshal(postBody, &writeResult); err != nil {
		return 0, apperror.Internal(fmt.Errorf("failed to parse OpenBao KV v2 rotation response: %w", err))
	}
	if writeResult.Data.Version < 1 {
		return 0, apperror.Internal(errors.New("OpenBao returned invalid secret version after rotation"))
	}

	return writeResult.Data.Version, nil
}

// IssueDynamicLease requests an ephemeral database credential lease from OpenBao.
func (p *OpenBaoProvider) IssueDynamicLease(ctx context.Context, secretURI string, ttl time.Duration) (*DynamicLease, error) {
	parsed, err := parseOpenBaoURI(secretURI)
	if err != nil {
		return nil, err
	}
	if parsed.engineType != EngineTypeDatabaseDynamic {
		return nil, apperror.Validation("invalid URI for dynamic database lease", map[string]string{
			"secret_uri": "must use openbao://database/creds/<role_name>",
		})
	}
	if ttl <= 0 {
		return nil, apperror.Validation("invalid lease ttl", map[string]string{
			"ttl": "must be greater than zero",
		})
	}

	endpoint := fmt.Sprintf("/v1/database/creds/%s?ttl=%s", url.PathEscape(parsed.roleName), strconv.Itoa(int(ttl.Seconds()))+"s")
	resp, body, err := p.doRequest(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, translateOpenBaoError(resp.StatusCode)
	}

	var payload struct {
		LeaseID       string `json:"lease_id"`
		LeaseDuration int    `json:"lease_duration"`
		Data          struct {
			Username string `json:"username"`
			Password string `json:"password"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, apperror.Internal(fmt.Errorf("failed to parse OpenBao dynamic credential response: %w", err))
	}
	if payload.LeaseID == "" || payload.Data.Username == "" || payload.Data.Password == "" {
		return nil, apperror.Internal(errors.New("OpenBao dynamic credential response missing required fields"))
	}

	effectiveTTL := payload.LeaseDuration
	if effectiveTTL <= 0 {
		effectiveTTL = int(ttl.Seconds())
	}

	return &DynamicLease{
		LeaseID:    payload.LeaseID,
		Username:   payload.Data.Username,
		Password:   redact.NewSecretString(payload.Data.Password),
		TTLSeconds: effectiveTTL,
		ExpiresAt:  time.Now().UTC().Add(time.Duration(effectiveTTL) * time.Second).Truncate(time.Microsecond),
	}, nil
}

// RevokeLease revokes an active OpenBao lease immediately via /v1/sys/leases/revoke.
func (p *OpenBaoProvider) RevokeLease(ctx context.Context, leaseID string) error {
	trimmed := strings.TrimSpace(leaseID)
	if trimmed == "" {
		return apperror.Validation("invalid lease id", map[string]string{
			"lease_id": "is required",
		})
	}

	resp, _, err := p.doRequest(ctx, http.MethodPut, "/v1/sys/leases/revoke", map[string]string{
		"lease_id": trimmed,
	})
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return translateOpenBaoError(resp.StatusCode)
	}

	return nil
}

func (p *OpenBaoProvider) doRequest(ctx context.Context, method, path string, bodyPayload any) (*http.Response, []byte, error) {
	var bodyReader io.Reader
	if bodyPayload != nil {
		encoded, err := json.Marshal(bodyPayload)
		if err != nil {
			return nil, nil, apperror.Internal(fmt.Errorf("failed to marshal OpenBao request body: %w", err))
		}
		bodyReader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, p.baseURL+path, bodyReader)
	if err != nil {
		return nil, nil, apperror.Internal(fmt.Errorf("failed to construct OpenBao request: %w", err))
	}
	req.Header.Set("X-Vault-Token", p.token.Expose())
	req.Header.Set("Accept", "application/json")
	if bodyPayload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, nil, apperror.Internal(fmt.Errorf("OpenBao request failed: %w", err))
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, nil, apperror.Internal(fmt.Errorf("failed to read OpenBao response: %w", err))
	}

	return resp, respBody, nil
}

func translateOpenBaoError(statusCode int) error {
	switch statusCode {
	case http.StatusNotFound:
		return apperror.NotFound("Secret path not found in OpenBao")
	case http.StatusForbidden, http.StatusUnauthorized:
		return apperror.Forbidden("OpenBao token lacks permission for path")
	case http.StatusBadRequest:
		return apperror.Validation("invalid OpenBao secret request", nil)
	default:
		return apperror.Internal(fmt.Errorf("openbao upstream status %d", statusCode))
	}
}

func parseOpenBaoURI(rawURI string) (*parsedOpenBaoURI, error) {
	trimmed := strings.TrimSpace(rawURI)
	if trimmed == "" {
		return nil, invalidSecretURI("is required")
	}

	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, invalidSecretURI("must be a valid URI")
	}
	if parsed.Scheme != openbaoScheme {
		return nil, invalidSecretURI("must use the openbao:// scheme")
	}
	if parsed.User != nil {
		return nil, invalidSecretURI("must not contain embedded user credentials")
	}
	if parsed.RawQuery != "" || parsed.ForceQuery {
		return nil, invalidSecretURI("must not contain query parameters")
	}
	if parsed.Host == "" {
		return nil, invalidSecretURI("must include a secret mount host (e.g. openbao://secret/...)")
	}

	trimmedPath := strings.Trim(parsed.Path, "/")
	if trimmedPath == "" {
		return nil, invalidSecretURI("must include a secret path")
	}
	parts := strings.Split(trimmedPath, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return nil, invalidSecretURI("contains an invalid path segment")
		}
	}

	if parsed.Host == "database" && len(parts) >= 1 && parts[0] == "creds" {
		if len(parts) != 2 || strings.TrimSpace(parsed.Fragment) != "" {
			return nil, invalidSecretURI("database dynamic credential URIs must follow openbao://database/creds/<role_name> without #<field>")
		}
		return &parsedOpenBaoURI{
			engineType: EngineTypeDatabaseDynamic,
			mount:      "database",
			roleName:   parts[1],
		}, nil
	}

	if len(parts) < 2 {
		return nil, invalidSecretURI("must follow openbao://<mount>/<environment>/<target>#<field>")
	}
	field := strings.TrimSpace(parsed.Fragment)
	if field == "" {
		return nil, invalidSecretURI("must specify a #<field> fragment")
	}

	// Normalize optional leading "data/" so both openbao://secret/uat/db#password and
	// openbao://secret/data/uat/db#password resolve to /v1/secret/data/uat/db.
	effectiveParts := parts
	if parts[0] == "data" && len(parts) >= 3 {
		effectiveParts = parts[1:]
	}

	return &parsedOpenBaoURI{
		engineType: EngineTypeKVV2,
		mount:      parsed.Host,
		secretPath: strings.Join(effectiveParts, "/"),
		field:      field,
	}, nil
}

func generateRandomCredential(length int) (redact.SecretString, error) {
	buf := make([]byte, length)
	maxIdx := big.NewInt(int64(len(rotatedSecretAlphabet)))
	for i := range buf {
		n, err := rand.Int(rand.Reader, maxIdx)
		if err != nil {
			return redact.SecretString{}, err
		}
		buf[i] = rotatedSecretAlphabet[n.Int64()]
	}
	return redact.NewSecretString(string(buf)), nil
}
