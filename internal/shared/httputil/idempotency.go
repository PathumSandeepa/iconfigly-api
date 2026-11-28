package httputil

import (
	"net/http"

	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
)

const (
	// IdempotencyKeyHeader is the HTTP header used by clients to make mutating requests idempotent.
	IdempotencyKeyHeader    = "Idempotency-Key"
	idempotencyKeyMinLength = 8
	idempotencyKeyMaxLength = 128
)

// ExtractIdempotencyKey reads and validates the optional Idempotency-Key HTTP header.
// When omitted or empty, it returns an empty string so each endpoint can apply its own
// fallback policy (for example generating a UUIDv7 or requiring the header).
// When present, it enforces 8 to 128 printable non-whitespace ASCII characters.
func ExtractIdempotencyKey(r *http.Request) (string, error) {
	if r == nil {
		return "", nil
	}

	raw := r.Header.Get(IdempotencyKeyHeader)
	if raw == "" {
		return "", nil
	}

	if len(raw) < idempotencyKeyMinLength || len(raw) > idempotencyKeyMaxLength {
		return "", apperror.Validation("invalid idempotency key", map[string]string{
			IdempotencyKeyHeader: "must be between 8 and 128 characters",
		})
	}

	for i := 0; i < len(raw); i++ {
		if !isPrintableASCII(raw[i]) {
			return "", apperror.Validation("invalid idempotency key", map[string]string{
				IdempotencyKeyHeader: "must contain only printable non-whitespace ASCII characters",
			})
		}
	}

	return raw, nil
}

func isPrintableASCII(b byte) bool {
	return b >= 0x21 && b <= 0x7e
}
