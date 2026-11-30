package redact

import (
	"encoding/json"
	"log/slog"
)

// RedactedPlaceholder is the fixed placeholder emitted whenever a SecretString
// or sensitive metadata value is formatted, serialized, or logged.
const RedactedPlaceholder = "[REDACTED]"

// SecretString wraps a sensitive string value so accidental formatting,
// JSON/text marshaling, or structured logging always yields "[REDACTED]".
// Raw access is only possible via an explicit Expose() call.
type SecretString struct {
	val string
}

// NewSecretString wraps a raw secret string in a zero-leakage SecretString.
func NewSecretString(raw string) SecretString {
	return SecretString{val: raw}
}

// String implements fmt.Stringer and always returns "[REDACTED]".
func (s SecretString) String() string {
	return RedactedPlaceholder
}

// GoString implements fmt.GoStringer (%#v) and always returns "[REDACTED]".
func (s SecretString) GoString() string {
	return RedactedPlaceholder
}

// MarshalJSON implements json.Marshaler and always serializes "[REDACTED]".
func (s SecretString) MarshalJSON() ([]byte, error) {
	return json.Marshal(RedactedPlaceholder)
}

// MarshalText implements encoding.TextMarshaler and always serializes "[REDACTED]".
func (s SecretString) MarshalText() ([]byte, error) {
	return []byte(RedactedPlaceholder), nil
}

// LogValue implements slog.LogValuer and always logs "[REDACTED]".
func (s SecretString) LogValue() slog.Value {
	return slog.StringValue(RedactedPlaceholder)
}

// Expose returns the underlying raw secret value. Callers should invoke this
// only at the final authenticated transport boundary.
func (s SecretString) Expose() string {
	return s.val
}

// IsEmpty reports whether the wrapped secret value is empty.
func (s SecretString) IsEmpty() bool {
	return s.val == ""
}
