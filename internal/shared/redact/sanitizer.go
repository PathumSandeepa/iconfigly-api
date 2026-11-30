package redact

import "strings"

var sensitiveKeySubstrings = []string{
	"password",
	"secret",
	"token",
	"private_key",
	"credential",
	"authorization",
	"api_key",
	"apikey",
	"passwd",
}

// IsSensitiveKey reports whether key matches any case-insensitive sensitive
// credential pattern and must have its value masked.
func IsSensitiveKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	if lower == "" {
		return false
	}
	for _, substr := range sensitiveKeySubstrings {
		if strings.Contains(lower, substr) {
			return true
		}
	}
	return false
}

// SanitizeMap returns a deep-cloned copy of input with sensitive keys and
// SecretString values replaced by RedactedPlaceholder. It never mutates input.
func SanitizeMap(input map[string]any) map[string]any {
	if len(input) == 0 {
		return map[string]any{}
	}

	out := make(map[string]any, len(input))
	for k, v := range input {
		if IsSensitiveKey(k) {
			out[k] = RedactedPlaceholder
			continue
		}
		out[k] = sanitizeValue(v)
	}
	return out
}

func sanitizeValue(val any) any {
	switch typed := val.(type) {
	case nil:
		return nil
	case SecretString:
		return RedactedPlaceholder
	case *SecretString:
		if typed == nil {
			return nil
		}
		return RedactedPlaceholder
	case map[string]any:
		return SanitizeMap(typed)
	case map[string]string:
		out := make(map[string]any, len(typed))
		for k, v := range typed {
			if IsSensitiveKey(k) {
				out[k] = RedactedPlaceholder
			} else {
				out[k] = v
			}
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = sanitizeValue(item)
		}
		return out
	case []map[string]any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = SanitizeMap(item)
		}
		return out
	case []SecretString:
		out := make([]string, len(typed))
		for i := range typed {
			out[i] = RedactedPlaceholder
		}
		return out
	default:
		return val
	}
}
