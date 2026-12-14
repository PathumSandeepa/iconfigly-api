package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/shared/redact"
	"github.com/google/uuid"
)

type BundleQuery struct {
	Project        string
	Service        string
	Environment    string
	ResolveSecrets bool
	IfNoneMatch    string
}

type VersionVector struct {
	ConfigVersion    int            `json:"config_version"`
	ResourceVersions map[string]int `json:"resource_versions"`
	SecretVersions   map[string]int `json:"secret_versions"`
}

type ResourceBindingEnv struct {
	ResourceID         uuid.UUID      `json:"resource_id"`
	Slug               string         `json:"slug"`
	ResourceType       string         `json:"resource_type"`
	AccessMode         string         `json:"access_mode"`
	Version            int            `json:"version"`
	ConnectionMetadata map[string]any `json:"connection_metadata"`
}

type RuntimeBundle struct {
	ServiceID       uuid.UUID                      `json:"service_id"`
	EnvironmentID   uuid.UUID                      `json:"environment_id"`
	ProjectSlug     string                         `json:"project_slug"`
	ServiceSlug     string                         `json:"service_slug"`
	EnvironmentSlug string                         `json:"environment_slug"`
	ETag            string                         `json:"etag"`
	VersionVector   VersionVector                  `json:"version_vector"`
	Configs         map[string]string              `json:"configs"`
	Resources       map[string]map[string]any      `json:"resources"`
	Secrets         map[string]redact.SecretString `json:"secrets"`
	FlatEnv         map[string]redact.SecretString `json:"flat_env"`
	GeneratedAt     time.Time                      `json:"generated_at"`
}

func (b *RuntimeBundle) ComputeETag() string {
	return ComputeVersionVectorETag(b.ServiceID, b.EnvironmentID, b.VersionVector)
}

func ComputeVersionVectorETag(serviceID, envID uuid.UUID, vv VersionVector) string {
	var builder strings.Builder
	builder.WriteString(serviceID.String())
	builder.WriteByte('|')
	builder.WriteString(envID.String())
	builder.WriteByte('|')
	builder.WriteString(strconv.Itoa(vv.ConfigVersion))
	builder.WriteByte('|')

	writeSortedVersionMap(&builder, vv.ResourceVersions)
	builder.WriteByte('|')
	writeSortedVersionMap(&builder, vv.SecretVersions)

	sum := sha256.Sum256([]byte(builder.String()))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func writeSortedVersionMap(builder *strings.Builder, versions map[string]int) {
	if len(versions) == 0 {
		return
	}

	keys := make([]string, 0, len(versions))
	for k := range versions {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	for i, k := range keys {
		if i > 0 {
			builder.WriteByte(',')
		}
		builder.WriteString(k)
		builder.WriteByte('=')
		builder.WriteString(strconv.Itoa(versions[k]))
	}
}

func NormalizeEnvKey(resourceSlug, metadataKey string) string {
	prefix := normalizeEnvSegment(resourceSlug)
	suffix := normalizeEnvSegment(metadataKey)
	if prefix == "" {
		return suffix
	}
	if suffix == "" {
		return prefix
	}
	return prefix + "_" + suffix
}

func normalizeEnvSegment(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}

	var out strings.Builder
	lastUnderscore := false
	for _, r := range strings.ToUpper(trimmed) {
		isAlnum := (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if isAlnum {
			out.WriteRune(r)
			lastUnderscore = false
			continue
		}
		if !lastUnderscore && out.Len() > 0 {
			out.WriteByte('_')
			lastUnderscore = true
		}
	}

	return strings.Trim(out.String(), "_")
}

func FormatMetadataValue(raw any) (string, bool) {
	if raw == nil {
		return "", false
	}

	switch v := raw.(type) {
	case string:
		return v, true
	case bool:
		return strconv.FormatBool(v), true
	case int:
		return strconv.Itoa(v), true
	case int64:
		return strconv.FormatInt(v, 10), true
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), true
	case json.Number:
		return v.String(), true
	default:
		encoded, err := json.Marshal(v)
		if err != nil {
			return fmt.Sprintf("%v", v), true
		}
		return string(encoded), true
	}
}

func FormatHTTPETag(etag string) string {
	trimmed := strings.TrimSpace(etag)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "\"") && strings.HasSuffix(trimmed, "\"") {
		return trimmed
	}
	return "\"" + trimmed + "\""
}

func ETagMatches(ifNoneMatch, expected string) bool {
	normalizedExpected := stripETagQuotes(expected)
	if normalizedExpected == "" || strings.TrimSpace(ifNoneMatch) == "" {
		return false
	}

	for _, candidate := range strings.Split(ifNoneMatch, ",") {
		trimmed := strings.TrimSpace(candidate)
		if trimmed == "*" {
			return true
		}
		if stripETagQuotes(trimmed) == normalizedExpected {
			return true
		}
	}
	return false
}

func stripETagQuotes(raw string) string {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.TrimPrefix(trimmed, "W/")
	trimmed = strings.TrimPrefix(trimmed, "w/")
	return strings.Trim(trimmed, "\"")
}
