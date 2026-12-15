package telemetry

import (
	"testing"

	"github.com/PathumSandeepa/iconfigly-api/internal/runtime"
)

func TestEvaluateDrift(t *testing.T) {
	tests := []struct {
		name        string
		expected    runtime.VersionVector
		actual      runtime.VersionVector
		wantStatus  DriftStatus
		wantReasons []DriftReason
	}{
		{
			name: "in sync across all dimensions",
			expected: runtime.VersionVector{
				ConfigVersion:    15,
				ResourceVersions: map[string]int{"payments-db": 2, "payment-cache": 1},
				SecretVersions:   map[string]int{"DB_PASSWORD": 3},
			},
			actual: runtime.VersionVector{
				ConfigVersion:    15,
				ResourceVersions: map[string]int{"payments-db": 2, "payment-cache": 1},
				SecretVersions:   map[string]int{"DB_PASSWORD": 3},
			},
			wantStatus:  DriftInSync,
			wantReasons: []DriftReason{},
		},
		{
			name: "config version drift",
			expected: runtime.VersionVector{
				ConfigVersion:    15,
				ResourceVersions: map[string]int{"payments-db": 2},
				SecretVersions:   map[string]int{"DB_PASSWORD": 3},
			},
			actual: runtime.VersionVector{
				ConfigVersion:    14,
				ResourceVersions: map[string]int{"payments-db": 2},
				SecretVersions:   map[string]int{"DB_PASSWORD": 3},
			},
			wantStatus: DriftDrifted,
			wantReasons: []DriftReason{
				{Dimension: DimensionServiceConfig, Key: "config_version", Expected: 15, Actual: 14},
			},
		},
		{
			name: "resource metadata drift",
			expected: runtime.VersionVector{
				ConfigVersion:    15,
				ResourceVersions: map[string]int{"payments-db": 3, "payment-cache": 1},
				SecretVersions:   map[string]int{},
			},
			actual: runtime.VersionVector{
				ConfigVersion:    15,
				ResourceVersions: map[string]int{"payments-db": 2, "payment-cache": 1},
				SecretVersions:   map[string]int{},
			},
			wantStatus: DriftDrifted,
			wantReasons: []DriftReason{
				{Dimension: DimensionResourceMetadata, Key: "payments-db", Expected: 3, Actual: 2},
			},
		},
		{
			name: "secret ref drift including missing secret version",
			expected: runtime.VersionVector{
				ConfigVersion:    15,
				ResourceVersions: map[string]int{},
				SecretVersions:   map[string]int{"DB_PASSWORD": 2, "REDIS_AUTH_TOKEN": 4},
			},
			actual: runtime.VersionVector{
				ConfigVersion:    15,
				ResourceVersions: map[string]int{},
				SecretVersions:   map[string]int{"DB_PASSWORD": 1},
			},
			wantStatus: DriftDrifted,
			wantReasons: []DriftReason{
				{Dimension: DimensionSecretRef, Key: "DB_PASSWORD", Expected: 2, Actual: 1},
				{Dimension: DimensionSecretRef, Key: "REDIS_AUTH_TOKEN", Expected: 4, Actual: 0},
			},
		},
		{
			name: "multi-dimensional drift",
			expected: runtime.VersionVector{
				ConfigVersion:    5,
				ResourceVersions: map[string]int{"payments-db": 2},
				SecretVersions:   map[string]int{"DB_PASSWORD": 3},
			},
			actual: runtime.VersionVector{
				ConfigVersion:    4,
				ResourceVersions: map[string]int{"payments-db": 1},
				SecretVersions:   map[string]int{"DB_PASSWORD": 2},
			},
			wantStatus: DriftDrifted,
			wantReasons: []DriftReason{
				{Dimension: DimensionServiceConfig, Key: "config_version", Expected: 5, Actual: 4},
				{Dimension: DimensionResourceMetadata, Key: "payments-db", Expected: 2, Actual: 1},
				{Dimension: DimensionSecretRef, Key: "DB_PASSWORD", Expected: 3, Actual: 2},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotStatus, gotReasons := EvaluateDrift(tc.expected, tc.actual)
			if gotStatus != tc.wantStatus {
				t.Fatalf("expected status %s, got %s", tc.wantStatus, gotStatus)
			}
			if len(gotReasons) != len(tc.wantReasons) {
				t.Fatalf("expected %d drift reasons, got %d: %+v", len(tc.wantReasons), len(gotReasons), gotReasons)
			}
			for i := range tc.wantReasons {
				if gotReasons[i] != tc.wantReasons[i] {
					t.Fatalf("reason[%d]: expected %+v, got %+v", i, tc.wantReasons[i], gotReasons[i])
				}
			}
		})
	}
}

func TestCalculateRolloutPercentage(t *testing.T) {
	tests := []struct {
		name    string
		updated int
		active  int
		want    int
	}{
		{name: "zero active instances returns 100", updated: 0, active: 0, want: 100},
		{name: "partial rollout floors percentage", updated: 2, active: 3, want: 66},
		{name: "full rollout returns 100", updated: 4, active: 4, want: 100},
		{name: "zero updated of 3 active returns 0", updated: 0, active: 3, want: 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := CalculateRolloutPercentage(tc.updated, tc.active); got != tc.want {
				t.Fatalf("CalculateRolloutPercentage(%d, %d) = %d, want %d", tc.updated, tc.active, got, tc.want)
			}
		})
	}
}
