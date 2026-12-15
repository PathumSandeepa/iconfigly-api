package telemetry

import (
	"slices"

	"github.com/PathumSandeepa/iconfigly-api/internal/runtime"
)

func EvaluateDrift(expected, actual runtime.VersionVector) (DriftStatus, []DriftReason) {
	reasons := make([]DriftReason, 0)

	if actual.ConfigVersion != expected.ConfigVersion {
		reasons = append(reasons, DriftReason{
			Dimension: DimensionServiceConfig,
			Key:       "config_version",
			Expected:  expected.ConfigVersion,
			Actual:    actual.ConfigVersion,
		})
	}

	if len(expected.ResourceVersions) > 0 {
		resourceKeys := make([]string, 0, len(expected.ResourceVersions))
		for k := range expected.ResourceVersions {
			resourceKeys = append(resourceKeys, k)
		}
		slices.Sort(resourceKeys)

		for _, slug := range resourceKeys {
			expectedVer := expected.ResourceVersions[slug]
			actualVer := actual.ResourceVersions[slug]
			if actualVer != expectedVer {
				reasons = append(reasons, DriftReason{
					Dimension: DimensionResourceMetadata,
					Key:       slug,
					Expected:  expectedVer,
					Actual:    actualVer,
				})
			}
		}
	}

	if len(expected.SecretVersions) > 0 {
		secretKeys := make([]string, 0, len(expected.SecretVersions))
		for k := range expected.SecretVersions {
			secretKeys = append(secretKeys, k)
		}
		slices.Sort(secretKeys)

		for _, refKey := range secretKeys {
			expectedVer := expected.SecretVersions[refKey]
			actualVer := actual.SecretVersions[refKey]
			if actualVer != expectedVer {
				reasons = append(reasons, DriftReason{
					Dimension: DimensionSecretRef,
					Key:       refKey,
					Expected:  expectedVer,
					Actual:    actualVer,
				})
			}
		}
	}

	if len(reasons) == 0 {
		return DriftInSync, []DriftReason{}
	}

	return DriftDrifted, reasons
}
