package configitem

import "sort"

// ComputeKeyHistoryDiff compares two immutable snapshots of the same ConfigItem.
func ComputeKeyHistoryDiff(vOld, vNew *ConfigVersion) ConfigVersionDiff {
	if vOld == nil && vNew == nil {
		return ConfigVersionDiff{DiffType: DiffUnchanged}
	}
	if vOld == nil {
		return ConfigVersionDiff{
			NewVersion: vNew.VersionNumber,
			NewValue:   vNew.ConfigValue,
			DiffType:   DiffAdded,
		}
	}
	if vNew == nil {
		return ConfigVersionDiff{
			OldVersion: vOld.VersionNumber,
			OldValue:   vOld.ConfigValue,
			DiffType:   DiffRemoved,
		}
	}

	diffType := DiffUnchanged
	if vOld.ConfigValue != vNew.ConfigValue {
		diffType = DiffModified
	}

	return ConfigVersionDiff{
		OldVersion: vOld.VersionNumber,
		NewVersion: vNew.VersionNumber,
		OldValue:   vOld.ConfigValue,
		NewValue:   vNew.ConfigValue,
		DiffType:   diffType,
	}
}

// CompareServiceSnapshots produces a deterministic, key-sorted diff between two service config snapshots.
func CompareServiceSnapshots(before, after map[string]ConfigEntry) []ConfigDiffEntry {
	keySet := make(map[string]struct{}, len(before)+len(after))
	for k := range before {
		keySet[k] = struct{}{}
	}
	for k := range after {
		keySet[k] = struct{}{}
	}

	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	entries := make([]ConfigDiffEntry, 0, len(keys))
	for _, k := range keys {
		bVal, hasBefore := before[k]
		aVal, hasAfter := after[k]

		switch {
		case !hasBefore && hasAfter:
			afterCopy := aVal
			afterCopy.Key = k
			entries = append(entries, ConfigDiffEntry{
				Key:      k,
				DiffType: DiffAdded,
				After:    &afterCopy,
			})
		case hasBefore && !hasAfter:
			beforeCopy := bVal
			beforeCopy.Key = k
			entries = append(entries, ConfigDiffEntry{
				Key:      k,
				DiffType: DiffRemoved,
				Before:   &beforeCopy,
			})
		default:
			beforeCopy := bVal
			beforeCopy.Key = k
			afterCopy := aVal
			afterCopy.Key = k

			diffType := DiffUnchanged
			if bVal.Value != aVal.Value || bVal.ValueType != aVal.ValueType {
				diffType = DiffModified
			}
			entries = append(entries, ConfigDiffEntry{
				Key:      k,
				DiffType: diffType,
				Before:   &beforeCopy,
				After:    &afterCopy,
			})
		}
	}

	return entries
}

// CompareEnvironments compares all active ConfigItems of a service across two environments.
func CompareEnvironments(
	sourceEnvSlug, targetEnvSlug string,
	sourceItems, targetItems []*ConfigItem,
) EnvironmentComparisonResult {
	sourceMap := toActiveEntryMap(sourceItems)
	targetMap := toActiveEntryMap(targetItems)

	diffs := CompareServiceSnapshots(targetMap, sourceMap)

	result := EnvironmentComparisonResult{
		SourceEnvSlug:   sourceEnvSlug,
		TargetEnvSlug:   targetEnvSlug,
		MissingInTarget: []ConfigEntry{},
		MissingInSource: []ConfigEntry{},
		ValueDiffs:      []EnvComparisonValueDiff{},
		MatchingKeys:    []string{},
	}

	for _, d := range diffs {
		switch d.DiffType {
		case DiffAdded:
			// Present in sourceMap, absent in targetMap.
			result.MissingInTarget = append(result.MissingInTarget, *d.After)
		case DiffRemoved:
			// Present in targetMap, absent in sourceMap.
			result.MissingInSource = append(result.MissingInSource, *d.Before)
		case DiffModified:
			result.ValueDiffs = append(result.ValueDiffs, EnvComparisonValueDiff{
				Key:             d.Key,
				SourceValueType: d.After.ValueType,
				TargetValueType: d.Before.ValueType,
				SourceValue:     d.After.Value,
				TargetValue:     d.Before.Value,
			})
		case DiffUnchanged:
			result.MatchingKeys = append(result.MatchingKeys, d.Key)
		}
	}

	return result
}

func toActiveEntryMap(items []*ConfigItem) map[string]ConfigEntry {
	out := make(map[string]ConfigEntry, len(items))
	for _, item := range items {
		if item == nil || item.IsDeleted {
			continue
		}
		key := item.Key.String()
		out[key] = ConfigEntry{
			Key:       key,
			ValueType: item.ValueType,
			Value:     item.CurrentValue,
		}
	}
	return out
}
