package configitem

import (
	"reflect"
	"strings"
	"testing"

	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
)

func TestNewConfigKeyValidationAndNormalization(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    ConfigKey
		wantErr bool
	}{
		{name: "uppercase env var", raw: "LOG_LEVEL", want: "LOG_LEVEL"},
		{name: "normalizes lowercase and trims", raw: "  payment.retry_count-v2  ", want: "PAYMENT.RETRY_COUNT-V2"},
		{name: "minimum length 2", raw: "ab", want: "AB"},
		{name: "maximum length 128", raw: strings.Repeat("A", 128), want: ConfigKey(strings.Repeat("A", 128))},
		{name: "too short", raw: "A", wantErr: true},
		{name: "too long", raw: strings.Repeat("A", 129), wantErr: true},
		{name: "invalid space", raw: "LOG LEVEL", wantErr: true},
		{name: "invalid slash", raw: "DB/HOST", wantErr: true},
		{name: "rejects PASSWORD key", raw: "db_password", wantErr: true},
		{name: "rejects SECRET key", raw: "WEBHOOK_SECRET", wantErr: true},
		{name: "rejects PRIVATE_KEY key", raw: "JWT_PRIVATE_KEY", wantErr: true},
		{name: "rejects TOKEN key", raw: "STRIPE_API_TOKEN", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewConfigKey(tt.raw)
			if tt.wantErr {
				if !apperror.HasCode(err, apperror.CodeValidationFailed) {
					t.Fatalf("expected validation error for %q, got %v", tt.raw, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Fatalf("expected %q, got %q", tt.want, got)
			}
		})
	}
}

func TestValidateValue(t *testing.T) {
	tests := []struct {
		name    string
		vt      ValueType
		val     string
		wantErr bool
	}{
		{name: "string accepts any text", vt: ValueTypeString, val: "info"},
		{name: "string accepts empty", vt: ValueTypeString, val: ""},
		{name: "number integer", vt: ValueTypeNumber, val: "42"},
		{name: "number float", vt: ValueTypeNumber, val: "3.14"},
		{name: "number rejects text", vt: ValueTypeNumber, val: "abc", wantErr: true},
		{name: "number rejects NaN", vt: ValueTypeNumber, val: "NaN", wantErr: true},
		{name: "number rejects Inf", vt: ValueTypeNumber, val: "Inf", wantErr: true},
		{name: "boolean true", vt: ValueTypeBoolean, val: "true"},
		{name: "boolean false", vt: ValueTypeBoolean, val: "false"},
		{name: "boolean rejects yes", vt: ValueTypeBoolean, val: "yes", wantErr: true},
		{name: "json object", vt: ValueTypeJSON, val: `{"retries":3,"enabled":true}`},
		{name: "json array", vt: ValueTypeJSON, val: `[1,2,3]`},
		{name: "json rejects invalid syntax", vt: ValueTypeJSON, val: `{bad`, wantErr: true},
		{name: "unsupported type", vt: ValueType("YAML"), val: "foo", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateValue(tt.vt, tt.val)
			if tt.wantErr {
				if !apperror.HasCode(err, apperror.CodeValidationFailed) {
					t.Fatalf("expected validation error, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestComputeKeyHistoryDiff(t *testing.T) {
	v1 := &ConfigVersion{VersionNumber: 1, ConfigValue: "3"}
	v2 := &ConfigVersion{VersionNumber: 2, ConfigValue: "10"}
	v2Same := &ConfigVersion{VersionNumber: 2, ConfigValue: "3"}

	tests := []struct {
		name string
		old  *ConfigVersion
		new  *ConfigVersion
		want ConfigVersionDiff
	}{
		{
			name: "modified value",
			old:  v1,
			new:  v2,
			want: ConfigVersionDiff{OldVersion: 1, NewVersion: 2, OldValue: "3", NewValue: "10", DiffType: DiffModified},
		},
		{
			name: "unchanged value",
			old:  v1,
			new:  v2Same,
			want: ConfigVersionDiff{OldVersion: 1, NewVersion: 2, OldValue: "3", NewValue: "3", DiffType: DiffUnchanged},
		},
		{
			name: "added when old is nil",
			old:  nil,
			new:  v1,
			want: ConfigVersionDiff{NewVersion: 1, NewValue: "3", DiffType: DiffAdded},
		},
		{
			name: "removed when new is nil",
			old:  v1,
			new:  nil,
			want: ConfigVersionDiff{OldVersion: 1, OldValue: "3", DiffType: DiffRemoved},
		},
		{
			name: "both nil",
			old:  nil,
			new:  nil,
			want: ConfigVersionDiff{DiffType: DiffUnchanged},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ComputeKeyHistoryDiff(tt.old, tt.new)
			if got != tt.want {
				t.Fatalf("expected %+v, got %+v", tt.want, got)
			}
		})
	}
}

func TestCompareServiceSnapshots(t *testing.T) {
	before := map[string]ConfigEntry{
		"LOG_LEVEL":           {Key: "LOG_LEVEL", ValueType: ValueTypeString, Value: "info"},
		"PAYMENT_RETRY_COUNT": {Key: "PAYMENT_RETRY_COUNT", ValueType: ValueTypeNumber, Value: "3"},
		"LEGACY_FLAG":         {Key: "LEGACY_FLAG", ValueType: ValueTypeBoolean, Value: "true"},
	}
	after := map[string]ConfigEntry{
		"FEATURE_NEW_CHECKOUT": {Key: "FEATURE_NEW_CHECKOUT", ValueType: ValueTypeBoolean, Value: "true"},
		"LOG_LEVEL":            {Key: "LOG_LEVEL", ValueType: ValueTypeString, Value: "info"},
		"PAYMENT_RETRY_COUNT":  {Key: "PAYMENT_RETRY_COUNT", ValueType: ValueTypeNumber, Value: "10"},
	}

	got := CompareServiceSnapshots(before, after)
	if len(got) != 4 {
		t.Fatalf("expected 4 sorted diff entries, got %d", len(got))
	}

	wantOrder := []struct {
		key  string
		diff DiffType
	}{
		{"FEATURE_NEW_CHECKOUT", DiffAdded},
		{"LEGACY_FLAG", DiffRemoved},
		{"LOG_LEVEL", DiffUnchanged},
		{"PAYMENT_RETRY_COUNT", DiffModified},
	}

	for i, w := range wantOrder {
		if got[i].Key != w.key || got[i].DiffType != w.diff {
			t.Fatalf("entry %d: expected (%s, %s), got (%s, %s)", i, w.key, w.diff, got[i].Key, got[i].DiffType)
		}
	}
}

func TestCompareEnvironments(t *testing.T) {
	uatItems := []*ConfigItem{
		{Key: "LOG_LEVEL", ValueType: ValueTypeString, CurrentValue: "debug"},
		{Key: "POOL_SIZE", ValueType: ValueTypeNumber, CurrentValue: "10"},
		{Key: "UAT_ONLY_FLAG", ValueType: ValueTypeBoolean, CurrentValue: "true"},
		{Key: "DELETED_IN_UAT", ValueType: ValueTypeString, CurrentValue: "gone", IsDeleted: true},
	}
	prodItems := []*ConfigItem{
		{Key: "LOG_LEVEL", ValueType: ValueTypeString, CurrentValue: "warn"},
		{Key: "POOL_SIZE", ValueType: ValueTypeNumber, CurrentValue: "10"},
		{Key: "PROD_ONLY_FLAG", ValueType: ValueTypeBoolean, CurrentValue: "false"},
	}

	res := CompareEnvironments("uat", "prod", uatItems, prodItems)

	if res.SourceEnvSlug != "uat" || res.TargetEnvSlug != "prod" {
		t.Fatalf("unexpected env slugs: %+v", res)
	}
	if !reflect.DeepEqual(res.MissingInTarget, []ConfigEntry{{Key: "UAT_ONLY_FLAG", ValueType: ValueTypeBoolean, Value: "true"}}) {
		t.Fatalf("unexpected MissingInTarget: %+v", res.MissingInTarget)
	}
	if !reflect.DeepEqual(res.MissingInSource, []ConfigEntry{{Key: "PROD_ONLY_FLAG", ValueType: ValueTypeBoolean, Value: "false"}}) {
		t.Fatalf("unexpected MissingInSource: %+v", res.MissingInSource)
	}
	if !reflect.DeepEqual(res.ValueDiffs, []EnvComparisonValueDiff{{
		Key:             "LOG_LEVEL",
		SourceValueType: ValueTypeString,
		TargetValueType: ValueTypeString,
		SourceValue:     "debug",
		TargetValue:     "warn",
	}}) {
		t.Fatalf("unexpected ValueDiffs: %+v", res.ValueDiffs)
	}
	if !reflect.DeepEqual(res.MatchingKeys, []string{"POOL_SIZE"}) {
		t.Fatalf("unexpected MatchingKeys: %+v", res.MatchingKeys)
	}
}
