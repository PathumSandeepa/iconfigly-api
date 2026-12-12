package version

import "testing"

func TestCurrentPrefersEnvOverLdflags(t *testing.T) {
	prev := Version
	Version = "v2.0.0"
	t.Cleanup(func() { Version = prev })

	t.Setenv("ICONFIGLY_VERSION", "v3.0.0")
	if got := Current(); got != "3.0.0" {
		t.Fatalf("expected 3.0.0, got %q", got)
	}
}

func TestCurrentUsesLdflagsWhenEnvEmpty(t *testing.T) {
	prev := Version
	Version = "v3.1.0"
	t.Cleanup(func() { Version = prev })

	t.Setenv("ICONFIGLY_VERSION", "")
	if got := Current(); got != "3.1.0" {
		t.Fatalf("expected 3.1.0, got %q", got)
	}
}

func TestParseSemverTag(t *testing.T) {
	cases := map[string]string{
		"v3.0.0":      "3.0.0",
		"3.1.2":       "3.1.2",
		"v2.0.0-rc.1": "2.0.0-rc.1",
		"phase-3.7":   "",
		"docs-17":     "",
	}
	for input, want := range cases {
		if got := parseSemverTag(input); got != want {
			t.Errorf("parseSemverTag(%q) = %q, want %q", input, got, want)
		}
	}
}
