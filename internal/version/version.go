package version

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
)

var Version = "dev"

var (
	semverTagPattern = regexp.MustCompile(`^v?(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)$`)
	gitTagOnce       sync.Once
	gitTagVersion    string
)

func Current() string {
	if v := normalize(os.Getenv("ICONFIGLY_VERSION")); v != "" && v != "dev" {
		return v
	}
	if v := normalize(Version); v != "" && v != "dev" {
		return v
	}
	if v := resolveGitTagVersion(); v != "" {
		return v
	}
	return "dev"
}

func normalize(raw string) string {
	return strings.TrimPrefix(strings.TrimSpace(raw), "v")
}

func parseSemverTag(raw string) string {
	matches := semverTagPattern.FindStringSubmatch(strings.TrimSpace(raw))
	if len(matches) < 2 {
		return ""
	}
	return matches[1]
}

func resolveGitTagVersion() string {
	gitTagOnce.Do(func() {
		out, err := exec.Command("git", "tag", "--list", "--sort=-v:refname").Output()
		if err != nil {
			return
		}
		for _, line := range strings.Split(string(out), "\n") {
			if v := parseSemverTag(line); v != "" {
				gitTagVersion = v
				return
			}
		}
	})
	return gitTagVersion
}
