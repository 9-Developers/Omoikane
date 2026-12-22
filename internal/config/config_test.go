package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const validConfig = `{
  "forgejo_url": "https://git.example.com/",
  "repositories": [
    {"forgejo": "Org/Public", "github": "Mirror/Public", "findings": "code-scanning"},
    {"forgejo": "Org/Private", "github": "Mirror/Private", "findings": "annotations"}
  ]
}`

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoad(t *testing.T) {
	setSecrets(t)
	cfg, err := Load(writeFile(t, validConfig))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ForgejoURL != "https://git.example.com" {
		t.Errorf("ForgejoURL = %q", cfg.ForgejoURL)
	}
	if got := cfg.Secrets.ForgejoToken.Reveal(); got != "forgejo-token" {
		t.Errorf("ForgejoToken = %q", got)
	}

	repo, ok := cfg.ByForgejo(RepoName{"org", "public"})
	if !ok || repo.GitHub.String() != "Mirror/Public" || repo.Findings != FindingsCodeScanning {
		t.Errorf("ByForgejo = %+v, %v", repo, ok)
	}
	repo, ok = cfg.ByGitHub(RepoName{"mirror", "private"})
	if !ok || repo.Forgejo.String() != "Org/Private" || repo.Findings != FindingsAnnotations {
		t.Errorf("ByGitHub = %+v, %v", repo, ok)
	}
	if _, ok := cfg.ByForgejo(RepoName{"Mirror", "Public"}); ok {
		t.Error("ByForgejo matched a GitHub name")
	}
	if _, ok := cfg.ByGitHub(RepoName{"Org", "Public"}); ok {
		t.Error("ByGitHub matched a Forgejo name")
	}
}

func TestLoadReportsFileAndSecretErrors(t *testing.T) {
	setSecrets(t)
	t.Setenv(envForgejoToken, "")
	_, err := Load(filepath.Join(t.TempDir(), "missing.json"))
	if err == nil {
		t.Fatal("Load succeeded")
	}
	for _, want := range []string{"missing.json", envForgejoToken} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %s", err, want)
		}
	}
}

func TestParseErrors(t *testing.T) {
	const repo = `{"forgejo": "a/b", "github": "c/d", "findings": "annotations"}`
	withRepos := func(repos string) string {
		return `{"forgejo_url": "https://git.example.com", "repositories": [` + repos + `]}`
	}
	withURL := func(url string) string {
		return `{"forgejo_url": "` + url + `", "repositories": [` + repo + `]}`
	}
	tests := []struct {
		name, input, want string
	}{
		{"malformed", `{`, "decode"},
		{"unknown field", `{"forgejo_token": "x"}`, "unknown field"},
		{"trailing data", validConfig + `{}`, "unexpected data"},
		{"no URL", withURL(""), "forgejo_url is required"},
		{"relative URL", withURL("git.example.com"), "valid absolute URL"},
		{"plain HTTP", withURL("http://git.example.com"), "must use https"},
		{"URL query", withURL("https://git.example.com?a=b"), "must not contain"},
		{"no repositories", withRepos(""), "at least one"},
		{"no forgejo name", withRepos(`{"github": "c/d", "findings": "annotations"}`), "forgejo is required"},
		{"no github name", withRepos(`{"forgejo": "a/b", "findings": "annotations"}`), "github is required"},
		{"no findings mode", withRepos(`{"forgejo": "a/b", "github": "c/d"}`), `findings is ""`},
		{"bad findings mode", withRepos(`{"forgejo": "a/b", "github": "c/d", "findings": "both"}`), `findings is "both"`},
		{"duplicate forgejo", withRepos(repo + `,{"forgejo": "A/B", "github": "e/f", "findings": "annotations"}`), "repositories[1]: duplicate forgejo"},
		{"duplicate github", withRepos(repo + `,{"forgejo": "e/f", "github": "C/D", "findings": "annotations"}`), "repositories[1]: duplicate github"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parse(strings.NewReader(tt.input))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestParseForgejoURL(t *testing.T) {
	for raw, want := range map[string]string{
		"https://example.com/git/": "https://example.com/git",
		"http://localhost:3000":    "http://localhost:3000",
		"http://127.0.0.1:3000/":   "http://127.0.0.1:3000",
		"http://[::1]:3000":        "http://[::1]:3000",
	} {
		if got, err := parseForgejoURL(raw); err != nil || got != want {
			t.Errorf("parseForgejoURL(%q) = %q, %v, want %q", raw, got, err, want)
		}
	}

	for _, raw := range []string{"https://user:hunter2@example.com", "https://user:hunter2@exa mple.com"} {
		_, err := parseForgejoURL(raw)
		if err == nil {
			t.Errorf("parseForgejoURL(%q) succeeded", raw)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("error leaks credentials: %v", err)
		}
	}
}

func TestParseRepoNameErrors(t *testing.T) {
	for _, s := range []string{"", "a", "/", "a/", "/b", "a/b/c", "../b", "a/..", "a/b?c", "a b/c", "a/b\n"} {
		if got, err := ParseRepoName(s); err == nil {
			t.Errorf("ParseRepoName(%q) = %v, want an error", s, got)
		}
	}
}
