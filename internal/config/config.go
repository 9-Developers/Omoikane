package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
)

// FindingsMode selects how a repository's findings are published inline.
type FindingsMode string

const (
	// FindingsCodeScanning uploads SARIF to GitHub code scanning. It is for
	// public mirrors.
	FindingsCodeScanning FindingsMode = "code-scanning"
	// FindingsAnnotations adds check-run annotations on changed lines. It is
	// for private mirrors, which have no GitHub Code Security.
	FindingsAnnotations FindingsMode = "annotations"
)

// Config is the validated service configuration.
type Config struct {
	// ForgejoURL is the base URL of the Forgejo instance, without a trailing
	// slash.
	ForgejoURL string
	// Repositories are the configured repositories, in file order.
	Repositories []Repository
	// Secrets are the credentials read from the environment.
	Secrets Secrets
}

// Repository maps a Forgejo repository to its GitHub mirror.
type Repository struct {
	Forgejo  RepoName     `json:"forgejo"`
	GitHub   RepoName     `json:"github"`
	Findings FindingsMode `json:"findings"`
}

// RepoName identifies a repository on either host.
type RepoName struct {
	Owner string
	Name  string
}

var repoPart = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// ParseRepoName parses a name in "owner/name" form.
func ParseRepoName(s string) (RepoName, error) {
	owner, name, ok := strings.Cut(s, "/")
	if !ok || !validPart(owner) || !validPart(name) {
		return RepoName{}, fmt.Errorf("invalid repository %q: want owner/name", s)
	}
	return RepoName{Owner: owner, Name: name}, nil
}

// validPart reports whether s is safe to use as one segment of an API path.
func validPart(s string) bool {
	return s != "." && s != ".." && repoPart.MatchString(s)
}

// String returns the name in "owner/name" form.
func (r RepoName) String() string {
	return r.Owner + "/" + r.Name
}

// Equal reports whether r and other name the same repository. Forgejo and
// GitHub both treat names as case-insensitive.
func (r RepoName) Equal(other RepoName) bool {
	return strings.EqualFold(r.Owner, other.Owner) && strings.EqualFold(r.Name, other.Name)
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (r *RepoName) UnmarshalText(text []byte) error {
	name, err := ParseRepoName(string(text))
	if err != nil {
		return err
	}
	*r = name
	return nil
}

// Load reads the config file at path and the secrets from the environment.
// The returned error lists every problem found, not only the first.
func Load(path string) (*Config, error) {
	cfg, fileErr := loadFile(path)
	secrets, secretsErr := loadSecrets()
	if err := errors.Join(fileErr, secretsErr); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	cfg.Secrets = secrets
	return cfg, nil
}

// ByForgejo returns the repository with the given Forgejo name.
func (c *Config) ByForgejo(name RepoName) (Repository, bool) {
	for _, repo := range c.Repositories {
		if repo.Forgejo.Equal(name) {
			return repo, true
		}
	}
	return Repository{}, false
}

// ByGitHub returns the repository with the given GitHub name.
func (c *Config) ByGitHub(name RepoName) (Repository, bool) {
	for _, repo := range c.Repositories {
		if repo.GitHub.Equal(name) {
			return repo, true
		}
	}
	return Repository{}, false
}

func loadFile(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	cfg, err := parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

func parse(r io.Reader) (*Config, error) {
	var file struct {
		ForgejoURL   string       `json:"forgejo_url"`
		Repositories []Repository `json:"repositories"`
	}
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("decode: unexpected data after the config object")
	}

	baseURL, urlErr := parseForgejoURL(file.ForgejoURL)
	cfg := &Config{ForgejoURL: baseURL, Repositories: file.Repositories}
	if err := errors.Join(urlErr, validateRepositories(cfg.Repositories)); err != nil {
		return nil, err
	}
	return cfg, nil
}

// parseForgejoURL validates the base URL. Its errors leave out the value,
// because a mistyped URL could contain credentials.
func parseForgejoURL(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("forgejo_url is required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", errors.New("forgejo_url is not a valid absolute URL")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errors.New("forgejo_url must not contain credentials, a query, or a fragment")
	}
	// The Forgejo token is sent to this host, so require TLS off-machine.
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
		return "", errors.New("forgejo_url must use https, or http on a loopback host")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func isLoopback(host string) bool {
	return strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback()
}

func validateRepositories(repos []Repository) error {
	if len(repos) == 0 {
		return errors.New("repositories must list at least one repository")
	}
	var errs []error
	for i, repo := range repos {
		fail := func(format string, args ...any) {
			errs = append(errs, fmt.Errorf("repositories[%d]: "+format, append([]any{i}, args...)...))
		}
		if repo.Forgejo == (RepoName{}) {
			fail("forgejo is required")
		}
		if repo.GitHub == (RepoName{}) {
			fail("github is required")
		}
		switch repo.Findings {
		case FindingsCodeScanning, FindingsAnnotations:
		default:
			fail("findings is %q: want %q or %q", repo.Findings, FindingsCodeScanning, FindingsAnnotations)
		}
		for _, prev := range repos[:i] {
			if repo.Forgejo != (RepoName{}) && repo.Forgejo.Equal(prev.Forgejo) {
				fail("duplicate forgejo repository %s", repo.Forgejo)
			}
			if repo.GitHub != (RepoName{}) && repo.GitHub.Equal(prev.GitHub) {
				fail("duplicate github repository %s", repo.GitHub)
			}
		}
	}
	return errors.Join(errs...)
}
