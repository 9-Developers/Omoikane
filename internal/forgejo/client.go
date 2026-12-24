package forgejo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"9dev.tech/omoikane/internal/config"
)

const (
	requestTimeout = 60 * time.Second
	maxRedirects   = 10
	// maxJSONBytes bounds an API response. Each run embeds the payload of the
	// event that triggered it, so a page of runs can be several megabytes.
	maxJSONBytes = 32 << 20
	// pageSize is Forgejo's default maximum page size.
	pageSize = 50
	// maxPages bounds how many pages are read from one list.
	maxPages = 20
)

// StatusError is returned when Forgejo answers with a status other than 200.
type StatusError struct {
	StatusCode int
}

// Error implements error.
func (e *StatusError) Error() string {
	return fmt.Sprintf("unexpected status %d %s", e.StatusCode, http.StatusText(e.StatusCode))
}

// Client reads from the Forgejo API. It is safe for concurrent use.
type Client struct {
	baseURL string
	token   config.Secret
	http    *http.Client

	maxArchiveBytes   int64
	maxExtractedBytes int64
}

// NewClient returns a client for the instance at baseURL, which must not end
// in a slash.
func NewClient(baseURL string, token config.Secret) *Client {
	return &Client{
		baseURL:           baseURL,
		token:             token,
		http:              &http.Client{Timeout: requestTimeout, CheckRedirect: checkRedirect},
		maxArchiveBytes:   maxArchiveBytes,
		maxExtractedBytes: maxExtractedBytes,
	}
}

// checkRedirect refuses to leave HTTPS and sends the token only to the
// configured origin. On its own, net/http would also send it to subdomains and
// to other ports on the same host.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	}
	if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return errors.New("refused redirect from https to " + req.URL.Scheme)
	}
	if req.URL.Scheme != via[0].URL.Scheme || req.URL.Host != via[0].URL.Host {
		req.Header.Del("Authorization")
	}
	return nil
}

// ListRuns returns the workflow runs for a commit, newest first. The same
// workflow appears more than once if the commit was pushed to several
// branches.
func (c *Client) ListRuns(ctx context.Context, repo config.RepoName, sha string) ([]Run, error) {
	// Forgejo ignores an empty head_sha and returns every run.
	if !ValidSHA(sha) {
		return nil, fmt.Errorf("forgejo: list runs: invalid commit SHA %q", sha)
	}
	runs, err := listPages(func(page int) ([]Run, int, error) {
		query := pageQuery(page)
		query.Set("head_sha", sha)
		var body struct {
			Runs  []Run `json:"workflow_runs"`
			Total int   `json:"total_count"`
		}
		_, err := c.getJSON(ctx, repo, "runs", query, &body)
		return body.Runs, body.Total, err
	})
	if err != nil {
		return nil, fmt.Errorf("forgejo: list runs for %s at %s: %w", repo, sha, err)
	}
	return runs, nil
}

// ListJobs returns the jobs of a run.
func (c *Client) ListJobs(ctx context.Context, repo config.RepoName, runID int64) ([]Job, error) {
	var jobs []Job
	// This endpoint is not paginated.
	if _, err := c.getJSON(ctx, repo, fmt.Sprintf("runs/%d/jobs", runID), nil, &jobs); err != nil {
		return nil, fmt.Errorf("forgejo: list jobs for %s run %d: %w", repo, runID, err)
	}
	return jobs, nil
}

// ListArtifacts returns the artifacts of a run, including expired ones.
func (c *Client) ListArtifacts(ctx context.Context, repo config.RepoName, runID int64) ([]Artifact, error) {
	artifacts, err := listPages(func(page int) ([]Artifact, int, error) {
		var items []Artifact
		header, err := c.getJSON(ctx, repo, fmt.Sprintf("runs/%d/artifacts", runID), pageQuery(page), &items)
		if err != nil {
			return nil, 0, err
		}
		total, err := strconv.Atoi(header.Get("X-Total-Count"))
		if err != nil {
			return nil, 0, errors.New("missing or invalid X-Total-Count header")
		}
		return items, total, nil
	})
	if err != nil {
		return nil, fmt.Errorf("forgejo: list artifacts for %s run %d: %w", repo, runID, err)
	}
	return artifacts, nil
}

func pageQuery(page int) url.Values {
	return url.Values{"page": {strconv.Itoa(page)}, "limit": {strconv.Itoa(pageSize)}}
}

// listPages collects items until it has the reported total. It does not stop
// at a short page, because the instance may cap pages below pageSize.
func listPages[T any](fetch func(page int) (items []T, total int, err error)) ([]T, error) {
	var all []T
	for page := 1; page <= maxPages; page++ {
		items, total, err := fetch(page)
		if err != nil {
			return nil, err
		}
		all = append(all, items...)
		if len(items) == 0 || len(all) >= total {
			return all, nil
		}
	}
	return nil, fmt.Errorf("more than %d pages of results", maxPages)
}

// getJSON decodes the response for a path under the repository's actions API.
func (c *Client) getJSON(ctx context.Context, repo config.RepoName, path string, query url.Values, out any) (http.Header, error) {
	resp, err := c.get(ctx, repo, path, query)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := readLimited(resp.Body, maxJSONBytes)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return resp.Header, nil
}

// get returns a response with status 200. The caller must close its body.
func (c *Client) get(ctx context.Context, repo config.RepoName, path string, query url.Values) (*http.Response, error) {
	target := fmt.Sprintf("%s/api/v1/repos/%s/%s/actions/%s",
		c.baseURL, url.PathEscape(repo.Owner), url.PathEscape(repo.Name), path)
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "token "+c.token.Reveal())
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, &StatusError{StatusCode: resp.StatusCode}
	}
	return resp, nil
}

// readLimited reads all of r, or fails with ErrTooLarge after limit bytes.
func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, ErrTooLarge
	}
	return data, nil
}
