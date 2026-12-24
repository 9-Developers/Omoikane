package forgejo

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"9dev.tech/omoikane/internal/config"
	"9dev.tech/omoikane/internal/sarif"
)

const testSHA = "df70d3347cb9ec4d85a7797b972542d2b100b640"

var testRepo = config.RepoName{Owner: "9-Developers", Name: "Omoikane"}

func newTestClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return NewClient(srv.URL, config.NewSecret("test-token"))
}

// serveFixture answers wantPath with a response recorded from Forgejo 17.0.2.
func serveFixture(t *testing.T, wantPath, name string, header map[string]string) http.HandlerFunc {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != wantPath {
			t.Errorf("path = %q, want %q", r.URL.Path, wantPath)
		}
		if got := r.Header.Get("Authorization"); got != "token test-token" {
			t.Errorf("Authorization = %q", got)
		}
		for k, v := range header {
			w.Header().Set(k, v)
		}
		_, _ = w.Write(data)
	}
}

func TestListRuns(t *testing.T) {
	fixture := serveFixture(t, "/api/v1/repos/9-Developers/Omoikane/actions/runs", "runs.json", nil)
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("head_sha"); got != testSHA {
			t.Errorf("head_sha = %q", got)
		}
		fixture(w, r)
	})
	runs, err := c.ListRuns(context.Background(), testRepo, testSHA)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 4 {
		t.Fatalf("got %d runs, want 4", len(runs))
	}
	run := runs[0]
	if run.ID != 523 || run.Number != 25 || run.WorkflowID != "security.yml" || run.Ref != "main" ||
		run.CommitSHA != testSHA || run.Status != StatusSuccess || run.Repository.Name != testRepo ||
		run.HTMLURL != "https://git.9dev.tech/9-Developers/Omoikane/actions/runs/25" {
		t.Errorf("run = %+v", run)
	}
	if run.Started == nil || run.Stopped == nil || run.Created.IsZero() {
		t.Errorf("missing timestamps: %+v", run)
	}
}

func TestListRunsRejectsInvalidSHA(t *testing.T) {
	c := newTestClient(t, func(http.ResponseWriter, *http.Request) { t.Error("sent a request") })
	for _, sha := range []string{"", "df70d33", strings.ToUpper(testSHA), testSHA + "\n"} {
		if _, err := c.ListRuns(context.Background(), testRepo, sha); err == nil {
			t.Errorf("ListRuns(%q) succeeded", sha)
		}
	}
}

func TestListJobs(t *testing.T) {
	c := newTestClient(t, serveFixture(t, "/api/v1/repos/9-Developers/Omoikane/actions/runs/523/jobs", "jobs.json", nil))
	jobs, err := c.ListJobs(context.Background(), testRepo, 523)
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 4 {
		t.Fatalf("got %d jobs, want 4", len(jobs))
	}
	want := Job{ID: 2594, RunID: 523, Attempt: 1, Name: "Secrets", Status: StatusSuccess,
		HTMLURL: "https://git.9dev.tech/9-Developers/Omoikane/actions/runs/25/jobs/0/attempt/1"}
	if jobs[0] != want {
		t.Errorf("job = %+v, want %+v", jobs[0], want)
	}
}

func TestListArtifacts(t *testing.T) {
	c := newTestClient(t, serveFixture(t, "/api/v1/repos/9-Developers/Omoikane/actions/runs/523/artifacts",
		"artifacts.json", map[string]string{"X-Total-Count": "3"}))
	artifacts, err := c.ListArtifacts(context.Background(), testRepo, 523)
	if err != nil {
		t.Fatal(err)
	}
	if len(artifacts) != 3 {
		t.Fatalf("got %d artifacts, want 3", len(artifacts))
	}
	if want := (Artifact{ID: 553, RunID: 523, Name: "trivy"}); artifacts[0] != want {
		t.Errorf("artifact = %+v, want %+v", artifacts[0], want)
	}
}

func TestListArtifactsReadsAllPages(t *testing.T) {
	// The server caps pages at two items, below the requested limit.
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Total-Count", "3")
		switch page := r.URL.Query().Get("page"); page {
		case "1":
			fmt.Fprint(w, `[{"id":1},{"id":2}]`)
		case "2":
			fmt.Fprint(w, `[{"id":3}]`)
		default:
			t.Errorf("requested page %q", page)
		}
	})
	artifacts, err := c.ListArtifacts(context.Background(), testRepo, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(artifacts) != 3 || artifacts[2].ID != 3 {
		t.Errorf("artifacts = %+v", artifacts)
	}
}

func TestListArtifactsBoundsPages(t *testing.T) {
	requests := 0
	c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.Header().Set("X-Total-Count", "1000000")
		fmt.Fprint(w, `[{"id":1}]`)
	})
	if _, err := c.ListArtifacts(context.Background(), testRepo, 1); err == nil {
		t.Error("expected an error")
	}
	if requests != maxPages {
		t.Errorf("sent %d requests, want %d", requests, maxPages)
	}
}

func TestListArtifactsRequiresTotal(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `[{"id":1}]`) })
	if _, err := c.ListArtifacts(context.Background(), testRepo, 1); err == nil {
		t.Error("expected an error")
	}
}

func TestStatusError(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	_, err := c.ListJobs(context.Background(), testRepo, 1)
	var statusErr *StatusError
	if !errors.As(err, &statusErr) || statusErr.StatusCode != http.StatusNotFound {
		t.Errorf("err = %v", err)
	}
	if strings.Contains(err.Error(), "test-token") {
		t.Errorf("error contains the token: %v", err)
	}
}

func TestCheckRedirect(t *testing.T) {
	request := func(raw string) *http.Request {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Request{URL: u}
	}
	secure := []*http.Request{request("https://git.example.com/a")}
	if err := checkRedirect(request("https://storage.example.com/b"), secure); err != nil {
		t.Errorf("https redirect: %v", err)
	}
	if err := checkRedirect(request("http://git.example.com/b"), secure); err == nil {
		t.Error("allowed a redirect to http")
	}
	if err := checkRedirect(request("https://git.example.com/b"), make([]*http.Request, maxRedirects)); err == nil {
		t.Error("allowed too many redirects")
	}
}

func TestRedirectSendsTokenOnlyToConfiguredOrigin(t *testing.T) {
	authorization := func(got *string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			*got = r.Header.Get("Authorization")
			fmt.Fprint(w, "[]")
		}
	}
	// Both servers listen on 127.0.0.1, so only the port differs.
	var other, same string
	storage := httptest.NewServer(authorization(&other))
	defer storage.Close()

	target := storage.URL
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved" {
			authorization(&same)(w, r)
			return
		}
		http.Redirect(w, r, target, http.StatusFound)
	})
	if _, err := c.ListJobs(context.Background(), testRepo, 1); err != nil {
		t.Fatal(err)
	}
	if other != "" {
		t.Error("sent the token to another origin")
	}
	target = "/moved"
	if _, err := c.ListJobs(context.Background(), testRepo, 1); err != nil {
		t.Fatal(err)
	}
	if same != "token test-token" {
		t.Errorf("same origin: Authorization = %q", same)
	}
}

func TestDownloadReports(t *testing.T) {
	c := newTestClient(t, serveFixture(t, "/api/v1/repos/9-Developers/Omoikane/actions/artifacts/553/zip", "trivy.zip", nil))
	reports, err := c.DownloadReports(context.Background(), testRepo, 553)
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) != 1 || reports[0].Name != "trivy.sarif" {
		t.Fatalf("reports = %+v", reports)
	}
	if _, err := sarif.Parse(bytes.NewReader(reports[0].Data)); err != nil {
		t.Errorf("parse report: %v", err)
	}
}

func TestDownloadReportsCapsArchive(t *testing.T) {
	for _, chunked := range []bool{false, true} {
		c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
			if chunked {
				w.(http.Flusher).Flush()
			}
			_, _ = w.Write(make([]byte, 101))
		})
		c.maxArchiveBytes = 100
		if _, err := c.DownloadReports(context.Background(), testRepo, 1); !errors.Is(err, ErrTooLarge) {
			t.Errorf("chunked=%v: err = %v, want ErrTooLarge", chunked, err)
		}
	}
}

func makeZip(t *testing.T, files ...[2]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, file := range files {
		w, err := zw.Create(file[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(file[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestExtractReportsSelectsSARIF(t *testing.T) {
	archive := makeZip(t,
		[2]string{"dir.sarif/", ""},
		[2]string{"nested/a.sarif", "a"},
		[2]string{"B.SARIF", "b"},
		[2]string{"report.sarif.txt", "no"},
		// Larger than the limit, but never decompressed.
		[2]string{"binary", strings.Repeat("x", 100)},
	)
	reports, err := extractReports(archive, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) != 2 || reports[0].Name != "nested/a.sarif" || string(reports[0].Data) != "a" ||
		reports[1].Name != "B.SARIF" || string(reports[1].Data) != "b" {
		t.Errorf("reports = %+v", reports)
	}
}

func TestExtractReportsCapsCombinedSize(t *testing.T) {
	half := strings.Repeat("x", 60)
	archive := makeZip(t, [2]string{"a.sarif", half}, [2]string{"b.sarif", half})
	if _, err := extractReports(archive, 119); !errors.Is(err, ErrTooLarge) {
		t.Errorf("err = %v, want ErrTooLarge", err)
	}
	if _, err := extractReports(archive, 120); err != nil {
		t.Errorf("at the limit: %v", err)
	}
}

func TestExtractReportsRejectsNonZip(t *testing.T) {
	if _, err := extractReports([]byte("not a zip"), 100); err == nil {
		t.Error("expected an error")
	}
}

func TestStatusDone(t *testing.T) {
	for status, want := range map[Status]bool{
		StatusUnknown: false, StatusWaiting: false, StatusRunning: false, StatusBlocked: false,
		StatusSuccess: true, StatusFailure: true, StatusCancelled: true, StatusSkipped: true,
	} {
		if got := status.Done(); got != want {
			t.Errorf("%s.Done() = %v", status, got)
		}
	}
}
