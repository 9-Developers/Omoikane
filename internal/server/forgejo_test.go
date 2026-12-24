package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"9dev.tech/omoikane/internal/config"
)

const (
	testSecret = "webhook-secret"
	testSHA    = "df70d3347cb9ec4d85a7797b972542d2b100b640"
)

func sign(secret, body string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(body))
	return hex.EncodeToString(mac.Sum(nil))
}

func TestForgejoWebhook(t *testing.T) {
	// The run object is a Forgejo 17.0.2 API response, wrapped as in
	// Forgejo's WorkflowRunPayload. It is not a recorded delivery.
	fixture, err := os.ReadFile("testdata/workflow-run.json")
	if err != nil {
		t.Fatal(err)
	}
	valid := string(fixture)

	tests := []struct {
		name string
		body string
		// edit changes a correctly signed workflow_run_success request.
		edit     func(*http.Request)
		noSecret bool
		want     int
	}{
		{name: "accepted", body: valid, want: http.StatusAccepted},
		{name: "running", body: valid, want: http.StatusAccepted,
			edit: func(r *http.Request) { r.Header.Set("X-Forgejo-Event", "workflow_run_running") }},
		{name: "other event", body: `{}`, want: http.StatusNoContent,
			edit: func(r *http.Request) { r.Header.Set("X-Forgejo-Event", "push") }},
		{name: "job event", body: valid, want: http.StatusNoContent,
			edit: func(r *http.Request) { r.Header.Set("X-Forgejo-Event", "workflow_job_success") }},
		{name: "unconfigured repository", want: http.StatusNoContent,
			body: strings.ReplaceAll(valid, "9-Developers/Omoikane", "9-Developers/Other")},
		{name: "wrong secret", body: valid, want: http.StatusUnauthorized,
			edit: func(r *http.Request) { r.Header.Set("X-Forgejo-Signature", sign("wrong", valid)) }},
		{name: "missing signature", body: valid, want: http.StatusUnauthorized,
			edit: func(r *http.Request) { r.Header.Del("X-Forgejo-Signature") }},
		{name: "signature checked before parsing", body: "{", want: http.StatusUnauthorized,
			edit: func(r *http.Request) { r.Header.Set("X-Forgejo-Signature", "zz") }},
		{name: "empty secret", body: valid, noSecret: true, want: http.StatusUnauthorized,
			edit: func(r *http.Request) { r.Header.Set("X-Forgejo-Signature", sign("", valid)) }},
		{name: "invalid JSON", body: "{", want: http.StatusBadRequest},
		{name: "missing run", body: `{"action":"run_completed"}`, want: http.StatusBadRequest},
		{name: "invalid SHA", body: strings.ReplaceAll(valid, testSHA, "../x"), want: http.StatusBadRequest},
		{name: "form encoded", body: valid, want: http.StatusUnsupportedMediaType,
			edit: func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") }},
		{name: "GET", body: valid, want: http.StatusMethodNotAllowed,
			edit: func(r *http.Request) { r.Method = http.MethodGet }},
		{name: "too large", body: strings.Repeat(" ", maxWebhookBytes+1), want: http.StatusRequestEntityTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secret := testSecret
			if tt.noSecret {
				secret = ""
			}
			cfg := &config.Config{
				Repositories: []config.Repository{{
					Forgejo: config.RepoName{Owner: "9-developers", Name: "omoikane"},
					GitHub:  config.RepoName{Owner: "Mirror", Name: "Omoikane"},
				}},
				Secrets: config.Secrets{ForgejoWebhookSecret: config.NewSecret(secret)},
			}
			var enqueued []string
			h := ForgejoWebhook(cfg, func(repo config.Repository, sha string) {
				enqueued = append(enqueued, repo.GitHub.String()+"@"+sha)
			})

			r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tt.body))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-Forgejo-Event", "workflow_run_success")
			r.Header.Set("X-Forgejo-Signature", sign(testSecret, tt.body))
			if tt.edit != nil {
				tt.edit(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)

			if w.Code != tt.want {
				t.Errorf("status = %d, want %d", w.Code, tt.want)
			}
			want := ""
			if tt.want == http.StatusAccepted {
				want = "Mirror/Omoikane@" + testSHA
			}
			if got := strings.Join(enqueued, ","); got != want {
				t.Errorf("enqueued %q, want %q", got, want)
			}
		})
	}
}
