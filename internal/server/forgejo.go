package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"

	"9dev.tech/omoikane/internal/config"
	"9dev.tech/omoikane/internal/forgejo"
)

// maxWebhookBytes bounds a webhook body, which is read before its signature
// can be checked.
const maxWebhookBytes = 8 << 20

// workflowRunPrefix starts the name of every workflow-run event. The rest is
// the run's status, as in "workflow_run_success".
const workflowRunPrefix = "workflow_run_"

// EnqueueFunc schedules a commit to be reconciled. It must not block.
type EnqueueFunc func(repo config.Repository, sha string)

// ForgejoWebhook handles workflow-run events from Forgejo. It calls enqueue
// for each event about a configured repository.
//
// It answers 202 when a commit was enqueued and 204 when a valid delivery
// needs no action, such as an organization webhook reporting a repository
// that is not configured.
func ForgejoWebhook(cfg *config.Config, enqueue EnqueueFunc) http.Handler {
	secret := []byte(cfg.Secrets.ForgejoWebhookSecret.Reveal())
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// Forgejo can also send form-encoded bodies, which are signed
		// differently.
		if mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mediaType != "application/json" {
			http.Error(w, "content type must be application/json", http.StatusUnsupportedMediaType)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWebhookBytes))
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "cannot read body", http.StatusBadRequest)
			return
		}
		if !validSignature(secret, body, r.Header.Get("X-Forgejo-Signature")) {
			slog.WarnContext(r.Context(), "rejected Forgejo webhook with an invalid signature")
			http.Error(w, "invalid signature", http.StatusUnauthorized)
			return
		}

		log := slog.With(
			"delivery", r.Header.Get("X-Forgejo-Delivery"),
			"event", r.Header.Get("X-Forgejo-Event"),
		)
		if !strings.HasPrefix(r.Header.Get("X-Forgejo-Event"), workflowRunPrefix) {
			log.DebugContext(r.Context(), "ignored Forgejo event")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var event forgejo.WorkflowRunEvent
		if err := json.Unmarshal(body, &event); err != nil || event.Run == nil || !forgejo.ValidSHA(event.Run.CommitSHA) {
			log.WarnContext(r.Context(), "rejected malformed Forgejo workflow-run event", "error", err)
			http.Error(w, "malformed workflow-run event", http.StatusBadRequest)
			return
		}
		log = log.With("repository", event.Run.Repository.Name.String(), "sha", event.Run.CommitSHA, "run", event.Run.ID)
		repo, ok := cfg.ByForgejo(event.Run.Repository.Name)
		if !ok {
			log.DebugContext(r.Context(), "ignored Forgejo event for an unconfigured repository")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		enqueue(repo, event.Run.CommitSHA)
		log.InfoContext(r.Context(), "accepted Forgejo event")
		w.WriteHeader(http.StatusAccepted)
	})
}

// validSignature checks a hex-encoded HMAC-SHA256 of body. An empty secret
// never validates, because anyone could compute that signature.
func validSignature(secret, body []byte, signature string) bool {
	got, err := hex.DecodeString(signature)
	if err != nil || len(secret) == 0 {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return hmac.Equal(got, mac.Sum(nil))
}
