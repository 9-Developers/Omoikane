# Omoikane

GitHub App and webhook service that publishes Forgejo Actions results on the
GitHub mirror's pull requests. Forgejo runs CI on branch pushes; pull requests
live on the GitHub push mirror. Omoikane bridges the two.

## What it publishes

- **Check runs:** one per Forgejo workflow, with the run's conclusion and a
  details link to the Forgejo run. Status only.
- **Sticky PR comment:** one summary comment per pull request, edited in
  place: workflow and job status, findings counts by tool and severity, and
  links to the Forgejo runs.
- **Inline findings on changed lines:**
  - Public mirrors: SARIF uploaded to GitHub code scanning, for PR branches
    and for `main` so code scanning has a baseline to compare against.
  - Private mirrors (no GitHub Code Security): check-run annotations on
    changed lines only, at most 50 per API request.
  - A repository uses exactly one of these, never both.

## Architecture

- `cmd/omoikane`: entry point (`omoikane serve`).
- `internal/config`: config file and secrets loading; Forgejo-to-GitHub repo
  map and the inline-findings mode for each repository.
- `internal/server`: HTTP server, webhook endpoints, HMAC verification,
  health endpoint.
- `internal/forgejo`: Forgejo API client (runs by `head_sha`, jobs,
  artifacts).
- `internal/github`: GitHub App auth (JWT, installation tokens) and API
  client.
- `internal/sarif`: SARIF 2.1.0 parsing into normalized findings.
- `internal/report`: Markdown rendering for check runs and the PR comment.
- `internal/reconcile`: per-SHA queue, debounce, idempotent reconcile,
  periodic sweeper.

Flow: a Forgejo workflow-run webhook, a GitHub `pull_request` webhook, or the
sweeper queues a (repository, SHA) pair. Reconcile fetches the Forgejo runs,
jobs, and SARIF artifacts for that SHA, finds the GitHub pull requests for
it, and publishes. If the push mirror has not synced the commit yet, retry
with backoff.

## Invariants

- Reconcile is idempotent and the service keeps no persistent state. GitHub
  is the source of truth: the sticky comment is found by its
  `<!-- omoikane -->` marker, and check runs by `external_id`.
- Verify every webhook signature (`X-Hub-Signature-256`,
  `X-Forgejo-Signature`) before parsing the body.
- Treat artifacts as untrusted: cap zip and decompressed sizes, escape all
  SARIF text before rendering Markdown, and stay under GitHub limits (65,536
  characters per comment, 50 annotations per request).
- Detect reports by contents (`*.sarif` files inside artifacts), not by
  artifact name.
- Never log tokens, private keys, or webhook secrets.
- Forgejo access is read-only. GitHub App permissions stay minimal: Checks
  read/write, Pull requests read/write, Code scanning alerts read/write,
  Metadata read.

## Consumer workflows

Repositories that use Omoikane must run CI on pushes to every branch, not on
`pull_request`, because pull requests are not opened on Forgejo. Scanner jobs
upload SARIF artifacts with `if: always()` so failing scans still report.
Scanners run from the repository root and scan `.`, not
`${{ forgejo.workspace }}`: absolute paths in SARIF cannot be mapped to
repository files, so those findings are counted but never shown inline.

## Conventions

- Go standard library first: `net/http`, `log/slog`, `encoding/json`. Add a
  dependency only with a clear reason, such as `go-github` or
  `ghinstallation`.
- Tests use real Trivy, Semgrep, and gitleaks SARIF output stored in
  `testdata/`.
- Run `go vet ./...` and `go test ./...` before committing.
