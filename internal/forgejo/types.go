package forgejo

import (
	"regexp"
	"time"

	"9dev.tech/omoikane/internal/config"
)

// Status is the state of a workflow run or job. Forgejo uses one field for
// both progress and conclusion.
type Status string

// Statuses reported by Forgejo.
const (
	StatusUnknown   Status = "unknown"
	StatusWaiting   Status = "waiting"
	StatusRunning   Status = "running"
	StatusBlocked   Status = "blocked"
	StatusSuccess   Status = "success"
	StatusFailure   Status = "failure"
	StatusCancelled Status = "cancelled"
	StatusSkipped   Status = "skipped"
)

// Done reports whether s is final.
func (s Status) Done() bool {
	switch s {
	case StatusSuccess, StatusFailure, StatusCancelled, StatusSkipped:
		return true
	default:
		return false
	}
}

// Run is one execution of a workflow.
type Run struct {
	ID int64 `json:"id"`
	// Number is the run's index within its repository, as shown in the UI.
	Number int64  `json:"index_in_repo"`
	Title  string `json:"title"`
	// WorkflowID is the workflow's file name, such as "build.yml".
	WorkflowID string     `json:"workflow_id"`
	Repository Repository `json:"repository"`
	CommitSHA  string     `json:"commit_sha"`
	// Ref is the short name of the branch or tag.
	Ref    string `json:"prettyref"`
	Event  string `json:"event"`
	Status Status `json:"status"`
	// Started and Stopped are nil until the run reaches that point.
	Started *time.Time `json:"started"`
	Stopped *time.Time `json:"stopped"`
	Created time.Time  `json:"created"`
	Updated time.Time  `json:"updated"`
	HTMLURL string     `json:"html_url"`
}

// Repository is the repository a run belongs to.
type Repository struct {
	Name config.RepoName `json:"full_name"`
}

// Job is one job of a run.
type Job struct {
	ID      int64  `json:"id"`
	RunID   int64  `json:"run_id"`
	Attempt int64  `json:"attempt"`
	Name    string `json:"name"`
	Status  Status `json:"status"`
	HTMLURL string `json:"html_url"`
}

// Artifact describes an archive uploaded by a run.
type Artifact struct {
	ID    int64  `json:"id"`
	RunID int64  `json:"run_id"`
	Name  string `json:"name"`
	// Expired artifacts are still listed but can no longer be downloaded.
	Expired bool `json:"expired"`
}

// WorkflowRunEvent is the payload of the workflow_run_* webhooks.
type WorkflowRunEvent struct {
	// Action is "new_run_attempt", "run_status_changed", or "run_completed".
	Action string `json:"action"`
	Run    *Run   `json:"run"`
}

var shaPattern = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

// ValidSHA reports whether s is a full SHA-1 or SHA-256 commit ID.
func ValidSHA(s string) bool {
	return shaPattern.MatchString(s)
}
