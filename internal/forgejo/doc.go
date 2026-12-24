// Package forgejo is a read-only client for the Forgejo Actions API.
//
// It lists the workflow runs for a commit, their jobs, and their artifacts,
// and extracts SARIF reports from artifact archives. It also defines the
// workflow-run webhook payload, which was introduced in Forgejo 17.
package forgejo
