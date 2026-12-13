// Package sarif parses SARIF 2.1.0 reports into normalized findings.
//
// Scanners such as Trivy, Semgrep, and gitleaks upload SARIF files as Forgejo
// Actions artifacts. This package decodes those files so their results can be
// summarized in the pull request comment and published as inline findings.
package sarif
