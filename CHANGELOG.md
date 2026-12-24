# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Added

- SARIF 2.1.0 parser that normalizes Trivy, Semgrep, and gitleaks results
  into findings with a common severity scale.
- Configuration loading: a JSON file maps Forgejo repositories to their GitHub
  mirrors, and secrets come from environment variables or files.
- Forgejo API client that lists workflow runs, jobs, and artifacts, and
  extracts size-limited SARIF reports from artifact archives.
- Webhook handler for Forgejo 17 workflow-run events with signature
  verification.

### Changed

- Restructured source into `cmd/omoikane` and `internal/sarif`.
- Rewrote the README description.
- Security scans run on `.` so SARIF paths are repository-relative.

### Deprecated

### Fixed

### Removed
