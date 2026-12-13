package sarif

import "strconv"

// Severity is the normalized severity of a finding. Higher values are more
// severe, so severities can be compared and sorted directly.
type Severity int

// Severities from least to most severe.
const (
	SeverityInfo Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

// String returns the lowercase name of s.
func (s Severity) String() string {
	switch s {
	case SeverityInfo:
		return "info"
	case SeverityLow:
		return "low"
	case SeverityMedium:
		return "medium"
	case SeverityHigh:
		return "high"
	case SeverityCritical:
		return "critical"
	default:
		return "Severity(" + strconv.Itoa(int(s)) + ")"
	}
}

// Finding is one scanner result, normalized across tools.
//
// All text fields come from an untrusted report. They are not escaped and
// must be escaped before rendering.
type Finding struct {
	// Tool is the scanner name, such as "Trivy", "Semgrep OSS", or "gitleaks".
	Tool string
	// ToolVersion is the scanner version, if the report includes one.
	ToolVersion string
	// RuleID identifies the rule that produced the finding.
	RuleID string
	// Title is a short description of the rule, falling back to its name or ID.
	Title string
	// Severity is the normalized severity.
	Severity Severity
	// Path is the repository-relative, slash-separated file path. It is empty
	// when the report has no location or the location cannot be mapped to a
	// path inside the repository, such as an absolute path.
	Path string
	// StartLine is the first line of the finding, starting at 1. Zero means
	// the finding applies to the whole file or has no location.
	StartLine int
	// EndLine is the last line of the finding. It equals StartLine for
	// single-line findings and is zero when StartLine is zero.
	EndLine int
	// Message describes this occurrence of the finding.
	Message string
	// HelpURI links to documentation for the rule. Only http and https links
	// are kept.
	HelpURI string
}
