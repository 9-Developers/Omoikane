package sarif

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func parseFile(t *testing.T, name string) *Report {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	report, err := Parse(f)
	if err != nil {
		t.Fatalf("Parse(%s): %v", name, err)
	}
	return report
}

func countBySeverity(findings []Finding) map[Severity]int {
	counts := make(map[Severity]int)
	for _, f := range findings {
		counts[f.Severity]++
	}
	return counts
}

func findRule(t *testing.T, findings []Finding, ruleID string) Finding {
	t.Helper()
	for _, f := range findings {
		if f.RuleID == ruleID {
			return f
		}
	}
	t.Fatalf("no finding for rule %q", ruleID)
	return Finding{}
}

func TestParseTools(t *testing.T) {
	tests := []struct {
		file        string
		tool        string
		version     string
		total       int
		bySeverity  map[Severity]int
		paths       []string
		allMappable bool
	}{
		{
			file:    "trivy.sarif",
			tool:    "Trivy",
			version: "dev",
			total:   52,
			bySeverity: map[Severity]int{
				SeverityCritical: 2,
				SeverityHigh:     23,
				SeverityMedium:   23,
				SeverityLow:      1,
				SeverityInfo:     3,
			},
			paths:       []string{"cmd/app/main.go", "deploy/.env", "deploy/Dockerfile", "go.mod"},
			allMappable: true,
		},
		{
			file:        "semgrep.sarif",
			tool:        "Semgrep OSS",
			version:     "1.130.0",
			total:       10,
			bySeverity:  map[Severity]int{SeverityHigh: 6, SeverityMedium: 4},
			paths:       []string{"cmd/app/main.go", "deploy/.env"},
			allMappable: true,
		},
		{
			file:        "gitleaks.sarif",
			tool:        "gitleaks",
			version:     "v8.0.0", // gitleaks hardcodes this; the binary was 8.30.1
			total:       3,
			bySeverity:  map[Severity]int{SeverityMedium: 3},
			paths:       []string{"cmd/app/main.go", "deploy/.env"},
			allMappable: true,
		},
		{
			file:       "semgrep-absolute.sarif",
			tool:       "Semgrep OSS",
			version:    "1.130.0",
			total:      1,
			bySeverity: map[Severity]int{SeverityMedium: 1},
			paths:      []string{""},
		},
		{file: "trivy-empty.sarif", bySeverity: map[Severity]int{}},
		{file: "gitleaks-empty.sarif", bySeverity: map[Severity]int{}},
	}

	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			report := parseFile(t, tt.file)
			if len(report.Findings) != tt.total {
				t.Fatalf("got %d findings, want %d", len(report.Findings), tt.total)
			}
			if report.Dropped != 0 {
				t.Errorf("Dropped = %d, want 0", report.Dropped)
			}

			got := countBySeverity(report.Findings)
			if fmt.Sprint(got) != fmt.Sprint(tt.bySeverity) {
				t.Errorf("by severity = %v, want %v", got, tt.bySeverity)
			}

			paths := make(map[string]bool)
			for _, f := range report.Findings {
				paths[f.Path] = true
				if f.Tool != tt.tool || f.ToolVersion != tt.version {
					t.Errorf("tool = %q %q, want %q %q", f.Tool, f.ToolVersion, tt.tool, tt.version)
				}
				if f.RuleID == "" || f.Title == "" || f.Message == "" {
					t.Errorf("finding missing rule, title, or message: %+v", f)
				}
				if f.StartLine <= 0 || f.EndLine < f.StartLine {
					t.Errorf("bad line range %d-%d: %+v", f.StartLine, f.EndLine, f)
				}
				if tt.allMappable && f.Path == "" {
					t.Errorf("unmapped path: %+v", f)
				}
			}
			for _, p := range tt.paths {
				if !paths[p] {
					t.Errorf("no finding with path %q; got %v", p, paths)
				}
			}
			if len(paths) != len(tt.paths) {
				t.Errorf("got paths %v, want %v", paths, tt.paths)
			}
		})
	}
}

func TestParseTrivyDetails(t *testing.T) {
	findings := parseFile(t, "trivy.sarif").Findings

	f := findRule(t, findings, "CVE-2024-45337")
	want := Finding{
		Tool:        "Trivy",
		ToolVersion: "dev",
		RuleID:      "CVE-2024-45337",
		Title:       "golang.org/x/crypto/ssh: Misuse of ServerConfig.PublicKeyCallback may cause authorization bypass in golang.org/x/crypto",
		Severity:    SeverityHigh,
		Path:        "go.mod",
		StartLine:   1,
		EndLine:     1,
		Message:     f.Message,
		HelpURI:     "https://avd.aquasec.com/nvd/cve-2024-45337",
	}
	if f != want {
		t.Errorf("got %+v\nwant %+v", f, want)
	}
	if !strings.HasPrefix(f.Message, "Package: golang.org/x/crypto\n") {
		t.Errorf("Message = %q", f.Message)
	}

	if s := findRule(t, findings, "aws-access-key-id"); s.Severity != SeverityCritical || s.Path != "cmd/app/main.go" {
		t.Errorf("secret finding = %+v", s)
	}
	if s := findRule(t, findings, "GO-2026-5932"); s.Severity != SeverityInfo {
		t.Errorf("unknown-severity finding = %+v", s)
	}
	if s := findRule(t, findings, "DS-0026"); s.Severity != SeverityLow || s.Path != "deploy/Dockerfile" {
		t.Errorf("misconfig finding = %+v", s)
	}
}

func TestParseSemgrepDetails(t *testing.T) {
	findings := parseFile(t, "semgrep.sarif").Findings

	f := findRule(t, findings, "go.lang.security.audit.dangerous-exec-command.dangerous-exec-command")
	if f.Severity != SeverityHigh || f.Path != "cmd/app/main.go" || f.StartLine != 19 || f.EndLine != 19 {
		t.Errorf("got %+v", f)
	}
	if f.HelpURI != "https://semgrep.dev/r/go.lang.security.audit.dangerous-exec-command.dangerous-exec-command" {
		t.Errorf("HelpURI = %q", f.HelpURI)
	}

	f = findRule(t, findings, "go.lang.security.audit.crypto.use_of_weak_crypto.use-of-md5")
	if f.Severity != SeverityMedium || f.StartLine != 20 {
		t.Errorf("got %+v", f)
	}
}

func TestParseGitleaksDetails(t *testing.T) {
	findings := parseFile(t, "gitleaks.sarif").Findings

	f := findRule(t, findings, "aws-access-token")
	want := Finding{
		Tool:        "gitleaks",
		ToolVersion: "v8.0.0",
		RuleID:      "aws-access-token",
		Title:       "Identified a pattern that may indicate AWS credentials, risking unauthorized cloud resource access and data breaches on AWS platforms.",
		Severity:    SeverityMedium,
		Path:        "cmd/app/main.go",
		StartLine:   11,
		EndLine:     11,
		Message:     f.Message,
	}
	if f != want {
		t.Errorf("got %+v\nwant %+v", f, want)
	}
	if !strings.HasPrefix(f.Message, "aws-access-token has detected secret for file cmd/app/main.go") {
		t.Errorf("Message = %q", f.Message)
	}
}

func TestParseEdgeCases(t *testing.T) {
	report := parseFile(t, "edge-cases.sarif")

	want := []Finding{
		{
			RuleID: "R0", Title: "Rule zero", Severity: SeverityLow,
			Path: "src/main.go", StartLine: 3, EndLine: 3,
			Message: "Found x in y {literal} {7}",
		},
		{
			RuleID: "R1", Title: "RuleOne", Severity: SeverityLow,
			StartLine: 1, EndLine: 2,
			Message: "score wins over level", HelpURI: "https://example.com/r1",
		},
		{
			RuleID: "R2", Title: "R2", Severity: SeverityHigh,
			Message: "rule by reference index",
		},
		{
			RuleID: "R2", Title: "R2", Severity: SeverityHigh,
			Path: "dir name/f.go", StartLine: 10, EndLine: 10,
			Message: "kept: suppression rejected",
		},
		{
			RuleID: "UNKNOWN", Title: "UNKNOWN", Severity: SeverityCritical,
		},
		{
			RuleID: "R1", Title: "RuleOne", Severity: SeverityLow,
			Message: "index disagrees with id", HelpURI: "https://example.com/r1",
		},
		{
			RuleID: "R2", Title: "R2", Severity: SeverityInfo,
			Message: "level none",
		},
		{
			RuleID: "R2", Title: "R2", Severity: SeverityHigh,
			Path: "pkg/a.go", StartLine: 7, EndLine: 7,
			Message: "Inline arg {kept} {1}",
		},
		{
			RuleID: "R2", Title: "R2", Severity: SeverityHigh,
			Message: "Literal {{braces}} without arguments",
		},
	}

	if len(report.Findings) != len(want) {
		t.Fatalf("got %d findings, want %d: %+v", len(report.Findings), len(want), report.Findings)
	}
	for i, w := range want {
		w.Tool, w.ToolVersion = "edge", "0.1"
		if report.Findings[i] != w {
			t.Errorf("finding %d:\ngot  %+v\nwant %+v", i, report.Findings[i], w)
		}
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		version bool
	}{
		{name: "malformed", input: `{"version": "2.1.0", "runs": [`},
		{name: "not an object", input: `[]`},
		{name: "old version", input: `{"version": "2.0.0", "runs": []}`, version: true},
		{name: "missing version", input: `{"runs": []}`, version: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tt.input))
			if err == nil {
				t.Fatal("expected error")
			}
			if got := errors.Is(err, ErrUnsupportedVersion); got != tt.version {
				t.Errorf("errors.Is(ErrUnsupportedVersion) = %v, want %v (%v)", got, tt.version, err)
			}
		})
	}
}

func TestParseMaxFindings(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[`)
	for i := range MaxFindings + 5 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"ruleId":"r","message":{"text":"m"}}`)
	}
	b.WriteString(`]}]}`)

	report, err := Parse(strings.NewReader(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != MaxFindings || report.Dropped != 5 {
		t.Errorf("got %d findings, %d dropped", len(report.Findings), report.Dropped)
	}
}

func TestFormatMessageBounded(t *testing.T) {
	huge := strings.Repeat("x", 1<<20)
	tests := map[string]struct {
		format string
		args   []string
	}{
		"unmatched brace": {format: "{" + huge},
		"literal text":    {format: huge},
		"large argument":  {format: "a {0} b", args: []string{huge}},
		"many arguments":  {format: strings.Repeat("{0}", 1000), args: []string{strings.Repeat("y", 100)}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got := formatMessage(tt.format, tt.args)
			if len(got) > MaxMessageBytes+utf8.UTFMax {
				t.Errorf("len = %d, want <= %d", len(got), MaxMessageBytes+utf8.UTFMax)
			}
			if len(got) < MaxMessageBytes {
				t.Errorf("len = %d, output cut short", len(got))
			}
		})
	}
}

func TestParseSharedTemplateBounded(t *testing.T) {
	template := `{` + strings.Repeat("x", 1<<20)
	input := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t","rules":[` +
		`{"id":"r","messageStrings":{"m":{"text":"` + template + `"}}}]}},"results":[` +
		`{"ruleId":"r","message":{"id":"m"}},{"ruleId":"r","message":{"id":"m"}}]}]}`

	report, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	for i, f := range report.Findings {
		if len(f.Message) > MaxMessageBytes {
			t.Errorf("finding %d: len(Message) = %d", i, len(f.Message))
		}
	}
}

func TestTruncate(t *testing.T) {
	long := strings.Repeat("a", MaxMessageBytes-1) + "é" + "b"
	got := truncate(long)
	if len(got) != MaxMessageBytes-1 || !utf8.ValidString(got) {
		t.Errorf("len = %d, valid = %v", len(got), utf8.ValidString(got))
	}
	if got := truncate("short"); got != "short" {
		t.Errorf("truncate(short) = %q", got)
	}
}

func TestSecuritySeverity(t *testing.T) {
	tests := []struct {
		raw  string
		want Severity
		ok   bool
	}{
		{`"10.0"`, SeverityCritical, true},
		{`"9.0"`, SeverityCritical, true},
		{`8.9`, SeverityHigh, true},
		{`"7.0"`, SeverityHigh, true},
		{`"6.9"`, SeverityMedium, true},
		{`"4.0"`, SeverityMedium, true},
		{`"3.9"`, SeverityLow, true},
		{`"0.1"`, SeverityLow, true},
		{`"0.0"`, SeverityInfo, true},
		{``, 0, false},
		{`"high"`, 0, false},
		{`"-1"`, 0, false},
		{`null`, 0, false},
	}
	for _, tt := range tests {
		got, ok := securitySeverity([]byte(tt.raw))
		if got != tt.want || ok != tt.ok {
			t.Errorf("securitySeverity(%s) = %v, %v; want %v, %v", tt.raw, got, ok, tt.want, tt.ok)
		}
	}
}

func TestSeverityString(t *testing.T) {
	for s, want := range map[Severity]string{
		SeverityInfo:     "info",
		SeverityLow:      "low",
		SeverityMedium:   "medium",
		SeverityHigh:     "high",
		SeverityCritical: "critical",
		Severity(9):      "Severity(9)",
	} {
		if got := s.String(); got != want {
			t.Errorf("%d.String() = %q, want %q", int(s), got, want)
		}
	}
}
