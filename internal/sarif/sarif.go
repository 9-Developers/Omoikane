package sarif

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"path"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// Version is the only SARIF version Parse accepts.
	Version = "2.1.0"

	// MaxFindings caps the number of findings Parse returns from one report.
	MaxFindings = 10000

	// MaxMessageBytes caps the length of Finding.Message and Finding.Title.
	MaxMessageBytes = 4096

	// maxBaseDepth caps uriBaseId chains so cyclic references terminate.
	maxBaseDepth = 8
)

// ErrUnsupportedVersion is returned for reports that are not SARIF 2.1.0.
var ErrUnsupportedVersion = errors.New("sarif: unsupported version")

// Report holds the findings parsed from one SARIF file.
type Report struct {
	// Findings are the parsed results, in report order.
	Findings []Finding
	// Dropped counts results left out because the report exceeded
	// MaxFindings.
	Dropped int
}

// Parse decodes a SARIF 2.1.0 report and normalizes its results.
//
// The caller is responsible for limiting how much data r can return.
// Results whose kind is "pass" or "notApplicable", and results suppressed
// in the report, are skipped.
func Parse(r io.Reader) (*Report, error) {
	var log sarifLog
	if err := json.NewDecoder(r).Decode(&log); err != nil {
		return nil, fmt.Errorf("sarif: decode: %w", err)
	}
	if log.Version != Version {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedVersion, log.Version)
	}

	report := &Report{}
	for i := range log.Runs {
		parseRun(&log.Runs[i], report)
	}
	return report, nil
}

func parseRun(run *run, report *Report) {
	driver := &run.Tool.Driver
	version := driver.SemanticVersion
	if version == "" {
		version = driver.Version
	}

	byID := make(map[string]*rule, len(driver.Rules))
	for i := range driver.Rules {
		if _, ok := byID[driver.Rules[i].ID]; !ok {
			byID[driver.Rules[i].ID] = &driver.Rules[i]
		}
	}

	for i := range run.Results {
		res := &run.Results[i]
		if skip(res) {
			continue
		}
		if len(report.Findings) >= MaxFindings {
			report.Dropped++
			continue
		}

		ruleID, rl := lookupRule(res, driver.Rules, byID)
		f := Finding{
			Tool:        truncate(driver.Name),
			ToolVersion: truncate(version),
			RuleID:      truncate(ruleID),
			Title:       truncate(title(rl, ruleID)),
			Severity:    severity(res, rl),
			Message:     truncate(message(res, rl)),
		}
		if rl != nil {
			f.HelpURI = safeURL(rl.HelpURI)
		}
		if len(res.Locations) > 0 {
			loc := &res.Locations[0].PhysicalLocation
			f.Path = resolvePath(loc.ArtifactLocation, run.OriginalURIBaseIDs, run.Artifacts)
			f.StartLine, f.EndLine = lines(loc.Region)
		}
		report.Findings = append(report.Findings, f)
	}
}

// skip reports whether a result is not an actual finding.
func skip(res *result) bool {
	switch res.Kind {
	case "pass", "notApplicable":
		return true
	}
	for _, s := range res.Suppressions {
		// A suppression without a status, or with status "accepted", is in
		// effect. "underReview" and "rejected" are not.
		if s.Status == "" || s.Status == "accepted" {
			return true
		}
	}
	return false
}

// lookupRule finds the rule for a result by index, then by ID.
func lookupRule(res *result, rules []rule, byID map[string]*rule) (string, *rule) {
	id := res.RuleID
	if id == "" && res.Rule != nil {
		id = res.Rule.ID
	}

	index := res.RuleIndex
	if index == nil && res.Rule != nil {
		index = res.Rule.Index
	}
	if index != nil && *index >= 0 && *index < len(rules) {
		rl := &rules[*index]
		if id == "" || id == rl.ID {
			return rl.ID, rl
		}
	}

	if rl, ok := byID[id]; ok && id != "" {
		return id, rl
	}
	return id, nil
}

func title(rl *rule, ruleID string) string {
	if rl != nil {
		if rl.ShortDescription.Text != "" {
			return rl.ShortDescription.Text
		}
		if rl.Name != "" {
			return rl.Name
		}
	}
	return ruleID
}

// severity maps a numeric security-severity score, if present, to CVSS
// bands. Otherwise it maps the SARIF level, defaulting to "warning".
func severity(res *result, rl *rule) Severity {
	if s, ok := securitySeverity(res.Properties.SecuritySeverity); ok {
		return s
	}
	if rl != nil {
		if s, ok := securitySeverity(rl.Properties.SecuritySeverity); ok {
			return s
		}
	}

	level := res.Level
	if level == "" && rl != nil && rl.DefaultConfiguration != nil {
		level = rl.DefaultConfiguration.Level
	}
	switch level {
	case "error":
		return SeverityHigh
	case "note":
		return SeverityLow
	case "none":
		return SeverityInfo
	default:
		return SeverityMedium
	}
}

// securitySeverity parses a security-severity property, which tools write
// as either a string or a number.
func securitySeverity(raw json.RawMessage) (Severity, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		text = string(raw)
	}
	score, err := strconv.ParseFloat(strings.TrimSpace(text), 64)
	if err != nil || math.IsNaN(score) || score < 0 {
		return 0, false
	}
	switch {
	case score >= 9.0:
		return SeverityCritical, true
	case score >= 7.0:
		return SeverityHigh, true
	case score >= 4.0:
		return SeverityMedium, true
	case score > 0:
		return SeverityLow, true
	default:
		return SeverityInfo, true
	}
}

// message returns the result text, a formatted message string from the
// rule, or the rule description.
func message(res *result, rl *rule) string {
	if res.Message.Text != "" {
		// Only substitute when arguments are present: producers that never
		// use placeholders often leave literal braces unescaped.
		if len(res.Message.Arguments) > 0 {
			return formatMessage(res.Message.Text, res.Message.Arguments)
		}
		return res.Message.Text
	}
	if rl != nil {
		if res.Message.ID != "" {
			if m, ok := rl.MessageStrings[res.Message.ID]; ok && m.Text != "" {
				return formatMessage(m.Text, res.Message.Arguments)
			}
		}
		if rl.ShortDescription.Text != "" {
			return rl.ShortDescription.Text
		}
		return rl.FullDescription.Text
	}
	return ""
}

// formatMessage substitutes {n} placeholders and unescapes doubled braces,
// as described in SARIF 2.1.0 section 3.11.5.
//
// The output is capped just above MaxMessageBytes so the caller's truncate
// can cut on a rune boundary without the result retaining a larger buffer.
func formatMessage(format string, args []string) string {
	const limit = MaxMessageBytes + utf8.UTFMax
	var b strings.Builder
	// write appends as much of s as fits and reports whether there is room
	// for more.
	write := func(s string) bool {
		if room := limit - b.Len(); len(s) > room {
			b.WriteString(s[:room])
			return false
		}
		b.WriteString(s)
		return b.Len() < limit
	}

	for i := 0; i < len(format); i++ {
		c := format[i]
		var ok bool
		switch {
		case (c == '{' || c == '}') && i+1 < len(format) && format[i+1] == c:
			ok = write(format[i : i+1])
			i++
		case c == '{':
			end := strings.IndexByte(format[i:], '}')
			if end < 0 {
				write(format[i:])
				return b.String()
			}
			n, err := strconv.Atoi(format[i+1 : i+end])
			if err != nil || n < 0 || n >= len(args) {
				ok = write(format[i : i+end+1])
			} else {
				ok = write(args[n])
			}
			i += end
		default:
			ok = write(format[i : i+1])
		}
		if !ok {
			break
		}
	}
	return b.String()
}

// resolvePath turns an artifact location into a repository-relative path.
//
// A relative URI is relative to its uriBaseId, which is the scan root. Scans
// run from the repository root, so the URI is used as the path, prefixed by
// any relative URIs in the base chain. Absolute URIs cannot be mapped to the
// repository and resolve to "". So do cyclic or overly deep base chains.
//
// A location with only an index refers to run.artifacts; an invalid index
// resolves to "".
func resolvePath(loc artifactLocation, bases map[string]artifactLocation, artifacts []artifact) string {
	if loc.URI == "" && loc.Index != nil {
		if *loc.Index < 0 || *loc.Index >= len(artifacts) {
			return ""
		}
		loc = artifacts[*loc.Index].Location
	}

	parts := []string{loc.URI}
	baseID := loc.URIBaseID
	seen := make(map[string]bool)
	for baseID != "" {
		if seen[baseID] || len(seen) >= maxBaseDepth {
			return ""
		}
		seen[baseID] = true
		base, ok := bases[baseID]
		if !ok || base.URI == "" || isAbsolute(base.URI) {
			break
		}
		parts = append(parts, base.URI)
		baseID = base.URIBaseID
	}

	var joined strings.Builder
	for i := len(parts) - 1; i >= 0; i-- {
		p := parts[i]
		if isAbsolute(p) {
			return ""
		}
		joined.WriteString(p)
		if i > 0 && !strings.HasSuffix(p, "/") {
			joined.WriteByte('/')
		}
	}

	u, err := url.Parse(joined.String())
	if err != nil || u.Scheme != "" || u.Host != "" {
		return ""
	}
	p := u.Path
	if p == "" || strings.ContainsRune(p, 0) || strings.Contains(p, `\`) {
		return ""
	}
	p = path.Clean(p)
	if p == "." || p == ".." || strings.HasPrefix(p, "../") || strings.HasPrefix(p, "/") {
		return ""
	}
	return p
}

// isAbsolute reports whether a URI has a scheme or an absolute path.
func isAbsolute(uri string) bool {
	if strings.HasPrefix(uri, "/") {
		return true
	}
	u, err := url.Parse(uri)
	return err != nil || u.Scheme != ""
}

func lines(r *region) (int, int) {
	if r == nil || r.StartLine <= 0 {
		return 0, 0
	}
	end := r.EndLine
	if end < r.StartLine {
		end = r.StartLine
	}
	return r.StartLine, end
}

// safeURL returns s if it is an absolute http or https URL.
func safeURL(s string) string {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return truncate(s)
}

// truncate shortens s to at most MaxMessageBytes without splitting a UTF-8
// sequence.
func truncate(s string) string {
	if len(s) <= MaxMessageBytes {
		return s
	}
	// Cut before the rune that straddles the limit.
	i := MaxMessageBytes
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}

// The types below cover the subset of SARIF 2.1.0 that Parse reads.

type sarifLog struct {
	Version string `json:"version"`
	Runs    []run  `json:"runs"`
}

type run struct {
	Tool               tool                        `json:"tool"`
	Results            []result                    `json:"results"`
	OriginalURIBaseIDs map[string]artifactLocation `json:"originalUriBaseIds"`
	Artifacts          []artifact                  `json:"artifacts"`
}

type artifact struct {
	Location artifactLocation `json:"location"`
}

type tool struct {
	Driver toolComponent `json:"driver"`
}

type toolComponent struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	SemanticVersion string `json:"semanticVersion"`
	Rules           []rule `json:"rules"`
}

type rule struct {
	ID                   string                        `json:"id"`
	Name                 string                        `json:"name"`
	ShortDescription     multiformatMessage            `json:"shortDescription"`
	FullDescription      multiformatMessage            `json:"fullDescription"`
	MessageStrings       map[string]multiformatMessage `json:"messageStrings"`
	HelpURI              string                        `json:"helpUri"`
	DefaultConfiguration *configuration                `json:"defaultConfiguration"`
	Properties           properties                    `json:"properties"`
}

type configuration struct {
	Level string `json:"level"`
}

type properties struct {
	SecuritySeverity json.RawMessage `json:"security-severity"`
}

type multiformatMessage struct {
	Text string `json:"text"`
}

type resultMessage struct {
	Text      string   `json:"text"`
	ID        string   `json:"id"`
	Arguments []string `json:"arguments"`
}

type result struct {
	RuleID       string                  `json:"ruleId"`
	RuleIndex    *int                    `json:"ruleIndex"`
	Rule         *reportingDescriptorRef `json:"rule"`
	Kind         string                  `json:"kind"`
	Level        string                  `json:"level"`
	Message      resultMessage           `json:"message"`
	Locations    []location              `json:"locations"`
	Suppressions []suppression           `json:"suppressions"`
	Properties   properties              `json:"properties"`
}

type reportingDescriptorRef struct {
	ID    string `json:"id"`
	Index *int   `json:"index"`
}

type suppression struct {
	Status string `json:"status"`
}

type location struct {
	PhysicalLocation physicalLocation `json:"physicalLocation"`
}

type physicalLocation struct {
	ArtifactLocation artifactLocation `json:"artifactLocation"`
	Region           *region          `json:"region"`
}

type artifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId"`
	Index     *int   `json:"index"`
}

type region struct {
	StartLine int `json:"startLine"`
	EndLine   int `json:"endLine"`
}
