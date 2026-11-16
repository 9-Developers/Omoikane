package parser

import (
	"encoding/json"
)

type ArtifactLocation struct {
	Uri       string `json:"uri"`
	UriBaseId string `json:"uriBaseId"`
}

type Configuration struct {
	Level string `json:"level"`
}

type Driver struct {
	FullName       string `json:"fullName"`
	InformationUri string `json:"informationUri"`
	Name           string `json:"name"`
	Rules          []Rule `json:"rules"`
	Version        string `json:"version"`
}

type Help struct {
	Markdown string `json:"markdown"`
	Text     string `json:"text"`
}

type Location struct {
	Message          Message          `json:"message"`
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
}
type OriginalUriBaseIds struct {
	RootPath Path `json:"ROOTPATH"`
}

type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           Region           `json:"region"`
}

type Message struct {
	Text string `json:"text"`
}

type Path struct {
	Uri string `json:"uri"`
}

type Properties struct {
	Cvssv3BaseScore  float32  `json:"cvssv3_baseScore"`
	Cvssv3Vector     string   `json:"cvssv3_vector"`
	Precision        string   `json:"precision"`
	SecuritySeverity string   `json:"security-severity"`
	Tags             []string `json:"tags"`
}

type Report struct {
	Runs    []Run  `json:"runs"`
	Version string `json:"version"`
}

type Region struct {
	EndColumn   int32 `json:"endColumn"`
	EndLine     int32 `json:"endLine"`
	StartColumn int32 `json:"startColumn"`
	StartLine   int32 `json:"startLine"`
}

type Result struct {
	Level     string     `json:"level"`
	Locations []Location `json:"locations"`
	Message   Message    `json:"message"`
	RuleId    string     `json:"ruleId"`
	RuleIndex int32      `json:"ruleIndex"`
}

type Rule struct {
	DefaultConfiguration Configuration `json:"defaultConfiguration"`
	FullDescription      Message       `json:"fullDescription"`
	Help                 Help          `json:"help"`
	HelpUri              string        `json:"helpUri"`
	Id                   string        `json:"id"`
	Name                 string        `json:"name"`
	Properties           Properties    `json:"properties"`
	ShortDescription     Message       `json:"shortDescription"`
}

type Run struct {
	ColumnKind         string             `json:"columnKind"`
	OriginalUriBaseIds OriginalUriBaseIds `json:"originalUriBaseIds"`
	Results            []Result           `json:"results"`
	Tool               Tool               `json:"tool"`
}

type Tool struct {
	Driver Driver `json:"driver"`
}

// Parse report input.
func Parse(input []byte) error {
	var report Report
	if err := json.Unmarshal(input, &report); err != nil {
		return err
	}

	return nil
}
