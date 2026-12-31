package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// ============================================================================
// SECTION: shared reporting & export engine (used by every OWL tool)
// ============================================================================

// Severity levels, ordered.
const (
	SevInfo     = "INFO"
	SevLow      = "LOW"
	SevMedium   = "MEDIUM"
	SevHigh     = "HIGH"
	SevCritical = "CRITICAL"
)

func sevRank(s string) int {
	switch strings.ToUpper(s) {
	case SevCritical:
		return 4
	case SevHigh:
		return 3
	case SevMedium:
		return 2
	case SevLow:
		return 1
	default:
		return 0
	}
}

func sevColor(s string) string {
	switch strings.ToUpper(s) {
	case SevCritical:
		return R + B
	case SevHigh:
		return R
	case SevMedium:
		return YLW
	case SevLow:
		return W
	default:
		return GY
	}
}

// Finding is the universal record emitted by the domain engine.
type Finding struct {
	ID       string            `json:"id"`
	Title    string            `json:"title"`
	Severity string            `json:"severity"`
	Category string            `json:"category"`
	Detail   string            `json:"detail"`
	Evidence string            `json:"evidence,omitempty"`
	Location string            `json:"location,omitempty"`
	Remedy   string            `json:"remediation,omitempty"`
	Attck    []string          `json:"attack,omitempty"`
	CWE      string            `json:"cwe,omitempty"`
	Score    float64           `json:"score,omitempty"`
	Meta     map[string]string `json:"meta,omitempty"`
}

// Report groups findings plus metadata for export.
type Report struct {
	Tool     string            `json:"tool"`
	Version  string            `json:"version"`
	Target   string            `json:"target"`
	Started  time.Time         `json:"started"`
	Finished time.Time         `json:"finished"`
	Summary  map[string]int    `json:"summary"`
	Grade    string            `json:"grade"`
	Score    float64           `json:"score"`
	Findings []Finding         `json:"findings"`
	Extra    map[string]string `json:"extra,omitempty"`
}

func newReport(target string) *Report {
	return &Report{
		Tool:    APPNAME,
		Version: VERSION,
		Target:  target,
		Started: time.Now(),
		Summary: map[string]int{},
		Extra:   map[string]string{},
	}
}

func (r *Report) add(f Finding) {
	if f.ID == "" {
		f.ID = fmt.Sprintf("%s-%04d", strings.ToUpper(APPNAME), len(r.Findings)+1)
	}
	r.Findings = append(r.Findings, f)
}

func (r *Report) finalize() {
	r.Finished = time.Now()
	r.Summary = map[string]int{}
	for _, f := range r.Findings {
		r.Summary[strings.ToUpper(f.Severity)]++
	}
	r.Score, r.Grade = gradeFindings(r.Findings)
}

// gradeFindings returns a 0..100 posture score and an A+..F letter grade.
// The score penalises by severity using a weighted, saturating model so that a
// single critical issue cannot be masked by many clean checks.
func gradeFindings(fs []Finding) (float64, string) {
	if len(fs) == 0 {
		return 100.0, "A+"
	}
	weights := map[string]float64{SevCritical: 40, SevHigh: 20, SevMedium: 8, SevLow: 3, SevInfo: 0}
	var penalty float64
	for _, f := range fs {
		penalty += weights[strings.ToUpper(f.Severity)]
	}
	// saturating curve
	score := 100.0 - penalty
	if score < 0 {
		score = 0
	}
	return score, letterGrade(score)
}

func letterGrade(score float64) string {
	switch {
	case score >= 97:
		return "A+"
	case score >= 93:
		return "A"
	case score >= 90:
		return "A-"
	case score >= 87:
		return "B+"
	case score >= 83:
		return "B"
	case score >= 80:
		return "B-"
	case score >= 77:
		return "C+"
	case score >= 73:
		return "C"
	case score >= 70:
		return "C-"
	case score >= 67:
		return "D+"
	case score >= 60:
		return "D"
	default:
		return "F"
	}
}

func gradeColor(g string) string {
	switch {
	case strings.HasPrefix(g, "A"):
		return GRN + B
	case strings.HasPrefix(g, "B"):
		return GRN
	case strings.HasPrefix(g, "C"):
		return YLW
	case strings.HasPrefix(g, "D"):
		return R
	default:
		return R + B
	}
}

// ---------------------------------------------------------------------------
// MITRE ATT&CK — a curated, real subset of enterprise techniques used for
// tagging findings. IDs follow the Txxxx / Txxxx.yyy convention.
// ---------------------------------------------------------------------------

var attckNames = map[string]string{
	"T1003": "OS Credential Dumping",
	"T1005": "Data from Local System",
	"T1014": "Rootkit",
	"T1021": "Remote Services",
	"T1027": "Obfuscated Files or Information",
	"T1036": "Masquerading",
	"T1040": "Network Sniffing",
	"T1046": "Network Service Discovery",
	"T1048": "Exfiltration Over Alternative Protocol",
	"T1055": "Process Injection",
	"T1059": "Command and Scripting Interpreter",
	"T1068": "Exploitation for Privilege Escalation",
	"T1070": "Indicator Removal",
	"T1071": "Application Layer Protocol",
	"T1078": "Valid Accounts",
	"T1090": "Proxy",
	"T1095": "Non-Application Layer Protocol",
	"T1098": "Account Manipulation",
	"T1105": "Ingress Tool Transfer",
	"T1110": "Brute Force",
	"T1132": "Data Encoding",
	"T1140": "Deobfuscate/Decode Files or Information",
	"T1176": "Browser Extensions",
	"T1190": "Exploit Public-Facing Application",
	"T1203": "Exploitation for Client Execution",
	"T1204": "User Execution",
	"T1210": "Exploitation of Remote Services",
	"T1211": "Exploitation for Defense Evasion",
	"T1212": "Exploitation for Credential Access",
	"T1497": "Virtualization/Sandbox Evasion",
	"T1518": "Software Discovery",
	"T1552": "Unsecured Credentials",
	"T1553": "Subvert Trust Controls",
	"T1557": "Adversary-in-the-Middle",
	"T1562": "Impair Defenses",
	"T1564": "Hide Artifacts",
	"T1570": "Lateral Tool Transfer",
	"T1571": "Non-Standard Port",
	"T1572": "Protocol Tunneling",
	"T1573": "Encrypted Channel",
	"T1587": "Develop Capabilities",
	"T1588": "Obtain Capabilities",
	"T1590": "Gather Victim Network Information",
	"T1600": "Weaken Encryption",
	"T1601": "Modify System Image",
	"T1649": "Steal or Forge Authentication Certificates",
}

func attckName(id string) string {
	base := id
	if i := strings.Index(id, "."); i >= 0 {
		base = id[:i]
	}
	if n, ok := attckNames[base]; ok {
		return n
	}
	return "technique"
}

// ---------------------------------------------------------------------------
// Export engine: TXT, Markdown, JSON, CSV, SARIF 2.1.0
// ---------------------------------------------------------------------------

func exportReport(r *Report, format string) (string, error) {
	switch strings.ToLower(format) {
	case "", "txt", "text":
		return exportTXT(r), nil
	case "md", "markdown":
		return exportMD(r), nil
	case "json":
		return exportJSON(r)
	case "csv":
		return exportCSV(r)
	case "sarif":
		return exportSARIF(r)
	case "html":
		return exportHTML(r), nil
	default:
		return "", fmt.Errorf("unknown format %q (want txt|md|json|csv|sarif|html)", format)
	}
}

func exportTXT(r *Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s v%s — report\n", r.Tool, r.Version)
	fmt.Fprintf(&b, "Target   : %s\n", r.Target)
	fmt.Fprintf(&b, "Started  : %s\n", r.Started.Format(time.RFC3339))
	fmt.Fprintf(&b, "Finished : %s\n", r.Finished.Format(time.RFC3339))
	fmt.Fprintf(&b, "Grade    : %s (%.1f/100)\n", r.Grade, r.Score)
	b.WriteString(strings.Repeat("=", 72) + "\n")
	keys := []string{SevCritical, SevHigh, SevMedium, SevLow, SevInfo}
	b.WriteString("Summary: ")
	for _, k := range keys {
		fmt.Fprintf(&b, "%s=%d  ", k, r.Summary[k])
	}
	b.WriteString("\n" + strings.Repeat("=", 72) + "\n\n")
	for i, f := range r.Findings {
		fmt.Fprintf(&b, "[%d] %s  <%s>\n", i+1, f.Title, strings.ToUpper(f.Severity))
		fmt.Fprintf(&b, "    id       : %s\n", f.ID)
		if f.Category != "" {
			fmt.Fprintf(&b, "    category : %s\n", f.Category)
		}
		if f.Location != "" {
			fmt.Fprintf(&b, "    location : %s\n", f.Location)
		}
		if f.Detail != "" {
			fmt.Fprintf(&b, "    detail   : %s\n", f.Detail)
		}
		if f.Evidence != "" {
			fmt.Fprintf(&b, "    evidence : %s\n", f.Evidence)
		}
		if f.CWE != "" {
			fmt.Fprintf(&b, "    cwe      : %s\n", f.CWE)
		}
		if len(f.Attck) > 0 {
			var parts []string
			for _, a := range f.Attck {
				parts = append(parts, a+" ("+attckName(a)+")")
			}
			fmt.Fprintf(&b, "    att&ck   : %s\n", strings.Join(parts, ", "))
		}
		if f.Remedy != "" {
			fmt.Fprintf(&b, "    remedy   : %s\n", f.Remedy)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func exportMD(r *Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s v%s — Report\n\n", r.Tool, r.Version)
	fmt.Fprintf(&b, "- **Target:** %s\n", r.Target)
	fmt.Fprintf(&b, "- **Started:** %s\n", r.Started.Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Finished:** %s\n", r.Finished.Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Grade:** %s (%.1f/100)\n\n", r.Grade, r.Score)
	b.WriteString("## Summary\n\n| Severity | Count |\n|---|---|\n")
	for _, k := range []string{SevCritical, SevHigh, SevMedium, SevLow, SevInfo} {
		fmt.Fprintf(&b, "| %s | %d |\n", k, r.Summary[k])
	}
	b.WriteString("\n## Findings\n\n")
	for i, f := range r.Findings {
		fmt.Fprintf(&b, "### %d. %s `%s`\n\n", i+1, f.Title, strings.ToUpper(f.Severity))
		if f.Detail != "" {
			fmt.Fprintf(&b, "%s\n\n", f.Detail)
		}
		fmt.Fprintf(&b, "- id: `%s`\n", f.ID)
		if f.Category != "" {
			fmt.Fprintf(&b, "- category: %s\n", f.Category)
		}
		if f.Location != "" {
			fmt.Fprintf(&b, "- location: `%s`\n", f.Location)
		}
		if f.Evidence != "" {
			fmt.Fprintf(&b, "- evidence: `%s`\n", f.Evidence)
		}
		if f.CWE != "" {
			fmt.Fprintf(&b, "- cwe: %s\n", f.CWE)
		}
		if len(f.Attck) > 0 {
			var parts []string
			for _, a := range f.Attck {
				parts = append(parts, fmt.Sprintf("%s (%s)", a, attckName(a)))
			}
			fmt.Fprintf(&b, "- att&ck: %s\n", strings.Join(parts, ", "))
		}
		if f.Remedy != "" {
			fmt.Fprintf(&b, "- remediation: %s\n", f.Remedy)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func exportJSON(r *Report) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func exportCSV(r *Report) (string, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	w.Write([]string{"id", "title", "severity", "category", "location", "cwe", "attack", "detail", "remediation"})
	for _, f := range r.Findings {
		w.Write([]string{f.ID, f.Title, strings.ToUpper(f.Severity), f.Category, f.Location, f.CWE, strings.Join(f.Attck, " "), f.Detail, f.Remedy})
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// SARIF 2.1.0 export.
func sarifLevel(sev string) string {
	switch strings.ToUpper(sev) {
	case SevCritical, SevHigh:
		return "error"
	case SevMedium:
		return "warning"
	case SevLow:
		return "note"
	default:
		return "none"
	}
}

func exportSARIF(r *Report) (string, error) {
	type sarifMsg struct {
		Text string `json:"text"`
	}
	type sarifArtifactLoc struct {
		URI string `json:"uri"`
	}
	type sarifPhysLoc struct {
		ArtifactLocation sarifArtifactLoc `json:"artifactLocation"`
	}
	type sarifLoc struct {
		PhysicalLocation sarifPhysLoc `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID    string            `json:"ruleId"`
		Level     string            `json:"level"`
		Message   sarifMsg          `json:"message"`
		Locations []sarifLoc        `json:"locations,omitempty"`
		Props     map[string]string `json:"properties,omitempty"`
	}
	type sarifRule struct {
		ID               string   `json:"id"`
		Name             string   `json:"name"`
		ShortDescription sarifMsg `json:"shortDescription"`
		Tags             []string `json:"-"`
	}
	type sarifDriver struct {
		Name           string      `json:"name"`
		Version        string      `json:"version"`
		InformationURI string      `json:"informationUri"`
		Rules          []sarifRule `json:"rules"`
	}
	type sarifTool struct {
		Driver sarifDriver `json:"driver"`
	}
	type sarifRun struct {
		Tool    sarifTool     `json:"tool"`
		Results []sarifResult `json:"results"`
	}
	type sarifDoc struct {
		Schema  string     `json:"$schema"`
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}
	ruleIdx := map[string]bool{}
	var rules []sarifRule
	var results []sarifResult
	for _, f := range r.Findings {
		rid := f.ID
		if rid == "" {
			rid = strings.ToUpper(APPNAME)
		}
		if !ruleIdx[rid] {
			ruleIdx[rid] = true
			rules = append(rules, sarifRule{ID: rid, Name: f.Title, ShortDescription: sarifMsg{Text: f.Title}})
		}
		loc := []sarifLoc{}
		if f.Location != "" {
			loc = append(loc, sarifLoc{PhysicalLocation: sarifPhysLoc{ArtifactLocation: sarifArtifactLoc{URI: f.Location}}})
		}
		props := map[string]string{"severity": strings.ToUpper(f.Severity)}
		if len(f.Attck) > 0 {
			props["attack"] = strings.Join(f.Attck, " ")
		}
		if f.CWE != "" {
			props["cwe"] = f.CWE
		}
		results = append(results, sarifResult{
			RuleID:    rid,
			Level:     sarifLevel(f.Severity),
			Message:   sarifMsg{Text: f.Detail},
			Locations: loc,
			Props:     props,
		})
	}
	doc := sarifDoc{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool:    sarifTool{Driver: sarifDriver{Name: APPNAME, Version: VERSION, InformationURI: "https://" + WEBSITE, Rules: rules}},
			Results: results,
		}},
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// writeOut writes s to path, or to stdout when path is empty.
func writeOut(path, s string) error {
	if path == "" {
		fmt.Print(s)
		if !strings.HasSuffix(s, "\n") {
			fmt.Println()
		}
		return nil
	}
	return os.WriteFile(path, []byte(s), 0644)
}

func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		return sevRank(fs[i].Severity) > sevRank(fs[j].Severity)
	})
}

func printReportTUI(r *Report) {
	fmt.Println()
	info(fmt.Sprintf("Target: %s", r.Target))
	fmt.Printf("  %s %s  %s\n",
		col("Grade:", W+B),
		col(r.Grade, gradeColor(r.Grade)),
		col(fmt.Sprintf("(%.1f/100)", r.Score), GY))
	fmt.Println()
	var rows [][]string
	for _, f := range r.Findings {
		att := ""
		if len(f.Attck) > 0 {
			att = strings.Join(f.Attck, ",")
		}
		rows = append(rows, []string{f.ID, f.Title, strings.ToUpper(f.Severity), att})
	}
	if len(rows) > 0 {
		table([]string{"ID", "FINDING", "SEVERITY", "ATT&CK"}, rows)
	}
	fmt.Println()
	for _, k := range []string{SevCritical, SevHigh, SevMedium, SevLow, SevInfo} {
		if r.Summary[k] > 0 {
			fmt.Printf("  %s %d\n", col(k+":", sevColor(k)), r.Summary[k])
		}
	}
}

func severityToSev(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return SevCritical
	case "high":
		return SevHigh
	case "medium":
		return SevMedium
	case "low":
		return SevLow
	default:
		return SevInfo
	}
}

func scoreToFinding(idx int, res scoreResult) Finding {
	f := Finding{
		ID:       fmt.Sprintf("CVSS-%04d", idx),
		Title:    fmt.Sprintf("CVSS v%s %.1f (%s)", res.Version, res.Score, res.Severity),
		Severity: severityToSev(res.Severity),
		Category: "cvss",
		Detail:   fmt.Sprintf("Vector %s scores %.1f (%s).", res.Vector, res.Score, res.Severity),
		Evidence: res.Vector,
		Score:    res.Score,
		Meta:     map[string]string{"version": res.Version},
	}
	if res.Macro != "" {
		f.Meta["macrovector"] = res.Macro
		f.Meta["nomenclature"] = res.Nomencl
	}
	switch severityToSev(res.Severity) {
	case SevCritical, SevHigh:
		f.Attck = []string{"T1190", "T1068"}
	case SevMedium:
		f.Attck = []string{"T1203"}
	}
	return f
}
