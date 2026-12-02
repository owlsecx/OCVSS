package main

import (
	"fmt"
	"strings"
)

// ============================================================================
// SECTION: batch histogram & statistics
// ============================================================================

func batchStats(results []scoreResult) {
	buckets := map[string]int{"None": 0, "Low": 0, "Medium": 0, "High": 0, "Critical": 0}
	var sum, max float64
	var minv float64 = 11
	var n int
	for _, r := range results {
		if r.Err != "" {
			continue
		}
		buckets[r.Severity]++
		sum += r.Score
		if r.Score > max {
			max = r.Score
		}
		if r.Score < minv {
			minv = r.Score
		}
		n++
	}
	if n == 0 {
		warnMsg("no valid vectors")
		return
	}
	order := []string{"Critical", "High", "Medium", "Low", "None"}
	maxc := 1
	for _, k := range order {
		if buckets[k] > maxc {
			maxc = buckets[k]
		}
	}
	fmt.Println()
	for _, k := range order {
		barlen := buckets[k] * 40 / maxc
		bar := strings.Repeat("█", barlen)
		fmt.Printf("  %-9s %3d %s\n", k, buckets[k], col(bar, sevColor(severityToSev(k))))
	}
	fmt.Println()
	info(fmt.Sprintf("count=%d  mean=%.2f  min=%.1f  max=%.1f", n, sum/float64(n), minv, max))
}

// scoreInterpretation returns a short, human interpretation of a numeric score.
func scoreInterpretation(score float64) string {
	switch {
	case score == 0:
		return "No measurable impact — informational only."
	case score < 4.0:
		return "Low severity — limited impact or difficult to exploit; schedule a routine fix."
	case score < 7.0:
		return "Medium severity — meaningful impact under some conditions; fix in the normal cycle."
	case score < 9.0:
		return "High severity — significant impact and realistic exploitation; prioritise remediation."
	default:
		return "Critical severity — severe, readily exploitable impact; treat with urgency."
	}
}

// printScoreLegend prints the qualitative bands with their colour and meaning.
func printScoreLegend() {
	bands := []struct {
		Name  string
		Range string
	}{
		{"None", "0.0"},
		{"Low", "0.1 - 3.9"},
		{"Medium", "4.0 - 6.9"},
		{"High", "7.0 - 8.9"},
		{"Critical", "9.0 - 10.0"},
	}
	for _, b := range bands {
		fmt.Printf("  %s  %s\n", col(fmt.Sprintf("%-9s %-11s", b.Name, b.Range), sevColor(severityToSev(b.Name))), col(scoreInterpretation(bandMid(b.Name)), GY))
	}
}

func bandMid(name string) float64 {
	switch name {
	case "None":
		return 0
	case "Low":
		return 2
	case "Medium":
		return 5.5
	case "High":
		return 8
	default:
		return 9.5
	}
}

// ============================================================================
// SECTION: scoring facade, batch, explain, compare
// ============================================================================

type scoreResult struct {
	Vector   string
	Version  string
	Score    float64
	Severity string
	Macro    string
	Nomencl  string
	V3       *v3Result
	Err      string
}

func sevFromScore(s float64) string { return v3Severity(s) }

func scoreVector(vec string) scoreResult {
	vec = strings.TrimSpace(vec)
	up := strings.ToUpper(vec)
	res := scoreResult{Vector: vec}
	if strings.HasPrefix(up, "CVSS:4.0") {
		sel, err := parseV4(vec)
		if err != nil {
			res.Err = err.Error()
			return res
		}
		res.Version = "4.0"
		res.Score = cvss4Score(sel)
		res.Severity = sevFromScore(res.Score)
		res.Macro = macroVectorV4(sel)
		res.Nomencl = v4Nomenclature(sel)
		return res
	}
	if strings.HasPrefix(up, "CVSS:3.1") || strings.HasPrefix(up, "CVSS:3.0") {
		sel, err := parseV3(vec)
		if err != nil {
			res.Err = err.Error()
			return res
		}
		r := cvss3Compute(sel)
		res.Version = "3.1"
		res.Score = r.Overall
		res.Severity = v3Severity(r.Overall)
		res.V3 = &r
		return res
	}
	res.Err = "unrecognised CVSS version prefix (want CVSS:4.0, CVSS:3.1 or CVSS:3.0)"
	return res
}

func explainVectorV4(sel map[string]string) {
	line(64)
	fmt.Println("  " + col("CVSS v4.0 metric breakdown", CY+B))
	var rows [][]string
	for _, m := range v4Metrics {
		v, ok := sel[m.Key]
		if !ok {
			continue
		}
		rows = append(rows, []string{m.Key, m.Name, v, m.ValNames[v]})
	}
	table([]string{"KEY", "METRIC", "VAL", "MEANING"}, rows)
	fmt.Println()
	for _, m := range v4Metrics {
		if v, ok := sel[m.Key]; ok {
			if d := descV4(m.Key + ":" + v); d != "" {
				fmt.Println("  " + col(m.Key+":"+v, CY+B) + "  " + col(d, GY))
			}
		}
	}
	fmt.Println()
	info("MacroVector: " + macroVectorV4(sel))
	info("Nomenclature: " + v4Nomenclature(sel))
	info(fmt.Sprintf("Score: %.1f (%s)", cvss4Score(sel), v3Severity(cvss4Score(sel))))
}

func explainVectorV3(sel map[string]string) {
	line(64)
	fmt.Println("  " + col("CVSS v3.1 metric breakdown", CY+B))
	var rows [][]string
	for _, m := range v3Metrics {
		v, ok := sel[m.Key]
		if !ok {
			continue
		}
		rows = append(rows, []string{m.Key, m.Name, v, m.ValNames[v]})
	}
	table([]string{"KEY", "METRIC", "VAL", "MEANING"}, rows)
	r := cvss3Compute(sel)
	fmt.Println()
	info(fmt.Sprintf("Impact subscore     : %.1f", r.ImpactSub))
	info(fmt.Sprintf("Exploitability sub  : %.1f", r.ExploitSub))
	info(fmt.Sprintf("Base / Temporal / Env : %.1f / %.1f / %.1f", r.Base, r.Temporal, r.Environmental))
	fmt.Println()
	for _, m := range v3Metrics {
		if v, ok := sel[m.Key]; ok {
			if d := descV3(m.Key + ":" + v); d != "" {
				fmt.Println("  " + col(m.Key+":"+v, CY+B) + "  " + col(d, GY))
			}
		}
	}
}

// batchScore scores many vectors (one per line) and returns findings.
func batchScore(lines []string) []scoreResult {
	var out []scoreResult
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		out = append(out, scoreVector(l))
	}
	return out
}
