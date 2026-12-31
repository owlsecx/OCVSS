package main

import (
	"fmt"
	"os"
	"strings"
)

// ============================================================================
// SECTION: interactive TUI
// ============================================================================

func interactive() {
	items := []menuItem{
		{"1", "Score Vector", "Score a single v3.1/v4.0 vector", GRN},
		{"2", "Guided v4.0", "Build & score a v4.0 vector step by step", CY},
		{"3", "Guided v3.1", "Build & score a v3.1 vector step by step", YLW},
		{"4", "Explain", "Full metric breakdown of a vector", MG},
		{"5", "Batch Score", "Score many vectors from a file", OR},
		{"6", "Compare", "Diff two vectors side by side", BL},
		{"7", "Reference v4.0", "v4.0 metric reference table", CY},
		{"8", "Reference v3.1", "v3.1 metric reference table", MG},
		{"9", "Severity Scale", "Qualitative score ranges", GRN},
		{"10", "Sensitivity", "Which metric moves the score most", OR},
		{"11", "CVE Library", "Built-in example CVE vectors", BL},
		{"12", "Guidance", "Analyst scoring guidance", CY},
		{"13", "Templates", "Vulnerability-class vector templates", MG},
		{"14", "Dictionary", "Full metric dictionary", YLW},
		{"15", "SLA Mapping", "Remediation SLA by score", GRN},
		{"16", "Nomenclature", "CVSS-B / BT / BE / BTE naming", BL},
		{"17", "Self-Test", "Engine regression self-test", CY},
		{"18", "Demo", "Run a synthetic demo", OR},
		{"19", "Export Report", "Save last results (txt/md/json/csv/sarif)", YLW},
	}
	for {
		choice := showMenu("CVSS 3.1 / 4.0 Calculator", items)
		switch choice {
		case "h", "H", "help", "?":
			tuiHelp()
		case "0", "00", "q", "Q", "exit", "":
			clear()
			okMsg("Goodbye — owlsec.org")
			return
		case "1":
			uiScoreSingle()
		case "2":
			uiGuidedV4()
		case "3":
			uiGuidedV3()
		case "4":
			uiExplain()
		case "5":
			uiBatch()
		case "6":
			uiCompare()
		case "7":
			uiRefV4()
		case "8":
			uiRefV3()
		case "9":
			uiSeverityScale()
		case "10":
			uiSensitivity()
		case "11":
			printCVELibHold()
		case "12":
			clear()
			banner()
			printGuidance()
			pause()
		case "13":
			clear()
			banner()
			printTemplates()
			pause()
		case "14":
			clear()
			banner()
			printDictionary()
			pause()
		case "15":
			clear()
			banner()
			printSLA()
			pause()
		case "16":
			clear()
			banner()
			printNomenclature()
			pause()
		case "17":
			clear()
			banner()
			printSelfTest()
			pause()
		case "18":
			_ = runDemo("", "")
			pause()
		case "19":
			uiExportLast()
		default:
			errMsg("Unknown option")
			pause()
		}
	}
}

func uiScoreSingle() {
	clear()
	banner()
	vec := prompt("CVSS vector")
	if vec == "" {
		return
	}
	r := scoreVector(vec)
	fmt.Println()
	if r.Err != "" {
		errMsg(r.Err)
		pause()
		return
	}
	okMsg(fmt.Sprintf("CVSS v%s score: %s (%s)", r.Version, col(fmt.Sprintf("%.1f", r.Score), gradeColor(scoreGrade(r.Score))), r.Severity))
	if r.Macro != "" {
		info("MacroVector: " + r.Macro + "   Nomenclature: " + r.Nomencl)
	}
	if r.V3 != nil {
		info(fmt.Sprintf("Base %.1f  Temporal %.1f  Env %.1f", r.V3.Base, r.V3.Temporal, r.V3.Environmental))
	}
	if n, err := normalizeVector(vec); err == nil && n != strings.TrimSpace(vec) {
		info("canonical: " + n)
	}
	if u := firstURL(vec); u != "" {
		info("calculator: " + u)
	}
	lastBatch = []scoreResult{r}
	pause()
}

func scoreGrade(s float64) string {
	switch {
	case s == 0:
		return "A+"
	case s < 4:
		return "B"
	case s < 7:
		return "C"
	case s < 9:
		return "D"
	default:
		return "F"
	}
}

func uiGuidedV4() {
	clear()
	banner()
	fmt.Println("  " + col("Guided CVSS v4.0 — enter the letter for each base metric", CY+B))
	fmt.Println()
	sel := map[string]string{}
	base := []string{"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}
	for _, k := range base {
		m, _ := v4MetricByKey(k)
		opts := []string{}
		for _, v := range m.Values {
			opts = append(opts, v+"="+m.ValNames[v])
		}
		ans := prompt(fmt.Sprintf("%s %s [%s]", k, m.Name, strings.Join(opts, " ")))
		ans = strings.ToUpper(strings.TrimSpace(ans))
		if ans == "" {
			ans = m.Values[0]
		}
		sel[k] = ans
	}
	vec := "CVSS:4.0"
	for _, k := range base {
		vec += "/" + k + ":" + sel[k]
	}
	fmt.Println()
	okMsg("Vector: " + vec)
	r := scoreVector(vec)
	if r.Err != "" {
		errMsg(r.Err)
	} else {
		okMsg(fmt.Sprintf("Score %.1f (%s)  macro=%s", r.Score, r.Severity, r.Macro))
	}
	pause()
}

func uiGuidedV3() {
	clear()
	banner()
	fmt.Println("  " + col("Guided CVSS v3.1 — enter the letter for each base metric", CY+B))
	fmt.Println()
	sel := map[string]string{}
	base := []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
	for _, k := range base {
		m, _ := v3MetricByKey(k)
		opts := []string{}
		for _, v := range m.Values {
			opts = append(opts, v+"="+m.ValNames[v])
		}
		ans := prompt(fmt.Sprintf("%s %s [%s]", k, m.Name, strings.Join(opts, " ")))
		ans = strings.ToUpper(strings.TrimSpace(ans))
		if ans == "" {
			ans = m.Values[0]
		}
		sel[k] = ans
	}
	vec := "CVSS:3.1"
	for _, k := range base {
		vec += "/" + k + ":" + sel[k]
	}
	fmt.Println()
	okMsg("Vector: " + vec)
	r := scoreVector(vec)
	if r.Err != "" {
		errMsg(r.Err)
	} else {
		okMsg(fmt.Sprintf("Score %.1f (%s)", r.Score, r.Severity))
	}
	pause()
}

func uiExplain() {
	clear()
	banner()
	vec := prompt("CVSS vector to explain")
	if vec == "" {
		return
	}
	up := strings.ToUpper(vec)
	if strings.HasPrefix(up, "CVSS:4.0") {
		sel, err := parseV4(vec)
		if err != nil {
			errMsg(err.Error())
			pause()
			return
		}
		explainVectorV4(sel)
	} else {
		sel, err := parseV3(vec)
		if err != nil {
			errMsg(err.Error())
			pause()
			return
		}
		explainVectorV3(sel)
	}
	pause()
}

func uiBatch() {
	clear()
	banner()
	path := prompt("path to file with one vector per line")
	if path == "" {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		errMsg(err.Error())
		pause()
		return
	}
	lastBatch = batchScore(strings.Split(string(data), "\n"))
	var rows [][]string
	for i, r := range lastBatch {
		s := fmt.Sprintf("%.1f", r.Score)
		if r.Err != "" {
			s = "ERR"
		}
		rows = append(rows, []string{fmt.Sprintf("%d", i+1), "v" + r.Version, s, r.Severity, trunc(r.Vector, 40)})
	}
	fmt.Println()
	table([]string{"#", "VER", "SCORE", "SEV", "VECTOR"}, rows)
	batchStats(lastBatch)
	pause()
}

func uiCompare() {
	clear()
	banner()
	a := prompt("vector A")
	b := prompt("vector B")
	ra := scoreVector(a)
	rb := scoreVector(b)
	fmt.Println()
	table([]string{"", "A", "B"}, [][]string{
		{"version", ra.Version, rb.Version},
		{"score", fmt.Sprintf("%.1f", ra.Score), fmt.Sprintf("%.1f", rb.Score)},
		{"severity", ra.Severity, rb.Severity},
	})
	fmt.Println()
	if ra.Err == "" && rb.Err == "" {
		d := rb.Score - ra.Score
		info(fmt.Sprintf("delta (B-A): %+.1f", d))
	}
	pause()
}

func uiRefV4() {
	clear()
	banner()
	var rows [][]string
	for _, m := range v4Metrics {
		rows = append(rows, []string{m.Key, m.Group, m.Name, strings.Join(m.Values, "/")})
	}
	table([]string{"KEY", "GROUP", "METRIC", "VALUES"}, rows)
	pause()
}

func uiRefV3() {
	clear()
	banner()
	var rows [][]string
	for _, m := range v3Metrics {
		rows = append(rows, []string{m.Key, m.Group, m.Name, strings.Join(m.Values, "/")})
	}
	table([]string{"KEY", "GROUP", "METRIC", "VALUES"}, rows)
	pause()
}

func uiSeverityScale() {
	clear()
	banner()
	table([]string{"RANGE", "SEVERITY"}, [][]string{
		{"0.0", "None"},
		{"0.1 - 3.9", "Low"},
		{"4.0 - 6.9", "Medium"},
		{"7.0 - 8.9", "High"},
		{"9.0 - 10.0", "Critical"},
	})
	pause()
}

func uiExportLast() {
	clear()
	banner()
	if len(lastBatch) == 0 {
		warnMsg("No results to export yet; run a score or batch first.")
		pause()
		return
	}
	fmtsel := prompt("format [txt|md|json|csv|sarif]")
	out := prompt("output file (blank=stdout)")
	rep := newReport("interactive")
	for i, r := range lastBatch {
		if r.Err == "" {
			rep.add(scoreToFinding(i+1, r))
		}
	}
	rep.finalize()
	s, err := exportReport(rep, fmtsel)
	if err != nil {
		errMsg(err.Error())
		pause()
		return
	}
	if err := writeOut(out, s); err != nil {
		errMsg(err.Error())
	} else if out != "" {
		okMsg("Wrote " + out)
	}
	pause()
}

func uiSensitivity() {
	clear()
	banner()
	vec := prompt("CVSS vector for sensitivity analysis")
	if vec == "" {
		return
	}
	fmt.Println()
	printSensitivity(vec)
	pause()
}
