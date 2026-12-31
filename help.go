package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"OCVSS scores vulnerabilities with CVSS v3.1 and CVSS v4.0. It uses the official FIRST formulas, including the full v4.0 MacroVector lookup. It explains every metric, compares two vectors, scores whole files of vectors, shows which metric changes the score most, and exports results as txt / md / json / csv / sarif.",
	"A vector looks like  CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H  or  CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N. The version is detected from the prefix.",
}

var owlHelpFlow = []string{
	"Type the number of an option and press Enter. Paste vectors exactly as written, with no spaces. Every screen ends with \"Press Enter to continue\" and returns here. [H] opens this help, [0] or q quits.",
	"Not sure what to enter? Use [2] or [3]. They ask one question per metric and build the vector for you.",
}

var owlHelpMenu = []owlHelpItem{
	{"1", "Score Vector: paste one v3.1 or v4.0 vector. Shows the score, severity, grade and sub-scores."},
	{"2", "Guided v4.0: answers one letter per base metric (for example AV: N=Network, A=Adjacent, L=Local, P=Physical). Blank picks the first choice. Prints the finished vector and its score."},
	{"3", "Guided v3.1: the same step-by-step builder for CVSS v3.1."},
	{"4", "Explain: paste a vector to see each metric, its value and what it means."},
	{"5", "Batch Score: give the path of a text file with one vector per line. Shows a table and statistics for all of them; export it afterwards with [19]."},
	{"6", "Compare: paste vector A and vector B to see the metric differences and the score change."},
	{"7", "Reference v4.0: table of every v4.0 metric and its allowed values."},
	{"8", "Reference v3.1: the same table for v3.1."},
	{"9", "Severity Scale: score ranges for None / Low / Medium / High / Critical."},
	{"10", "Sensitivity: paste a vector; shows how far the score moves when each metric is changed (what-if analysis)."},
	{"11", "CVE Library: real CVEs with their published vectors, useful as examples."},
	{"12", "Guidance: practical advice for choosing metric values."},
	{"13", "Templates: ready-made vectors for common bug classes (SQLi, XSS, RCE ...)."},
	{"14", "Dictionary: full description of every metric and value."},
	{"15", "SLA Mapping: suggested fix deadlines for each severity."},
	{"16", "Nomenclature: what CVSS-B, CVSS-BT, CVSS-BE and CVSS-BTE mean."},
	{"17", "Self-Test: checks the scoring engine against known reference scores."},
	{"18", "Demo: scores a set of sample vectors so you can see every feature."},
	{"19", "Export Report: choose txt, md, json, csv or sarif and an output file (blank = print to screen) to save the last results."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "v3.1 and v4.0 scores are not directly comparable. Always state which version you used."},
	{"*", "Use --validate VEC in scripts: exit code 0 = valid, 1 = invalid."},
	{"*", "--url VEC prints the FIRST.org calculator link so you can double-check a score."},
}

func owlHelpCLI() { usage() }
