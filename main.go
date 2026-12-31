// OCVSS — CVSS 3.1/4.0 Calculator
// Part of the OWL security suite.
// Author : khaled.s.haddad
// Website: owlsec.org
// Language: Go (standard library only, no external modules, no cgo)
//
// This tool is a professional, self-contained Go program. It provides an
// interactive cyan terminal UI and a full command-line interface with
// multi-format export (TXT, Markdown, JSON, CSV, SARIF 2.1.0), MITRE ATT&CK
// tagging on findings where meaningful, and A+..F posture grading.
//
// DESIGN NOTES
// ------------
// The code is organised in clearly named sections: the embedded UI KIT, the
// shared reporting/export engine, the deep domain engine for this tool's
// concept, and finally the CLI + interactive dispatcher. Everything compiles
// with: CGO_ENABLED=0 go build -ldflags="-s -w" -o OCVSS OCVSS.go
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

const APPNAME = "OCVSS"

const SUITE = "Owl CVSS Suite"

const TAGLINE = "CVSS 3.1/4.0 Calculator"

const SUBLINE = "Score · Explain · Compare · Batch · Sensitivity · Normalize · Grade"

const VERSION = "2.0.0"

const AUTHOR = "khaled.s.haddad"

const WEBSITE = "owlsec.org"

// ============================================================================
// SECTION: demo
// ============================================================================

var demoVectors = []string{
	"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
	"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A",
	"CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
	"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:F/RL:O/RC:C",
	"CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:N",
}

func runDemo(format, output string) error {
	clear()
	banner()
	okMsg("Running self-contained CVSS demo (v3.1 + v4.0, synthetic data)")
	fmt.Println()
	rep := newReport("demo:synthetic-cvss")
	results := batchScore(demoVectors)
	var rows [][]string
	for i, r := range results {
		if r.Err != "" {
			rows = append(rows, []string{fmt.Sprintf("%d", i+1), r.Vector, "ERR", r.Err})
			continue
		}
		rows = append(rows, []string{fmt.Sprintf("%d", i+1), "v" + r.Version, fmt.Sprintf("%.1f", r.Score), r.Severity})
		rep.add(scoreToFinding(i+1, r))
	}
	table([]string{"#", "VERSION", "SCORE", "SEVERITY"}, rows)
	rep.finalize()
	fmt.Println()
	printReportTUI(rep)
	if format != "" || output != "" {
		if format == "" {
			format = "txt"
		}
		s, err := exportReport(rep, format)
		if err != nil {
			return err
		}
		if err := writeOut(output, s); err != nil {
			return err
		}
		if output != "" {
			okMsg("Wrote " + output)
		}
	}
	return nil
}

var lastBatch []scoreResult

// ============================================================================
// SECTION: CLI
// ============================================================================

func usage() {
	banner()
	fmt.Println(`
USAGE:
  OCVSS [flags]

DESCRIPTION:
  Parse and compute CVSS v3.1 and CVSS v4.0 vectors. Supports base, temporal and
  environmental metrics, the full FIRST v4.0 MacroVector algorithm, batch scoring,
  metric explanation, comparison, A+..F grading and multi-format export.

FLAGS:
  --vector STRING     Score a single CVSS vector (CVSS:3.1/... or CVSS:4.0/...)
  --input FILE        Batch score vectors from FILE (one per line; - for stdin)
  --explain           Print a full metric breakdown for --vector
  --compare A,B       Compare two vectors (comma-separated)
  --format FORMAT     Export format: txt|md|json|csv|sarif|html (default: by the
                      ending of --output, else txt)
  --output FILE       Write export to FILE (default stdout)
  --sensitivity VEC   Print per-metric sensitivity (what-if) analysis
  --normalize VEC     Print a vector in canonical metric order
  --validate VEC      Validate a vector; exit 0 if well-formed, 1 otherwise
  --url VEC           Print the FIRST.org calculator link for a vector
  --selftest          Run the engine regression self-test
  --examples          Print the built-in CVE example library
  --guidance | --templates | --dict | --sla | --legend
  --demo              Run a self-contained demo with synthetic vectors
  --no-color          Disable ANSI colours
  --version           Print version and exit
  -h, --help          Show this help

EXAMPLES:
  OCVSS --vector "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
  OCVSS --vector "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" --explain
  OCVSS --input vectors.txt --format sarif --output cvss.sarif
  OCVSS --compare "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H,CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:N"

With no flags OCVSS launches the interactive TUI.`)
}

func main() {
	var (
		fVector    = flag.String("vector", "", "single CVSS vector to score")
		fInput     = flag.String("input", "", "batch input file (one vector per line)")
		fExplain   = flag.Bool("explain", false, "explain --vector metric breakdown")
		fCompare   = flag.String("compare", "", "compare two vectors (A,B)")
		fFormat    = flag.String("format", "", "export format txt|md|json|csv|sarif|html")
		fOutput    = flag.String("output", "", "output file")
		fDemo      = flag.Bool("demo", false, "run demo")
		fNoColor   = flag.Bool("no-color", false, "disable colour")
		fVersion   = flag.Bool("version", false, "print version")
		fSens      = flag.String("sensitivity", "", "print sensitivity analysis for a vector")
		fExamples  = flag.Bool("examples", false, "print the built-in CVE example library")
		fSelfTest  = flag.Bool("selftest", false, "run the engine regression self-test")
		fGuidance  = flag.Bool("guidance", false, "print analyst scoring guidance")
		fTemplates = flag.Bool("templates", false, "print vulnerability-class templates")
		fDict      = flag.Bool("dict", false, "print the full metric dictionary")
		fSLA       = flag.Bool("sla", false, "print remediation SLA mapping")
		fLegend    = flag.Bool("legend", false, "print the qualitative score legend")
		fURL       = flag.String("url", "", "print the FIRST.org calculator link for a vector")
		fNormalize = flag.String("normalize", "", "print a vector in canonical metric order")
		fValidate  = flag.String("validate", "", "validate a vector and exit 0/1")
		fHelp      = flag.Bool("help", false, "show help")
	)
	flag.BoolVar(fHelp, "h", false, "show help")
	flag.Usage = usage
	flag.Parse()

	if *fNoColor {
		noColor = true
	}
	if *fHelp {
		usage()
		return
	}
	if *fVersion {
		fmt.Printf("%s v%s — %s\n", APPNAME, VERSION, TAGLINE)
		fmt.Printf("Author: %s   Web: %s\n", AUTHOR, WEBSITE)
		return
	}
	if *fFormat != "" || *fOutput != "" {
		f, err := chooseFormat(*fFormat, *fOutput)
		if err != nil {
			errMsg(err.Error())
			os.Exit(2)
		}
		*fFormat = f
	}
	if *fDemo {
		if err := runDemo(*fFormat, *fOutput); err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		return
	}
	if *fExamples {
		printCVELibrary()
		return
	}
	if *fGuidance {
		printGuidance()
		return
	}
	if *fTemplates {
		printTemplates()
		return
	}
	if *fDict {
		printDictionary()
		return
	}
	if *fSLA {
		printSLA()
		return
	}
	if *fLegend {
		printScoreLegend()
		return
	}
	if *fSelfTest {
		if printSelfTest() != 0 {
			os.Exit(1)
		}
		return
	}
	if *fSens != "" {
		printSensitivity(*fSens)
		return
	}
	if *fURL != "" {
		u := firstURL(*fURL)
		if u == "" {
			errMsg("unrecognised CVSS version prefix")
			os.Exit(1)
		}
		fmt.Println(u)
		return
	}
	if *fNormalize != "" {
		n, err := normalizeVector(*fNormalize)
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		fmt.Println(n)
		return
	}
	if *fValidate != "" {
		if err := validateVector(*fValidate); err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		okMsg("valid vector")
		return
	}

	anyCLI := *fVector != "" || *fInput != "" || *fCompare != ""
	_ = fSens
	if !anyCLI {
		interactive()
		return
	}

	rep := newReport("cli")
	if *fCompare != "" {
		parts := strings.SplitN(*fCompare, ",", 2)
		if len(parts) != 2 {
			errMsg("--compare needs two comma-separated vectors")
			os.Exit(1)
		}
		ra := scoreVector(parts[0])
		rb := scoreVector(parts[1])
		for i, e := range []string{ra.Err, rb.Err} {
			if e != "" {
				errMsg("vector " + string(rune('A'+i)) + ": " + e)
				os.Exit(1)
			}
		}
		fmt.Printf("A: v%s %.1f (%s)\n", ra.Version, ra.Score, ra.Severity)
		fmt.Printf("B: v%s %.1f (%s)\n", rb.Version, rb.Score, rb.Severity)
		fmt.Printf("delta (B-A): %+.1f\n", rb.Score-ra.Score)
		return
	}
	var results []scoreResult
	if *fVector != "" {
		r := scoreVector(*fVector)
		if r.Err != "" {
			errMsg(r.Err)
			os.Exit(1)
		}
		results = append(results, r)
		if *fExplain {
			if r.Version == "4.0" {
				sel, _ := parseV4(*fVector)
				explainVectorV4(sel)
			} else {
				sel, _ := parseV3(*fVector)
				explainVectorV3(sel)
			}
		} else {
			fmt.Printf("CVSS v%s score: %.1f (%s)\n", r.Version, r.Score, r.Severity)
			fmt.Printf("Suggested SLA: %s\n", slaForScore(r.Score))
			fmt.Printf("Interpretation: %s\n", scoreInterpretation(r.Score))
			if r.Macro != "" {
				fmt.Printf("MacroVector: %s  Nomenclature: %s\n", r.Macro, r.Nomencl)
			}
			if u := firstURL(r.Vector); u != "" {
				fmt.Printf("Calculator: %s\n", u)
			}
		}
	}
	if *fInput != "" {
		data, err := readFileOrStdin(*fInput)
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		br := batchScore(strings.Split(string(data), "\n"))
		results = append(results, br...)
		if *fFormat == "" && *fOutput == "" {
			batchStats(br)
		}
	}
	good, bad := 0, 0
	for i, r := range results {
		if r.Err == "" {
			good++
			rep.add(scoreToFinding(i+1, r))
			continue
		}
		bad++
		fmt.Fprintf(os.Stderr, "not scored: %s (%s)\n", r.Vector, r.Err)
	}
	if good == 0 {
		errMsg("no valid vector, nothing scored")
		os.Exit(1)
	}
	rep.finalize()
	if bad > 0 {
		defer os.Exit(1)
	}
	if *fFormat != "" || *fOutput != "" {
		if *fFormat == "" {
			*fFormat = "txt"
		}
		s, err := exportReport(rep, *fFormat)
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		if err := writeOut(*fOutput, s); err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
	}
}
