package main

import (
	"fmt"
	"math"
	"strings"
)

// ============================================================================
// SECTION: CVSS v4.0 engine (faithful port of the FIRST reference algorithm)
// ============================================================================
//
// CVSS v4.0 scoring is table-driven. Every base vector maps to a 6-digit
// "MacroVector"; the official lookup table gives each MacroVector a score, and
// the final score is interpolated by severity distance within the MacroVector.
// The lookup table, max-composed highest vectors, and max-severity depths below
// are the authoritative data published by FIRST.

var cvss4Lookup = map[string]float64{
	"000000": 10,
	"000001": 9.9,
	"000010": 9.8,
	"000011": 9.5,
	"000020": 9.5,
	"000021": 9.2,
	"000100": 10,
	"000101": 9.6,
	"000110": 9.3,
	"000111": 8.7,
	"000120": 9.1,
	"000121": 8.1,
	"000200": 9.3,
	"000201": 9,
	"000210": 8.9,
	"000211": 8,
	"000220": 8.1,
	"000221": 6.8,
	"001000": 9.8,
	"001001": 9.5,
	"001010": 9.5,
	"001011": 9.2,
	"001020": 9,
	"001021": 8.4,
	"001100": 9.3,
	"001101": 9.2,
	"001110": 8.9,
	"001111": 8.1,
	"001120": 8.1,
	"001121": 6.5,
	"001200": 8.8,
	"001201": 8,
	"001210": 7.8,
	"001211": 7,
	"001220": 6.9,
	"001221": 4.8,
	"002001": 9.2,
	"002011": 8.2,
	"002021": 7.2,
	"002101": 7.9,
	"002111": 6.9,
	"002121": 5,
	"002201": 6.9,
	"002211": 5.5,
	"002221": 2.7,
	"010000": 9.9,
	"010001": 9.7,
	"010010": 9.5,
	"010011": 9.2,
	"010020": 9.2,
	"010021": 8.5,
	"010100": 9.5,
	"010101": 9.1,
	"010110": 9,
	"010111": 8.3,
	"010120": 8.4,
	"010121": 7.1,
	"010200": 9.2,
	"010201": 8.1,
	"010210": 8.2,
	"010211": 7.1,
	"010220": 7.2,
	"010221": 5.3,
	"011000": 9.5,
	"011001": 9.3,
	"011010": 9.2,
	"011011": 8.5,
	"011020": 8.5,
	"011021": 7.3,
	"011100": 9.2,
	"011101": 8.2,
	"011110": 8,
	"011111": 7.2,
	"011120": 7,
	"011121": 5.9,
	"011200": 8.4,
	"011201": 7,
	"011210": 7.1,
	"011211": 5.2,
	"011220": 5,
	"011221": 3,
	"012001": 8.6,
	"012011": 7.5,
	"012021": 5.2,
	"012101": 7.1,
	"012111": 5.2,
	"012121": 2.9,
	"012201": 6.3,
	"012211": 2.9,
	"012221": 1.7,
	"100000": 9.8,
	"100001": 9.5,
	"100010": 9.4,
	"100011": 8.7,
	"100020": 9.1,
	"100021": 8.1,
	"100100": 9.4,
	"100101": 8.9,
	"100110": 8.6,
	"100111": 7.4,
	"100120": 7.7,
	"100121": 6.4,
	"100200": 8.7,
	"100201": 7.5,
	"100210": 7.4,
	"100211": 6.3,
	"100220": 6.3,
	"100221": 4.9,
	"101000": 9.4,
	"101001": 8.9,
	"101010": 8.8,
	"101011": 7.7,
	"101020": 7.6,
	"101021": 6.7,
	"101100": 8.6,
	"101101": 7.6,
	"101110": 7.4,
	"101111": 5.8,
	"101120": 5.9,
	"101121": 5,
	"101200": 7.2,
	"101201": 5.7,
	"101210": 5.7,
	"101211": 5.2,
	"101220": 5.2,
	"101221": 2.5,
	"102001": 8.3,
	"102011": 7,
	"102021": 5.4,
	"102101": 6.5,
	"102111": 5.8,
	"102121": 2.6,
	"102201": 5.3,
	"102211": 2.1,
	"102221": 1.3,
	"110000": 9.5,
	"110001": 9,
	"110010": 8.8,
	"110011": 7.6,
	"110020": 7.6,
	"110021": 7,
	"110100": 9,
	"110101": 7.7,
	"110110": 7.5,
	"110111": 6.2,
	"110120": 6.1,
	"110121": 5.3,
	"110200": 7.7,
	"110201": 6.6,
	"110210": 6.8,
	"110211": 5.9,
	"110220": 5.2,
	"110221": 3,
	"111000": 8.9,
	"111001": 7.8,
	"111010": 7.6,
	"111011": 6.7,
	"111020": 6.2,
	"111021": 5.8,
	"111100": 7.4,
	"111101": 5.9,
	"111110": 5.7,
	"111111": 5.7,
	"111120": 4.7,
	"111121": 2.3,
	"111200": 6.1,
	"111201": 5.2,
	"111210": 5.7,
	"111211": 2.9,
	"111220": 2.4,
	"111221": 1.6,
	"112001": 7.1,
	"112011": 5.9,
	"112021": 3,
	"112101": 5.8,
	"112111": 2.6,
	"112121": 1.5,
	"112201": 2.3,
	"112211": 1.3,
	"112221": 0.6,
	"200000": 9.3,
	"200001": 8.7,
	"200010": 8.6,
	"200011": 7.2,
	"200020": 7.5,
	"200021": 5.8,
	"200100": 8.6,
	"200101": 7.4,
	"200110": 7.4,
	"200111": 6.1,
	"200120": 5.6,
	"200121": 3.4,
	"200200": 7,
	"200201": 5.4,
	"200210": 5.2,
	"200211": 4,
	"200220": 4,
	"200221": 2.2,
	"201000": 8.5,
	"201001": 7.5,
	"201010": 7.4,
	"201011": 5.5,
	"201020": 6.2,
	"201021": 5.1,
	"201100": 7.2,
	"201101": 5.7,
	"201110": 5.5,
	"201111": 4.1,
	"201120": 4.6,
	"201121": 1.9,
	"201200": 5.3,
	"201201": 3.6,
	"201210": 3.4,
	"201211": 1.9,
	"201220": 1.9,
	"201221": 0.8,
	"202001": 6.4,
	"202011": 5.1,
	"202021": 2,
	"202101": 4.7,
	"202111": 2.1,
	"202121": 1.1,
	"202201": 2.4,
	"202211": 0.9,
	"202221": 0.4,
	"210000": 8.8,
	"210001": 7.5,
	"210010": 7.3,
	"210011": 5.3,
	"210020": 6,
	"210021": 5,
	"210100": 7.3,
	"210101": 5.5,
	"210110": 5.9,
	"210111": 4,
	"210120": 4.1,
	"210121": 2,
	"210200": 5.4,
	"210201": 4.3,
	"210210": 4.5,
	"210211": 2.2,
	"210220": 2,
	"210221": 1.1,
	"211000": 7.5,
	"211001": 5.5,
	"211010": 5.8,
	"211011": 4.5,
	"211020": 4,
	"211021": 2.1,
	"211100": 6.1,
	"211101": 5.1,
	"211110": 4.8,
	"211111": 1.8,
	"211120": 2,
	"211121": 0.9,
	"211200": 4.6,
	"211201": 1.8,
	"211210": 1.7,
	"211211": 0.7,
	"211220": 0.8,
	"211221": 0.2,
	"212001": 5.3,
	"212011": 2.4,
	"212021": 1.4,
	"212101": 2.4,
	"212111": 1.2,
	"212121": 0.5,
	"212201": 1,
	"212211": 0.3,
	"212221": 0.1,
}

// maxComposed: for each EQ and level, the list of highest-severity vectors.
var maxComposedEQ1 = map[int][]string{
	0: {"AV:N/PR:N/UI:N/"},
	1: {"AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"},
	2: {"AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"},
}

var maxComposedEQ2 = map[int][]string{
	0: {"AC:L/AT:N/"},
	1: {"AC:H/AT:N/", "AC:L/AT:P/"},
}

var maxComposedEQ3 = map[int]map[string][]string{
	0: {"0": {"VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"}, "1": {"VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"}},
	1: {"0": {"VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"}, "1": {"VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/", "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/", "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/", "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/", "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/"}},
	2: {"1": {"VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"}},
}

var maxComposedEQ4 = map[int][]string{
	0: {"SC:H/SI:S/SA:S/"},
	1: {"SC:H/SI:H/SA:H/"},
	2: {"SC:L/SI:L/SA:L/"},
}

var maxComposedEQ5 = map[int][]string{
	0: {"E:A/"},
	1: {"E:P/"},
	2: {"E:U/"},
}

var maxSevEQ1 = map[int]int{0: 1, 1: 4, 2: 5}

var maxSevEQ2 = map[int]int{0: 1, 1: 2}

var maxSevEQ3EQ6 = map[int]map[int]int{0: {0: 7, 1: 6}, 1: {0: 8, 1: 8}, 2: {1: 10}}

var maxSevEQ4 = map[int]int{0: 6, 1: 5, 2: 4}

// severity level indices, from the reference implementation.
var avLevels = map[string]float64{"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3}

var prLevels = map[string]float64{"N": 0.0, "L": 0.1, "H": 0.2}

var uiLevels = map[string]float64{"N": 0.0, "P": 0.1, "A": 0.2}

var acLevels = map[string]float64{"L": 0.0, "H": 0.1}

var atLevels = map[string]float64{"N": 0.0, "P": 0.1}

var vcLevels = map[string]float64{"H": 0.0, "L": 0.1, "N": 0.2}

var viLevels = map[string]float64{"H": 0.0, "L": 0.1, "N": 0.2}

var vaLevels = map[string]float64{"H": 0.0, "L": 0.1, "N": 0.2}

var scLevels = map[string]float64{"H": 0.1, "L": 0.2, "N": 0.3}

var siLevels = map[string]float64{"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3}

var saLevels = map[string]float64{"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3}

var crLevels = map[string]float64{"H": 0.0, "M": 0.1, "L": 0.2}

var irLevels = map[string]float64{"H": 0.0, "M": 0.1, "L": 0.2}

var arLevels = map[string]float64{"H": 0.0, "M": 0.1, "L": 0.2}

// v4Metric describes one CVSS v4.0 metric for validation and explanation.
type v4Metric struct {
	Key      string
	Name     string
	Group    string
	Values   []string
	ValNames map[string]string
	Help     string
}

var v4Metrics = []v4Metric{
	{"AV", "Attack Vector", "Base", []string{"N", "A", "L", "P"}, map[string]string{"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"}, "The context by which vulnerability exploitation is possible."},
	{"AC", "Attack Complexity", "Base", []string{"L", "H"}, map[string]string{"L": "Low", "H": "High"}, "Measurable conditions beyond the attacker's control that must exist."},
	{"AT", "Attack Requirements", "Base", []string{"N", "P"}, map[string]string{"N": "None", "P": "Present"}, "Prerequisite deployment and execution conditions of the target."},
	{"PR", "Privileges Required", "Base", []string{"N", "L", "H"}, map[string]string{"N": "None", "L": "Low", "H": "High"}, "Level of privileges an attacker must possess before exploiting."},
	{"UI", "User Interaction", "Base", []string{"N", "P", "A"}, map[string]string{"N": "None", "P": "Passive", "A": "Active"}, "Requirement for a human user, other than the attacker."},
	{"VC", "Vuln. Confidentiality", "Base", []string{"H", "L", "N"}, map[string]string{"H": "High", "L": "Low", "N": "None"}, "Impact to the confidentiality of the vulnerable system."},
	{"VI", "Vuln. Integrity", "Base", []string{"H", "L", "N"}, map[string]string{"H": "High", "L": "Low", "N": "None"}, "Impact to the integrity of the vulnerable system."},
	{"VA", "Vuln. Availability", "Base", []string{"H", "L", "N"}, map[string]string{"H": "High", "L": "Low", "N": "None"}, "Impact to the availability of the vulnerable system."},
	{"SC", "Subseq. Confidentiality", "Base", []string{"H", "L", "N"}, map[string]string{"H": "High", "L": "Low", "N": "None"}, "Impact to the confidentiality of subsequent systems."},
	{"SI", "Subseq. Integrity", "Base", []string{"H", "L", "N"}, map[string]string{"H": "High", "L": "Low", "N": "None"}, "Impact to the integrity of subsequent systems."},
	{"SA", "Subseq. Availability", "Base", []string{"H", "L", "N"}, map[string]string{"H": "High", "L": "Low", "N": "None"}, "Impact to the availability of subsequent systems."},
	{"E", "Exploit Maturity", "Threat", []string{"X", "A", "P", "U"}, map[string]string{"X": "Not Defined", "A": "Attacked", "P": "PoC", "U": "Unreported"}, "Likelihood of the vulnerability being attacked."},
	{"CR", "Confidentiality Req.", "Env", []string{"X", "H", "M", "L"}, map[string]string{"X": "Not Defined", "H": "High", "M": "Medium", "L": "Low"}, "Importance of confidentiality to the organization."},
	{"IR", "Integrity Req.", "Env", []string{"X", "H", "M", "L"}, map[string]string{"X": "Not Defined", "H": "High", "M": "Medium", "L": "Low"}, "Importance of integrity to the organization."},
	{"AR", "Availability Req.", "Env", []string{"X", "H", "M", "L"}, map[string]string{"X": "Not Defined", "H": "High", "M": "Medium", "L": "Low"}, "Importance of availability to the organization."},
	{"MAV", "Modified Attack Vector", "Env", []string{"X", "N", "A", "L", "P"}, map[string]string{"X": "Not Defined", "N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"}, "Environmental override for Attack Vector."},
	{"MAC", "Modified Attack Complexity", "Env", []string{"X", "L", "H"}, map[string]string{"X": "Not Defined", "L": "Low", "H": "High"}, "Environmental override for Attack Complexity."},
	{"MAT", "Modified Attack Requirements", "Env", []string{"X", "N", "P"}, map[string]string{"X": "Not Defined", "N": "None", "P": "Present"}, "Environmental override for Attack Requirements."},
	{"MPR", "Modified Privileges Required", "Env", []string{"X", "N", "L", "H"}, map[string]string{"X": "Not Defined", "N": "None", "L": "Low", "H": "High"}, "Environmental override for Privileges Required."},
	{"MUI", "Modified User Interaction", "Env", []string{"X", "N", "P", "A"}, map[string]string{"X": "Not Defined", "N": "None", "P": "Passive", "A": "Active"}, "Environmental override for User Interaction."},
	{"MVC", "Modified Vuln. Confidentiality", "Env", []string{"X", "H", "L", "N"}, map[string]string{"X": "Not Defined", "H": "High", "L": "Low", "N": "None"}, "Environmental override for Vulnerable Confidentiality."},
	{"MVI", "Modified Vuln. Integrity", "Env", []string{"X", "H", "L", "N"}, map[string]string{"X": "Not Defined", "H": "High", "L": "Low", "N": "None"}, "Environmental override for Vulnerable Integrity."},
	{"MVA", "Modified Vuln. Availability", "Env", []string{"X", "H", "L", "N"}, map[string]string{"X": "Not Defined", "H": "High", "L": "Low", "N": "None"}, "Environmental override for Vulnerable Availability."},
	{"MSC", "Modified Subseq. Confidentiality", "Env", []string{"X", "H", "L", "N"}, map[string]string{"X": "Not Defined", "H": "High", "L": "Low", "N": "None"}, "Environmental override for Subsequent Confidentiality."},
	{"MSI", "Modified Subseq. Integrity", "Env", []string{"X", "S", "H", "L", "N"}, map[string]string{"X": "Not Defined", "S": "Safety", "H": "High", "L": "Low", "N": "None"}, "Environmental override for Subsequent Integrity (adds Safety)."},
	{"MSA", "Modified Subseq. Availability", "Env", []string{"X", "S", "H", "L", "N"}, map[string]string{"X": "Not Defined", "S": "Safety", "H": "High", "L": "Low", "N": "None"}, "Environmental override for Subsequent Availability (adds Safety)."},
	{"S", "Safety", "Supp", []string{"X", "N", "P"}, map[string]string{"X": "Not Defined", "N": "Negligible", "P": "Present"}, "Supplemental: safety impact per IEC 61508."},
	{"AU", "Automatable", "Supp", []string{"X", "N", "Y"}, map[string]string{"X": "Not Defined", "N": "No", "Y": "Yes"}, "Supplemental: can the attack be automated across many targets."},
	{"R", "Recovery", "Supp", []string{"X", "A", "U", "I"}, map[string]string{"X": "Not Defined", "A": "Automatic", "U": "User", "I": "Irrecoverable"}, "Supplemental: resilience/recovery of the system."},
	{"V", "Value Density", "Supp", []string{"X", "D", "C"}, map[string]string{"X": "Not Defined", "D": "Diffuse", "C": "Concentrated"}, "Supplemental: resources the attacker gains control over."},
	{"RE", "Vuln. Response Effort", "Supp", []string{"X", "L", "M", "H"}, map[string]string{"X": "Not Defined", "L": "Low", "M": "Moderate", "H": "High"}, "Supplemental: effort required to respond to the vulnerability."},
	{"U", "Provider Urgency", "Supp", []string{"X", "Clear", "Green", "Amber", "Red"}, map[string]string{"X": "Not Defined", "Clear": "Clear", "Green": "Green", "Amber": "Amber", "Red": "Red"}, "Supplemental: provider's assessment of urgency."},
}

func v4MetricByKey(k string) (v4Metric, bool) {
	for _, m := range v4Metrics {
		if m.Key == k {
			return m, true
		}
	}
	return v4Metric{}, false
}

// parseV4 parses a CVSS:4.0 vector string into a selection map.
func parseV4(vec string) (map[string]string, error) {
	sel := map[string]string{}
	vec = strings.TrimSpace(vec)
	parts := strings.Split(vec, "/")
	if len(parts) == 0 || !strings.EqualFold(parts[0], "CVSS:4.0") {
		return nil, fmt.Errorf("vector must start with CVSS:4.0")
	}
	for _, p := range parts[1:] {
		if p == "" {
			continue
		}
		kv := strings.SplitN(p, ":", 2)
		if len(kv) != 2 {
			return nil, fmt.Errorf("malformed metric segment %q", p)
		}
		m, ok := v4MetricByKey(kv[0])
		if !ok {
			return nil, fmt.Errorf("unknown metric %q", kv[0])
		}
		valid := false
		for _, v := range m.Values {
			if v == kv[1] {
				valid = true
				break
			}
		}
		if !valid {
			return nil, fmt.Errorf("invalid value %q for metric %s", kv[1], kv[0])
		}
		if _, twice := sel[kv[0]]; twice {
			return nil, fmt.Errorf("metric %s is given twice", kv[0])
		}
		sel[kv[0]] = kv[1]
	}
	// mandatory base metrics
	for _, k := range []string{"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"} {
		if _, ok := sel[k]; !ok {
			return nil, fmt.Errorf("missing mandatory base metric %s", k)
		}
	}
	return sel, nil
}

// mSel implements the reference m() helper: environmental overrides and the
// worst-case defaults for E, CR, IR, AR.
func mSel(sel map[string]string, metric string) string {
	selected := sel[metric]
	if metric == "E" && (selected == "X" || selected == "") {
		return "A"
	}
	if (metric == "CR" || metric == "IR" || metric == "AR") && (selected == "X" || selected == "") {
		return "H"
	}
	if mv, ok := sel["M"+metric]; ok && mv != "X" {
		return mv
	}
	return selected
}

// macroVectorV4 computes the 6-digit MacroVector string.
func macroVectorV4(sel map[string]string) string {
	var eq1, eq2, eq3, eq4, eq5, eq6 int
	av, pr, ui := mSel(sel, "AV"), mSel(sel, "PR"), mSel(sel, "UI")
	if av == "N" && pr == "N" && ui == "N" {
		eq1 = 0
	} else if (av == "N" || pr == "N" || ui == "N") && !(av == "N" && pr == "N" && ui == "N") && av != "P" {
		eq1 = 1
	} else {
		eq1 = 2
	}
	ac, at := mSel(sel, "AC"), mSel(sel, "AT")
	if ac == "L" && at == "N" {
		eq2 = 0
	} else {
		eq2 = 1
	}
	vc, vi, va := mSel(sel, "VC"), mSel(sel, "VI"), mSel(sel, "VA")
	if vc == "H" && vi == "H" {
		eq3 = 0
	} else if vc == "H" || vi == "H" || va == "H" {
		eq3 = 1
	} else {
		eq3 = 2
	}
	msi, msa := mSel(sel, "MSI"), mSel(sel, "MSA")
	sc, si, sa := mSel(sel, "SC"), mSel(sel, "SI"), mSel(sel, "SA")
	if msi == "S" || msa == "S" {
		eq4 = 0
	} else if sc == "H" || si == "H" || sa == "H" {
		eq4 = 1
	} else {
		eq4 = 2
	}
	switch mSel(sel, "E") {
	case "A":
		eq5 = 0
	case "P":
		eq5 = 1
	default:
		eq5 = 2
	}
	cr, ir, ar := mSel(sel, "CR"), mSel(sel, "IR"), mSel(sel, "AR")
	if (cr == "H" && vc == "H") || (ir == "H" && vi == "H") || (ar == "H" && va == "H") {
		eq6 = 0
	} else {
		eq6 = 1
	}
	return fmt.Sprintf("%d%d%d%d%d%d", eq1, eq2, eq3, eq4, eq5, eq6)
}

func extractValueMetric(metric, str string) string {
	idx := strings.Index(str, metric)
	if idx < 0 {
		return ""
	}
	extracted := str[idx+len(metric)+1:]
	if s := strings.Index(extracted, "/"); s > 0 {
		return extracted[:s]
	}
	return extracted
}

func getEQMaxes(macro string, eq int) []string {
	switch eq {
	case 1:
		return maxComposedEQ1[int(macro[0]-'0')]
	case 2:
		return maxComposedEQ2[int(macro[1]-'0')]
	case 4:
		return maxComposedEQ4[int(macro[3]-'0')]
	case 5:
		return maxComposedEQ5[int(macro[4]-'0')]
	}
	return nil
}

// cvss4Score computes the final CVSS v4.0 score (faithful to the reference).
func cvss4Score(sel map[string]string) float64 {
	allNone := true
	for _, mk := range []string{"VC", "VI", "VA", "SC", "SI", "SA"} {
		if mSel(sel, mk) != "N" {
			allNone = false
			break
		}
	}
	if allNone {
		return 0.0
	}
	macro := macroVectorV4(sel)
	value := cvss4Lookup[macro]
	eq1 := int(macro[0] - '0')
	eq2 := int(macro[1] - '0')
	eq3 := int(macro[2] - '0')
	eq4 := int(macro[3] - '0')
	eq5 := int(macro[4] - '0')
	eq6 := int(macro[5] - '0')

	eq1nl := fmt.Sprintf("%d%d%d%d%d%d", eq1+1, eq2, eq3, eq4, eq5, eq6)
	eq2nl := fmt.Sprintf("%d%d%d%d%d%d", eq1, eq2+1, eq3, eq4, eq5, eq6)
	var eq3eq6nl, eq3eq6nlL, eq3eq6nlR string
	var splitPath bool
	if eq3 == 1 && eq6 == 1 {
		eq3eq6nl = fmt.Sprintf("%d%d%d%d%d%d", eq1, eq2, eq3+1, eq4, eq5, eq6)
	} else if eq3 == 0 && eq6 == 1 {
		eq3eq6nl = fmt.Sprintf("%d%d%d%d%d%d", eq1, eq2, eq3+1, eq4, eq5, eq6)
	} else if eq3 == 1 && eq6 == 0 {
		eq3eq6nl = fmt.Sprintf("%d%d%d%d%d%d", eq1, eq2, eq3, eq4, eq5, eq6+1)
	} else if eq3 == 0 && eq6 == 0 {
		splitPath = true
		eq3eq6nlL = fmt.Sprintf("%d%d%d%d%d%d", eq1, eq2, eq3, eq4, eq5, eq6+1)
		eq3eq6nlR = fmt.Sprintf("%d%d%d%d%d%d", eq1, eq2, eq3+1, eq4, eq5, eq6)
	} else {
		eq3eq6nl = fmt.Sprintf("%d%d%d%d%d%d", eq1, eq2, eq3+1, eq4, eq5, eq6+1)
	}
	eq4nl := fmt.Sprintf("%d%d%d%d%d%d", eq1, eq2, eq3, eq4+1, eq5, eq6)
	eq5nl := fmt.Sprintf("%d%d%d%d%d%d", eq1, eq2, eq3, eq4, eq5+1, eq6)

	look := func(k string) float64 {
		if v, ok := cvss4Lookup[k]; ok {
			return v
		}
		return math.NaN()
	}
	sEq1 := look(eq1nl)
	sEq2 := look(eq2nl)
	var sEq3eq6 float64
	if splitPath {
		l := look(eq3eq6nlL)
		r := look(eq3eq6nlR)
		if (math.IsNaN(r)) || (!math.IsNaN(l) && l > r) {
			sEq3eq6 = l
		} else {
			sEq3eq6 = r
		}
	} else {
		sEq3eq6 = look(eq3eq6nl)
	}
	sEq4 := look(eq4nl)
	sEq5 := look(eq5nl)

	eq1maxes := getEQMaxes(macro, 1)
	eq2maxes := getEQMaxes(macro, 2)
	eq3eq6maxes := maxComposedEQ3[eq3][string(macro[5])]
	eq4maxes := getEQMaxes(macro, 4)
	eq5maxes := getEQMaxes(macro, 5)

	var maxVectors []string
	for _, a := range eq1maxes {
		for _, b := range eq2maxes {
			for _, c := range eq3eq6maxes {
				for _, d := range eq4maxes {
					for _, e := range eq5maxes {
						maxVectors = append(maxVectors, a+b+c+d+e)
					}
				}
			}
		}
	}

	lv := func(tbl map[string]float64, v string) float64 { return tbl[v] }
	var sdAV, sdPR, sdUI, sdAC, sdAT, sdVC, sdVI, sdVA, sdSC, sdSI, sdSA, sdCR, sdIR, sdAR float64
	for _, mv := range maxVectors {
		sdAV = lv(avLevels, mSel(sel, "AV")) - lv(avLevels, extractValueMetric("AV", mv))
		sdPR = lv(prLevels, mSel(sel, "PR")) - lv(prLevels, extractValueMetric("PR", mv))
		sdUI = lv(uiLevels, mSel(sel, "UI")) - lv(uiLevels, extractValueMetric("UI", mv))
		sdAC = lv(acLevels, mSel(sel, "AC")) - lv(acLevels, extractValueMetric("AC", mv))
		sdAT = lv(atLevels, mSel(sel, "AT")) - lv(atLevels, extractValueMetric("AT", mv))
		sdVC = lv(vcLevels, mSel(sel, "VC")) - lv(vcLevels, extractValueMetric("VC", mv))
		sdVI = lv(viLevels, mSel(sel, "VI")) - lv(viLevels, extractValueMetric("VI", mv))
		sdVA = lv(vaLevels, mSel(sel, "VA")) - lv(vaLevels, extractValueMetric("VA", mv))
		sdSC = lv(scLevels, mSel(sel, "SC")) - lv(scLevels, extractValueMetric("SC", mv))
		sdSI = lv(siLevels, mSel(sel, "SI")) - lv(siLevels, extractValueMetric("SI", mv))
		sdSA = lv(saLevels, mSel(sel, "SA")) - lv(saLevels, extractValueMetric("SA", mv))
		sdCR = lv(crLevels, mSel(sel, "CR")) - lv(crLevels, extractValueMetric("CR", mv))
		sdIR = lv(irLevels, mSel(sel, "IR")) - lv(irLevels, extractValueMetric("IR", mv))
		sdAR = lv(arLevels, mSel(sel, "AR")) - lv(arLevels, extractValueMetric("AR", mv))
		neg := false
		for _, d := range []float64{sdAV, sdPR, sdUI, sdAC, sdAT, sdVC, sdVI, sdVA, sdSC, sdSI, sdSA, sdCR, sdIR, sdAR} {
			if d < 0 {
				neg = true
				break
			}
		}
		if neg {
			continue
		}
		break
	}
	curEq1 := sdAV + sdPR + sdUI
	curEq2 := sdAC + sdAT
	curEq3eq6 := sdVC + sdVI + sdVA + sdCR + sdIR + sdAR
	curEq4 := sdSC + sdSI + sdSA
	step := 0.1
	availEq1 := value - sEq1
	availEq2 := value - sEq2
	availEq3eq6 := value - sEq3eq6
	availEq4 := value - sEq4
	availEq5 := value - sEq5
	maxEq1 := float64(maxSevEQ1[eq1]) * step
	maxEq2 := float64(maxSevEQ2[eq2]) * step
	maxEq3eq6 := float64(maxSevEQ3EQ6[eq3][eq6]) * step
	maxEq4 := float64(maxSevEQ4[eq4]) * step
	n := 0
	var nEq1, nEq2, nEq3eq6, nEq4, nEq5 float64
	if !math.IsNaN(availEq1) {
		n++
		nEq1 = availEq1 * (curEq1 / maxEq1)
	}
	if !math.IsNaN(availEq2) {
		n++
		nEq2 = availEq2 * (curEq2 / maxEq2)
	}
	if !math.IsNaN(availEq3eq6) {
		n++
		nEq3eq6 = availEq3eq6 * (curEq3eq6 / maxEq3eq6)
	}
	if !math.IsNaN(availEq4) {
		n++
		nEq4 = availEq4 * (curEq4 / maxEq4)
	}
	if !math.IsNaN(availEq5) {
		n++
		nEq5 = 0
	}
	var mean float64
	if n != 0 {
		mean = (nEq1 + nEq2 + nEq3eq6 + nEq4 + nEq5) / float64(n)
	}
	value -= mean
	if value < 0 {
		value = 0
	}
	if value > 10 {
		value = 10
	}
	return math.Round(value*10) / 10
}

// v4Nomenclature returns the vector's nomenclature (CVSS-B, CVSS-BE, ...).
func v4Nomenclature(sel map[string]string) string {
	threat := sel["E"] != "" && sel["E"] != "X"
	env := false
	for _, k := range []string{"CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA"} {
		if v, ok := sel[k]; ok && v != "X" {
			env = true
			break
		}
	}
	switch {
	case threat && env:
		return "CVSS-BTE"
	case threat:
		return "CVSS-BT"
	case env:
		return "CVSS-BE"
	default:
		return "CVSS-B"
	}
}

var v4ValueDesc = map[string]string{
	"AV:N": "Network: remotely exploitable across one or more network hops (OSI layer 3).",
	"AV:A": "Adjacent: restricted to a logically adjacent topology (same subnet, Bluetooth, limited-range protocol).",
	"AV:L": "Local: via local access (keyboard, console or SSH) or through user interaction opening a malicious file.",
	"AV:P": "Physical: requires physical manipulation of the vulnerable component.",
	"AC:L": "Low: the attacker does not need to evade or circumvent any built-in security-enhancing conditions.",
	"AC:H": "High: the attacker must overcome security-hardening measures (e.g. defeat ASLR, break encryption) for the attack to succeed.",
	"AT:N": "None: the attack can be performed repeatably and does not depend on specific deployment or execution conditions.",
	"AT:P": "Present: a prerequisite deployment/execution condition must be met (race window, specific configuration, injected position).",
	"PR:N": "None: the attacker is unauthenticated prior to attack.",
	"PR:L": "Low: the attacker has privileges providing basic capabilities.",
	"PR:H": "High: the attacker has significant (administrative) privileges.",
	"UI:N": "None: no human user interaction is required.",
	"UI:P": "Passive: limited, unintentional interaction is required (e.g. a user visiting a page).",
	"UI:A": "Active: the user must perform specific, conscious interactions for exploitation.",
	"VC:H": "High: total loss of confidentiality of the vulnerable system.",
	"VC:L": "Low: some loss of confidentiality of the vulnerable system.",
	"VC:N": "None: no confidentiality impact to the vulnerable system.",
	"VI:H": "High: total loss of integrity of the vulnerable system.",
	"VI:L": "Low: some loss of integrity of the vulnerable system.",
	"VI:N": "None: no integrity impact to the vulnerable system.",
	"VA:H": "High: total loss of availability of the vulnerable system.",
	"VA:L": "Low: reduced availability of the vulnerable system.",
	"VA:N": "None: no availability impact to the vulnerable system.",
	"SC:H": "High: total loss of confidentiality of subsequent systems.",
	"SC:L": "Low: some loss of confidentiality of subsequent systems.",
	"SC:N": "None: no confidentiality impact to subsequent systems.",
	"SI:H": "High: total loss of integrity of subsequent systems.",
	"SI:L": "Low: some loss of integrity of subsequent systems.",
	"SI:N": "None: no integrity impact to subsequent systems.",
	"SI:S": "Safety: the subsequent-system integrity impact has a safety consequence (IEC 61508 category).",
	"SA:H": "High: total loss of availability of subsequent systems.",
	"SA:L": "Low: reduced availability of subsequent systems.",
	"SA:N": "None: no availability impact to subsequent systems.",
	"SA:S": "Safety: the subsequent-system availability impact has a safety consequence.",
	"E:A":  "Attacked: reliable exploitation is known to occur, or automated exploitation is available.",
	"E:P":  "Proof-of-Concept: proof-of-concept exploit code is publicly available.",
	"E:U":  "Unreported: no known proof-of-concept nor exploitation has been reported.",
}

func descV4(key string) string {
	if d, ok := v4ValueDesc[key]; ok {
		return d
	}
	return ""
}
