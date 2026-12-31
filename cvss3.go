package main

import (
	"fmt"
	"math"
	"strings"
)

// ============================================================================
// SECTION: CVSS v3.1 engine (exact specification equations)
// ============================================================================

type v3Metric struct {
	Key      string
	Name     string
	Group    string
	Values   []string
	ValNames map[string]string
	Help     string
}

var v3Metrics = []v3Metric{
	{"AV", "Attack Vector", "Base", []string{"N", "A", "L", "P"}, map[string]string{"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"}, "Context by which exploitation is possible."},
	{"AC", "Attack Complexity", "Base", []string{"L", "H"}, map[string]string{"L": "Low", "H": "High"}, "Conditions beyond attacker control that must exist."},
	{"PR", "Privileges Required", "Base", []string{"N", "L", "H"}, map[string]string{"N": "None", "L": "Low", "H": "High"}, "Privileges an attacker must possess."},
	{"UI", "User Interaction", "Base", []string{"N", "R"}, map[string]string{"N": "None", "R": "Required"}, "Requirement for user participation."},
	{"S", "Scope", "Base", []string{"U", "C"}, map[string]string{"U": "Unchanged", "C": "Changed"}, "Can the vulnerability affect resources beyond its security scope."},
	{"C", "Confidentiality", "Base", []string{"H", "L", "N"}, map[string]string{"H": "High", "L": "Low", "N": "None"}, "Impact to confidentiality."},
	{"I", "Integrity", "Base", []string{"H", "L", "N"}, map[string]string{"H": "High", "L": "Low", "N": "None"}, "Impact to integrity."},
	{"A", "Availability", "Base", []string{"H", "L", "N"}, map[string]string{"H": "High", "L": "Low", "N": "None"}, "Impact to availability."},
	{"E", "Exploit Code Maturity", "Temporal", []string{"X", "H", "F", "P", "U"}, map[string]string{"X": "Not Defined", "H": "High", "F": "Functional", "P": "Proof-of-Concept", "U": "Unproven"}, "Likelihood based on exploit availability."},
	{"RL", "Remediation Level", "Temporal", []string{"X", "U", "W", "T", "O"}, map[string]string{"X": "Not Defined", "U": "Unavailable", "W": "Workaround", "T": "Temporary Fix", "O": "Official Fix"}, "Availability of a remediation."},
	{"RC", "Report Confidence", "Temporal", []string{"X", "C", "R", "U"}, map[string]string{"X": "Not Defined", "C": "Confirmed", "R": "Reasonable", "U": "Unknown"}, "Confidence in the vulnerability's existence."},
	{"CR", "Confidentiality Req.", "Env", []string{"X", "H", "M", "L"}, map[string]string{"X": "Not Defined", "H": "High", "M": "Medium", "L": "Low"}, "Importance of confidentiality."},
	{"IR", "Integrity Req.", "Env", []string{"X", "H", "M", "L"}, map[string]string{"X": "Not Defined", "H": "High", "M": "Medium", "L": "Low"}, "Importance of integrity."},
	{"AR", "Availability Req.", "Env", []string{"X", "H", "M", "L"}, map[string]string{"X": "Not Defined", "H": "High", "M": "Medium", "L": "Low"}, "Importance of availability."},
	{"MAV", "Modified Attack Vector", "Env", []string{"X", "N", "A", "L", "P"}, map[string]string{"X": "Not Defined", "N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"}, "Environmental override for AV."},
	{"MAC", "Modified Attack Complexity", "Env", []string{"X", "L", "H"}, map[string]string{"X": "Not Defined", "L": "Low", "H": "High"}, "Environmental override for AC."},
	{"MPR", "Modified Privileges Required", "Env", []string{"X", "N", "L", "H"}, map[string]string{"X": "Not Defined", "N": "None", "L": "Low", "H": "High"}, "Environmental override for PR."},
	{"MUI", "Modified User Interaction", "Env", []string{"X", "N", "R"}, map[string]string{"X": "Not Defined", "N": "None", "R": "Required"}, "Environmental override for UI."},
	{"MS", "Modified Scope", "Env", []string{"X", "U", "C"}, map[string]string{"X": "Not Defined", "U": "Unchanged", "C": "Changed"}, "Environmental override for Scope."},
	{"MC", "Modified Confidentiality", "Env", []string{"X", "H", "L", "N"}, map[string]string{"X": "Not Defined", "H": "High", "L": "Low", "N": "None"}, "Environmental override for C."},
	{"MI", "Modified Integrity", "Env", []string{"X", "H", "L", "N"}, map[string]string{"X": "Not Defined", "H": "High", "L": "Low", "N": "None"}, "Environmental override for I."},
	{"MA", "Modified Availability", "Env", []string{"X", "H", "L", "N"}, map[string]string{"X": "Not Defined", "H": "High", "L": "Low", "N": "None"}, "Environmental override for A."},
}

func v3MetricByKey(k string) (v3Metric, bool) {
	for _, m := range v3Metrics {
		if m.Key == k {
			return m, true
		}
	}
	return v3Metric{}, false
}

// numeric weights per CVSS v3.1 specification.
var v3AV = map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}

var v3AC = map[string]float64{"L": 0.77, "H": 0.44}

var v3PRu = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}

var v3PRc = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}

var v3UI = map[string]float64{"N": 0.85, "R": 0.62}

var v3CIA = map[string]float64{"H": 0.56, "L": 0.22, "N": 0.0}

var v3E = map[string]float64{"X": 1.0, "H": 1.0, "F": 0.97, "P": 0.94, "U": 0.91}

var v3RL = map[string]float64{"X": 1.0, "U": 1.0, "W": 0.97, "T": 0.96, "O": 0.95}

var v3RC = map[string]float64{"X": 1.0, "C": 1.0, "R": 0.96, "U": 0.92}

var v3CIAReq = map[string]float64{"X": 1.0, "H": 1.5, "M": 1.0, "L": 0.5}

func parseV3(vec string) (map[string]string, error) {
	sel := map[string]string{}
	vec = strings.TrimSpace(vec)
	parts := strings.Split(vec, "/")
	if len(parts) == 0 || !strings.EqualFold(parts[0], "CVSS:3.1") && !strings.EqualFold(parts[0], "CVSS:3.0") {
		return nil, fmt.Errorf("vector must start with CVSS:3.1 or CVSS:3.0")
	}
	for _, p := range parts[1:] {
		if p == "" {
			continue
		}
		kv := strings.SplitN(p, ":", 2)
		if len(kv) != 2 {
			return nil, fmt.Errorf("malformed segment %q", p)
		}
		m, ok := v3MetricByKey(kv[0])
		if !ok {
			return nil, fmt.Errorf("unknown metric %q", kv[0])
		}
		ok2 := false
		for _, v := range m.Values {
			if v == kv[1] {
				ok2 = true
			}
		}
		if !ok2 {
			return nil, fmt.Errorf("invalid value %q for %s", kv[1], kv[0])
		}
		if _, twice := sel[kv[0]]; twice {
			return nil, fmt.Errorf("metric %s is given twice", kv[0])
		}
		sel[kv[0]] = kv[1]
	}
	for _, k := range []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"} {
		if _, ok := sel[k]; !ok {
			return nil, fmt.Errorf("missing mandatory base metric %s", k)
		}
	}
	return sel, nil
}

func roundUp1(x float64) float64 {
	i := int(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000.0
	}
	return (math.Floor(float64(i)/10000.0) + 1) / 10.0
}

type v3Result struct {
	Base          float64
	Temporal      float64
	Environmental float64
	Overall       float64
	ImpactSub     float64
	ExploitSub    float64
	Severity      string
}

func v3Severity(score float64) string {
	switch {
	case score == 0:
		return "None"
	case score < 4.0:
		return "Low"
	case score < 7.0:
		return "Medium"
	case score < 9.0:
		return "High"
	default:
		return "Critical"
	}
}

func cvss3Compute(sel map[string]string) v3Result {
	g := func(k, def string) string {
		if v, ok := sel[k]; ok && v != "" {
			return v
		}
		return def
	}
	scope := g("S", "U")
	pr := v3PRu[g("PR", "N")]
	if scope == "C" {
		pr = v3PRc[g("PR", "N")]
	}
	iscBase := 1 - (1-v3CIA[g("C", "N")])*(1-v3CIA[g("I", "N")])*(1-v3CIA[g("A", "N")])
	var impact float64
	if scope == "U" {
		impact = 6.42 * iscBase
	} else {
		impact = 7.52*(iscBase-0.029) - 3.25*math.Pow(iscBase-0.02, 15)
	}
	expl := 8.22 * v3AV[g("AV", "N")] * v3AC[g("AC", "L")] * pr * v3UI[g("UI", "N")]
	var base float64
	if impact <= 0 {
		base = 0
	} else if scope == "U" {
		base = roundUp1(math.Min(impact+expl, 10))
	} else {
		base = roundUp1(math.Min(1.08*(impact+expl), 10))
	}
	temporal := roundUp1(base * v3E[g("E", "X")] * v3RL[g("RL", "X")] * v3RC[g("RC", "X")])

	// environmental: its formula differs from the base formula, so it may only
	// decide when at least one environmental metric is set
	envSet := false
	for _, k := range []string{"CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"} {
		if g(k, "X") != "X" {
			envSet = true
		}
	}
	mscope := g("MS", scope)
	if mscope == "X" {
		mscope = scope
	}
	mav := g("MAV", g("AV", "N"))
	if mav == "X" {
		mav = g("AV", "N")
	}
	mac := g("MAC", g("AC", "L"))
	if mac == "X" {
		mac = g("AC", "L")
	}
	mpr := g("MPR", g("PR", "N"))
	if mpr == "X" {
		mpr = g("PR", "N")
	}
	mui := g("MUI", g("UI", "N"))
	if mui == "X" {
		mui = g("UI", "N")
	}
	mc := g("MC", g("C", "N"))
	if mc == "X" {
		mc = g("C", "N")
	}
	mi := g("MI", g("I", "N"))
	if mi == "X" {
		mi = g("I", "N")
	}
	ma := g("MA", g("A", "N"))
	if ma == "X" {
		ma = g("A", "N")
	}
	prW := v3PRu[mpr]
	if mscope == "C" {
		prW = v3PRc[mpr]
	}
	iscMod := math.Min(1-(1-v3CIA[mc]*v3CIAReq[g("CR", "X")])*(1-v3CIA[mi]*v3CIAReq[g("IR", "X")])*(1-v3CIA[ma]*v3CIAReq[g("AR", "X")]), 0.915)
	var modImpact float64
	if mscope == "U" {
		modImpact = 6.42 * iscMod
	} else {
		modImpact = 7.52*(iscMod-0.029) - 3.25*math.Pow(iscMod*0.9731-0.02, 13)
	}
	modExpl := 8.22 * v3AV[mav] * v3AC[mac] * prW * v3UI[mui]
	var env float64
	if modImpact <= 0 {
		env = 0
	} else if mscope == "U" {
		env = roundUp1(roundUp1(math.Min(modImpact+modExpl, 10)) * v3E[g("E", "X")] * v3RL[g("RL", "X")] * v3RC[g("RC", "X")])
	} else {
		env = roundUp1(roundUp1(math.Min(1.08*(modImpact+modExpl), 10)) * v3E[g("E", "X")] * v3RL[g("RL", "X")] * v3RC[g("RC", "X")])
	}
	overall := temporal
	if envSet {
		overall = env
	} else {
		env = temporal
	}
	return v3Result{Base: base, Temporal: temporal, Environmental: env, Overall: overall, ImpactSub: math.Round(impact*10) / 10, ExploitSub: math.Round(expl*10) / 10, Severity: v3Severity(overall)}
}

// ============================================================================
// SECTION: official metric value descriptions (FIRST CVSS specification text)
// ============================================================================
//
// These descriptions back the interactive "explain" and "reference" features.
// They are paraphrased from the published CVSS v3.1 and v4.0 specifications so
// that an analyst can understand precisely what each selected value means.

var v3ValueDesc = map[string]string{
	"AV:N": "Network: the vulnerable component is bound to the network stack and the attacker's path is through OSI layer 3 (the Internet). Remotely exploitable.",
	"AV:A": "Adjacent: limited to the same shared physical or logical network (e.g. same subnet, Bluetooth, local VLAN or secure VPN).",
	"AV:L": "Local: the attacker accesses the target via local read/write/execute, or relies on user interaction to open a malicious file.",
	"AV:P": "Physical: the attacker must physically touch or manipulate the vulnerable component (e.g. evil-maid, cold-boot).",
	"AC:L": "Low: specialised conditions do not exist; the attacker can expect repeatable success against the vulnerable component.",
	"AC:H": "High: a successful attack depends on conditions beyond the attacker's control (e.g. winning a race, defeating ASLR).",
	"PR:N": "None: the attacker is unauthorised prior to attack and requires no access to settings or files to carry out the attack.",
	"PR:L": "Low: the attacker is authorised with privileges that provide basic user capabilities affecting only user-owned resources.",
	"PR:H": "High: the attacker is authorised with privileges that provide significant (administrative) control over the component.",
	"UI:N": "None: the vulnerable system can be exploited without any interaction from any user.",
	"UI:R": "Required: a user must take some action before the vulnerability can be exploited (e.g. opening a document).",
	"S:U":  "Unchanged: an exploited vulnerability can only affect resources managed by the same security authority.",
	"S:C":  "Changed: an exploited vulnerability can affect resources beyond the security scope managed by the vulnerable component.",
	"C:H":  "High: total loss of confidentiality; all resources are divulged, or disclosure of restricted information with serious impact.",
	"C:L":  "Low: some loss of confidentiality; access to some restricted information but the attacker does not control what is obtained.",
	"C:N":  "None: there is no loss of confidentiality within the impacted component.",
	"I:H":  "High: total loss of integrity; the attacker can modify any/all files, or the consequence of modification is serious.",
	"I:L":  "Low: modification of data is possible but the attacker has no control over the consequence, or the amount is limited.",
	"I:N":  "None: there is no loss of integrity within the impacted component.",
	"A:H":  "High: total loss of availability; the attacker can fully deny access to resources in the impacted component.",
	"A:L":  "Low: reduced performance or interruptions in resource availability; no direct, serious consequence to the component.",
	"A:N":  "None: there is no impact to availability within the impacted component.",
}

func descV3(key string) string {
	if d, ok := v3ValueDesc[key]; ok {
		return d
	}
	return ""
}
