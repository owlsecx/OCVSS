package main

import (
	"fmt"
	"strings"
)

// ============================================================================
// SECTION: real-world CVE example vector library
// ============================================================================
//
// A curated set of well-known vulnerabilities with their published CVSS vectors,
// useful for teaching, regression-testing the engine and quick comparisons.

type cveExample struct {
	CVE    string
	Name   string
	Vector string
	Note   string
}

var cveLibrary = []cveExample{
	{"CVE-2021-44228", "Log4Shell (Apache Log4j JNDI)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "Unauthenticated RCE via JNDI lookup; scope changed."},
	{"CVE-2014-0160", "Heartbleed (OpenSSL)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "Remote memory disclosure, confidentiality only."},
	{"CVE-2017-0144", "EternalBlue (SMBv1)", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "Wormable SMB RCE used by WannaCry."},
	{"CVE-2019-0708", "BlueKeep (RDP)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Pre-auth wormable RDP RCE."},
	{"CVE-2014-6271", "Shellshock (Bash)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Env-var command injection in Bash."},
	{"CVE-2018-7600", "Drupalgeddon2", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Unauthenticated RCE in Drupal."},
	{"CVE-2017-5638", "Apache Struts2 OGNL", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Content-Type OGNL injection (Equifax breach)."},
	{"CVE-2020-1472", "Zerologon (Netlogon)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "Privilege escalation to Domain Admin."},
	{"CVE-2021-34527", "PrintNightmare", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", "Windows Print Spooler RCE/LPE."},
	{"CVE-2022-22965", "Spring4Shell", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Spring Framework data-binding RCE."},
	{"CVE-2023-4863", "libwebp heap overflow", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", "Zero-click image parsing memory corruption."},
	{"CVE-2024-3094", "XZ Utils backdoor", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Supply-chain backdoor in liblzma."},
	{"example-v4-rce", "Illustrative v4.0 unauth RCE", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", "Maximum-impact v4.0 base vector."},
	{"example-v4-local", "Illustrative v4.0 local info-leak", "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", "Low-severity local confidentiality issue."},
}

func printCVELibrary() {
	var rows [][]string
	for _, e := range cveLibrary {
		r := scoreVector(e.Vector)
		rows = append(rows, []string{e.CVE, trunc(e.Name, 30), fmt.Sprintf("%.1f", r.Score), r.Severity})
	}
	table([]string{"CVE", "NAME", "SCORE", "SEVERITY"}, rows)
}

// ============================================================================
// SECTION: scoring guidance (long-form analyst guidance per metric group)
// ============================================================================

var scoringGuidance = []struct {
	Topic string
	Text  string
}{
	{"Attack Vector (AV)", "Score AV for the most remote path the attacker can realistically use. Prefer Network when the component is reachable over routed IP from an untrusted zone. Use Adjacent only when a shared broadcast/collision domain or limited-range protocol is genuinely required. Reserve Physical for attacks needing hands-on access."},
	{"Attack Complexity (AC)", "AC captures conditions outside the attacker's control that must hold for exploitation. A reliable, one-shot exploit is Low. If the attacker must win a race, defeat ASLR/stack canaries, or gather target-specific secrets first, AC is High."},
	{"Attack Requirements (AT, v4.0)", "New in v4.0, AT separates deployment/execution prerequisites from AC. Present means the target must be in a specific state (e.g. an active race window, a man-in-the-middle position already achieved) that the attacker cannot simply create at will."},
	{"Privileges Required (PR)", "Score PR by the privileges needed at the moment of exploitation, not after. Pre-authentication issues are None. Issues requiring an ordinary account are Low; issues requiring administrative/root or equivalent are High."},
	{"User Interaction (UI)", "If any human other than the attacker must act, UI is Required (v3.1) / Passive or Active (v4.0). v4.0 distinguishes incidental interaction (Passive, e.g. merely loading a page) from deliberate steps (Active, e.g. enabling macros)."},
	{"Scope (S, v3.1)", "Scope is Changed when the exploited component can impact resources governed by a different security authority (e.g. a hypervisor escape, or a sandbox breakout). Scope strongly amplifies the score and is removed in v4.0 in favour of Vulnerable vs Subsequent impact metrics."},
	{"Impact metrics (C/I/A or VC/VI/VA + SC/SI/SA)", "Rate each impact on the worst reasonable outcome. v4.0 splits impact into the Vulnerable system and any Subsequent systems. High means total loss; Low means partial/constrained loss; None means no effect. The v4.0 Safety value on subsequent integrity/availability marks life-safety consequences."},
	{"Threat metrics (E)", "Exploit maturity lowers the score when no exploitation is known. Default (Not Defined) is treated as the worst case. Move to Proof-of-Concept or Attacked only with evidence; this is the metric most likely to change over a vulnerability's lifetime."},
	{"Environmental metrics (CR/IR/AR, Modified*)", "Environmental metrics tailor the score to a specific deployment. Security Requirements weight each impact by how much the asset matters locally; Modified Base metrics override the base when the deployment differs from the general case (e.g. a component never exposed to the network)."},
	{"Qualitative severity", "Map the numeric score to None (0.0), Low (0.1-3.9), Medium (4.0-6.9), High (7.0-8.9) or Critical (9.0-10.0). Remember the number is an aid to prioritisation, not an absolute measure of business risk."},
}

func printGuidance() {
	for _, g := range scoringGuidance {
		fmt.Println("  " + col("⬡  "+g.Topic, CY+B))
		for _, l := range wrapText(g.Text, 70) {
			fmt.Println("    " + col(l, GY))
		}
		fmt.Println()
	}
}

// ============================================================================
// SECTION: vulnerability-class templates
// ============================================================================
//
// Starting-point vectors for common vulnerability classes. Analysts copy the
// closest template and adjust. Each template carries both a v3.1 and a v4.0
// baseline plus a short rationale, so a scorer never begins from a blank vector.

type vulnTemplate struct {
	Class  string
	V31    string
	V40    string
	Reason string
}

var vulnTemplates = []vulnTemplate{
	{"Unauthenticated RCE (network)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "Remote code execution reachable with no auth and no user action is the canonical 9.8/10 case."},
	{"Authenticated RCE (admin)", "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", "CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "Admin-only RCE still has full impact but far lower likelihood."},
	{"Reflected XSS", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N", "Requires a victim to follow a crafted link; scope changes to the browser context."},
	{"Stored XSS", "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N", "Persisted payload fires with only passive victim interaction."},
	{"SQL injection (data exfil)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N", "Confidentiality dominates; integrity partial if writes possible."},
	{"Blind SQL injection", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", "Inference-based extraction adds complexity/requirements."},
	{"Server-Side Request Forgery", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N", "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:H/SI:L/SA:N", "Pivot to internal services changes scope / impacts subsequent systems."},
	{"Path traversal / LFI", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", "Arbitrary file read; confidentiality only unless write/exec achieved."},
	{"Local privilege escalation", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "Local user to root/SYSTEM; full impact, local vector."},
	{"Denial of service (network)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N", "Availability-only impact with no confidentiality/integrity loss."},
	{"Sensitive data exposure", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", "Information disclosure (e.g. Heartbleed-style memory leak)."},
	{"CSRF (state change)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N", "Forces authenticated state change; integrity impact, needs victim action."},
	{"Insecure deserialization", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "Often leads to RCE but reliability may vary (AC:H)."},
	{"Authentication bypass", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", "Gains privileged access; impact depends on the account obtained."},
	{"Hardcoded / leaked credential", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "Treat as full compromise of the protected asset."},
	{"XXE (XML external entity)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:L/SC:L/SI:N/SA:N", "File read / SSRF; availability impact via entity expansion."},
	{"Open redirect", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N", "Low integrity impact; typically a phishing aid."},
	{"Hypervisor / sandbox escape", "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H", "CVSS:4.0/AV:L/AC:H/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", "Breaks the security boundary; scope changed / subsequent-system impact."},
	{"Physical/evil-maid", "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", "Requires physical access; vector drives the score down."},
	{"Adjacent-network spoofing", "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", "CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N", "Same L2 segment required; partial impacts."},
	{"Safety-impacting OT/ICS", "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:L/I:H/A:H", "CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:L/VI:H/VA:H/SC:L/SI:S/SA:S", "v4.0 Safety values mark life-safety consequences on subsequent systems."},
}

func printTemplates() {
	for _, t := range vulnTemplates {
		fmt.Println("  " + col("⬡  "+t.Class, CY+B))
		r3 := scoreVector(t.V31)
		r4 := scoreVector(t.V40)
		fmt.Printf("    %s  %s (%.1f)\n", col("v3.1:", DIM), t.V31, r3.Score)
		fmt.Printf("    %s  %s (%.1f)\n", col("v4.0:", DIM), t.V40, r4.Score)
		for _, l := range wrapText(t.Reason, 68) {
			fmt.Println("    " + col(l, GY))
		}
		fmt.Println()
	}
}

// templateByClass finds the closest template by case-insensitive substring.
func templateByClass(q string) (vulnTemplate, bool) {
	q = strings.ToLower(strings.TrimSpace(q))
	for _, t := range vulnTemplates {
		if strings.Contains(strings.ToLower(t.Class), q) {
			return t, true
		}
	}
	return vulnTemplate{}, false
}

// ============================================================================
// SECTION: qualitative & nomenclature reference
// ============================================================================

func printNomenclature() {
	table([]string{"NOMENCLATURE", "MEANING"}, [][]string{
		{"CVSS-B", "Base metrics only"},
		{"CVSS-BE", "Base + Environmental metrics"},
		{"CVSS-BT", "Base + Threat metrics"},
		{"CVSS-BTE", "Base + Threat + Environmental metrics"},
	})
	fmt.Println()
	info("A complete v4.0 assessment should state which metric groups were supplied.")
}

// ============================================================================
// SECTION: full metric dictionary & remediation SLA mapping
// ============================================================================
//
// The dictionary prints every metric and every value for both CVSS versions,
// with the published meaning, giving analysts a single-screen reference.

func printDictionary() {
	fmt.Println("  " + col("CVSS v3.1 metric dictionary", CY+B))
	line(64)
	for _, m := range v3Metrics {
		fmt.Printf("  %s %s (%s)\n", col(m.Key, CY+B), col(m.Name, W), col(m.Group, GY))
		for _, v := range m.Values {
			meaning := m.ValNames[v]
			d := descV3(m.Key + ":" + v)
			if d == "" {
				fmt.Printf("      %s = %s\n", col(v, YLW), meaning)
			} else {
				fmt.Printf("      %s = %s — %s\n", col(v, YLW), meaning, col(d, GY))
			}
		}
	}
	fmt.Println()
	fmt.Println("  " + col("CVSS v4.0 metric dictionary", CY+B))
	line(64)
	for _, m := range v4Metrics {
		fmt.Printf("  %s %s (%s)\n", col(m.Key, CY+B), col(m.Name, W), col(m.Group, GY))
		for _, v := range m.Values {
			meaning := m.ValNames[v]
			d := descV4(m.Key + ":" + v)
			if d == "" {
				fmt.Printf("      %s = %s\n", col(v, YLW), meaning)
			} else {
				fmt.Printf("      %s = %s — %s\n", col(v, YLW), meaning, col(d, GY))
			}
		}
	}
}

// remediation SLA mapping suggests a response window from the severity band.
// These are illustrative, policy-aligned defaults (e.g. common CISA/FIRST and
// enterprise patch SLAs); organisations tune them to their risk appetite.

type slaRow struct {
	Band    string
	Range   string
	SLA     string
	Posture string
}

var slaTable = []slaRow{
	{"Critical", "9.0 - 10.0", "Patch within 24-72 hours; consider emergency change", "Treat as active incident; isolate if exploited in the wild."},
	{"High", "7.0 - 8.9", "Patch within 7 days", "Prioritise internet-facing and privileged systems first."},
	{"Medium", "4.0 - 6.9", "Patch within 30 days", "Batch into the standard maintenance cycle."},
	{"Low", "0.1 - 3.9", "Patch within 90 days or risk-accept", "Document and track; fix opportunistically."},
	{"None", "0.0", "No action required", "Informational only."},
}

func printSLA() {
	var rows [][]string
	for _, s := range slaTable {
		rows = append(rows, []string{s.Band, s.Range, s.SLA})
	}
	table([]string{"SEVERITY", "SCORE", "SUGGESTED SLA"}, rows)
	fmt.Println()
	for _, s := range slaTable {
		fmt.Printf("  %s %s\n", col(s.Band+":", sevColor(severityToSev(s.Band))), col(s.Posture, GY))
	}
	fmt.Println()
	warnMsg("SLAs are illustrative defaults; align them with your own risk policy.")
}

// slaForScore returns the suggested SLA string for a numeric score.
func slaForScore(score float64) string {
	sev := v3Severity(score)
	for _, s := range slaTable {
		if s.Band == sev {
			return s.SLA
		}
	}
	return "review"
}

// ============================================================================
// SECTION: additional verified cases & score interpretation reference
// ============================================================================

// moreVerified holds further vectors with authoritative scores; appended to the
// self-test suite at startup so the regression guard stays comprehensive.
var moreVerified = []testCase{
	{"CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", 5.4},
	{"CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 6.1},
	{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 8.8},
	{"CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 6.2},
	{"CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.5},
	{"CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N", 5.3},
}

func init() {
	selfTestCases = append(selfTestCases, moreVerified...)
}

func printCVELibHold() {
	clear()
	banner()
	printCVELibrary()
	pause()
}
