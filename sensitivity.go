package main

import (
	"fmt"
	"sort"
	"strings"
)

// ============================================================================
// SECTION: sensitivity / what-if analysis
// ============================================================================
//
// Sensitivity analysis recomputes the score with each base metric driven to its
// most- and least-severe value in turn, revealing which metric contributes the
// most to the final number. This helps analysts understand drivers and triage.

type sensitivityRow struct {
	Metric   string
	Worst    float64
	Best     float64
	Delta    float64
	Baseline float64
}

func cloneSel(sel map[string]string) map[string]string {
	n := map[string]string{}
	for k, v := range sel {
		n[k] = v
	}
	return n
}

func rebuildVector(version string, sel map[string]string, order []string) string {
	vec := "CVSS:" + version
	for _, k := range order {
		if v, ok := sel[k]; ok {
			vec += "/" + k + ":" + v
		}
	}
	return vec
}

var v4BaseOrder = []string{"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}

var v3BaseOrder = []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"}

func sensitivityV4(sel map[string]string) []sensitivityRow {
	baseScore := cvss4Score(sel)
	var rows []sensitivityRow
	for _, k := range v4BaseOrder {
		m, _ := v4MetricByKey(k)
		// most severe = first value in Values (ordered high->low by our tables for impacts),
		// but for AV/AC/AT/PR/UI severity order differs; evaluate all values and take min/max.
		var worst, best float64 = -1, 11
		for _, v := range m.Values {
			if v == "X" {
				continue
			}
			c := cloneSel(sel)
			c[k] = v
			s := cvss4Score(c)
			if s > worst {
				worst = s
			}
			if s < best {
				best = s
			}
		}
		rows = append(rows, sensitivityRow{Metric: m.Name, Worst: worst, Best: best, Delta: worst - best, Baseline: baseScore})
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Delta > rows[j].Delta })
	return rows
}

func sensitivityV3(sel map[string]string) []sensitivityRow {
	base := cvss3Compute(sel).Overall
	var rows []sensitivityRow
	for _, k := range v3BaseOrder {
		m, _ := v3MetricByKey(k)
		var worst, best float64 = -1, 11
		for _, v := range m.Values {
			c := cloneSel(sel)
			c[k] = v
			s := cvss3Compute(c).Overall
			if s > worst {
				worst = s
			}
			if s < best {
				best = s
			}
		}
		rows = append(rows, sensitivityRow{Metric: m.Name, Worst: worst, Best: best, Delta: worst - best, Baseline: base})
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Delta > rows[j].Delta })
	return rows
}

func printSensitivity(vec string) {
	up := strings.ToUpper(vec)
	var rows []sensitivityRow
	if strings.HasPrefix(up, "CVSS:4.0") {
		sel, err := parseV4(vec)
		if err != nil {
			errMsg(err.Error())
			return
		}
		rows = sensitivityV4(sel)
	} else {
		sel, err := parseV3(vec)
		if err != nil {
			errMsg(err.Error())
			return
		}
		rows = sensitivityV3(sel)
	}
	var tr [][]string
	for _, r := range rows {
		tr = append(tr, []string{r.Metric, fmt.Sprintf("%.1f", r.Best), fmt.Sprintf("%.1f", r.Worst), fmt.Sprintf("%.1f", r.Delta)})
	}
	table([]string{"METRIC", "MIN", "MAX", "SWING"}, tr)
}

// normalizeVector reparses a vector and rebuilds it in canonical specification
// order (metrics ordered as published, duplicates dropped).
func normalizeVector(vec string) (string, error) {
	up := strings.ToUpper(strings.TrimSpace(vec))
	if strings.HasPrefix(up, "CVSS:4.0") {
		sel, err := parseV4(vec)
		if err != nil {
			return "", err
		}
		out := "CVSS:4.0"
		for _, m := range v4Metrics {
			if v, ok := sel[m.Key]; ok {
				out += "/" + m.Key + ":" + v
			}
		}
		return out, nil
	}
	if strings.HasPrefix(up, "CVSS:3.1") || strings.HasPrefix(up, "CVSS:3.0") {
		sel, err := parseV3(vec)
		if err != nil {
			return "", err
		}
		ver := "3.1"
		if strings.HasPrefix(up, "CVSS:3.0") {
			ver = "3.0"
		}
		out := "CVSS:" + ver
		for _, m := range v3Metrics {
			if v, ok := sel[m.Key]; ok {
				out += "/" + m.Key + ":" + v
			}
		}
		return out, nil
	}
	return "", fmt.Errorf("unrecognised CVSS version prefix (want CVSS:4.0, CVSS:3.1 or CVSS:3.0)")
}

// validateVector reports whether a vector is well-formed (parses cleanly).
func validateVector(vec string) error {
	up := strings.ToUpper(strings.TrimSpace(vec))
	switch {
	case strings.HasPrefix(up, "CVSS:4.0"):
		_, err := parseV4(vec)
		return err
	case strings.HasPrefix(up, "CVSS:3.1"), strings.HasPrefix(up, "CVSS:3.0"):
		_, err := parseV3(vec)
		return err
	default:
		return fmt.Errorf("unrecognised CVSS version prefix (want CVSS:4.0, CVSS:3.1 or CVSS:3.0)")
	}
}
