package main

import (
	"fmt"
)

// ============================================================================
// SECTION: engine self-test (regression suite with published reference scores)
// ============================================================================
//
// Each case pairs a vector with its authoritative FIRST score. The self-test
// guards against regressions in the scoring equations and the v4.0 MacroVector
// interpolation. Run with --selftest or from the interactive menu.

type testCase struct {
	Vector string
	Expect float64
}

var selfTestCases = []testCase{
	{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8},
	{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0},
	{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5},
	{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5},
	{"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8},
	{"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1},
	{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1},
	{"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H", 6.5},
	{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0},
	{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:F/RL:O/RC:C", 9.3},
	{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0},
	{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3},
	{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0},
}

type testOutcome struct {
	Vector string
	Expect float64
	Got    float64
	Pass   bool
}

func runSelfTest() ([]testOutcome, int, int) {
	var out []testOutcome
	pass, fail := 0, 0
	for _, tc := range selfTestCases {
		r := scoreVector(tc.Vector)
		ok := r.Err == "" && r.Score == tc.Expect
		if ok {
			pass++
		} else {
			fail++
		}
		out = append(out, testOutcome{Vector: tc.Vector, Expect: tc.Expect, Got: r.Score, Pass: ok})
	}
	return out, pass, fail
}

func printSelfTest() int {
	outs, pass, fail := runSelfTest()
	var rows [][]string
	for _, o := range outs {
		st := col("PASS", GRN+B)
		if !o.Pass {
			st = col("FAIL", R+B)
		}
		rows = append(rows, []string{trunc(o.Vector, 46), fmt.Sprintf("%.1f", o.Expect), fmt.Sprintf("%.1f", o.Got), st})
	}
	table([]string{"VECTOR", "EXPECT", "GOT", "RESULT"}, rows)
	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("self-test: %d/%d passed", pass, pass+fail))
	} else {
		errMsg(fmt.Sprintf("self-test: %d passed, %d FAILED", pass, fail))
	}
	return fail
}
