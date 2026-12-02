package main

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// misc shared helpers
// ---------------------------------------------------------------------------

func atoiDef(s string, def int) int {
	s = strings.TrimSpace(s)
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return n
}

func hexdump(data []byte) string {
	var b strings.Builder
	for i := 0; i < len(data); i += 16 {
		fmt.Fprintf(&b, "%08x  ", i)
		for j := 0; j < 16; j++ {
			if i+j < len(data) {
				fmt.Fprintf(&b, "%02x ", data[i+j])
			} else {
				b.WriteString("   ")
			}
			if j == 7 {
				b.WriteString(" ")
			}
		}
		b.WriteString(" |")
		for j := 0; j < 16 && i+j < len(data); j++ {
			c := data[i+j]
			if c >= 32 && c < 127 {
				b.WriteByte(c)
			} else {
				b.WriteByte('.')
			}
		}
		b.WriteString("|\n")
	}
	return b.String()
}

func readStdin() string {
	var b strings.Builder
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1024*1024), 64*1024*1024)
	for sc.Scan() {
		b.WriteString(sc.Text())
		b.WriteString("\n")
	}
	return b.String()
}

func readFileOrStdin(path string) ([]byte, error) {
	if path == "" || path == "-" {
		return []byte(readStdin()), nil
	}
	return os.ReadFile(path)
}

func wrapText(s string, width int) []string {
	words := strings.Fields(s)
	var lines []string
	var cur string
	for _, w := range words {
		if cur == "" {
			cur = w
		} else if len(cur)+1+len(w) <= width {
			cur += " " + w
		} else {
			lines = append(lines, cur)
			cur = w
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// ============================================================================
// SECTION: vector utilities — FIRST.org link, canonical form, validation
// ============================================================================

// firstURL returns the official FIRST.org calculator link for a vector.
func firstURL(vec string) string {
	v := strings.TrimSpace(vec)
	up := strings.ToUpper(v)
	switch {
	case strings.HasPrefix(up, "CVSS:4.0"):
		return "https://www.first.org/cvss/calculator/4.0#" + v
	case strings.HasPrefix(up, "CVSS:3.1"):
		return "https://www.first.org/cvss/calculator/3.1#" + v
	case strings.HasPrefix(up, "CVSS:3.0"):
		return "https://www.first.org/cvss/calculator/3.0#" + v
	default:
		return ""
	}
}
