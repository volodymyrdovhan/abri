package collect

import (
	"strings"
	"testing"
	"time"
)

// TestNFR3C02ScannerCost feeds the scanners input built to make a quadratic one run for minutes;
// the bounded ones finish at once.
func TestNFR3C02ScannerCost(t *testing.T) {
	for name, text := range map[string]string{
		"many markers":          strings.Repeat("!`a`\n", 400_000),
		"markers on one line":   strings.Repeat("!`a` ", 400_000),
		"spans before at signs": strings.Repeat("`x` @ @ ", 250_000),
		"unclosed runs":         unclosedRuns(2_000),
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			scanMarkers(text, 1)
			_, total := scanImports(text, 1)
			if elapsed := time.Since(start); elapsed > 20*time.Second {
				t.Errorf("took %v for %d bytes (%d imports)", elapsed, len(text), total)
			}
		})
	}
	t.Run("exact totals past the cap", func(t *testing.T) {
		got := scanMarkers(strings.Repeat("!`a`\n", 100), 1)
		if got.Total != 100 || len(got.Markers) != maxOccurrences || got.Markers[maxOccurrences-1].Line != maxOccurrences {
			t.Errorf("total %d, kept %d", got.Total, len(got.Markers))
		}
		_, total := scanImports(strings.Repeat("@a.md\n", 1000), 1)
		if total != 1000 {
			t.Errorf("imports %d", total)
		}
	})
}

// unclosedRuns is backtick runs of strictly different lengths with text between them, none closed.
func unclosedRuns(n int) string {
	var b strings.Builder
	for i := 1; i <= n; i++ {
		b.WriteString(strings.Repeat("`", i))
		b.WriteString(" x ")
	}
	return b.String()
}
