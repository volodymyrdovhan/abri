package report

import (
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Written is one report file that was written. Path is the display path of the file.
type Written struct {
	// Kind is "JSON" or "HTML".
	Kind string
	Path string
}

// WrittenLines is the "Reports written" section: one line per file actually written, then the two
// statements every file report carries. It is empty when nothing was written. The paths are
// escaped here, so a caller passes display paths as they are.
func WrittenLines(written []Written, notices facts.Notices) []string {
	if len(written) == 0 {
		return nil
	}
	lines := []string{"", "Reports written"}
	for _, w := range written {
		lines = append(lines, "  "+w.Kind+" report: "+Escape(w.Path))
	}
	lines = append(lines,
		"  Configuration assessment: "+noticeOr(notices.Assessment, facts.NoticeAssessment),
		"  Sensitive: "+noticeOr(notices.Sensitive, facts.NoticeSensitive),
	)
	return lines
}
