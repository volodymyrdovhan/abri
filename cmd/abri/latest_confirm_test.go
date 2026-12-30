package main

import (
	"io"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/latest"
)

func TestFR003OnlyPlainYesConfirms(t *testing.T) {
	selection := latest.Selection{Send: []latest.Package{{Registry: "npm", Name: "a"}}}
	for answer, want := range map[string]bool{"y": true, "Y": true, "yes": true, "YES": true, "ye\u017f": false, "n": false, "": false, "yess": false} {
		if got := confirmSend(io.Discard, strings.NewReader(answer+"\n"), selection); got != want {
			t.Errorf("answer %q confirmed = %v, want %v", answer, got, want)
		}
	}
}
