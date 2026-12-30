package report

import (
	"strings"

	"github.com/volodymyrdovhan/abri/rules"
)

// guideBase is where the online guide of each check lives. Abri never requests it: the reports only
// print the address, and it is opened if the reader chooses to.
const guideBase = "https://abriscan.com/checks/"

// guides maps the ID of every shipped rule to the address of its guide.
var guides = shippedGuides()

func shippedGuides() map[string]string {
	out := map[string]string{}
	for _, id := range rules.IDs() {
		out[id] = guideBase + strings.ToLower(id) + "/"
	}
	return out
}

// guideURL is the guide of a shipped rule, or empty for any other ID. A scan or a saved snapshot
// only selects one of the fixed addresses: nothing from it goes into one.
func guideURL(ruleID string) string { return guides[ruleID] }
