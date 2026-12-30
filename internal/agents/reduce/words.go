package reduce

import (
	"regexp"
	"strings"
)

// Reduced stands for a word of a command rule that may be a secret or a script, and is not kept.
const Reduced = "<reduced>"

var (
	// plainWord is a program, subcommand, flag or path without the shape of a token.
	plainWord       = regexp.MustCompile(`^-{0,2}[A-Za-z~./_][A-Za-z~./_-]{0,39}[0-9]{0,3}$`)
	anchoredPath    = regexp.MustCompile(`^(\.{0,2}/|~/|\.{1,2}$)`)
	scriptFile      = regexp.MustCompile(`\.(sh|py|js|ts|rb|go)$`)
	credentialWords = regexp.MustCompile(`(?i)(token|key|secret|password|passwd|auth|header|credential|cookie|^-u$|^-H$|^-p$)`)
)

// commonWords are the programs and subcommands kept after the first word of a prefix. A secret made
// only of letters looks like any other word, so what is not listed here is dropped.
var commonWords = wordSet(`
	add api apply apt auth branch brew build bun bundle cargo cat check checkout cherry-pick ci clean
	clone commit compose config cp create curl delete deploy describe dev diff docker down echo exec
	fetch find fmt format generate get gh git go grep helm image info init inspect install issue
	kubectl lint list log login logout logs ls main make master merge mod module mv node npm npx
	origin pip pip3 plan pnpm poetry pr publish pull push pytest python python3 rebase release remote
	remove repo reset restart restore rev-parse rm run rustc script secret serve set show ssh start
	stash status stop sudo switch sync tag terraform test tidy tool uninstall up update upgrade uv
	uvx version vet view wget workflow yarn`)

func wordSet(list string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(list) {
		out[w] = true
	}
	return out
}

// readable says whether a plain word is kept: the program, a flag, a word of up to two characters,
// a common word, a path from a root, home or the current folder, or a script file.
func readable(position int, w string) bool {
	return position == 0 || len(w) <= 2 || commonWords[w] || strings.HasPrefix(w, "-") ||
		anchoredPath.MatchString(w) || scriptFile.MatchString(w)
}

// Words keeps only the words of a command prefix that are unlikely to carry a secret: what
// follows a credential flag, anything that does not look like a plain word and a plain word that
// readable does not know are dropped (ADR 0002).
func Words(words []string) []string {
	out := make([]string, len(words))
	after := false
	for i, w := range words {
		out[i] = w
		if after || !plainWord.MatchString(w) || !readable(i, w) {
			out[i] = Reduced
		}
		after = strings.HasPrefix(w, "-") && credentialWords.MatchString(w)
	}
	return out
}
