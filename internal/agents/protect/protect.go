// Package protect says, from a path alone, which files hold credentials and are never opened. Every
// agent uses it. It does no I/O.
package protect

import (
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Anchors of the sensitive-location list.
const (
	Home    = "home"
	Project = "project"
)

// Matcher returns a predicate for resolved absolute paths that must never be opened: the
// credential files and the directories that hold them below the user's home, environment files,
// private keys, the well-known credential file names, history and transcript files, and anything
// inside a folder named for a key store, wherever they sit, and backup copies of all of these, files
// and folders. userHomes are the spellings of the user's home: as the system names it and, when that
// is a link, link-free. Names compare as Fold makes them.
func Matcher(specs []facts.SensitiveLocation, userHomes ...string) func(string) bool {
	var files []string
	names := map[string]bool{}
	for _, spec := range specs {
		switch {
		case spec.Anchor == Home && spec.Kind != "dir":
			for _, home := range userHomes {
				if home != "" {
					files = append(files, originalPath(filepath.Join(home, filepath.FromSlash(spec.Path))))
				}
			}
		case spec.Anchor == Project && !strings.Contains(spec.Path, "/"):
			names[Fold(spec.Path)] = true
		}
	}
	dirs := originalPaths(Dirs(specs, userHomes...))
	return func(abs string) bool {
		p := originalPath(abs)
		return under(p, dirs) || slices.Contains(files, p) || inKeyStore(p) || slices.ContainsFunc(Names(abs), func(base string) bool {
			return names[base] || credentialNames[base] || secretName(base)
		})
	}
}

// keyFiles are the starts of private key names, and secretSuffixes the endings of environment, key
// and encrypted secret files. A repository can name any file as an instruction file or link to it,
// so they are refused wherever they sit.
var (
	keyFiles       = []string{"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
	secretSuffixes = []string{".env", ".pem", ".key", ".p12", ".pfx", ".age", historySuffix}
)

func secretName(base string) bool {
	return strings.HasPrefix(base, ".env") || strings.Contains(base, ".env.") ||
		slices.ContainsFunc(keyFiles, func(k string) bool { return strings.HasPrefix(base, k) }) ||
		slices.ContainsFunc(secretSuffixes, func(s string) bool { return strings.HasSuffix(base, s) })
}

// historySuffix ends the prompt histories and session transcripts of Claude Code and Codex.
const historySuffix = ".jsonl"

// wide are the characters beyond ASCII that a volume which ignores letter case takes for ASCII
// letters, beside those strings.ToLower maps (checked for every code point on APFS, 2026-12-24).
var wide = strings.NewReplacer("\u017f", "s", "\u00df", "ss", "\u1e9e", "ss", "\ufb00", "ff", "\ufb01", "fi",
	"\ufb02", "fl", "\ufb03", "ffi", "\ufb04", "ffl", "\ufb05", "st", "\ufb06", "st")

// Fold gives names that a file system may not tell apart the same form, so that they can be compared
// with an ASCII name.
func Fold(name string) string { return strings.ToLower(wide.Replace(name)) }

func foldPath(p string) string { return Fold(filepath.Clean(p)) }

// archive is the ending of a packed file.
var archive = regexp.MustCompile(`\.(gz|tgz|bz2|xz|zst|zip|tar|7z)$`)

// copyEndings are what editors, the Finder, browsers, archivers and people add to the name of a file
// or folder they keep a copy of: "~", ".bak2", "_old", " copy 2", " (1)", ".20260102", ".tar.gz".
var copyEndings = []*regexp.Regexp{
	archive,
	regexp.MustCompile(`(\.~[0-9]+)?~$`),
	regexp.MustCompile(`[._ -]+(bak|bkp|backup|old|orig|original|save|saved|copy|tmp|temp|sw[nop])([._ -]*[0-9]+)*([._-][0-9a-f]+)?$`),
	regexp.MustCompile(`[._ -]+[0-9][0-9t:._-]*z?$`),
	regexp.MustCompile(` ?\([0-9]+\)$`),
}

// swapFile is the ending of an editor's swap file, which has a dot before the name as well.
var swapFile = regexp.MustCompile(`\.sw[nop]$`)

func withoutEnding(name string) string {
	for _, ending := range copyEndings {
		if at := ending.FindStringIndex(name); at != nil && at[0] > 0 {
			return name[:at[0]]
		}
	}
	return name
}

// Names are the folded last name of a path and, for a backup copy such as auth.json.bak, "auth
// copy.json" or .claude.json.backup.1700000000, each name found by taking off what a copy adds. The
// last is the shortest: the name of the original.
func Names(abs string) []string {
	base := Fold(filepath.Base(abs))
	names := withoutCopies(base)
	if swapFile.MatchString(base) {
		names = append(withoutCopies(strings.TrimPrefix(base, ".")), names...)
	}
	return names
}

func withoutCopies(name string) []string {
	names := []string{name}
	for {
		next := withoutEnding(name)
		if ext := filepath.Ext(name); next == name && ext != name {
			// The Finder and browsers mark a copy before the extension.
			next = withoutEnding(strings.TrimSuffix(name, ext)) + ext
		}
		if next == name {
			return names
		}
		names, name = append(names, next), next
	}
}

// originalPath is a folded path in which every folder and the file have the name of what they are a
// copy of, so that a file in .aws.bak compares as one in .aws.
func originalPath(p string) string {
	parts := strings.Split(filepath.Clean(p), string(filepath.Separator))
	for i, part := range parts {
		if part != "" {
			names := Names(part)
			parts[i] = names[len(names)-1]
		}
	}
	return strings.Join(parts, string(filepath.Separator))
}

func originalPaths(paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = originalPath(p)
	}
	return out
}

// credentialNames are credential and state files that hold secrets wherever they sit, including
// inside a Claude Code configuration home.
var credentialNames = map[string]bool{
	".credentials.json": true, ".claude.json": true, ".netrc": true, ".npmrc": true, ".pypirc": true, ".git-credentials": true,
}

// keyStoreFolders are folders whose contents are keys and credentials.
var keyStoreFolders = []string{".ssh", ".gnupg", ".aws", ".azure", ".kube"}

// inKeyStore reports whether a path made by originalPath is a key store folder, an archive of one or
// inside one.
func inKeyStore(p string) bool {
	return slices.ContainsFunc(strings.Split(p, string(filepath.Separator)), func(part string) bool { return slices.Contains(keyStoreFolders, part) })
}

// Dirs are the directories of the home-anchored credential locations: each location that is a
// directory, and the directory that holds each file. A path named on the command line that lies at
// or below one of them is not resolved through links.
func Dirs(specs []facts.SensitiveLocation, userHomes ...string) []string {
	var out []string
	for _, spec := range specs {
		if spec.Anchor != Home {
			continue
		}
		rel := spec.Path
		if spec.Kind == "file" {
			rel = path.Dir(rel)
		}
		for _, home := range userHomes {
			if home != "" && rel != "." {
				out = append(out, filepath.Join(home, filepath.FromSlash(rel)))
			}
		}
	}
	return out
}

// Under reports whether p is one of the directories or lies below one, comparing as Fold does.
func Under(p string, dirs []string) bool {
	folded := make([]string, len(dirs))
	for i, d := range dirs {
		folded[i] = foldPath(d)
	}
	return under(foldPath(p), folded)
}

func under(p string, dirs []string) bool {
	return slices.ContainsFunc(dirs, func(d string) bool { return p == d || strings.HasPrefix(p, d+string(filepath.Separator)) })
}

// The folders of the other agents' files in the user's home.
const (
	CodexDir       = ".codex"
	AntigravityDir = ".gemini"
)

// Homes are an agent's homes: its folder in each spelling of the user's home, and those named by
// absolute path.
func Homes(dir string, userHomes, named []string) []string {
	var out []string
	for _, home := range userHomes {
		if home != "" {
			out = append(out, filepath.Join(home, dir))
		}
	}
	for _, home := range named {
		if filepath.IsAbs(home) {
			out = append(out, filepath.Clean(home))
		}
	}
	return out
}

// codexSecrets is the folder of a Codex home that holds sign-in tokens and stored secrets, and
// codexFiles are the credential files of a home (research X25 of spec v0.1-8).
const codexSecrets = "secrets"

// codexPrivate are the folders of a Codex home that are never read: its secrets and its session
// transcripts.
var codexPrivate = []string{codexSecrets, "sessions", "archived_sessions"}

var codexFiles = []string{
	"auth.json", ".credentials.json",
	codexSecrets + "/gateway_oauth.json", codexSecrets + "/gateway_oauth.age", codexSecrets + "/codex_auth.age",
	codexSecrets + "/mcp_oauth.age", codexSecrets + "/local.age",
}

// CodexFiles are the credential files of Codex homes, as absolute paths.
func CodexFiles(homes []string) []string {
	var out []string
	for _, h := range homes {
		for _, name := range codexFiles {
			out = append(out, filepath.Join(h, filepath.FromSlash(name)))
		}
	}
	return out
}

// Codex returns a predicate for Codex's credential files: by name wherever they sit, backup copies
// included, and anything in the secrets or session folders of a known home.
func Codex(homes []string) func(string) bool {
	names := map[string]bool{}
	for _, f := range codexFiles {
		if base := path.Base(f); base != "local.age" {
			names[base] = true
		}
	}
	var dirs []string
	for _, h := range homes {
		for _, private := range codexPrivate {
			dirs = append(dirs, originalPath(filepath.Join(h, private)))
		}
	}
	return func(abs string) bool {
		return under(originalPath(abs), dirs) || slices.ContainsFunc(Names(abs), func(base string) bool { return names[base] })
	}
}

// antigravityCLI is the folder of the Antigravity CLI in a .gemini folder. It also holds
// conversations, transcripts, history and copies of the settings under names the documentation does
// not list, so only antigravityOpen is ever read there (research G34 and G35 of spec v0.1-9).
const antigravityCLI = "antigravity-cli"

var antigravityOpen = []string{"settings.json", "keybindings.json", "skills", "themes"}

// antigravityPrivate are the folders of a .gemini folder that belong to the other Antigravity
// products and to the Gemini CLI: tokens, conversations and history.
var antigravityPrivate = []string{"antigravity", "antigravity-ide", "tmp", "history"}

// AntigravityFiles are the sign-in files of .gemini folders whose names are documented, as absolute
// paths.
func AntigravityFiles(homes []string) []string {
	var out []string
	for _, h := range homes {
		out = append(out, filepath.Join(h, "antigravity", "mcp_oauth_tokens.json"), filepath.Join(h, "oauth_creds.json"), filepath.Join(h, "google_accounts.json"))
	}
	return out
}

// Antigravity returns a predicate for the private files of Antigravity: its sign-in files by name
// wherever they sit, backup copies included, and in a known .gemini folder or a copy of one whatever is
// not a documented settings or customisation file. A sign-in file whose name is not documented is taken by
// the words in it.
func Antigravity(homes []string) func(string) bool {
	names := map[string]bool{}
	for _, f := range AntigravityFiles([]string{"/"}) {
		names[filepath.Base(f)] = true
	}
	const separator = string(filepath.Separator)
	var roots, dirs []string
	for _, h := range homes {
		roots = append(roots, originalPath(h))
		for _, private := range antigravityPrivate {
			dirs = append(dirs, originalPath(filepath.Join(h, private)))
		}
	}
	return func(abs string) bool {
		original := originalPath(abs)
		if under(original, dirs) || slices.ContainsFunc(Names(abs), func(base string) bool { return names[base] }) {
			return true
		}
		parts := strings.Split(foldPath(abs), separator)
		return slices.ContainsFunc(roots, func(root string) bool {
			if original == root {
				// An archive of the folder holds what the folder holds.
				return archive.MatchString(parts[len(parts)-1])
			}
			// What is below the folder or a copy of it is decided by the names on disk, not by those of
			// the originals: a copy of the settings is not the settings.
			return strings.HasPrefix(original, root+separator) && antigravityHidden(parts[strings.Count(root, separator)+1:])
		})
	}
}

// antigravityHidden decides for a folded path below a .gemini folder, given as its parts.
func antigravityHidden(parts []string) bool {
	if names := Names(parts[0]); names[len(names)-1] == antigravityCLI && len(parts) > 1 && !slices.Contains(antigravityOpen, parts[1]) {
		return true
	}
	last := parts[len(parts)-1]
	return !strings.HasSuffix(last, ".md") && slices.ContainsFunc([]string{"oauth", "token", "credential"}, func(word string) bool { return strings.Contains(last, word) })
}
