package reduce

import (
	"regexp"
	"slices"
	"strings"
)

var (
	npmName      = regexp.MustCompile(`^(@[a-z0-9._-]+/)?[a-z0-9._-]+$`)
	exactVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
	pepVersion   = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)
	digest       = regexp.MustCompile(`^[^@\s]+@sha256:[0-9a-fA-F]{64}$`)
	npmRange     = regexp.MustCompile(`^(\^|~|>=|<=|>|<)?(0|[1-9][0-9]*|[xX*])(\.(0|[1-9][0-9]*|[xX*])){0,2}$`)
	npmTag       = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]*$`)
	// pythonRelease is what may follow "@" in a uvx or pipx target besides "latest".
	pythonRelease = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+)*((a|b|rc|\.post|\.dev)[0-9]*)*(\+[A-Za-z0-9.]+)?$`)

	npmReference    = regexp.MustCompile(`^(@[A-Za-z0-9_][A-Za-z0-9._-]*/)?[A-Za-z0-9_][A-Za-z0-9._-]*(@[A-Za-z0-9.*^~<>=+-]*)?$`)
	pythonReference = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*(\[[A-Za-z0-9._-]+(,[A-Za-z0-9._-]+)*\])?((@|==|>=|<=|~=|!=|<|>)[A-Za-z0-9.*+,<>=~!-]*)?$`)
	goReference     = regexp.MustCompile(`^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+(/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)+(@[A-Za-z0-9.+-]*)?$`)
	imageReference  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*(:[0-9]+)?(/[a-z0-9][a-z0-9._-]*)*(:[A-Za-z0-9_][A-Za-z0-9._-]*)?(@sha256:[0-9a-fA-F]{64})?$`)
)

// PackageResult says what a command line selects when it starts a package or image runner.
type PackageResult struct {
	Recognised            bool
	Result, Launcher, Pkg string
}

// HookPackageRunner recognises only a simple shell command. Compound or
// quoted shell syntax can hide another launcher and stays unknown.
func HookPackageRunner(command string, args, supported []string) PackageResult {
	words := strings.Fields(command)
	if len(words) == 0 {
		return PackageResult{}
	}
	r := PackageRunner(words[0], append(words[1:], args...), supported)
	if strings.ContainsAny(command, ";&|`$\n\r<>\\\"'") {
		if r.Recognised {
			r.Result, r.Pkg = "unknown", "unknown"
			return r
		}
		for _, word := range words {
			if slices.Contains(supported, word) {
				return PackageResult{true, "unknown", word, "unknown"}
			}
		}
	}
	return r
}

// PackageRunner recognises only verified simple forms. Unknown options,
// expansions and non-registry references never count as fixed.
func PackageRunner(command string, args, supported []string) PackageResult {
	base := command
	if i := strings.LastIndexByte(base, '/'); i >= 0 {
		base = base[i+1:]
	}
	if !slices.Contains(supported, base) {
		if strings.Contains(command, "${") || strings.Contains(command, "<unknown>") {
			return PackageResult{true, "unknown", "unknown", "unknown"}
		}
		return PackageResult{}
	}
	r := PackageResult{true, "unknown", base, "unknown"}
	if strings.ContainsAny(command, "'\"`$;") {
		return r
	}
	switch base {
	case "pnpm", "yarn":
		if len(args) == 0 || args[0] != "dlx" {
			return PackageResult{}
		}
		r.Launcher += " dlx"
		args = args[1:]
	case "pipx", "go", "docker":
		if len(args) == 0 || args[0] != "run" {
			return PackageResult{}
		}
		r.Launcher += " run"
		args = args[1:]
	}
	if len(args) == 0 {
		return r
	}
	switch base {
	case "npx", "bunx", "pnpm", "yarn":
		for len(args) > 0 && (args[0] == "-y" || args[0] == "--yes" || args[0] == "--") {
			args = args[1:]
		}
		if len(args) == 0 || strings.HasPrefix(args[0], "-") {
			return r
		}
		r.Pkg = args[0]
		r.Result = npmPin(args[0])
	case "docker":
		for len(args) > 0 && (args[0] == "--rm" || args[0] == "-i" || args[0] == "-t") {
			args = args[1:]
		}
		if len(args) == 0 || strings.HasPrefix(args[0], "-") {
			return r
		}
		r.Pkg = args[0]
		switch {
		case digest.MatchString(args[0]):
			r.Result = "no"
		case strings.ContainsAny(args[0], "@$< >") || strings.Contains(args[0], "://"):
			r.Result = "unknown"
		default:
			r.Result = "yes"
		}
	case "uvx", "pipx":
		if args[0] == "--from" || args[0] == "--spec" {
			if len(args) < 2 || base == "uvx" && args[0] != "--from" || base == "pipx" && args[0] != "--spec" {
				return r
			}
			r.Pkg = args[1]
			r.Result = pythonPin(args[1])
			break
		}
		if strings.HasPrefix(args[0], "-") {
			return r
		}
		r.Pkg = args[0]
		if base == "uvx" && strings.Contains(args[0], "@") {
			name, version, _ := strings.Cut(args[0], "@")
			if name == "" {
				r.Pkg = "unknown"
				return r
			}
			if version == "latest" {
				r.Result = "yes"
			} else if pepVersion.MatchString(version) {
				r.Result = "no"
			}
		} else {
			r.Result = pythonPin(args[0])
		}
	case "go":
		if strings.HasPrefix(args[0], "-") {
			return r
		}
		r.Pkg = args[0]
		_, version, ok := strings.Cut(args[0], "@")
		switch {
		case !ok:
			r.Result = "unknown"
		case version == "latest":
			r.Result = "yes"
		case strings.HasPrefix(version, "v") && validSemver(version[1:]):
			r.Result = "no"
		case strings.HasPrefix(version, "v"):
			r.Result = "unknown"
		case npmName.MatchString(version):
			r.Result = "yes"
		}
	}
	if strings.ContainsAny(r.Pkg, "$\"'`") || strings.Contains(r.Pkg, "<literal>") || strings.Contains(r.Pkg, "<unknown>") || strings.Contains(r.Pkg, "://") || r.Pkg != "" && !Reference(base, r.Pkg) {
		r.Pkg, r.Result = "unknown", "unknown"
	}
	return r
}

// Suffixes of a target that names a file of this computer. Which of them count depends on the
// launcher: a package may be called example.js, but pipx runs any local file it is given.
var (
	archives = []string{".zip", ".whl", ".gz", ".bz2", ".xz", ".tgz", ".tar"}
	// dataFiles are endings that no package is published under.
	dataFiles = []string{
		".py", ".pyw", ".pyc", ".pyz", ".ipynb", ".egg", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd",
		".txt", ".md", ".json", ".toml", ".ini", ".cfg", ".env", ".log", ".csv", ".xml", ".html", ".pem", ".key", ".crt",
		".db", ".sqlite", ".lock", ".jar", ".exe", ".bin",
	}
	// scripts are endings that are never a Python package.
	scripts = []string{".js", ".mjs", ".cjs", ".ts", ".rb", ".go", ".yml"}
)

func endsIn(name string, suffixes []string) bool {
	lower := strings.ToLower(name)
	return slices.ContainsFunc(suffixes, func(s string) bool { return strings.HasSuffix(lower, s) })
}

// Reference says whether a runner's target has the form of a registry, module or image reference
// of its launcher, such as "npx" or "pipx run". Anything else, such as a path or a file on this
// computer or an argument that holds other text, is private, so it is not kept and no version of
// it is told.
func Reference(launcher, target string) bool {
	program, _, _ := strings.Cut(launcher, " ")
	// A withheld digest or commit still stands where one was.
	target = strings.ReplaceAll(target, IdentityPlaceholder, strings.Repeat("0", 64))
	switch program {
	case "docker":
		return imageReference.MatchString(target)
	case "go":
		name, _, _ := strings.Cut(target, "@")
		return goReference.MatchString(target) && !endsIn(name, archives) && !endsIn(name, []string{".go"})
	case "uvx", "pipx":
		name, version := target, ""
		if i := strings.IndexAny(target, "@=<>~!"); i >= 0 {
			name, version = target[:i], target[i:]
		}
		name, _, _ = strings.Cut(name, "[")
		switch {
		case !pythonReference.MatchString(target), endsIn(name, archives), endsIn(name, []string{".py", ".pyw"}):
			return false
		case endsIn(version, archives), endsIn(version, dataFiles), endsIn(version, scripts):
			return false
		case strings.HasPrefix(version, "@"):
			// Anything but a version may be the rest of a local file's name.
			return version == "@latest" || pythonRelease.MatchString(version[1:])
		case version != "":
			return true
		case program == "pipx":
			// pipx runs a local file of any name, so a bare name with a dot may be one.
			return !strings.Contains(name, ".")
		}
		return !endsIn(name, dataFiles) && !endsIn(name, scripts)
	}
	if !npmReference.MatchString(target) {
		return false
	}
	// An npm scope also starts with "@", so the version follows the last one that is not first.
	if i := strings.LastIndexByte(target, '@'); i > 0 {
		version := target[i+1:]
		return !endsIn(version, archives) && !endsIn(version, dataFiles)
	}
	// npm reads a bare tarball name as a file, but a scoped name always as a package.
	return strings.HasPrefix(target, "@") || !endsIn(target, archives) && !endsIn(target, dataFiles)
}

// Ecosystem says which registry a launcher's references name. Equal names of two ecosystems are
// different packages.
func Ecosystem(launcher string) string {
	program, _, _ := strings.Cut(launcher, " ")
	switch program {
	case "uvx", "pipx":
		return "python"
	case "go", "docker":
		return program
	}
	return "npm"
}

func npmPin(spec string) string {
	if strings.ContainsAny(spec, " /:$") && !strings.HasPrefix(spec, "@") {
		return "unknown"
	}
	name, version := spec, ""
	if i := strings.LastIndexByte(spec, '@'); i > 0 {
		name, version = spec[:i], spec[i+1:]
	}
	if !npmName.MatchString(name) {
		return "unknown"
	}
	if version == "" || version == "latest" {
		return "yes"
	}
	if validSemver(version) {
		return "no"
	}
	if npmRange.MatchString(version) || npmTag.MatchString(version) {
		return "yes"
	}
	return "unknown"
}

func validSemver(version string) bool {
	if !exactVersion.MatchString(version) {
		return false
	}
	withoutBuild, _, _ := strings.Cut(version, "+")
	_, prerelease, found := strings.Cut(withoutBuild, "-")
	if !found {
		return true
	}
	for _, part := range strings.Split(prerelease, ".") {
		if len(part) < 2 || part[0] != '0' {
			continue
		}
		numeric := true
		for _, r := range part {
			if r < '0' || r > '9' {
				numeric = false
				break
			}
		}
		if numeric {
			return false
		}
	}
	return true
}

func pythonPin(spec string) string {
	if name, version, ok := strings.Cut(spec, "=="); ok {
		if !npmName.MatchString(name) {
			return "unknown"
		}
		if strings.HasSuffix(version, ".*") && pepVersion.MatchString(strings.TrimSuffix(version, ".*")) {
			return "yes"
		}
		if pepVersion.MatchString(version) {
			return "no"
		}
		return "unknown"
	}
	if npmName.MatchString(spec) {
		return "yes"
	}
	if i := strings.IndexAny(spec, "<>~"); i > 0 && npmName.MatchString(spec[:i]) {
		for _, part := range strings.Split(spec[i:], ",") {
			version := ""
			for _, op := range []string{">=", "<=", "~=", ">", "<"} {
				if strings.HasPrefix(part, op) {
					version = strings.TrimPrefix(part, op)
					break
				}
			}
			if !pepVersion.MatchString(version) {
				return "unknown"
			}
		}
		return "yes"
	}
	return "unknown"
}
