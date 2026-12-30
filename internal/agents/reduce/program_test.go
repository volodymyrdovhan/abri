package reduce

import "testing"

// TestProgram: at most the base name of a program is kept.
func TestProgram(t *testing.T) {
	for path, want := range map[string]string{
		"": "", "npx": "npx", "npx -y pkg": "npx", "/usr/local/bin/npx": "npx",
		"/Applications/Some App.app/bin/notifier":             "notifier",
		"/Applications/Some App.app/bin/node /Users/a/CANARY": UnknownProgram,
		"/Users/a/CANARY dir/server":                          UnknownProgram,
		"node /private/CANARY.js":                             UnknownProgram,
		"https://u:CANARY@example.com/CANARY":                 UnknownProgram,
		"/":                                                   UnknownProgram,
	} {
		if got := Program(path, nil); got != want || !IsProgramName(got) {
			t.Errorf("Program(%q) = %q, want %q", path, got, want)
		}
	}
	for command, want := range map[string]string{
		"x --token CANARY": "x", `"/Users/a/CANARY/run" --x`: "run", "~/bin/run.sh": "run.sh",
		"FILE=CANARY.txt run": UnknownProgram, `"/Users/a/CANARY dir/run"`: UnknownProgram,
		`/Users/a/CANARY\ dir/run`: UnknownProgram, "$(cat /private/CANARY)": UnknownProgram, "run;cat": UnknownProgram,
	} {
		if got := ShellProgram(command, nil); got != want {
			t.Errorf("ShellProgram(%q) = %q, want %q", command, got, want)
		}
	}
}
