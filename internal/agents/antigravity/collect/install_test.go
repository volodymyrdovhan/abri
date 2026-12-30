package collect

import (
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// The files of a fresh agy install hold no rule, and anything beside the forms seen there may hold one.
// Every value here is invented.
func TestInstallFiles(t *testing.T) {
	const (
		config  = shared + "config.json"
		project = shared + "projects/a.json"
		asks    = "none"
		open    = "unknown"
	)
	user := func(extra string) string {
		return `{"plugins": {"p": {"installedFrom": {"id": "a", "marketplace": "b", "version": "1"}}}, "userSettings": {"conversationWidth": "a", "permissionGrantsV2Migrated": true, "remoteControlHostname": "b", "sandboxEnabledAtV2Migration": false` + extra + `}}`
	}
	listed := func(folders, extra string) string {
		return `{"id": "a", "name": "b", "projectResources": {"resources": [` + folders + `]}, "permissionGrants": {"v2Migrated": true}, "settings": {}, "isWorkspaceOnly": false` + extra + `}`
	}
	folder := func(p string) string { return `{"folderUri": "file://{root}/` + p + `"}` }
	for name, tt := range map[string]struct {
		file, content, want string
	}{
		"user settings":                 {config, user(""), asks},
		"an unknown user setting":       {config, user(`, "other": true`), open},
		"an empty unknown key beside":   {config, `{"userSettings": {"permissionGrantsV2Migrated": true}, "unknownKey": {}}`, open},
		"a null unknown key beside":     {config, `{"userSettings": {"permissionGrantsV2Migrated": true}, "unknownKey": null}`, open},
		"a grant in the user settings":  {config, user(`, "permissionGrants": {"allow": ["command(git)"]}`), open},
		"a rule as a value":             {config, `{"userSettings": {"remoteControlHostname": "command(git)"}}`, open},
		"grants not moved":              {config, `{"userSettings": {"permissionGrantsV2Migrated": false}}`, open},
		"user settings of another type": {config, `{"userSettings": ["a"]}`, open},
		"a setting of another type":     {config, `{"userSettings": {"conversationWidth": {"a": "b"}}}`, open},
		"a project":                     {project, listed(folder("user/work"), ""), asks},
		"a project without folders":     {project, `{"id": "a", "name": "b", "projectResources": {}}`, asks},
		"a project elsewhere":           {project, listed(folder("user/a"), ""), asks},
		"two folders":                   {project, listed(folder("user/a")+","+folder("user/b"), ""), open},
		"the user's home":               {project, listed(folder("user"), ""), open},
		"the home in another case":      {project, listed(folder("USER"), ""), open},
		"the whole disk":                {project, listed(`{"folderUri": "file:///"}`, ""), open},
		"a credential folder":           {project, listed(folder("user/.ssh"), ""), open},
		"a folder beyond ASCII":         {project, listed(folder("user/cafe%CC%81"), ""), open},
		"a resource without a folder":   {project, listed(`{}`, ""), open},
		"no flag in the user settings":  {config, `{"userSettings": {"conversationWidth": "a"}}`, open},
		"no flag in the project grants": {project, `{"permissionGrants": {}}`, open},
		"a repeated grant key":          {project, `{"permissionGrants": {"allow": ["command(git)"]}, "permissionGrants": {"v2Migrated": true}}`, open},
		"a repeated user setting":       {config, `{"userSettings": {"other": 1}, "userSettings": {"permissionGrantsV2Migrated": true}}`, open},
		"empty user settings":           {config, `{"userSettings": {}}`, open},
		"null user settings":            {config, `{"userSettings": null}`, open},
		"a grant overwritten by none":   {config, `{"userSettings": {"permissionGrants": {"allow": ["command(git)"]}}, "userSettings": {}}`, open},
		"a name that is not JSON":       {project + ".bak", `{}`, open},
		"a folder not told":             {project, listed(`{"folderUri": "other://a"}`, ""), open},
		"a grant":                       {project, `{"permissionGrants": {"v2Migrated": true, "allow": ["command(git)"]}}`, open},
		"grants of a project not moved": {project, `{"permissionGrants": {"v2Migrated": false}}`, open},
		"a setting of a project":        {project, `{"settings": {"a": true}}`, open},
		"an unknown project key":        {project, listed(folder("user/work"), `, "other": ""`), open},
		"a rule as a name":              {project, `{"name": "command(git)"}`, open},
		"an empty unknown project key":  {project, `{"id": "a", "unknownKey": {}}`, open},
		"a damaged project":             {project, `{`, open},
		"an empty project file":         {project, ``, open},
	} {
		t.Run(name, func(t *testing.T) {
			s := run(t, files{settingsPath: `{"agentMode": ""}`, git: "", tt.file: tt.content}, work)
			if got := s.value(facts.KindCapabilityShell, "shell", "unprompted"); got != tt.want {
				t.Errorf("shell %q, want %q", got, tt.want)
			}
		})
	}
}

func TestOneProjectFileAmongSeveral(t *testing.T) {
	s := run(t, files{
		settingsPath: `{"agentMode": ""}`, shared + "projects/a.json": `{}`,
		shared + "projects/b.json": `{"permissionGrants": {"allow": ["command(git)"]}}`,
	}, setup{})
	if got := s.source(t, "config/projects").State; got != facts.StateUnknown {
		t.Errorf("state %q", got)
	}
}

func TestEmptyServerFile(t *testing.T) {
	s := run(t, files{shared + "mcp_config.json": ""}, setup{})
	if got := s.source(t, "mcp_config.json"); got.State != facts.StatePresent {
		t.Errorf("empty file: %v %v", got.State, got.Reason)
	}
	s = run(t, files{shared + "mcp_config.json": " {"}, setup{})
	if got := s.source(t, "mcp_config.json"); got.Reason != facts.ReasonMalformed {
		t.Errorf("damaged file: %v %v", got.State, got.Reason)
	}
}

// A link among the project files is not followed, to a copy set aside least of all.
func TestProjectFileLink(t *testing.T) {
	s := run(t, files{settingsPath: `{"agentMode": ""}`, shared + "projects/settings.json.corrupted.1": `{}`},
		setup{links: map[string]string{shared + "projects/a.json": "settings.json.corrupted.1"}})
	s.clean(t, ".corrupted.1", "a.json")
	if got := s.value(facts.KindCapabilityShell, "shell", "unprompted"); got != "unknown" {
		t.Errorf("shell %q", got)
	}
}

// A spelling that the file system may take as the same name counts as it.
func TestProjectNameSpelling(t *testing.T) {
	s := run(t, files{
		settingsPath: `{"agentMode": ""}`, "user/\u017frc/sub/.git/HEAD": "",
		shared + "projects/a.json": `{"projectResources": {"resources": [{"folderUri": "file://{root}/user/src"}]}}`,
	}, setup{projects: []string{"user/\u017frc/sub"}})
	if got := s.value(facts.KindCapabilityShell, "shell", "unprompted"); got != "unknown" {
		t.Errorf("shell %q", got)
	}
}

// An entry that leads nowhere does not hide the files after it, and only a home is assessed here.
func TestProjectFileEntries(t *testing.T) {
	grant := `{"permissionGrants": {"allow": ["command(git)"]}}`
	s := run(t, files{settingsPath: `{"agentMode": ""}`, shared + "projects/b.json": grant},
		setup{links: map[string]string{shared + "projects/a.json": "missing.json"}})
	if got := s.value(facts.KindCapabilityShell, "shell", "unprompted"); got != "unknown" {
		t.Errorf("behind a dangling link: shell %q", got)
	}
	s = run(t, files{settingsPath: `{"agentMode": ""}`, shared + "projects/settings.json.corrupted.1": grant}, setup{})
	s.clean(t, ".corrupted.1")
	s = run(t, files{settingsPath: `{"agentMode": ""}`, shared + "projects/a.json": `{"projectResources": {"resources": [{"folderUri": "file://{root}/user"}]}}`}, setup{})
	if got := s.value(facts.KindCapabilityShell, "shell", "unprompted"); got != "unknown" {
		t.Errorf("a home with no project named: shell %q", got)
	}
}
