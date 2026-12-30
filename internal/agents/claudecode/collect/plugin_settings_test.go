package collect

import (
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

func pluginKeys(t *testing.T, scope, doc string) claudecode.PluginSettings {
	t.Helper()
	out := decodeSettings([]byte(doc), "id", scope, decodeOptions{})
	if out.settings.State != facts.StatePresent {
		t.Fatalf("document state %s (%s)", out.settings.State, out.settings.Reason)
	}
	return out.settings.Plugins
}

func TestFR3B03SettingsReduction(t *testing.T) {
	const doc = `{
		"enabledPlugins": {"a@m": true, "b@m": false, "c@m": "yes", "d-` + canarySHA + `@m": true},
		"extraKnownMarketplaces": {"extra": {"source": {"source": "github", "repo": "o/r", "sha": "` + canarySHA + `"}, "autoUpdate": true}},
		"additionalMarketplaces": {"alias": {"source": {"source": "git", "url": "https://user:secret@example.test/x/y.git"}}},
		"strictKnownMarketplaces": [{"source": "github", "repo": "o/r"}],
		"blockedMarketplaces": [],
		"syncClaudeAiPlugins": false,
		"disableSideloadFlags": true,
		"disableCommandPluginSources": true,
		"strictPluginOnlyCustomization": ["hooks", "mcp"]
	}`
	user := pluginKeys(t, facts.ScopeUser, doc)
	if user.EnabledState != facts.StatePresent || len(user.Enabled) != 4 {
		t.Fatalf("enabled %+v", user.Enabled)
	}
	want := []struct {
		id    string
		state facts.State
		on    bool
	}{{"a@m", facts.StatePresent, true}, {"b@m", facts.StatePresent, false}, {"c@m", facts.StateUnknown, false}, {"d-<identity>@m", facts.StatePresent, true}}
	for i, w := range want {
		if got := user.Enabled[i]; got.ID != w.id || got.Value.State != w.state || got.Value.Bool != w.on || got.Position != i {
			t.Errorf("entry %d: %+v, want %+v", i, got, w)
		}
	}
	if len(user.Marketplaces) != 1 || user.Marketplaces[0].Name != "extra" || user.Marketplaces[0].Repo != "o/r" || !user.Marketplaces[0].AutoUpdate.Bool {
		t.Errorf("the canonical key wins over its alias: %+v", user.Marketplaces)
	}
	if strings.Contains(everything(t, user), canarySHA) {
		t.Error("a sha reached the reduced settings")
	}
	for name, v := range map[string]claudecode.Value{"strict": user.StrictKnown, "blocked": user.Blocked, "sync": user.SyncClaudeAI, "sideload": user.DisableSideload, "command": user.DisableCommandSources, "customisation": user.StrictCustomisation} {
		if v.State != facts.StateNotFound {
			t.Errorf("%s is a managed-only key and must be ignored in user settings: %+v", name, v)
		}
	}

	managed := pluginKeys(t, facts.ScopeManaged, doc)
	if managed.StrictKnown.State != facts.StatePresent || managed.Blocked.State != facts.StatePresent || managed.DisableSideload.State != facts.StatePresent {
		t.Errorf("managed policy keys: %+v", managed)
	}
	if managed.SyncClaudeAI.State != facts.StatePresent || managed.SyncClaudeAI.Bool || !managed.DisableCommandSources.Bool {
		t.Errorf("managed flags: %+v", managed)
	}
	if managed.StrictCustomisation.State != facts.StatePresent || !managed.StrictCustomisation.Bool || len(managed.StrictKinds.Items) != 2 {
		t.Errorf("customisation: %+v %+v", managed.StrictCustomisation, managed.StrictKinds)
	}
}

func TestFR3B03SettingsAliasAndMalformed(t *testing.T) {
	alias := pluginKeys(t, facts.ScopeProject, `{"additionalMarketplaces": {"only": {"source": {"source": "directory", "path": "/private/path"}}}}`)
	if len(alias.Marketplaces) != 1 || alias.Marketplaces[0].Name != "only" || alias.Marketplaces[0].Repo != "" || strings.Contains(everything(t, alias), "/private") {
		t.Errorf("alias or path handling: %+v", alias.Marketplaces)
	}
	bad := pluginKeys(t, facts.ScopeManaged, `{"enabledPlugins": [], "extraKnownMarketplaces": 3, "strictKnownMarketplaces": "all", "syncClaudeAiPlugins": "no", "strictPluginOnlyCustomization": {"a": 1}}`)
	if bad.EnabledState != facts.StateUnknown || bad.MarketplacesState != facts.StateUnknown {
		t.Errorf("wrong-typed objects are unknown: %+v", bad)
	}
	for name, v := range map[string]claudecode.Value{"strict": bad.StrictKnown, "sync": bad.SyncClaudeAI, "customisation": bad.StrictCustomisation} {
		if v.State != facts.StateUnknown {
			t.Errorf("%s: %+v, want unknown", name, v)
		}
	}
	none := pluginKeys(t, facts.ScopeManaged, `{"enabledPlugins": null}`)
	if none.EnabledState != facts.StateNotFound || none.StrictKnown.State != facts.StateNotFound {
		t.Errorf("a null or absent key is not set: %+v", none)
	}
}
