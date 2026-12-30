package collect

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// decodePluginSettings reduces the plugin keys of one settings document (spec FR-3B03). Plugin ids
// and marketplace names pass the hash-shaped reduction; entry values are tri-states or reduced
// marketplace records, never raw. A key of the wrong type is unknown and the rest still counts.
// The documented aliases take effect only where the canonical key is absent (spec policy table).
func decodePluginSettings(d *decoder, top map[string]json.RawMessage, source string, managed bool, credentialNames []string) claudecode.PluginSettings {
	out := claudecode.PluginSettings{}
	out.Enabled, out.EnabledState = decodeEnabledPlugins(d.note("enabledPlugins", top["enabledPlugins"]))
	out.Marketplaces, out.MarketplacesState = decodeExtraMarketplaces(d, top, source)
	configs := d.note("pluginConfigs", top["pluginConfigs"])
	out.Configs, out.ConfigsState = decodePluginConfigs(configs, credentialNames)
	out.InstructionFiles = decodeInstructionFiles(configs)
	absent := claudecode.Value{State: facts.StateNotFound}
	out.StrictKnown, out.Blocked, out.SyncClaudeAI, out.DisableSideload, out.DisableCommandSources = absent, absent, absent, absent, absent
	out.StrictCustomisation = absent
	if !managed {
		return out
	}
	out.StrictKnown = presenceOf(d, top, "strictKnownMarketplaces", "allowedMarketplaces", claudecode.KindArray)
	out.Blocked = presenceOf(d, top, "blockedMarketplaces", "", claudecode.KindArray)
	out.SyncClaudeAI = boolValue(d.note("syncClaudeAiPlugins", top["syncClaudeAiPlugins"]), facts.StatePresent)
	out.DisableSideload = presenceOf(d, top, "disableSideloadFlags", "", "")
	out.DisableCommandSources = boolValue(d.note("disableCommandPluginSources", top["disableCommandPluginSources"]), facts.StatePresent)
	out.StrictCustomisation, out.StrictKinds = decodeStrictCustomisation(d.note("strictPluginOnlyCustomization", top["strictPluginOnlyCustomization"]))
	return out
}

// presenceOf records that a policy key is set, without its entries. want is the JSON kind the key
// must have; an empty want accepts any.
func presenceOf(d *decoder, top map[string]json.RawMessage, key, alias string, want claudecode.Kind) claudecode.Value {
	raw := d.note(key, top[key])
	if raw == nil && alias != "" {
		raw = d.note(alias, top[alias])
	}
	switch {
	case raw == nil:
		return claudecode.Value{State: facts.StateNotFound}
	case want != "" && kindOf(raw) != want:
		return claudecode.Value{State: facts.StateUnknown}
	default:
		return claudecode.Value{State: facts.StatePresent}
	}
}

// decodeEnabledPlugins reads enabledPlugins in source order, with duplicate keys kept in place.
func decodeEnabledPlugins(raw json.RawMessage) ([]claudecode.PluginSwitch, facts.State) {
	if raw == nil {
		return nil, facts.StateNotFound
	}
	var out []claudecode.PluginSwitch
	err := eachPluginField(raw, func(position int, name string, value json.RawMessage) error {
		id := protectPluginIdentity(name)
		out = append(out, claudecode.PluginSwitch{
			ID: id, Key: fmt.Sprintf("enabledPlugins.%s #%d", id, position), Position: position,
			Value: boolValue(nullAsAbsent(value), facts.StatePresent),
		})
		return nil
	})
	if err != nil {
		return nil, facts.StateUnknown
	}
	return out, facts.StatePresent
}

// decodeExtraMarketplaces reads extraKnownMarketplaces, or its alias additionalMarketplaces when
// the canonical key is absent.
func decodeExtraMarketplaces(d *decoder, top map[string]json.RawMessage, source string) ([]claudecode.MarketplaceRecord, facts.State) {
	key := "extraKnownMarketplaces"
	raw := d.note(key, top[key])
	if raw == nil {
		key = "additionalMarketplaces"
		raw = d.note(key, top[key])
	}
	if raw == nil {
		return nil, facts.StateNotFound
	}
	var out []claudecode.MarketplaceRecord
	err := eachPluginField(raw, func(position int, name string, value json.RawMessage) error {
		rec := reduceMarketplace(position, name, value, source, nil)
		rec.Key = fmt.Sprintf("%s.%s", key, rec.Name)
		out = append(out, rec)
		return nil
	})
	if err != nil {
		return nil, facts.StateUnknown
	}
	return out, facts.StatePresent
}

// decodeStrictCustomisation reads strictPluginOnlyCustomization: true, false or a list of kinds.
func decodeStrictCustomisation(raw json.RawMessage) (claudecode.Value, claudecode.List) {
	switch {
	case raw == nil:
		return claudecode.Value{State: facts.StateNotFound}, claudecode.List{State: facts.StateNotFound}
	case kindOf(raw) == claudecode.KindBool:
		return boolValue(raw, facts.StatePresent), claudecode.List{State: facts.StateNotFound}
	}
	list := stringList(raw, facts.StatePresent)
	if list.State != facts.StatePresent {
		return claudecode.Value{State: facts.StateUnknown}, claudecode.List{State: facts.StateUnknown}
	}
	for i, item := range list.Items {
		list.Items[i] = protectPluginIdentity(item)
	}
	return claudecode.Value{State: facts.StatePresent, Bool: len(list.Items) > 0}, list
}

// decodePluginConfigs reads the stored plugin option values: {"plugin@marketplace": {"options":
// {"NAME": value}}}. Each value is reduced to its form at once; a plugin entry or options block of
// another shape makes the whole key unknown, because a value could hide in it.
func decodePluginConfigs(raw json.RawMessage, credentialNames []string) ([]claudecode.PluginConfig, facts.State) {
	if raw == nil {
		return nil, facts.StateNotFound
	}
	var out []claudecode.PluginConfig
	err := eachPluginField(raw, func(_ int, plugin string, value json.RawMessage) error {
		id := protectPluginIdentity(plugin)
		var entry map[string]json.RawMessage
		if json.Unmarshal(value, &entry) != nil || entry == nil {
			return errors.New("plugin entry")
		}
		options, ok := entry["options"]
		if !ok {
			return nil
		}
		return eachPluginField(options, func(_ int, name string, value json.RawMessage) error {
			var text string
			isString := json.Unmarshal(value, &text) == nil
			opt := protectPluginIdentity(name)
			out = append(out, claudecode.PluginConfig{
				Plugin: id, Name: opt, Form: formOf(value, text, isString),
				Key:             fmt.Sprintf("pluginConfigs.%s.options.%s", id, opt),
				CredentialNamed: credentialNamed(normalise(name), credentialNames),
			})
			return nil
		})
	})
	if err != nil {
		return nil, facts.StateUnknown
	}
	return out, facts.StatePresent
}

// decodeInstructionFiles reads the instructionFiles option of the built-in AGENTS.md plugin from
// pluginConfigs, under both of its ids. Every other plugin and option is skipped without being kept.
// An id that appears twice, or an entry of another shape, is unknown.
func decodeInstructionFiles(raw json.RawMessage) claudecode.InstructionFilesSetting {
	absent := claudecode.InstructionMode{State: facts.StateNotFound}
	unknown := claudecode.InstructionMode{State: facts.StateUnknown}
	out := claudecode.InstructionFilesSetting{Current: absent, Legacy: absent}
	if raw == nil {
		return out
	}
	if kindOf(raw) != claudecode.KindObject {
		return claudecode.InstructionFilesSetting{Current: unknown, Legacy: unknown}
	}
	seen := map[string]bool{}
	err := eachPluginField(raw, func(_ int, id string, value json.RawMessage) error {
		var target *claudecode.InstructionMode
		switch id {
		case claudecode.AgentsMDPluginID:
			target = &out.Current
		case claudecode.AgentsMDLegacyPluginID:
			target = &out.Legacy
		default:
			return nil
		}
		if seen[id] {
			*target = unknown
			return nil
		}
		seen[id] = true
		*target = instructionMode(value)
		return nil
	})
	if err != nil {
		return claudecode.InstructionFilesSetting{Current: unknown, Legacy: unknown}
	}
	return out
}

// instructionMode reads {"options": {"instructionFiles": "<mode>"}}.
func instructionMode(entry json.RawMessage) claudecode.InstructionMode {
	var plugin map[string]json.RawMessage
	if json.Unmarshal(entry, &plugin) != nil || plugin == nil {
		return claudecode.InstructionMode{State: facts.StateUnknown}
	}
	options, ok := plugin["options"]
	if !ok {
		return claudecode.InstructionMode{State: facts.StateNotFound}
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(options, &fields) != nil || fields == nil {
		return claudecode.InstructionMode{State: facts.StateUnknown}
	}
	value, ok := fields[claudecode.InstructionFilesOption]
	if !ok {
		return claudecode.InstructionMode{State: facts.StateNotFound}
	}
	var mode string
	if json.Unmarshal(value, &mode) == nil {
		switch mode {
		case claudecode.ModeClaudeOrAgents, claudecode.ModeClaudeAndAgent, claudecode.ModeClaudeOnly, claudecode.ModeManagedOnly:
			return claudecode.InstructionMode{State: facts.StatePresent, Mode: mode}
		}
	}
	return claudecode.InstructionMode{State: facts.StateUnknown}
}
