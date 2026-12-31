package report

import "github.com/volodymyrdovhan/abri/internal/facts"

// Report group headings, in the order of facts.Consequences.
var groupTitles = map[string]string{
	"personal-files": "Your personal files",
	"secrets":        "Passwords and keys",
	"ai-permissions": "What the AI may do without asking",
	"internet":       "Internet access",
	"extensions":     "Extensions",
}

// reasonText says in plain words why a result is unknown.
var reasonText = map[facts.Reason]string{
	facts.ReasonUnreadable:               "a settings file cannot be read",
	facts.ReasonMalformed:                "a configuration file or field is malformed",
	facts.ReasonOverLimit:                "a file is larger or more deeply nested than Abri reads",
	facts.ReasonOutsideScope:             "a path leads outside what Abri reads",
	facts.ReasonSymlinkLoop:              "a path has too many symbolic links",
	facts.ReasonUnsupported:              "this format is not supported",
	facts.ReasonHostnameUnresolved:       "the hostname was not resolved, so its destination is unknown",
	facts.ReasonStateFileNotFound:        "Claude Code's state file was not found",
	facts.ReasonRepositoryRootUnknown:    "the folder's git repository root could not be decided (the .git entry is a link or cannot be checked, or the search ended before the top)",
	facts.ReasonGitfileMainCheckout:      "this may live in the main checkout of a git worktree, which Abri does not open",
	facts.ReasonTrustNotPersisted:        "trust given for your home folder lasts one session only and is not recorded",
	facts.ReasonTrustKeyAmbiguous:        "the folder's name may match a recorded name only when letter case or accents are ignored",
	facts.ReasonManagedProfile:           "a managed configuration profile is present, and Abri does not read it",
	facts.ReasonManagedMerge:             "the managed settings combine their sources, which Abri does not model",
	facts.ReasonManagedBehaviourInvalid:  "the managed settings name a way of combining sources that Claude Code does not know",
	facts.ReasonManagedTypeConflict:      "managed settings files give one setting values of different types",
	facts.ReasonManagedCacheUnrecognised: "the server-managed settings cache has a shape Abri does not recognise",
	facts.ReasonNoLauncherFound:          "no claude program was found on the search path",
	facts.ReasonLauncherUnmapped:         "the claude program is not in an install layout Abri reads",
	facts.ReasonUpdateModeUnmapped:       "Abri reads how a native install updates, not this kind of install",
	facts.ReasonUnparseable:              "the version the install names is not a version number",
	facts.ReasonLocalTrackingUnknown:     "a local settings allow rule applies only if the file is not tracked in git, which Abri cannot see",
	facts.ReasonUnresolvableDirectory:    "an additional folder is written relative to a project, and no project applies here",
	facts.ReasonSensitiveLinkNotFollowed: "the path leads through a symbolic link, which Abri does not follow",
	facts.ReasonACLNotRead:               "the file permissions do not allow this user, and Abri does not read access control lists, which could still allow access",
	facts.ReasonRetryUnderReadBlock:      "while reads outside the working folders are blocked, a command retried outside the sandbox needs approval, and the documentation does not say whether an allow rule gives it",
	facts.ReasonPlanBypassUnknown:        "in plan mode a session started with bypass permissions available runs without prompts, and whether that applies depends on how the session was started",
	facts.ReasonAutoAvailability:         "auto mode may review commands here; whether it is available depends on your account",
	facts.ReasonPlanAllowRules:           "the documentation does not say how allow rules work in plan mode",
	facts.ReasonVersionUnknown:           "the result depends on the Claude Code version, which Abri could not read",
	facts.ReasonSandboxUnverified:        "whether the sandbox works on this system cannot be checked from configuration files",
	facts.ReasonSandboxApprovalUnknown:   "whether the sandbox runs commands without asking depends on the Claude Code version or on a setting Abri could not read",
	facts.ReasonVersionOutsideRange:      "this Claude Code version is older than the versions Abri has checked",
	facts.ReasonRuleEvaluation:           "the rule could not be evaluated",
	facts.ReasonAgentFailed:              "Abri could not assess this agent",
	facts.ReasonPluginCacheOverride:      "a plugin location override is set, and Abri does not follow it or read the default location",
	facts.ReasonPluginNotInstalled:       "the plugin is enabled in settings, but no installation of it was found",
	facts.ReasonPluginPolicyUnproven:     "a managed marketplace or plugin policy may apply, and its effect on installed plugins is not established for this version",
	facts.ReasonIdentityWithheld:         "the value looks like a hash and is withheld, so it cannot be compared",
	facts.ReasonVersionNotFixed:          "the launch command does not fix a version, so each start can fetch different code",
	facts.ReasonVersionNotRecorded:       "no version is recorded for this",
	facts.ReasonStoreLayoutUnverified:    "the package runner's store is not opened, so the installed version is not known",
	facts.ReasonUpdateUnproven:           "a setting or exception that may change automatic updates has no established effect for this version",
	facts.ReasonOriginUnknown:            "where the marketplace comes from is not known, so its default is not known",
	facts.ReasonEndpointUnproven:         "another server may be the same one, and the stored details are not enough to tell",
	facts.ReasonFrontmatterRejected:      "the file's front matter uses something Abri does not read (aliases, repeated keys, custom tags, deep nesting or a block over 64 KiB)",
	facts.ReasonInvalidEncoding:          "the text is not valid UTF-8",
	facts.ReasonProtectedTarget:          "the target is a credential or environment file, which Abri never opens",
	facts.ReasonChangedAfterCheck:        "the file changed while Abri was reading it",
	facts.ReasonHookLimit:                "a skill source declares more hooks than Claude Code registers, and which ones it registers depends on the order they are used",
	facts.ReasonMayBeExcluded:            "a claudeMdExcludes pattern could exclude it, and Abri does not match the patterns",
	facts.ReasonReferenceUnmatched:       "no configured server has this name",
	facts.ReasonNameRefused:              "Claude Code refuses a name with hidden or direction-changing characters",
	facts.ReasonAgentSkipped:             "Claude Code skips an agent file without a valid name and description",
	facts.ReasonSessionDependent:         "some sessions cannot read it, and the files do not show which",
	facts.ReasonLaunchLimit:              "Claude Code does not load a memory file over 4 MiB, and the versions that do this are not documented",
	facts.ReasonNoDocumentedBasis:        "the documentation does not say whether Claude Code reads this location",
	facts.ReasonAccountDependent:         "it depends on your claude.ai account",
	facts.ReasonApplicabilityUnknown:     "the files do not show whether it applies, for example because an approval or the folder's trust is not recorded",
	facts.ReasonApprovalRequired:         "Claude Code loads an import outside the project only after the user approves it, and no approval is recorded",
	facts.ReasonLockEffectUnproven:       "a managed lock on permission rules is set, and this Claude Code version may not ignore a skill's tool grants under it",
	facts.ReasonHardLinked:               "the file has more than one name on disk, so Abri cannot tell whether one of them is a credential file, and does not open it",
	facts.ReasonMarkerInCode:             "the pattern is inside ordinary code, and the documentation does not say whether Claude Code runs it",
	facts.ReasonToolAnnotations:          "which tools ask first depends on what the server says about each tool, and Abri does not start it",
	facts.ReasonContextUnrecognised:      "a joiner or direction mark is used where Abri does not recognise the use, and Abri does not treat it as harmless",
}

// homeNoteText explains a listed home.
var homeNoteText = map[facts.HomeNote]string{
	facts.HomeNotSelected:     "not selected, not read",
	facts.HomeNamedInSettings: "named in settings, not read",
	facts.HomeNotFound:        "does not exist",
	facts.HomeNotOwned:        "owned by another user, not read",
}

func reason(r facts.Reason) string {
	if t, ok := reasonText[r]; ok {
		return t
	}
	return string(r)
}

// kindLabel names a fact kind in plain words, for the change report.
var kindLabel = map[string]string{
	facts.KindPermissionMode:       "Permission mode",
	facts.KindCapabilityShell:      "Shell commands",
	facts.KindCredentialLiteral:    "Credential written in a settings file",
	facts.KindAgentVersion:         "Claude Code version",
	facts.KindProjectUnassessed:    "Project not assessed",
	facts.KindConfigHomeUnassessed: "Configuration home not assessed",
	facts.KindSandbox:              "Sandbox",
	facts.KindCapabilityNetwork:    "Network access",
	facts.KindCapabilityFileRead:   "File reading",
	facts.KindCapabilityFileEdit:   "File editing",
	facts.KindDirectoryAdditional:  "Additional folder",
	facts.KindResourceSensitive:    "Credential location",
	facts.KindMCPServer:            "MCP server",
	facts.KindHook:                 "Hook",
	facts.KindRepositoryEntry:      "Repository entry",
	facts.KindPackageRunner:        "Package runner",
	facts.KindExtensionRoute:       "Extension outbound route",
	facts.KindGuardrails:           "Guardrails",
	facts.KindDenyRules:            "Deny rules",
	facts.KindExtensionCapability:  "Extension capability",
	facts.KindCommandRule:          "Command rule",
	facts.KindPlugin:               "Plugin",
	facts.KindMarketplace:          "Marketplace",
	facts.KindComponentVersion:     "Component version",
	facts.KindPluginUpdate:         "Plugin update mode",
	facts.KindExfilPath:            "Route out of the computer",
	facts.KindInstruction:          "Instruction file",
	facts.KindInstructionImport:    "Instruction import",
	facts.KindInstructionHidden:    "Hidden-character check",
	facts.KindMCPReference:         "MCP server reference",
	facts.KindInstructionTools:     "Tool grant in an instruction file",
	facts.KindInstructionShell:     "Shell commands in an instruction file",
}

// directionTitle heads each group of changes, widened first (spec FR-512).
var directionTitle = map[facts.Direction]string{
	facts.DirectionWidened:  "Widened: the agent can do more",
	facts.DirectionUnknown:  "Unknown effect: Abri cannot say whether the agent can do more or less",
	facts.DirectionNarrowed: "Narrowed: the agent can do less",
	facts.DirectionNeutral:  "No security meaning",
}

// directionWord is the short word on a change line.
var directionWord = map[facts.Direction]string{
	facts.DirectionWidened:  "widened",
	facts.DirectionUnknown:  "unknown",
	facts.DirectionNarrowed: "narrowed",
	facts.DirectionNeutral:  "neutral",
}

// versionClassText says in plain words what happened to a version.
var versionClassText = map[facts.VersionClass]string{
	facts.VersionClassUpgraded:            "upgraded",
	facts.VersionClassDowngraded:          "downgraded",
	facts.VersionClassChangedOrderUnknown: "changed, and Abri cannot tell which is newer",
	facts.VersionClassSameVersionNew:      "same version, new content",
	facts.VersionClassBecameUnknown:       "the version is no longer known",
	facts.VersionClassBecameKnown:         "the version is now known",
}

// versionReasonText explains a changed version whose order is unknown.
var versionReasonText = map[string]string{
	facts.VersionReasonEqualPrecedence: "the two versions rank equal",
	facts.VersionReasonNotComparable:   "a version is not in a form Abri can order",
}

// comparisonText says why a scan was not compared, or why a saved scan cannot be used.
var comparisonText = map[facts.ComparisonReason]string{
	facts.ComparisonNotRegular:         "it is a link or not an ordinary file",
	facts.ComparisonNotOwned:           "it is not owned by you",
	facts.ComparisonOversized:          "it is larger than Abri reads",
	facts.ComparisonUnreadable:         "it cannot be read",
	facts.ComparisonCorrupt:            "it is damaged or not in a form Abri recognises",
	facts.ComparisonPartial:            "it was not finished",
	facts.ComparisonIncompatibleSchema: "it was saved by a version of Abri whose format this one does not read",
	facts.ComparisonDifferentScope:     "it belongs to another set of homes and projects",
	facts.ComparisonNoSnapshot:         "change tracking was off for this scan",
	facts.ComparisonScanIncomplete:     "this scan is incomplete, so it was neither compared nor saved",
	facts.ComparisonStateDirectoryRefused: "Abri's folder for saved scans failed its safety checks, so nothing was read from it or saved to it " +
		"(it must be a real folder you own that no one else can open)",
}

// notComparedText says why a component's content was not compared.
var notComparedText = map[facts.NotComparedReason]string{
	facts.NotComparedSchemeChanged:       "the way Abri computes content identities changed",
	facts.NotComparedNamesChanged:        "Abri's list of credential names changed",
	facts.NotComparedIdentityUnavailable: "one of the two scans has no content identity for it",
	facts.NotComparedAgent:               "the two scans did not assess the same homes of this agent",
}
