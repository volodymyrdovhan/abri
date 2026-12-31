# Abri documentation

Abri (AI Blast Radius Inspector) is a local, deterministic scanner that shows what the AI agents
on a computer can do, in plain language: run commands, change files, read credentials and reach
the internet without asking.

## Read this when you want to

| You want to | Read |
| --- | --- |
| Download, check, install, use and remove Abri as a user | [user/README.md](user/README.md) |
| Look up what a rule in a report means | [user/rules.md](user/rules.md) |
| See what `abri scan` reports and how it decides: permissions, sandbox, credential reach, MCP servers, hooks, plugins, instruction files, skills, versions and network | [feature/claude-code-scan](feature/claude-code-scan/README.md) |
| Write a JSON or HTML report, or know how report files are written safely | [feature/claude-code-scan](feature/claude-code-scan/README.md#json-and-html-reports) |
| See what changed since the last scan, or compare two saved scans with `abri diff` | [feature/claude-code-scan](feature/claude-code-scan/README.md#changes-since-the-last-scan) |
| Understand how the code is organised and how a scan runs | [architecture.md](architecture.md) |
| Build, test, add a rule or a fixture, or change CI | [developer-guide.md](developer-guide.md) |
| Run the reference set, the canary and hostile suites, `make perf` or `make verify-offline` | [developer-guide.md](developer-guide.md#hardening-suites-and-host-checks) |
| Know how facts, evidence and findings relate | [data-model.md](data-model.md) |
| Know what Abri reads, keeps and prints, and how secrets are handled | [privacy.md](privacy.md) |
| Find out why a design choice was made | [adr/](adr/) |

## Decisions

| ADR | Decision |
| --- | --- |
| [0001](adr/0001_failures_are_unknown_never_empty.md) | Failures are unknown, never empty |
| [0002](adr/0002_reduce_secret_values_at_the_parse_boundary.md) | Reduce secret values at the parse boundary |
| [0003](adr/0003_enforce_passive_and_offline_in_lint_and_tests.md) | Enforce passive and offline in lint and tests |
| [0004](adr/0004_open_managed_policy_through_a_verified_root.md) | Open managed policy through a verified root |
| [0005](adr/0005_trust_follows_the_repository_root.md) | Trust follows the repository root |
| [0006](adr/0006_read_the_version_from_the_launcher_link.md) | Read the version from the launcher link |
| [0007](adr/0007_check_credential_locations_by_lstat_only.md) | Check credential locations by lstat only |
| [0008](adr/0008_treat_uncertainty_asymmetrically.md) | Treat uncertainty asymmetrically |
| [0009](adr/0009_read_managed_lock_keys_from_every_admin_source.md) | Read managed lock keys from every admin source |
| [0010](adr/0010_evaluate_subject_specific_findings_independently.md) | Evaluate subject-specific findings independently |
| [0011](adr/0011_withhold_hash_shaped_plugin_values.md) | Withhold hash-shaped plugin values |
| [0012](adr/0012_never_open_a_plugin_cache_override.md) | Never open a plugin cache override |
| [0013](adr/0013_read_instruction_files_for_positions_and_counts_only.md) | Read instruction files for positions and counts only |
| [0014](adr/0014_write_reports_through_a_pinned_parent.md) | Write reports through a pinned parent |
| [0015](adr/0015_bound_discovery_at_a_git_file.md) | Bound discovery at a git file |
| [0016](adr/0016_escape_each_report_format_for_its_own_context.md) | Escape each report format for its own context |
| [0017](adr/0017_write_snapshots_through_pinned_levels.md) | Write snapshots through pinned levels |
| [0018](adr/0018_keep_content_identities_in_owner_only_snapshots.md) | Keep content identities in owner-only snapshots |
| [0019](adr/0019_keep_package_runner_versions_unknown.md) | Keep package runner versions unknown |
| [0020](adr/0020_report_absence_as_a_source_and_derive_boundaries.md) | Report absence as a source and derive the boundaries block |
| [0021](adr/0021_contact_public_registries_only_on_request.md) | Contact public registries only on request |
| [0022](adr/0022_read_npm_and_homebrew_launcher_layouts.md) | Read the version of Homebrew cask and npm installs |
