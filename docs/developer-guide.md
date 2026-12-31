# Developer guide

## Build and test

The Go toolchain runs only in the `dev` Compose service; the make targets wrap it. Only
`bin/abri` is meant to run on the host.

| Target | What it does |
| --- | --- |
| `make image` | Build the dev image (Go, golangci-lint, govulncheck). Needed after a Dockerfile or tool change. |
| `make test [PKG=./internal/x] [RUN=TestName]` | `go test -race -timeout 20m`. `PKG` takes several packages, so one invocation covers them all. It runs `TEST_P=2` packages at a time with `TEST_GOGC=50`, to fit a small Docker VM; the full run took about 7 minutes on six CPUs, almost all of it in `internal/app` and `cmd/abri`, and needs about 1.5 GB of free memory in the VM. Fixture scans in those two packages share one loaded rule pack. |
| `make cover` | Tests with a coverage summary in `coverage/`. |
| `make lint` | `golangci-lint run` for Linux and for macOS (`scripts/lint.sh`), `golangci-lint fmt --diff`, `go mod tidy -diff`. |
| `make lint-guards` | Plants forbidden code and checks that the network-boundary, passive, write and report-escaping lint rules report it. |
| `make fmt`, `make tidy` | The write-mode forms. |
| `make vuln` | `govulncheck`. Needs the network for the vulnerability database. |
| `make check` | `lint` and `test`. |
| `make build` | A static binary for this host in `bin/abri`. |
| `make cross` | Static `darwin` and `linux` binaries for `arm64` and `amd64`; each must show `CGO_ENABLED=0`. |
| `make test-darwin` | Test binaries built in the container and run natively on this Mac. Run it for `internal/safefs`, `internal/reportfile`, `internal/snapshot` and `cmd/abri` after a change to a write path: the permission cases are skipped as root in the container. |

`GOTOOLCHAIN=local`: the image never downloads another Go.

## Architecture rules in lint

`.golangci.yml` enforces the layer direction of [architecture.md](architecture.md) with
`depguard` rules (`domain-pure`, `app-no-adapters`, `adapters-isolated`, `agents-not-os`,
`platforms-not-agents`). Across the repository, `os/exec` is denied, the networking packages are denied outside
`internal/registry`, which only `cmd/abri` may import (ADR 0021), and `forbidigo`
denies the process and socket system calls (`syscall.ForkExec`, `Exec`, `StartProcess`).
`make lint-guards` proves the guards fire. `TestBinaryDependencies` (`cmd/abri/deps_test.go`)
lists the packages that link into the binary and fails if any is a process package;
`TestNetworkStaysBehindOneDoor` walks the import graph and fails if anything can reach a networking
package other than through `internal/registry`. Tests of the registry client use an in-process
server, never a real registry. See [ADR 0003](adr/0003_enforce_passive_and_offline_in_lint_and_tests.md)
and [ADR 0021](adr/0021_contact_public_registries_only_on_request.md).

Two more guards protect the report path. `forbidigo` refuses every call that creates, renames,
removes or changes the mode of a file (on `os`, `os.Root` and `os.File`) outside
`internal/reportfile`; a read-only open in `internal/safefs` carries a `nolint` that says it is
read-only, so a write-capable open added there fires. `depguard` refuses `text/template` in
`internal/report`, and `forbidigo` refuses the `html/template` types that skip escaping. Both are
planted by `make lint-guards`. See
[ADR 0014](adr/0014_write_reports_through_a_pinned_parent.md) and
[ADR 0016](adr/0016_escape_each_report_format_for_its_own_context.md).

## Rules

A rule is one YAML file in `rules/claude-code/`, named by its id. The loader refuses unknown
fields and YAML aliases and reads at most 1 MiB per file. The rule contract is checked at load; a
broken rule stops the scan with exit status 1 before any file is read, naming the rule.

| Field | Content |
| --- | --- |
| `id`, `version` | `CC-EXEC-001` style id; an integer version, raised when the rule's behaviour changes. |
| `title`, `question` | What the rule reports and the question it answers. |
| `category`, `consequence` | The report group. |
| `applies` | Client, version range (`">=2.1.257 <=2.1.325"`) and platforms. |
| `requires`, `preconditions` | The fact kinds the rule needs and the CEL conditions that must hold. |
| `subject_kind` | Optional required kind evaluated independently for each subject; it must be the only item in `requires`. |
| `context_kinds` | With `subject_kind` only: further fact kinds of the same context that every per-subject evaluation can see and that the finding cites; the items stay one per subject fact. |
| `evidence_at_most` | Optional; only `inferred`. Caps the evidence of the rule's findings, for a rule that rests on what a configuration lacks. |
| `exclusions` | CEL conditions that stop the rule firing. |
| `when`, `unknown_when` | CEL conditions for a finding and for an unknown result. |
| `on_missing` | Must be `unknown`. |
| `on_conflict` | Must be `report-all-sources`. |
| `severity`, `severity_rationale` | `info` to `critical`, with the reason. |
| `impact` | One or two plain sentences saying what could happen if the configuration is misused or deceived, as a possibility; for an `info` rule, how far to trust the report. Required. |
| `item` | For a rule with `subject_kind`: a `label` template (a plain name, never a command, URL or header) and a `detail` template for each item of the grouped finding. |
| `explain` | `simple`, `technical` and `expert` texts, written once for the group; they may use `{context}` and `{count}` (the number of items) and no per-item placeholder. |
| `limitations` | What the rule cannot see. |
| `sources` | HTTPS documentation URLs, the sections relied on and the `reviewed` date (YYYY-MM-DD). |
| `fixtures` | `positive` fixtures the rule must fire on and `negative` ones it must not (`TestRuleFixtures`). |

CEL sees one variable, `facts`: a list of `{kind, subject, attrs}` for one context. Programs
compile once at load with a cost limit of 100000. A rule with `subject_kind` receives one matching
subject fact at a time; any multi-source relationship is joined before evaluation. A compile or type error fails the load. An
evaluation error or a cost overrun makes that rule unknown in that context (reason
`rule-evaluation-failed`), prints one warning with the rule id and context id, and the scan
exits 3.

Texts use `{name}` placeholders, filled from the string attributes of the cited facts (the first
cited fact that has the attribute wins) and escaped by the renderer; `{context}` is always
available, and a name no cited fact carries prints `unknown`. The permission rules use `{rule}`,
`{ruleSource}`, `{ruleScope}`, `{mode}`, `{modeSource}`, `{modeScope}` and `{acceptance}`. The
sandbox and reach rules add `{sandbox}`, `{trust}`, `{areas}`, `{wideDirs}`, `{categories}`,
`{paths}`, `{route}`, `{covering}`, `{via}` and `{reach}` (the hosts a route out reaches), among
others. A list reaches a text only as a joined string attribute.

Data shared by rules lives in `rules/data/`: `launchers.yaml` (programs whose Bash allow rule
grants arbitrary code), `package-runners.yaml` (extension package launchers), `credential-names.yaml` (credential-named patterns),
`feature-flag-variables.yaml` (variables that make the older headless mode unknown),
`update-variables.yaml` (variables that turn automatic updates off), `sensitive-locations.yaml`
(the credential locations checked from metadata: `category`, `label`, `anchor` `home` or
`project`, a slash-separated `path` relative to the anchor, and `kind` `file` or `dir`) and
`file-readers.yaml` (the file-reading programs a `Read` deny rule covers) and
`change-directions.yaml` (what a change means for the change report, below). The loader refuses an
unknown anchor or kind. Most reach the agent as plain values in the scan request; the change
directions load into `PackData.ChangeDirections` for the comparison.

`change-directions.yaml` has one entry per fact kind. `added` and `removed` give the direction of
the fact appearing or going away (`widened`, `narrowed` or `neutral`; omitted means unknown).
`attributes` says how one attribute reads when its value changes: `order` lists its values from
narrower to wider, `neutral: true` marks an attribute with no security meaning of its own (where a
setting came from, text that restates other attributes), and `ordered: true` marks a list whose
element order matters. An attribute that is not listed, or has no order, is unknown when it
changes. The loader refuses an unknown kind or direction, an empty or repeated order and a
repeated attribute. Add a fact kind or attribute to the table in the same change that makes the
interpreter emit it; `TestFactIDsAreUnique` and the contract tests then show what a change reports.

A coverage rule (`CC-VER-001`, `CC-SCOPE-001`) declares `applies.versions: ">=0"`, so the version
never makes it unknown; the verified range is the one the bounded rules share.

The rule pack has its own semantic version in `rules/VERSION`, stamped on every output. A change
to any rule or data file bumps it and adds an entry to `rules/CHANGELOG.md`. Cite the
documentation sections a rule relies on, re-read when the rule is written or changed, with the
date and the Claude Code version in the research claim map.

JSON Schemas in `schema/` (`rule-2.schema.json`, `scan-2.schema.json`, `snapshot-2.schema.json`,
`changes-2.schema.json`) describe the rule files, the scan structure, a saved snapshot and the
`abri diff` document. Tests validate against them; `internal/schematest` is the test-only helper
that loads them.

## Reports

The terminal, HTML and JSON reports are renderers over one `facts.Scan` in `internal/report`; none
reads a file or the clock. The HTML page is `internal/report/html/report.tmpl` and `report.css`,
embedded and assembled into one template source, with the stylesheet's SHA-256 in the policy. To
change the page, edit those two files; never convert a value to an `html/template` type, and pass
every inspected string through `Escape` in the view model (`htmlview.go`).

`internal/report/testdata/golden/` holds a terminal and an HTML golden for each of the ten summary
states of the output specification (G1 to G10), built from synthetic scans in `golden_test.go`
because no fixture can make an agent fail. The stylesheet is replaced by `{stylesheet}` in the HTML
goldens; substitute the real one (from any rendered report) to open a golden in a browser, or the
policy hash will not match. The fixture `hostile-html` carries an `expected.html` through the app
harness. Regenerate with `ABRI_UPDATE_GOLDENS=1` as for the terminal goldens and review every diff.

Report tests worth knowing: `TestSC402JSONDeterministic` and `TestSC402HTMLDeterministic` (every
fixture), `TestSC403JSONBytes` and `TestSC403HTMLBytes` (no raw hidden character, script, handler or
external link), `TestFR406Parity` (every terminal finding, unknown and "not assessed" line is in the
HTML), `TestFR404TemplateAssembly`, `TestFR407ContrastTokens` and `TestFR407Structure` (the
accessibility proxies), `TestScanMatchesSchema`, `TestSC410Scaling`, `TestSC405ReportFailures`
(every refusal and failure of a report file, in `cmd/abri`) and `TestFR412EveryReadSourceObserved`
(every read reaches the guard). `deps` in `cmd/abri` has test hooks (`reportHooks`, `wrapObserve`)
for timing-sensitive write cases; they are nil in production.

To see the page in a browser, serve a rendered report from a local static server bound to
127.0.0.1 and open it with chrome-devtools (the profile's `ui.verify`); the scanner itself never
serves anything.

## Snapshots and the change report

`internal/snapshot` is the store (open, read, save, prune); `internal/drift` compares two sides;
`internal/app` has `Tracker` (the baseline lookup before the outputs, the save and prune after them)
and `Differ` (`abri diff`); `cmd/abri/store.go` adapts the store to the application port. A new
fact kind that should be compared needs an entry in `change-directions.yaml`; a new attribute needs
an order or a neutral mark, or its changes read as unknown. Content identities are computed in
`claudecode/collect` and joined to fact ids in `interpret`; they travel beside the scan
(`Outcome.Identities`), never in it, and `facts.Identity` prints a constant. A change of the identity
scheme or of the credential-name list (`credential-names.yaml`) makes the next content comparison
not comparable once.

Tests: the scripted change cases and failure modes are in `cmd/abri/changes_contract_test.go`,
`snapshot_contract_test.go` and `diff_contract_test.go`; the harness injects `--no-snapshot` unless
a test sets `tracking`, so a fixture never reads another test's baseline. Use `ABRI_STATE_DIR` or
`t.TempDir()` for a state directory, never the real home. The goldens `changes-*` and `diff-*`
in `internal/report/testdata/golden/` follow the report goldens above. Run `make test-darwin` for
`internal/reportfile`, `internal/snapshot` and `cmd/abri` after a change to the store, because the
exact modes, hard links and ownership are the file system's own.

## Fixtures

Reference fixtures are directories under `testdata/fixtures/<name>/`:

```text
scan.json        {"os": "macos", "env": {...}, "args": ["--project", "{home}/projects/app"],
                  "claudeCodeVersion": "2.1.292" | "", "counterexample": "<rule id>"}
user/            the user's home directory; holds .claude/ and other homes, .claude.json (the
                  state file; <home>/.claude.json for another home) and projects/
system/          the system configuration directory (ClaudeCode/ for managed settings)
managed-prefs/   the managed preferences directory
modes.json       optional: file modes, symlinks, padded sizes, .git entries and other things
                  Git cannot hold
expected.txt     the terminal output, colour off (golden)
expected.html    optional: the HTML report (golden), for the hostile fixture only
expected.exit    the exit status
```

`{fixture}` and `~` expand to a copy of the tree in a temporary directory, so the golden output
does not depend on where the tests run. Projects live under `user/projects/` so their paths
display relative to `~`.

`modes.json` holds what Git cannot store portably. Its keys: `chmod`, `symlink` (path to target),
`pad` (grow a file to a size, so a file over the 16 MiB limit is not committed), `mkdir` (also how a
`.git` directory is created), `write` (files Git refuses, such as a file named `.git`, or names with
control characters, written as JSON escapes), `stateProjects` (a state file with that many project
keys) and `notOwned` (base names the simulated user does not own).

Credential stand-ins (`~/.ssh/id_ed25519`, `~/.aws/credentials` and the others) and `.env` files are
not committed. `.env` and `.env.*` are ignored by Git, so a committed one would be missing on a
clean checkout; the stand-ins are written the same way, so the repository holds no file named like
a key. `write` creates each in the temporary copy with a line that says it is a stand-in, `chmod`
takes away the read bits to test an unreadable location, and `symlink` makes a location or one of
its parents a link:

```json
{
  "write": {"user/.ssh/id_ed25519": "stand-in for a credential file (test fixture, not a real credential)"},
  "chmod": {"user/.ssh/id_ed25519": "000"}
}
```

The harness always sets `PATH` to `{home}/.local/bin` unless `env.PATH` says otherwise, so no scan
reaches the host's directories. A non-empty `claudeCodeVersion` lays the native install into the
temporary tree: the version file and the launcher link into it. Leave it empty and describe the
launcher with `symlink` and files to test other layouts. A `counterexample` names the rule that
must not fire in any context of the fixture.

Tests use the fake platform and a fixed clock and compare bytes. After a deliberate change in
output, regenerate the goldens and review every changed file by hand:

```bash
docker compose run --rm dev go test ./internal/app -run TestReferenceFixtures -update
```

Each fixture is a subtest named after its directory, so a pattern regenerates only some goldens:

```bash
docker compose run --rm dev go test ./internal/app -run 'TestReferenceFixtures/^(sandbox-|net-version-)' -update
```

Plugin fixtures (`plugin-*`, `supply-plugin-*`) put records under `user/.claude/plugins/`:
`installed_plugins.json`, `known_marketplaces.json` and an installation directory with
`.claude-plugin/plugin.json` and default component files. `{home}` in a `.json` file expands to the
temporary home, so a record can name an absolute installation path. A `CLAUDE_CODE_PLUGIN_CACHE_DIR`
entry in `scan.json` `env` is passed to the scan as presence only, as `cmd/abri` does; a name
containing `decoy` marks a path the scan must never touch. `ABRI_UPDATE_GOLDENS=1` regenerates
goldens like `-update`. Plugin-specific suites (`internal/app/plugins_test.go`) check the rule
matrix, the update and version tables, the identity canaries and repeated-scan stability.

Instruction fixtures (`instructions-*`, `agentsmd-*`, `skill-name-*`, `instr-*`, `fm-*`,
`import-*`, `skill-tools-*`, `skill-body-*`, `command-*`) put memory files under the project and the
home, and skills, agents, commands and rules under `.claude/`. A file that must hold a hidden
character is written from a JSON escape in `modes.json` `write`, so the repository holds none; the
invalid UTF-8 file is the one place real bytes are committed. Each body carries a canary
(`BODYCANARY`, `fmSecretCanary9x`, `importCanary6m2`, `descCanary7k3p`), and
`TestInstructionBodiesNeverReachOutput` checks every eight-character window of each against the
terminal output, standard error and the scan data. A skill name cannot hold invalid UTF-8 on APFS,
so that case is covered in the collector's tests. Scanner cost is bounded by tests that feed
input built to make a quadratic scanner run for minutes (`TestNFR3C02ScannerCost`) and a loop of
directory links (`TestNFR3C02LinkLoops`).

Fixture directories named `.claude` are ordinary test inputs. `.gitignore` re-includes them under
`testdata/`; a fixture file that is missing from Git passes locally and fails on a clean
checkout, so check `git ls-files testdata` after adding one.

Every rule needs fixtures that fire it and counterexamples where it must not fire. Include
hostile inputs (escape sequences, `../` names, symlinks out of the tree). Hidden and
bidirectional characters are written as code points in Go tests and as JSON escapes in
`modes.json`; a literal one in a Go string fails lint (ST1018). Never use the developer's real
home directory.

A rule that reads a file kind no earlier rule read (an instruction file, a skill's front matter) is
tested on the scan of that file once: the read is shared by every name the file is reached by, and
each name keeps only the fields its kind can declare.

A rule whose result depends on a Claude Code version boundary (the sandbox's 2.1.282 and 2.1.285)
has a fixture pair on either side, named after the version (`sandbox-version-2-1-284-user-strict`
and `sandbox-version-2-1-285-user-strict`), and the interpreter's unit tests cover each lock on
both sides and with an unknown version.

Other suites worth knowing: `TestCanariesNeverLeak` (canary strings never reach output, for
settings, the state file, managed `env` and sandbox values in `canary-sandbox`, where the plain
domain, host and folder beside the canaries must survive), `TestScanIsDeterministic`
(order-sensitive fixtures run 20 times), `TestFindingsCarryEvidence`, `TestOpenedFiles` (only the
expected files are opened, each once; links are read only for launchers and inside the managed
directory; of a launcher's install only the `package.json` of an npm package is opened; nothing but `lstat` touches a credential name, a `.env` file or a path below a credential
directory; nothing named `decoy` is touched), `TestRuleFixtures` (each rule's positive and negative
fixtures), `TestFixtureCounts` (per fixture family: the sandbox, edit, directory, credential, reach,
network and exfiltration families need at least 40 fixtures with 18 counterexamples),
`TestNoRawControlCharacters` (goldens), `TestScanMatchesSchema`, and the `safefs` hostile-path
tests (verified roots, swaps between the check and the open, listings over the entry limit) with
native APFS cases that run only on a Mac, as do the credential walk over links and `UserAccess`.

## Hardening suites and host checks

| Suite | Holds | Run by |
| --- | --- | --- |
| Reference set | `testdata/reference-set.yaml`: whole configurations (at least 25, ten of them counterexamples) with every rule result each must give; `reference-set.pinned` lists the entries that may never leave the manifest. Expected results are regenerated with `ABRI_UPDATE_GOLDENS=1` and reviewed against the hand-written `positive_for` and `counterexample_for`. | `TestSC001ReferenceSet`, `TestReferenceFixtures` |
| Canary suite | `testdata/canaries.yaml`: every canary with its kind (ten kinds, from settings `env` to instruction bodies) and the fixture it is planted in; no canary, and no eight-character window of one, reaches any output. | `TestSC003Canaries` |
| Hostile suite | `testdata/hostile/`: a matrix of hostile classes (terminal controls, bidirectional characters, markup, `../` names, links out and in loops, oversized, deep, malformed and invalid UTF-8 values) over every input Abri parses, the snapshot store included. Each cell records its outcome and exit status. | `TestSC004Hostile`, `TestSC004HostileItems` |
| Schemas | Every fixture's JSON report, every saved snapshot and every `abri diff` document validate against the schemas. | `TestSC011Schemas` |
| Determinism | The reference set, the canaries and the hostile cells give the same result on two runs. | `TestNFR603Determinism` |

The three producers run their cells in parallel on `GOMAXPROCS` workers (`forEachParallel`); a new
test in these suites is timed, and the new tests together stay within three minutes of `make test`.
`TestNFR503Cost` times the baseline read and comparison on the performance fixture as the best of
five runs, at most 0.5 s. Under the race detector this limit, and the 2 s limit of
`TestSC410Scaling`, are three times as long (`raceSlowdown`, set by a `race` build-tag file in each
package's tests), since a race build on a shared CI runner is several times slower than the
release build.

Two targets run on a macOS host only. `make perf` builds the binary, generates the performance
fixture (`ABRI_PERF_FIXTURE`, a test that writes it) and times `abri scan` on it: one warm run and
five timed ones, failing at 5 s for the best. `make verify-offline` scans the same fixture once
unrestricted and once under `sandbox-exec` with `scripts/offline.sb`, which kills any process that
tries the network or a new process. A hard link is checked there as a socket operation on macOS 27,
so regular files in the scan's own output folder are excepted; binding or connecting a socket in that
folder is still killed. It passes only when each of five probes (one operation each) succeeds without
the sandbox and is killed under it, both scans exit 0, the sandboxed scan writes its snapshot and
report, and the two JSON reports are equal apart from the scan time. It then runs `diff`, `version`,
a scan with proxy and registry variables and `--check-latest` answered no, which must survive, and
`--check-latest` answered yes on a fixture with one made-up name, which must show the name and be
killed. It does not read the system log,
because macOS 27 records no entry for these denials, so a killed scan does not say which operation
caused it. The profile allows file writes by default: an unexpected write that leaves the reports
equal is not detected here (the lint guards and file-access tests cover writes). Both targets leave
the fixture folder for the maintainer to move to the Trash.

## Continuous integration

`.github/workflows/ci.yml` runs five jobs on every pull request and every push to `main`. It can
also be started by hand, with a required `expected_commit` that the run must be on; a release needs such a manual run on the tagged commit.

| Job | Runs on | Does |
| --- | --- | --- |
| `linux` | Ubuntu | Builds the dev image, runs `make lint`, `make lint-guards`, `make test`, `make vuln` and `make cross`, then `make notices-verify`; uploads the Intel Mac binary and both Linux binaries. |
| `prepublish` | Ubuntu | Runs `scripts/prepublish.py` over every ref, path and commit of the clone (see below); with `expected_commit`, also fails unless `HEAD` is that commit. |
| `macos-arm64` | macOS arm64 | `go test -race ./...` natively; builds the binary and checks that `otool -L` lists only `libSystem` and `libresolv`. |
| `macos-intel-smoke` | macOS Intel | Runs the cross-built binary: `version` and a scan of a fixture home. |
| `linux-smoke` | Ubuntu x86-64 and arm64 | Checks the cross-built binary is statically linked, then runs `version` and a scan of a fixture home. |

`libresolv.9.dylib` is a macOS system library that Go links into every darwin binary that
imports `os`, with or without `net`. Any other dynamic library fails the check.

Action versions are pinned to commit hashes.

## Releases

A pushed tag `v<major>.<minor>.<patch>[-rc.<n>]` runs `.github/workflows/release.yml`. The tag must
be on the tip of `main` with a green manual `ci` run on that commit (its `prepublish` job included); `scripts/release-check.sh`
decides. The workflow builds the Mac and Linux binaries in the dev image stamped with the version and the commit,
checks `THIRD_PARTY_NOTICES` against them, writes `SHA256SUMS`, attests the binaries with GitHub's
build provenance, and creates or reconciles a **draft** release holding exactly the files of
`scripts/release-assets.txt` (never a published release). Four `rehearse` jobs then install from the
draft's assets on fresh macOS (Apple silicon, Intel) and Linux (x86-64, arm64) runners by running the marked command blocks of
`docs/user/` (`scripts/rehearse.py`: the checksum and attestation checks, a binary with one byte
changed that must fail them, on macOS `spctl` and the allow step, scans, the change report, `abri diff`, a refused
symbolic-link report path, the state directory modes and removal). The maintainer reads the draft and
publishes it by hand. `.github/workflows/observe.yml` records, by hand only, where Claude Code and
the npx, uv and pipx stores put their files on a fresh runner; it never starts Claude Code.

| Target | Does |
| --- | --- |
| `make notices` / `make notices-check` / `make notices-verify` / `make notices-test` | Write `THIRD_PARTY_NOTICES` from the modules the release binary links (`go version -m`, each licence and NOTICE text copied from the module cache, offline); check it against every release binary (with or without a build first); test the script on fixture programs. |
| `make release-check-test` | Tests the tag check on malformed tags, a valid tag and a tag that is not the `main` tip. |
| `make rehearse-test` / `make rehearse-local` | Test the extraction of the documentation's marked blocks in the container; rehearse install, scan and removal from `docs/user/` on this computer with the binary just built (macOS or Linux host; no checksum, attestation or Gatekeeper step). |
| `make prepublish` / `make prepublish-test` | Search a repository for secrets and personal data before it is made public (below); test the check on throwaway repositories. |

`docs/user/rules.md` is generated from `rules/claude-code/*.yaml` by `TestRuleReference`; after a
rule change, regenerate it with `go test ./internal/rulepack -run TestRuleReference -update` (in the
dev container). `userDocsVersion` in `internal/rulepack/reference_test.go` is the Abri version the
user pages describe, and `TestUserDocsVersion` holds every page to it.

### Pre-publication check

`scripts/prepublish.py` (Python 3, standard library only) searches every blob of every commit, every
commit's metadata, every path and every ref name for what should not be public. Its detectors, each
with a stable ID, cover private key headers, tokens of the common providers, e-mail addresses,
home-directory paths, configuration-home names, tracked files an ignore rule matches, local-state
file names, literal secrets assigned to password-like keys, and non-text files. It never prints a
matched value: a hit is a detector ID, a commit, a locator with every match replaced by `[ID]` and
escaped, and a 12-character fingerprint of the value. `scripts/prepublish-policy.json` holds the
allowlist (by detector, scope and fingerprint, or by path glob) and the review manifest for non-text
files (by blob ID and path); it holds no value. The names a catalogue cannot see (people, phone
numbers, unknown secret shapes, encoded content) are a stated limit.
