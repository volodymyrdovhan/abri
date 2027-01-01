# Abri: AI Blast Radius Inspector

See how far your AI can reach. Abri is a local, deterministic scanner that shows what the AI agents
on a computer can do, what changed, and why it matters, in plain language. It reads configuration
files only: it never runs an agent or starts a server, and it opens no network connection unless you
ask for the latest version check with `--check-latest` and confirm the package names it would send.

`abri scan` assesses Claude Code, Codex CLI and the Antigravity CLI on macOS and Linux, for each selected
account and project. It reports what each configuration allows, such as running commands, changing
files, reading credentials and reaching the network, and what it cannot tell. How much it reads
differs by agent. Each scan is compared with the last one, and `abri diff` compares the two newest
saved scans.

Status: pre-release. Windows and WSL are not supported. The Mac binaries are not signed by Apple and
not notarised. What has and has not
been checked for each agent is under [limits of this release](docs/user/usage.md#limits-of-this-release).
The Claude desktop app, the Claude Code VS Code extension and the Codex app and IDE settings of their
own are not assessed.

## Install and use

Install the current pre-release with Homebrew on macOS or Linux:

```bash
brew install volodymyrdovhan/tap/abri
```

Or download a release, check it and run it by following the
[user documentation](docs/user/README.md): [install](docs/user/install.md),
[usage](docs/user/usage.md) and the [rule reference](docs/user/rules.md). What Abri reads, keeps and
prints is in [docs/privacy.md](docs/privacy.md).

Exit status: 0 completed, 1 could not run, 2 usage error, 3 completed with part unassessed.

## Build from source

The Go toolchain runs only in the `dev` container, so the host needs Docker and `make`:

```bash
make image        # build the dev image (Go, golangci-lint, govulncheck)
make check        # lint and test
make build        # static binary for this host in bin/abri
make cross        # static darwin and linux binaries (arm64, amd64) in bin/
```

| Target | What it does |
| --- | --- |
| `make test [PKG=./internal/x] [RUN=TestName]` | `go test -race` |
| `make cover` | Tests with a coverage summary in `coverage/` |
| `make lint` | `golangci-lint run` for Linux and macOS, `golangci-lint fmt --diff`, `go mod tidy -diff` |
| `make fmt` / `make tidy` | Format / tidy `go.mod` (write mode) |
| `make vuln` | `govulncheck` (needs network) |
| `make lint-guards` | Check that the network-boundary and passive lint rules fire on planted code |
| `make cross` | Static `darwin` and `linux` binaries (`arm64`, `amd64`) in `bin/` |
| `make notices` / `make notices-check` | Write / check `THIRD_PARTY_NOTICES` |
| `make test-darwin` | Tests built in the container and run natively on this Mac |

The documentation index is [docs/README.md](docs/README.md).

## Licence

Apache License 2.0, for the scanner and its rule pack. See [LICENSE](LICENSE) and
[THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
