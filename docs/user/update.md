# Update Abri

This page describes Abri 0.1.0-rc.3.

Abri does not update itself and does not check for a new version of itself, so a new version is a new
download. It opens a network connection only for `abri scan --check-latest`, after you confirm.

If you installed with Homebrew, run `brew upgrade abri`. Otherwise:

1. Download the new binary for your computer (`abri-darwin-arm64`, `abri-darwin-amd64`,
   `abri-linux-amd64` or `abri-linux-arm64`) and `SHA256SUMS` from the
   [releases page](https://github.com/volodymyrdovhan/abri/releases).
2. Do the checks and the allow step of [Install Abri](install.md) on the new file. The last step
   there replaces the old binary in `~/.local/bin/abri`.
3. Run `abri version` to see the new version.

Your saved scans stay where they are. When you scan with a newer version or rule pack, the change
report says that some differences may come from the tool and not from your setup. A saved scan
that the new version cannot read is reported with a reason and not used; the next scan then saves
a fresh one.
