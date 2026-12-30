# Install Abri

This page describes Abri 0.1.0-rc.3.

Abri runs on macOS, on Apple silicon and on Intel Macs. This is a pre-release. The binary is not
signed by Apple and not notarised, so macOS will not open it until you have checked it and allowed
it. The steps below do that, in this order. Do the checks before you allow anything.

## 1. Download

Open the [releases page](https://github.com/volodymyrdovhan/abri/releases) and download three
files from the release you want:

- `abri-darwin-arm64` for a Mac with Apple silicon (M1 and later), or `abri-darwin-amd64` for an
  Intel Mac. If you are not sure, run `uname -m` in Terminal: `arm64` means Apple silicon.
- `SHA256SUMS`

Save them in one folder, for example your Downloads folder, and open Terminal in it:

```bash
cd ~/Downloads
```

The commands below pick the right file for your Mac and name the repository:

<!-- rehearse: install-vars -->
```bash
case "$(uname -m)" in arm64) ABRI=abri-darwin-arm64 ;; *) ABRI=abri-darwin-amd64 ;; esac
REPO=volodymyrdovhan/abri
```

## 2. Check the download

Two checks. The first shows the file is the one that was published, without damage. The second
shows it was built by this repository's release workflow on GitHub. Both must pass.

Both checks are in one block. The first line is the checksum and needs no extra tool. The second
line is the attestation and needs `gh`.

<!-- rehearse: install-check -->
```bash
grep "  $ABRI\$" SHA256SUMS | shasum -a 256 -c -
gh attestation verify "$ABRI" --repo "$REPO" --signer-workflow "$REPO/.github/workflows/release.yml"
```

The first line must print `abri-darwin-arm64: OK` (or `abri-darwin-amd64: OK`). If you do not
have the GitHub command line tool, `gh`, install it from
[cli.github.com](https://cli.github.com) (or with `brew install gh`) and run `gh auth login` once.
`gh attestation verify` must report that verification succeeded and name this repository and the
`release.yml` workflow.

**If either check fails, do not run the file.** Delete it, download it again, and check again. If
it fails twice, report it on the [issues page](https://github.com/volodymyrdovhan/abri/issues)
and say which check failed.

## 3. What macOS says about an unsigned file

You can ask macOS what it thinks of the file:

<!-- rehearse: install-gatekeeper -->
```bash
spctl --assess --type execute "$ABRI"
```

macOS refuses it and prints `rejected`. That is expected: Apple has not seen this file. If you had
double-clicked it instead, macOS would have shown a dialog saying it cannot verify the file and
offering only to move it to the Bin. The checks in step 2 are what tell you the file is the
one built by this repository.

## 4. Allow this one file and put it on your path

A file you download in a browser carries a quarantine mark, which is what makes macOS refuse it.
Remove the mark from this one file only, make it runnable and move it to a folder of your own:

<!-- rehearse: install-place -->
```bash
xattr -d com.apple.quarantine "$ABRI" 2>/dev/null || true
chmod +x "$ABRI"
mkdir -p ~/.local/bin
mv "$ABRI" ~/.local/bin/abri
export PATH="$HOME/.local/bin:$PATH"
```

No message from the first line means either the mark is gone or the file never had one.

Do not switch Gatekeeper off and do not change any system setting to make Abri run. Removing the
mark from the one file you checked is all that is needed.

The `export` line puts the folder on your path for this Terminal window. To keep it for later
windows, add the same line to `~/.zshrc`.

## 5. Check it runs

```bash
abri version
```

It prints `abri 0.1.0-rc.3+` followed by the commit it was built from. To use it, see
[Using Abri](usage.md). To update or remove it, see [Update](update.md) and [Remove](removal.md).
