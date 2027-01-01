# Install Abri

This page describes Abri 0.1.0-rc.3.

Abri runs on macOS, on Apple silicon and on Intel Macs, and on Linux, on x86-64 and arm64. Windows
and WSL are not supported. This is a pre-release. The Mac binaries are not signed by Apple and not
notarised, so macOS will not open one until you have checked it and allowed it. The steps below do
that, in this order. Do the checks before you allow or run anything.

## Install with Homebrew

On macOS or Linux with [Homebrew](https://brew.sh):

```bash
brew install volodymyrdovhan/tap/abri
abri version
```

Homebrew checks the download against the SHA-256 in the
[formula](https://github.com/volodymyrdovhan/homebrew-tap). It does not check the GitHub
attestation, and macOS does not ask about a file installed this way, although it is still not signed
by Apple. To check the attestation yourself, use the steps below instead.

## 1. Download

Open the [releases page](https://github.com/volodymyrdovhan/abri/releases) and download three
files from the release you want:

- The binary for your computer. On a Mac, `abri-darwin-arm64` for Apple silicon (M1 and later) or
  `abri-darwin-amd64` for an Intel Mac. On Linux, `abri-linux-amd64` for x86-64 or
  `abri-linux-arm64` for arm64. If you are not sure, run `uname -m` in a terminal: `arm64` or
  `aarch64` means arm64, and `x86_64` means x86-64.
- `SHA256SUMS`

Save them in one folder, for example your Downloads folder, and open a terminal in it:

```bash
cd ~/Downloads
```

The commands below pick the right file for your computer and name the repository:

<!-- rehearse: install-vars -->
```bash
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) ABRI=abri-darwin-arm64 ;;
  Darwin-x86_64) ABRI=abri-darwin-amd64 ;;
  Linux-x86_64) ABRI=abri-linux-amd64 ;;
  Linux-aarch64 | Linux-arm64) ABRI=abri-linux-arm64 ;;
  *) echo "there is no Abri binary for this system" >&2 ;;
esac
REPO=volodymyrdovhan/abri
```

## 2. Check the download

Two checks. The first shows the file is the one that was published, without damage. The second
shows it was built by this repository's release workflow on GitHub. Both must pass.

Both checks are in one block. The first line is the checksum and needs no extra tool. The second
line is the attestation and needs `gh`.

On macOS:

<!-- rehearse: install-check -->
```bash
grep "  $ABRI\$" SHA256SUMS | shasum -a 256 -c -
gh attestation verify "$ABRI" --repo "$REPO" --signer-workflow "$REPO/.github/workflows/release.yml"
```

On Linux:

<!-- rehearse: install-check-linux -->
```bash
grep "  $ABRI\$" SHA256SUMS | sha256sum -c -
gh attestation verify "$ABRI" --repo "$REPO" --signer-workflow "$REPO/.github/workflows/release.yml"
```

The first line must print the name of your file and `OK`, such as `abri-linux-amd64: OK`. If you do
not have the GitHub command line tool, `gh`, install it from
[cli.github.com](https://cli.github.com) (on a Mac also with `brew install gh`) and run
`gh auth login` once.
`gh attestation verify` must report that verification succeeded and name this repository and the
`release.yml` workflow.

**If either check fails, do not run the file.** Delete it, download it again, and check again. If
it fails twice, report it on the [issues page](https://github.com/volodymyrdovhan/abri/issues)
and say which check failed.

## 3. What macOS says about an unsigned file

On Linux, skip this step. On a Mac you can ask macOS what it thinks of the file:

<!-- rehearse: install-gatekeeper -->
```bash
spctl --assess --type execute "$ABRI"
```

macOS refuses it and prints `rejected`. That is expected: Apple has not seen this file. If you had
double-clicked it instead, macOS would have shown a dialog saying it cannot verify the file and
offering only to move it to the Bin. The checks in step 2 are what tell you the file is the
one built by this repository.

## 4. Allow this one file and put it on your path

On a Mac, a file you download in a browser carries a quarantine mark, which is what makes macOS refuse it.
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

On Linux there is no mark to remove. Make the file runnable and move it to a folder of your own:

<!-- rehearse: install-place-linux -->
```bash
chmod +x "$ABRI"
mkdir -p ~/.local/bin
mv "$ABRI" ~/.local/bin/abri
export PATH="$HOME/.local/bin:$PATH"
```

The `export` line puts the folder on your path for this terminal window. To keep it for later
windows, add the same line to your shell's start-up file, such as `~/.zshrc` on a Mac or
`~/.bashrc` on Linux.

## 5. Check it runs

```bash
abri version
```

It prints `abri 0.1.0-rc.3+` followed by the commit it was built from. To use it, see
[Using Abri](usage.md). To update or remove it, see [Update](update.md) and [Remove](removal.md).
