# Remove Abri

This page describes Abri 0.1.0-rc.3.

Abri keeps three things: the binary, the reports you asked it to write, and the saved scans. Remove
what you no longer want.

If you installed with Homebrew, remove the binary with `brew uninstall abri` instead of the
`abri-binary` line below; the rest is the same.

On macOS:

<!-- rehearse: removal -->
```bash
mv ~/.local/bin/abri ~/.Trash/abri-binary
mv ~/Library/Application\ Support/abri ~/.Trash/abri-saved-scans
mv report.html report.json ~/.Trash/
```

On Linux:

<!-- rehearse: removal-linux -->
```bash
mkdir -p ~/abri-removed
mv ~/.local/bin/abri ~/abri-removed/abri-binary
mv ~/.abri ~/abri-removed/abri-saved-scans
mv report.html report.json ~/abri-removed/
```

The line with `abri-binary` removes the binary. The line with `abri-saved-scans` removes the saved
scans (the state directory). On a Mac both go to the Bin; on Linux they go to `~/abri-removed`,
which you can delete once you are sure. They are moved under different names, so they cannot
overwrite each other. If you set `ABRI_STATE_DIR`, remove that folder instead. The last line moves the report files from
[Using Abri](usage.md); skip it if you wrote none, and move any other report you wrote the same
way: Abri never deletes a report itself.

If you added `export PATH="$HOME/.local/bin:$PATH"` to your shell's start-up file only for Abri, you
can remove that line too. Abri changes nothing else on your computer: it creates no launch agent, no login item
and no setting.
