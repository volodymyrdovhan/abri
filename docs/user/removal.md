# Remove Abri

This page describes Abri 0.1.0-rc.3.

Abri keeps three things: the binary, the reports you asked it to write, and the saved scans. Remove
what you no longer want.

<!-- rehearse: removal -->
```bash
mv ~/.local/bin/abri ~/.Trash/abri-binary
mv ~/Library/Application\ Support/abri ~/.Trash/abri-saved-scans
mv report.html report.json ~/.Trash/
```

The first line removes the binary. The second removes the saved scans (the state directory). Both
go to the Bin under different names, so they cannot overwrite each other. If you set
`ABRI_STATE_DIR`, remove that folder instead. The third moves the report files from
[Using Abri](usage.md); skip it if you wrote none, and move any other report you wrote the same
way: Abri never deletes a report itself.

If you added `export PATH="$HOME/.local/bin:$PATH"` to `~/.zshrc` only for Abri, you can remove
that line too. Abri changes nothing else on your Mac: it creates no launch agent, no login item
and no setting.
