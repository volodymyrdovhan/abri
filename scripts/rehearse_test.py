#!/usr/bin/env python3
"""Tests for the extraction in scripts/rehearse.py (spec FR-704, FR-707, SC-706).

The rehearsal itself installs and scans (make rehearse-local, and the release workflow's runners);
these tests check, in the dev container, that it runs exactly the documentation's marked blocks and that
the documentation keeps its promises about the Gatekeeper step. Run: make rehearse-test.
"""

import io
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import rehearse as rh  # noqa: E402

DOCS = os.path.join(HERE, "..", "docs", "user")


def page(blocks, name="install.md"):
    return name, "".join("# t\n\ntext\n\n%s\n" % b for b in blocks)


class Docs:
    def __init__(self, pages):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = self._tmp.name
        for name, text in pages:
            with open(os.path.join(self.dir, name), "w", encoding="utf-8") as f:
                f.write(text)

    def close(self):
        self._tmp.cleanup()


class RehearseTests(unittest.TestCase):
    def docs(self, *pages):
        d = Docs(pages)
        self.addCleanup(d.close)
        return d.dir

    def test_the_real_documentation_yields_the_expected_steps_in_page_order(self):
        steps = [(p, s) for p, s, _ in rh.extract(DOCS)]
        self.assertEqual(
            steps,
            [
                ("install.md", "install-vars"),
                ("install.md", "install-check"),
                ("install.md", "install-check-linux"),
                ("install.md", "install-gatekeeper"),
                ("install.md", "install-place"),
                ("install.md", "install-place-linux"),
                ("usage.md", "usage-version"),
                ("usage.md", "usage-scan"),
                ("usage.md", "usage-rescan"),
                ("usage.md", "usage-diff"),
                ("removal.md", "removal"),
                ("removal.md", "removal-linux"),
            ],
        )

    def test_only_marked_blocks_are_run(self):
        d = self.docs(page(["```bash\ncd ~/Downloads\n```", "<!-- rehearse: a-step -->\n```bash\necho one\n```", "```text\nnot code\n```"]))
        self.assertEqual([(s, c) for _, s, c in rh.extract(d)], [("a-step", "echo one")])

    def test_a_marker_without_a_bash_block_is_an_error(self):
        for body in ("<!-- rehearse: lost -->\n\nno block here", "<!-- rehearse: lost -->\n```text\nx\n```"):
            with self.subTest(body=body), self.assertRaises(SystemExit) as raised:
                rh.extract(self.docs(page([body])))
            self.assertEqual(raised.exception.code, 2)

    def test_a_step_marked_twice_is_an_error(self):
        block = "<!-- rehearse: same -->\n```bash\necho x\n```"
        with self.assertRaises(SystemExit):
            rh.extract(self.docs(page([block, block])))

    def test_steps_run_in_page_order_not_file_order(self):
        d = self.docs(
            page(["<!-- rehearse: late -->\n```bash\ntrue\n```"], name="removal.md"),
            page(["<!-- rehearse: early -->\n```bash\ntrue\n```"], name="install.md"),
        )
        self.assertEqual([s for _, s, _ in rh.extract(d)], ["early", "late"])

    def test_the_quarantine_mark_is_removed_only_after_the_checks_and_only_in_the_place_block(self):
        blocks = {s: c for _, s, c in rh.extract(DOCS)}
        order = [s for _, s, _ in rh.extract(DOCS)]
        for step, code in blocks.items():
            if "com.apple.quarantine" in code:
                self.assertEqual(step, "install-place")
        self.assertLess(order.index("install-check"), order.index("install-place"))
        self.assertLess(order.index("install-gatekeeper"), order.index("install-place"))
        self.assertIn("xattr -d com.apple.quarantine \"$ABRI\"", blocks["install-place"], "it names the one file")
        self.assertIn("shasum -a 256 -c", blocks["install-check"])
        self.assertIn("gh attestation verify", blocks["install-check"])
        self.assertIn("--signer-workflow", blocks["install-check"])

    def test_the_linux_blocks_check_the_same_two_things_before_placing_the_file(self):
        blocks = {s: c for _, s, c in rh.extract(DOCS)}
        order = [s for _, s, _ in rh.extract(DOCS)]
        self.assertLess(order.index("install-check-linux"), order.index("install-place-linux"))
        self.assertIn("sha256sum -c", blocks["install-check-linux"])
        attest = blocks["install-check"].splitlines()[-1]
        self.assertEqual(blocks["install-check-linux"].splitlines()[-1], attest)
        for step in rh.PER_SYSTEM:
            self.assertIn(step + "-linux", blocks)

    def test_the_documentation_never_switches_gatekeeper_off(self):
        rh.check_docs(DOCS)
        for bad in rh.FORBIDDEN_IN_DOCS:
            d = self.docs(page(["run %s now" % bad]))
            with self.subTest(bad=bad), self.assertRaises(SystemExit) as raised:
                rh.check_docs(d)
            self.assertEqual(raised.exception.code, 1)

    def test_removal_moves_files_and_deletes_nothing(self):
        blocks = {s: c for _, s, c in rh.extract(DOCS)}
        for step, target in (("removal", "~/.Trash/"), ("removal-linux", "~/abri-removed/")):
            self.assertNotIn("rm ", blocks[step])
            self.assertIn(target, blocks[step])

    def test_documentation_blocks_run_as_in_a_terminal(self):
        run = object.__new__(rh.Rehearsal)
        run.home = "/nowhere"
        self.assertEqual(run.env()["GH_FORCE_TTY"], "120")

    def test_the_rehearsal_refuses_to_run_on_another_system(self):
        with mock.patch.object(sys, "platform", "win32"), mock.patch.object(sys, "stderr", io.StringIO()) as err:
            with self.assertRaises(SystemExit) as raised:
                rh.main(["run", "--assets", HERE])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("macOS and Linux", err.getvalue())

class DraftJobTests(unittest.TestCase):
    def test_the_draft_update_names_its_tag(self):
        # A draft updated without tag_name can lose it, and the next run then creates a second draft.
        with open(os.path.join(HERE, "..", ".github", "workflows", "release.yml"), encoding="utf-8") as f:
            patches = [line for line in f if "-X PATCH" in line and "/releases/" in line]
        self.assertEqual(len(patches), 1)
        self.assertIn('-f tag_name="$TAG"', patches[0])


if __name__ == "__main__":
    unittest.main(verbosity=1)
