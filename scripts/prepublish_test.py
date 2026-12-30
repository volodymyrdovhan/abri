#!/usr/bin/env python3
"""Tests for scripts/prepublish.py (spec FR-710, FR-717, SC-709, NFR-704).

Every case builds throwaway repositories in a temporary folder. Planted secrets and addresses are
assembled at run time from fragments, so no complete token, key header or address sits in this
repository. Run it in the dev container: make prepublish-test.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "prepublish.py")
sys.dont_write_bytecode = True
sys.path.insert(0, HERE)
import prepublish as pp  # noqa: E402

AUTHOR = "maintainer@" + "allowed.example"

# detector ID: (planted value, a look-alike that must not match)
PLANTS = {
    "KEY-001": ("-----BEGIN " + "RSA PRIVATE KEY-----", "-----BEGIN PUBLIC KEY-----"),
    "KEY-002": ("-----BEGIN " + "OPENSSH PRIVATE KEY-----", "-----BEGIN OPENSSH PUBLIC KEY-----"),
    "TOK-GH-001": ("ghp" + "_" + "x1" * 18, "ghp" + "_" + "x1" * 5),
    "TOK-GH-002": ("github" + "_pat_" + "A1" * 15, "github" + "_pat_" + "short"),
    "TOK-NPM-001": ("npm" + "_" + "a1" * 18, "npm" + "_" + "a1" * 17),
    "TOK-PYPI-001": ("pypi-" + "AgEIcHlwaS5vcmc" + "A" * 60, "pypi-" + "AgEIcHlwaS5vcmc" + "A" * 10),
    "TOK-AWS-001": ("AK" + "IA" + "ABCDEFGHIJ123456", "AK" + "IA" + "ABC"),
    "TOK-GCP-001": ('"type": "service_' + 'account"', '"type": "user"'),
    "TOK-ANT-001": ("sk-" + "ant-" + "api03-" + "a1" * 15, "sk-" + "ant-" + "short"),
    "TOK-OAI-001": ("sk-" + "proj-" + "a1" * 16, "sk-" + "a1" * 3),
    "MAIL-001": ("person" + "@" + "planted.example", "tool" + "@" + "latest"),
    "HOME-001": ("/" + "Users" + "/planted", "/usr/local/bin"),
    "CFG-001": (".claude" + "-planted", ".claude/settings.json"),
    "SEC-001": ("pass" + "word = " + "hunter2" * 2, "pass" + "word = " + "${VALUE_FROM_ENV}"),
}


def git_env(n):
    return {
        "PATH": os.environ["PATH"],
        "HOME": os.environ.get("TMPDIR", "/tmp"),
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_AUTHOR_NAME": "Maintainer",
        "GIT_AUTHOR_EMAIL": AUTHOR,
        "GIT_COMMITTER_NAME": "Maintainer",
        "GIT_COMMITTER_EMAIL": AUTHOR,
        "GIT_AUTHOR_DATE": "%d +0000" % (1700000000 + n),
        "GIT_COMMITTER_DATE": "%d +0000" % (1700000000 + n),
    }


class Repo:
    """A work repository, optionally with a bare origin."""

    def __init__(self, root, name="work", origin=False):
        self.root = root
        self.dir = os.path.join(root, name)
        self.n = 0
        os.makedirs(self.dir)
        self.git("init", "-q", "-b", "main")
        self.origin = None
        if origin:
            self.origin = os.path.join(root, name + "-origin.git")
            subprocess.run(["git", "init", "-q", "--bare", "-b", "main", self.origin], check=True, env=git_env(0))
            self.git("remote", "add", "origin", self.origin)

    def git(self, *args, author=None):
        self.n += 1
        env = git_env(self.n)
        if author:
            env["GIT_AUTHOR_EMAIL"] = author
        done = subprocess.run(["git", "-C", self.dir, *args], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if done.returncode != 0:
            raise AssertionError("git %s failed: %s" % (" ".join(args), done.stderr.decode()))
        return done.stdout.decode("utf-8", "replace").strip()

    def write(self, path, content):
        full = os.path.join(self.dir, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as f:
            f.write(content if isinstance(content, bytes) else content.encode("utf-8"))

    def commit(self, files=None, message="change", author=None):
        for path, content in (files or {}).items():
            self.write(path, content)
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message, author=author)
        return self.git("rev-parse", "HEAD")

    def blob(self, path):
        return self.git("rev-parse", "HEAD:" + path)

    def policy(self, allow=(), allow_paths=(), reviews=(), catalogue=pp.CATALOGUE):
        base = [{"detector": "MAIL-001", "scope": "metadata", "fingerprint": pp.fingerprint(AUTHOR)}]
        path = os.path.join(self.root, "policy-%d.json" % self.n)
        with open(path, "w") as f:
            json.dump({"catalogue": catalogue, "allow": base + list(allow), "allow_paths": list(allow_paths), "binary_reviews": list(reviews)}, f)
        return path

    def scan(self, policy=None, *extra, secrets=()):
        cmd = [sys.executable, SCRIPT, "scan", "--repo", self.dir, "--policy", policy or self.policy(), *extra]
        done = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out = done.stdout.decode("utf-8", "surrogateescape")
        err = done.stderr.decode("utf-8", "surrogateescape")
        for secret in secrets:
            assert secret not in out + err, "the output holds a planted value: %r" % secret[:6]
        hits = [line.split("\t") for line in out.splitlines() if line.startswith("HIT\t")]
        return done.returncode, hits, out, err


class PublishCheck(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def repo(self, **kw):
        return Repo(self.root, name="r%d" % len(os.listdir(self.root)), **kw)

    # One planted case and one counterexample per detector ID, in every scope it applies to.
    def test_every_detector_finds_its_plant_and_not_its_counterexample(self):
        self.assertEqual(sorted(PLANTS), sorted(d[0] for d in pp.DETECTORS), "a detector has no planted case")
        for ident, _, scopes, _, _ in pp.DETECTORS:
            planted, counter = PLANTS[ident]
            for label, value, want in (("plant", planted, True), ("counterexample", counter, False)):
                with self.subTest(detector=ident, case=label):
                    r = self.repo()
                    files = {}
                    if "content" in scopes:
                        files["a.txt"] = "before %s after\n" % value
                    if "path" in scopes:
                        files["x-%s/f.txt" % value] = "plain\n"
                    message = "note %s" % value if "metadata" in scopes else "note"
                    r.commit(files or {"keep.txt": "plain\n"}, message=message)
                    if "ref" in scopes:
                        r.git("branch", "x-%s" % value)
                    rc, hits, out, _ = r.scan(secrets=[planted])
                    found = sorted({(h[1], h[2]) for h in hits})
                    if want:
                        self.assertEqual(found, sorted((ident, s) for s in scopes), out)
                        self.assertEqual(rc, 1)
                    else:
                        self.assertEqual(found, [], out)
                        self.assertEqual(rc, 0, out)

    def test_author_and_committer_addresses_are_checked(self):
        r = self.repo()
        r.commit({"a.txt": "x\n"}, author="leak" + "@" + "planted.example")
        rc, hits, out, _ = r.scan()
        self.assertEqual({(h[1], h[2], h[4]) for h in hits}, {("MAIL-001", "metadata", "metadata:author-email")}, out)

    def test_separator_bytes_in_a_message_do_not_hide_a_later_value(self):
        r = self.repo()
        r.commit({"a.txt": "x\n"}, message="start\x1e\x1fmiddle\x1e" + "leak" + "@" + "planted.example")
        r.git("tag", "-a", "-m", "tag\x1e\x1f" + "tagleak" + "@" + "planted.example", "v1")
        rc, hits, out, _ = r.scan()
        self.assertEqual({(h[1], h[2], h[4]) for h in hits}, {("MAIL-001", "metadata", "metadata:message"), ("MAIL-001", "metadata", "metadata:tag-message")}, out)

    def test_the_allowlist_is_by_fingerprint(self):
        r = self.repo()
        planted = PLANTS["MAIL-001"][0]
        r.commit({"a.txt": "mail %s\n" % planted})
        rc, hits, _, _ = r.scan()
        self.assertEqual(rc, 1)
        allow = [{"detector": "MAIL-001", "scope": "content", "fingerprint": pp.fingerprint(planted)}]
        rc, hits, out, _ = r.scan(r.policy(allow=allow))
        self.assertEqual((rc, hits), (0, []), out)
        self.assertIn("SUMMARY\tMAIL-001\tfound 3\tallowlisted 3", out)
        # The same fingerprint under another detector or scope does not allow it.
        other = [{"detector": "MAIL-001", "scope": "path", "fingerprint": pp.fingerprint(planted)}]
        self.assertEqual(r.scan(r.policy(allow=other))[0], 1)

    def test_the_complete_ref_set_is_searched_and_a_partial_clone_is_not(self):
        r = self.repo(origin=True)
        token = PLANTS["TOK-GH-001"][0]
        r.commit({"main.txt": "plain\n"})
        r.git("push", "-q", "origin", "main")
        r.git("checkout", "-q", "-b", "side")
        r.commit({"side.txt": "tok %s\n" % token})
        r.git("tag", "-a", "-m", "release %s" % token, "v1")
        r.git("push", "-q", "origin", "side", "v1")
        r.git("checkout", "-q", "main")
        r.git("checkout", "-q", "-b", "prsrc")
        r.commit({"pull.txt": "tok again %s\n" % token})
        r.git("push", "-q", "origin", "HEAD:refs/pull/1/head")

        partial = os.path.join(self.root, "partial")
        subprocess.run(["git", "clone", "-q", "--single-branch", "--no-tags", "--branch", "main", r.origin, partial], check=True, env=git_env(0))
        full = Repo.__new__(Repo)
        full.root, full.dir, full.n, full.origin = self.root, os.path.join(self.root, "full"), 100, r.origin
        subprocess.run(["git", "clone", "-q", r.origin, full.dir], check=True, env=git_env(0))
        full.git("fetch", "-q", "origin", "+refs/heads/*:refs/remotes/origin/*", "+refs/tags/*:refs/tags/*", "+refs/pull/*:refs/remotes/origin/pull/*")

        part = Repo.__new__(Repo)
        part.root, part.dir, part.n, part.origin = self.root, partial, 200, r.origin
        rc, hits, out, _ = part.scan(r.policy())
        self.assertEqual((rc, hits), (0, []), "a main-only clone cannot see the other refs: " + out)

        rc, hits, out, _ = full.scan(r.policy(), secrets=[token])
        places = sorted(h[4].split(":")[0] for h in hits if h[1] == "TOK-GH-001")
        self.assertEqual(places, ["metadata", "pull.txt", "side.txt"], out)

    def test_a_blob_at_two_paths_is_reported_once_at_its_first_commit_and_path(self):
        r = self.repo()
        token = PLANTS["TOK-NPM-001"][0]
        first = r.commit({"a.txt": "t %s\n" % token})
        r.commit({"b/b.txt": "t %s\n" % token})
        r.commit({"a.txt": "changed\n"})
        rc, hits, out, _ = r.scan()
        mine = [h for h in hits if h[1] == "TOK-NPM-001"]
        self.assertEqual(len(mine), 1, out)
        self.assertEqual(mine[0][3], first[:12])
        self.assertEqual(mine[0][4], "a.txt:1")

    def test_a_file_tracked_before_its_ignore_rule_is_found(self):
        r = self.repo()
        r.commit({"local.cfg": "x\n", "keep.cfg": "y\n", "other.txt": "z\n"})
        r.commit({".gitignore": "*.cfg\n!keep.cfg\n"})
        rc, hits, out, _ = r.scan()
        self.assertEqual({(h[1], h[4]) for h in hits}, {("FILE-001", "local.cfg")}, out)
        allow = [{"detector": "FILE-001", "glob": "*.cfg"}]
        self.assertEqual(r.scan(r.policy(allow_paths=allow))[:2], (0, []))

    def test_the_users_own_excludes_file_does_not_count(self):
        r = self.repo()
        r.commit({"local.cfg": "x\n"})
        home = os.path.join(self.root, "home")
        os.makedirs(os.path.join(home, ".config", "git"))
        with open(os.path.join(home, ".config", "git", "ignore"), "w") as f:
            f.write("*.cfg\n")
        with mock.patch.dict(os.environ, {"HOME": home, "XDG_CONFIG_HOME": os.path.join(home, ".config")}):
            rc, hits, out, _ = r.scan()
        self.assertEqual((rc, hits), (0, []), out)

    def test_local_state_names_are_found(self):
        r = self.repo()
        r.commit({".env": "A=1\n", "a/b.local.json": "{}\n", ".env.example": "A=\n", "id_ed25519": "x\n", "t/key.pem": "x\n"})
        rc, hits, out, _ = r.scan()
        self.assertEqual(sorted(h[4] for h in hits if h[1] == "FILE-002"), [".env", "a/b.local.json", "id_ed25519", "t/key.pem"], out)

    def test_invalid_utf8_around_a_value_still_finds_it(self):
        r = self.repo()
        token = PLANTS["TOK-ANT-001"][0]
        r.commit({"a.txt": b"\xff\xfe junk " + token.encode() + b" \xff\xfe\n"})
        rc, hits, out, _ = r.scan(secrets=[token])
        self.assertEqual({h[1] for h in hits}, {"TOK-ANT-001"}, out)

    def test_every_non_text_pair_needs_a_review_entry(self):
        r = self.repo()
        r.commit({"data.bin": b"\x00\x01\x02 binary", "copy/data.bin": b"\x00\x01\x02 binary", "doc.pdf": b"%PDF-1.6\r%\xe2\xe3 no nul bytes here"})
        blob, pdf = r.blob("data.bin"), r.blob("doc.pdf")
        rc, hits, out, _ = r.scan()
        self.assertEqual(sorted(h[4] for h in hits if h[1] == "BIN-001"), ["copy/data.bin", "data.bin", "doc.pdf"], out)

        one = [{"blob": blob, "path": "data.bin"}, {"blob": pdf, "path": "doc.pdf"}]
        rc, hits, out, _ = r.scan(r.policy(reviews=one))
        self.assertEqual([h[4] for h in hits if h[1] == "BIN-001"], ["copy/data.bin"], "the second path of one blob needs its own entry: " + out)

        both = one + [{"blob": blob, "path": "copy/data.bin"}]
        self.assertEqual(r.scan(r.policy(reviews=both))[:2], (0, []))

        # An entry for another blob at a path is stale, and does not review the new blob.
        changed = [{"blob": "0" * 40, "path": "data.bin"}] + both[1:]
        rc, hits, out, _ = r.scan(r.policy(reviews=changed))
        self.assertEqual([h[4] for h in hits if h[1] == "BIN-001"], ["data.bin"], out)
        self.assertIn("STALE\t%s\tdata.bin" % ("0" * 12), out)

    def test_the_expected_commit_pins_what_is_checked(self):
        r = self.repo()
        first = r.commit({"a.txt": "x\n"})
        rc, hits, out, _ = r.scan(r.policy(), "--expect-commit", first)
        self.assertEqual(rc, 0, out)
        self.assertIn("head: " + first, out)
        r.commit({"b.txt": "y\n"})
        rc, hits, out, _ = r.scan(r.policy(), "--expect-commit", first)
        self.assertEqual(rc, 1)
        self.assertIn("COMMIT-MISMATCH", out)

    def test_hostile_paths_and_refs_never_reach_the_output_raw(self):
        r = self.repo()
        token = PLANTS["TOK-GH-001"][0]
        hostile = "x-%s\x1b[31m\u202e\nend.txt" % token
        r.commit({"docs/" + hostile: "plain\n"}, message="m %s\x1b[31m" % token)
        r.git("branch", "x-%s" % token)
        rc, hits, out, err = r.scan(secrets=[token, token[-12:]])
        self.assertEqual(rc, 1)
        for forbidden in ("\x1b", "\u202e"):
            self.assertNotIn(forbidden, out + err)
        path_hits = [h for h in hits if h[2] == "path"]
        self.assertEqual(len(path_hits), 1, out)
        self.assertEqual(path_hits[0][4], "docs/x-[TOK-GH-001]\\x1b[31m\\xe2\\x80\\xae\\x0aend.txt")
        self.assertEqual([h[4] for h in hits if h[2] == "ref"], ["ref:refs/heads/x-[TOK-GH-001]"])
        for h in hits:
            self.assertEqual(len(h), 6, "a hit line must have exactly six fields: %r" % h)

    def test_a_policy_for_another_catalogue_is_refused(self):
        r = self.repo()
        r.commit({"a.txt": "x\n"})
        rc, hits, out, err = r.scan(r.policy(catalogue=pp.CATALOGUE + 1))
        self.assertEqual(rc, 2)
        self.assertIn("catalogue", err)

    def test_escape_and_redaction(self):
        self.assertEqual(pp.esc("a\\b\x1b\u202e\n"), "a\\\\b\\x1b\\xe2\\x80\\xae\\x0a")
        self.assertEqual(pp.redact("p/" + PLANTS["MAIL-001"][0] + "/q", "path"), "p/[MAIL-001]/q")
        self.assertEqual(pp.redact("a/" + PLANTS["TOK-GH-001"][0] + "-" + PLANTS["HOME-001"][0], "path"), "a/[TOK-GH-001]-[HOME-001]")

    def test_globs(self):
        rx = pp.glob_regex("testdata/**/.claude/settings.local.json")
        self.assertTrue(rx.match("testdata/a/b/.claude/settings.local.json"))
        self.assertTrue(rx.match("testdata/.claude/settings.local.json"))
        self.assertFalse(rx.match("other/.claude/settings.local.json"))
        self.assertFalse(pp.glob_regex("*.cfg").match("dir/x.cfg"))


if __name__ == "__main__":
    unittest.main(verbosity=1)
