#!/usr/bin/env python3
"""Pre-publication check of a git repository (spec FR-710, FR-717).

Before a repository is made public, this searches everything a clone can reach for what should
not be public: every blob of every commit in the complete ref set, every commit's metadata, every
path and every ref name. It never prints a matched value. A hit is shown as a detector ID, a
commit, a locator (the path or ref name with every match replaced by [ID], then escaped) and a
12-character fingerprint (the start of the SHA-256 of the value) that the maintainer decides on.

  prepublish.py scan [--repo DIR] [--policy FILE] [--expect-commit SHA]

It checks the clone it is given: every ref it holds, so a clone of the public repository should be
fetched with every branch and tag. It is run on the public snapshot (scripts/snapshot.py), which is
one commit, before the first push and again by the public repository's CI. `--expect-commit` fails
unless HEAD is that commit. The policy file holds the allowlist and the binary review manifest; it
holds hashes and paths, never a value.

Standard library only. Exit status: 0 nothing outside the policy, 1 hits or an unexpected commit,
2 usage or policy error. The script reads git objects and writes nothing.
"""

import argparse
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys

CATALOGUE = 1

# Detector sources. The token types below are listed on GitHub's supported secret scanning patterns
# page (https://docs.github.com/en/code-security/secret-scanning/introduction/supported-secret-scanning-patterns);
# each shape is the provider's published prefix convention as read on 2026-11-22. GitHub's token
# prefixes: https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github#githubs-token-formats
# AWS access key ID prefixes: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html
# A shape the providers change is a gap the record names.
SCOPES = ("content", "path", "ref", "metadata")
ALL = frozenset(SCOPES)
TEXT_ONLY = frozenset(("content", "metadata"))

# (id, pattern, scopes, group, normalise)
DETECTORS = [
    ("KEY-001", r"-----BEGIN (?:RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----", TEXT_ONLY, 0, None),
    ("KEY-002", r"-----BEGIN OPENSSH PRIVATE KE[Y]-----", TEXT_ONLY, 0, None),
    ("TOK-GH-001", r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b", ALL, 0, None),
    ("TOK-GH-002", r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b", ALL, 0, None),
    ("TOK-NPM-001", r"\bnpm_[A-Za-z0-9]{36}\b", ALL, 0, None),
    ("TOK-PYPI-001", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}", ALL, 0, None),
    ("TOK-AWS-001", r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}\b", ALL, 0, None),
    ("TOK-GCP-001", r'"type"\s*:\s*"service_account"', TEXT_ONLY, 0, None),
    ("TOK-ANT-001", r"\bsk-ant-[A-Za-z0-9_\-]{20,}", ALL, 0, None),
    ("TOK-OAI-001", r"\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_\-]{32,}", ALL, 0, None),
    ("MAIL-001", r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b", ALL, 0, str.lower),
    ("HOME-001", r"(?<![A-Za-z0-9_])/(?:Users|home)/[A-Za-z0-9._\-]+", ALL, 0, None),
    ("CFG-001", r"(?<![A-Za-z0-9_])\.claude-[A-Za-z0-9_\-]+", ALL, 0, None),
    (
        "SEC-001",
        r"""(?i)\b(?:password|passwd|secret|token|api[_-]?key)\b["']?\s*[:=]\s*["']?([^\s"'<>${}\[\]()`,;]{8,})""",
        TEXT_ONLY,
        1,
        None,
    ),
]
COMPILED = [(i, re.compile(p), s, g, n) for i, p, s, g, n in DETECTORS]

# Tracked files named like local state (FILE-002).
LOCAL_STATE_NAMES = (".env", "*.local.json", "id_rsa", "id_ed25519", "*.pem", "*.p12")

MAX_SCAN_BYTES = 16 * 1024 * 1024
NUL_WINDOW = 8192

# A file is not text when it has a NUL byte in its first 8 KiB, starts with the magic number of a
# common binary format (a PDF can have no NUL byte early), or is too large to scan. Text that is not
# valid UTF-8 is still text: it is scanned with replacement characters.
BINARY_MAGIC = (
    b"%PDF-", b"\x89PNG", b"GIF87a", b"GIF89a", b"\xff\xd8\xff", b"PK\x03\x04", b"\x1f\x8b",
    b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe", b"wOFF", b"wOF2", b"OTTO", b"Rar!", b"7z\xbc\xaf", b"BZh",
)


def is_binary(data):
    return len(data) > MAX_SCAN_BYTES or b"\0" in data[:NUL_WINDOW] or data.startswith(BINARY_MAGIC)


def die(message):
    """A problem that stops the run (not a finding): exit status 2."""
    print("prepublish: " + message, file=sys.stderr)
    sys.exit(2)


def esc(text):
    """Escape for a terminal or a log: printable ASCII stays, every other byte becomes \\xNN."""
    out = []
    for b in text.encode("utf-8", "surrogateescape"):
        if b == 0x5C:
            out.append("\\\\")
        elif 0x20 <= b < 0x7F:
            out.append(chr(b))
        else:
            out.append("\\x%02x" % b)
    return "".join(out)


def fingerprint(value):
    return hashlib.sha256(value.encode("utf-8", "surrogateescape")).hexdigest()[:12]


def matches(text, scope):
    """Yield (detector ID, start, end, normalised value) for every detector that applies."""
    for ident, rx, scopes, group, norm in COMPILED:
        if scope not in scopes:
            continue
        for m in rx.finditer(text):
            value = m.group(group)
            if value is None:
                continue
            yield ident, m.start(group), m.end(group), (norm(value) if norm else value)


def redact(text, scope):
    """The text with every match replaced by [ID], then escaped."""
    spans = sorted((s, e, i) for i, s, e, _ in matches(text, scope))
    out, pos = [], 0
    for s, e, i in spans:
        if s < pos:
            continue
        out.append(text[pos:s])
        out.append("[%s]" % i)
        pos = e
    out.append(text[pos:])
    return esc("".join(out))


class Git:
    def __init__(self, repo):
        self.repo = repo

    def run(self, *args, stdin=None, check=True):
        cmd = ["git", "-c", "safe.directory=*", "-C", self.repo, *args]
        done = subprocess.run(cmd, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if check and done.returncode != 0:
            die("git %s failed: %s" % (args[0], done.stderr.decode("utf-8", "replace").strip()))
        return done

    def text(self, *args):
        return self.run(*args).stdout.decode("utf-8", "surrogateescape")

    def blobs(self):
        return BlobReader(self.repo)


class BlobReader:
    def __init__(self, repo):
        self.proc = subprocess.Popen(
            ["git", "-c", "safe.directory=*", "-C", repo, "cat-file", "--batch"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )

    def read(self, sha):
        self.proc.stdin.write(sha.encode() + b"\n")
        self.proc.stdin.flush()
        header = self.proc.stdout.readline().split()
        if len(header) != 3:
            die("object %s is missing from the repository" % sha)
        size = int(header[2])
        data = self.proc.stdout.read(size)
        self.proc.stdout.read(1)
        return data

    def close(self):
        self.proc.stdin.close()
        self.proc.wait()


def glob_regex(pattern):
    """A path glob where ** crosses folders and * does not."""
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out += "(?:.*/)?"
            i += 3
        elif pattern.startswith("**", i):
            out += ".*"
            i += 2
        elif pattern[i] == "*":
            out += "[^/]*"
            i += 1
        elif pattern[i] == "?":
            out += "[^/]"
            i += 1
        else:
            out += re.escape(pattern[i])
            i += 1
    return re.compile("^" + out + "$")


class Policy:
    def __init__(self, path):
        try:
            with open(path, encoding="utf-8") as f:
                doc = json.load(f)
        except (OSError, ValueError) as err:
            die("cannot read the policy %s: %s" % (path, err))
        if doc.get("catalogue") != CATALOGUE:
            die("the policy is for catalogue %r, this script is catalogue %d" % (doc.get("catalogue"), CATALOGUE))
        self.allow = {(a["detector"], a.get("scope"), a["fingerprint"]) for a in doc.get("allow", [])}
        self.allow_paths = [(a["detector"], glob_regex(a["glob"])) for a in doc.get("allow_paths", [])]
        self.reviews = {(r["blob"], r["path"]) for r in doc.get("binary_reviews", [])}

    def allowed(self, detector, scope, fp, path=None):
        if (detector, scope, fp) in self.allow or (detector, None, fp) in self.allow:
            return True
        return path is not None and any(d == detector and rx.match(path) for d, rx in self.allow_paths)


def history(git):
    """The commits, oldest first, and every distinct (blob, path) with the first commit that has it."""
    commits = git.text("rev-list", "--all", "--date-order", "--reverse").split()
    pairs = {}
    for commit in commits:
        listing = git.run("ls-tree", "-r", "-z", "--full-tree", commit).stdout
        for entry in listing.split(b"\0"):
            if not entry:
                continue
            meta, _, path = entry.partition(b"\t")
            mode, kind, sha = meta.decode().split()
            if kind != "blob":
                continue
            key = (sha, path.decode("utf-8", "surrogateescape"))
            pairs.setdefault(key, commit)
    return commits, pairs


def ignored_paths(git, paths):
    """The paths a .gitignore rule of the work tree matches, whether or not they are tracked now.

    The scanning user's own excludes file is switched off: it is not part of what gets published.
    """
    if not paths:
        return set()
    done = git.run("-c", "core.excludesFile=/dev/null", "check-ignore","--no-index", "-z", "--stdin", stdin="\0".join(paths).encode("utf-8", "surrogateescape") + b"\0", check=False)
    if done.returncode not in (0, 1):
        die("git check-ignore failed: %s" % done.stderr.decode("utf-8", "replace").strip())
    return {p.decode("utf-8", "surrogateescape") for p in done.stdout.split(b"\0") if p}


def local_state(path):
    base = path.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatchcase(base, pattern) for pattern in LOCAL_STATE_NAMES)


class Report:
    def __init__(self, policy):
        self.policy = policy
        self.hits = {}
        self.total = {}
        self.allowed = {}

    def add(self, detector, scope, commit, locator, value_fp, path=None, line=None):
        self.total[detector] = self.total.get(detector, 0) + 1
        if self.policy.allowed(detector, scope, value_fp, path):
            self.allowed[detector] = self.allowed.get(detector, 0) + 1
            return
        key = (detector, scope, commit, locator, value_fp)
        if key not in self.hits:
            self.hits[key] = line

    def lines(self):
        for (detector, scope, commit, locator, fp), line in sorted(self.hits.items()):
            where = locator if line is None else "%s:%d" % (locator, line)
            yield "HIT\t%s\t%s\t%s\t%s\t%s" % (detector, scope, commit[:12], where, fp)


def scan(args):
    policy = Policy(args.policy)
    git = Git(args.repo)
    report = Report(policy)
    commits, pairs = history(git)
    refs = git.text("for-each-ref", "--format=%(refname)").splitlines()
    unique = {}
    for (sha, path), commit in pairs.items():
        unique.setdefault(sha, (commit, path))

    out = ["prepublish catalogue %d" % CATALOGUE, "refs: %d, commits: %d, blobs: %d, paths: %d" % (len(refs), len(commits), len(unique), len(pairs))]
    failed = False
    if args.expect_commit:
        head = git.text("rev-parse", "HEAD").strip()
        out.append("head: %s" % head)
        if head != args.expect_commit:
            out.append("COMMIT-MISMATCH: HEAD is not the recorded commit (expected %s)" % args.expect_commit)
            failed = True

    # Content: each distinct blob once, attributed to the first commit and path it appears in.
    reader = git.blobs()
    nontext = set()
    for sha, (commit, path) in unique.items():
        data = reader.read(sha)
        if is_binary(data):
            nontext.add(sha)
            continue
        text = data.decode("utf-8", "replace")
        seen = set()
        for ident, start, _, value in matches(text, "content"):
            fp = fingerprint(value)
            if (ident, fp) in seen:
                continue
            seen.add((ident, fp))
            report.add(ident, "content", commit, redact(path, "path"), fp, path, text.count("\n", 0, start) + 1)
    reader.close()

    # Paths: every distinct path, with the .gitignore and local-state detectors.
    all_paths = sorted({path for _, path in pairs})
    ignored = ignored_paths(git, all_paths)
    first_commit = {}
    for (_, path), commit in pairs.items():
        first_commit.setdefault(path, commit)
    for path in all_paths:
        commit = first_commit[path]
        for ident, _, _, value in matches(path, "path"):
            report.add(ident, "path", commit, redact(path, "path"), fingerprint(value), path)
        if path in ignored:
            report.add("FILE-001", "path", commit, redact(path, "path"), fingerprint(path), path)
        if local_state(path):
            report.add("FILE-002", "path", commit, redact(path, "path"), fingerprint(path), path)

    # Non-text objects: every (blob, path) pair needs a review entry.
    reviewed = set()
    for (sha, path), commit in pairs.items():
        if sha in nontext:
            if (sha, path) in policy.reviews:
                reviewed.add((sha, path))
            else:
                report.add("BIN-001", "path", commit, redact(path, "path"), sha[:12], path)
    stale = sorted(policy.reviews - set(pairs))

    # Ref names.
    for ref in refs:
        for ident, _, _, value in matches(ref, "ref"):
            report.add(ident, "ref", "refs", "ref:" + redact(ref, "ref"), fingerprint(value))

    # Commit metadata and annotated tags. Git objects hold no NUL byte, so NUL separates the fields
    # and a message with any other control byte cannot shift the records.
    fields = ("author-name", "author-email", "committer-name", "committer-email", "message")
    items = git.run("log", "--all", "-z", "--format=%H%x00%an%x00%ae%x00%cn%x00%ce%x00%B").stdout.split(b"\0")
    if items and not items[-1]:
        items.pop()
    if len(items) % 6:
        die("the commit metadata did not parse into whole records")
    for i in range(0, len(items), 6):
        parts = [x.decode("utf-8", "replace") for x in items[i : i + 6]]
        for field, text in zip(fields, parts[1:]):
            for ident, _, _, value in matches(text, "metadata"):
                report.add(ident, "metadata", parts[0], "metadata:" + field, fingerprint(value))
    items = git.run("for-each-ref", "refs/tags", "--format=%(objecttype)%00%(objectname)%00%(taggername)%00%(taggeremail)%00%(contents)%00").stdout.split(b"\0")
    if items and not items[-1].strip():
        items.pop()
    if len(items) % 5:
        die("the tag metadata did not parse into whole records")
    for i in range(0, len(items), 5):
        parts = [x.decode("utf-8", "replace") for x in items[i : i + 5]]
        if parts[0].strip() != "tag":
            continue
        for field, text in zip(("tagger-name", "tagger-email", "message"), parts[2:]):
            for ident, _, _, value in matches(text, "metadata"):
                report.add(ident, "metadata", parts[1], "metadata:tag-" + field, fingerprint(value))

    out += list(report.lines())
    for blob, path in stale:
        out.append("STALE\t%s\t%s" % (blob[:12], esc(path)))
    for ident in sorted(report.total):
        out.append("SUMMARY\t%s\tfound %d\tallowlisted %d" % (ident, report.total[ident], report.allowed.get(ident, 0)))
    if report.hits:
        failed = True
        out.append("RESULT: %d hit(s) outside the policy" % len(report.hits))
    elif not failed:
        out.append("RESULT: ok, nothing outside the policy")
    print("\n".join(out))
    return 1 if failed else 0


def main(argv):
    here = os.path.dirname(os.path.abspath(__file__))
    parser = argparse.ArgumentParser(prog="prepublish.py", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    scanner = sub.add_parser("scan")
    scanner.add_argument("--repo", default=".")
    scanner.add_argument("--policy", default=os.path.join(here, "prepublish-policy.json"))
    scanner.add_argument("--expect-commit")
    scanner.set_defaults(run=scan)
    args = parser.parse_args(argv)
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
