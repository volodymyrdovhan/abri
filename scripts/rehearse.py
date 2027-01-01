#!/usr/bin/env python3
"""Rehearse an install of Abri from the user documentation (spec FR-704, SC-706).

The rehearsal runs the command blocks of docs/user/ that are marked

    <!-- rehearse: step-id -->
    ```bash
    ...
    ```

in page order, so no step can use a command the documentation does not give. Where macOS and Linux
differ, the Linux block is marked with the same step id and -linux. Around them it only
sets up (a clean home, on macOS the quarantine mark a browser sets), checks what each step left, and runs the
negative case: a binary with one byte changed must fail both the checksum and the attestation
check. It is meant for a fresh macOS or Linux runner (the release workflow) and, with --local, for a
computer that has a locally built binary (no release, so no checksum, attestation or Gatekeeper
step).

  rehearse.py run --assets DIR [--docs DIR] [--repo OWNER/NAME] [--expect-version V] [--local]
  rehearse.py steps [--docs DIR]

Standard library only. It writes only below a temporary folder, which is left for the machine to
clear (the script deletes nothing). Exit status: 0 every step held, 1 a step failed, 2 usage error.
"""

import argparse
import glob
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile

MARKER = re.compile(r"<!-- rehearse: ([a-z0-9-]+) -->\n```bash\n(.*?)\n```", re.S)
LOOSE_MARKER = re.compile(r"<!-- rehearse: ([a-z0-9-]+) -->")
PAGES = ("install.md", "usage.md", "update.md", "removal.md")

# What the documentation must never tell a reader to do (spec FR-707): switch Gatekeeper off or
# change a system-wide setting.
FORBIDDEN_IN_DOCS = ("--master-disable", "spctl --global-disable", "csrutil", "xattr -cr", "sudo ")

QUARANTINE = "0083;5f5e1000;Safari;"

# The steps whose commands differ between the systems; Linux runs the block marked <step>-linux.
PER_SYSTEM = ("install-check", "install-place", "removal")
ARCHES = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "amd64"}


def die(message, code=2):
    print("rehearse: " + message, file=sys.stderr)
    sys.exit(code)


def extract(docs):
    """The marked blocks in page order: [(page, step id, code)]. A marker with no block is an error."""
    out, seen = [], set()
    for page in PAGES:
        path = os.path.join(docs, page)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as f:
            text = f.read()
        blocks = MARKER.findall(text)
        if len(blocks) != len(LOOSE_MARKER.findall(text)):
            die("%s has a rehearse marker that is not followed by a bash block" % page)
        for step, code in blocks:
            if step in seen:
                die("the step %s is marked twice" % step)
            seen.add(step)
            out.append((page, step, code))
    return out


class Rehearsal:
    def __init__(self, args):
        self.args = args
        self.local = args.local
        self.system = "linux" if sys.platform.startswith("linux") else "darwin"
        self.steps = {step: code for _, step, code in extract(args.docs)}
        self.work = tempfile.mkdtemp(prefix="abri-rehearsal-")
        self.home = os.path.join(self.work, "home")
        self.dl = os.path.join(self.work, "downloads")
        self.state = os.path.join(self.work, "state.sh")
        dirs = [self.home, self.dl]
        if self.system == "darwin":
            dirs += [os.path.join(self.home, "Library", "Application Support"), os.path.join(self.home, ".Trash")]
        for d in dirs:
            os.makedirs(d)
        self.log = []

    # Output.
    def say(self, line):
        print(line, flush=True)
        self.log.append(line)

    def fail(self, step, message):
        self.say("FAIL %s: %s" % (step, message))
        self.summary()
        sys.exit(1)

    def summary(self):
        path = os.environ.get("GITHUB_STEP_SUMMARY")
        if path:
            with open(path, "a", encoding="utf-8") as f:
                f.write("### Rehearsal\n\n```text\n" + "\n".join(self.log) + "\n```\n")

    # Running a documentation block.
    def env(self):
        # gh prints what it verified only to a terminal, and a reader of the documentation has one.
        keep = {"HOME": self.home, "LANG": "C", "TMPDIR": os.environ.get("TMPDIR", "/tmp"), "GH_FORCE_TTY": "120"}
        dirs = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        gh = shutil.which("gh")
        if gh:
            dirs.append(os.path.dirname(gh))
        keep["PATH"] = ":".join(dirs)
        if os.environ.get("GH_TOKEN"):
            keep["GH_TOKEN"] = os.environ["GH_TOKEN"]
        return keep

    def run_code(self, code, cwd=None, pipefail=True):
        """Run shell text in a clean environment, carrying the documentation's variables between steps."""
        prelude = "set -eu%s\n[ -f '%s' ] && . '%s'\n" % ("o pipefail" if pipefail else "", self.state, self.state)
        epilogue = "\ndeclare -px ABRI REPO PATH > '%s' 2>/dev/null || true\n" % self.state
        done = subprocess.run(["bash", "-c", prelude + code + epilogue], cwd=cwd or self.dl, env=self.env(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return done.returncode, done.stdout.decode("utf-8", "replace")

    def step_id(self, step):
        return step + "-linux" if self.system == "linux" and step in PER_SYSTEM else step

    def binary_name(self, arch=None):
        return "abri-%s-%s" % (self.system, arch or ARCHES[os.uname().machine])

    def block(self, step, expect=(0,)):
        step = self.step_id(step)
        if step not in self.steps:
            self.fail(step, "the documentation has no block marked %s" % step)
        rc, out = self.run_code(self.steps[step])
        if rc not in expect:
            self.fail(step, "exit status %d, want one of %s; output: %s" % (rc, list(expect), out.strip()[:400]))
        self.say("ok   %s (documentation block, exit %d)" % (step, rc))
        return out

    # Checks of the script's own.
    def sha(self, path):
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()

    def setup(self):
        a = self.args
        if os.uname().machine not in ARCHES:
            die("there is no binary for %s" % os.uname().machine)
        if self.local:
            binary = os.path.join(a.assets, self.binary_name())
            if not os.path.exists(binary):
                die("%s does not exist; run make cross first" % binary)
            shutil.copy(binary, os.path.join(self.dl, self.binary_name()))
            return
        for name in os.listdir(a.assets):
            shutil.copy(os.path.join(a.assets, name), os.path.join(self.dl, name))
        binaries = [self.binary_name(arch) for arch in ("arm64", "amd64")]
        for name in binaries + ["SHA256SUMS"]:
            if not os.path.exists(os.path.join(self.dl, name)):
                die("the assets lack %s" % name)
        if self.system == "darwin":
            for name in binaries:
                subprocess.run(["xattr", "-w", "com.apple.quarantine", QUARANTINE, os.path.join(self.dl, name)], check=True)
            self.say("set    the quarantine mark on both binaries, as a browser does")

    def has_quarantine(self, path):
        return subprocess.run(["xattr", "-p", "com.apple.quarantine", path], stdout=subprocess.PIPE, stderr=subprocess.PIPE).returncode == 0

    def negative_case(self):
        """A binary with one byte changed must fail every command of the check block."""
        name = self.binary_name()
        neg = os.path.join(self.work, "negative")
        os.makedirs(neg)
        shutil.copy(os.path.join(self.dl, "SHA256SUMS"), neg)
        with open(os.path.join(self.dl, name), "rb") as f:
            data = bytearray(f.read())
        data[-1] ^= 0xFF
        with open(os.path.join(neg, name), "wb") as f:
            f.write(data)
        lines = [l for l in self.steps[self.step_id("install-check")].splitlines() if l.strip()]
        if len(lines) < 2:
            self.fail("negative", "the check block has fewer than two commands")
        for line in lines:
            rc, out = self.run_code(line, cwd=neg)
            if rc == 0:
                self.fail("negative", "a changed binary passed: %s" % line.split()[0])
        self.say("ok   negative (a binary with one byte changed fails each of the %d check commands)" % len(lines))

    def run(self):
        a = self.args
        self.setup()
        self.block("install-vars")
        mac = self.system == "darwin"
        other = self.binary_name("amd64" if ARCHES[os.uname().machine] == "arm64" else "arm64")
        if not self.local:
            out = self.block("install-check")
            if "OK" not in out or "erification succeeded" not in out:
                self.fail("install-check", "the output does not show a checksum OK and a verification that succeeded: %s" % out.strip()[:300])
            if a.repo and (a.repo not in out or "release.yml" not in out):
                self.fail("install-check", "the attestation output does not name %s and release.yml" % a.repo)
            self.negative_case()
            if mac:
                rc, out = self.run_code(self.steps["install-gatekeeper"])
                if rc == 0:
                    self.fail("install-gatekeeper", "macOS accepted the unsigned binary, so the documentation is wrong")
                if "rejected" not in out:
                    self.fail("install-gatekeeper", "macOS refused it but did not say rejected: %s" % out.strip()[:300])
                self.say("ok   install-gatekeeper (macOS refused the unsigned binary, as the page says)")
        self.block("install-place")
        placed = os.path.join(self.home, ".local", "bin", "abri")
        if not os.access(placed, os.X_OK):
            self.fail("install-place", "~/.local/bin/abri is not an executable file")
        if mac and self.has_quarantine(placed):
            self.fail("install-place", "the quarantine mark is still on the placed binary")
        if mac and not self.local and not self.has_quarantine(os.path.join(self.dl, other)):
            self.fail("install-place", "the quarantine mark was removed from the other binary too; it must be removed from one file only")

        out = self.block("usage-version")
        if not out.startswith("abri "):
            self.fail("usage-version", "unexpected output: %s" % out.strip()[:200])
        if a.expect_version and not out.startswith("abri %s+" % a.expect_version):
            self.fail("usage-version", "the version is not %s: %s" % (a.expect_version, out.strip()[:200]))

        self.block("usage-scan", expect=(0, 3))
        for name in ("report.html", "report.json"):
            path = os.path.join(self.dl, name)
            if not os.path.exists(path):
                self.fail("usage-scan", "%s was not written" % name)
            if stat.S_IMODE(os.stat(path).st_mode) != 0o600:
                self.fail("usage-scan", "%s is not mode 0600" % name)
        with open(os.path.join(self.dl, "report.json"), encoding="utf-8") as f:
            if a.expect_version and a.expect_version not in f.read():
                self.fail("usage-scan", "the JSON report does not carry the version %s" % a.expect_version)
        before = self.sha(os.path.join(self.dl, "report.html"))

        out = self.block("usage-rescan", expect=(0, 3))
        if "Nothing changed since the scan of" not in out and "finding" not in out:
            self.fail("usage-rescan", "the change report does not say what it compared: %s" % out.strip()[:300])
        self.block("usage-diff")

        # A symbolic link as a report path is refused and nothing is written through it.
        link = os.path.join(self.dl, "link.html")
        os.symlink(os.path.join(self.dl, "report.html"), link)
        rc, out = self.run_code("abri scan --html link.html", pipefail=False)
        if rc != 1 or "symbolic link" not in out:
            self.fail("symlink", "the link was not refused with exit 1 and a reason (exit %d): %s" % (rc, out.strip()[:300]))
        if self.sha(os.path.join(self.dl, "report.html")) != before:
            self.fail("symlink", "the report behind the link changed")
        self.say("ok   symlink (a report path that is a link is refused and nothing is written through it)")

        # The state directory exists with owner-only modes.
        state = os.path.join(self.home, "Library", "Application Support", "abri") if mac else os.path.join(self.home, ".abri")
        if not os.path.isdir(state):
            self.fail("state", "the state directory %s is missing" % state)
        for root, dirs, files in os.walk(state):
            for d in dirs:
                if stat.S_IMODE(os.stat(os.path.join(root, d)).st_mode) != 0o700:
                    self.fail("state", "%s is not mode 0700" % d)
            for f in files:
                if stat.S_IMODE(os.stat(os.path.join(root, f)).st_mode) != 0o600:
                    self.fail("state", "%s is not mode 0600" % f)
        if stat.S_IMODE(os.stat(state).st_mode) != 0o700:
            self.fail("state", "the state directory is not mode 0700")
        self.say("ok   state (the state directory and its files are owner-only)")

        # Removal leaves nothing of Abri's behind.
        os.remove(link)
        self.block("removal")
        for path in (placed, state, os.path.join(self.dl, "report.html"), os.path.join(self.dl, "report.json")):
            if os.path.exists(path):
                self.fail("removal", "%s is still there" % os.path.basename(path))
        self.say("ok   removal (the binary, the state directory and the reports are gone)")
        self.say("PASS the rehearsal followed the documentation from download to removal")
        self.summary()
        return 0


def sysinfo():
    lines = []
    for var in ("ImageOS", "ImageVersion", "RUNNER_OS", "RUNNER_ARCH"):
        if os.environ.get(var):
            lines.append("%s=%s" % (var, os.environ[var]))
    system = ["sw_vers"] if sys.platform == "darwin" else ["uname", "-sr"]
    for cmd in (system, ["uname", "-m"], ["gh", "--version"]):
        try:
            done = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            lines.append(" ".join(done.stdout.decode().split()))
        except OSError:
            pass
    return lines


def check_docs(docs):
    for page in sorted(glob.glob(os.path.join(docs, "*.md"))):
        with open(page, encoding="utf-8") as f:
            text = f.read()
        for bad in FORBIDDEN_IN_DOCS:
            if bad in text:
                die("%s tells the reader to run %r" % (os.path.basename(page), bad), 1)


def main(argv):
    here = os.path.dirname(os.path.abspath(__file__))
    parser = argparse.ArgumentParser(prog="rehearse.py", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run")
    run.add_argument("--assets", required=True)
    run.add_argument("--docs", default=os.path.join(here, "..", "docs", "user"))
    run.add_argument("--repo")
    run.add_argument("--expect-version")
    run.add_argument("--local", action="store_true")
    steps = sub.add_parser("steps")
    steps.add_argument("--docs", default=os.path.join(here, "..", "docs", "user"))
    args = parser.parse_args(argv)
    args.docs = os.path.abspath(args.docs)
    if args.command == "steps":
        for page, step, _ in extract(args.docs):
            print("%s\t%s" % (page, step))
        return 0
    if sys.platform != "darwin" and not sys.platform.startswith("linux"):
        die("the rehearsal runs on macOS and Linux")
    args.assets = os.path.abspath(args.assets)
    check_docs(args.docs)
    rehearsal = Rehearsal(args)
    for line in sysinfo():
        rehearsal.say("info " + line)
    return rehearsal.run()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
