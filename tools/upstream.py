"""Reports what has changed in the projects and standards that we follow.

usage: python3 -I tools/upstream.py

Compares each line of tools/upstream.txt with what is published now. Needs git
and curl, downloads only lists of files, and runs nothing that it downloads.
Keeps its copies in target/upstream. The exit status is 0 if nothing that
concerns us has changed, 1 if something has, and 2 if a check failed.
"""

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
COPIES = os.path.join(HERE, "..", "target", "upstream")
SHOWN = 25


def run(*command):
    done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
    if done.returncode != 0:
        raise RuntimeError(done.stderr.decode(errors="replace").strip()[-300:])
    return done.stdout.decode(errors="replace")


def git(words, paths):
    """What changed below `paths` between our commit and the newest one."""
    repository, ref, ours = words
    url = "https://github.com/" + repository
    found = run("git", "ls-remote", url, ref).split()
    if not found:
        raise RuntimeError(ref + " is gone")
    newest = found[0]
    if newest.startswith(ours):
        return None
    copy = os.path.join(COPIES, repository.replace("/", "_") + ".git")
    if not os.path.isdir(copy):
        run("git", "init", "-q", "--bare", copy)
    # A server finds a commit only by its full name, so ask for the history
    # without any files, and then for the lists of files as git needs them.
    run("git", "-C", copy, "fetch", "-q", "--filter=tree:0", url, "+" + ref + ":refs/newest")
    run("git", "-C", copy, "config", "remote.origin.url", url)
    run("git", "-C", copy, "config", "remote.origin.promisor", "true")
    run("git", "-C", copy, "config", "remote.origin.partialclonefilter", "blob:none")
    if run("git", "-C", copy, "merge-base", ours, "refs/newest") != run("git", "-C", copy, "rev-parse", ours):
        return ["history was rewritten: %s is not in %s" % (ours, newest[:12])]
    changed = run("git", "-C", copy, "diff", "--name-status", "--no-renames", ours, "refs/newest", "--", *paths)
    if not changed:
        return None
    files = changed.splitlines()
    more = ["... and %d more" % (len(files) - SHOWN)] if len(files) > SHOWN else []
    return ["%s/compare/%s...%s" % (url, ours, newest[:12])] + files[:SHOWN] + more


def draft(words, _):
    name, revision, state = words
    page = "https://datatracker.ietf.org/doc/" + name
    now = json.loads(run("curl", "-fsSL", "-m", "60", page + "/doc.json"))
    if (now["rev"], now["state"]) == (revision, state):
        return None
    return ["%s is now revision %s, %s (was %s, %s)" % (page, now["rev"], now["state"], revision, state)]


def page(words, _):
    url, status = words
    now = run("curl", "-sSL", "-m", "60", "-o", os.devnull, "-w", "%{http_code}", url)
    return None if now == status else ["the status is now %s (was %s)" % (now, status)]


def main():
    changed = failed = checked = 0
    with open(os.path.join(HERE, "upstream.txt")) as lines:
        for line in lines:
            if not line.strip() or line.startswith("#"):
                continue
            parts = [part.split() for part in line.split(" : ")]
            kind, words, paths, uses = parts[0][0], parts[0][1:], parts[1], parts[-1]
            checked += 1
            try:
                report = {"git": git, "draft": draft, "page": page}[kind](words, paths)
            except (RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
                failed += 1
                print("FAILED %s: %s" % (words[0], error))
                continue
            if report:
                changed += 1
                print("CHANGED %s, used by %s" % (words[0], " ".join(uses)))
                for item in report:
                    print("    " + item)
    print("upstream: %d checked, %d changed, %d failed" % (checked, changed, failed))
    return 1 if changed else 2 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
