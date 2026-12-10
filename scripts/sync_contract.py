#!/usr/bin/env python3
"""Copy files of the contract from one commit of nodo, as contract.lock says.

The file contract.lock is in the root of the repository that uses this script. Nodo does
not know its users: each repository says what it takes. The script uses only the standard
library of Python 3 and downloads the commit from GitHub, with no clone.

    python3 scripts/sync_contract.py              # write the files (same as "sync")
    python3 scripts/sync_contract.py sync --commit <40 hex digits>   # move the pin, then write
    python3 scripts/sync_contract.py check        # change nothing; exit 1 if a file differs

Format of contract.lock (a line that starts with # is a comment):

    nodo   = celaut-project/nodo
    commit = 5c66f1859c647abcb344d5fd316443a87c08fe64

    contract/celaut.proto -> crates/celaut-proto/protos/celaut.proto
    contract/descriptors/networks/ -> crates/service-library/contract/descriptors/networks/

A rule is "source -> destination", both relative: the source to the root of nodo, the
destination to the directory of contract.lock. A rule with a "/" at the end of both paths is
a directory. The destination directory is a mirror: the script writes each file of the
source and removes each file of the destination that the source does not have. Do not put
files of your own in it. A file that the source does not have at that commit is an error.
The commit is the whole 40 hex digits: a branch name would give other bytes on another day.
Set GITHUB_TOKEN or GH_TOKEN if the repository is private.
"""
import os
import re
import sys
import tarfile
import urllib.request

LOCK = "contract.lock"
COMMIT = re.compile(r"^[0-9a-f]{40}$")
REPO = re.compile(r"^[\w.-]+/[\w.-]+$")


def fail(message, code=2):
    print(f"sync_contract: {message}", file=sys.stderr)
    sys.exit(code)


def parse(lock_path):
    """(repo, commit, [(source, destination, is_directory)]) from the text of the lock."""
    repo = commit = None
    rules = []
    with open(lock_path, encoding="utf-8") as f:
        for number, raw in enumerate(f, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if "->" in line:
                source, destination = (part.strip() for part in line.split("->", 1))
                directory = source.endswith("/")
                if directory != destination.endswith("/"):
                    fail(f"{lock_path}:{number}: both paths are directories (a / at the end) or none")
                for path in (source, destination):
                    parts = path.split("/")
                    if not path or path.startswith("/") or ".." in parts or "." in parts[:-1]:
                        fail(f"{lock_path}:{number}: path not allowed: {path!r}")
                rules.append((source, destination, directory))
            elif "=" in line:
                key, value = (part.strip() for part in line.split("=", 1))
                if key == "nodo":
                    repo = value
                elif key == "commit":
                    commit = value
                else:
                    fail(f"{lock_path}:{number}: unknown key {key!r}")
            else:
                fail(f"{lock_path}:{number}: cannot read this line")
    if not repo or not REPO.match(repo):
        fail(f"{lock_path}: the line nodo = owner/repository is missing or wrong")
    if not commit or not COMMIT.match(commit):
        fail(f"{lock_path}: the line commit = <40 hex digits> is missing or wrong")
    if not rules:
        fail(f"{lock_path}: no rule")
    return repo, commit, rules


def set_commit(lock_path, commit):
    if not COMMIT.match(commit):
        fail("--commit needs the whole 40 hex digits of a commit")
    with open(lock_path, encoding="utf-8") as f:
        text = f.read()
    new, count = re.subn(r"(?m)^(\s*commit\s*=\s*).*$", lambda m: m.group(1) + commit, text)
    if count != 1:
        fail(f"{lock_path}: expected one line commit =")
    with open(lock_path, "w", encoding="utf-8") as f:
        f.write(new)


def download(repo, commit, rules):
    """{path in nodo: bytes} of each file that a rule names, from the tarball of the commit."""
    url = f"https://codeload.github.com/{repo}/tar.gz/{commit}"
    request = urllib.request.Request(url, headers={"User-Agent": "sync_contract"})
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    wanted = {}
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            with tarfile.open(fileobj=response, mode="r|gz") as tar:
                for member in tar:
                    if not member.isfile():
                        continue
                    path = member.name.split("/", 1)[1] if "/" in member.name else ""
                    for source, _destination, directory in rules:
                        if path == source or (directory and path.startswith(source)):
                            wanted[path] = tar.extractfile(member).read()
                            break
    except OSError as error:
        fail(f"cannot download {url}: {error}")
    return wanted


def plan(root, rules, files):
    """({destination: bytes}, [destination directories]) and the errors of the rules."""
    expected, mirrors, errors = {}, [], []
    for source, destination, directory in rules:
        found = {p: b for p, b in files.items() if (p.startswith(source) if directory else p == source)}
        if not found:
            errors.append(f"nothing in nodo at {source}")
        if directory:
            mirrors.append(destination)
        for path, data in found.items():
            target = destination + path[len(source):] if directory else destination
            if target in expected:
                errors.append(f"two rules write {target}")
            expected[target] = data
    for target in expected:
        if not os.path.realpath(os.path.join(root, target)).startswith(os.path.realpath(root) + os.sep):
            errors.append(f"{target} is outside the repository")
    return expected, mirrors, errors


def differences(root, expected, mirrors):
    missing, changed, extra = [], [], []
    for target, data in sorted(expected.items()):
        full = os.path.join(root, target)
        if not os.path.isfile(full):
            missing.append(target)
        else:
            with open(full, "rb") as f:
                if f.read() != data:
                    changed.append(target)
    for directory in mirrors:
        for here, _dirs, names in os.walk(os.path.join(root, directory)):
            for name in names:
                target = os.path.relpath(os.path.join(here, name), root).replace(os.sep, "/")
                if target not in expected:
                    extra.append(target)
    return missing, changed, sorted(extra)


def main(argv):
    command, commit, lock_path = "sync", None, LOCK
    args = list(argv)
    if args and args[0] in ("sync", "check"):
        command = args.pop(0)
    while args:
        flag = args.pop(0)
        if flag == "--commit" and args:
            commit = args.pop(0)
        elif flag == "--lock" and args:
            lock_path = args.pop(0)
        else:
            fail(f"unknown argument {flag!r}")
    lock_path = os.path.abspath(lock_path)
    root = os.path.dirname(lock_path)
    if commit:
        if command == "check":
            fail("--commit is for sync")
        set_commit(lock_path, commit)
    repo, commit, rules = parse(lock_path)
    expected, mirrors, errors = plan(root, rules, download(repo, commit, rules))
    if errors:
        for error in errors:
            print(f"sync_contract: {error}", file=sys.stderr)
        return 2
    missing, changed, extra = differences(root, expected, mirrors)
    if command == "check":
        for label, items in (("missing", missing), ("different", changed), ("not in nodo", extra)):
            for item in items:
                print(f"{label}: {item}")
        if missing or changed or extra:
            print(f"the files do not follow {repo} {commit[:8]}: run sync_contract.py", file=sys.stderr)
            return 1
        print(f"{len(expected)} files follow {repo} {commit[:8]}")
        return 0
    for target in missing + changed:
        full = os.path.join(root, target)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as f:
            f.write(expected[target])
    for target in extra:
        os.remove(os.path.join(root, target))
    for directory in mirrors:
        for here, dirs, names in os.walk(os.path.join(root, directory), topdown=False):
            if not dirs and not names and here != os.path.join(root, directory).rstrip("/"):
                os.rmdir(here)
    print(f"{repo} {commit[:8]}: {len(expected)} files, {len(missing)} new, "
          f"{len(changed)} changed, {len(extra)} removed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
