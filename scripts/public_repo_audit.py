"""Looks for private files, secrets and personal data before the repository is published.

    python scripts/public_repo_audit.py            errors fail the check
    python scripts/public_repo_audit.py --strict   warnings fail it too

It checks the files that Git would publish, as they are on the disk now. It does not check older commits;
Gitleaks does that. The rules are in audit_rules.json, which public_repo_audit.ps1 uses too.
Found values are never printed, only the place.
Pictures cannot be searched. A person looks at each one and adds its SHA-256 to approved_pictures in the rules.
"""
import argparse
import hashlib
import html
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
MAX_BYTES = 5_000_000


def git(*args):
    return subprocess.run(["git", "-C", str(HERE.parent), *args], capture_output=True, encoding="utf-8")


def own_details():
    """Names that belong to this computer. A build server has no personal names, so it is skipped there."""
    if os.environ.get("CI"):
        return []
    values = {
        "Your Windows user name": os.environ.get("USERNAME") or os.environ.get("USER"),
        "Your computer name": os.environ.get("COMPUTERNAME"),
        "Your Git email address": git("config", "user.email").stdout.strip(),
    }
    return [
        {"rule": rule, "level": "WARNING",
         "regex": r"(?i)(?<!\w)(?:%s|%s)(?!\w)" % (re.escape(value), re.escape(html.escape(value)))}
        for rule, value in values.items() if value and len(value) >= 4
    ]


def read_text(path):
    """The text of a file, or None if it is not text. PowerShell 5.1 often writes UTF-16."""
    data = path.read_bytes()
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    return None if b"\0" in data else data.decode("utf-8-sig", "replace")


def main():
    parser = argparse.ArgumentParser(description="Check the repository before publishing it.")
    parser.add_argument("--strict", action="store_true", help="warnings fail the check too")
    strict = parser.parse_args().strict
    sys.stdout.reconfigure(errors="replace")

    top = git("rev-parse", "--show-toplevel")
    listed = git("-c", "core.quotepath=off", "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    files = sorted(set(filter(None, listed.stdout.split("\0"))))
    if top.returncode or listed.returncode or not files:
        print("Git could not list the files.", top.stderr, listed.stderr)
        return 2

    rules = json.loads((HERE / "audit_rules.json").read_text(encoding="utf-8"))
    approved = rules["approved_pictures"]
    names = [(r["level"], r["rule"], re.compile(r["regex"])) for r in rules["names"]]
    content = [(r["level"], r["rule"], re.compile(r["regex"])) for r in rules["content"] + own_details()]

    found = []
    for name in files:
        found += [(level, name, rule) for level, rule, regex in names if regex.search(name)]
        path = HERE.parent / name
        if path.is_dir():
            continue
        try:
            if path.stat().st_size > MAX_BYTES:
                found.append(("WARNING", name, "Large file, not searched"))
                continue
            text = read_text(path)
        except OSError:
            found.append(("ERROR", name, "Could not be read"))
            continue
        if text is None:
            if approved.get(name) == hashlib.sha256(path.read_bytes()).hexdigest():
                continue
            found.append(("WARNING", name, "Not a text file, not searched"))
            continue
        for number, line in enumerate(re.split(r"\r\n|\n|\r", text), 1):
            found += [(level, f"{name}:{number}", rule) for level, rule, regex in content if regex.search(line)]

    for level, place, rule in sorted(found):
        print(f"{level:<8} {place}  {rule}")
    errors = sum(level == "ERROR" for level, _, _ in found)
    warnings = len(found) - errors
    failed = errors > 0 or (strict and warnings > 0)
    print(f"{'FAILED' if failed else 'PASSED'}: {len(files)} files, {errors} errors, {warnings} warnings")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
