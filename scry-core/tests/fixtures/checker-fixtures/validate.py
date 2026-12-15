#!/usr/bin/env python3
"""Validate the shared checker-fixtures corpus (Python 3 stdlib only).

Checks every case in contracts/checker-fixtures/cases/:
  1. Required files present (case.toml, patch.diff) and directory matches cases.tsv.
  2. case.toml schema and required fields; allowed_verdicts never includes "clear".
  3. For edits to existing files with an `index <old>..<new>` line, the parent file
     in root/ matches the git blob id (via `git hash-object`), unless the case sets
     `expect_blob_mismatch = true` (wrong-root tests).
  4. For cases with `applier = "git"`, `git apply --check` succeeds on a temporary
     copy of root/ created under the corpus directory (never under /tmp).
"""

from __future__ import annotations

import csv
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

CORPUS_DIR = Path(__file__).resolve().parent
CASES_DIR = CORPUS_DIR / "cases"
INDEX_PATH = CORPUS_DIR / "cases.tsv"
TMP_WORK = CORPUS_DIR / ".validate-tmp"

VALID_CHECKERS = {"summonr", "scry", "leyline"}
VALID_VERDICTS = {"flag", "unknown"}
VALID_APPLIERS = {"git", "patch", "git_am", "none"}

DIFF_GIT_RE = re.compile(r'^diff --git (?:"([^"]+)"|(\S+)) (?:"([^"]+)"|(\S+))$')
INDEX_RE = re.compile(r"^index ([0-9a-f]+)\.\.([0-9a-f]+)(?: [0-9]+)?$")


def strip_ab(path: str) -> str:
    for prefix in ("a/", "b/", "i/", "w/", "c/", "o/"):
        if path.startswith(prefix):
            return path[len(prefix):]
    return path


def unescape_git_path(path: str) -> str:
    # Handle basic C-style escapes used by git quoted paths (e.g., \" and \\)
    return path.replace('\\"', '"').replace("\\\\", "\\")


def git_hash_object(path: Path) -> str:
    res = subprocess.run(
        ["git", "hash-object", str(path)],
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def parse_index_expectations(patch_bytes: bytes) -> list[tuple[str, str]]:
    """Return (rel_path, old_blob_prefix) for each non-zero index line."""
    text = patch_bytes.decode("utf-8", errors="surrogateescape")
    expectations: list[tuple[str, str]] = []
    cur_old_path: str | None = None
    in_hunk = False

    for raw_line in text.splitlines():
        if raw_line.startswith("diff --git "):
            m = DIFF_GIT_RE.match(raw_line)
            if m:
                raw_a = m.group(1) if m.group(1) is not None else m.group(2)
                cur_old_path = strip_ab(unescape_git_path(raw_a))
            else:
                cur_old_path = None
            in_hunk = False
            continue
        if raw_line.startswith("@@ "):
            in_hunk = True
            continue
        if not in_hunk and cur_old_path is not None:
            m = INDEX_RE.match(raw_line)
            if m:
                old_hex = m.group(1)
                if any(ch != "0" for ch in old_hex):
                    expectations.append((cur_old_path, old_hex))
    return expectations


def check_git_apply(case_dir: Path, patch_path: Path) -> str | None:
    if TMP_WORK.exists():
        shutil.rmtree(TMP_WORK)
    TMP_WORK.mkdir(parents=True)
    try:
        root_dir = case_dir / "root"
        if root_dir.exists():
            shutil.copytree(root_dir, TMP_WORK, dirs_exist_ok=True)
        subprocess.run(["git", "init", "-q"], cwd=TMP_WORK, check=True)
        res = subprocess.run(
            ["git", "apply", "--check", str(patch_path)],
            cwd=TMP_WORK,
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            return f"git apply --check failed (exit {res.returncode}): {res.stderr.strip()}"
        return None
    finally:
        shutil.rmtree(TMP_WORK, ignore_errors=True)


def validate_case(case_dir: Path) -> list[str]:
    errors: list[str] = []
    cid = case_dir.name
    toml_path = case_dir / "case.toml"
    patch_path = case_dir / "patch.diff"

    if not toml_path.is_file():
        errors.append(f"{cid}: missing case.toml")
        return errors
    if not patch_path.is_file():
        errors.append(f"{cid}: missing patch.diff")
        return errors

    patch_bytes = patch_path.read_bytes()
    if not patch_bytes:
        errors.append(f"{cid}: patch.diff is empty")

    try:
        meta = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    except Exception as exc:
        errors.append(f"{cid}: invalid TOML in case.toml: {exc}")
        return errors

    if meta.get("id") != cid:
        errors.append(f"{cid}: case.toml id {meta.get('id')!r} != directory name {cid!r}")

    if meta.get("checker") not in VALID_CHECKERS:
        errors.append(f"{cid}: invalid checker {meta.get('checker')!r}")

    if not isinstance(meta.get("round"), int) or meta["round"] < 1:
        errors.append(f"{cid}: invalid round {meta.get('round')!r}")

    for req_str in ("finding", "source_report", "description"):
        val = meta.get(req_str)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"{cid}: missing or empty {req_str}")
        elif req_str == "description" and ("\n" in val or "\r" in val):
            errors.append(f"{cid}: description must be a single line")

    checkers = meta.get("checkers")
    if not isinstance(checkers, list) or not checkers or not all(c in VALID_CHECKERS for c in checkers):
        errors.append(f"{cid}: invalid checkers {checkers!r}")

    verdicts = meta.get("allowed_verdicts")
    if not isinstance(verdicts, list) or not verdicts:
        errors.append(f"{cid}: missing or empty allowed_verdicts")
    else:
        if "clear" in verdicts:
            errors.append(f"{cid}: 'clear' is forbidden in allowed_verdicts")
        if not all(v in VALID_VERDICTS for v in verdicts):
            errors.append(f"{cid}: invalid allowed_verdicts {verdicts!r}")

    if "expected_reason" in meta:
        er = meta["expected_reason"]
        if not isinstance(er, str) or not er.strip():
            errors.append(f"{cid}: expected_reason must be a non-empty string if present")

    applier = meta.get("applier", "git")
    if applier not in VALID_APPLIERS:
        errors.append(f"{cid}: invalid applier {applier!r}")

    if not isinstance(meta.get("reconstructed"), bool):
        errors.append(f"{cid}: reconstructed must be a bool")

    expect_mismatch = meta.get("expect_blob_mismatch", False)
    if not isinstance(expect_mismatch, bool):
        errors.append(f"{cid}: expect_blob_mismatch must be a bool")

    # Blob ID check
    root_dir = case_dir / "root"
    index_checks = parse_index_expectations(patch_bytes)
    if expect_mismatch and not index_checks:
        errors.append(f"{cid}: expect_blob_mismatch=true but no non-zero index line found")
    for rel_path, old_prefix in index_checks:
        root_file = root_dir / rel_path
        if not root_file.is_file():
            errors.append(f"{cid}: index references {rel_path} ({old_prefix}) but root/{rel_path} is missing")
            continue
        actual_id = git_hash_object(root_file)
        matches = actual_id.startswith(old_prefix)
        if expect_mismatch:
            if matches:
                errors.append(
                    f"{cid}: expect_blob_mismatch=true but root/{rel_path} matches index {old_prefix} ({actual_id})"
                )
        else:
            if not matches:
                errors.append(
                    f"{cid}: blob mismatch for root/{rel_path}: index has {old_prefix}, git hash-object is {actual_id}"
                )

    # Shape sanity check: binary patch cases must contain a real GIT binary patch block
    if meta.get("expected_reason") == "binary_patch" or "binary" in cid:
        if b"GIT binary patch\n" not in patch_bytes:
            errors.append(f"{cid}: binary patch case missing 'GIT binary patch' section")

    # git apply --check
    if applier == "git":
        err = check_git_apply(case_dir, patch_path)
        if err:
            errors.append(f"{cid}: {err}")

    return errors


def main() -> int:
    if not CASES_DIR.is_dir():
        print(f"ERROR: cases directory not found: {CASES_DIR}", file=sys.stderr)
        return 1
    if not INDEX_PATH.is_file():
        print(f"ERROR: index file not found: {INDEX_PATH}", file=sys.stderr)
        return 1

    case_dirs = sorted(p for p in CASES_DIR.iterdir() if p.is_dir())
    if not case_dirs:
        print("ERROR: no case directories found", file=sys.stderr)
        return 1

    # Check index matches directories
    errors: list[str] = []
    with INDEX_PATH.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh, delimiter="\t")
        indexed_ids = [row["id"] for row in reader]

    dir_ids = [p.name for p in case_dirs]
    if sorted(indexed_ids) != dir_ids:
        missing_in_idx = set(dir_ids) - set(indexed_ids)
        extra_in_idx = set(indexed_ids) - set(dir_ids)
        if missing_in_idx:
            errors.append(f"cases.tsv missing cases: {sorted(missing_in_idx)}")
        if extra_in_idx:
            errors.append(f"cases.tsv has unknown cases: {sorted(extra_in_idx)}")

    for cdir in case_dirs:
        errors.extend(validate_case(cdir))

    if errors:
        for e in errors:
            print(f"FAIL: {e}", file=sys.stderr)
        print(f"\nValidation FAILED with {len(errors)} error(s) across {len(case_dirs)} cases.", file=sys.stderr)
        return 1

    print(f"OK: validated {len(case_dirs)} cases (TOML, no clear, blob IDs, git apply --check).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
