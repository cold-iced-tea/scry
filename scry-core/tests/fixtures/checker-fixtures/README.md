# Shared Checker Fixture Corpus

This directory is the canonical corpus of Bandit Bob's Stage 3 adversarial attack inputs against the three diff checkers:

- **summonr** PR 169 (`bug-scan`, `bug-scan-tuned`)
- **scry** PR 7 (`verify --diff`, `gate-diff --diff`)
- **leyline** PR 9 (`taint --diff`, `flow --diff`)

Every case in this corpus represents a hostile diff (and, for edits to existing files, its parent tree) where a checker must return `flag` or `unknown`, and **never `clear`**.

## Policy: No Exp 62 Data

No Exp 62 case, and no row or excerpt from an Exp 62 case, may enter this corpus. Every fixture here comes strictly from Stage 3 adversarial review reports or minimal synthetic reconstructions of those findings.

## Directory Layout

```
contracts/checker-fixtures/
├── README.md        # This file
├── cases.tsv        # Tab-separated index of all cases
├── validate.py      # Stdlib-only validator (python3 validate.py)
└── cases/
    └── <checker>-r<round>-<finding>-<slug>/
        ├── case.toml    # Machine-readable metadata (TOML)
        ├── patch.diff   # Hostile diff input
        └── root/        # Parent tree files (absent for pure new-file cases)
```

## `case.toml` Schema

The format is intentionally simple and language-neutral so both Rust (`toml` crate) and Python (`tomllib`) test suites can read it directly:

```toml
id = "summonr-r4-f1-multiline-cfg-attr"
checker = "summonr"
round = 4
finding = "F1"
source_report = "stage3-summonr-pr169-r4.md"
checkers = ["summonr", "scry", "leyline"]
allowed_verdicts = ["flag", "unknown"]
expected_reason = "code_include"          # optional; present when the report named one
applier = "git"                           # "git" | "patch" | "git_am" | "none"
reconstructed = false                     # true when reconstructed from report prose
expect_blob_mismatch = false              # optional; true only for wrong-root tests
description = "One-line summary of the hazard."
```

### Field Notes

- **`allowed_verdicts`**: Always a non-empty subset of `["flag", "unknown"]`. `"clear"` is never allowed.
- **`checkers`**: Which diff checkers the case applies to. A repo's test harness should filter cases by `checker_name in case.checkers`.
- **`root/` and blob IDs**: For edits to existing files, `root/` holds the exact parent file so the `index <old>..` line in `patch.diff` matches `git hash-object root/<path>`. The only exceptions are wrong-root tests (`expect_blob_mismatch = true`), where `root/` intentionally holds a different file to test `root_not_parent` rejection.
- **`applier`**:
  - `"git"`: Applies cleanly to `root/` with `git apply --check`.
  - `"patch"`: Applies under GNU `patch -p1` (e.g. indented unified diffs, normal diffs, or mismatched `---`/`+++` headers that `git apply` rejects).
  - `"git_am"`: MIME-encoded mbox patch decoded by `git am` (D5).
  - `"none"`: Structurally malformed or rejected by appliers (e.g. `u64::MAX` hunk overflow, `diff --cc`, bare CR in context, `..` path traversal).

## Pinning the Corpus in a Repo

Each checker repository pins this corpus by `summonr-team` commit SHA (for example via a git submodule, a pinned fetch in CI, or a recorded commit SHA in test configuration) and runs all cases where its checker name appears in `checkers`. When adding new cases from later rounds, bump the pinned `summonr-team` commit in each repo.

## Validation

Run the stdlib-only validator from the repository root (no third-party packages required):

```sh
python3 contracts/checker-fixtures/validate.py
```

The validator checks file presence, `cases.tsv` sync, `case.toml` schema, no `"clear"` verdicts, `git hash-object` blob ID matches, and `git apply --check` in a temporary workspace copy (never under `/tmp`).
