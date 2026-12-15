# Diff checkers: `verify --diff` and `gate-diff --diff`

Both commands are available in the headless `scry-cli` binary (scry-core) and in the `scry`
binary. They read a unified diff as data and print one JSON verdict object on stdout.

```
scry-cli verify    --diff <FILE|-> [--root <CHECKOUT>]
scry-cli gate-diff --diff <FILE|-> [--root <CHECKOUT>] [--wards <FILE>]
```

## Contract

stdout is exactly one JSON object:

```json
{"checker": "scry-verify", "verdict": "flag", "findings": [{"file": "src/a.rs", "line": 12, "rule": "rust.unsafe", "message": "new unsafe block, fn or impl"}], "timing_ms": 3}
```

| exit | verdict   | meaning                                                                |
|------|-----------|------------------------------------------------------------------------|
| 0    | `clear`   | the rules judged the change and found nothing                          |
| 1    | `flag`    | at least one hazard / hard-gate finding                                |
| 3    | `unknown` | abstention: scry could not judge (see below); never reported as clear  |
| 2    | (none)    | usage error: bad flags or an unreadable `--diff`/`--root`/`--wards`; stdout is empty |

Logs go to stderr (one summary line, no diff text). Verdicts are offline and deterministic;
`timing_ms` is wall-clock time and is the only field that varies between runs.

A flag outranks unknown: when a hazard is found elsewhere in the change, the verdict is
`flag` even if another part was unjudgeable. `gate-diff` emits advisory findings
(`cloister_crossed`, `policy_file_touched`) that never change the verdict, as in
`dom check-diff`.

## When the verdict is `unknown`

`unknown` is used only where scry cannot judge:

- the input is empty, unparseable, or over a cap (`input_too_large` 16 MiB, `too_many_files`
  5000, `line_too_long` 64 KiB, `too_many_lines` 1M, `timeout` 20 s);
- the diff could hide an added line (`nonstandard_marker`, `hunk_count_mismatch`,
  `malformed_hunk_line`, `malformed_hunk_header`, `dev_null_content`, `missing_new_header`,
  `embedded_carriage_return`), or a code file changes in a `binary_patch`;
- `verify`: added lines in a language without rules (`unsupported_language`); Rust and Python
  are supported, and docs, config and binary assets are judged (conflict markers only);
- the change adds or edits a `scry-gate/*` file (`gate_verifier_unavailable`): this build
  has no gate verifier;
- `gate-diff`: a changed `Cargo.toml` with no `--root` to rebuild it from
  (`manifest_context_unavailable`), an unparseable manifest or root wards policy, or a crossed
  cloister that carries vows (`vow_needs_repo_index`).

## `verify` rules

These are built-in hazard rules for added lines. The lexer strips comments and string
literals first, and every rule is a token or substring check, so a scan runs in linear time.

- Rust: `rust.unsafe`, `rust.unchecked_access`, `rust.transmute`, `rust.uninit_memory`,
  `rust.mem_forget`, `rust.static_mut`, `rust.placeholder_macro` (`todo!`, `unimplemented!`,
  `dbg!`), `rust.ignored_must_use`, `rust.test_ignored`.
- Python: `py.eval_exec`, `py.unsafe_deserialize`, `py.yaml_unsafe_load`, `py.shell_true`,
  `py.os_system`, `py.bare_except`, `py.except_pass`, `py.mutable_default`,
  `py.tls_verify_off`, `py.debugger`, `py.is_literal`, `py.assert_tuple`, `py.test_skipped`.
- Any text file: `conflict_marker`.

Test files and test modules skip the rules for placeholders and unsafe code. A module counts
as test code if it follows `#[cfg(test)]` in the hunk, in the hunk header, or in the file's
post-image when `--root` is given.

## `gate-diff` rules (the `dom check-diff` gates, applied to a diff)

The rules are crate cycles and non-dev `test-support` leaks among the changed manifests,
`[[ward]]` dependency rules on the changed crates, and `[[forbidden_pattern]]` on added lines.
Manifest post-images come from new-file hunks, or from `--root` (a pre- or post-change
checkout) with the hunks applied. Co-change omens need git history and are not computed.

## Untrusted input

- Paths in the diff are data. `--root` reads only files the diff names, plus
  `.scry-wards.toml` for `gate-diff`. A read is allowed only for a confined relative path with
  no symlink in any component, that resolves to a regular file under the canonical root.
- Findings carry sanitized file labels, line numbers, rule ids and fixed messages, never raw
  added text.
