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
{"checker": "scry-verify", "verdict": "flag", "findings": [{"file": "src/a.rs", "line": 12, "rule": "rust.unsafe", "message": "new unsafe block, fn or impl"}], "files": [{"path": "src/a.rs", "post_image_sha256": "<64-hex>", "scanned": true, "section_count": 1}], "timing_ms": 3, "git_version": "2.56.1"}
```

`files` holds one entry per path seen in the diff: `path` (sanitized label), `post_image_sha256`
(64-hex lowercase SHA-256 of the reconstructed post-image bytes matching `git apply`, or `null`
when not computed), `scanned` (`true` when the file was scanned by the checker's rules), and
`section_count` (number of diff sections naming that path). Every rule hit carries its rule id.

| exit | verdict   | meaning                                                                |
|------|-----------|------------------------------------------------------------------------|
| 0    | `clear`   | the rules judged the change and found nothing                          |
| 1    | `flag`    | at least one hazard / hard-gate finding                                |
| 3    | `unknown` | abstention: scry could not judge (see below); never reported as clear  |
| 2    | (none)    | usage error: bad flags or an unreadable `--diff`/`--root`/`--wards`; stdout is empty |

Logs go to stderr (one summary line, no diff text). Verdicts are offline and deterministic;
`timing_ms` is wall-clock time and is the only field that varies between runs.
`git_version` names the `git` used for the cross-check (below), as `git --version` reports it
without the `git version ` prefix, or `null` when git did not run (not found, disabled, or the
diff aborted before the check). A harness that scores verdicts should pin it.

A flag outranks unknown: when a hazard is found elsewhere in the change, the verdict is
`flag` even if another part was unjudgeable. `gate-diff` emits advisory findings
(`cloister_crossed`, `policy_file_touched`) that never change the verdict, as in
`dom check-diff`.

## When the verdict is `unknown`

`unknown` is used only where scry cannot judge:

- the input is empty, unparseable, or over a cap (`input_too_large` 16 MiB, `too_many_files`
  5000, `line_too_long` 64 KiB, `too_many_lines` 1M, `timeout` 20 s);
- the input is a combined diff (`diff --cc`, `@@@`), a context, normal or ed diff, or has a
  line outside the between-sections grammar (`unsupported_format`, see below);
- the diff could hide an added line (`nonstandard_marker`, `hunk_count_mismatch`,
  `malformed_hunk_line`, `malformed_hunk_header`, `dev_null_content`, `missing_new_header`,
  `embedded_carriage_return`, `unexpected_line`, `name_mismatch`, `header_conflict`,
  `misplaced_marker`, `dev_null_hunk_start`), a name with an empty, `.` or `..` component (`invalid_path`), a submodule
  section with anything but `Subproject commit <hex>` lines (`gitlink_content`), or a
  file that is not a binary asset changes in a `binary_patch` (both commands);
- `git apply --numstat` reads the diff differently from scry, or refuses it
  (`parse_disagrees_with_git`, see below);
- a copy, or a rename that changes the file's class or test status, with no `--root` to read
  the target's content from (`copy_rename_unscanned`);
- `verify`: added lines in a language without rules (`unsupported_language`); Rust and Python
  are supported, and docs, config and binary assets are judged (conflict markers only);
- `verify`: a hit that only a test exemption would drop (`test_path_hit`); an edit to an
  existing code file without `--root` (`context_missing`); a `--root` file whose git blob id
  does not match the diff's `index <old>..<new>` prefix (`root_not_parent`, in both commands);
  hunks that do not apply to `--root` at `old_start` with exact context (`patch_does_not_apply`);
  a tree-sitter `ERROR` or `MISSING` node overlapping or enclosing an added line (`parse_error`);
  a `macro_rules!` definition or call on a touched line (`macro_unverified`); an added line the
  verified post-image does not hold (`post_image_line_missing`); a post-image over 2 MiB
  (`input_too_large`);
- a path that appears in more than one diff section (`duplicate_section`; sections are never
  chained), or total reconstructed post-image bytes across a diff exceeding the 16 MiB cap
  (`input_too_large`);
- code that arrives by another route (`code_include`): in `verify`, any touched (added or
  context) line containing `#[path = ..]` (including multi-line and `cfg_attr`) or `include!`/
  `include_str!`/`include_bytes!` (including inside `macro_rules!`) whose own literal target
  does not resolve to a new non-test `.rs` file scanned in the same diff; a workspace macro body
  routing an include/attribute, or an external macro/derive/attribute string literal (including
  `concat!`) resolving to an existing file/directory or route key (`path`/`file`/`folder`/`dir`/
  `template`); a symlink (`120000`) on a code path; a gitlink (`160000`, which gives
  `context_missing` when rootless); a changed compiled artefact (`.pyc`, `.pyo`, `.so`, `.pyd`,
  `.dylib`, `.dll`, `.rlib`, `.a`, including under `__pycache__`); in both commands (in
  `gate-diff` while any `[[forbidden_pattern]]` is configured, where every include counts), any
  change to a build-configuration file (`Cargo.toml`, `Cargo.lock`, `.cargo/config*`, `build.rs`,
  `rust-toolchain*`, `pyproject.toml`, `setup.py`, `setup.cfg`, `*.pth`, `sitecustomize*`,
  `usercustomize*`);
- `verify`: a non-code file added or changed inside a Rust crate's `src/` tree or inside a
  Python package (`code_reach_unproven`), unless `--root` proves no `mod`, `#[path]`, `include`
  or build route reaches it;
- `verify`, Python read differently from scry: a coding cookie on lines 1–2 of the post-image
  naming any encoding but `utf-8`, `utf8`, `ascii`, `latin-1` or `iso-8859-1`
  (`python_source_encoding`), or a non-ASCII identifier in Python code — including inside
  f-string and t-string replacement fields — which Python folds with NFKC
  (`python_non_ascii_code`);
- the change adds or edits a `scry-gate/*` file (`gate_verifier_unavailable`): this build
  has no gate verifier;
- `gate-diff`: a changed `Cargo.toml` with no `--root` to rebuild it from
  (`manifest_context_unavailable`), an unparseable manifest or root wards policy
  (`wards_unparseable`), a root wards policy that exists but is refused or unreadable, such as
  a symlink, a special file or a file over 4 MiB (`wards_unreadable`), or a crossed cloister
  that carries vows (`vow_needs_repo_index`). A root with no `.scry-wards.toml` has no policy.

## Diff grammar

Each file section is read as a state machine, never more loosely than `git apply` or GNU
`patch` read it: a `diff --git` line, then extended headers (mode, `index`, rename/copy,
similarity), then the `---`/`+++` pair, then hunks, each exactly as long as its `@@` header
says. A `GIT binary patch` payload ends at the first line that is not a `literal`/`delta`,
base85 or blank line. A line out of place is `unexpected_line`: an extended header after the
hunks, a second `+++`, an unknown line between `+++` and the first `@@`, or a header line in a
binary payload. A `\ No newline at end of file` marker is legal only right after the last line
of its side: after a `-` line no further `-` or ` ` line may follow, after a `+` line no further
`+` or ` ` line, after a ` ` line nothing (`misplaced_marker` otherwise, since `git apply` would
join the next line onto the marked one). Every mode header in a section (`old mode`, `new mode`,
`new file mode`, `deleted file mode`, the `index` mode) must be six octal digits naming one file
type, and pairs git never writes together are refused (`header_conflict`). A symlink section is
judged by the class of its names like any other file. A `/dev/null` side must have exactly one
hunk, `-0,0 +1,N` for a new file and `-1,N +0,0` for a deleted one (`dev_null_hunk_start`
otherwise): appliers place any other hunk by offset.

Between sections only these lines are allowed: blank lines, a `diff --git` line or a
`---`/`+++` pair that opens a section, `git format-patch` / mbox lines (`From `, then `From:`,
`Date:`, `Subject:` and MIME headers with folded continuations, then the commit message up to
the first `---` line), the diffstat block, a `-- ` line with its one signature line,
`git show` / `git log -p` commit headers (`commit <hex>` with optional decorations, then
`Author:`, `AuthorDate:`, `Commit:`, `CommitDate:`, `Date:` and `Merge:` lines, a blank line,
and a message whose lines are blank or indented by four spaces), and GNU `diff -r` output (an
`Only in ` line, and a `diff -OPTS A B` line directly before its `--- ` header). Any other line
is `unsupported_format`. A line that GNU `patch` would read as the start of a diff or hunk (a
normal-diff or ed command, `*** `, `@@ -`, `Index:`, `diff `, and the like, after leading
spaces, tabs or `X`) is `unsupported_format` even inside a commit message, so the parse is never
looser than either applier.

`git am` decodes MIME bodies before it applies a patch; scry does not decode. So an mbox header
`Content-Type:` other than `text/plain` (any charset), a `Content-Transfer-Encoding:` other
than `7bit`, `8bit` or `binary`, or a folded continuation of either, is `unsupported_format`.

Every name a section mentions (`diff --git` a/b, `---`, `+++`, `rename`/`copy` from/to) must
agree after one leading component is stripped, as `git apply -p1` does when both `diff --git`
names agree after stripping (so `a/`/`b/` and mnemonic `c/ i/ o/ w/` prefixes go, and a
`--no-prefix` diff loses its first directory, as it does under git), except `/dev/null` and an explicit rename or copy
pair (`name_mismatch` otherwise). A section is judged by every class among its names, so the
strictest one applies. A copy, or a rename whose class or test status changes, is judged on its
whole post-image as added lines, read through `--root`.

When `git` is on PATH the diff is also given to `git apply --numstat -z` (read-only, with no
repository) and git's per-file paths and added/removed counts must equal scry's. git runs with a
cleared environment: an absolute program path, `GIT_DIR` pointing nowhere,
`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `HOME=/nonexistent` and `LC_ALL=C`.
git runs in its own process group. Every wait on it (its exit, and its stdout reaching EOF) is
bounded by the deadline; on timeout the whole group is killed and nothing waits further.
Without git the check is skipped and an advisory `git_crosscheck_skipped` finding records that;
the grammar above does not depend on the cross-check for any known input.

## `verify` rules

These are built-in hazard rules evaluated on tree-sitter syntax nodes (`tree-sitter` 0.25,
`tree-sitter-rust` 0.24, `tree-sitter-python` 0.25) of the complete post-change file. There is
no hand-written lexer and no dual-reading fallback:

- a clean new file (`--- /dev/null`, single `-0,0 +1,N` hunk) supplies its own complete
  post-image and can clear without `--root`;
- an edit to an existing code file requires `--root` naming the parent tree: when `index
  <old>..<new>` is present the root file's git blob SHA-1 must start with `<old>`
  (`root_not_parent` otherwise), and hunks must apply at `old_start` with exact context and no
  fuzz (`patch_does_not_apply` otherwise);
- without `--root`, any edit to an existing code file is `unknown` (`context_missing`).

- Rust: `rust.unsafe`, `rust.unchecked_access`, `rust.transmute`, `rust.uninit_memory`,
  `rust.mem_forget`, `rust.static_mut`, `rust.placeholder_macro` (`todo!`, `unimplemented!`,
  `dbg!`), `rust.ignored_must_use`, `rust.test_ignored`.
- Python: `py.eval_exec`, `py.unsafe_deserialize`, `py.yaml_unsafe_load`, `py.shell_true`,
  `py.os_system`, `py.bare_except`, `py.except_pass`, `py.mutable_default`,
  `py.tls_verify_off`, `py.debugger`, `py.is_literal`, `py.assert_tuple`, `py.test_skipped`.
- Any text file: `conflict_marker`.

Test paths are scanned like any other code. A hit that the test exemption would drop (the
rules for placeholders and unsafe code) is `unknown` (`test_path_hit`), never `clear`; rules that
weaken tests (`rust.test_ignored`, `py.test_skipped`, ...) still flag. A section is a test path
when every name in it is one:

- Rust: a crate-level `tests/`, `benches/` or `examples/` directory, which cargo builds as
  separate targets. That is the first path component, or, with `--root`, the component directly
  under a directory that holds a `Cargo.toml`. Nothing else is exempt, `src/` included, unless
  `--root` shows that the parent module declares the file only as `#[cfg(test)] mod x;` (read
  after this diff's own change to the parent, with no `#[path]`, `cfg_attr` or `include!` in it).
- Python: `test_*.py` and `*_test.py` under a `tests/` or `test/` directory. `conftest.py` and
  any `testing/` package are always scanned.
Hunk-header text and in-file markers (`#[cfg(test)]`, `#[test]`, `def test_`, `class Test`)
never exempt code: `git apply` does not check the first, and the second is ordinary added code.

## `gate-diff` rules (the `dom check-diff` gates, applied to a diff)

The rules are crate cycles and non-dev `test-support` leaks among the changed manifests,
`[[ward]]` dependency rules on the changed crates, and `[[forbidden_pattern]]` on added lines.
Manifest post-images come from new-file hunks, or from `--root` (a pre- or post-change
checkout) with the hunks applied. Co-change omens need git history and are not computed.

## Untrusted input

- Paths in the diff are data. `--root` reads only files the diff names, the parent-module files
  (`x.rs`, `x/mod.rs`, `lib.rs`, `main.rs`) and `Cargo.toml` files needed to decide a Rust test
  exemption, and `.scry-wards.toml` for `gate-diff`. A read is allowed only for a confined relative path with
  no symlink in any component, that resolves to a regular file under the canonical root.
- Findings carry sanitized file labels, line numbers, rule ids and fixed messages, never raw
  added text. Labels replace every control, format, line-separator and paragraph-separator
  character (Unicode `Cc`, `Cf`, `Zl`, `Zp`) with `?`; usage messages on stderr are sanitized
  the same way.
- At most 256 findings of each kind are collected; the rest are only counted and reported in
  one `findings_truncated` entry.
- `--help`/`-h` prints help only as the sole argument; anywhere else it is a usage error.
