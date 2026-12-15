# Efference fixtures: `efference-forecast/1` and `efference-residual/1`

These fixtures pin the JSON contract of `scry residual` (the predicted-effects check). A
*forecast* says which files an action expects to touch. The *residual* is what `scry residual`
reports after the action ran: the **surprise** (what happened that was not forecast) and the
**slack** (what was forecast but did not happen).

The tests in `scry-core/tests/wave7_efference_residual.rs` parse every `forecast.*` file here
and check that each `residual.*` file has exactly the key set the binary emits, so the
fixtures cannot drift from the code.

## `efference-forecast/1` (input)

```json
{ "schema_version": "efference-forecast/1",
  "base": "<git rev the action starts from>",
  "files": ["<repo-relative path>", "..."],
  "invariants": [ {"kind": "untouched", "arg": "<path prefix>"},
                  {"kind": "no_new_deps"},
                  {"kind": "schema_unchanged"} ] }
```

- All four keys are required. Any other key, at any level, is refused. Keys are case-sensitive,
  so `"Files"` is an unknown key, not an alias.
- A duplicate key at any level is refused, including one spelled with JSON escapes
  (`"files"` duplicates `"files"`).
- `base`: a git rev of at most 256 characters with no whitespace, no control characters, no
  leading `-` and no `..`.
- `files`: 1 to 64 distinct repo-relative paths. Each path is at most 512 bytes and has no
  leading `/`, no `\`, no empty, `.` or `..` segment, no glob characters (`* ? [ ] { }`) and
  no control or BiDi characters. A path that names a directory covers every file under it.
- `invariants`: 0 to 8 distinct entries. `kind` is a closed enum:
  - `untouched` (requires `arg`, a path prefix with the same rules as `files`; a trailing `/`
    is allowed): fails if any observed path equals the prefix or lies under it.
  - `no_new_deps` (`arg` absent or `""`): fails if any observed path is a `Cargo.toml`,
    `Cargo.lock`, `pyproject.toml`, `package.json` or `requirements*.txt`.
  - `schema_unchanged` (`arg` absent or `""`): fails if a line containing `SCHEMA_VERSION` was
    added or removed between `base` and the observed state.
- The file is at most 64 KiB.

A refused forecast exits `2` with a message on stderr and nothing on stdout. Messages name
the field or index only; they never echo forecast text.

Fixtures: `forecast.valid.json`, `forecast.minimal.json` (accepted) and
`forecast.refused.*.json` (each must exit `2`).

## `efference-residual/1` (output)

`scry residual [PATH] --forecast FILE [--head REV | --worktree]` writes exactly one JSON object
to stdout (logs go to stderr) for exit codes `0`, `1` and `3`.

| key | meaning |
|-----|---------|
| `verdict` | `clear` (exit 0), `flagged` (exit 1) or `unknown` (exit 3) |
| `exit_code` | same as the process exit code |
| `mode` | `head` (`--head REV`) or `worktree` (default, or `--worktree`) |
| `base`, `head` | resolved commit ids; `head` is `null` in worktree mode; both `null` if unresolved |
| `vacuous`, `vacuous_reason` | `true` when the forecast reach covers more than 50% of indexed nodes or the forecast covers more than 64 files. A vacuous forecast is always exit 1 |
| `surprise` | `{kind, label}` items: `unforecast_file` (observed path not covered by `files`), `unforecast_reach` (observed-reach node outside forecast reach), `invariant_failed` |
| `slack` | forecast paths with nothing observed under them. Reported, never flags |
| `surprise_total`, `slack_total` | full counts; the lists are capped at 512 items |
| `invariants` | `{kind, arg, status: pass\|fail\|unknown, evidence[]}` per forecast invariant (evidence capped at 16 paths) |
| `forecast_reach`, `observed_reach` | blast-radius node labels (module + direct static dependents + co-change ghosts) |
| `observed_files`, `indexed_nodes` | counts |
| `unknown_reasons` | why the verdict is `unknown`; empty otherwise |
| `timing_ms` | `forecast_reach`, `observed_reach`, `total` in milliseconds |

Exit codes mirror `scry pierce`: `0` clear, `1` flagged, `3` unknown, `2` usage or input error.
A concrete surprise (exit 1) wins over an `unknown` invariant; a failure to observe, index,
resolve a rev, or finish within the timeout is always exit 3, never 0.

Fixtures: `residual.clear.json`, `residual.flagged.json`, `residual.vacuous.json`,
`residual.unknown.json`.
