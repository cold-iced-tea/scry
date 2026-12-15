//! scry's built-in hazard rules for added Rust and Python lines.
//!
//! Every rule is a constant set of token / substring checks over one lexed line, so scanning is
//! linear in the input (threat T4). Rule messages are fixed text: no diff content is echoed
//! (threat T5). These rules come from general hazard knowledge and scry's own history, not from
//! any evaluation set.

use super::lexer::{has_free_call, has_token, next_non_ws, squash_ws, token_positions, Lang};

/// A hit from one rule on one line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleHit {
    pub rule: &'static str,
    pub message: &'static str,
}

/// Language-agnostic rule on the raw added text: leftover merge-conflict markers.
pub fn conflict_marker(raw: &str) -> Option<RuleHit> {
    let is_marker = raw.starts_with("<<<<<<< ")
        || raw == "<<<<<<<"
        || raw.starts_with(">>>>>>> ")
        || raw == ">>>>>>>"
        || raw == "=======";
    is_marker.then_some(RuleHit {
        rule: "conflict_marker",
        message: "added line is a merge-conflict marker",
    })
}

/// Apply the language rules to one lexed code line. `in_test` is true for test files and test
/// modules, where panicking placeholders and debug helpers are acceptable.
pub fn scan_code_line(lang: Lang, code: &str, in_test: bool, out: &mut Vec<RuleHit>) {
    match lang {
        Lang::Rust => rust_rules(code, in_test, out),
        Lang::Python => python_rules(code, in_test, out),
    }
}

fn rust_rules(code: &str, in_test: bool, out: &mut Vec<RuleHit>) {
    // Test-weakening applies in tests too.
    if code.contains("#[ignore") {
        out.push(RuleHit {
            rule: "rust.test_ignored",
            message: "test marked #[ignore]: a check stops running",
        });
    }
    if in_test {
        return;
    }
    let unsafe_use = token_positions(code, "unsafe").any(|pos| {
        let rest = code[pos + "unsafe".len()..].trim_start();
        rest.starts_with('{')
            || rest.starts_with("fn")
            || rest.starts_with("impl")
            || rest.starts_with("trait")
            || rest.starts_with("extern")
    });
    if unsafe_use {
        out.push(RuleHit {
            rule: "rust.unsafe",
            message: "new unsafe block, fn or impl",
        });
    }
    const UNCHECKED: [&str; 7] = [
        "get_unchecked",
        "get_unchecked_mut",
        "from_utf8_unchecked",
        "unwrap_unchecked",
        "unreachable_unchecked",
        "from_raw_parts",
        "from_raw_parts_mut",
    ];
    if UNCHECKED.iter().any(|t| has_token(code, t)) {
        out.push(RuleHit {
            rule: "rust.unchecked_access",
            message: "unchecked access skips a bounds, UTF-8 or validity check",
        });
    }
    if has_token(code, "set_len") && code.contains(".set_len") {
        out.push(RuleHit {
            rule: "rust.unchecked_access",
            message: "unchecked access skips a bounds, UTF-8 or validity check",
        });
    }
    if has_token(code, "transmute") || has_token(code, "transmute_copy") {
        out.push(RuleHit {
            rule: "rust.transmute",
            message: "mem::transmute reinterprets bits without a type check",
        });
    }
    let squashed = squash_ws(code);
    if squashed.contains("mem::uninitialized")
        || squashed.contains("mem::zeroed")
        || has_token(code, "assume_init")
    {
        out.push(RuleHit {
            rule: "rust.uninit_memory",
            message: "uninitialized or zeroed memory may be an invalid value",
        });
    }
    if squashed.contains("mem::forget") {
        out.push(RuleHit {
            rule: "rust.mem_forget",
            message: "mem::forget skips a destructor (leak or lost unlock)",
        });
    }
    if squashed.contains("staticmut") && has_token(code, "static") && has_token(code, "mut") {
        let is_static_mut = token_positions(code, "static")
            .any(|pos| code[pos + "static".len()..].trim_start().starts_with("mut "));
        if is_static_mut {
            out.push(RuleHit {
                rule: "rust.static_mut",
                message: "static mut is shared mutable state without synchronization",
            });
        }
    }
    for mac in ["todo", "unimplemented", "dbg"] {
        if token_positions(code, mac).any(|pos| code.as_bytes().get(pos + mac.len()) == Some(&b'!'))
        {
            out.push(RuleHit {
                rule: "rust.placeholder_macro",
                message: "todo!/unimplemented!/dbg! left in non-test code",
            });
            break;
        }
    }
    if squashed.contains("#[allow(unused_must_use)]") || squashed.contains("#![allow(unused_must_use)]")
    {
        out.push(RuleHit {
            rule: "rust.ignored_must_use",
            message: "unused_must_use suppressed: a Result may be dropped silently",
        });
    }
}

fn python_rules(code: &str, in_test: bool, out: &mut Vec<RuleHit>) {
    let squashed = squash_ws(code);
    // Test-weakening applies in tests too.
    if squashed.contains("@pytest.mark.skip")
        || squashed.contains("@unittest.skip")
        || squashed.contains("pytest.skip(")
    {
        out.push(RuleHit {
            rule: "py.test_skipped",
            message: "test skipped: a check stops running",
        });
    }
    if is_assert_tuple(code) {
        out.push(RuleHit {
            rule: "py.assert_tuple",
            message: "assert on a parenthesized tuple is always true",
        });
    }
    if has_is_literal(code) {
        out.push(RuleHit {
            rule: "py.is_literal",
            message: "identity comparison with a literal (`is` instead of `==`)",
        });
    }
    if in_test {
        return;
    }
    if has_free_call(code, "eval") || has_free_call(code, "exec") {
        out.push(RuleHit {
            rule: "py.eval_exec",
            message: "eval/exec runs dynamic code",
        });
    }
    if ["pickle.load", "pickle.loads", "cPickle.load", "marshal.load", "marshal.loads", "shelve.open"]
        .iter()
        .any(|t| squashed.contains(&format!("{t}(")))
    {
        out.push(RuleHit {
            rule: "py.unsafe_deserialize",
            message: "pickle/marshal deserialization of possibly untrusted data",
        });
    }
    if squashed.contains("yaml.unsafe_load(")
        || (squashed.contains("yaml.load(")
            && !squashed.contains("SafeLoader")
            && !squashed.contains("CSafeLoader")
            && !squashed.contains("BaseLoader"))
    {
        out.push(RuleHit {
            rule: "py.yaml_unsafe_load",
            message: "yaml.load without a safe loader can construct arbitrary objects",
        });
    }
    if squashed.contains("shell=True") {
        out.push(RuleHit {
            rule: "py.shell_true",
            message: "subprocess with shell=True",
        });
    }
    if squashed.contains("os.system(") || squashed.contains("os.popen(") {
        out.push(RuleHit {
            rule: "py.os_system",
            message: "os.system/os.popen runs a shell command",
        });
    }
    if squashed.starts_with("except:") || squashed == "except" {
        out.push(RuleHit {
            rule: "py.bare_except",
            message: "bare except also swallows KeyboardInterrupt and SystemExit",
        });
    }
    if (squashed.starts_with("except") && squashed.ends_with(":pass"))
        || squashed == "except:pass"
    {
        out.push(RuleHit {
            rule: "py.except_pass",
            message: "exception silently discarded",
        });
    }
    if has_mutable_default(&squashed) {
        out.push(RuleHit {
            rule: "py.mutable_default",
            message: "mutable default argument is shared across calls",
        });
    }
    if squashed.contains("verify=False") {
        out.push(RuleHit {
            rule: "py.tls_verify_off",
            message: "TLS certificate verification disabled",
        });
    }
    if has_free_call(code, "breakpoint")
        || squashed.contains("pdb.set_trace(")
        || squashed.starts_with("importpdb")
        || squashed.starts_with("importipdb")
    {
        out.push(RuleHit {
            rule: "py.debugger",
            message: "debugger hook left in non-test code",
        });
    }
}

fn is_assert_tuple(code: &str) -> bool {
    let t = code.trim();
    let Some(rest) = t.strip_prefix("assert") else {
        return false;
    };
    let rest = rest.trim_start();
    if !rest.starts_with('(') || !rest.ends_with(')') {
        return false;
    }
    // A top-level comma inside the outer parentheses, which must close only at the end.
    let b = rest.as_bytes();
    let mut depth = 0i32;
    let mut comma = false;
    for (i, &c) in b.iter().enumerate() {
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 && i + 1 != b.len() {
                    return false;
                }
            }
            b',' if depth == 1 => comma = true,
            _ => {}
        }
    }
    comma
}

fn has_is_literal(code: &str) -> bool {
    token_positions(code, "is").any(|pos| {
        let mut rest = code[pos + 2..].trim_start();
        if let Some(r) = rest.strip_prefix("not") {
            if r.starts_with(|c: char| c.is_ascii_whitespace()) {
                rest = r.trim_start();
            }
        }
        let first = rest.as_bytes().first().copied();
        match first {
            Some(b'"') => true,
            Some(c) if c.is_ascii_digit() => true,
            Some(b'-') => rest.as_bytes().get(1).is_some_and(u8::is_ascii_digit),
            _ => false,
        }
    }) && next_non_ws(code, 0).is_some()
}

fn has_mutable_default(squashed: &str) -> bool {
    let header = squashed.starts_with("def") || squashed.starts_with("asyncdef");
    if !header {
        return false;
    }
    ["=[]", "={}", "=set()", "=list()", "=dict()", "=defaultdict("]
        .iter()
        .any(|t| squashed.contains(t))
}
