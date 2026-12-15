//! Linear-time, line-at-a-time code extraction for Rust and Python (threat T4: no regex, no
//! backtracking). Comments are dropped and string literal bodies are replaced by `""`, so hazard
//! rules match code tokens and not prose or data.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Rust,
    Python,
}

/// Cross-line lexer state (block comments, multi-line strings).
#[derive(Debug, Clone, Copy, Default)]
pub struct LexState {
    block_depth: u32,
    in_str: Option<StrKind>,
}

impl LexState {
    /// True when the lexer is inside a string or comment.
    pub fn in_literal(&self) -> bool {
        self.block_depth > 0 || self.in_str.is_some()
    }

    /// Every start state other than the default (code) that could hold at the first of `lines`
    /// and still matter: a string or comment that one of the lines could close. A start state
    /// no line can close makes every line string or comment, which holds no code, so it is left
    /// out. Lexing from the true start state reproduces the true reading exactly, so a hunk
    /// whose start state is unknown is read correctly by one of these or by the default.
    /// `None` when there are more than [`MAX_START_STATES`].
    pub fn alternate_starts(lang: Lang, lines: &[&str]) -> Option<Vec<LexState>> {
        let mut v = Vec::new();
        let has = |pat: &str| lines.iter().any(|l| l.contains(pat));
        match lang {
            Lang::Rust => {
                if has("\"") {
                    v.push(LexState { block_depth: 0, in_str: Some(StrKind::RustNormal) });
                    // A raw string with n hashes closes only at `"` followed by n `#`.
                    let max_hashes = lines
                        .iter()
                        .flat_map(|l| l.split('"').skip(1))
                        .map(|after| after.bytes().take_while(|&c| c == b'#').count())
                        .max()
                        .unwrap_or(0);
                    if max_hashes >= MAX_START_STATES {
                        return None;
                    }
                    for n in 0..=max_hashes {
                        v.push(LexState { block_depth: 0, in_str: Some(StrKind::RustRaw(n)) });
                    }
                }
                // A block comment nested d deep closes only after d `*/`.
                let closers: usize = lines.iter().map(|l| l.matches("*/").count()).sum();
                if closers + v.len() > MAX_START_STATES {
                    return None;
                }
                for d in 1..=closers {
                    v.push(LexState { block_depth: d as u32, in_str: None });
                }
            }
            Lang::Python => {
                for q in *b"\"'" {
                    let ch = char::from(q);
                    if has(&ch.to_string()) {
                        v.push(LexState { block_depth: 0, in_str: Some(StrKind::PySingle(q)) });
                    }
                    if has(&ch.to_string().repeat(3)) {
                        v.push(LexState { block_depth: 0, in_str: Some(StrKind::PyTriple(q)) });
                    }
                }
            }
        }
        Some(v)
    }
}

/// Most alternate start states tried for one hunk (see [`LexState::alternate_starts`]).
pub const MAX_START_STATES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StrKind {
    /// Rust `"..."` (may span lines).
    RustNormal,
    /// Rust `r#".."#` with the given number of hashes.
    RustRaw(usize),
    /// Python triple-quoted string with the given quote byte.
    PyTriple(u8),
    /// Python single-quoted string continued past a line ending in an unescaped backslash.
    PySingle(u8),
}

/// Outcome of scanning a single-quoted Python string body.
enum PyScan {
    /// Closed; the index just past the closing quote.
    Closed(usize),
    /// The line ends in an unescaped backslash: the string continues on the next line.
    Continued,
    /// No closing quote and no continuation: a lexer error.
    Unterminated,
}

fn py_scan_single(b: &[u8], from: usize, q: u8) -> PyScan {
    let mut j = from;
    while j < b.len() {
        if b[j] == b'\\' {
            if j + 1 == b.len() {
                return PyScan::Continued;
            }
            j += 2;
            continue;
        }
        if b[j] == q {
            return PyScan::Closed(j + 1);
        }
        j += 1;
    }
    PyScan::Unterminated
}

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Extract the code part of one line, updating `state`.
pub fn code_of_line(lang: Lang, line: &str, state: &mut LexState) -> String {
    match lang {
        Lang::Rust => rust_line(line, state),
        Lang::Python => python_line(line, state),
    }
}

fn rust_line(line: &str, st: &mut LexState) -> String {
    let b = line.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if st.block_depth > 0 {
            if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
                st.block_depth = st.block_depth.saturating_add(1);
                i += 2;
            } else if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                st.block_depth -= 1;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        match st.in_str {
            Some(StrKind::RustNormal) => {
                if b[i] == b'\\' {
                    i += 2;
                } else if b[i] == b'"' {
                    st.in_str = None;
                    out.push(b'"');
                    i += 1;
                } else {
                    i += 1;
                }
                continue;
            }
            Some(StrKind::RustRaw(n)) => {
                if b[i] == b'"' && b.len() >= i + 1 + n && b[i + 1..i + 1 + n].iter().all(|&c| c == b'#')
                {
                    st.in_str = None;
                    out.push(b'"');
                    i += 1 + n;
                } else {
                    i += 1;
                }
                continue;
            }
            _ => {}
        }
        let c = b[i];
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            break;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'*') {
            st.block_depth = 1;
            i += 2;
            continue;
        }
        let prev_ident = i > 0 && is_ident(b[i - 1]);
        // Raw strings: r"..", r#".."#, br#".."#, cr#".."# (byte and C-string raw literals).
        // `b".."` and `c".."` are normal strings: the prefix is copied as code and the quote
        // opens a normal string below.
        if !prev_ident
            && (c == b'r' || (matches!(c, b'b' | b'c') && b.get(i + 1) == Some(&b'r')))
        {
            let mut j = if c == b'r' { i + 1 } else { i + 2 };
            let mut hashes = 0usize;
            while b.get(j) == Some(&b'#') {
                hashes += 1;
                j += 1;
            }
            if b.get(j) == Some(&b'"') {
                st.in_str = Some(StrKind::RustRaw(hashes));
                out.push(b'"');
                i = j + 1;
                continue;
            }
        }
        if c == b'"' {
            st.in_str = Some(StrKind::RustNormal);
            out.push(b'"');
            i += 1;
            continue;
        }
        if c == b'\'' {
            // Char literal ('x', '\n', '\u{..}') vs lifetime ('a).
            if b.get(i + 1) == Some(&b'\\') {
                let mut j = i + 2;
                while j < b.len() && b[j] != b'\'' {
                    j += 1;
                }
                out.extend_from_slice(b"' '");
                i = j + 1;
                continue;
            }
            // A multi-byte char literal: find the closing quote within 5 bytes.
            if let Some(off) = (2..=5).find(|&k| b.get(i + k) == Some(&b'\'')) {
                if line.is_char_boundary(i + 1) && line.is_char_boundary(i + off) {
                    let inner = &line[i + 1..i + off];
                    if inner.chars().count() == 1 {
                        out.extend_from_slice(b"' '");
                        i += off + 1;
                        continue;
                    }
                }
            }
        }
        out.push(c);
        i += 1;
    }
    if st.in_str == Some(StrKind::RustNormal) {
        out.push(b'"');
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn python_line(line: &str, st: &mut LexState) -> String {
    let b = line.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    // A single-quoted string continued from the previous line.
    if let Some(StrKind::PySingle(q)) = st.in_str {
        match py_scan_single(b, 0, q) {
            PyScan::Closed(end) => {
                st.in_str = None;
                out.push(b'"');
                i = end;
            }
            PyScan::Continued => {
                out.push(b'"');
                return String::from_utf8_lossy(&out).into_owned();
            }
            // Unterminated without a continuation: a lexer error. Scan the line as code.
            PyScan::Unterminated => st.in_str = None,
        }
    }
    while i < b.len() {
        if let Some(StrKind::PyTriple(q)) = st.in_str {
            if b[i] == b'\\' {
                i += 2;
                continue;
            }
            if b[i] == q && b.get(i + 1) == Some(&q) && b.get(i + 2) == Some(&q) {
                st.in_str = None;
                out.push(b'"');
                i += 3;
            } else {
                i += 1;
            }
            continue;
        }
        let c = b[i];
        if c == b'#' {
            break;
        }
        if c == b'"' || c == b'\'' {
            if b.get(i + 1) == Some(&c) && b.get(i + 2) == Some(&c) {
                st.in_str = Some(StrKind::PyTriple(c));
                out.push(b'"');
                i += 3;
                continue;
            }
            match py_scan_single(b, i + 1, c) {
                PyScan::Closed(end) => {
                    out.extend_from_slice(b"\"\"");
                    i = end;
                }
                PyScan::Continued => {
                    st.in_str = Some(StrKind::PySingle(c));
                    out.push(b'"');
                    i = b.len();
                }
                // A lexer error: drop the quote and scan the rest of the line as code.
                PyScan::Unterminated => i += 1,
            }
            continue;
        }
        out.push(c);
        i += 1;
    }
    if st.in_str.is_some() {
        out.push(b'"');
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Byte offsets of `tok` in `code` where it is a whole identifier-ish token (not preceded or
/// followed by an identifier byte). Linear: `match_indices` uses a two-way searcher.
pub fn token_positions<'a>(code: &'a str, tok: &'a str) -> impl Iterator<Item = usize> + 'a {
    let b = code.as_bytes();
    let tb = tok.as_bytes();
    let first_ident = tb.first().is_some_and(|c| is_ident(*c));
    let last_ident = tb.last().is_some_and(|c| is_ident(*c));
    code.match_indices(tok).filter_map(move |(pos, _)| {
        if first_ident && pos > 0 && is_ident(b[pos - 1]) {
            return None;
        }
        let end = pos + tb.len();
        if last_ident && end < b.len() && is_ident(b[end]) {
            return None;
        }
        Some(pos)
    })
}

pub fn has_token(code: &str, tok: &str) -> bool {
    token_positions(code, tok).next().is_some()
}

/// The next non-whitespace byte after `pos`.
pub fn next_non_ws(code: &str, pos: usize) -> Option<u8> {
    code.as_bytes()[pos.min(code.len())..]
        .iter()
        .copied()
        .find(|c| !c.is_ascii_whitespace())
}

/// The previous non-whitespace byte before `pos`.
pub fn prev_non_ws(code: &str, pos: usize) -> Option<u8> {
    code.as_bytes()[..pos.min(code.len())]
        .iter()
        .rev()
        .copied()
        .find(|c| !c.is_ascii_whitespace())
}

/// `name(` call that is not a method call (`.name(`) or attribute access.
pub fn has_free_call(code: &str, name: &str) -> bool {
    token_positions(code, name).any(|pos| {
        prev_non_ws(code, pos) != Some(b'.')
            && next_non_ws(code, pos + name.len()) == Some(b'(')
            && !code[..pos].trim_end().ends_with("def")
    })
}

/// Collapse runs of ASCII whitespace into nothing (for spacing-insensitive matching).
pub fn squash_ws(code: &str) -> String {
    code.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}
