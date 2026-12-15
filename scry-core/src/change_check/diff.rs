//! Defensive unified-diff parser. The diff is untrusted data: paths are recorded, never
//! resolved here (threat T3); every size is capped (T4); and anything that could hide an added
//! line from a scanner becomes a per-file anomaly that forces `unknown` (T6).

use std::time::Instant;

/// Hard caps on one diff (threat T4). A breach makes the verdict `unknown`.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_input_bytes: usize,
    pub max_files: usize,
    pub max_line_bytes: usize,
    pub max_total_lines: usize,
    /// Wall-clock budget for parsing and scanning.
    pub budget: std::time::Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_input_bytes: 16 * 1024 * 1024,
            max_files: 5_000,
            max_line_bytes: 64 * 1024,
            max_total_lines: 1_000_000,
            budget: std::time::Duration::from_secs(20),
        }
    }
}

/// Wall-clock deadline shared by the parser and the scanners.
#[derive(Debug, Clone, Copy)]
pub struct Deadline {
    end: Option<Instant>,
}

impl Deadline {
    pub fn start(limits: &Limits) -> Self {
        Deadline {
            end: Instant::now().checked_add(limits.budget),
        }
    }

    pub fn expired(&self) -> bool {
        match self.end {
            Some(end) => Instant::now() >= end,
            None => false,
        }
    }
}

/// Why a whole diff could not be judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Abort {
    InputTooLarge,
    TooManyFiles,
    LineTooLong { line: usize },
    TooManyLines,
    Timeout,
    Empty,
    NoFileSections,
}

impl Abort {
    pub fn rule(&self) -> &'static str {
        match self {
            Abort::InputTooLarge => "input_too_large",
            Abort::TooManyFiles => "too_many_files",
            Abort::LineTooLong { .. } => "line_too_long",
            Abort::TooManyLines => "too_many_lines",
            Abort::Timeout => "timeout",
            Abort::Empty => "empty_diff",
            Abort::NoFileSections => "diff_unparseable",
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            Abort::InputTooLarge => "diff exceeds the input size cap; not judged",
            Abort::TooManyFiles => "diff names more files than the cap; not judged",
            Abort::LineTooLong { .. } => "diff line exceeds the line length cap; not judged",
            Abort::TooManyLines => "diff exceeds the total line cap; not judged",
            Abort::Timeout => "time budget exhausted before the diff was fully scanned",
            Abort::Empty => "diff is empty; nothing to judge",
            Abort::NoFileSections => "no unified-diff file sections found",
        }
    }

    pub fn line(&self) -> usize {
        match self {
            Abort::LineTooLong { line } => *line,
            _ => 0,
        }
    }
}

/// A per-file reason the file's change cannot be fully read as text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Anomaly {
    /// `GIT binary patch` or `Binary files ... differ` section.
    Binary,
    /// A `\` line that is not the exact "No newline at end of file" marker.
    NonstandardMarker { line: usize },
    /// Hunk line counts do not match the `@@` header (smuggled or truncated lines).
    HunkCountMismatch { line: usize },
    /// A line inside a hunk that is not ` `, `+`, `-` or `\`.
    MalformedHunkLine { line: usize },
    /// Unparseable `@@` header.
    MalformedHunkHeader { line: usize },
    /// Added lines into `/dev/null` or removed lines from `/dev/null`.
    DevNullContent { line: usize },
    /// A `---` header with no `+++` header after it.
    MissingNewHeader { line: usize },
    /// A bare carriage return inside a header line (CR-only line endings or a CR split).
    EmbeddedCarriageReturn { line: usize },
}

impl Anomaly {
    pub fn rule(&self) -> &'static str {
        match self {
            Anomaly::Binary => "binary_patch",
            Anomaly::NonstandardMarker { .. } => "nonstandard_marker",
            Anomaly::HunkCountMismatch { .. } => "hunk_count_mismatch",
            Anomaly::MalformedHunkLine { .. } => "malformed_hunk_line",
            Anomaly::MalformedHunkHeader { .. } => "malformed_hunk_header",
            Anomaly::DevNullContent { .. } => "dev_null_content",
            Anomaly::MissingNewHeader { .. } => "missing_new_header",
            Anomaly::EmbeddedCarriageReturn { .. } => "embedded_carriage_return",
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            Anomaly::Binary => "binary patch section cannot be scanned as text",
            Anomaly::NonstandardMarker { .. } => {
                "backslash line is not the standard no-newline marker; content may be hidden"
            }
            Anomaly::HunkCountMismatch { .. } => {
                "hunk line counts disagree with the hunk header; lines may be hidden"
            }
            Anomaly::MalformedHunkLine { .. } => "unrecognized line inside a hunk",
            Anomaly::MalformedHunkHeader { .. } => "unparseable hunk header",
            Anomaly::DevNullContent { .. } => "hunk content does not match a /dev/null side",
            Anomaly::MissingNewHeader { .. } => "old-file header without a new-file header",
            Anomaly::EmbeddedCarriageReturn { .. } => {
                "bare carriage return inside a diff header; lines may be hidden"
            }
        }
    }

    pub fn line(&self) -> usize {
        match self {
            Anomaly::Binary => 0,
            Anomaly::NonstandardMarker { line }
            | Anomaly::HunkCountMismatch { line }
            | Anomaly::MalformedHunkLine { line }
            | Anomaly::MalformedHunkHeader { line }
            | Anomaly::DevNullContent { line }
            | Anomaly::MissingNewHeader { line }
            | Anomaly::EmbeddedCarriageReturn { line } => *line,
        }
    }

    /// Structural anomalies mean the diff text itself may hide lines; binary does not.
    pub fn is_structural(&self) -> bool {
        !matches!(self, Anomaly::Binary)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineKind {
    Context,
    Added,
    Removed,
}

#[derive(Debug, Clone)]
pub struct HunkLine {
    pub kind: LineKind,
    pub text: String,
    /// Line number in the new file (context and added lines).
    pub new_no: usize,
    /// Line number in the old file (context and removed lines).
    pub old_no: usize,
}

#[derive(Debug, Clone)]
pub struct Hunk {
    pub old_start: usize,
    pub old_len: usize,
    pub new_start: usize,
    pub new_len: usize,
    /// Section text after the second `@@` (function context), untrusted.
    pub section: String,
    pub lines: Vec<HunkLine>,
}

/// One file section of a diff. Paths are untrusted data with any `a/` or `b/` prefix removed;
/// `None` means `/dev/null`.
#[derive(Debug, Clone, Default)]
pub struct FileDiff {
    pub old_path: Option<String>,
    pub new_path: Option<String>,
    pub symlink: bool,
    pub hunks: Vec<Hunk>,
    pub anomalies: Vec<Anomaly>,
    old_dev_null: bool,
    new_dev_null: bool,
    git_header_new: Option<String>,
    git_header_old: Option<String>,
}

impl FileDiff {
    /// Best display / classification path: the new side, else the old side.
    pub fn path(&self) -> &str {
        self.new_path
            .as_deref()
            .or(self.old_path.as_deref())
            .or(self.git_header_new.as_deref())
            .or(self.git_header_old.as_deref())
            .unwrap_or("")
    }

    pub fn is_deleted(&self) -> bool {
        self.new_dev_null
    }

    pub fn is_new(&self) -> bool {
        self.old_dev_null
    }

    pub fn added_lines(&self) -> impl Iterator<Item = &HunkLine> {
        self.hunks
            .iter()
            .flat_map(|h| h.lines.iter())
            .filter(|l| l.kind == LineKind::Added)
    }

    pub fn has_additions(&self) -> bool {
        self.added_lines().next().is_some()
    }

    fn finish(&mut self) {
        if self.old_path.is_none() && !self.old_dev_null {
            self.old_path = self.git_header_old.clone();
        }
        if self.new_path.is_none() && !self.new_dev_null {
            self.new_path = self.git_header_new.clone();
        }
        if self.old_dev_null {
            self.old_path = None;
        }
        if self.new_dev_null {
            self.new_path = None;
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ParsedDiff {
    pub files: Vec<FileDiff>,
}

const NO_NEWLINE_MARKER: &str = "\\ No newline at end of file";

/// Decode a git C-quoted path (`"a/x\tb\303\251.rs"`). Returns `None` on malformed quoting.
pub fn unquote_c_path(s: &str) -> Option<String> {
    let inner = s.strip_prefix('"')?.strip_suffix('"')?;
    let bytes = inner.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b != b'\\' {
            if b == b'"' {
                return None;
            }
            out.push(b);
            i += 1;
            continue;
        }
        let next = *bytes.get(i + 1)?;
        match next {
            b'\\' => out.push(b'\\'),
            b'"' => out.push(b'"'),
            b'a' => out.push(0x07),
            b'b' => out.push(0x08),
            b'f' => out.push(0x0c),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'v' => out.push(0x0b),
            b'0'..=b'7' => {
                let digits = bytes.get(i + 1..i + 4)?;
                if !digits.iter().all(|d| (b'0'..=b'7').contains(d)) {
                    return None;
                }
                let v = (u32::from(digits[0] - b'0') << 6)
                    | (u32::from(digits[1] - b'0') << 3)
                    | u32::from(digits[2] - b'0');
                out.push(u8::try_from(v).ok()?);
                i += 4;
                continue;
            }
            _ => return None,
        }
        i += 2;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// Parse a `---`/`+++` header path. Returns `Ok(None)` for `/dev/null`.
fn parse_header_path(raw: &str) -> Option<String> {
    let raw = raw.trim_end();
    let path = if raw.starts_with('"') {
        // Quoted path, possibly followed by a tab and timestamp.
        let end = find_closing_quote(raw)?;
        unquote_c_path(&raw[..=end])?
    } else {
        // Unquoted: a tab separates an optional timestamp (GNU diff).
        raw.split('\t').next().unwrap_or("").to_string()
    };
    Some(path)
}

fn find_closing_quote(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Some(i),
            _ => i += 1,
        }
    }
    None
}

fn strip_ab_prefix(p: &str) -> String {
    p.strip_prefix("a/")
        .or_else(|| p.strip_prefix("b/"))
        .unwrap_or(p)
        .to_string()
}

/// Parse the two paths of `diff --git A B`.
fn parse_git_header_paths(rest: &str) -> (Option<String>, Option<String>) {
    let rest = rest.trim_end();
    if rest.starts_with('"') {
        let Some(end) = find_closing_quote(rest) else {
            return (None, None);
        };
        let a = unquote_c_path(&rest[..=end]);
        let tail = rest[end + 1..].trim_start();
        let b = if tail.starts_with('"') {
            unquote_c_path(tail)
        } else {
            Some(tail.to_string())
        };
        return (a.map(|s| strip_ab_prefix(&s)), b.map(|s| strip_ab_prefix(&s)));
    }
    if let Some(pos) = rest.rfind(" \"") {
        let a = &rest[..pos];
        let b = unquote_c_path(&rest[pos + 1..]);
        return (Some(strip_ab_prefix(a)), b.map(|s| strip_ab_prefix(&s)));
    }
    // Unquoted: `a/X b/X`. With spaces in names, split at " b/" when unambiguous.
    if let Some(pos) = rest.find(" b/") {
        if rest[pos + 1..].find(" b/").is_none() {
            return (
                Some(strip_ab_prefix(&rest[..pos])),
                Some(strip_ab_prefix(&rest[pos + 1..])),
            );
        }
    }
    let mut parts = rest.splitn(2, ' ');
    let a = parts.next().map(strip_ab_prefix);
    let b = parts.next().map(strip_ab_prefix);
    (a, b)
}

fn parse_range(s: &str) -> Option<(usize, usize)> {
    let (start, len) = match s.split_once(',') {
        Some((a, b)) => (a, b),
        None => (s, "1"),
    };
    let start = start.parse::<usize>().ok()?;
    let len = len.parse::<usize>().ok()?;
    Some((start, len))
}

fn parse_hunk_header(line: &str) -> Option<(usize, usize, usize, usize, String)> {
    let rest = line.strip_prefix("@@ -")?;
    let (old, rest) = rest.split_once(" +")?;
    let (new, rest) = rest.split_once(" @@")?;
    let (os, ol) = parse_range(old)?;
    let (ns, nl) = parse_range(new)?;
    Some((os, ol, ns, nl, rest.trim().to_string()))
}

fn mode_is_symlink(rest: &str) -> bool {
    rest.trim().starts_with("120000")
}

struct Parser {
    files: Vec<FileDiff>,
    cur: Option<FileDiff>,
    /// Remaining (old, new) lines of the open hunk.
    hunk_left: Option<(usize, usize)>,
    old_no: usize,
    new_no: usize,
    in_binary: bool,
    /// A `---` header awaiting its `+++` line.
    pending_old_header: Option<(Option<String>, usize)>,
}

impl Parser {
    fn cur(&mut self) -> &mut FileDiff {
        self.cur.get_or_insert_with(FileDiff::default)
    }

    fn close_hunk(&mut self, line_no: usize) {
        if let Some((o, n)) = self.hunk_left.take() {
            if o != 0 || n != 0 {
                self.cur()
                    .anomalies
                    .push(Anomaly::HunkCountMismatch { line: line_no });
            }
        }
    }

    fn close_file(&mut self, line_no: usize) {
        self.close_hunk(line_no);
        if let Some((_, l)) = self.pending_old_header.take() {
            self.cur().anomalies.push(Anomaly::MissingNewHeader { line: l });
        }
        if let Some(mut f) = self.cur.take() {
            f.finish();
            self.files.push(f);
        }
        self.in_binary = false;
    }
}

/// Parse a unified diff. Returns `Err(Abort)` when the whole diff cannot be judged.
pub fn parse_unified_diff(
    input: &str,
    limits: &Limits,
    deadline: &Deadline,
) -> Result<ParsedDiff, Abort> {
    if input.len() > limits.max_input_bytes {
        return Err(Abort::InputTooLarge);
    }
    if input.trim().is_empty() {
        return Err(Abort::Empty);
    }
    let mut p = Parser {
        files: Vec::new(),
        cur: None,
        hunk_left: None,
        old_no: 0,
        new_no: 0,
        in_binary: false,
        pending_old_header: None,
    };
    let mut total_lines = 0usize;
    let body = input.strip_suffix('\n').unwrap_or(input);
    for (idx, raw_line) in body.split('\n').enumerate() {
        let line_no = idx + 1;
        total_lines += 1;
        if total_lines > limits.max_total_lines {
            return Err(Abort::TooManyLines);
        }
        if raw_line.len() > limits.max_line_bytes {
            return Err(Abort::LineTooLong { line: line_no });
        }
        if line_no.is_multiple_of(4096) && deadline.expired() {
            return Err(Abort::Timeout);
        }
        // CRLF: strip exactly one trailing `\r`. Any other `\r` stays in the text and the
        // scanners split on it (threat T6: CR-split lines are scanned in every segment).
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);

        // Inside an open hunk, content lines take priority over headers.
        if let Some((old_left, new_left)) = p.hunk_left {
            if old_left > 0 || new_left > 0 {
                let first = line.as_bytes().first().copied();
                let (kind, text) = match first {
                    Some(b' ') => (Some(LineKind::Context), &line[1..]),
                    Some(b'+') => (Some(LineKind::Added), &line[1..]),
                    Some(b'-') => (Some(LineKind::Removed), &line[1..]),
                    // Some tools strip the single space of an empty context line.
                    None => (Some(LineKind::Context), ""),
                    Some(b'\\') => (None, line),
                    _ => {
                        p.cur()
                            .anomalies
                            .push(Anomaly::MalformedHunkLine { line: line_no });
                        p.hunk_left = None;
                        continue;
                    }
                };
                let Some(kind) = kind else {
                    if text != NO_NEWLINE_MARKER {
                        p.cur()
                            .anomalies
                            .push(Anomaly::NonstandardMarker { line: line_no });
                    }
                    continue;
                };
                let (mut o, mut n) = (old_left, new_left);
                let ok = match kind {
                    LineKind::Context => o > 0 && n > 0,
                    LineKind::Added => n > 0,
                    LineKind::Removed => o > 0,
                };
                if !ok {
                    p.cur()
                        .anomalies
                        .push(Anomaly::HunkCountMismatch { line: line_no });
                    p.hunk_left = None;
                    continue;
                }
                let hl = HunkLine {
                    kind,
                    text: text.to_string(),
                    new_no: if kind == LineKind::Removed { 0 } else { p.new_no },
                    old_no: if kind == LineKind::Added { 0 } else { p.old_no },
                };
                match kind {
                    LineKind::Context => {
                        o -= 1;
                        n -= 1;
                        p.old_no += 1;
                        p.new_no += 1;
                    }
                    LineKind::Added => {
                        n -= 1;
                        p.new_no += 1;
                    }
                    LineKind::Removed => {
                        o -= 1;
                        p.old_no += 1;
                    }
                }
                p.hunk_left = Some((o, n));
                if let Some(h) = p.cur().hunks.last_mut() {
                    h.lines.push(hl);
                }
                continue;
            }
        }

        // Outside hunk content, a bare CR can only hide structure (threat T6).
        if line.contains('\r') {
            p.cur()
                .anomalies
                .push(Anomaly::EmbeddedCarriageReturn { line: line_no });
            continue;
        }

        // Content-looking lines after a hunk's counts are exhausted were not declared by the
        // header: a crafted diff could smuggle added lines there (threat T6).
        if p.hunk_left == Some((0, 0))
            && matches!(line.as_bytes().first(), Some(b'+' | b' ' | b'-'))
            && !line.starts_with("--- ")
            // `git format-patch` signature separator.
            && line != "-- "
        {
            p.cur()
                .anomalies
                .push(Anomaly::HunkCountMismatch { line: line_no });
            continue;
        }

        // A `\` marker right after a finished hunk is legitimate.
        if line.starts_with('\\') {
            if line != NO_NEWLINE_MARKER {
                p.cur()
                    .anomalies
                    .push(Anomaly::NonstandardMarker { line: line_no });
            }
            continue;
        }

        if let Some(rest) = line.strip_prefix("diff --git ") {
            p.close_file(line_no);
            if p.files.len() >= limits.max_files {
                return Err(Abort::TooManyFiles);
            }
            let (a, b) = parse_git_header_paths(rest);
            let f = p.cur();
            f.git_header_old = a;
            f.git_header_new = b;
            continue;
        }

        if p.in_binary {
            // Base85 payload lines until the next file section.
            continue;
        }

        if let Some(rest) = line.strip_prefix("--- ") {
            if p.pending_old_header.is_none() {
                p.close_hunk(line_no);
                // A `---` after hunks of the same file starts a new (plain) file section.
                if p.cur.as_ref().is_some_and(|f| !f.hunks.is_empty()) {
                    p.close_file(line_no);
                    if p.files.len() >= limits.max_files {
                        return Err(Abort::TooManyFiles);
                    }
                }
                let path = if rest.trim_end() == "/dev/null" {
                    None
                } else {
                    Some(parse_header_path(rest).map(|s| strip_ab_prefix(&s)))
                };
                match path {
                    None => p.pending_old_header = Some((None, line_no)),
                    Some(Some(s)) => p.pending_old_header = Some((Some(s), line_no)),
                    Some(None) => {
                        p.cur()
                            .anomalies
                            .push(Anomaly::MalformedHunkHeader { line: line_no });
                    }
                }
                continue;
            }
        }

        if let Some(rest) = line.strip_prefix("+++ ") {
            if let Some((old, _)) = p.pending_old_header.take() {
                let f = p.cur();
                match old {
                    None => f.old_dev_null = true,
                    Some(o) => f.old_path = Some(o),
                }
                if rest.trim_end() == "/dev/null" {
                    f.new_dev_null = true;
                } else {
                    match parse_header_path(rest) {
                        Some(s) => f.new_path = Some(strip_ab_prefix(&s)),
                        None => f
                            .anomalies
                            .push(Anomaly::MalformedHunkHeader { line: line_no }),
                    }
                }
                continue;
            }
        }

        if let Some((_, l)) = p.pending_old_header.take() {
            p.cur().anomalies.push(Anomaly::MissingNewHeader { line: l });
        }

        if line.starts_with("@@ ") || line == "@@" {
            p.close_hunk(line_no);
            if p.cur.is_none() {
                // A hunk with no file header: nothing to attribute it to.
                let mut f = FileDiff::default();
                f.anomalies.push(Anomaly::MalformedHunkHeader { line: line_no });
                p.cur = Some(f);
                continue;
            }
            match parse_hunk_header(line) {
                Some((os, ol, ns, nl, section)) => {
                    let f = p.cur();
                    if (f.old_dev_null && ol > 0) || (f.new_dev_null && nl > 0) {
                        f.anomalies.push(Anomaly::DevNullContent { line: line_no });
                    }
                    f.hunks.push(Hunk {
                        old_start: os,
                        old_len: ol,
                        new_start: ns,
                        new_len: nl,
                        section,
                        lines: Vec::new(),
                    });
                    p.old_no = os.max(1);
                    p.new_no = ns.max(1);
                    p.hunk_left = Some((ol, nl));
                }
                None => {
                    p.cur()
                        .anomalies
                        .push(Anomaly::MalformedHunkHeader { line: line_no });
                }
            }
            continue;
        }

        // Extended git headers (only meaningful inside a file section).
        if p.cur.is_some() {
            if line.starts_with("GIT binary patch") || line.starts_with("Binary files ") {
                p.close_hunk(line_no);
                p.cur().anomalies.push(Anomaly::Binary);
                p.in_binary = line.starts_with("GIT binary patch");
                continue;
            }
            if let Some(rest) = line
                .strip_prefix("new file mode ")
                .or_else(|| line.strip_prefix("new mode "))
            {
                if mode_is_symlink(rest) {
                    p.cur().symlink = true;
                }
                if line.starts_with("new file mode ") {
                    p.cur().old_dev_null = true;
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("deleted file mode ") {
                if mode_is_symlink(rest) {
                    p.cur().symlink = true;
                }
                p.cur().new_dev_null = true;
                continue;
            }
            if let Some(rest) = line.strip_prefix("old mode ") {
                if mode_is_symlink(rest) {
                    p.cur().symlink = true;
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("index ") {
                if let Some((_, mode)) = rest.split_once(' ') {
                    if mode_is_symlink(mode) {
                        p.cur().symlink = true;
                    }
                }
                continue;
            }
            for (prefix, is_new) in [
                ("rename from ", false),
                ("rename to ", true),
                ("copy from ", false),
                ("copy to ", true),
            ] {
                if let Some(rest) = line.strip_prefix(prefix) {
                    let path = if rest.starts_with('"') {
                        unquote_c_path(rest)
                    } else {
                        Some(rest.to_string())
                    };
                    let f = p.cur();
                    if is_new {
                        f.git_header_new = path;
                    } else {
                        f.git_header_old = path;
                    }
                }
            }
        }
        // Anything else (commit message preamble, `similarity index`, trailers) is ignored:
        // it is not part of any hunk and `git apply` ignores it too.
    }
    p.close_file(usize::MAX);
    if p.files.is_empty() {
        return Err(Abort::NoFileSections);
    }
    if p.files.len() > limits.max_files {
        return Err(Abort::TooManyFiles);
    }
    Ok(ParsedDiff { files: p.files })
}

/// Apply a file's hunks to `pre` (forward). `None` when context or removed lines disagree.
pub fn apply_forward(pre: &str, file: &FileDiff) -> Option<String> {
    let pre_lines: Vec<&str> = split_text_lines(pre);
    let mut out: Vec<String> = Vec::with_capacity(pre_lines.len() + 16);
    let mut cursor = 0usize; // index into pre_lines
    for h in &file.hunks {
        let start = if h.old_len == 0 {
            h.old_start
        } else {
            h.old_start.checked_sub(1)?
        };
        if start < cursor || start > pre_lines.len() {
            return None;
        }
        out.extend(pre_lines[cursor..start].iter().map(|s| (*s).to_string()));
        cursor = start;
        for l in &h.lines {
            match l.kind {
                LineKind::Context | LineKind::Removed => {
                    if pre_lines.get(cursor).copied()? != l.text {
                        return None;
                    }
                    if l.kind == LineKind::Context {
                        out.push(l.text.clone());
                    }
                    cursor += 1;
                }
                LineKind::Added => out.push(l.text.clone()),
            }
        }
    }
    out.extend(pre_lines[cursor..].iter().map(|s| (*s).to_string()));
    Some(out.join("\n"))
}

/// True when `post` already contains every hunk's new side at its stated position (the
/// checkout root is the post-change tree).
pub fn matches_post_image(post: &str, file: &FileDiff) -> bool {
    let post_lines: Vec<&str> = split_text_lines(post);
    file.hunks.iter().all(|h| {
        h.lines
            .iter()
            .filter(|l| l.kind != LineKind::Removed)
            .all(|l| {
                l.new_no
                    .checked_sub(1)
                    .and_then(|i| post_lines.get(i))
                    .is_some_and(|s| *s == l.text)
            })
    })
}

/// Lines of a file, with a trailing CR stripped from each (so CRLF checkouts compare equal).
pub fn split_text_lines(text: &str) -> Vec<&str> {
    let mut v: Vec<&str> = text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    if text.ends_with('\n') {
        v.pop();
    }
    v
}
