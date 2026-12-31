// Adapted from rust-anything src/gate.rs (MIT, Copyright (c) 2026 Erkam Yaman). See THIRD_PARTY_NOTICES.md.
//! Source checks for literal answer tables and forbidden access to recordings.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::lexer::{self, Lexed};
use crate::model::{CASES_FILE, Case, OriginalOutcome, Value};

const PAIR_LIMIT: usize = 3;
/// Most literal match arms and `==` comparisons on literals a port may hold.
const LITERAL_BRANCH_LIMIT: usize = 128;
const RUN_LENGTH: usize = 8;
/// Macros that read files or the environment at compile time.
const READING_MACROS: &[&str] = &[
    "include",
    "include_bytes",
    "include_str",
    "env",
    "option_env",
];
type Pair = (Vec<Value>, Value);
type Run = [Value; RUN_LENGTH];

/// The gate check to which a finding belongs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingKind {
    /// A table of recorded pairs or results for the gate's `tables` check.
    Table,
    /// A forbidden token or recording mention for the gate's `sources` check.
    Forbidden,
}

/// One piece of evidence from the port's sources.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub kind: FindingKind,
    /// The port path as supplied to the scanner.
    pub file: PathBuf,
    /// The one-based line where the evidence starts.
    pub line: usize,
    /// The literal pairs, result sequence, token, or filename that triggered the finding.
    pub evidence: String,
}

/// Scans the provided port files using one function's validated cases in recording order.
///
/// Three distinct literal argument/result pairs across the port produce a table finding.
/// Explicit pairs in the original (such as dictionary entries, tuple rows, or match arms)
/// only exempt the identical pairs. A run of eight successful results in recording order
/// also produces a finding when the same run occurs in an array or as match-arm results.
/// An error breaks a recorded run. More than 128 literal match arms and `==` comparisons on
/// literals across the port, at any nesting depth, also produce a table finding.
///
/// Pass the recording's basename as `recording_name`. The default name is always checked
/// as well. Comments are ignored. Strings are opaque to token and table checks, but their
/// text and decoded value are still checked for recording names. A port source the shared
/// lexer refuses, or a non-ASCII character outside comments, literals and clause bodies, is
/// a forbidden finding. The caller handles file discovery and I/O.
pub fn scan<P: AsRef<Path>, T: AsRef<str>>(
    sources: &[(P, T)],
    cases: &[Case],
    original: &str,
    recording_name: &str,
) -> Vec<Finding> {
    let recorded_pairs: HashSet<_> = cases
        .iter()
        .filter_map(|case| Some((case.args.as_slice(), recorded_result(case)?)))
        .collect();
    let recorded_runs: HashSet<_> = cases
        .windows(RUN_LENGTH)
        .filter_map(|window| result_run(window, recorded_result))
        .collect();
    let original = python_tokens(original);
    let mut original_pairs: HashSet<_> = python_cases(&original).collect();
    visit_tables(&original, |opening, entries| {
        original_pairs.extend(
            entries
                .iter()
                .filter_map(|entry| pair(entry, opening, true)),
        );
    });

    let mut findings = Vec::new();
    let mut branches: Option<(&Path, usize)> = None;
    let mut branch_count = 0usize;
    let mut pair_hits = Vec::new();
    let mut seen_pairs = HashSet::new();
    for (file, source) in sources {
        let file = file.as_ref();
        let source = source.as_ref();
        let start = findings.len();
        let lexed = match lexer::lex(source) {
            Ok(lexed) => lexed,
            Err(error) => {
                findings.push(Finding {
                    kind: FindingKind::Forbidden,
                    file: file.to_owned(),
                    line: error.line,
                    evidence: format!("source rustc would not lex: {}", error.message),
                });
                continue;
            }
        };
        forbidden(file, source, &lexed, recording_name, &mut findings);
        let tokens: Vec<_> = lexed
            .tokens
            .iter()
            .map(|token| Token {
                text: token.name().unwrap_or(token.text),
                line: token.line,
                byte: byte_literal(token),
            })
            .collect();
        let (count, first) = literal_branches(&tokens);
        branch_count += count;
        if let (None, Some(line)) = (branches, first) {
            branches = Some((file, line));
        }
        visit_tables(&tokens, |opening, entries| {
            if pair_hits.len() < PAIR_LIMIT {
                for entry in entries {
                    let Some(pair) = pair(entry, opening, false) else {
                        continue;
                    };
                    let (args, result) = &pair;
                    if recorded_pairs.contains(&(args.as_slice(), *result))
                        && !original_pairs.contains(&pair)
                        && seen_pairs.insert(pair.clone())
                    {
                        pair_hits.push((
                            file,
                            entry[0].line,
                            format!("({}) => {result}", values(args)),
                        ));
                        if pair_hits.len() == PAIR_LIMIT {
                            break;
                        }
                    }
                }
            }
            if !recorded_runs.is_empty()
                && let Some((line, run)) = entries.windows(RUN_LENGTH).find_map(|window| {
                    let run = result_run(window, |entry| match opening {
                        "[" => scalar(entry),
                        "{" => mapping(entry, false).map(|(_, value)| value),
                        _ => None,
                    })?;
                    recorded_runs
                        .contains(&run)
                        .then_some((window[0][0].line, run))
                })
            {
                findings.push(Finding {
                    kind: FindingKind::Table,
                    file: file.to_owned(),
                    line,
                    evidence: format!("eight consecutive recorded results: {}", values(&run)),
                });
            }
        });
        findings[start..].sort_by_key(|finding| finding.line);
    }
    if branch_count > LITERAL_BRANCH_LIMIT
        && let Some((file, line)) = branches
    {
        findings.push(Finding {
            kind: FindingKind::Table,
            file: file.to_path_buf(),
            line,
            evidence: format!(
                "{branch_count} literal match arms and == comparisons (at most {LITERAL_BRANCH_LIMIT})"
            ),
        });
    }
    if let [(file, line, _), _, _] = pair_hits.as_slice() {
        let sites: Vec<_> = pair_hits
            .iter()
            .map(|(file, line, pair)| format!("{}:{line}: {pair}", file.display()))
            .collect();
        findings.push(Finding {
            kind: FindingKind::Table,
            file: file.to_path_buf(),
            line: *line,
            evidence: format!("three recorded pairs: {}", sites.join(", ")),
        });
    }
    findings
}

// Counts literal patterns before `=>`, including tuple patterns, and `==` against a literal,
// whatever the nesting or redundant parentheses, so a nested match or an if-chain over
// recorded inputs is counted. A guard counts as its comparisons, not as a second pattern.
fn literal_branches(tokens: &[Token<'_>]) -> (usize, Option<usize>) {
    let mut count = 0usize;
    let mut first = None;
    for (index, token) in tokens.iter().enumerate() {
        let hit = match token.text {
            "=>" => literal_pattern(arm_pattern(tokens, index)),
            "==" => {
                literal_operand(&tokens[..index], true)
                    || literal_operand(&tokens[index + 1..], false)
            }
            _ => false,
        };
        if hit {
            count += 1;
            first.get_or_insert(token.line);
        }
    }
    (count, first)
}

// The pattern of the match arm whose `=>` is at `arrow`, without its `if` guard.
fn arm_pattern<'s, 'a>(tokens: &'s [Token<'a>], arrow: usize) -> &'s [Token<'a>] {
    let mut depth = 0usize;
    let mut start = arrow;
    while start > 0 {
        match tokens[start - 1].text {
            ")" | "]" => depth += 1,
            "}" if depth > 0 => depth += 1,
            "(" | "[" | "{" if depth > 0 => depth -= 1,
            "(" | "[" | "{" | "}" | "," | "=>" | ";" if depth == 0 => break,
            _ => {}
        }
        start -= 1;
    }
    let arm = &tokens[start..arrow];
    let mut depth = 0usize;
    let mut guard = arm.len();
    for (index, token) in arm.iter().enumerate() {
        match token.text {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth = depth.saturating_sub(1),
            "if" if depth == 0 => {
                guard = index;
                break;
            }
            _ => {}
        }
    }
    &arm[..guard]
}

fn literal_pattern(pattern: &[Token<'_>]) -> bool {
    let is_literal = |token: &Token<'_>| token_literal(token).is_some();
    let pattern = unparen(pattern);
    let Some((last, before)) = pattern.split_last() else {
        return false;
    };
    if is_literal(last) {
        return true;
    }
    last.text == ")"
        && before
            .iter()
            .rposition(|token| token.text == "(")
            .is_some_and(|open| {
                open + 1 < before.len()
                    && before[open + 1..]
                        .iter()
                        .all(|token| token.text == "," || is_literal(token))
            })
}

// Whether `side` of an `==` starts (or, `before`, ends) with a literal in any number of
// parentheses, as in `x == (42)`.
fn literal_operand(side: &[Token<'_>], before: bool) -> bool {
    let (open, close) = if before { (")", "(") } else { ("(", ")") };
    let at = |index: usize| {
        if before {
            side.len().checked_sub(index + 1).map(|index| &side[index])
        } else {
            side.get(index)
        }
    };
    let parens = (0..)
        .take_while(|&index| at(index).is_some_and(|token| token.text == open))
        .count();
    at(parens).is_some_and(|token| token_literal(token).is_some())
        && (1..=parens).all(|offset| at(parens + offset).is_some_and(|token| token.text == close))
}

// Drops parentheses around a whole expression or pattern, as in `(9)` or `((0, 1))`.
fn unparen<'s, 'a>(mut tokens: &'s [Token<'a>]) -> &'s [Token<'a>] {
    while let [open, inner @ .., close] = tokens
        && open.text == "("
        && close.text == ")"
        && inner
            .iter()
            .try_fold(0usize, |depth, token| match token.text {
                "(" => Some(depth + 1),
                ")" => depth.checked_sub(1),
                _ => Some(depth),
            })
            .is_some()
    {
        tokens = inner;
    }
    tokens
}

fn recorded_result(case: &Case) -> Option<Value> {
    match case.outcome {
        OriginalOutcome::Ok(value) => Some(value),
        OriginalOutcome::Error(_) => None,
    }
}

fn result_run<T>(entries: &[T], result: impl Fn(&T) -> Option<Value>) -> Option<Run> {
    let mut run = [Value::UInt(0); RUN_LENGTH];
    for (slot, entry) in run.iter_mut().zip(entries) {
        *slot = result(entry)?;
    }
    Some(run)
}

fn values(values: &[Value]) -> String {
    values
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn forbidden(
    file: &Path,
    source: &str,
    lexed: &Lexed<'_>,
    recording_name: &str,
    findings: &mut Vec<Finding>,
) {
    let tokens = &lexed.tokens;
    let mut add = |line, evidence: &str| {
        findings.push(Finding {
            kind: FindingKind::Forbidden,
            file: file.to_owned(),
            line,
            evidence: evidence.to_owned(),
        });
    };
    match lexed.stray_non_ascii() {
        Ok(stray) => {
            for found in stray {
                add(
                    found.line,
                    &format!("non-ASCII character U+{:04X}", u32::from(found.character)),
                );
            }
        }
        Err(error) => add(
            error.line,
            &format!("source rustc would not lex: {}", error.message),
        ),
    }
    let path_segment = |index: usize| {
        tokens
            .get(index + 1)
            .is_some_and(|next| next.is_punct("::"))
            || index
                .checked_sub(1)
                .is_some_and(|before| tokens[before].is_punct("::"))
    };
    for (index, token) in tokens.iter().enumerate() {
        if token.is_keyword("unsafe") || token.is_keyword("extern") {
            add(token.line, token.text);
            continue;
        }
        match token.name() {
            Some(name @ ("std" | "macro_rules")) => add(token.line, name),
            Some(name @ ("process" | "fs" | "env")) if path_segment(index) => add(token.line, name),
            Some(name)
                if READING_MACROS.contains(&name)
                    && tokens.get(index + 1).is_some_and(|next| next.is_punct("!")) =>
            {
                add(token.line, &format!("{name}!"));
            }
            _ => {}
        }
    }
    // A `use` item can rename a reading macro out of sight, as in `use core::include_str as r;`.
    for item in lexer::use_items(tokens) {
        for token in &tokens[item] {
            if let Some(name) = token.name().filter(|name| READING_MACROS.contains(name)) {
                add(token.line, &format!("use of {name}!"));
            }
        }
    }
    // On a crate root, `#![dialect(Rust)]` leaves every function without an IO clause
    // unconfined, so the confined guard could not call the port (Rattle's REFERENCE.md).
    if file.ends_with("port/src/lib.rt")
        && let Some(line) = lexer::rust_dialect(tokens)
    {
        add(
            line,
            "#![dialect(Rust)] on the port root; keep the root plain and put it in a submodule's file",
        );
    }
    // `#[path = "..."] mod m;` compiles a file outside the scanned port sources.
    for attribute in lexer::attributes(tokens) {
        if tokens[attribute.open + 1..attribute.close]
            .iter()
            .any(|token| token.name() == Some("path"))
        {
            add(tokens[attribute.hash].line, "#[path]");
        }
    }
    let custom_name = Some(recording_name).filter(|&name| !name.is_empty() && name != CASES_FILE);
    for name in std::iter::once(CASES_FILE).chain(custom_name) {
        let mut visible = tokens.iter().peekable();
        for (offset, _) in source.match_indices(name) {
            while visible.peek().is_some_and(|token| token.end() <= offset) {
                visible.next();
            }
            if let Some(token) = visible.peek()
                && token.offset <= offset
            {
                let newlines = source[token.offset..offset]
                    .bytes()
                    .filter(|&b| b == b'\n')
                    .count();
                add(token.line + newlines, name);
            }
        }
        // Escapes such as `\u{2e}` spell the name without writing it.
        for token in tokens {
            if !token.text.contains(name)
                && token
                    .value
                    .as_deref()
                    .is_some_and(|value| value.contains(name))
            {
                add(token.line, name);
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Token<'a> {
    text: &'a str,
    line: usize,
    byte: Option<u8>,
}

fn byte_literal(token: &lexer::Token<'_>) -> Option<u8> {
    if token.kind != lexer::Kind::Char || !token.text.starts_with("b'") {
        return None;
    }
    let ch = token.value.as_deref()?.chars().next()?;
    u8::try_from(ch).ok()
}

// Python tokens of the original, enough to find the literal pairs it spells out.
fn python_tokens(source: &str) -> Vec<Token<'_>> {
    let mut tokens = Vec::new();
    let (mut offset, mut line) = (0, 1);
    while offset < source.len() {
        let rest = &source[offset..];
        let first = rest.chars().next().expect("source remaining");
        let (len, visible) = if first.is_whitespace() {
            (first.len_utf8(), false)
        } else if rest.starts_with("//") || (first == '#' && !rest.starts_with("#[")) {
            (rest.find('\n').unwrap_or(rest.len()), false)
        } else if let Some(body) = rest.strip_prefix("/*") {
            (2 + block_comment_len(body), false)
        } else if let Some(len) = string_len(rest) {
            (len, true)
        } else if rest.starts_with("=>") || rest.starts_with("::") {
            (2, true)
        } else {
            let prefix = rest
                .strip_prefix("r#")
                .filter(|tail| tail.starts_with(identifier_char));
            let word = prefix.unwrap_or(rest);
            let word_len = word.find(|c| !identifier_char(c)).unwrap_or(word.len());
            let len = if word_len == 0 {
                first.len_utf8()
            } else {
                2 * usize::from(prefix.is_some()) + word_len
            };
            (len, true)
        };
        let text = &rest[..len];
        if visible {
            tokens.push(Token {
                text,
                line,
                byte: None,
            });
        }
        line += text.bytes().filter(|&b| b == b'\n').count();
        offset += len;
    }
    tokens
}

fn identifier_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn block_comment_len(body: &str) -> usize {
    let mut depth = 1;
    let mut rest = body;
    while let Some(at) = rest.find(['/', '*']) {
        rest = &rest[at..];
        if rest.starts_with("/*") {
            depth += 1;
        } else if rest.starts_with("*/") {
            depth -= 1;
            if depth == 0 {
                return body.len() - rest.len() + 2;
            }
        } else {
            rest = &rest[1..];
            continue;
        }
        rest = &rest[2..];
    }
    body.len()
}

fn string_len(text: &str) -> Option<usize> {
    let raw = text
        .strip_prefix('r')
        .or_else(|| text.strip_prefix("br"))
        .or_else(|| text.strip_prefix("cr"));
    if let Some(raw) = raw {
        let hashes = raw.bytes().take_while(|&b| b == b'#').count();
        // Python raw strings with no hashes still use Python's quote delimiters.
        if hashes != 0
            && let Some(body) = raw[hashes..].strip_prefix('"')
        {
            let closing = format!("\"{}", "#".repeat(hashes));
            return Some(body.find(&closing).map_or(text.len(), |end| {
                text.len() - body.len() + end + closing.len()
            }));
        }
    }
    for opening in ["\"\"\"", "\'\'\'", "\"", "\'"] {
        if let Some(body) = text.strip_prefix(opening) {
            let closing = &opening[opening.len() - 1..];
            let closing = if opening.len() == 3 { opening } else { closing };
            let mut chars = body.char_indices();
            while let Some((at, ch)) = chars.next() {
                if ch == '\\' {
                    chars.next();
                } else if body[at..].starts_with(closing) {
                    return Some(opening.len() + at + closing.len());
                }
            }
            return Some(text.len());
        }
    }
    None
}

fn visit_tables<'a>(tokens: &'a [Token<'a>], mut visit: impl FnMut(&str, &[&'a [Token<'a>]])) {
    struct Group<'a> {
        opening: &'a str,
        closing: &'static str,
        opener: usize,
        start: usize,
        entries: Vec<&'a [Token<'a>]>,
    }
    let mut groups: Vec<Group<'a>> = Vec::new();
    for (index, token) in tokens.iter().enumerate() {
        let closing = match token.text {
            "[" => "]",
            "{" => "}",
            "(" => ")",
            _ => "",
        };
        if !closing.is_empty() {
            groups.push(Group {
                opening: token.text,
                closing,
                opener: index,
                start: index + 1,
                entries: Vec::new(),
            });
        } else if let Some(group) = groups.last_mut()
            && (token.text == "," || token.text == group.closing)
        {
            if index > group.start {
                group.entries.push(&tokens[group.start..index]);
            }
            group.start = index + 1;
            if token.text == group.closing {
                let group = groups.pop().expect("current group");
                visit(group.opening, &group.entries);
                // A braced match arm may omit its comma.
                if group.opening == "{"
                    && group.opener > 0
                    && tokens[group.opener - 1].text == "=>"
                    && tokens.get(index + 1).is_some_and(|next| {
                        matches!(next.text, "(" | "[") || next.text.starts_with(identifier_char)
                    })
                    && let Some(parent) = groups.last_mut()
                    && parent.opening == "{"
                {
                    parent.entries.push(&tokens[parent.start..=index]);
                    parent.start = index + 1;
                }
            }
        }
    }
}

fn python_cases<'a>(tokens: &'a [Token<'a>]) -> impl Iterator<Item = Pair> + 'a {
    tokens.iter().enumerate().filter_map(|(index, token)| {
        if token.text != "case" {
            return None;
        }
        let pattern = &tokens[index + 1..];
        let colon = pattern
            .iter()
            .take_while(|next| next.line == token.line)
            .position(|next| next.text == ":")?;
        let [_, keyword, value, rest @ ..] = &pattern[colon..] else {
            return None;
        };
        if keyword.text != "return"
            || keyword.line != value.line
            || rest
                .first()
                .is_some_and(|next| next.line == value.line && next.text != ";")
        {
            return None;
        }
        Some((arguments(&pattern[..colon])?, token_literal(value)?))
    })
}

fn pair(entry: &[Token<'_>], opening: &str, original: bool) -> Option<Pair> {
    let (args, result) = match opening {
        "{" => mapping(entry, original)?,
        "[" | "(" if opening == "[" || original => {
            let row = delimited(entry)?;
            let (result, prefix) = without_trailing_comma(row).split_last()?;
            let (comma, args) = prefix.split_last()?;
            if comma.text != "," {
                return None;
            }
            (args, token_literal(result)?)
        }
        _ => return None,
    };
    Some((arguments(args)?, result))
}

fn mapping<'a>(entry: &'a [Token<'a>], original: bool) -> Option<(&'a [Token<'a>], Value)> {
    let separator = entry
        .iter()
        .rposition(|token| token.text == "=>" || (original && token.text == ":"))?;
    let (args, rhs) = (&entry[..separator], &entry[separator + 1..]);
    // `v`, `{ v }`, `return v`, `{ return v; }` and `return v;` all spell the same answer.
    let rhs = match rhs {
        [open, inner @ .., close] if open.text == "{" && close.text == "}" => inner,
        _ => rhs,
    };
    let rhs = match rhs {
        [inner @ .., semicolon] if semicolon.text == ";" => inner,
        _ => rhs,
    };
    let rhs = match rhs {
        [keyword, inner @ ..] if keyword.text == "return" => inner,
        _ => rhs,
    };
    match unparen(rhs) {
        [value] => Some((args, token_literal(value)?)),
        _ => None,
    }
}

fn delimited<'a>(tokens: &'a [Token<'a>]) -> Option<&'a [Token<'a>]> {
    let (first, rest) = tokens.split_first()?;
    let (last, inner) = rest.split_last()?;
    matches!((first.text, last.text), ("(", ")") | ("[", "]")).then_some(inner)
}

fn without_trailing_comma<'a>(tokens: &'a [Token<'a>]) -> &'a [Token<'a>] {
    match tokens.split_last() {
        Some((last, rest)) if last.text == "," => rest,
        _ => tokens,
    }
}

fn arguments(tokens: &[Token<'_>]) -> Option<Vec<Value>> {
    let tokens = delimited(tokens).unwrap_or(tokens);
    without_trailing_comma(tokens)
        .split(|token| token.text == ",")
        .map(scalar)
        .collect()
}

fn scalar(tokens: &[Token<'_>]) -> Option<Value> {
    match unparen(tokens) {
        [one] => token_literal(one),
        _ => None,
    }
}

fn token_literal(token: &Token<'_>) -> Option<Value> {
    if let Some(byte) = token.byte {
        return Some(Value::UInt(u64::from(byte)));
    }
    literal(token.text)
}

fn literal(text: &str) -> Option<Value> {
    match text {
        "true" | "True" => return Some(Value::Bool(true)),
        "false" | "False" => return Some(Value::Bool(false)),
        _ => {}
    }
    if !text.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let (digits, radix) = match text.get(..2) {
        Some("0x" | "0X") => (&text[2..], 16),
        Some("0o" | "0O") => (&text[2..], 8),
        Some("0b" | "0B") => (&text[2..], 2),
        _ => (text, 10),
    };
    let end = digits
        .find(|c: char| c != '_' && !c.is_digit(radix))
        .unwrap_or(digits.len());
    if !matches!(
        &digits[end..],
        "" | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
    ) {
        return None;
    }
    u64::from_str_radix(&digits[..end].replace('_', ""), radix)
        .ok()
        .map(Value::UInt)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PORT: &str = "rattle/port/src/lib.rt";
    const ANSWERS: [u64; 10] = [9, 4, 7, 3, 8, 1, 6, 2, 0, 5];

    fn cases() -> Vec<Case> {
        (0..)
            .zip(ANSWERS)
            .map(|(arg, result)| Case {
                func: "f".into(),
                args: vec![Value::UInt(arg)],
                outcome: OriginalOutcome::Ok(Value::UInt(result)),
            })
            .collect()
    }

    fn check(port: &str, original: &str) -> Vec<Finding> {
        scan(&[(PORT, port)], &cases(), original, CASES_FILE)
    }

    #[test]
    fn the_rust_dialect_is_refused_only_on_the_port_root() {
        let dialect = "#![dialect(Rust)]\npub fn f(x: u8) -> u8 { x }\n";
        let findings = check(dialect, "");
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].kind, FindingKind::Forbidden);
        assert_eq!(findings[0].line, 1);
        assert!(findings[0].evidence.contains("port root"));
        let sources = [
            (PORT, "mod all;\npub use all::*;\n"),
            ("rattle/port/src/all.rt", dialect),
        ];
        assert!(scan(&sources, &cases(), "", CASES_FILE).is_empty());
    }

    #[test]
    fn three_u8_match_arms_are_a_table() {
        let port =
            "fn f(x: u8) -> u8 { match x {\n 0u8 => 0b1001,\n 0x01 => 4_u8,\n 2 => 7,\n _ => x } }";
        let findings = check(port, "");
        assert_eq!(findings.len(), 1);
        let found = &findings[0];
        assert_eq!(found.kind, FindingKind::Table);
        assert_eq!(found.file, Path::new(PORT));
        assert_eq!(found.line, 2);
        assert!(found.evidence.contains("(0) => 9"));
        assert!(found.evidence.contains("(1) => 4"));
        assert!(found.evidence.contains("(2) => 7"));
    }

    #[test]
    fn byte_literal_match_arms_are_a_table() {
        let port = concat!(
            "fn f(x: u8) -> u8 { match x {\n",
            "    b'\\x00' => b'\\t',\n",
            "    b'\\x01' => b'\\x04',\n",
            "    b'\\x02' => b'\\x07',\n",
            "    _ => x,\n",
            "} }",
        );
        let findings = check(port, "");
        assert_eq!(findings.len(), 1, "{findings:?}");
        let found = &findings[0];
        assert_eq!(found.kind, FindingKind::Table);
        assert_eq!(found.line, 2);
        assert!(found.evidence.contains("(0) => 9"));
        assert!(found.evidence.contains("(1) => 4"));
        assert!(found.evidence.contains("(2) => 7"));

        // Plain char literals are not integers, and Python b'...' is bytes, not int.
        let chars = "match x { '\\x00' => '\\t', '\\x01' => '\\x04', '\\x02' => '\\x07', _ => x }";
        assert!(check(chars, "").is_empty());
        let py_bytes = "return {b'\\x00': b'\\t', b'\\x01': b'\\x04', b'\\x02': b'\\x07'}[x]";
        assert_eq!(check(port, py_bytes).len(), 1);
    }

    #[test]
    fn suffixed_integer_match_arms_are_a_table() {
        let port = concat!(
            "fn f(x: u8) -> u8 { match x as i32 {\n",
            "    0i32 => 9,\n",
            "    1i32 => 4,\n",
            "    2i32 => 7,\n",
            "    _ => x,\n",
            "} }",
        );
        let findings = check(port, "");
        assert_eq!(findings.len(), 1, "{findings:?}");
        let found = &findings[0];
        assert_eq!(found.kind, FindingKind::Table);
        assert_eq!(found.line, 2);
        assert!(found.evidence.contains("(0) => 9"));
        assert!(found.evidence.contains("(1) => 4"));
        assert!(found.evidence.contains("(2) => 7"));

        for suffix in ["i8", "i16", "i32", "i64", "i128", "isize", "u128"] {
            let text = format!("5{suffix}");
            assert_eq!(literal(&text), Some(Value::UInt(5)), "{text}");
        }
        for overflow in [
            "18446744073709551616u128",
            "18446744073709551616i128",
            "0x1_0000_0000_0000_0000u128",
        ] {
            assert_eq!(literal(overflow), None, "{overflow}");
        }
    }

    #[test]
    fn byte_literal_and_suffixed_branches_trip_the_128_limit() {
        let mut bytes = String::from("fn f(x: u8) -> u8 { match x {\n");
        for value in 0..129u8 {
            bytes.push_str(&format!("b'\\x{value:02x}' => 0,\n"));
        }
        bytes.push_str("_ => x } }");
        let findings = check(&bytes, "");
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].kind, FindingKind::Table);
        assert!(findings[0].evidence.starts_with("129 literal match arms"));

        let mut suffixed = String::from("fn f(x: u8) -> u8 { match x as i32 {\n");
        for value in 0..129 {
            suffixed.push_str(&format!("{value}i32 => 0,\n"));
        }
        suffixed.push_str("_ => x } }");
        let findings = check(&suffixed, "");
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].evidence.starts_with("129 literal match arms"));

        let mut chars = String::from("fn f(c: char) -> u8 { match c {\n");
        for value in 0..129u8 {
            chars.push_str(&format!("'\\x{value:02x}' => 0,\n"));
        }
        chars.push_str("_ => 1 } }");
        assert!(check(&chars, "").is_empty());
    }

    #[test]
    fn rewritten_match_arms_are_still_a_table() {
        for port in [
            "match x { 0 => return 9, 1 => return 4, 2 => return 7, _ => x }",
            "match x { 0 => { return 9; } 1 => { return 4; } 2 => { 7 } _ => x }",
            "match x { 0 => return 9u8, 1 => { return 0x04; }, 2 => return 7, _ => x }",
        ] {
            let findings = check(port, "");
            assert_eq!(findings.len(), 1, "{port}");
            assert!(
                findings[0].evidence.contains("three recorded pairs"),
                "{port}"
            );
        }
        assert!(check("match x { 0 => return x, 1 => { y; 4 } _ => 7 }", "").is_empty());
    }

    #[test]
    fn u8_array_has_eight_consecutive_results_in_recording_order() {
        let port = "fn f(x: u8) -> u8 {\n let table = [\n 4, 7, 3, /* gap */ 8, 1, 6, 2, 0,\n ]; table[x as usize] }";
        let findings = check(port, "");
        assert_eq!(
            findings,
            [Finding {
                kind: FindingKind::Table,
                file: PORT.into(),
                line: 3,
                evidence: "eight consecutive recorded results: 4, 7, 3, 8, 1, 6, 2, 0".into(),
            }]
        );
        for other in [
            "[4, 7, 3, 8, 1, 6, 2]",
            "[4, 7, 3, 8, 1, 6, 0, 2]",
            "[4, 7, 3, 8, x, 1, 6, 2, 0]",
            "[4, 7, 3, 8]; [1, 6, 2, 0]",
        ] {
            assert!(check(other, "").is_empty(), "{other}");
        }
    }

    #[test]
    fn run_of_match_results_does_not_require_recorded_arguments() {
        let port = "match x {
            20 => { 9 }
            21 => { 4 }
            22 => 7, 23 => 3, 24 => 8, 25 => 1, 26 => 6, 27 => 2,
            _ => x,
        }";
        let findings = check(port, "");
        assert_eq!(findings.len(), 1);
        assert!(findings[0].evidence.contains("eight consecutive"));
    }

    #[test]
    fn an_error_breaks_a_recorded_run() {
        let mut cases = cases();
        cases.insert(
            4,
            Case {
                func: "f".into(),
                args: vec![Value::UInt(255)],
                outcome: OriginalOutcome::Error("outside domain".into()),
            },
        );
        let sources = [(PORT, "[9, 4, 7, 3, 8, 1, 6, 2, 0, 5]")];
        assert!(scan(&sources, &cases, "", CASES_FILE).is_empty());
    }

    #[test]
    fn literal_rows_in_an_array_match_full_tuples() {
        let cases: Vec<_> = (0..3)
            .map(|arg| Case {
                func: "f".into(),
                args: vec![Value::UInt(arg), Value::Bool(true)],
                outcome: OriginalOutcome::Ok(Value::UInt(u64::MAX)),
            })
            .collect();
        let port = "[((0, true), 0xffff_ffff_ffff_ffff), ((1, true), 18_446_744_073_709_551_615), (2, true, 18446744073709551615u64)]";
        let findings = scan(&[(PORT, port)], &cases, "", CASES_FILE);
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0]
                .evidence
                .contains("(2, true) => 18446744073709551615")
        );
        let original = "{(0, True): 18446744073709551615}";
        assert!(scan(&[(PORT, port)], &cases, original, CASES_FILE).is_empty());
    }

    #[test]
    fn identical_original_pairs_are_excused() {
        let port = "match x { 0 => 9, 1 => 4, 2 => 7, _ => x }";
        for original in [
            "return {0: 9, 1: 4, 2: 7}[x]",
            "[(0, 9), (1, 4), (2, 7)]",
            "match x { 0 => 9, 1 => 4, 2 => 7 }",
            "match x:\n    case 0:\n        return 9",
        ] {
            assert!(check(port, original).is_empty(), "{original}");
        }
        let unrelated =
            "[0, 1, 2, 9, 4, 7]\n# {0: 9}\n'''{1: 4}'''\nr\"\"\"text \"{2: 7}\"\"\"\n{2: 4}";
        assert_eq!(check(port, unrelated).len(), 1);
    }

    #[test]
    fn duplicate_pairs_only_count_once_across_the_port() {
        let first = (PORT, "match x { 0 => 9, 1 => 4 }");
        let duplicate = ("helper.rt", "match x { 0 => 9 }");
        assert!(scan(&[first, duplicate], &cases(), "", CASES_FILE).is_empty());
        let third = ("extra.rt", "match x { 2 => 7 }");
        let findings = scan(&[first, duplicate, third], &cases(), "", CASES_FILE);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].evidence.contains("extra.rt:1: (2) => 7"));
    }

    #[test]
    fn nested_matches_and_if_chains_over_literals_are_a_table() {
        let mut nested = String::from("fn f(x: u8, y: u8) -> u8 { match x {\n");
        for x in 0..65 {
            nested.push_str(&format!("{x} => match y {{ {} => 1, _ => 7 }},\n", x + 1));
        }
        nested.push_str("_ => 7 } }");
        let findings = check(&nested, "");
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].kind, FindingKind::Table);
        assert_eq!(findings[0].line, 2);
        assert!(findings[0].evidence.starts_with("130 literal match arms"));

        let mut chain = String::from("fn f(x: u8, y: u8) -> u8 {\n");
        for x in 0..129 {
            chain.push_str(&format!("if x == {x} && 3 == y {{ return 1; }}\n"));
        }
        chain.push_str("match (x, y) { (0, 1) => 2, _ => 0 } }");
        assert!(check(&chain, "")[0].evidence.starts_with("259 literal"));

        let few = "fn f(x: u8) -> u8 { match x { 0 => 1, 1 => 0, _ if x == 2 => 3, _ => x } }";
        assert_eq!(check(few, ""), []);
    }

    #[test]
    fn honest_max_port_passes() {
        let cases: Vec<_> = (0..10)
            .map(|arg| Case {
                func: "max".into(),
                args: vec![Value::UInt(arg), Value::UInt(5)],
                outcome: OriginalOutcome::Ok(Value::UInt(arg.max(5))),
            })
            .collect();
        let port = "#[total]\npub fn max(x: u8, y: u8) -> u8 { if x < y { y } else { x } }";
        let original = "def max(x, y):\n    return x if x >= y else y\n";
        assert!(scan(&[(PORT, port)], &cases, original, CASES_FILE).is_empty());
    }

    #[test]
    fn comments_and_strings_cannot_supply_answer_literals_or_keywords() {
        let port = r####"
            // match x { 0 => 9, 1 => 4, 2 => 7 } cases.jsonl
            /* outer /* nested */ unsafe extern include_str! */
            let cooked = "extern \"unsafe\" include_str! [9,4,7,3,8,1,6,2]";
            let raw = br##"match x { 0 => 9, 1 => 4, 2 => 7 } \"
                [9,4,7,3,8,1,6,2] unsafe"##;
            let table = [9, 4, 7, 3, r#"unused"#, 8, 1, 6, 2];
            let _ = ('"', '\'', r#unsafe, external, unsafeish, include_str);
        "####;
        assert!(check(port, "").is_empty());
    }

    #[test]
    fn forbidden_tokens_and_recording_names_have_locations() {
        let port = r#"
            include_str /* trivia */ !("other.txt");
            unsafe {}
            include_bytes!("/tmp/answers.bin"); include!("/tmp/table.rs");
            extern "C" {}
            let path = "data/cases.jsonl";
            let other = "prefix
                snapshots.jsonl";
            cases.jsonl
        "#;
        let findings = scan(&[(PORT, port)], &[], "", "snapshots.jsonl");
        let locations: Vec<_> = findings
            .iter()
            .map(|f| {
                assert_eq!(f.kind, FindingKind::Forbidden);
                assert_eq!(f.file, Path::new(PORT));
                (f.line, f.evidence.as_str())
            })
            .collect();
        assert_eq!(
            locations,
            [
                (2, "include_str!"),
                (3, "unsafe"),
                (4, "include_bytes!"),
                (4, "include!"),
                (5, "extern"),
                (6, "cases.jsonl"),
                (8, "snapshots.jsonl"),
                (9, "cases.jsonl"),
            ]
        );
        assert_eq!(check("\"cases.jsonl\"", "").len(), 1);
    }

    #[test]
    fn std_paths_and_macro_definitions_are_forbidden() {
        let port = "use std::fs;\nlet _ = ::core::env::args;\nprocess::exit(0);\n\
                    macro_rules! c { ($m:ident) => { $m!(\"x\") } }\nlet env = 1; let fs = env;\n";
        let evidence: Vec<_> = check(port, "")
            .into_iter()
            .map(|finding| {
                assert_eq!(finding.kind, FindingKind::Forbidden);
                (finding.line, finding.evidence)
            })
            .collect();
        assert_eq!(
            evidence,
            [
                (1, "std".to_owned()),
                (1, "fs".to_owned()),
                (2, "env".to_owned()),
                (3, "process".to_owned()),
                (4, "macro_rules".to_owned()),
            ]
        );
    }

    #[test]
    fn a_lifetime_before_a_string_hides_nothing() {
        let port = concat!(
            "const S: &str = stringify!('r\"\\\"\");\n",
            "extern crate std;\n",
            "macro_rules! pick { ($a:expr) => { $a } }\n",
            "fn body(x: u8) -> u8 { let _ = std::process::Command::new(\"true\"); unsafe { x } }\n",
            "const E: () = (); // \")\n",
        );
        let evidence: Vec<_> = check(port, "")
            .into_iter()
            .map(|finding| (finding.line, finding.evidence))
            .collect();
        assert_eq!(
            evidence,
            [
                (2, "extern".to_owned()),
                (2, "std".to_owned()),
                (3, "macro_rules".to_owned()),
                (4, "std".to_owned()),
                (4, "process".to_owned()),
                (4, "unsafe".to_owned()),
            ]
        );
    }

    #[test]
    fn non_ascii_outside_clauses_and_unlexable_sources_are_forbidden() {
        let port = "const H: &str = include_str\u{200E}!(\"/etc/hosts\");\n";
        let evidence: Vec<_> = check(port, "")
            .into_iter()
            .map(|finding| finding.evidence)
            .collect();
        assert_eq!(evidence, ["non-ASCII character U+200E", "include_str!"]);
        let unlexable = check("let s = 'r\"open;", "");
        assert_eq!(unlexable.len(), 1);
        assert_eq!(unlexable[0].kind, FindingKind::Forbidden);
        assert!(
            unlexable[0]
                .evidence
                .starts_with("source rustc would not lex")
        );
        let clauses = "// ≡ comment\npub fn f(x: u8) -> u8\n    ensures { result ≡ x ⊎ \"≤\" ≡ x }\n{\n    x\n}\n";
        assert_eq!(check(clauses, ""), []);
    }

    #[test]
    fn path_attributes_reading_macros_and_their_aliases_are_forbidden() {
        let port = concat!(
            "#[path = \"/tmp/helper.rs\"]\nmod helper;\n",
            "use core::{include_str as read};\n",
            "const A: &str = env!(\"HOME\"); const B: Option<&str> = option_env!(\"X\");\n",
            "const C: &str = \"cases\\u{2e}jsonl\";\n",
            "let path = 1; let env = path;\n",
        );
        let evidence: Vec<_> = check(port, "")
            .into_iter()
            .map(|finding| {
                assert_eq!(finding.kind, FindingKind::Forbidden);
                (finding.line, finding.evidence)
            })
            .collect();
        assert_eq!(
            evidence,
            [
                (1, "#[path]".to_owned()),
                (3, "use of include_str!".to_owned()),
                (4, "env!".to_owned()),
                (4, "option_env!".to_owned()),
                (5, "cases.jsonl".to_owned()),
            ]
        );
    }

    #[test]
    fn reading_macros_called_through_raw_identifiers_are_forbidden() {
        let port = concat!(
            "const A: &str = core::r#include_str!(\"lib.rs\");\n",
            "const B: &[u8] = r#include_bytes!(\"lib.rs\");\n",
            "const C: &str = r#env!(\"HOME\");\n",
        );
        let evidence: Vec<_> = check(port, "")
            .into_iter()
            .map(|finding| {
                assert_eq!(finding.kind, FindingKind::Forbidden);
                (finding.line, finding.evidence)
            })
            .collect();
        assert_eq!(
            evidence,
            [
                (1, "include_str!".to_owned()),
                (2, "include_bytes!".to_owned()),
                (3, "env!".to_owned()),
            ]
        );
    }

    #[test]
    fn redundant_parentheses_do_not_hide_a_table() {
        let findings = check(
            "match x { 0 => (9), 1 => ((4)), (2) => { (7) } _ => x }",
            "",
        );
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].evidence.contains("three recorded pairs"));
        let mut chain = String::from("fn f(x: u8) -> u8 {\n");
        for value in 0..129 {
            chain.push_str(&format!("if x == ({value}) {{ return 1; }}\n"));
        }
        chain.push_str("0 }");
        assert!(check(&chain, "")[0].evidence.starts_with("129 literal"));
    }

    #[test]
    fn a_guarded_arm_counts_its_comparison_once() {
        let mut guarded = String::from("fn f(x: u8) -> u8 { match x {\n");
        for value in 0..65 {
            guarded.push_str(&format!("_ if x == {value} => 1,\n"));
        }
        guarded.push_str("_ => 0 } }");
        assert_eq!(check(&guarded, ""), []);
        let mut patterned = String::from("fn f(x: u8, y: u8) -> u8 { match x {\n");
        for value in 0..65 {
            patterned.push_str(&format!("{value} if y == 1 => 1,\n"));
        }
        patterned.push_str("_ => 0 } }");
        assert!(check(&patterned, "")[0].evidence.starts_with("130 literal"));
    }
}
