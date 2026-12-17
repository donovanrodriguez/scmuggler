//! In-tree YAML for snapshot files: an emitter for `json::Value` and a parser
//! for exactly the subset the emitter writes.
//!
//! The emitted subset:
//! - block mappings (`key: value`) and block sequences (`- item`), nested with
//!   a two-space indent; a sequence under a key is indented too
//! - `[]` and `{}` for empty collections, the only flow syntax used
//! - `null`, `true`, `false`, and numbers written as their JSON lexeme
//! - strings either plain or double-quoted on one line. A string is quoted
//!   whenever `is_plain` says another YAML reader (1.1 or 1.2) could take it
//!   for something else
//!
//! The parser rejects everything else (comments, blank lines, tabs, anchors,
//! tags, block scalars, flow collections with content, several documents), and
//! also rejects a plain scalar the emitter would have quoted, so a hand-edited
//! `enabled: yes` is an error instead of the string `yes`.
//!
//! Two limits apply to other YAML tools, not to this parser:
//! - a number with an exponent keeps its JSON lexeme. YAML 1.2 readers take
//!   it as a float. YAML 1.1 readers such as PyYAML do so only if it has both
//!   a decimal point and a signed exponent (`1.5e+5`), and take `1e5`,
//!   `1E+2`, and `1.5e5` as strings. Rewriting the lexeme would break the
//!   exact number round trip
//! - a key longer than 1024 characters is written as an ordinary one-line
//!   key, which libyaml-based readers reject

use crate::json::{self, Map, ParseError, Value};

/// Collections nested deeper than this are rejected, as in `json::parse`.
pub const MAX_DEPTH: usize = json::MAX_DEPTH;

const INDENT: usize = 2;

/// Characters that start YAML syntax when they lead a scalar.
const INDICATORS: &[char] = &[
    '-', '?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%', '@', '`',
];

/// Plain scalars YAML 1.1 or 1.2 resolves to null, a bool, or a merge key.
/// Matched without regard to ASCII case.
const RESERVED: &[&str] = &[
    "null", "~", "true", "false", "yes", "no", "on", "off", "y", "n", "<<", "=",
];

/// Serializes `v` as one YAML document that ends with a newline. The output
/// depends only on `v`, and object keys come out in sorted order.
pub fn emit(v: &Value) -> String {
    let mut out = String::new();
    write_node(&mut out, v, 0);
    out
}

fn pad(out: &mut String, indent: usize) {
    out.extend(std::iter::repeat_n(' ', indent));
}

/// Writes `v` with the cursor already at column `indent`, and ends the line.
fn write_node(out: &mut String, v: &Value, indent: usize) {
    match v {
        Value::Array(items) if !items.is_empty() => {
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    pad(out, indent);
                }
                out.push_str("- ");
                write_node(out, item, indent + INDENT);
            }
        }
        Value::Object(map) if !map.is_empty() => {
            for (i, (key, item)) in map.iter().enumerate() {
                if i > 0 {
                    pad(out, indent);
                }
                write_string(out, key);
                out.push(':');
                if is_block(item) {
                    out.push('\n');
                    pad(out, indent + INDENT);
                } else {
                    out.push(' ');
                }
                write_node(out, item, indent + INDENT);
            }
        }
        scalar => {
            write_scalar(out, scalar);
            out.push('\n');
        }
    }
}

fn is_block(v: &Value) -> bool {
    match v {
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
        _ => false,
    }
}

fn write_scalar(out: &mut String, v: &Value) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => write_string(out, s),
        Value::Array(_) => out.push_str("[]"),
        Value::Object(_) => out.push_str("{}"),
    }
}

fn write_string(out: &mut String, s: &str) {
    if is_plain(s) {
        out.push_str(s);
        return;
    }
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if must_escape(c) => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Characters never written raw: controls (C0, DEL, C1, so also NEL), the
/// line and paragraph separators, bidi format characters, the byte order
/// mark, and the two BMP noncharacters YAML does not allow. All of them are
/// in the BMP, so `\uXXXX` always fits. This set is fixed apart from the
/// wider one of `crate::text::is_unsafe_for_terminal`, because the parser refuses a
/// plain scalar that holds one of them, so widening it would make older
/// snapshots unreadable.
fn must_escape(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}'
                | '\u{fffe}'
                | '\u{ffff}'
        )
}

/// True if `s` can be written without quotes and read back as the same
/// string by this parser and by YAML 1.1 and 1.2 readers.
pub fn is_plain(s: &str) -> bool {
    let (Some(first), Some(last)) = (s.chars().next(), s.chars().next_back()) else {
        return false;
    };
    !(first == ' '
        || last == ' '
        || last == ':'
        || INDICATORS.contains(&first)
        || s.chars().any(must_escape)
        || s.contains(": ")
        || s.contains(" #")
        || s.starts_with("...")
        || RESERVED.iter().any(|r| s.eq_ignore_ascii_case(r))
        || looks_numeric(s))
}

/// Wider than any one YAML number grammar on purpose. It covers decimal,
/// octal (`017`, `0o17`), hex, and binary integers, floats, `.inf` and
/// `.nan`, base-60 values (`1:30`), and YAML 1.1 timestamps, at the cost of
/// quoting a few harmless strings such as `10.0.0.1`. `._1` and `+_` are
/// included because ruamel.yaml 0.19 resolves them as numbers, and a comma
/// because Ruby's Psych accepts it as a digit separator (`80,443`).
fn looks_numeric(s: &str) -> bool {
    let unsigned = s.strip_prefix(['+', '-']).unwrap_or(s);
    if unsigned.eq_ignore_ascii_case(".inf") || unsigned.eq_ignore_ascii_case(".nan") {
        return true;
    }
    let mut chars = unsigned.chars();
    let starts_like_a_number = match chars.next() {
        Some(c) if c.is_ascii_digit() => true,
        Some('.') => chars.next().is_some_and(|c| c.is_ascii_digit() || c == '_'),
        Some('_') => unsigned.len() < s.len(),
        _ => false,
    };
    starts_like_a_number
        && s.chars().all(|c| {
            c.is_ascii_hexdigit()
                || matches!(
                    c,
                    'x' | 'X'
                        | 'o'
                        | 'O'
                        | '_'
                        | '+'
                        | '-'
                        | '.'
                        | ','
                        | ':'
                        | ' '
                        | 'T'
                        | 't'
                        | 'Z'
                        | 'z'
                )
        })
}

/// Parses one document written by `emit`. Errors give the line and column
/// (in characters) and never quote the input.
pub fn parse(input: &str) -> Result<Value, ParseError> {
    let mut p = Parser {
        lines: split_lines(input)?,
        pos: 0,
    };
    let Some(first) = p.lines.first() else {
        return Err(error(1, 1, "empty document"));
    };
    if first.indent != 0 {
        return Err(first.error(0, "the first line must not be indented"));
    }
    let v = p.node(0, 0, false)?;
    match p.lines.get(p.pos) {
        Some(extra) => Err(extra.error(0, "unexpected content after the end of the document")),
        None => Ok(v),
    }
}

fn error(line: usize, column: usize, msg: impl Into<String>) -> ParseError {
    ParseError {
        msg: msg.into(),
        line,
        column,
    }
}

struct Line<'a> {
    no: usize,
    indent: usize,
    /// The line after its indentation. A sequence item's `- ` is moved from
    /// here into `indent` once it has been read.
    text: &'a str,
}

impl Line<'_> {
    /// An error at byte `offset` of `text`.
    fn error(&self, offset: usize, msg: impl Into<String>) -> ParseError {
        let before = self.text.get(..offset).unwrap_or(self.text);
        error(self.no, self.indent + before.chars().count() + 1, msg)
    }
}

fn split_lines(input: &str) -> Result<Vec<Line<'_>>, ParseError> {
    let body = input.strip_suffix('\n').unwrap_or(input);
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let mut lines = Vec::new();
    for (i, raw) in body.split('\n').enumerate() {
        let no = i + 1;
        let text = raw.trim_start_matches(' ');
        let line = Line {
            no,
            indent: raw.len() - text.len(),
            text,
        };
        if text.is_empty() {
            return Err(error(no, 1, "blank lines are not supported"));
        }
        if let Some(at) = text.find(char::is_control) {
            let msg = match text[at..].chars().next() {
                Some('\t') => "tab character; indent with spaces and write \\t in a quoted string",
                Some('\r') => "carriage return; lines must end with a line feed only",
                _ => "control character; write it as \\uXXXX in a double-quoted string",
            };
            return Err(line.error(at, msg));
        }
        if text.starts_with('#') {
            return Err(line.error(0, "comments are not supported"));
        }
        if text.ends_with(' ') {
            return Err(line.error(text.trim_end_matches(' ').len(), "trailing whitespace"));
        }
        lines.push(line);
    }
    Ok(lines)
}

struct Parser<'a> {
    lines: Vec<Line<'a>>,
    pos: usize,
}

/// Where a mapping key ends: the byte offset of its `:` and the key itself.
struct Key {
    name: String,
    colon: usize,
}

impl<'a> Parser<'a> {
    fn line(&self) -> &Line<'a> {
        &self.lines[self.pos]
    }

    /// Parses the node that starts on the current line, whose indent the
    /// caller has checked. `block_only` is set for the value under a `key:`
    /// line, which the emitter only uses for a non-empty collection.
    fn node(&mut self, indent: usize, depth: usize, block_only: bool) -> Result<Value, ParseError> {
        let line = self.line();
        if line.text == "-" || line.text.starts_with("- ") {
            self.enter(depth + 1)?;
            return self.sequence(indent, depth + 1);
        }
        if find_key(line)?.is_some() {
            self.enter(depth + 1)?;
            return self.mapping(indent, depth + 1);
        }
        if block_only {
            return Err(line.error(0, "expected a nested mapping or sequence here; a scalar value goes on the same line as its key"));
        }
        let v = scalar(line, 0)?;
        if is_collection(&v) {
            self.enter(depth + 1)?;
        }
        self.pos += 1;
        Ok(v)
    }

    fn enter(&self, depth: usize) -> Result<(), ParseError> {
        if depth > MAX_DEPTH {
            return Err(self.line().error(
                0,
                format!("mappings and sequences nested more than {MAX_DEPTH} deep"),
            ));
        }
        Ok(())
    }

    fn sequence(&mut self, indent: usize, depth: usize) -> Result<Value, ParseError> {
        let mut items = Vec::new();
        while self.pos < self.lines.len() && self.line().indent == indent {
            let line = &mut self.lines[self.pos];
            let Some(rest) = line.text.strip_prefix("- ") else {
                let msg = if line.text == "-" {
                    "empty sequence item; write `- null`, `- []`, or `- {}`"
                } else {
                    "expected a sequence item starting with `- `"
                };
                return Err(line.error(0, msg));
            };
            if rest.starts_with(' ') {
                return Err(line.error(2, "expected exactly one space after `-`"));
            }
            line.indent += INDENT;
            line.text = rest;
            items.push(self.node(indent + INDENT, depth, false)?);
        }
        self.end_block(indent)?;
        Ok(Value::Array(items))
    }

    fn mapping(&mut self, indent: usize, depth: usize) -> Result<Value, ParseError> {
        let mut map = Map::new();
        while self.pos < self.lines.len() && self.line().indent == indent {
            let line = self.line();
            if line.text == "-" || line.text.starts_with("- ") {
                return Err(line.error(0, "sequence item where a mapping key was expected"));
            }
            let Some(key) = find_key(line)? else {
                return Err(line.error(0, "expected `key: value`"));
            };
            if map.contains_key(&key.name) {
                return Err(line.error(0, "duplicate key in mapping"));
            }
            let after = key.colon + 1;
            let value = if after == line.text.len() {
                let end = line.error(after, "expected a value or an indented block after `:`");
                self.pos += 1;
                match self.lines.get(self.pos) {
                    Some(next) if next.indent == indent + INDENT => {
                        self.node(indent + INDENT, depth, true)?
                    }
                    Some(next) if next.indent > indent => {
                        return Err(
                            next.error(0, "a nested block must be indented by exactly 2 spaces")
                        );
                    }
                    _ => return Err(end),
                }
            } else {
                if line.text[after + 1..].starts_with(' ') {
                    return Err(line.error(after + 1, "expected exactly one space after `:`"));
                }
                let v = scalar(line, after + 1)?;
                if is_collection(&v) {
                    self.enter(depth + 1)?;
                }
                self.pos += 1;
                v
            };
            map.insert(key.name, value);
        }
        self.end_block(indent)?;
        Ok(Value::Object(map))
    }

    /// After a block at `indent`, the next line must belong to an enclosing
    /// block, so it cannot be indented further.
    fn end_block(&self, indent: usize) -> Result<(), ParseError> {
        match self.lines.get(self.pos) {
            Some(next) if next.indent > indent => Err(next.error(0, "unexpected indentation")),
            _ => Ok(()),
        }
    }
}

fn is_collection(v: &Value) -> bool {
    matches!(v, Value::Array(_) | Value::Object(_))
}

/// Finds the key of a `key: value` or `key:` line. `Ok(None)` means the line
/// is not a mapping entry.
fn find_key(line: &Line<'_>) -> Result<Option<Key>, ParseError> {
    let text = line.text;
    if text.starts_with('"') {
        let (name, end) = quoted(line, 0)?;
        let rest = &text[end..];
        if rest.is_empty() {
            return Ok(None);
        }
        if rest == ":" || rest.starts_with(": ") {
            return Ok(Some(Key { name, colon: end }));
        }
        return Err(line.error(end, "unexpected characters after the closing quote"));
    }
    let colon = match text.find(": ") {
        Some(at) => at,
        None if text.ends_with(':') => text.len() - 1,
        None => return Ok(None),
    };
    let name = &text[..colon];
    if !is_plain(name) {
        return Err(line.error(0, "this key must be written in double quotes"));
    }
    Ok(Some(Key {
        name: name.to_string(),
        colon,
    }))
}

/// Parses the scalar (or empty collection) that fills the rest of the line
/// from byte `start`.
fn scalar(line: &Line<'_>, start: usize) -> Result<Value, ParseError> {
    let text = &line.text[start..];
    if text.starts_with('"') {
        let (s, end) = quoted(line, start)?;
        if end != line.text.len() {
            return Err(line.error(end, "unexpected characters after the closing quote"));
        }
        return Ok(Value::String(s));
    }
    match text {
        "[]" => return Ok(Value::Array(Vec::new())),
        "{}" => return Ok(Value::Object(Map::new())),
        "null" => return Ok(Value::Null),
        "true" => return Ok(Value::Bool(true)),
        "false" => return Ok(Value::Bool(false)),
        _ => {}
    }
    let number_chars = |b: u8| b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E');
    if text.bytes().all(number_chars) {
        if let Ok(n @ Value::Number(_)) = json::parse(text) {
            return Ok(n);
        }
    }
    if is_plain(text) {
        return Ok(Value::String(text.to_string()));
    }
    Err(line.error(
        start,
        "unsupported or ambiguous scalar; write strings that could be read as another type, \
         or that use YAML syntax characters, in double quotes",
    ))
}

/// Parses a double-quoted string that opens at byte `start`. Returns the
/// string and the byte offset just past the closing quote.
fn quoted(line: &Line<'_>, start: usize) -> Result<(String, usize), ParseError> {
    let text = line.text;
    let mut out = String::new();
    let mut chars = text[start + 1..]
        .char_indices()
        .map(|(i, c)| (start + 1 + i, c));
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => return Ok((out, at + 1)),
            '\\' => {
                let Some((_, esc)) = chars.next() else {
                    break;
                };
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' | 'U' => {
                        let digits = if esc == 'u' { 4 } else { 8 };
                        let mut code = 0u32;
                        for _ in 0..digits {
                            let digit = chars.next().and_then(|(_, h)| h.to_digit(16));
                            let Some(d) = digit else {
                                return Err(line.error(
                                    at,
                                    format!("expected {digits} hex digits after `\\{esc}`"),
                                ));
                            };
                            code = code * 16 + d;
                        }
                        let Some(decoded) = char::from_u32(code) else {
                            return Err(line.error(
                                at,
                                "escape is not a Unicode scalar value (surrogates are not allowed)",
                            ));
                        };
                        out.push(decoded);
                    }
                    _ => {
                        return Err(line.error(
                            at,
                            "unsupported escape; use \\\" \\\\ \\n \\r \\t \\uXXXX or \\UXXXXXXXX",
                        ));
                    }
                }
            }
            c if must_escape(c) => {
                return Err(line.error(
                    at,
                    "control or invisible character in a quoted string; write it as \\uXXXX",
                ));
            }
            c => out.push(c),
        }
    }
    Err(line.error(start, "unterminated double-quoted string"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;

    fn s(v: &str) -> Value {
        Value::String(v.to_string())
    }

    fn num(lexeme: &str) -> Value {
        json::parse(lexeme).unwrap()
    }

    fn err(input: &str) -> ParseError {
        parse(input).unwrap_err()
    }

    /// Strings the emitter must put in double quotes, with the exact output.
    const QUOTED: &[(&str, &str)] = &[
        ("", r#""""#),
        ("null", r#""null""#),
        ("Null", r#""Null""#),
        ("NULL", r#""NULL""#),
        ("~", r#""~""#),
        ("true", r#""true""#),
        ("True", r#""True""#),
        ("TRUE", r#""TRUE""#),
        ("false", r#""false""#),
        ("False", r#""False""#),
        ("FALSE", r#""FALSE""#),
        ("yes", r#""yes""#),
        ("Yes", r#""Yes""#),
        ("YES", r#""YES""#),
        ("no", r#""no""#),
        ("No", r#""No""#),
        ("NO", r#""NO""#),
        ("on", r#""on""#),
        ("On", r#""On""#),
        ("ON", r#""ON""#),
        ("off", r#""off""#),
        ("Off", r#""Off""#),
        ("OFF", r#""OFF""#),
        ("y", r#""y""#),
        ("Y", r#""Y""#),
        ("n", r#""n""#),
        ("N", r#""N""#),
        ("<<", r#""<<""#),
        ("=", r#""=""#),
        ("0", r#""0""#),
        ("1", r#""1""#),
        ("-1", r#""-1""#),
        ("+1", r#""+1""#),
        ("42", r#""42""#),
        ("1234567890", r#""1234567890""#),
        ("007", r#""007""#),
        ("0123", r#""0123""#),
        ("0o17", r#""0o17""#),
        ("0x1F", r#""0x1F""#),
        ("0X1F", r#""0X1F""#),
        ("0xdeadbeef", r#""0xdeadbeef""#),
        ("0b1010", r#""0b1010""#),
        ("1_000", r#""1_000""#),
        ("1.5", r#""1.5""#),
        ("1.", r#""1.""#),
        (".5", r#"".5""#),
        ("+.5", r#""+.5""#),
        ("-.5", r#""-.5""#),
        ("1e5", r#""1e5""#),
        ("1E+5", r#""1E+5""#),
        ("1.5e-3", r#""1.5e-3""#),
        (".inf", r#"".inf""#),
        (".Inf", r#"".Inf""#),
        ("+.inf", r#""+.inf""#),
        ("-.INF", r#""-.INF""#),
        (".nan", r#"".nan""#),
        (".NaN", r#"".NaN""#),
        ("._1", r#""._1""#),
        ("._", r#""._""#),
        ("+_", r#""+_""#),
        ("1:30", r#""1:30""#),
        ("190:20:30.15", r#""190:20:30.15""#),
        ("2026-12-04", r#""2026-12-04""#),
        ("2026-12-04T10:20:30Z", r#""2026-12-04T10:20:30Z""#),
        ("2001-12-14t21:59:43Z", r#""2001-12-14t21:59:43Z""#),
        ("2001-12-14t21:59:43z", r#""2001-12-14t21:59:43z""#),
        ("0O17", r#""0O17""#),
        ("8080,8443", r#""8080,8443""#),
        ("80,443", r#""80,443""#),
        ("1,000", r#""1,000""#),
        ("1,2.5", r#""1,2.5""#),
        ("0x1,F", r#""0x1,F""#),
        ("-1,000", r#""-1,000""#),
        (
            "2001-12-14 21:59:43.10 -5",
            r#""2001-12-14 21:59:43.10 -5""#,
        ),
        ("10.0.0.1", r#""10.0.0.1""#),
        ("10.0.0.0-10.0.0.9", r#""10.0.0.0-10.0.0.9""#),
        ("a: b", r#""a: b""#),
        ("key:", r#""key:""#),
        ("a #b", r#""a #b""#),
        (" lead", r#"" lead""#),
        ("trail ", r#""trail ""#),
        (" ", r#"" ""#),
        ("-", r#""-""#),
        ("-x", r#""-x""#),
        ("- x", r#""- x""#),
        ("---", r#""---""#),
        ("...", r#""...""#),
        ("?x", r#""?x""#),
        (":x", r#"":x""#),
        (",x", r#"",x""#),
        ("[x", r#""[x""#),
        ("]x", r#""]x""#),
        ("[]", r#""[]""#),
        ("{x", r#""{x""#),
        ("}x", r#""}x""#),
        ("{}", r#""{}""#),
        ("#x", r##""#x""##),
        ("&x", r#""&x""#),
        ("*x", r#""*x""#),
        ("!x", r#""!x""#),
        ("|x", r#""|x""#),
        (">x", r#"">x""#),
        ("'x'", r#""'x'""#),
        ("\"x\"", r#""\"x\"""#),
        ("%x", r#""%x""#),
        ("@x", r#""@x""#),
        ("`x", r#""`x""#),
        ("two\nlines", r#""two\nlines""#),
        ("trailing newline\n", r#""trailing newline\n""#),
        ("cr\rlf\r\n", r#""cr\rlf\r\n""#),
        ("tab\there", r#""tab\there""#),
        ("back\\slash\n", r#""back\\slash\n""#),
        ("nul\0", r#""nul\u0000""#),
        ("esc\u{1b}[2K", r#""esc\u001b[2K""#),
        ("del\u{7f}", r#""del\u007f""#),
        ("c1\u{9b}", r#""c1\u009b""#),
        ("nel\u{85}", r#""nel\u0085""#),
        ("ls\u{2028}ps\u{2029}", r#""ls\u2028ps\u2029""#),
        ("rlo\u{202e}", r#""rlo\u202e""#),
        ("bom\u{feff}", r#""bom\ufeff""#),
        ("non\u{fffe}\u{ffff}", r#""non\ufffe\uffff""#),
    ];

    /// Strings that are written as they are.
    const PLAIN: &[&str] = &[
        "Shared",
        "web-01",
        "Mobile Users",
        "10.0.0.1/32",
        "tcp,udp",
        "a,1",
        "fe80::1",
        "a:b",
        "a#b",
        "a - b",
        "x[0]",
        "x{y}",
        "it's",
        "say \"hi\"",
        "C:\\dir",
        "a, b",
        "nulls",
        "truth",
        "none",
        "one",
        "e5",
        "deadbeef",
        "x1",
        ".example.com",
        "+",
        "a.b_c",
        "svc@1234.iam",
        "café 日本 \u{1f600}",
        "zero\u{200b}width",
        "100%",
        "tcp/443",
        "a  b",
        "<",
        "==",
        "~x",
        "y1",
        "_",
        "_1",
    ];

    #[test]
    fn strings_another_reader_could_mistype_are_double_quoted() {
        for (input, expected) in QUOTED {
            assert_eq!(emit(&s(input)), format!("{expected}\n"), "{input:?}");
            assert!(!is_plain(input), "{input:?}");
        }
    }

    #[test]
    fn ordinary_strings_are_written_plain() {
        for input in PLAIN {
            assert_eq!(emit(&s(input)), format!("{input}\n"), "{input:?}");
        }
    }

    #[test]
    fn every_leading_indicator_is_quoted() {
        for c in INDICATORS {
            let input = format!("{c}rest");
            assert_eq!(emit(&s(&input)).chars().next(), Some('"'), "{input:?}");
        }
    }

    #[test]
    fn keys_follow_the_same_quoting_rules_as_values() {
        let v = json!({"yes": 1, "007": 2, "a: b": 3, "": 4, "-k": 5, "plain": 6, "k\n": 7});
        assert_eq!(
            emit(&v),
            "\"\": 4\n\"-k\": 5\n\"007\": 2\n\"a: b\": 3\n\"k\\n\": 7\nplain: 6\n\"yes\": 1\n"
        );
        assert_eq!(parse(&emit(&v)).unwrap(), v);
    }

    /// YAML 1.1 readers such as PyYAML take a number with an exponent as a
    /// float only if it has both a decimal point and a signed exponent, so
    /// they load these as strings. The lexeme is kept anyway, because
    /// rewriting it would break exact number round trips.
    #[test]
    fn exponent_numbers_keep_their_lexeme() {
        for lexeme in ["1e9", "1E+2", "-0e0", "3e-5", "1.5e5", "1.50E3"] {
            let v = json!({"k": (num(lexeme))});
            assert_eq!(emit(&v), format!("k: {lexeme}\n"));
            assert_eq!(parse(&emit(&v)).unwrap(), v);
        }
    }

    /// libyaml-based readers reject an implicit key over 1024 characters.
    /// The emitter has no other key style, and the in-tree parser has no
    /// such limit.
    #[test]
    fn keys_longer_than_1024_characters_round_trip_in_tree() {
        let key = "k".repeat(1025);
        let mut m = Map::new();
        m.insert(key.clone(), Value::Null);
        let v = Value::Object(m);
        assert_eq!(emit(&v), format!("{key}: null\n"));
        assert_eq!(parse(&emit(&v)).unwrap(), v);
    }

    #[test]
    fn scalars_are_written_as_yaml_core_scalars() {
        assert_eq!(emit(&Value::Null), "null\n");
        assert_eq!(emit(&Value::Bool(true)), "true\n");
        assert_eq!(emit(&Value::Bool(false)), "false\n");
        for lexeme in [
            "0",
            "-0",
            "42",
            "-7",
            "1.0",
            "1.00",
            "1e2",
            "1E+5",
            "-1.5e-3",
            "18446744073709551616",
        ] {
            assert_eq!(emit(&num(lexeme)), format!("{lexeme}\n"));
            assert_eq!(parse(&format!("{lexeme}\n")).unwrap(), num(lexeme));
        }
        assert_eq!(emit(&json!([])), "[]\n");
        assert_eq!(emit(&json!({})), "{}\n");
    }

    #[test]
    fn nested_collections_have_exact_block_layout() {
        let v = json!({
            "name": "web",
            "tag": ["a", "b"],
            "empty_list": [],
            "empty_map": {},
            "nested": {"k": {"deep": true}, "none": null},
            "rules": [
                {"action": "allow", "from": ["any"]},
                ["x", ["w", "z"], {}],
                "scalar",
                []
            ]
        });
        let expected = "\
empty_list: []
empty_map: {}
name: web
nested:
  k:
    deep: true
  none: null
rules:
  - action: allow
    from:
      - any
  - - x
    - - w
      - z
    - {}
  - scalar
  - []
tag:
  - a
  - b
";
        assert_eq!(emit(&v), expected);
        assert_eq!(parse(expected).unwrap(), v);
    }

    #[test]
    fn collection_of_objects_has_exact_layout() {
        let v = json!([
            {"name": "prod", "color": "Red"},
            {"name": "web", "tag": ["a", "b"], "count": 1}
        ]);
        assert_eq!(
            emit(&v),
            "- color: Red\n  name: prod\n- count: 1\n  name: web\n  tag:\n    - a\n    - b\n"
        );
    }

    fn assert_round_trip(v: &Value) {
        let text = emit(v);
        match parse(&text) {
            Ok(back) => assert_eq!(&back, v, "{text}"),
            Err(e) => panic!("{e} in emitted text:\n{text}"),
        }
        assert_eq!(emit(v), text, "emit is not deterministic");
        assert!(text.ends_with('\n') && !text.ends_with("\n\n"), "{text:?}");
    }

    /// Wraps `v` in every position a value can take.
    fn assert_round_trip_everywhere(v: &Value) {
        assert_round_trip(v);
        assert_round_trip(&Value::Array(vec![v.clone()]));
        assert_round_trip(&Value::Array(vec![v.clone(), v.clone()]));
        assert_round_trip(&json!({"k": (v.clone())}));
        assert_round_trip(&json!({"a": (v.clone()), "b": (v.clone())}));
        assert_round_trip(&json!([[(v.clone())], {"k": [(v.clone())]}]));
        assert_round_trip(&json!({"o": {"i": (v.clone())}, "z": 1}));
    }

    #[test]
    fn every_listed_string_round_trips_as_value_and_as_key() {
        let all = QUOTED.iter().map(|(i, _)| *i).chain(PLAIN.iter().copied());
        for input in all {
            assert_round_trip_everywhere(&s(input));
            let mut map = Map::new();
            map.insert(input.to_string(), s(input));
            map.insert(format!("{input}2"), json!([(s(input))]));
            assert_round_trip_everywhere(&Value::Object(map));
        }
    }

    #[test]
    fn every_character_up_to_u_3000_round_trips_alone_and_in_context() {
        let specials = [
            '\u{feff}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{e000}',
            '\u{10000}',
            '\u{10ffff}',
        ];
        for c in ('\0'..='\u{3000}').chain(specials) {
            for input in [
                c.to_string(),
                format!("a{c}"),
                format!("{c}a"),
                format!("a{c}b"),
                format!("{c} {c}"),
            ] {
                let v = s(&input);
                assert_round_trip(&v);
                let mut map = Map::new();
                map.insert(input.clone(), v);
                assert_round_trip(&Value::Array(vec![Value::Object(map)]));
            }
        }
    }

    #[test]
    fn emitted_text_has_no_raw_control_or_line_breaking_characters() {
        let nasty: String = ('\0'..='\u{a0}')
            .chain(['\u{2028}', '\u{2029}', '\u{feff}', '\u{202e}'])
            .collect();
        let text = emit(&json!({"k": (s(&nasty))}));
        assert_eq!(text.matches('\n').count(), 1, "{text:?}");
        assert!(
            !text.trim_end_matches('\n').chars().any(must_escape),
            "{text:?}"
        );
    }

    #[test]
    fn scalars_and_shapes_round_trip() {
        let scalars = [
            Value::Null,
            Value::Bool(true),
            Value::Bool(false),
            num("0"),
            num("-0"),
            num("1.0"),
            num("1e2"),
            num("-12.5E-7"),
            num("123456789012345678901234567890"),
            json!([]),
            json!({}),
            json!([[]]),
            json!([{}]),
            json!({"a": {}}),
            json!({"a": []}),
            json!([[[]], [{}], {"a": [[{}]]}]),
            json!([null, true, 1, "x", [], {}]),
            json!({"a": null, "b": [null], "c": {"d": null}}),
        ];
        for v in &scalars {
            assert_round_trip_everywhere(v);
        }
    }

    /// Small deterministic generator, so the test needs no crate and fails
    /// the same way every run.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % bound as u64) as usize
        }

        fn string(&mut self) -> String {
            const PIECES: &[&str] = &[
                "a",
                "B",
                "z",
                "0",
                "1",
                "9",
                " ",
                "  ",
                ":",
                ": ",
                " #",
                "#",
                "-",
                "- ",
                "?",
                ",",
                "[",
                "]",
                "{",
                "}",
                "&",
                "*",
                "!",
                "|",
                ">",
                "'",
                "\"",
                "%",
                "@",
                "`",
                "\\",
                "\n",
                "\r",
                "\t",
                "\0",
                "\u{1b}",
                "\u{7f}",
                "\u{85}",
                "\u{a0}",
                "\u{2028}",
                "\u{202e}",
                "\u{feff}",
                "é",
                "日",
                "\u{1f600}",
                ".",
                "+",
                "_",
                "e",
                "x",
                "~",
                "null",
                "true",
                "no",
                "yes",
                "on",
                "<<",
                "=",
                "...",
                "---",
                "\\n",
                "\\u0041",
            ];
            let len = self.next(5);
            (0..len).map(|_| PIECES[self.next(PIECES.len())]).collect()
        }

        fn value(&mut self, depth: usize) -> Value {
            const NUMBERS: &[&str] = &["0", "-1", "3.25", "1e9", "-0.0", "1E+2"];
            let kinds = if depth >= 4 { 5 } else { 7 };
            match self.next(kinds) {
                0 => Value::Null,
                1 => Value::Bool(self.next(2) == 0),
                2 => json::parse(NUMBERS[self.next(NUMBERS.len())]).unwrap(),
                3 | 4 => Value::String(self.string()),
                5 => {
                    let len = self.next(4);
                    Value::Array((0..len).map(|_| self.value(depth + 1)).collect())
                }
                _ => {
                    let len = self.next(4);
                    let entries = (0..len).map(|_| (self.string(), self.value(depth + 1)));
                    Value::Object(entries.collect())
                }
            }
        }
    }

    #[test]
    fn generated_values_round_trip() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..5000 {
            assert_round_trip(&rng.value(0));
        }
    }

    #[test]
    fn whatever_json_parses_round_trips_through_yaml() {
        for nested in [
            "[".repeat(MAX_DEPTH) + &"]".repeat(MAX_DEPTH),
            "[".repeat(MAX_DEPTH - 1) + "1" + &"]".repeat(MAX_DEPTH - 1),
            r#"{"a":"#.repeat(MAX_DEPTH) + "null" + &"}".repeat(MAX_DEPTH),
            r#"[{"a":"#.repeat(MAX_DEPTH / 2) + "1" + &"}]".repeat(MAX_DEPTH / 2),
        ] {
            assert_round_trip(&json::parse(&nested).unwrap());
        }
    }

    #[test]
    fn nesting_past_the_depth_limit_is_rejected() {
        let mut v = json!([]);
        for _ in 0..MAX_DEPTH {
            v = Value::Array(vec![v]);
        }
        assert!(err(&emit(&v)).msg.contains("nested"));
        let mut v = s("x");
        for _ in 0..=MAX_DEPTH {
            v = json!({"k": (v)});
        }
        assert!(err(&emit(&v)).msg.contains("nested"));
    }

    #[test]
    fn final_newline_is_optional_when_reading() {
        assert_eq!(parse("a: 1").unwrap(), json!({"a": 1}));
        assert_eq!(parse("- x\n- z").unwrap(), json!(["x", "z"]));
    }

    #[test]
    fn plain_scalars_the_emitter_would_quote_are_rejected() {
        for word in [
            "yes",
            "No",
            "on",
            "OFF",
            "~",
            "Null",
            "TRUE",
            "0x1F",
            "007",
            "1_000",
            ".5",
            "2026-12-04",
            ".inf",
            "<<",
        ] {
            for doc in [
                format!("{word}\n"),
                format!("k: {word}\n"),
                format!("- {word}\n"),
            ] {
                let e = err(&doc);
                assert!(e.msg.contains("ambiguous"), "{doc:?}: {e}");
                assert!(!e.to_string().contains(word), "{e}");
            }
            let e = err(&format!("{word}: 1\n"));
            assert!(
                e.msg.contains("key must be written in double quotes"),
                "{word}: {e}"
            );
        }
    }

    #[test]
    fn syntax_outside_the_subset_is_rejected_with_a_position() {
        let cases: &[(&str, usize, usize, &str)] = &[
            ("", 1, 1, "empty document"),
            ("\n", 1, 1, "empty document"),
            ("a: 1\n\nb: 2\n", 2, 1, "blank lines"),
            ("a: 1\n\n", 2, 1, "blank lines"),
            ("# note\na: 1\n", 1, 1, "comments"),
            ("a:\n  # note\n  b: 1\n", 2, 3, "comments"),
            ("a: 1 # note\n", 1, 4, "ambiguous"),
            ("a:\tb\n", 1, 3, "tab"),
            ("\ta: 1\n", 1, 1, "tab"),
            ("a: 1 \n", 1, 5, "trailing whitespace"),
            ("  a: 1\n", 1, 3, "first line"),
            ("a: 1\n  b: 2\n", 2, 3, "unexpected indentation"),
            ("a:\n b: 2\n", 2, 2, "exactly 2 spaces"),
            ("a:\n    b: 2\n", 2, 5, "exactly 2 spaces"),
            ("a:\nb: 2\n", 1, 3, "expected a value"),
            ("a:\n", 1, 3, "expected a value"),
            ("a:\n  b\n", 2, 3, "nested mapping or sequence"),
            ("a:\n  []\n", 2, 3, "nested mapping or sequence"),
            ("a:  b\n", 1, 4, "one space after `:`"),
            ("-  b\n", 1, 3, "one space after `-`"),
            ("-\n", 1, 1, "empty sequence item"),
            ("- a\n-\n", 2, 1, "empty sequence item"),
            ("- a\nb: 1\n", 2, 1, "expected a sequence item"),
            ("a: 1\n- b\n", 2, 1, "sequence item where a mapping key"),
            ("- a\n  - b\n", 2, 3, "unexpected indentation"),
            ("- a: 1\n   b: 2\n", 2, 4, "unexpected indentation"),
            ("- a: 1\n b: 2\n", 2, 2, "unexpected indentation"),
            ("a: 1\na: 2\n", 2, 1, "duplicate key"),
            ("- a: 1\n  \"a\": 2\n", 2, 3, "duplicate key"),
            ("a: 1\nb\n", 2, 1, "expected `key: value`"),
            ("a: [1, 2]\n", 1, 4, "ambiguous"),
            ("a: {b: 1}\n", 1, 4, "ambiguous"),
            ("a: 'x'\n", 1, 4, "ambiguous"),
            ("a: |\n  text\n", 1, 4, "ambiguous"),
            ("a: &anchor x\n", 1, 4, "ambiguous"),
            ("a: *alias\n", 1, 4, "ambiguous"),
            ("a: !!str x\n", 1, 4, "ambiguous"),
            ("---\na: 1\n", 1, 1, "ambiguous"),
            ("a: 1\n...\n", 2, 1, "expected `key: value`"),
            ("? a\n: b\n", 1, 1, "ambiguous"),
            ("a: \"x\n", 1, 4, "unterminated"),
            ("a: \"x\\\n", 1, 4, "unterminated"),
            ("\"x\n", 1, 1, "unterminated"),
            ("a: \"x\" y\n", 1, 7, "after the closing quote"),
            ("\"k\" : 1\n", 1, 4, "after the closing quote"),
            ("\"k\":1\n", 1, 4, "after the closing quote"),
            ("a: \"\\x41\"\n", 1, 5, "unsupported escape"),
            ("a: \"\\/\"\n", 1, 5, "unsupported escape"),
            ("a: \"\\u12\"\n", 1, 5, "4 hex digits"),
            ("a: \"\\U0001f60\"\n", 1, 5, "8 hex digits"),
            ("a: \"\\ud83d\\ude00\"\n", 1, 5, "surrogates"),
            ("a: \"\\U00110000\"\n", 1, 5, "Unicode scalar"),
            ("a: \"x\u{1b}\"\n", 1, 6, "control character"),
            ("a: \"x\u{2028}\"\n", 1, 6, "control or invisible"),
            ("a: x\u{202e}\n", 1, 4, "ambiguous"),
            (
                "\u{feff}a: 1\n",
                1,
                1,
                "key must be written in double quotes",
            ),
            ("a: 1\r\nb: 2\r\n", 1, 5, "carriage return"),
            ("a: x\u{0}\n", 1, 5, "control character"),
            ("é: \"\\q\"\n", 1, 5, "unsupported escape"),
            ("- 日本: x  y\n  k: 1 \n", 2, 7, "trailing whitespace"),
            ("a: 01\n", 1, 4, "ambiguous"),
            ("a: 1.\n", 1, 4, "ambiguous"),
            ("a: +1\n", 1, 4, "ambiguous"),
            ("a: -\n", 1, 4, "ambiguous"),
        ];
        for (input, line, column, needle) in cases {
            let e = err(input);
            assert!(e.msg.contains(needle), "{input:?}: {e}");
            assert_eq!((e.line, e.column), (*line, *column), "{input:?}: {e}");
        }
    }

    #[test]
    fn errors_do_not_quote_the_input() {
        for input in [
            "k: SECRETVALUE: x\n",
            "SECRETVALUE\nmore\n",
            "k: \"SECRETVALUE\\q\"\n",
            "SECRETVALUE: 1\nSECRETVALUE: 2\n",
        ] {
            assert!(!err(input).to_string().contains("SECRET"), "{input:?}");
        }
    }

    #[test]
    fn hand_written_quoted_forms_of_plain_strings_are_accepted() {
        assert_eq!(parse("\"a\": \"b\"\n").unwrap(), json!({"a": "b"}));
        assert_eq!(
            parse("- \"\\u0041\\U0001f600\"\n").unwrap(),
            json!(["A\u{1f600}"])
        );
    }
}
