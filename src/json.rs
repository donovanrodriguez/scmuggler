//! In-tree JSON: a `Value` tree, a strict RFC 8259 parser, and a serializer.

use std::collections::BTreeMap;
use std::fmt;

pub type Map = BTreeMap<String, Value>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Array(Vec<Value>),
    Object(Map),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Number(String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub msg: String,
    pub line: usize,
    pub column: usize,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at line {}, column {}",
            self.msg, self.line, self.column
        )
    }
}

impl std::error::Error for ParseError {}

/// Arrays and objects nested deeper than this are rejected, so hostile input
/// cannot overflow the stack.
pub const MAX_DEPTH: usize = 128;

static NULL: Value = Value::Null;

impl Number {
    /// The value as a `u64`, if the lexeme is a non-negative integer without
    /// a fraction or exponent that fits.
    pub fn as_u64(&self) -> Option<u64> {
        self.0.parse().ok()
    }
}

impl fmt::Display for Number {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

macro_rules! number_from {
    ($($t:ty),*) => {$(
        impl From<$t> for Number {
            fn from(n: $t) -> Self {
                Number(n.to_string())
            }
        }

        impl From<$t> for Value {
            fn from(n: $t) -> Self {
                Value::Number(n.into())
            }
        }
    )*};
}

number_from!(i32, i64, u32, u64, usize);

impl From<bool> for Value {
    fn from(b: bool) -> Self {
        Value::Bool(b)
    }
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Value::String(s.to_string())
    }
}

impl From<String> for Value {
    fn from(s: String) -> Self {
        Value::String(s)
    }
}

impl From<Vec<Value>> for Value {
    fn from(a: Vec<Value>) -> Self {
        Value::Array(a)
    }
}

impl From<Map> for Value {
    fn from(m: Map) -> Self {
        Value::Object(m)
    }
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_object()?.get(key)
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut Value> {
        self.as_object_mut()?.get_mut(key)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Number(n) => n.as_u64(),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&Vec<Value>> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&Map> {
        match self {
            Value::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_object_mut(&mut self) -> Option<&mut Map> {
        match self {
            Value::Object(m) => Some(m),
            _ => None,
        }
    }

    /// Replaces the value with `Null` and returns the old one.
    pub fn take(&mut self) -> Value {
        std::mem::replace(self, Value::Null)
    }
}

/// Missing keys, out-of-range indexes, and indexing into the wrong type all
/// yield `Null`, so lookups can be chained without unwrapping.
impl std::ops::Index<&str> for Value {
    type Output = Value;

    fn index(&self, key: &str) -> &Value {
        self.get(key).unwrap_or(&NULL)
    }
}

impl std::ops::Index<usize> for Value {
    type Output = Value;

    fn index(&self, i: usize) -> &Value {
        self.as_array().and_then(|a| a.get(i)).unwrap_or(&NULL)
    }
}

impl PartialEq<str> for Value {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == Some(other)
    }
}

impl PartialEq<&str> for Value {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == Some(*other)
    }
}

impl PartialEq<bool> for Value {
    fn eq(&self, other: &bool) -> bool {
        *self == Value::Bool(*other)
    }
}

/// Compact JSON, the same text `to_string` returns.
impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&to_string(self))
    }
}

/// Builds a `Value` from JSON-like syntax. Keys must be string literals and
/// each value a single token tree, so wrap anything longer in parentheses:
/// `json!({"n": (-1), "item": (make(x))})`.
#[cfg(test)]
macro_rules! json {
    (null) => {
        $crate::json::Value::Null
    };
    ([ $($elem:tt),* $(,)? ]) => {
        $crate::json::Value::Array(vec![ $( $crate::json::json!($elem) ),* ])
    };
    ({ $($key:literal : $val:tt),* $(,)? }) => {{
        #[allow(unused_mut)]
        let mut map = $crate::json::Map::new();
        $( map.insert(($key).to_string(), $crate::json::json!($val)); )*
        $crate::json::Value::Object(map)
    }};
    ($other:expr) => {
        $crate::json::Value::from($other)
    };
}

#[cfg(test)]
pub(crate) use json;

/// Parses one JSON text (RFC 8259). Anything the RFC does not allow is an
/// error: comments, trailing commas, single quotes, a byte order mark, leading
/// zeros, unpaired surrogate escapes, raw control characters in strings, and
/// anything after the value except whitespace. Duplicate object keys are also
/// rejected, since keeping either copy would silently drop data.
pub fn parse(input: &str) -> Result<Value, ParseError> {
    let mut p = Parser { src: input, pos: 0 };
    p.skip_ws();
    let v = p.value(0)?;
    p.skip_ws();
    if p.pos < p.src.len() {
        return Err(p.error_at(p.pos, "trailing characters after the JSON value"));
    }
    Ok(v)
}

/// Like `parse`, but first checks that the bytes are UTF-8 (RFC 8259 §8.1).
pub fn parse_bytes(input: &[u8]) -> Result<Value, ParseError> {
    match std::str::from_utf8(input) {
        Ok(s) => parse(s),
        Err(e) => {
            let valid = std::str::from_utf8(&input[..e.valid_up_to()]).unwrap_or_default();
            Err(error_at(valid, valid.len(), "invalid UTF-8"))
        }
    }
}

fn error_at(src: &str, offset: usize, msg: impl Into<String>) -> ParseError {
    let before = &src[..offset];
    let line = before.matches('\n').count() + 1;
    let column = before.rsplit('\n').next().unwrap_or("").chars().count() + 1;
    ParseError {
        msg: msg.into(),
        line,
        column,
    }
}

struct Parser<'a> {
    src: &'a str,
    pos: usize,
}

impl Parser<'_> {
    fn bytes(&self) -> &[u8] {
        self.src.as_bytes()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes().get(self.pos).copied()
    }

    fn error_at(&self, offset: usize, msg: impl Into<String>) -> ParseError {
        error_at(self.src, offset, msg)
    }

    fn skip_ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.peek() {
            self.pos += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, ParseError> {
        match self.peek() {
            None => Err(self.error_at(self.pos, "unexpected end of input")),
            Some(b'{') => self.object(depth + 1),
            Some(b'[') => self.array(depth + 1),
            Some(b'"') => Ok(Value::String(self.string()?)),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => {
                for (word, v) in [
                    ("null", Value::Null),
                    ("true", Value::Bool(true)),
                    ("false", Value::Bool(false)),
                ] {
                    if self.src[self.pos..].starts_with(word) {
                        self.pos += word.len();
                        return Ok(v);
                    }
                }
                Err(self.error_at(self.pos, "expected a value"))
            }
        }
    }

    fn enter(&self, depth: usize) -> Result<(), ParseError> {
        if depth > MAX_DEPTH {
            return Err(self.error_at(
                self.pos,
                format!("arrays and objects nested more than {MAX_DEPTH} deep"),
            ));
        }
        Ok(())
    }

    fn array(&mut self, depth: usize) -> Result<Value, ParseError> {
        self.enter(depth)?;
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.skip_ws();
            items.push(self.value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                None => return Err(self.error_at(self.pos, "unexpected end of input")),
                Some(_) => return Err(self.error_at(self.pos, "expected ',' or ']'")),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, ParseError> {
        self.enter(depth)?;
        self.pos += 1;
        let mut map = Map::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            let key_at = self.pos;
            match self.peek() {
                Some(b'"') => {}
                None => return Err(self.error_at(self.pos, "unexpected end of input")),
                Some(_) => return Err(self.error_at(self.pos, "expected a string key")),
            }
            let key = self.string()?;
            self.skip_ws();
            match self.peek() {
                Some(b':') => self.pos += 1,
                None => return Err(self.error_at(self.pos, "unexpected end of input")),
                Some(_) => return Err(self.error_at(self.pos, "expected ':'")),
            }
            self.skip_ws();
            let v = self.value(depth)?;
            if map.contains_key(&key) {
                return Err(self.error_at(key_at, "duplicate object key"));
            }
            map.insert(key, v);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                None => return Err(self.error_at(self.pos, "unexpected end of input")),
                Some(_) => return Err(self.error_at(self.pos, "expected ',' or '}'")),
            }
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        self.pos - start
    }

    /// `-? (0 | [1-9][0-9]*) (. [0-9]+)? ([eE] [+-]? [0-9]+)?`, kept as text.
    fn number(&mut self) -> Result<Value, ParseError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if let Some(b'0'..=b'9') = self.peek() {
                    return Err(self.error_at(self.pos, "leading zeros are not allowed"));
                }
            }
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(self.error_at(start, "invalid number")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if self.digits() == 0 {
                return Err(self.error_at(self.pos, "expected a digit after '.'"));
            }
        }
        if let Some(b'e' | b'E') = self.peek() {
            self.pos += 1;
            if let Some(b'+' | b'-') = self.peek() {
                self.pos += 1;
            }
            if self.digits() == 0 {
                return Err(self.error_at(self.pos, "expected a digit in the exponent"));
            }
        }
        Ok(Value::Number(Number(self.src[start..self.pos].to_string())))
    }

    fn string(&mut self) -> Result<String, ParseError> {
        self.pos += 1;
        let mut out = String::new();
        loop {
            let run = self.pos;
            while let Some(b) = self.peek() {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            out.push_str(&self.src[run..self.pos]);
            match self.peek() {
                None => return Err(self.error_at(self.pos, "unterminated string")),
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'\\') => out.push(self.escape()?),
                Some(_) => {
                    return Err(
                        self.error_at(self.pos, "control character in string; it must be escaped")
                    )
                }
            }
        }
    }

    fn escape(&mut self) -> Result<char, ParseError> {
        let at = self.pos;
        self.pos += 1;
        let c = match self.peek() {
            Some(b'"') => '"',
            Some(b'\\') => '\\',
            Some(b'/') => '/',
            Some(b'b') => '\u{8}',
            Some(b'f') => '\u{c}',
            Some(b'n') => '\n',
            Some(b'r') => '\r',
            Some(b't') => '\t',
            Some(b'u') => {
                self.pos += 1;
                return self.unicode_escape(at);
            }
            None => return Err(self.error_at(self.pos, "unterminated string")),
            _ => return Err(self.error_at(at, "invalid escape sequence")),
        };
        self.pos += 1;
        Ok(c)
    }

    fn hex4(&mut self, at: usize) -> Result<u32, ParseError> {
        let hex = self
            .src
            .get(self.pos..self.pos + 4)
            .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| self.error_at(at, "invalid \\u escape; expected four hex digits"))?;
        self.pos += 4;
        Ok(u32::from_str_radix(hex, 16).expect("validated hex digits"))
    }

    /// Decodes `\uXXXX` (after the `u`), joining a UTF-16 surrogate pair.
    fn unicode_escape(&mut self, at: usize) -> Result<char, ParseError> {
        let unit = self.hex4(at)?;
        let code = match unit {
            0xD800..=0xDBFF => {
                let low_at = self.pos;
                if !self.src[self.pos..].starts_with("\\u") {
                    return Err(self.error_at(at, "high surrogate escape without a low surrogate"));
                }
                self.pos += 2;
                let low = self.hex4(low_at)?;
                if !(0xDC00..=0xDFFF).contains(&low) {
                    return Err(self.error_at(at, "high surrogate escape without a low surrogate"));
                }
                0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00)
            }
            0xDC00..=0xDFFF => {
                return Err(self.error_at(at, "low surrogate escape without a high surrogate"))
            }
            _ => unit,
        };
        Ok(char::from_u32(code).expect("surrogates handled above"))
    }
}

/// Compact JSON: no whitespace, object keys in sorted order.
pub fn to_string(v: &Value) -> String {
    let mut out = String::new();
    write_value(&mut out, v, None);
    out
}

/// Two-space indented JSON with `"key": value` and `[]`/`{}` for empty
/// containers, without a trailing newline.
pub fn to_string_pretty(v: &Value) -> String {
    let mut out = String::new();
    write_value(&mut out, v, Some(0));
    out
}

fn newline(out: &mut String, indent: Option<usize>) {
    if let Some(level) = indent {
        out.push('\n');
        out.extend(std::iter::repeat_n("  ", level));
    }
}

fn write_value(out: &mut String, v: &Value, indent: Option<usize>) {
    let inner = indent.map(|l| l + 1);
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.0),
        Value::String(s) => write_string(out, s),
        Value::Array(a) if a.is_empty() => out.push_str("[]"),
        Value::Object(m) if m.is_empty() => out.push_str("{}"),
        Value::Array(a) => {
            out.push('[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                newline(out, inner);
                write_value(out, item, inner);
            }
            newline(out, indent);
            out.push(']');
        }
        Value::Object(m) => {
            out.push('{');
            for (i, (k, item)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                newline(out, inner);
                write_string(out, k);
                out.push_str(if indent.is_some() { ": " } else { ":" });
                write_value(out, item, inner);
            }
            newline(out, indent);
            out.push('}');
        }
    }
}

/// Escapes only what RFC 8259 requires: `"`, `\`, and U+0000 to U+001F.
fn write_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn num(s: &str) -> Value {
        Value::Number(Number(s.to_string()))
    }

    fn s(v: &str) -> Value {
        Value::String(v.to_string())
    }

    fn obj(pairs: &[(&str, Value)]) -> Value {
        Value::Object(
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
        )
    }

    fn err(input: &str) -> ParseError {
        parse(input).expect_err(input)
    }

    #[test]
    fn parses_literals() {
        assert_eq!(parse("null").unwrap(), Value::Null);
        assert_eq!(parse("true").unwrap(), Value::Bool(true));
        assert_eq!(parse("false").unwrap(), Value::Bool(false));
    }

    #[test]
    fn parses_any_value_at_top_level() {
        assert_eq!(parse("\"x\"").unwrap(), s("x"));
        assert_eq!(parse("7").unwrap(), num("7"));
        assert_eq!(parse("[]").unwrap(), Value::Array(vec![]));
        assert_eq!(parse("{}").unwrap(), Value::Object(Map::new()));
    }

    #[test]
    fn allows_the_four_whitespace_characters_around_tokens() {
        let v = parse(" \t\r\n{ \"a\" :\n[ 1 ,\t2 ] }\r\n ").unwrap();
        assert_eq!(v, obj(&[("a", Value::Array(vec![num("1"), num("2")]))]));
    }

    #[test]
    fn parses_nested_structures() {
        let v = parse(r#"{"b": [true, null, {"c": "d"}], "a": {}}"#).unwrap();
        assert_eq!(
            v,
            obj(&[
                ("a", Value::Object(Map::new())),
                (
                    "b",
                    Value::Array(vec![Value::Bool(true), Value::Null, obj(&[("c", s("d"))])])
                ),
            ])
        );
    }

    #[test]
    fn parses_every_number_form_and_keeps_the_lexeme() {
        for n in [
            "0", "-0", "1", "-1", "10", "1.5", "-0.25", "1e5", "1E5", "1e+5", "1e-5", "1.5E-10",
            "0.0", "100.000",
        ] {
            assert_eq!(parse(n).unwrap(), num(n), "{n}");
            assert_eq!(to_string(&parse(n).unwrap()), n, "{n}");
        }
    }

    #[test]
    fn large_integers_keep_full_precision() {
        let big = "123456789012345678901234567890";
        assert_eq!(to_string(&parse(big).unwrap()), big);
        let max = "18446744073709551615";
        let v = parse(max).unwrap();
        assert_eq!(v.as_u64(), Some(u64::MAX));
        assert_eq!(to_string(&v), max);
        let past_f64 = "9007199254740993";
        assert_eq!(to_string(&parse(past_f64).unwrap()), past_f64);
        assert_eq!(parse(past_f64).unwrap().as_u64(), Some(9007199254740993));
    }

    #[test]
    fn number_accessors() {
        assert_eq!(parse("900").unwrap().as_u64(), Some(900));
        assert_eq!(parse("-3").unwrap().as_u64(), None);
        assert_eq!(parse("1.5").unwrap().as_u64(), None);
        assert_eq!(parse("1e2").unwrap().as_u64(), None);
        assert_eq!(parse("-0").unwrap().as_u64(), None);
        assert_eq!(parse("\"7\"").unwrap().as_u64(), None);
        assert_eq!(parse("18446744073709551616").unwrap().as_u64(), None);
    }

    #[test]
    fn rejects_malformed_numbers_with_positions() {
        let cases: &[(&str, (usize, usize), &str)] = &[
            ("01", (1, 2), "leading zero"),
            ("-01", (1, 3), "leading zero"),
            ("00", (1, 2), "leading zero"),
            ("[1, 007]", (1, 6), "leading zero"),
            ("+1", (1, 1), "expected a value"),
            ("-", (1, 1), "invalid number"),
            ("-a", (1, 1), "invalid number"),
            ("1.", (1, 3), "digit after '.'"),
            (".5", (1, 1), "expected a value"),
            ("1.e5", (1, 3), "digit after '.'"),
            ("1e", (1, 3), "exponent"),
            ("1e+", (1, 4), "exponent"),
            ("[1E-]", (1, 5), "exponent"),
            ("0x10", (1, 2), "trailing characters"),
            ("NaN", (1, 1), "expected a value"),
            ("Infinity", (1, 1), "expected a value"),
            ("-Infinity", (1, 1), "invalid number"),
            ("1.5.2", (1, 4), "trailing characters"),
        ];
        for (input, pos, msg) in cases {
            let e = err(input);
            assert_eq!((e.line, e.column), *pos, "{input:?}: {e}");
            assert!(e.msg.contains(msg), "{input:?}: {e}");
        }
    }

    #[test]
    fn decodes_every_simple_escape() {
        let v = parse(r#""\" \\ \/ \b \f \n \r \t""#).unwrap();
        assert_eq!(v, s("\" \\ / \u{8} \u{c} \n \r \t"));
    }

    #[test]
    fn decodes_unicode_escapes_including_surrogate_pairs() {
        assert_eq!(
            parse(r#""\u0041\u00e9\u4e2d""#).unwrap(),
            s("A\u{e9}\u{4e2d}")
        );
        assert_eq!(parse(r#""\u00E9\u4E2D""#).unwrap(), s("\u{e9}\u{4e2d}"));
        assert_eq!(parse(r#""\ud83d\ude00""#).unwrap(), s("\u{1F600}"));
        assert_eq!(parse(r#""\uD834\uDD1E""#).unwrap(), s("\u{1D11E}"));
        assert_eq!(parse(r#""\ud800\udc00""#).unwrap(), s("\u{10000}"));
        assert_eq!(parse(r#""\udbff\udfff""#).unwrap(), s("\u{10FFFF}"));
        assert_eq!(
            parse(r#""\ud7ff\ue000\uffff""#).unwrap(),
            s("\u{d7ff}\u{e000}\u{ffff}")
        );
        assert_eq!(parse(r#""x\ud83d\ude00y""#).unwrap(), s("x\u{1F600}y"));
        assert_eq!(parse(r#""\u0000""#).unwrap(), s("\0"));
    }

    #[test]
    fn rejects_lone_or_misordered_surrogates() {
        let cases: &[(&str, (usize, usize))] = &[
            (r#""\ud83d""#, (1, 2)),
            (r#""\ud83dx""#, (1, 2)),
            (r#""\ud83dA""#, (1, 2)),
            (r#""\ud83d\u0041""#, (1, 2)),
            (r#""\ud83d\ud83d""#, (1, 2)),
            (r#""\ude00""#, (1, 2)),
            (r#""\ude00\ud83d""#, (1, 2)),
            (r#""ab\udfff""#, (1, 4)),
        ];
        for (input, pos) in cases {
            let e = err(input);
            assert!(e.msg.contains("surrogate"), "{input}: {e}");
            assert_eq!((e.line, e.column), *pos, "{input}: {e}");
        }
    }

    #[test]
    fn passes_raw_utf8_through() {
        assert_eq!(
            parse("\"héllo 中 \u{1F600}\"").unwrap(),
            s("héllo 中 \u{1F600}")
        );
        for raw in ["\u{7f}", "\u{80}", "\u{9b}", "\u{9f}", "a\u{7f}b\u{2028}c"] {
            assert_eq!(parse(&format!("\"{raw}\"")).unwrap(), s(raw), "{raw:?}");
        }
    }

    #[test]
    fn rejects_bad_escapes_and_raw_control_characters_with_positions() {
        let cases: &[(&str, (usize, usize), &str)] = &[
            (r#""\x""#, (1, 2), "invalid escape"),
            (r#""\'""#, (1, 2), "invalid escape"),
            (r#""ab\ ""#, (1, 4), "invalid escape"),
            (r#""\u12""#, (1, 2), "four hex digits"),
            (r#""\u12g4""#, (1, 2), "four hex digits"),
            (r#""\u+041""#, (1, 2), "four hex digits"),
            (r#""\u-041""#, (1, 2), "four hex digits"),
            (r#""\U0041""#, (1, 2), "invalid escape"),
            ("\"a\\", (1, 4), "unterminated string"),
            ("\"\\u00", (1, 2), "four hex digits"),
            ("\"a\nb\"", (1, 3), "control character"),
            ("\"\t\"", (1, 2), "control character"),
            ("\"\u{1}\"", (1, 2), "control character"),
            ("\"\u{1f}\"", (1, 2), "control character"),
        ];
        for (input, pos, msg) in cases {
            let e = err(input);
            assert_eq!((e.line, e.column), *pos, "{input:?}: {e}");
            assert!(e.msg.contains(msg), "{input:?}: {e}");
        }
    }

    #[test]
    fn rejects_invalid_utf8_with_position() {
        let e = parse_bytes(b"[\"ok\",\n \"\xff\"]").unwrap_err();
        assert!(e.msg.contains("UTF-8"), "{e}");
        assert_eq!((e.line, e.column), (2, 3));
    }

    #[test]
    fn rejects_structural_errors_with_positions() {
        let cases: &[(&str, (usize, usize), &str)] = &[
            ("", (1, 1), "end of input"),
            ("[1, 2", (1, 6), "end of input"),
            ("[1,]", (1, 4), "expected a value"),
            ("{\"a\":1,}", (1, 8), "expected a string key"),
            ("{\"a\" 1}", (1, 6), "expected ':'"),
            ("{a:1}", (1, 2), "expected a string key"),
            ("[1 2]", (1, 4), "expected ',' or ']'"),
            ("{\"a\":1 \"b\":2}", (1, 8), "expected ',' or '}'"),
            ("\"abc", (1, 5), "unterminated string"),
            ("tru", (1, 1), "expected a value"),
            ("nul", (1, 1), "expected a value"),
            ("1 2", (1, 3), "trailing characters"),
            ("{}\n\n  x", (3, 3), "trailing characters"),
            ("[\n  1,\n  ]", (3, 3), "expected a value"),
            ("\u{feff}{}", (1, 1), "expected a value"),
            ("// c\n{}", (1, 1), "expected a value"),
            ("['a']", (1, 2), "expected a value"),
            ("{\"a\":1,\"a\":2}", (1, 8), "duplicate object key"),
            ("[1,\u{c}2]", (1, 4), "expected a value"),
            ("\u{b}1", (1, 1), "expected a value"),
            ("\u{a0}1", (1, 1), "expected a value"),
            ("[1,\u{2028}2]", (1, 4), "expected a value"),
            ("1\u{c}", (1, 2), "trailing characters"),
            ("{}\u{85}", (1, 3), "trailing characters"),
            ("\u{0}[]", (1, 1), "expected a value"),
        ];
        for (input, pos, msg) in cases {
            let e = err(input);
            assert_eq!((e.line, e.column), *pos, "{input:?}: {e}");
            assert!(e.msg.contains(msg), "{input:?}: {e}");
        }
    }

    #[test]
    fn errors_never_quote_the_input() {
        for input in [
            r#"{"SECRETKEY":1,"SECRETKEY":2}"#,
            r#"{"SECRETKEY":SECRETVALUE}"#,
            r#"["SECRETVALUE" "SECRETVALUE"]"#,
            r#""SECRET\qVALUE""#,
            "SECRETVALUE",
            "12SECRETVALUE",
        ] {
            let text = err(input).to_string();
            assert!(!text.contains("SECRET"), "{text}");
        }
    }

    #[test]
    fn column_counts_characters_not_bytes() {
        let e = err("[\"é\" x]");
        assert_eq!((e.line, e.column), (1, 6), "{e}");
    }

    #[test]
    fn rejects_nesting_past_the_depth_limit() {
        let deep = "[".repeat(MAX_DEPTH + 1) + &"]".repeat(MAX_DEPTH + 1);
        assert!(err(&deep).msg.contains("nested"));
        let ok = "[".repeat(MAX_DEPTH) + &"]".repeat(MAX_DEPTH);
        assert!(parse(&ok).is_ok());

        let objects = |n: usize| "{\"a\":".repeat(n) + "1" + &"}".repeat(n);
        assert!(err(&objects(MAX_DEPTH + 1)).msg.contains("nested"));
        assert!(parse(&objects(MAX_DEPTH)).is_ok());

        let mixed = |n: usize| "[{\"a\":".repeat(n) + "1" + &"}]".repeat(n);
        assert!(err(&mixed(MAX_DEPTH / 2 + 1)).msg.contains("nested"));
        assert!(parse(&mixed(MAX_DEPTH / 2)).is_ok());
    }

    #[test]
    fn error_display_includes_position() {
        assert_eq!(
            err("[1,]").to_string(),
            "expected a value at line 1, column 4"
        );
    }

    #[test]
    fn compact_output_matches_known_bytes() {
        let v = parse(r#"{ "b" : [1, true, null, "x"], "a": {}, "c": [] }"#).unwrap();
        assert_eq!(to_string(&v), r#"{"a":{},"b":[1,true,null,"x"],"c":[]}"#);
        assert_eq!(v.to_string(), to_string(&v));
    }

    #[test]
    fn pretty_output_matches_known_bytes() {
        let v = parse(
            r#"[{"name": "x", "tag": ["a", "b"], "members": [], "meta": {}, "n": {"k": 1}}]"#,
        )
        .unwrap();
        let expected = "[\n  {\n    \"members\": [],\n    \"meta\": {},\n    \"n\": {\n      \"k\": 1\n    },\n    \"name\": \"x\",\n    \"tag\": [\n      \"a\",\n      \"b\"\n    ]\n  }\n]";
        assert_eq!(to_string_pretty(&v), expected);
        assert_eq!(to_string_pretty(&Value::Array(vec![])), "[]");
        assert_eq!(to_string_pretty(&s("x")), "\"x\"");
    }

    #[test]
    fn object_keys_are_written_in_sorted_order() {
        let v = parse(r#"{"z": 1, "a": 2, "M": 3, "é": 4, "_": 5}"#).unwrap();
        assert_eq!(to_string(&v), r#"{"M":3,"_":5,"a":2,"z":1,"é":4}"#);
    }

    #[test]
    fn strings_are_escaped_minimally() {
        let v = s("q\" b\\ / \u{8}\u{c}\n\r\t \u{0}\u{1f}\u{7f} é \u{1F600}");
        assert_eq!(
            to_string(&v),
            "\"q\\\" b\\\\ / \\b\\f\\n\\r\\t \\u0000\\u001f\u{7f} é \u{1F600}\""
        );
    }

    #[test]
    fn round_trips() {
        let inputs = [
            "null",
            "[]",
            "{}",
            r#"{"a":[1,-0.5,1e300,123456789012345678901234567890],"b":{"c":null,"d":false}}"#,
            r#"["\"\\\/\b\f\n\r\t","\u0000\u001f","😀","é中"]"#,
            r#"["😀","𝄞","é中","􏿿"]"#,
            r#"[[[[]]],{"":{"":""}}]"#,
            r#"["\ud83d\ude00","\uD834\uDD1E","\u00e9\u4e2d","\udbff\udfff"]"#,
            r#"["\u007f","\u0080","\u009b","\u009f","\u2028\u202e"]"#,
            "[\"\u{7f}\u{80}\u{9f}\"]",
        ];
        for input in inputs {
            let v = parse(input).unwrap();
            assert_eq!(parse(&to_string(&v)).unwrap(), v, "compact {input}");
            assert_eq!(parse(&to_string_pretty(&v)).unwrap(), v, "pretty {input}");
            assert_eq!(to_string(&parse(&to_string(&v)).unwrap()), to_string(&v));
        }
    }

    #[test]
    fn accessors_and_indexing() {
        let mut v = parse(r#"{"name": "x", "data": [1, 2], "on": true}"#).unwrap();
        assert_eq!(v["name"], "x");
        assert_eq!(v["name"].as_str(), Some("x"));
        assert_eq!(v["data"][1], num("2"));
        assert_eq!(v["missing"], Value::Null);
        assert_eq!(v["data"][9], Value::Null);
        assert_eq!(v["name"]["deeper"], Value::Null);
        assert_eq!(v["on"], true);
        assert!(v.get("missing").is_none());
        assert_eq!(
            v.get("data").and_then(Value::as_array).map(Vec::len),
            Some(2)
        );
        let data = v.get_mut("data").map(Value::take).unwrap();
        assert_eq!(data, Value::Array(vec![num("1"), num("2")]));
        assert_eq!(v["data"], Value::Null);
        v.as_object_mut().unwrap().remove("on");
        assert!(v.get("on").is_none());
    }

    #[test]
    fn json_macro_builds_values() {
        let items = vec![json!({"n": 1})];
        let total = items.len();
        let name = "web";
        let v = json!({
            "name": name,
            "neg": (-1),
            "list": ["a", 2, null, false, {"k": []}],
            "data": items,
            "total": total,
        });
        assert_eq!(
            to_string(&v),
            r#"{"data":[{"n":1}],"list":["a",2,null,false,{"k":[]}],"name":"web","neg":-1,"total":1}"#
        );
        assert_eq!(json!(null), Value::Null);
        assert_eq!(json!([]), Value::Array(vec![]));
    }
}
