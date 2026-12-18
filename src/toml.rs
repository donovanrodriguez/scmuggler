//! In-tree parser for the small TOML subset the config file needs.
//!
//! Supported: comments, `[table]` headers with dotted and quoted names,
//! `key = value` with bare, quoted, and dotted keys, basic strings (`"..."`
//! with the TOML 1.0 escapes), literal strings (`'...'`), decimal integers,
//! and booleans. Arrays, inline tables, arrays of tables, multi-line strings,
//! floats, dates, and non-decimal integers are rejected with an error that
//! says so, even under a key the config schema does not use. A name may have
//! at most `MAX_KEY_PARTS` dotted parts. One byte order mark at the start of
//! the file is skipped, and columns on line 1 do not count it.
//!
//! Errors carry a line and column and a fixed message. They never quote the
//! file, because `-c` may be pointed at a file that holds secrets.

use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    String(String),
    // The config schema has no integer or boolean fields yet, so only tests
    // read these payloads.
    #[allow(dead_code)]
    Integer(i64),
    #[allow(dead_code)]
    Bool(bool),
    Table(Table),
}

/// A value and where it was written: the value itself for `key = value`, the
/// header for a `[table]`, and the first mention for a table that only
/// appears as part of a longer name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub value: Value,
    pub line: usize,
    pub column: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Table {
    pub entries: BTreeMap<String, Entry>,
    origin: Origin,
}

/// How a table came to exist, which decides what may extend it later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Origin {
    /// Only seen as a parent in a longer header such as `[a.b]`.
    #[default]
    Implicit,
    Header,
    DottedKey,
}

impl Table {
    pub fn get(&self, key: &str) -> Option<&Entry> {
        self.entries.get(key)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub msg: &'static str,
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

/// A table or key name may have at most this many dotted parts. The config
/// schema needs two; the limit keeps the nesting of `Table` values small.
pub const MAX_KEY_PARTS: usize = 16;

pub fn parse(src: &str) -> Result<Table, ParseError> {
    let mut root = Table::default();
    let mut current: Vec<String> = Vec::new();
    let src = src.strip_prefix('\u{feff}').unwrap_or(src);
    for (i, raw) in src.split('\n').enumerate() {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        let mut line = Cursor {
            chars: raw.chars().collect(),
            pos: 0,
            line: i + 1,
        };
        if let Some(at) = line.chars.iter().position(|c| c.is_control() && *c != '\t') {
            line.pos = at;
            return Err(line.error("control character"));
        }
        line.skip_space();
        match line.peek() {
            None | Some('#') => continue,
            Some('[') => {
                let at = line.pos;
                line.pos += 1;
                if line.peek() == Some('[') {
                    line.pos = at;
                    return Err(line.error("arrays of tables (`[[name]]`) are not supported"));
                }
                let path = line.key_path()?;
                if line.peek() != Some(']') {
                    return Err(line.error("expected `]` to close the table header"));
                }
                line.pos += 1;
                line.end_of_line()?;
                line.pos = at;
                define_table(&mut root, &path, &line)?;
                current = path;
            }
            Some(_) => {
                let key_at = line.pos;
                let path = line.key_path()?;
                if line.peek() != Some('=') {
                    return Err(line.error("expected `=` after the key"));
                }
                line.pos += 1;
                line.skip_space();
                let value_at = line.pos;
                let value = line.value()?;
                line.end_of_line()?;
                let table = walk(&mut root, &current, &line, key_at, Walk::Header)?;
                let (key, parents) = path.split_last().expect("key_path returns a key");
                line.pos = key_at;
                let table = walk(table, parents, &line, key_at, Walk::DottedKey)?;
                if table.entries.contains_key(key) {
                    return Err(line.error("this key is already defined"));
                }
                let entry = Entry {
                    value,
                    line: line.line,
                    column: value_at + 1,
                };
                table.entries.insert(key.clone(), entry);
            }
        }
    }
    Ok(root)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Walk {
    /// The parents of a `[a.b.c]` header, or the way back into the table
    /// the last header named. A header may add a sub-table under a table
    /// that a dotted key created.
    Header,
    /// The parents of an `a.b.c = value` key.
    DottedKey,
}

/// Follows `path` from `table`, creating tables that do not exist yet.
fn walk<'t>(
    mut table: &'t mut Table,
    path: &[String],
    line: &Cursor,
    column: usize,
    mode: Walk,
) -> Result<&'t mut Table, ParseError> {
    for part in path {
        let entry = table.entries.entry(part.clone()).or_insert_with(|| Entry {
            value: Value::Table(Table {
                entries: BTreeMap::new(),
                origin: match mode {
                    Walk::DottedKey => Origin::DottedKey,
                    _ => Origin::Implicit,
                },
            }),
            line: line.line,
            column: column + 1,
        });
        let Value::Table(next) = &mut entry.value else {
            return Err(line.error("this name is already defined as a value, not a table"));
        };
        if mode == Walk::DottedKey && next.origin != Origin::DottedKey {
            return Err(line.error("a dotted key cannot add to a table defined by a `[header]`"));
        }
        table = next;
    }
    Ok(table)
}

fn define_table(root: &mut Table, path: &[String], line: &Cursor) -> Result<(), ParseError> {
    let (name, parents) = path.split_last().expect("key_path returns a key");
    let parent = walk(root, parents, line, line.pos, Walk::Header)?;
    match parent.entries.get_mut(name) {
        None => {
            let entry = Entry {
                value: Value::Table(Table {
                    entries: BTreeMap::new(),
                    origin: Origin::Header,
                }),
                line: line.line,
                column: line.pos + 1,
            };
            parent.entries.insert(name.clone(), entry);
            Ok(())
        }
        Some(entry) => match &mut entry.value {
            Value::Table(t) if t.origin == Origin::Implicit => {
                t.origin = Origin::Header;
                entry.line = line.line;
                entry.column = line.pos + 1;
                Ok(())
            }
            Value::Table(_) => Err(line.error("this table is already defined")),
            _ => Err(line.error("this name is already defined as a value, not a table")),
        },
    }
}

/// One line of the file, as characters so columns count characters.
struct Cursor {
    chars: Vec<char>,
    pos: usize,
    line: usize,
}

impl Cursor {
    fn error(&self, msg: &'static str) -> ParseError {
        ParseError {
            msg,
            line: self.line,
            column: self.pos + 1,
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn rest_starts_with(&self, s: &str) -> bool {
        let mut rest = self.chars[self.pos..].iter();
        s.chars().all(|c| rest.next() == Some(&c))
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.pos += 1;
        }
    }

    fn end_of_line(&mut self) -> Result<(), ParseError> {
        self.skip_space();
        match self.peek() {
            None | Some('#') => Ok(()),
            Some(_) => Err(self.error("unexpected characters; expected the end of the line")),
        }
    }

    /// One or more keys joined by dots, with optional spaces around each.
    fn key_path(&mut self) -> Result<Vec<String>, ParseError> {
        let mut path = Vec::new();
        loop {
            self.skip_space();
            if path.len() == MAX_KEY_PARTS {
                return Err(self.error("too many dotted parts in a name"));
            }
            path.push(self.key()?);
            self.skip_space();
            if self.peek() != Some('.') {
                return Ok(path);
            }
            self.pos += 1;
        }
    }

    fn key(&mut self) -> Result<String, ParseError> {
        match self.peek() {
            Some('"') => self.basic_string(),
            Some('\'') => self.literal_string(),
            _ => {
                let start = self.pos;
                while self
                    .peek()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                {
                    self.pos += 1;
                }
                if self.pos == start {
                    return Err(self.error(
                        "expected a key: letters, digits, `_`, and `-`, or a quoted string",
                    ));
                }
                Ok(self.chars[start..self.pos].iter().collect())
            }
        }
    }

    fn value(&mut self) -> Result<Value, ParseError> {
        match self.peek() {
            Some('"') => self.basic_string().map(Value::String),
            Some('\'') => self.literal_string().map(Value::String),
            Some('[') => Err(self.error("arrays are not supported")),
            Some('{') => Err(self.error("inline tables are not supported")),
            Some('t') if self.word("true") => Ok(Value::Bool(true)),
            Some('f') if self.word("false") => Ok(Value::Bool(false)),
            Some(c) if c.is_ascii_digit() || c == '+' || c == '-' => self.integer(),
            _ => Err(self
                .error("expected a value: a quoted string, a decimal integer, `true`, or `false`")),
        }
    }

    /// Consumes `word` if it is followed by the end of the value.
    fn word(&mut self, word: &str) -> bool {
        let end = self.pos + word.chars().count();
        let ends = matches!(self.chars.get(end), None | Some(' ' | '\t' | '#'));
        if self.rest_starts_with(word) && ends {
            self.pos = end;
            return true;
        }
        false
    }

    fn integer(&mut self) -> Result<Value, ParseError> {
        let start = self.pos;
        let unsupported = "unsupported number; only decimal integers such as `42` or `-7` are \
                           supported (no floats, dates, hex, octal, or binary)";
        let mut text = String::new();
        if let Some(sign @ ('+' | '-')) = self.peek() {
            if sign == '-' {
                text.push('-');
            }
            self.pos += 1;
        }
        let digits_at = text.len();
        while let Some(c) = self.peek() {
            match c {
                '0'..='9' => text.push(c),
                '_' => {
                    let between_digits = text.len() > digits_at
                        && self
                            .chars
                            .get(self.pos + 1)
                            .is_some_and(char::is_ascii_digit)
                        && self.chars[self.pos - 1].is_ascii_digit();
                    if !between_digits {
                        return Err(self.error("`_` in a number must be between two digits"));
                    }
                }
                ' ' | '\t' | '#' => break,
                _ => {
                    self.pos = start;
                    return Err(self.error(unsupported));
                }
            }
            self.pos += 1;
        }
        let digits = &text[digits_at..];
        let end = self.pos;
        self.pos = start;
        if digits.is_empty() {
            return Err(self.error(unsupported));
        }
        if digits.len() > 1 && digits.starts_with('0') {
            return Err(self.error("a decimal integer cannot have leading zeros"));
        }
        let n = text
            .parse()
            .map_err(|_| self.error("integer does not fit in 64 bits"))?;
        self.pos = end;
        Ok(Value::Integer(n))
    }

    fn literal_string(&mut self) -> Result<String, ParseError> {
        let start = self.pos;
        if self.rest_starts_with("'''") {
            return Err(self.error("multi-line strings are not supported"));
        }
        self.pos += 1;
        let body = self.pos;
        while let Some(c) = self.peek() {
            self.pos += 1;
            if c == '\'' {
                return Ok(self.chars[body..self.pos - 1].iter().collect());
            }
        }
        self.pos = start;
        Err(self.error("unterminated string; a string must end on the line it starts on"))
    }

    fn basic_string(&mut self) -> Result<String, ParseError> {
        let start = self.pos;
        if self.rest_starts_with("\"\"\"") {
            return Err(self.error("multi-line strings are not supported"));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(c) = self.peek() {
            self.pos += 1;
            match c {
                '"' => return Ok(out),
                '\\' => out.push(self.escape()?),
                c => out.push(c),
            }
        }
        self.pos = start;
        Err(self.error("unterminated string; a string must end on the line it starts on"))
    }

    /// Decodes the escape whose backslash was just consumed.
    fn escape(&mut self) -> Result<char, ParseError> {
        let at = self.pos - 1;
        let fail = |cursor: &mut Cursor, msg| {
            cursor.pos = at;
            Err(cursor.error(msg))
        };
        let Some(c) = self.peek() else {
            return fail(
                self,
                "unterminated string; a string must end on the line it starts on",
            );
        };
        self.pos += 1;
        let digits =
            match c {
                'b' => return Ok('\u{8}'),
                't' => return Ok('\t'),
                'n' => return Ok('\n'),
                'f' => return Ok('\u{c}'),
                'r' => return Ok('\r'),
                '"' => return Ok('"'),
                '\\' => return Ok('\\'),
                'u' => 4,
                'U' => 8,
                _ => return fail(
                    self,
                    "unsupported escape; use \\\" \\\\ \\b \\t \\n \\f \\r \\uXXXX or \\UXXXXXXXX",
                ),
            };
        let mut code = 0u32;
        for _ in 0..digits {
            let Some(d) = self.peek().and_then(|h| h.to_digit(16)) else {
                return fail(self, "expected 4 hex digits after \\u or 8 after \\U");
            };
            code = code * 16 + d;
            self.pos += 1;
        }
        match char::from_u32(code) {
            Some(decoded) => Ok(decoded),
            None => fail(self, "escape is not a Unicode scalar value"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn string(table: &Table, key: &str) -> String {
        match &table.get(key).unwrap_or_else(|| panic!("no {key}")).value {
            Value::String(s) => s.clone(),
            other => panic!("{key} is {other:?}"),
        }
    }

    fn table<'t>(table: &'t Table, key: &str) -> &'t Table {
        match &table.get(key).unwrap_or_else(|| panic!("no {key}")).value {
            Value::Table(t) => t,
            other => panic!("{key} is {other:?}"),
        }
    }

    fn err(src: &str) -> (usize, usize, &'static str) {
        let e = parse(src).unwrap_err();
        (e.line, e.column, e.msg)
    }

    #[test]
    fn example_config_parses() {
        let root = parse(include_str!("../config.example.toml")).unwrap();
        let tenants = table(&root, "tenants");
        assert_eq!(tenants.entries.keys().collect::<Vec<_>>(), ["lab", "prod"]);
        let prod = table(tenants, "prod");
        assert_eq!(string(prod, "tsg_id"), "1234567890");
        assert_eq!(
            string(prod, "client_id"),
            "svc-scmuggler@1234567890.iam.panserviceaccount.com"
        );
        assert_eq!(
            string(prod, "client_secret"),
            "replace-with-the-client-secret"
        );
        assert_eq!(string(table(tenants, "lab"), "tsg_id"), "0987654321");
    }

    #[test]
    fn empty_and_comment_only_files_are_an_empty_table() {
        for src in ["", "\n", "# only a comment", "  \t \n# a\n\n   # b\n"] {
            assert!(parse(src).unwrap().entries.is_empty(), "{src:?}");
        }
    }

    #[test]
    fn keys_and_tables_in_every_supported_spelling() {
        let src = concat!(
            "top = \"t\"   # trailing comment\n",
            "\"quoted key\" = 'q'\n",
            "'lit.key' = \"l\"\n",
            "bare-key_1 = \"b\"\n",
            "1234 = \"digits\"\n",
            "a.b . c = \"dotted\"\n",
            "a.b.d = \"dotted again\"\n",
            "\n",
            "[ tenants . \"my lab\" ]   # comment\n",
            "\tname\t=\t\"x\"\t\n",
            "[tenants.'p.q']\r\n",
            "name = \"y\"\r\n",
            "[other]\n",
            "[tenants]\n",
            "direct = \"z\"",
        );
        let root = parse(src).unwrap();
        assert_eq!(string(&root, "top"), "t");
        assert_eq!(string(&root, "quoted key"), "q");
        assert_eq!(string(&root, "lit.key"), "l");
        assert_eq!(string(&root, "bare-key_1"), "b");
        assert_eq!(string(&root, "1234"), "digits");
        let ab = table(table(&root, "a"), "b");
        assert_eq!(string(ab, "c"), "dotted");
        assert_eq!(string(ab, "d"), "dotted again");
        let tenants = table(&root, "tenants");
        assert_eq!(string(table(tenants, "my lab"), "name"), "x");
        assert_eq!(string(table(tenants, "p.q"), "name"), "y");
        assert_eq!(string(tenants, "direct"), "z");
        assert!(table(&root, "other").entries.is_empty());
    }

    #[test]
    fn strings_decode_escapes_and_keep_literals_raw() {
        let src = concat!(
            "basic = \"q\\\" b\\\\ \\b\\t\\n\\f\\r \\u00e9 \\U0001F600 # not a comment\"\n",
            "literal = 'C:\\dir\\n \"x\" # not a comment'\n",
            "empty = \"\"\n",
            "empty_literal = ''\n",
            "unicode = \"日本 é\"\n",
        );
        let root = parse(src).unwrap();
        assert_eq!(
            string(&root, "basic"),
            "q\" b\\ \u{8}\t\n\u{c}\r é \u{1f600} # not a comment"
        );
        assert_eq!(string(&root, "literal"), "C:\\dir\\n \"x\" # not a comment");
        assert_eq!(string(&root, "empty"), "");
        assert_eq!(string(&root, "empty_literal"), "");
        assert_eq!(string(&root, "unicode"), "日本 é");
    }

    #[test]
    fn integers_and_booleans() {
        let root =
            parse("a = 42\nb = -7\nc = +1_000\nd = 0\ne = true\nf = false # c\ng = -0\n").unwrap();
        let value = |k: &str| root.get(k).unwrap().value.clone();
        assert_eq!(value("a"), Value::Integer(42));
        assert_eq!(value("b"), Value::Integer(-7));
        assert_eq!(value("c"), Value::Integer(1000));
        assert_eq!(value("d"), Value::Integer(0));
        assert_eq!(value("e"), Value::Bool(true));
        assert_eq!(value("f"), Value::Bool(false));
        assert_eq!(value("g"), Value::Integer(0));
        let big = parse("n = 9223372036854775807\nm = -9223372036854775808\n").unwrap();
        assert_eq!(big.get("n").unwrap().value, Value::Integer(i64::MAX));
        assert_eq!(big.get("m").unwrap().value, Value::Integer(i64::MIN));
    }

    #[test]
    fn entries_record_where_they_were_written() {
        let root =
            parse("# c\n[tenants.lab]\n  tsg_id = \"1\"\n[tenants.prod]\nx.y = 5\n").unwrap();
        let at = |e: &Entry| (e.line, e.column);
        let tenants = root.get("tenants").unwrap();
        assert_eq!(at(tenants), (2, 1));
        let Value::Table(t) = &tenants.value else {
            panic!()
        };
        assert_eq!(at(t.get("lab").unwrap()), (2, 1));
        assert_eq!(at(t.get("prod").unwrap()), (4, 1));
        assert_eq!(at(table(t, "lab").get("tsg_id").unwrap()), (3, 12));
        let x = table(t, "prod").get("x").unwrap();
        assert_eq!(at(x), (5, 1));
        assert_eq!(at(table(table(t, "prod"), "x").get("y").unwrap()), (5, 7));
    }

    #[test]
    fn malformed_input_is_rejected_with_a_position() {
        let cases: &[(&str, usize, usize, &str)] = &[
            ("API_TOKEN=FAKESECRET\n", 1, 11, "expected a value"),
            ("a = \n", 1, 5, "expected a value"),
            ("a =\n", 1, 4, "expected a value"),
            ("a\n", 1, 2, "expected `=`"),
            ("a b = 1\n", 1, 3, "expected `=`"),
            ("= 1\n", 1, 1, "expected a key"),
            ("a. = 1\n", 1, 4, "expected a key"),
            (".a = 1\n", 1, 1, "expected a key"),
            ("é = 1\n", 1, 1, "expected a key"),
            ("ok = 1\n\n  a = 1 2\n", 3, 9, "end of the line"),
            ("a = \"x\" y\n", 1, 9, "end of the line"),
            ("[t] x\n", 1, 5, "end of the line"),
            ("[t\n", 1, 3, "expected `]`"),
            ("[t.]\n", 1, 4, "expected a key"),
            ("[]\n", 1, 2, "expected a key"),
            ("[[t]]\n", 1, 1, "arrays of tables"),
            ("a = [1, 2]\n", 1, 5, "arrays are not supported"),
            ("a = { b = 1 }\n", 1, 5, "inline tables"),
            ("a = \"\"\"x\"\"\"\n", 1, 5, "multi-line strings"),
            ("a = '''x'''\n", 1, 5, "multi-line strings"),
            ("a = \"x\n", 1, 5, "unterminated string"),
            ("a = 'x\n", 1, 5, "unterminated string"),
            ("a = \"x\\\n", 1, 7, "unterminated string"),
            ("a = \"\\q\"\n", 1, 6, "unsupported escape"),
            ("a = \"\\e\"\n", 1, 6, "unsupported escape"),
            ("a = \"\\x41\"\n", 1, 6, "unsupported escape"),
            ("a = \"\\u12\"\n", 1, 6, "hex digits"),
            ("a = \"\\U0000004\"\n", 1, 6, "hex digits"),
            ("a = \"\\ud800\"\n", 1, 6, "Unicode scalar"),
            ("a = \"\\U00110000\"\n", 1, 6, "Unicode scalar"),
            ("a = 1.5\n", 1, 5, "unsupported number"),
            ("a = 1e3\n", 1, 5, "unsupported number"),
            ("a = 0x1F\n", 1, 5, "unsupported number"),
            ("a = 2026-12-04\n", 1, 5, "unsupported number"),
            ("a = +\n", 1, 5, "unsupported number"),
            ("a = -x\n", 1, 5, "unsupported number"),
            ("a = 007\n", 1, 5, "leading zeros"),
            ("a = 1__0\n", 1, 6, "between two digits"),
            ("a = 1_\n", 1, 6, "between two digits"),
            ("a = -_1\n", 1, 6, "between two digits"),
            ("a = 9223372036854775808\n", 1, 5, "64 bits"),
            ("a = truthy\n", 1, 5, "expected a value"),
            ("a = True\n", 1, 5, "expected a value"),
            ("a = inf\n", 1, 5, "expected a value"),
            ("a = bare\n", 1, 5, "expected a value"),
            ("a = 1\na = 2\n", 2, 1, "already defined"),
            ("a = 1\n\"a\" = 2\n", 2, 1, "already defined"),
            ("[t]\n[t]\n", 2, 1, "table is already defined"),
            ("[t.u]\n[t]\n[t]\n", 3, 1, "table is already defined"),
            ("a = 1\n[a]\n", 2, 1, "defined as a value"),
            ("a = 1\n[a.b]\n", 2, 1, "defined as a value"),
            ("a = 1\na.b = 2\n", 2, 1, "defined as a value"),
            ("a.b = 1\n[a]\n", 2, 1, "table is already defined"),
            ("a.b.c = 1\n[a.b]\n", 2, 1, "table is already defined"),
            ("a.b = 1\n[a.b.c]\n", 2, 1, "defined as a value"),
            ("\u{feff}\u{feff}a = 1\n", 1, 1, "expected a key"),
            ("\u{feff}a = \n", 1, 5, "expected a value"),
            ("a = 1\n\u{feff}b = 2\n", 2, 1, "expected a key"),
            ("[a.b]\n[a]\nb.c = 1\n", 3, 1, "defined by a `[header]`"),
            ("a = \"x\u{1}\"\n", 1, 7, "control character"),
            ("# c\u{7f}\n", 1, 4, "control character"),
            ("a = 1\rb = 2\n", 1, 6, "control character"),
        ];
        for (src, line, column, needle) in cases {
            let (l, c, msg) = err(src);
            assert!(msg.contains(needle), "{src:?}: {msg}");
            assert_eq!((l, c), (*line, *column), "{src:?}: {msg}");
        }
    }

    #[test]
    fn a_header_can_add_a_sub_table_under_a_dotted_key_table() {
        let root = parse(concat!(
            "[fruit]\n",
            "apple.color = \"red\"\n",
            "apple.taste.sweet = true\n",
            "[fruit.apple.texture]\n",
            "smooth = true\n",
        ))
        .unwrap();
        let apple = table(table(&root, "fruit"), "apple");
        assert_eq!(string(apple, "color"), "red");
        assert_eq!(
            table(apple, "texture").get("smooth").unwrap().value,
            Value::Bool(true)
        );

        let root = parse("tenants.lab.tsg_id = \"1\"\n[tenants.dev]\ntsg_id = \"2\"\n").unwrap();
        let tenants = table(&root, "tenants");
        assert_eq!(string(table(tenants, "lab"), "tsg_id"), "1");
        assert_eq!(string(table(tenants, "dev"), "tsg_id"), "2");
    }

    #[test]
    fn one_leading_byte_order_mark_is_skipped() {
        let root = parse("\u{feff}[tenants.lab]\ntsg_id = \"1\"\n").unwrap();
        assert_eq!(string(table(table(&root, "tenants"), "lab"), "tsg_id"), "1");
        assert_eq!(parse("\u{feff}").unwrap(), Table::default());
    }

    #[test]
    fn key_paths_are_limited_to_max_key_parts() {
        let dotted = |n: usize| vec!["a"; n].join(".");
        assert!(parse(&format!("[{}]\n", dotted(MAX_KEY_PARTS))).is_ok());
        assert!(parse(&format!("{} = 1\n", dotted(MAX_KEY_PARTS))).is_ok());
        let column = 2 * MAX_KEY_PARTS + 1;
        assert_eq!(
            err(&format!("x = 1\n[{}]\n", dotted(MAX_KEY_PARTS + 1))),
            (2, column + 1, "too many dotted parts in a name")
        );
        assert_eq!(
            err(&format!("{} = 1\n", dotted(MAX_KEY_PARTS + 1))).1,
            column
        );
        let (line, _, msg) = err(&format!("[{}]\n", dotted(100_000)));
        assert_eq!(line, 1);
        assert!(msg.contains("too many dotted parts"), "{msg}");
    }

    #[test]
    fn errors_never_quote_the_file() {
        for src in [
            "API_TOKEN=FAKESECRETVALUE123\n",
            "FAKESECRETVALUE123\n",
            "a = \"FAKESECRETVALUE123\n",
            "FAKESECRETVALUE123 = 1\nFAKESECRETVALUE123 = 2\n",
        ] {
            let text = parse(src).unwrap_err().to_string();
            assert!(!text.contains("FAKESECRET"), "{text}");
            assert!(text.contains(" at line "), "{text}");
        }
    }
}
