//! In-tree XML for the Panorama configs `convert` reads. It accepts what
//! PAN-OS writes: an XML declaration, elements, attributes, text, the five
//! predefined entities, numeric character references, CDATA sections,
//! comments, and processing instructions (skipped). A DOCTYPE, and with it
//! every entity declaration, is refused, so no input can define entities.
//! Nesting is limited to `MAX_DEPTH`. Errors carry a fixed message, a line,
//! and a column (in characters), and never quote the input.

use crate::json::ParseError;

/// Elements nested deeper than this are rejected, so hostile input cannot
/// overflow the stack of a consumer that walks the tree.
pub const MAX_DEPTH: usize = 128;

/// An element with more attributes than this is refused; PAN-OS writes a
/// handful, and the duplicate check stays cheap.
pub const MAX_ATTRIBUTES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Element {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<Element>,
    /// Every piece of character data directly inside the element, CDATA
    /// included, joined in document order.
    pub text: String,
}

impl Element {
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// The first child called `name`.
    pub fn child(&self, name: &str) -> Option<&Element> {
        self.children.iter().find(|c| c.name == name)
    }

    /// The element at the path of child names, each step taking the first
    /// child of that name.
    pub fn at(&self, path: &[&str]) -> Option<&Element> {
        path.iter().try_fold(self, |e, step| e.child(step))
    }

    /// The `entry` children of the element at `path`.
    pub fn entries(&self, path: &[&str]) -> Vec<&Element> {
        match self.at(path) {
            Some(e) => e.children.iter().filter(|c| c.name == "entry").collect(),
            None => Vec::new(),
        }
    }

    /// The text of the `member` children, in document order.
    pub fn members(&self) -> Vec<&str> {
        let members = self.children.iter().filter(|c| c.name == "member");
        members.map(|m| m.text.as_str()).collect()
    }
}

/// Parses a document from bytes, which must be UTF-8. A byte order mark at
/// the start is skipped.
pub fn parse_bytes(input: &[u8]) -> Result<Element, ParseError> {
    let input = input.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(input);
    match std::str::from_utf8(input) {
        Ok(text) => parse(text),
        Err(e) => {
            let before = String::from_utf8_lossy(&input[..e.valid_up_to()]);
            let mut p = Parser::new(&before);
            p.pos = p.chars.len();
            Err(p.error("the file is not valid UTF-8"))
        }
    }
}

pub fn parse(input: &str) -> Result<Element, ParseError> {
    let text = input.strip_prefix('\u{feff}').unwrap_or(input);
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut p = Parser::new(&normalized);
    p.document()
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
}

impl Parser {
    fn new(text: &str) -> Self {
        Parser {
            chars: text.chars().collect(),
            pos: 0,
        }
    }

    fn error(&self, msg: &str) -> ParseError {
        let (mut line, mut column) = (1, 1);
        for c in &self.chars[..self.pos.min(self.chars.len())] {
            if *c == '\n' {
                line += 1;
                column = 1;
            } else {
                column += 1;
            }
        }
        ParseError {
            msg: msg.to_string(),
            line,
            column,
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn starts_with(&self, s: &str) -> bool {
        (self.pos..)
            .zip(s.chars())
            .all(|(at, c)| self.chars.get(at) == Some(&c))
    }

    fn eat(&mut self, s: &str) -> bool {
        if self.starts_with(s) {
            self.pos += s.chars().count();
            true
        } else {
            false
        }
    }

    fn skip_space(&mut self) {
        while self.peek().is_some_and(is_space) {
            self.pos += 1;
        }
    }

    fn document(&mut self) -> Result<Element, ParseError> {
        if self.starts_with("<?xml") && self.chars.get(5).is_some_and(|c| is_space(*c)) {
            self.declaration()?;
        }
        self.misc()?;
        if self.peek() != Some('<') {
            return Err(self.error(match self.peek() {
                None => "the document has no root element",
                Some(_) => "text outside the root element",
            }));
        }
        let root = self.element(1)?;
        self.misc()?;
        if self.peek().is_some() {
            return Err(self.error(match self.peek() {
                Some('<') => "a second root element",
                _ => "text outside the root element",
            }));
        }
        Ok(root)
    }

    /// The XML declaration. Only UTF-8 (or no encoding) is accepted, because
    /// the bytes were read as UTF-8.
    fn declaration(&mut self) -> Result<(), ParseError> {
        let start = self.pos;
        self.pos += 5;
        let end = self.find("?>").ok_or_else(|| {
            self.pos = start;
            self.error("an unterminated XML declaration")
        })?;
        let body: String = self.chars[self.pos..end].iter().collect();
        self.pos = end + 2;
        if let Some(at) = body.find("encoding") {
            let rest = body[at + "encoding".len()..].trim_start();
            let value = rest.strip_prefix('=').map(str::trim_start).and_then(|v| {
                let quote = v.chars().next()?;
                let inner = v.get(1..)?;
                inner.find(quote).map(|e| &inner[..e])
            });
            match value {
                Some(enc) if enc.eq_ignore_ascii_case("utf-8") => {}
                _ => {
                    self.pos = start;
                    return Err(self.error("an encoding other than UTF-8 is not supported"));
                }
            }
        }
        Ok(())
    }

    /// The position where `s` starts next, from the current position.
    fn find(&self, s: &str) -> Option<usize> {
        let needle: Vec<char> = s.chars().collect();
        (self.pos..self.chars.len()).find(|&at| self.chars[at..].starts_with(&needle))
    }

    /// Whitespace, comments, and processing instructions between top-level
    /// constructs.
    fn misc(&mut self) -> Result<(), ParseError> {
        loop {
            self.skip_space();
            if self.starts_with("<!--") {
                self.comment()?;
            } else if self.starts_with("<?") {
                self.instruction()?;
            } else if self.starts_with("<!") {
                return Err(self.declaration_error());
            } else {
                return Ok(());
            }
        }
    }

    fn declaration_error(&self) -> ParseError {
        match self.starts_with("<!DOCTYPE") {
            true => self.error("a DOCTYPE is not supported"),
            false => self.error("a markup declaration is not supported"),
        }
    }

    /// Checks every character from the current position up to `end` against
    /// the XML `Char` production, and points at the first one it refuses.
    fn check_chars_to(&mut self, end: usize) -> Result<(), ParseError> {
        for at in self.pos..end {
            if let Err(m) = check_char(self.chars[at]) {
                self.pos = at;
                return Err(self.error(m));
            }
        }
        Ok(())
    }

    fn comment(&mut self) -> Result<(), ParseError> {
        let start = self.pos;
        self.pos += 4;
        let Some(end) = self.find("--") else {
            self.pos = start;
            return Err(self.error("an unterminated comment"));
        };
        self.check_chars_to(end)?;
        if self.chars.get(end + 2) != Some(&'>') {
            self.pos = end;
            return Err(self.error("`--` inside a comment"));
        }
        self.pos = end + 3;
        Ok(())
    }

    fn instruction(&mut self) -> Result<(), ParseError> {
        let start = self.pos;
        self.pos += 2;
        let name = self.name()?;
        if name.eq_ignore_ascii_case("xml") {
            self.pos = start;
            return Err(self.error("an XML declaration that is not at the start"));
        }
        let Some(end) = self.find("?>") else {
            self.pos = start;
            return Err(self.error("an unterminated processing instruction"));
        };
        self.check_chars_to(end)?;
        self.pos = end + 2;
        Ok(())
    }

    fn name(&mut self) -> Result<String, ParseError> {
        let start = self.pos;
        match self.peek() {
            Some(c) if is_name_start(c) => self.pos += 1,
            _ => return Err(self.error("a name was expected")),
        }
        while self.peek().is_some_and(is_name_char) {
            self.pos += 1;
        }
        Ok(self.chars[start..self.pos].iter().collect())
    }

    fn element(&mut self, depth: usize) -> Result<Element, ParseError> {
        if depth > MAX_DEPTH {
            return Err(self.error("elements are nested too deeply"));
        }
        self.pos += 1;
        let mut e = Element {
            name: self.name()?,
            ..Element::default()
        };
        loop {
            let had_space = self.peek().is_some_and(is_space);
            self.skip_space();
            if self.eat("/>") {
                return Ok(e);
            }
            if self.eat(">") {
                break;
            }
            if self.peek().is_none() {
                return Err(self.error("an unterminated start tag"));
            }
            if !had_space {
                return Err(self.error("a space was expected before an attribute"));
            }
            let at = self.pos;
            let name = self.name()?;
            self.skip_space();
            if !self.eat("=") {
                return Err(self.error("`=` was expected after an attribute name"));
            }
            self.skip_space();
            let value = self.attr_value()?;
            if e.attrs.len() == MAX_ATTRIBUTES {
                self.pos = at;
                return Err(self.error("an element has too many attributes"));
            }
            if e.attrs.iter().any(|(k, _)| *k == name) {
                self.pos = at;
                return Err(self.error("a duplicate attribute"));
            }
            e.attrs.push((name, value));
        }
        loop {
            match self.peek() {
                None => return Err(self.error("an element is not closed")),
                Some('<') => {
                    if self.starts_with("</") {
                        let at = self.pos;
                        self.pos += 2;
                        let name = self.name()?;
                        self.skip_space();
                        if !self.eat(">") {
                            return Err(self.error("`>` was expected to close an end tag"));
                        }
                        if name != e.name {
                            self.pos = at;
                            return Err(self.error("an end tag does not match its start tag"));
                        }
                        return Ok(e);
                    } else if self.starts_with("<!--") {
                        self.comment()?;
                    } else if self.eat("<![CDATA[") {
                        let Some(end) = self.find("]]>") else {
                            return Err(self.error("an unterminated CDATA section"));
                        };
                        self.check_chars_to(end)?;
                        e.text.extend(&self.chars[self.pos..end]);
                        self.pos = end + 3;
                    } else if self.starts_with("<?") {
                        self.instruction()?;
                    } else if self.starts_with("<!") {
                        return Err(self.declaration_error());
                    } else {
                        let child = self.element(depth + 1)?;
                        e.children.push(child);
                    }
                }
                Some('&') => {
                    let c = self.reference()?;
                    e.text.push(c);
                }
                Some(c) => {
                    if c == '>' && self.pos >= 2 && self.chars[self.pos - 2..self.pos] == [']', ']']
                    {
                        return Err(self.error("`]]>` in text"));
                    }
                    check_char(c).map_err(|m| self.error(m))?;
                    e.text.push(c);
                    self.pos += 1;
                }
            }
        }
    }

    fn attr_value(&mut self) -> Result<String, ParseError> {
        let quote = match self.peek() {
            Some(q @ ('"' | '\'')) => q,
            _ => return Err(self.error("a quoted attribute value was expected")),
        };
        self.pos += 1;
        let mut value = String::new();
        loop {
            match self.peek() {
                None => return Err(self.error("an unterminated attribute value")),
                Some(c) if c == quote => {
                    self.pos += 1;
                    return Ok(value);
                }
                Some('<') => return Err(self.error("`<` in an attribute value")),
                Some('&') => value.push(self.reference()?),
                Some(c) => {
                    check_char(c).map_err(|m| self.error(m))?;
                    // An attribute value is normalized: whitespace becomes a space.
                    value.push(if is_space(c) { ' ' } else { c });
                    self.pos += 1;
                }
            }
        }
    }

    /// A predefined entity or a character reference, at `&`.
    fn reference(&mut self) -> Result<char, ParseError> {
        let start = self.pos;
        self.pos += 1;
        // A reference is a name or `#` and digits up to `;`; its length is
        // not limited, so `&#x0000000041;` is read.
        let mut end = self.pos;
        while self
            .chars
            .get(end)
            .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '#' | '+' | '-'))
        {
            end += 1;
        }
        if self.chars.get(end) != Some(&';') {
            self.pos = start;
            return Err(self.error("`&` that starts no entity or character reference"));
        }
        let body: String = self.chars[self.pos..end].iter().collect();
        let c = match body.as_str() {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "apos" => Some('\''),
            "quot" => Some('"'),
            _ => {
                let digits = |text: &str, ok: fn(&u8) -> bool| -> Option<String> {
                    let all = !text.is_empty() && text.bytes().all(|b| ok(&b));
                    all.then(|| text.to_string())
                };
                let code = if body.starts_with("#X") {
                    self.pos = start;
                    return Err(self.error(
                        "a character reference with an upper-case `X`, which XML does not \
                         allow (write `&#x`)",
                    ));
                } else if let Some(hex) = body.strip_prefix("#x") {
                    digits(hex, u8::is_ascii_hexdigit)
                        .and_then(|h| u32::from_str_radix(&h, 16).ok())
                } else if let Some(dec) = body.strip_prefix('#') {
                    digits(dec, u8::is_ascii_digit).and_then(|d| d.parse::<u32>().ok())
                } else {
                    self.pos = start;
                    return Err(self.error("an unknown entity"));
                };
                match code.and_then(char::from_u32) {
                    Some(c) if check_char(c).is_ok() => Some(c),
                    _ => None,
                }
            }
        };
        match c {
            Some(c) => {
                self.pos = end + 1;
                Ok(c)
            }
            None => {
                self.pos = start;
                Err(self.error("a character reference to a character XML does not allow"))
            }
        }
    }
}

fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

/// The XML 1.0 `NameStartChar` production.
fn is_name_start(c: char) -> bool {
    matches!(c,
        ':' | 'A'..='Z' | '_' | 'a'..='z'
        | '\u{c0}'..='\u{d6}' | '\u{d8}'..='\u{f6}' | '\u{f8}'..='\u{2ff}'
        | '\u{370}'..='\u{37d}' | '\u{37f}'..='\u{1fff}' | '\u{200c}'..='\u{200d}'
        | '\u{2070}'..='\u{218f}' | '\u{2c00}'..='\u{2fef}' | '\u{3001}'..='\u{d7ff}'
        | '\u{f900}'..='\u{fdcf}' | '\u{fdf0}'..='\u{fffd}' | '\u{10000}'..='\u{effff}')
}

/// The XML 1.0 `NameChar` production.
fn is_name_char(c: char) -> bool {
    is_name_start(c)
        || matches!(c,
            '-' | '.' | '0'..='9' | '\u{b7}' | '\u{300}'..='\u{36f}' | '\u{203f}'..='\u{2040}')
}

/// The XML 1.0 `Char` production.
fn check_char(c: char) -> Result<(), &'static str> {
    let ok = matches!(c, '\t' | '\n' | '\r')
        || ('\u{20}'..='\u{d7ff}').contains(&c)
        || ('\u{e000}'..='\u{fffd}').contains(&c)
        || c >= '\u{10000}';
    match ok {
        true => Ok(()),
        false => Err("a character XML does not allow"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(input: &str) -> ParseError {
        parse(input).expect_err("the input must be refused")
    }

    #[test]
    fn a_panorama_shaped_document_parses() {
        let doc =
            "<?xml version=\"1.0\"?>\n<config version=\"11.2.0\" urldb='paloaltonetworks'>\n  \
                   <shared>\n    <address>\n      <entry name=\"h1\" uuid=\"u\">\n        \
                   <ip-netmask>10.0.0.1</ip-netmask>\n        <tag>\n          \
                   <member>a</member>\n          <member>b</member>\n        </tag>\n      \
                   </entry>\n    </address>\n    <empty/>\n  </shared>\n</config>\n";
        let root = parse(doc).unwrap();
        assert_eq!(root.name, "config");
        assert_eq!(root.attr("version"), Some("11.2.0"));
        assert_eq!(root.attr("urldb"), Some("paloaltonetworks"));
        let entries = root.entries(&["shared", "address"]);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].attr("name"), Some("h1"));
        assert_eq!(entries[0].child("ip-netmask").unwrap().text, "10.0.0.1");
        assert_eq!(entries[0].child("tag").unwrap().members(), ["a", "b"]);
        let empty = root.at(&["shared", "empty"]).unwrap();
        assert!(empty.children.is_empty() && empty.text.is_empty());
    }

    #[test]
    fn entities_character_references_and_cdata_are_decoded() {
        let root = parse(
            "<a x=\"&lt;&amp;&quot;&#65;&#x42;\">&lt;b&gt; &apos;&#233;&#x1F600;<![CDATA[<raw & text>]]></a>",
        )
        .unwrap();
        assert_eq!(root.attr("x"), Some("<&\"AB"));
        assert_eq!(root.text, "<b> '\u{e9}\u{1F600}<raw & text>");
    }

    #[test]
    fn comments_and_instructions_are_skipped() {
        let root = parse("<!-- c --><?pi x?><a><!-- in -->t<?p?>u</a><!-- after -->").unwrap();
        assert_eq!(root.text, "tu");
        assert!(root.children.is_empty());
    }

    #[test]
    fn line_ends_are_normalized_and_a_bom_is_skipped() {
        let root = parse_bytes(b"\xEF\xBB\xBF<a>x\r\ny\rz</a>").unwrap();
        assert_eq!(root.text, "x\ny\nz");
        assert_eq!(
            parse_bytes(b"<a b='1\t2'/>").unwrap().attr("b"),
            Some("1 2")
        );
    }

    #[test]
    fn a_doctype_and_entity_declarations_are_refused() {
        let e = err("<?xml version=\"1.0\"?>\n<!DOCTYPE a [<!ENTITY x \"boom\">]><a>&x;</a>");
        assert_eq!(e.msg, "a DOCTYPE is not supported");
        assert_eq!((e.line, e.column), (2, 1));
        assert_eq!(
            err("<a><!ENTITY x \"y\"></a>").msg,
            "a markup declaration is not supported"
        );
        assert_eq!(err("<a>&x;</a>").msg, "an unknown entity");
    }

    #[test]
    fn errors_give_a_position_and_never_quote_the_input() {
        let secret = "s3cr3t-value";
        let cases = [
            format!("<a>{secret}</b>"),
            format!("<a {secret}>"),
            format!("<a x=\"{secret}"),
            format!("<a>{secret}"),
            format!("<a>&{secret};</a>"),
            format!("<a/>{secret}"),
            format!("<a x='1' x='{secret}'/>"),
            format!("<a><!-- {secret} -- --></a>"),
        ];
        for case in &cases {
            let e = err(case);
            assert!(!e.to_string().contains(secret), "{e}");
            assert!(e.line >= 1 && e.column >= 1);
        }
        let e = err("<a>\n  <b>\n  </c>\n</a>");
        assert_eq!(e.msg, "an end tag does not match its start tag");
        assert_eq!((e.line, e.column), (3, 3));
    }

    #[test]
    fn malformed_documents_are_refused_with_a_specific_message() {
        let cases = [
            ("", "the document has no root element"),
            ("text", "text outside the root element"),
            ("<a/><b/>", "a second root element"),
            ("<a>", "an element is not closed"),
            ("<a x=1/>", "a quoted attribute value was expected"),
            ("<a x='<'/>", "`<` in an attribute value"),
            (
                "<a x='1'y='2'/>",
                "a space was expected before an attribute",
            ),
            ("<a>x]]>y</a>", "`]]>` in text"),
            (
                "<a>&#0;</a>",
                "a character reference to a character XML does not allow",
            ),
            (
                "<a>&#xD800;</a>",
                "a character reference to a character XML does not allow",
            ),
            ("<a>\u{1}</a>", "a character XML does not allow"),
            (
                "<a><?xml version='1.0'?></a>",
                "an XML declaration that is not at the start",
            ),
            ("<a><![CDATA[x</a>", "an unterminated CDATA section"),
            (
                "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a/>",
                "an encoding other than UTF-8 is not supported",
            ),
            ("<1a/>", "a name was expected"),
        ];
        for (input, msg) in cases {
            assert_eq!(err(input).msg, msg, "{input:?}");
        }
        let e = parse_bytes(b"<a>\xff</a>").unwrap_err();
        assert_eq!(
            (e.msg.as_str(), e.line, e.column),
            ("the file is not valid UTF-8", 1, 4)
        );
    }

    #[test]
    fn character_references_follow_the_xml_grammar() {
        let bad = "a character reference to a character XML does not allow";
        for input in [
            "<a>&#x+41;</a>",
            "<a>&#+65;</a>",
            "<a>&#x 41;</a>",
            "<a>&#x;</a>",
            "<a>&#;</a>",
        ] {
            assert!(parse(input).is_err(), "{input}");
        }
        assert_eq!(err("<a>&#x+41;</a>").msg, bad);
        assert_eq!(err("<a>&#xG1;</a>").msg, bad);
        assert_eq!(
            err("<a>&#X41;</a>").msg,
            "a character reference with an upper-case `X`, which XML does not allow (write `&#x`)"
        );
        let long = parse("<a>&#x0000000000000041;&#0000000000000066;</a>").unwrap();
        assert_eq!(long.text, "AB");
    }

    /// A name starts with a character of the XML 1.0 `NameStartChar` ranges
    /// and goes on with `NameChar`, so no bidi control can be in one.
    #[test]
    fn names_use_the_xml_name_characters() {
        assert!(parse("<\u{e9}l\u{e8}ve\u{b7}x/>").is_ok());
        assert!(parse("<a\u{300}/>").is_ok());
        for input in [
            "<x\u{202e}y/>",
            "<\u{202e}x/>",
            "<a b\u{2066}='1'/>",
            "<\u{d7}/>",
            "<a\u{2000}/>",
        ] {
            assert!(parse(input).is_err(), "{input:?}");
        }
    }

    #[test]
    fn attributes_per_element_are_limited() {
        let attrs = |n: usize| -> String { (0..n).map(|i| format!(" a{i}='x'")).collect() };
        assert!(parse(&format!("<a{}/>", attrs(MAX_ATTRIBUTES))).is_ok());
        let e = err(&format!("<a{}/>", attrs(MAX_ATTRIBUTES + 1)));
        assert_eq!(e.msg, "an element has too many attributes");
    }

    /// GAP X1. A character reference is digits only: `&#+65;` and
    /// `&#x+41;` are no references (XML 1.0 `CharRef`). The decimal branch
    /// checks its digits (a mutant that drops the check survives today),
    /// and the hex branch does not: `u32::from_str_radix` accepts a leading
    /// `+`, so `&#x+41;` parses as `A`.
    /// FAILS against the current code on the `&#x+41;` case (a bug); the
    /// fix is a `hex.bytes().all(|b| b.is_ascii_hexdigit())` filter.
    #[test]
    fn a_character_reference_with_a_sign_is_refused() {
        for input in [
            "<a>&#+65;</a>",
            "<a>&#x+41;</a>",
            "<a>&#-1;</a>",
            "<a x='&#x+41;'/>",
        ] {
            assert_eq!(
                err(input).msg,
                "a character reference to a character XML does not allow",
                "{input}"
            );
        }
    }

    #[test]
    fn nesting_is_limited() {
        let ok = format!("{}{}", "<a>".repeat(MAX_DEPTH), "</a>".repeat(MAX_DEPTH));
        assert!(parse(&ok).is_ok());
        let deep = format!(
            "{}{}",
            "<a>".repeat(MAX_DEPTH + 1),
            "</a>".repeat(MAX_DEPTH + 1)
        );
        assert_eq!(err(&deep).msg, "elements are nested too deeply");
    }

    #[test]
    fn an_utf8_encoding_declaration_is_accepted() {
        assert!(parse("<?xml version='1.0' encoding='utf-8' standalone='yes'?><a/>").is_ok());
    }

    #[test]
    fn audit_a_cdata_section_with_a_character_xml_does_not_allow_is_refused() {
        // XML 1.0 CDSect: CData ::= (Char* - (Char* ']]>' Char*)), so U+0001 is
        // not well-formed there, as it is not in text.
        assert!(parse("<a>x\u{1}y</a>").is_err(), "control: text is refused");
        let e = parse("<a><![CDATA[x\u{1}y]]></a>");
        assert!(e.is_err(), "a CDATA section took U+0001: {e:?}");
    }

    #[test]
    fn audit_a_comment_with_a_character_xml_does_not_allow_is_refused() {
        // Comment ::= '<!--' ((Char - '-') | ('-' (Char - '-')))* '-->'
        let e = parse("<a><!-- x\u{1}y --></a>");
        assert!(e.is_err(), "a comment took U+0001: {e:?}");
    }

    #[test]
    fn a_processing_instruction_or_cdata_with_a_noncharacter_is_refused() {
        assert!(parse("<a><?pi x\u{1}y?></a>").is_err());
        assert!(parse("<?pi \u{fffe}?><a/>").is_err());
        assert!(parse("<a><![CDATA[x\u{fffe}]]></a>").is_err());
        assert!(parse("<a><![CDATA[ok é]]><?pi fine?><!-- fine --></a>").is_ok());
    }
}
