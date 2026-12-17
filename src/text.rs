//! Escaping for text that came from a snapshot or a server before it is
//! printed to a terminal.

/// True for control characters (C0, DEL, C1), the line and paragraph
/// separators, the bidirectional format characters, and the invisible format
/// characters: the soft hyphen, the zero-width space, non-joiner, and joiner,
/// the word joiner and the invisible operators (U+2060 to U+2064), the
/// deprecated format characters (U+206A to U+206F), U+FEFF, the interlinear
/// annotation characters (U+FFF9 to U+FFFB), and the tag characters (U+E0000
/// to U+E007F).
pub fn is_unsafe_for_terminal(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{ad}'
                | '\u{061c}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

/// Replaces every character `is_unsafe_for_terminal` matches with `\u{..}`,
/// so the text cannot send escape sequences to the terminal, break a line of
/// output, or reorder it on screen.
pub fn printable(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if is_unsafe_for_terminal(c) {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_is_unchanged() {
        assert_eq!(
            printable("Mobile Users é 日本 \\ \u{a0}"),
            "Mobile Users é 日本 \\ \u{a0}"
        );
    }

    #[test]
    fn control_separator_and_bidi_characters_are_escaped() {
        assert_eq!(
            printable("a\u{1b}[2K\nb\u{7f}\u{9b}\u{2028}\u{2029}\u{202e}\u{2066}\u{200f}\u{061c}"),
            r"a\u{1b}[2K\u{a}b\u{7f}\u{9b}\u{2028}\u{2029}\u{202e}\u{2066}\u{200f}\u{61c}"
        );
    }

    #[test]
    fn every_listed_character_is_unsafe() {
        for c in [
            '\0', '\u{1f}', '\u{7f}', '\u{80}', '\u{9f}', '\u{61c}', '\u{200e}', '\u{200f}',
        ]
        .into_iter()
        .chain('\u{2028}'..='\u{202e}')
        .chain('\u{2066}'..='\u{2069}')
        {
            assert!(is_unsafe_for_terminal(c), "U+{:04X}", c as u32);
            assert!(!printable(&c.to_string()).contains(c));
        }
        for c in [
            ' ',
            '~',
            '\u{a0}',
            '\u{2027}',
            '\u{202f}',
            '\u{2065}',
            '\u{fff8}',
            '\u{e0080}',
        ] {
            assert!(!is_unsafe_for_terminal(c), "U+{:04X}", c as u32);
        }
    }
}

#[cfg(test)]
mod audit_parsers_sec {
    use super::*;

    /// Invisible format characters (Cf) other than the bidi ones pass
    /// through `printable`, so two names that print the same can differ
    /// (`Shared` and `Shared` with a tag character), and the deprecated
    /// format characters U+206A to U+206F change how brackets are shown in
    /// right-to-left text.
    #[test]
    fn audit_every_invisible_format_character_is_escaped() {
        for c in [
            '\u{ad}',
            '\u{200b}',
            '\u{2060}',
            '\u{206a}',
            '\u{206f}',
            '\u{feff}',
            '\u{e0041}',
            '\u{e007f}',
            '\u{fff9}',
        ] {
            assert!(
                is_unsafe_for_terminal(c),
                "U+{:04X} is printed as it is",
                c as u32
            );
        }
    }
}
