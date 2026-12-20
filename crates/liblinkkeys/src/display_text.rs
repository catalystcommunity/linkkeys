//! Cleaning of human-readable names that another party chose, such as an
//! account display name that a consent screen shows, or an application name
//! that `linkkeys device authorize` shows.
//!
//! A display name is not a trust boundary. The protocol never decides
//! anything from it. These functions only stop a name from changing how the
//! text around it looks. They remove control characters, line and paragraph
//! separators, Unicode bidirectional controls (which can reverse the text
//! that follows them), every other invisible format character, and the
//! Hangul fillers. They change each other space character to a plain space,
//! then make each run of spaces one space. Thus a name cannot hide text, join
//! two words so that they look like one, or pad itself with blank space.
//!
//! A known cost: zero width joiners and non-joiners are removed too. An emoji
//! sequence then shows as its parts, and some scripts (for example Persian)
//! show other letter joins. A display name is only a hint, so this is
//! acceptable.

/// The default maximum length of a display name, in Unicode scalar values.
pub const DEFAULT_MAX_DISPLAY_NAME_CHARS: usize = 256;

/// True for a format character: the general category Cf. The ranges are from
/// `DerivedGeneralCategory.txt` of the Unicode Character Database, version
/// 16.0. The full tag block U+E0000..U+E007F is included, also its unassigned
/// code points.
fn is_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'               // soft hyphen
        | '\u{0600}'..='\u{0605}' // Arabic number signs
        | '\u{061C}'             // Arabic letter mark
        | '\u{06DD}'             // Arabic end of ayah
        | '\u{070F}'             // Syriac abbreviation mark
        | '\u{0890}'..='\u{0891}' // Arabic pound and piastre mark above
        | '\u{08E2}'             // Arabic disputed end of ayah
        | '\u{180E}'             // Mongolian vowel separator
        | '\u{200B}'..='\u{200F}' // ZWSP, ZWNJ, ZWJ, LRM, RLM
        | '\u{202A}'..='\u{202E}' // LRE, RLE, PDF, LRO, RLO
        | '\u{2060}'..='\u{2064}' // word joiner, invisible operators
        | '\u{2066}'..='\u{206F}' // LRI, RLI, FSI, PDI, deprecated format
        | '\u{FEFF}'             // zero width no-break space (BOM)
        | '\u{FFF9}'..='\u{FFFB}' // interlinear annotation
        | '\u{110BD}'            // Kaithi number sign
        | '\u{110CD}'            // Kaithi number sign above
        | '\u{13430}'..='\u{1343F}' // Egyptian hieroglyph format controls
        | '\u{1BCA0}'..='\u{1BCA3}' // shorthand format controls
        | '\u{1D173}'..='\u{1D17A}' // musical symbol format controls
        | '\u{E0000}'..='\u{E007F}' // tag characters
    )
}

/// True for a Hangul filler. A filler is a letter (category Lo), but it shows
/// as blank space.
fn is_hangul_filler(c: char) -> bool {
    matches!(c, '\u{115F}' | '\u{1160}' | '\u{3164}' | '\u{FFA0}')
}

/// True for a character that becomes a plain space: the space separators
/// (category Zs, from `DerivedGeneralCategory.txt`, Unicode 16.0) other than
/// U+0020, and the tab.
fn is_other_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\u{00A0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}'
    )
}

/// True for a character that a cleaned display name does not contain:
/// control characters, line and paragraph separators, format characters
/// (Cf), Hangul fillers, and space characters other than U+0020 (they become
/// U+0020).
pub fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{2028}' | '\u{2029}')
        || is_format_char(c)
        || is_hangul_filler(c)
        || is_other_space(c)
}

/// Clean a name: change each other space character to a plain space, remove
/// each other unsafe character (see [`is_unsafe_char`]), make each run of
/// spaces one space, and remove leading and trailing spaces.
pub fn strip_unsafe(name: &str) -> String {
    let mut cleaned = String::with_capacity(name.len());
    for c in name.chars() {
        let c = if is_other_space(c) { ' ' } else { c };
        if is_unsafe_char(c) || (c == ' ' && cleaned.ends_with(' ')) {
            continue;
        }
        cleaned.push(c);
    }
    cleaned.trim().to_string()
}

/// The length of `name` in Unicode scalar values, the unit that the display
/// name limit uses.
pub fn char_len(name: &str) -> usize {
    name.chars().count()
}

/// A name that is safe to show: [`strip_unsafe`], then shortened to at most
/// `max_chars` characters. A shortened name ends in `…`, which is counted.
pub fn for_display(name: &str, max_chars: usize) -> String {
    let cleaned = strip_unsafe(name);
    if char_len(&cleaned) <= max_chars {
        return cleaned;
    }
    if max_chars == 0 {
        return String::new();
    }
    let mut shortened: String = cleaned.chars().take(max_chars - 1).collect();
    shortened.truncate(shortened.trim_end().len());
    shortened.push('…');
    shortened
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_controls_separators_and_bidi() {
        assert_eq!(strip_unsafe("  Home\u{0007}Grafana\n "), "HomeGrafana");
        assert_eq!(strip_unsafe("abc\u{202E}lmth.exe"), "abclmth.exe");
        assert_eq!(
            strip_unsafe("a\u{2066}b\u{2069}c\u{200F}d\u{2028}e"),
            "abcde"
        );
        assert_eq!(strip_unsafe("\u{061C}"), "");
    }

    #[test]
    fn strips_invisible_format_characters() {
        for c in [
            '\u{200B}',
            '\u{200C}',
            '\u{200D}',
            '\u{2060}',
            '\u{FEFF}',
            '\u{00AD}',
            '\u{180E}',
            '\u{2061}',
            '\u{206A}',
            '\u{FFF9}',
            '\u{1D173}',
            '\u{0600}',
        ] {
            assert_eq!(
                strip_unsafe(&format!("ad{c}min")),
                "admin",
                "{:04X}",
                c as u32
            );
            assert!(is_unsafe_char(c), "{:04X}", c as u32);
        }
    }

    #[test]
    fn strips_tag_characters() {
        // A tag sequence hides the text "evil" after "ok".
        let tagged: String = "ok"
            .chars()
            .chain(
                "evil"
                    .chars()
                    .map(|c| char::from_u32(0xE0000 + c as u32).unwrap()),
            )
            .chain(['\u{E007F}', '\u{E0001}', '\u{E0000}'])
            .collect();
        assert_eq!(strip_unsafe(&tagged), "ok");
    }

    #[test]
    fn strips_hangul_fillers() {
        for c in ['\u{115F}', '\u{1160}', '\u{3164}', '\u{FFA0}'] {
            assert_eq!(strip_unsafe(&format!("a{c}{c}b")), "ab", "{:04X}", c as u32);
            assert_eq!(strip_unsafe(&c.to_string()), "", "{:04X}", c as u32);
        }
    }

    #[test]
    fn other_spaces_become_one_plain_space() {
        for c in [
            '\t', '\u{00A0}', '\u{1680}', '\u{2000}', '\u{2005}', '\u{200A}', '\u{202F}',
            '\u{205F}', '\u{3000}',
        ] {
            assert_eq!(
                strip_unsafe(&format!("Notes{c}App")),
                "Notes App",
                "{:04X}",
                c as u32
            );
            assert!(is_unsafe_char(c), "{:04X}", c as u32);
        }
        // Runs of spaces, also of different kinds, become one space; leading
        // and trailing spaces go.
        assert_eq!(
            strip_unsafe("\u{3000} Notes \u{00A0}\u{2003}  App\u{200B} \u{205F}"),
            "Notes App"
        );
        // A removed character between two spaces does not keep two spaces.
        assert_eq!(strip_unsafe("a \u{200B} b"), "a b");
        assert_eq!(strip_unsafe("a \u{0007} b"), "a b");
        assert!(!is_unsafe_char(' '));
    }

    #[test]
    fn for_display_cleans_before_it_shortens() {
        // Padding cannot push the real text out of the shown part.
        let padded = format!("{}Real", "\u{3164}".repeat(300));
        assert_eq!(for_display(&padded, 10), "Real");
        let spaced = format!("A{}B", "\u{2003}".repeat(300));
        assert_eq!(for_display(&spaced, 10), "A B");
        for name in [padded, spaced, "x\u{200D}\u{E0041}y".to_string()] {
            assert!(!for_display(&name, 256).chars().any(is_unsafe_char));
        }
    }

    #[test]
    fn keeps_ordinary_text() {
        let name = "Gráfana – 家 \u{1F600} (prod)";
        assert_eq!(strip_unsafe(name), name);
        assert_eq!(for_display(name, 256), name);
    }

    #[test]
    fn shortens_by_characters_not_bytes() {
        assert_eq!(for_display("ééééé", 5), "ééééé");
        assert_eq!(for_display("éééééé", 5), "éééé…");
        assert_eq!(char_len(&for_display(&"x".repeat(300), 256)), 256);
        assert_eq!(for_display("ab cd", 4), "ab…");
        assert_eq!(for_display("abc", 0), "");
    }
}
