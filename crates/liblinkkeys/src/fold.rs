//! Comparison keys for names and unique values.
//!
//! A username, a `username@domain` name, and the value of a unique claim
//! compare by their folded form, not by their bytes. `Tod`, `tod`, and `TOD`
//! are one name. The value as typed stays as it is: claims sign it, and a
//! display shows it. The folded key is only for comparison and lookup; it is
//! never signed and never sent.
//!
//! The fold is NFKC, then Unicode full case folding, then NFKC again (the
//! shape of `NFKC_Casefold`). The first NFKC makes text that looks the same
//! compare the same (a decomposed `é` and a precomposed `é`, `ﬁ` and `fi`).
//! Case folding is wider than lowercasing: `Straße` and `STRASSE` fold to one
//! key. The last NFKC keeps the result normalized.
//!
//! Every comparison of these values in every backend uses this function. Do
//! not compare with SQL `lower()`: SQLite folds only ASCII there, and
//! PostgreSQL folds by the database collation.

use icu_casemap::CaseMapper;
use icu_normalizer::ComposingNormalizerBorrowed;

/// The comparison key of a name or a text value.
pub fn fold(value: &str) -> String {
    let nfkc = ComposingNormalizerBorrowed::new_nfkc();
    let normalized = nfkc.normalize(value);
    let folded = CaseMapper::new().fold_string(&normalized);
    nfkc.normalize(&folded).into_owned()
}

/// The comparison key of a claim value. UTF-8 text folds with [`fold`];
/// other bytes compare as they are.
pub fn fold_bytes(value: &[u8]) -> Vec<u8> {
    match std::str::from_utf8(value) {
        Ok(text) => fold(text).into_bytes(),
        Err(_) => value.to_vec(),
    }
}

/// Whether two names or text values are the same after the fold.
pub fn same(a: &str, b: &str) -> bool {
    a == b || fold(a) == fold(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_does_not_matter() {
        assert_eq!(fold("Tod"), "tod");
        assert_eq!(fold("TOD"), fold("tod"));
        assert!(same("Tod@todandlorna.com", "tod@TodAndLorna.com"));
        assert!(!same("tod", "todd"));
    }

    #[test]
    fn case_folding_is_wider_than_lowercase() {
        assert_eq!(fold("Straße"), fold("STRASSE"));
        assert_eq!(fold("ΣΊΣΥΦΟΣ"), fold("σίσυφος"));
    }

    #[test]
    fn compatibility_forms_compare_the_same() {
        // Decomposed and precomposed e-acute.
        assert_eq!(fold("Jose\u{301}"), fold("JOS\u{c9}"));
        // The fi ligature and full-width letters.
        assert_eq!(fold("\u{fb01}nn"), "finn");
        assert_eq!(fold("\u{ff34}\u{ff4f}\u{ff44}"), "tod");
    }

    #[test]
    fn the_fold_is_stable() {
        for value in ["Tod", "Straße", "Jose\u{301}", "\u{fb01}", "İstanbul", "ǅ"] {
            let once = fold(value);
            assert_eq!(fold(&once), once, "{value}");
        }
    }

    #[test]
    fn bytes_fold_only_when_they_are_text() {
        assert_eq!(fold_bytes(b"Alice@Example.COM"), b"alice@example.com");
        let binary = [0xff, 0x41, 0x00];
        assert_eq!(fold_bytes(&binary), binary);
    }
}
