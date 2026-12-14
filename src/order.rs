// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The name order of classic HFS catalog keys (the Mac OS `RelString` order
//! with case ignored and diacritical marks significant).
//!
//! A catalog key sorts by parent folder id, then by name. Names are Mac OS
//! script bytes (Mac OS Roman unless the volume says otherwise) compared one
//! byte at a time through a 256-entry weight table; the first differing
//! weight decides, and a name that is a prefix of another sorts first.
//! Bytes with the same weight are the same letter in two cases (`a` and
//! `A`, `\x8A` and `\x80`) and compare equal, so they cannot both be names in
//! one folder.
//!
//! # Where the table comes from
//!
//! Nothing here is copied from the Linux kernel (GPL-2.0-only), hfsprogs or
//! Apple's published sources. The table was **measured**, not read:
//!
//! 1. A fresh classic HFS volume was made with `mkfs.hfs`, and its catalog
//!    leaf node was rewritten to hold two folder records `(2, X)` and
//!    `(2, Y)`. `fsck.hfs -fn` (hfsprogs 540.1, the outside checker the
//!    design uses) reports `Keys out of order` when the keys of two adjacent
//!    records are not strictly increasing, and nothing about order otherwise.
//! 2. All 255 one-byte names `X` were sorted with that check as the
//!    comparison (1,359 runs). Names that compare equal in both directions
//!    got one weight. Byte 0 was probed against 0x01, 0x20 and 0x41.
//! 3. The model "compare weight by weight, shorter prefix first" was checked
//!    against 1,754 more pairs: 1,500 random names of one to four bytes (half
//!    of them sharing a prefix), every adjacent pair of weights and every
//!    equal pair. There was not one disagreement.
//!
//! What the measurement shows, so that the table can be reviewed by eye:
//!
//! - Controls `0x00` to `0x1F` sort in byte order, below everything else.
//! - The space (`0x20`) and the no-break space (`0xCA`) are equal.
//! - The typographic quotes sort beside the straight ones: `“ ”` (`0xD2`,
//!   `0xD3`) and `« »` (`0xC7`, `0xC8`) between `"` and `#`; `‘ ’` (`0xD4`,
//!   `0xD5`) between `'` and `(`.
//! - ASCII letters are case-insensitive. Accented letters are
//!   **diacritic-sensitive**: each sorts after its base letter and before
//!   the next plain one. For `a` the measured order is `a` < `à` < `ä` <
//!   `ã` < `å` < `æ` < `` ` `` < `á` < `â` < `ª` < `b` (the grave accent
//!   `0x60` sits in the middle of the a variants).
//! - An accented lower-case letter folds with its upper-case form when the
//!   table has one beside it: `Ä ä`, `Å å`, `Ç ç`, `É é`, `Ñ ñ`, `Ö ö`,
//!   `Ü ü`, `À à`, `Ã ã`, `Õ õ`, `Æ æ`, `Ø ø`, `Œ œ` are equal pairs.
//! - `ß` (`0xA7`) sorts between `S` and `T`.
//! - Every byte in `0xE0..=0xFF` has a weight of its own above all the
//!   others, in byte order. That includes the upper-case accented letters
//!   `Â Ê Á Ë È Í Î Ï Ì Ó Ô Ú Û Ù`, which therefore do **not** fold with
//!   `â ê á ë è í î ï ì ó ô ú û ù` and sort after `z` and every symbol.
//!   This is what the checker measured; it is the part of the table most
//!   worth confirming against a volume written by a Mac.
//!
//! # Equal weights, different bytes
//!
//! [`compare_names`] returns [`Ordering::Equal`] for `"a"` and `"A"`. That is
//! the file system's own answer: the two are the same key, so inserting the
//! second is a duplicate. Equal is not a tie to break by byte value; code
//! that needs a strict order over distinct byte strings must treat `Equal`
//! as "same name".

use std::cmp::Ordering;

/// The weight of each byte. Lower sorts first; equal weights are the same
/// key. See the module documentation for how it was obtained.
#[rustfmt::skip]
const WEIGHT: [u8; 256] = [
    // 0x00 to 0x1F: controls, in byte order.
      0,   1,   2,   3,   4,   5,   6,   7,   8,   9,  10,  11,  12,  13,  14,  15,
     16,  17,  18,  19,  20,  21,  22,  23,  24,  25,  26,  27,  28,  29,  30,  31,
    // 0x20 to 0x3F: space (= 0xCA), punctuation, digits. The curly quotes and
    // guillemets take the weights that are missing here (35 to 38, 44, 45).
     32,  33,  34,  39,  40,  41,  42,  43,  46,  47,  48,  49,  50,  51,  52,  53,
     54,  55,  56,  57,  58,  59,  60,  61,  62,  63,  64,  65,  66,  67,  68,  69,
    // 0x40 to 0x5F: @, A to Z (folded with a to z), [ \ ] ^ _. The gaps
    // (72 to 80, 83, 86 to 89, ...) are where the accented letters sort.
     70,  71,  81,  82,  84,  85,  90,  91,  92,  93,  98,  99, 100, 101, 102, 104,
    113, 114, 115, 116, 118, 119, 124, 125, 126, 127, 129, 130, 131, 132, 133, 134,
    // 0x60 to 0x7F: the grave accent, a to z (the same weights as A to Z),
    // { | } ~ and DEL.
     77,  71,  81,  82,  84,  85,  90,  91,  92,  93,  98,  99, 100, 101, 102, 104,
    113, 114, 115, 116, 118, 119, 124, 125, 126, 127, 129, 135, 136, 137, 138, 139,
    // 0x80 to 0x9F: Ä Å Ç É Ñ Ö Ü á à â ä ã å ç é è, ê ë í ì î ï ñ ó ò ô ö õ ú ù û ü.
     73,  75,  83,  86, 103, 105, 120,  78,  72,  79,  73,  74,  75,  83,  86,  87,
     88,  89,  94,  95,  96,  97, 103, 109, 110, 111, 105, 106, 121, 122, 123, 120,
    // 0xA0 to 0xBF: dagger, degree, cent ... ß (117, between S and T) ... Æ ... æ.
    140, 141, 142, 143, 144, 145, 146, 117, 147, 148, 149, 150, 151, 152,  76, 107,
    153, 154, 155, 156, 157, 158, 159, 160, 161, 162, 163,  80, 112, 164,  76, 107,
    // 0xC0 to 0xDF: inverted marks, guillemets (37, 38), no-break space (32),
    // À Ã Õ (72, 74, 106) Œ œ (108), dashes, curly quotes (35, 36, 44, 45).
    165, 166, 167, 168, 169, 170, 171,  37,  38, 172,  32,  72,  74, 106, 108, 108,
    173, 174,  35,  36,  44,  45, 175, 176, 128, 177, 178, 179, 180, 181, 182, 183,
    // 0xE0 to 0xFF: no folding partner, in byte order.
    184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199,
    200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215,
];

/// The sort weight of a name byte. Bytes with the same weight are equal.
pub fn weight(byte: u8) -> u8 {
    WEIGHT.get(usize::from(byte)).copied().unwrap_or(u8::MAX)
}

/// Compares two catalog names (Mac OS script bytes) in HFS key order.
///
/// Weight by weight; the first difference decides, and a name that is a
/// prefix of the other is smaller. Bytes that differ only by case (or the
/// space and no-break space) have the same weight, so `"abc"` and `"ABC"`
/// are `Equal`. This is a weak order: `Equal` means "the same key", not
/// "the same bytes".
pub fn compare_names(a: &[u8], b: &[u8]) -> Ordering {
    for (&x, &y) in a.iter().zip(b) {
        match weight(x).cmp(&weight(y)) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    a.len().cmp(&b.len())
}

/// Compares two catalog keys: parent folder id first, then the name by
/// [`compare_names`].
pub fn compare_catalog_keys(
    parent_a: u32,
    name_a: &[u8],
    parent_b: u32,
    name_b: &[u8],
) -> Ordering {
    parent_a
        .cmp(&parent_b)
        .then_with(|| compare_names(name_a, name_b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmp(a: &[u8], b: &[u8]) -> Ordering {
        compare_names(a, b)
    }

    #[test]
    fn ascii_letters_ignore_case() {
        assert_eq!(cmp(b"abc", b"ABC"), Ordering::Equal);
        assert_eq!(cmp(b"Hello World", b"hELLO wORLD"), Ordering::Equal);
        for c in b'a'..=b'z' {
            assert_eq!(weight(c), weight(c.to_ascii_uppercase()), "{c}");
        }
        assert_eq!(cmp(b"a", b"B"), Ordering::Less);
        assert_eq!(cmp(b"B", b"a"), Ordering::Greater);
        assert_eq!(cmp(b"Zebra", b"apple"), Ordering::Greater);
    }

    #[test]
    fn diacritics_are_distinct_and_follow_their_base_letter() {
        // 0x88 a-grave, 0x8A a-diaeresis, 0x87 a-acute; 0x8E e-acute.
        assert_ne!(cmp(b"a", &[0x88]), Ordering::Equal);
        assert_eq!(cmp(b"a", &[0x88]), Ordering::Less);
        assert_eq!(cmp(&[0x88], b"b"), Ordering::Less);
        assert_eq!(cmp(b"A", &[0x8A]), Ordering::Less);
        assert_eq!(cmp(&[0x87], b"b"), Ordering::Less);
        assert_eq!(cmp(b"e", &[0x8E]), Ordering::Less);
        assert_eq!(cmp(&[0x8E], b"f"), Ordering::Less);
        // Lower and upper case of the folded accented letters are equal.
        assert_eq!(cmp(&[0x8A], &[0x80]), Ordering::Equal);
        assert_eq!(cmp(&[0x8E], &[0x83]), Ordering::Equal);
        // An accent on an early letter does not outrank a later plain letter.
        assert_eq!(cmp(&[0x88, b'z'], b"b"), Ordering::Less);
        // The measured order among the a variants.
        let a_variants = [
            b'a', 0x88, 0x8A, 0x8B, 0x8C, 0xAE, b'`', 0x87, 0x89, 0xBB, b'b',
        ];
        for pair in a_variants.windows(2) {
            let (x, y) = (pair[0], pair[1]);
            assert_eq!(cmp(&[x], &[y]), Ordering::Less, "{x:#x} {y:#x}");
        }
    }

    #[test]
    fn empty_and_prefixes() {
        assert_eq!(cmp(b"", b""), Ordering::Equal);
        assert_eq!(cmp(b"", b"a"), Ordering::Less);
        assert_eq!(cmp(b"a", b""), Ordering::Greater);
        assert_eq!(cmp(b"", &[0x00]), Ordering::Less);
        assert_eq!(cmp(b"ab", b"abc"), Ordering::Less);
        assert_eq!(cmp(b"AB", b"abc"), Ordering::Less);
        assert_eq!(cmp(b"abc", b"AB"), Ordering::Greater);
        // The first difference wins over length.
        assert_eq!(cmp(b"b", b"aaaa"), Ordering::Greater);
    }

    #[test]
    fn measured_special_cases() {
        // Space and no-break space are the same key.
        assert_eq!(cmp(b"a b", &[b'a', 0xCA, b'b']), Ordering::Equal);
        // Curly quotes sit beside the straight ones.
        assert_eq!(cmp(b"\"", &[0xD2]), Ordering::Less);
        assert_eq!(cmp(&[0xD3], b"#"), Ordering::Less);
        assert_eq!(cmp(b"'", &[0xD4]), Ordering::Less);
        assert_eq!(cmp(&[0xD5], b"("), Ordering::Less);
        // Sharp s between S and T.
        assert_eq!(cmp(b"s", &[0xA7]), Ordering::Less);
        assert_eq!(cmp(&[0xA7], b"t"), Ordering::Less);
        // Punctuation < digits < letters; control characters first.
        assert_eq!(cmp(b"!", b"0"), Ordering::Less);
        assert_eq!(cmp(b"9", b"A"), Ordering::Less);
        assert_eq!(cmp(&[0x1F], b" "), Ordering::Less);
        // A byte at the top of the range sorts last.
        assert_eq!(cmp(&[0xFF], b"zzzz"), Ordering::Greater);
        // The upper-case accented letters in 0xE5..=0xF4 have no partner.
        assert_ne!(cmp(&[0xE7], &[0x87]), Ordering::Equal);
    }

    #[test]
    fn catalog_keys_sort_by_parent_first() {
        assert_eq!(compare_catalog_keys(2, b"zzz", 3, b"a"), Ordering::Less);
        assert_eq!(compare_catalog_keys(3, b"a", 2, b"zzz"), Ordering::Greater);
        assert_eq!(compare_catalog_keys(2, b"A", 2, b"a"), Ordering::Equal);
        assert_eq!(compare_catalog_keys(2, b"", 2, b"a"), Ordering::Less);
        assert_eq!(
            compare_catalog_keys(u32::MAX, b"a", 0, b"z"),
            Ordering::Greater
        );
    }

    #[test]
    fn weights_have_the_documented_shape() {
        // Every byte has a weight; no weight is skipped except none (0..=215
        // are all used), so the table is dense and fits a byte.
        let mut seen = [false; 256];
        for b in 0..=255u8 {
            seen[usize::from(weight(b))] = true;
        }
        assert!(seen[..=215].iter().all(|&s| s), "gap in the weights");
        assert!(seen[216..].iter().all(|&s| !s));
        // Controls are in byte order and lowest.
        for b in 0..31u8 {
            assert!(weight(b) < weight(b + 1));
        }
        assert!(weight(31) < weight(b' '));
    }

    /// A weak order: antisymmetric and transitive over a sample that holds
    /// every single byte and a spread of longer names.
    #[test]
    fn compare_names_is_a_total_preorder() {
        let mut sample: Vec<Vec<u8>> = (0..=255u8).map(|b| vec![b]).collect();
        sample.push(Vec::new());
        let mut x: u32 = 0x1234_5678;
        for _ in 0..120 {
            let mut name = Vec::new();
            for _ in 0..(x % 5) {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                name.push((x >> 24) as u8);
            }
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            sample.push(name);
        }
        for a in &sample {
            assert_eq!(cmp(a, a), Ordering::Equal);
            for b in &sample {
                assert_eq!(cmp(a, b), cmp(b, a).reverse(), "{a:02x?} {b:02x?}");
            }
        }
        for a in &sample {
            for b in &sample {
                let ab = cmp(a, b);
                for c in &sample {
                    let (bc, ac) = (cmp(b, c), cmp(a, c));
                    if ab != Ordering::Greater && bc != Ordering::Greater {
                        assert_ne!(ac, Ordering::Greater, "{a:02x?} {b:02x?} {c:02x?}");
                        if ab == Ordering::Less || bc == Ordering::Less {
                            assert_eq!(ac, Ordering::Less, "{a:02x?} {b:02x?} {c:02x?}");
                        }
                    }
                }
            }
        }
    }

    /// Orders checked against `fsck.hfs` (hfsprogs 540.1) on a real HFS
    /// volume: `Keys out of order` for the reverse, none for this order.
    #[test]
    fn pairs_confirmed_by_the_outside_checker() {
        let ordered: &[(&[u8], &[u8])] = &[
            (b"A", b"B"),
            (b"a", b"B"),
            (&[0x41], &[0x88]),
            (&[0x88], &[0x42]),
            (&[0xA7], b"T"),
            (b"Z", b"["),
            (&[0x20], &[0x21]),
            (&[0x00], &[0x01]),
            (&[0xFE], &[0xFF]),
        ];
        for (a, b) in ordered {
            assert_eq!(cmp(a, b), Ordering::Less, "{a:02x?} {b:02x?}");
        }
        let equal: &[(&[u8], &[u8])] = &[
            (b"A", b"a"),
            (&[0x20], &[0xCA]),
            (&[0x80], &[0x8A]),
            (&[0x81], &[0x8C]),
            (&[0xAE], &[0xBE]),
        ];
        for (a, b) in equal {
            assert_eq!(cmp(a, b), Ordering::Equal, "{a:02x?} {b:02x?}");
        }
    }
}
