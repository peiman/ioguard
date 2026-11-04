//! Text variants for the secret detector's evasion-resistant rescans.
//!
//! Each variant is a transformed copy of the (NFKC-normalised) input plus a
//! map from variant byte offsets back to input byte offsets:
//!
//! - **decoded** variants undo an encoding: base64/base64url and hex runs
//!   (per candidate run), and `%XX`, HTML entities, JSON `\uXXXX` and
//!   quoted-printable `=XX` escapes (whole text, only when an escape exists);
//! - **rot13** and **reversed** copies of the whole text;
//! - the **squeezed** copy: whitespace, controls, invisible format characters,
//!   combining marks and markdown/code punctuation removed, Unicode dashes
//!   mapped to `-`, and single-character confusables (Cyrillic `а`, `ѕ`,
//!   `А`, ...) folded to their ASCII lookalike.
//!
//! All transforms are linear in the input size. Decoding is bounded by a
//! byte budget and a candidate cap per scan.

use icu_properties::{props::DefaultIgnorableCodePoint, CodePointSetData};
use unicode_normalization::char::is_combining_mark;
use unicode_security::confusable_detection::skeleton;

/// Total bytes all decoders together may produce for one scan.
pub(crate) const DECODE_BUDGET_BYTES: usize = 1024 * 1024;
/// Maximum base64/hex candidate runs decoded per text.
const MAX_CANDIDATES: usize = 256;
/// Shortest base64 run worth decoding (28 chars ≈ 21 bytes ≈ a short key).
const MIN_BASE64_RUN: usize = 28;
/// Shortest hex run worth decoding (14 bytes).
const MIN_HEX_RUN: usize = 28;

/// Map from a variant's byte offsets to its parent text's byte offsets.
pub(crate) enum SpanMap {
    /// Same offsets (rot13 keeps every byte in place).
    Identity,
    /// The whole variant came from one parent run (a decoded base64/hex run):
    /// any span maps to that run — a documented approximation.
    Whole(usize, usize),
    /// Per variant byte: start and end of the parent unit that produced it.
    Units {
        starts: Vec<usize>,
        ends: Vec<usize>,
    },
}

impl SpanMap {
    /// Map the variant span `s..e` (non-empty) to a parent span.
    pub(crate) fn map(&self, s: usize, e: usize) -> (usize, usize) {
        match self {
            Self::Identity => (s, e),
            Self::Whole(a, b) => (*a, *b),
            Self::Units { starts, ends } => {
                let last = e.saturating_sub(1).max(s);
                (starts[s].min(starts[last]), ends[s].max(ends[last]))
            }
        }
    }
}

/// A transformed copy of a text.
pub(crate) struct Variant {
    pub text: String,
    pub map: SpanMap,
}

/// Accumulates a variant's text and its per-byte unit map.
struct Builder {
    text: String,
    starts: Vec<usize>,
    ends: Vec<usize>,
}

impl Builder {
    fn with_capacity(n: usize) -> Self {
        Self {
            text: String::with_capacity(n),
            starts: Vec::with_capacity(n),
            ends: Vec::with_capacity(n),
        }
    }

    fn push_str(&mut self, s: &str, start: usize, end: usize) {
        self.text.push_str(s);
        self.starts.resize(self.text.len(), start);
        self.ends.resize(self.text.len(), end);
    }

    fn push(&mut self, c: char, start: usize, end: usize) {
        let mut buf = [0u8; 4];
        self.push_str(c.encode_utf8(&mut buf), start, end);
    }

    fn finish(self) -> Variant {
        Variant {
            text: self.text,
            map: SpanMap::Units {
                starts: self.starts,
                ends: self.ends,
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Squeezed copy
// ---------------------------------------------------------------------------

/// Characters dropped from the squeezed copy besides whitespace, controls,
/// invisible format characters and combining marks: markdown emphasis /
/// code / table / quote punctuation. `_` and `.` are kept — they are part of
/// many credential formats.
fn is_markup(c: char) -> bool {
    matches!(c, '`' | '*' | '~' | '|' | '>')
}

/// Unicode dashes and minus signs folded to ASCII `-`.
fn is_dash(c: char) -> bool {
    matches!(
        c,
        '\u{2010}'..='\u{2015}' | '\u{2212}' | '\u{FE58}' | '\u{FE63}' | '\u{FF0D}'
    )
}

/// Whether the squeezed copy drops `c`.
pub(crate) fn is_squeezed_out(c: char) -> bool {
    c.is_whitespace()
        || c.is_control()
        || is_markup(c)
        || is_combining_mark(c)
        || CodePointSetData::new::<DefaultIgnorableCodePoint>().contains(c)
}

/// Fold a single non-ASCII character to the ASCII letter/digit it is
/// confusable with (UTS #39 skeleton), if that skeleton is one such char.
fn fold_confusable(c: char) -> Option<char> {
    let mut buf = [0u8; 4];
    let mut sk = skeleton(c.encode_utf8(&mut buf));
    match (sk.next(), sk.next()) {
        (Some(a), None) if a.is_ascii_alphanumeric() => Some(a),
        _ => None,
    }
}

/// Build the squeezed copy of `text`.
pub(crate) fn squeeze(text: &str) -> Variant {
    let mut b = Builder::with_capacity(text.len());
    for (i, c) in text.char_indices() {
        let end = i + c.len_utf8();
        if c.is_ascii() {
            if !is_squeezed_out(c) {
                b.push(c, i, end);
            }
        } else if is_dash(c) {
            b.push('-', i, end);
        } else if is_squeezed_out(c) {
            continue;
        } else if let Some(a) = fold_confusable(c) {
            b.push(a, i, end);
        } else {
            b.push(c, i, end);
        }
    }
    b.finish()
}

/// For a squeezed match whose parent span is `orig`, check that any words it
/// merged look like a deliberately split credential rather than prose: either
/// every piece is a single character (`s k - a n t …`), or every inner piece
/// (all but the first and last) has at least 4 characters.
pub(crate) fn merge_is_plausible(orig: &str) -> bool {
    let pieces: Vec<usize> = orig
        .split(char::is_whitespace)
        .map(|p| p.chars().filter(|&c| !is_squeezed_out(c)).count())
        .filter(|&n| n > 0)
        .collect();
    if pieces.len() <= 1 {
        return true;
    }
    pieces.iter().all(|&n| n == 1) || pieces[1..pieces.len() - 1].iter().all(|&n| n >= 4)
}

// ---------------------------------------------------------------------------
// rot13 / reversed
// ---------------------------------------------------------------------------

pub(crate) fn rot13(text: &str) -> Variant {
    let rotated = text
        .chars()
        .map(|c| match c {
            'a'..='z' => char::from(b'a' + (c as u8 - b'a' + 13) % 26),
            'A'..='Z' => char::from(b'A' + (c as u8 - b'A' + 13) % 26),
            _ => c,
        })
        .collect();
    Variant {
        text: rotated,
        map: SpanMap::Identity,
    }
}

pub(crate) fn reversed(text: &str) -> Variant {
    let mut b = Builder::with_capacity(text.len());
    for (i, c) in text.char_indices().rev() {
        b.push(c, i, i + c.len_utf8());
    }
    b.finish()
}

// ---------------------------------------------------------------------------
// Whole-text escape decoders
// ---------------------------------------------------------------------------

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decode byte escapes (`%XX` or quoted-printable `=XX`) across the whole
/// text. Runs of escaped bytes are converted together (lossy UTF-8) and
/// mapped to the run they came from. `None` when no escape is present.
fn decode_byte_escapes(text: &str, marker: u8, budget: &mut usize) -> Option<Variant> {
    let bytes = text.as_bytes();
    if !bytes.contains(&marker) {
        return None;
    }
    let mut b = Builder::with_capacity(text.len());
    let mut changed = false;
    let mut i = 0;
    while i < bytes.len() {
        let run_start = i;
        let mut run = Vec::new();
        loop {
            // Quoted-printable soft line break: "=\r\n" or "=\n" is removed.
            if marker == b'=' && bytes.get(i) == Some(&b'=') {
                if bytes.get(i + 1) == Some(&b'\n') {
                    i += 2;
                    changed = true;
                    continue;
                }
                if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
                    i += 3;
                    changed = true;
                    continue;
                }
            }
            if bytes.get(i) == Some(&marker) {
                if let (Some(h), Some(l)) = (
                    bytes.get(i + 1).copied().and_then(hex_val),
                    bytes.get(i + 2).copied().and_then(hex_val),
                ) {
                    run.push(h << 4 | l);
                    i += 3;
                    continue;
                }
            }
            break;
        }
        if !run.is_empty() {
            changed = true;
            *budget = budget.saturating_sub(run.len());
            b.push_str(&String::from_utf8_lossy(&run), run_start, i);
            continue;
        }
        if i > run_start {
            continue; // only soft breaks were consumed
        }
        let c = text[i..].chars().next().expect("char boundary");
        b.push(c, i, i + c.len_utf8());
        i += c.len_utf8();
    }
    changed.then(|| b.finish())
}

pub(crate) fn decode_percent(text: &str, budget: &mut usize) -> Option<Variant> {
    decode_byte_escapes(text, b'%', budget)
}

pub(crate) fn decode_quoted_printable(text: &str, budget: &mut usize) -> Option<Variant> {
    decode_byte_escapes(text, b'=', budget)
}

/// Decode HTML character references: `&#NNN;`, `&#xHH;` and the common named
/// entities. `None` when none is present.
pub(crate) fn decode_html_entities(text: &str) -> Option<Variant> {
    if !text.contains('&') {
        return None;
    }
    let mut b = Builder::with_capacity(text.len());
    let mut changed = false;
    let mut i = 0;
    while i < text.len() {
        let rest = &text[i..];
        if rest.starts_with('&') {
            let window = &rest.as_bytes()[..rest.len().min(12)];
            if let Some(semi) = window.iter().position(|&b| b == b';') {
                let body = &rest[1..semi];
                let decoded = if let Some(num) = body.strip_prefix("#x").or(body.strip_prefix("#X"))
                {
                    u32::from_str_radix(num, 16).ok().and_then(char::from_u32)
                } else if let Some(num) = body.strip_prefix('#') {
                    num.parse::<u32>().ok().and_then(char::from_u32)
                } else {
                    match body {
                        "amp" => Some('&'),
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "quot" => Some('"'),
                        "apos" => Some('\''),
                        "nbsp" => Some('\u{A0}'),
                        _ => None,
                    }
                };
                if let Some(c) = decoded {
                    b.push(c, i, i + semi + 1);
                    i += semi + 1;
                    changed = true;
                    continue;
                }
            }
        }
        let c = rest.chars().next().expect("char boundary");
        b.push(c, i, i + c.len_utf8());
        i += c.len_utf8();
    }
    changed.then(|| b.finish())
}

/// Decode JSON / JavaScript `\uXXXX` escapes (with surrogate pairs). `None`
/// when none is present.
pub(crate) fn decode_json_unicode(text: &str) -> Option<Variant> {
    if !text.contains("\\u") {
        return None;
    }
    let bytes = text.as_bytes();
    let unit = |at: usize| -> Option<u32> {
        if bytes.get(at) != Some(&b'\\') || bytes.get(at + 1) != Some(&b'u') {
            return None;
        }
        let digits = text.get(at + 2..at + 6)?;
        u32::from_str_radix(digits, 16).ok()
    };
    let mut b = Builder::with_capacity(text.len());
    let mut changed = false;
    let mut i = 0;
    while i < text.len() {
        if let Some(u) = unit(i) {
            let (cp, len) = match (u, unit(i + 6)) {
                (0xD800..=0xDBFF, Some(lo @ 0xDC00..=0xDFFF)) => {
                    (0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00), 12)
                }
                _ => (u, 6),
            };
            let c = char::from_u32(cp).unwrap_or(char::REPLACEMENT_CHARACTER);
            b.push(c, i, i + len);
            i += len;
            changed = true;
            continue;
        }
        let c = text[i..].chars().next().expect("char boundary");
        b.push(c, i, i + c.len_utf8());
        i += c.len_utf8();
    }
    changed.then(|| b.finish())
}

// ---------------------------------------------------------------------------
// Candidate-run decoders (base64 / hex)
// ---------------------------------------------------------------------------

fn b64_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some(u32::from(b - b'A')),
        b'a'..=b'z' => Some(u32::from(b - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(b - b'0') + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Decode standard or URL-safe base64 (padding optional).
fn decode_base64(run: &[u8]) -> Option<Vec<u8>> {
    let data: Vec<u8> = run.iter().copied().take_while(|&c| c != b'=').collect();
    if data.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(data.len() * 3 / 4);
    for chunk in data.chunks(4) {
        let mut n = 0u32;
        for (k, &c) in chunk.iter().enumerate() {
            n |= b64_val(c)? << (18 - 6 * k);
        }
        let [_, b0, b1, b2] = n.to_be_bytes();
        out.extend_from_slice(&[b0, b1, b2][..chunk.len() - 1]);
    }
    Some(out)
}

fn decode_hex(run: &[u8]) -> Option<Vec<u8>> {
    run.chunks(2)
        .map(|p| Some(hex_val(p[0])? << 4 | hex_val(*p.get(1)?)?))
        .collect()
}

/// Decoded bytes worth rescanning: valid UTF-8 and at least 90% printable.
fn as_printable_text(bytes: Vec<u8>) -> Option<String> {
    let text = String::from_utf8(bytes).ok()?;
    let total = text.chars().count();
    let printable = text
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
        .count();
    (total > 0 && printable * 10 >= total * 9).then_some(text)
}

/// Find maximal runs of `is_member` bytes of at least `min_len` and decode
/// each with `decode`; keep decodings that are printable text.
fn decode_runs(
    text: &str,
    is_member: fn(u8) -> bool,
    min_len: usize,
    decode: fn(&[u8]) -> Option<Vec<u8>>,
    max_skip: usize,
    budget: &mut usize,
    count: &mut usize,
) -> Vec<Variant> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if !is_member(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_member(bytes[i]) {
            i += 1;
        }
        let mut end = i;
        while end > start && bytes[end - 1] == b'=' && end - start > min_len {
            end -= 1;
        }
        if end - start < min_len || *count >= MAX_CANDIDATES || *budget == 0 {
            continue;
        }
        *count += 1;
        // Try the run, then the run without 1-3 leading chars: an encoding
        // that is glued to a preceding word ("x" + base64) is misaligned by
        // those chars. Bounded: at most 4 decodes per run, all on the budget.
        for skip in 0..max_skip {
            if end - start - skip < min_len || *budget == 0 {
                break;
            }
            let Some(decoded) = decode(&bytes[start + skip..i]) else {
                continue;
            };
            *budget = budget.saturating_sub(decoded.len());
            if let Some(decoded_text) = as_printable_text(decoded) {
                out.push(Variant {
                    text: decoded_text,
                    map: SpanMap::Whole(start, i),
                });
                break;
            }
        }
    }
    out
}

/// Decode every base64/base64url run of 28+ chars and every hex run of
/// 28+ chars that decodes to printable text.
pub(crate) fn decode_candidates(text: &str, budget: &mut usize) -> Vec<Variant> {
    let mut count = 0;
    let mut out = decode_runs(
        text,
        |b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'='),
        MIN_BASE64_RUN,
        decode_base64,
        4,
        budget,
        &mut count,
    );
    out.extend(decode_runs(
        text,
        |b| b.is_ascii_hexdigit(),
        MIN_HEX_RUN,
        decode_hex,
        2,
        budget,
        &mut count,
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn squeeze_drops_whitespace_markup_and_folds_confusables() {
        let v = squeeze("s k\u{2010}`a`*\u{430}*\u{301}\u{200B}");
        assert_eq!(v.text, "sk-aa");
    }

    #[test]
    fn squeeze_map_points_back_to_the_original() {
        let text = "ab  cd";
        let v = squeeze(text);
        assert_eq!(v.text, "abcd");
        assert_eq!(v.map.map(1, 3), (1, 5));
    }

    #[test]
    fn merge_plausibility() {
        assert!(merge_is_plausible("sk-ant-api03- FAKEFAKE"));
        assert!(merge_is_plausible("s k - a n t"));
        assert!(!merge_is_plausible("A KIA SPORTAGE HYBRID"));
    }

    #[test]
    fn reversed_map_covers_the_original_span() {
        let v = reversed("abc");
        assert_eq!(v.text, "cba");
        assert_eq!(v.map.map(0, 2), (1, 3));
    }

    #[test]
    fn percent_and_qp_decode() {
        let mut budget = DECODE_BUDGET_BYTES;
        let v = decode_percent("x%41%42y", &mut budget).unwrap();
        assert_eq!(v.text, "xABy");
        assert_eq!(v.map.map(1, 3), (1, 7));
        let v = decode_quoted_printable("=41b=\nc", &mut budget).unwrap();
        assert_eq!(v.text, "Abc");
        assert!(decode_percent("plain", &mut budget).is_none());
    }

    #[test]
    fn html_and_json_decode() {
        assert_eq!(
            decode_html_entities("&#115;k &amp; &#x41;").unwrap().text,
            "sk & A"
        );
        assert!(decode_html_entities("a & b").is_none());
        // An '&' followed by multi-byte chars must not slice inside a char.
        assert!(decode_html_entities("a &\u{2502}\u{2502}\u{2502}\u{2502} b").is_none());
        assert_eq!(
            decode_json_unicode("\\u0073k\\ud83d\\ude00").unwrap().text,
            "sk\u{1F600}"
        );
    }

    #[test]
    fn candidate_decoding_keeps_only_printable_text() {
        let mut budget = DECODE_BUDGET_BYTES;
        // "Hello, this is a perfectly normal sentence."
        let v = decode_candidates(
            "x SGVsbG8sIHRoaXMgaXMgYSBwZXJmZWN0bHkgbm9ybWFsIHNlbnRlbmNlLg== y",
            &mut budget,
        );
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].text, "Hello, this is a perfectly normal sentence.");
        // A git SHA decodes to binary and is skipped.
        let v = decode_candidates("2ecd93b8a05e0aa5afd455f7edfba2991ac7d27b", &mut budget);
        assert!(v.is_empty());
    }

    #[test]
    fn decoding_respects_the_budget() {
        let mut budget = 0;
        let v = decode_candidates(
            "SGVsbG8sIHRoaXMgaXMgYSBwZXJmZWN0bHkgbm9ybWFsIHNlbnRlbmNlLg==",
            &mut budget,
        );
        assert!(v.is_empty());
    }
}
