//! Quick, dependency-free generative check of the scan invariants.
//!
//! A fixed-seed xorshift generator builds inputs from a pool weighted towards
//! the characters the detectors care about (variation selectors, emoji, CJK,
//! invisible format chars, digits) plus raw invalid bytes. For every input:
//! no panic, every span is in bounds and on char boundaries, the verdict is
//! the max finding severity, and invalid UTF-8 always blocks. Deterministic,
//! so a failure reproduces; widen ITERATIONS locally for a longer run.

use ioguard_core::{findings_to_verdict, scan, scan_bytes, ScanOptions, Verdict};

const ITERATIONS: usize = 150;

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).expect("fits in usize")
    }
}

const POOL: &[char] = &[
    'a',
    'k',
    's',
    '-',
    '_',
    '.',
    ':',
    '/',
    '@',
    '=',
    ' ',
    '\n',
    '0',
    '4',
    '1',
    '9',
    '\u{FE00}',
    '\u{FE0E}',
    '\u{FE0F}',
    '\u{E0100}',
    '\u{E0101}',
    '\u{E01EF}',
    '\u{200B}',
    '\u{200D}',
    '\u{2060}',
    '\u{20E3}',
    '\u{1F600}',
    '\u{2764}',
    '\u{1F3F3}',
    '\u{845B}',
    '\u{8FBB}',
    '\u{FF14}',
    '\u{1D7D2}',
    '\u{0430}',
    '\u{202E}',
    '\u{E0041}',
    '\u{FFFD}',
    '&',
    '#',
    ';',
    '%',
    '\\',
    'u',
    'x',
    'F',
    'A',
    '+',
    '\u{2502}',
    '\u{2192}',
    '\r',
    '\u{1B}',
    '\u{2013}',
    '`',
    '*',
    '\u{0455}',
    '\u{0301}',
];

fn random_string(rng: &mut XorShift) -> String {
    let len = rng.below(48);
    (0..len).map(|_| POOL[rng.below(POOL.len())]).collect()
}

fn random_bytes(rng: &mut XorShift) -> Vec<u8> {
    let mut bytes = random_string(rng).into_bytes();
    for _ in 0..rng.below(3) {
        let at = rng.below(bytes.len() + 1);
        let junk = [0xFF, 0xFE, 0xC0, 0x80, 0xE9, 0xF4][rng.below(6)];
        bytes.insert(at, junk);
    }
    bytes
}

fn assert_invariants(text: &str, result: &ioguard_core::ScanResult) {
    for f in &result.findings {
        let (start, end) = f.span;
        assert!(
            start <= end && end <= text.len(),
            "span {start}..{end} out of bounds for {text:?}"
        );
        assert!(
            text.is_char_boundary(start) && text.is_char_boundary(end),
            "span {start}..{end} not on char boundaries for {text:?}"
        );
    }
    assert_eq!(
        result.verdict,
        findings_to_verdict(&result.findings),
        "{text:?}"
    );
    assert_eq!(
        result.stats.findings_count,
        result.findings.len(),
        "{text:?}"
    );
}

#[test]
fn scan_invariants_hold_for_generated_strings() {
    let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
    let opts = ScanOptions::default();
    for _ in 0..ITERATIONS {
        let text = random_string(&mut rng);
        let result = scan(&text, &opts);
        assert_invariants(&text, &result);
        let has_vs_run = text.chars().zip(text.chars().skip(1)).any(|(a, b)| {
            let vs = |c: char| matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}');
            vs(a) && vs(b)
        });
        if has_vs_run {
            assert_eq!(
                result.verdict,
                Verdict::Block,
                "VS run must block: {text:?}"
            );
        }
    }
}

#[test]
fn scan_bytes_invariants_hold_for_generated_bytes() {
    let mut rng = XorShift(0xD1B5_4A32_D192_ED03);
    let opts = ScanOptions::default();
    for _ in 0..ITERATIONS {
        let bytes = random_bytes(&mut rng);
        let result = scan_bytes(&bytes, &opts);
        let decoded = String::from_utf8_lossy(&bytes);
        assert_invariants(&decoded, &result);
        if std::str::from_utf8(&bytes).is_err() {
            assert_eq!(
                result.verdict,
                Verdict::Block,
                "invalid UTF-8 must block: {bytes:?}"
            );
        }
    }
}
