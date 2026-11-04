//! Time-bounded scans of adversarial 1 MiB inputs, one per detector hot spot.
//!
//! Each input repeats a unit that once triggered quadratic work (a re-scan of
//! all previous findings, a walk over a whole run per character, or a join
//! over all host labels). Linear code finishes these in well under a second
//! in release builds; the bound is generous so debug and coverage builds pass,
//! while a quadratic regression (minutes at this size) fails loudly.

use std::time::{Duration, Instant};

use ioguard_core::{scan, Category, ScanOptions};

const SIZE: usize = 1024 * 1024;
const BOUND: Duration = Duration::from_secs(20);

fn assert_fast(label: &str, unit: &str, suffix: &str, category: Category) {
    let mut text = unit.repeat(SIZE / unit.len());
    text.push_str(suffix);
    let opts = ScanOptions {
        enabled_categories: vec![category],
        max_input_bytes: usize::MAX,
        ..ScanOptions::default()
    };
    let start = Instant::now();
    let result = scan(&text, &opts);
    let elapsed = start.elapsed();
    assert!(
        elapsed < BOUND,
        "{label}: 1 MiB scan took {elapsed:?} (bound {BOUND:?})"
    );
    assert!(
        result.findings.len() <= 64 * 40,
        "{label}: findings not capped"
    );
}

#[test]
fn host_label_run() {
    assert_fast("a.a.a…ab", "a.", "ab", Category::Homoglyph);
}

#[test]
fn short_turn_marker_repeat() {
    assert_fast("\\n\\nH: x", "\n\nH: x", "", Category::SpecialToken);
}

#[test]
fn turn_marker_repeat() {
    assert_fast("Human: ", "Human: ", "", Category::SpecialToken);
}

#[test]
fn delimiter_repeat() {
    assert_fast("</system>", "</system>", "", Category::SpecialToken);
}

#[test]
fn chatml_repeat() {
    assert_fast("<|im_start|>", "<|im_start|>", "", Category::SpecialToken);
}

#[test]
fn bos_eos_repeat() {
    assert_fast("<s>", "<s>", "", Category::SpecialToken);
}

#[test]
fn braille_blank_run() {
    assert_fast("U+2800 run", "\u{2800}", "", Category::ZeroWidth);
}

#[test]
fn secret_repeat() {
    let key = ["sk-ant-", "api03-", "Ab1Ab1Ab1Ab1Ab1Ab1Ab1Ab1Ab1Ab1 "].concat();
    assert_fast("anthropic keys", &key, "", Category::Secret);
}

#[test]
fn secret_split_repeat() {
    assert_fast(
        "s k - a n t",
        "s k - a n t - a p i 0 3 - ",
        "",
        Category::Secret,
    );
}

/// Every detector together on more adversarial units (default categories),
/// at 256 KiB to keep debug test time reasonable — still far beyond the size
/// at which a quadratic path would exceed the bound.
#[test]
fn all_detectors_on_adversarial_units() {
    let units = [
        "\u{200B}",
        "\u{1F600}\u{FE0F}\u{FE0F}",
        "\u{1F600}\u{200D}",
        "\u{202E}",
        "\u{2067}",
        "\u{1B}[",
        "p\u{430}ypal ",
        "&#115;",
        "%41",
        "QUFB",
        "\u{845B}\u{E0100}",
        "\u{628}\u{200C}",
        "4111 1111 1111 1111 ",
        "xn--gthub-n4a.com ",
        "\u{E0041}",
    ];
    for unit in units {
        let text = unit.repeat(SIZE / 4 / unit.len());
        let opts = ScanOptions {
            max_input_bytes: usize::MAX,
            ..ScanOptions::default()
        };
        let start = Instant::now();
        let _ = scan(&text, &opts);
        let elapsed = start.elapsed();
        assert!(elapsed < BOUND, "{unit:?}: 256 KiB scan took {elapsed:?}");
    }
}
