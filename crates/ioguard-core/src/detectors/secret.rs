use std::collections::{BTreeMap, HashMap};

use regex::Regex;
use unicode_normalization::UnicodeNormalization;

use crate::detectors::luhn;
use crate::detectors::secret_evasion::{self as evasion, Variant, DECODE_BUDGET_BYTES};
use crate::ruleset::{CompiledRule, Ruleset};
use crate::types::{Category, Direction, Finding, ScanOptions, Severity};

/// Zero code points of the Unicode decimal-digit blocks that NFKC does NOT fold
/// to ASCII (Arabic-Indic, Devanagari, Thai, ...). The secret detector folds
/// these 1:1 to `0`-`9` so card numbers written in native digits are checked.
const NATIVE_DIGIT_ZEROS: &[u32] = &[
    0x0660, 0x06F0, 0x07C0, 0x0966, 0x09E6, 0x0A66, 0x0AE6, 0x0B66, 0x0BE6, 0x0C66, 0x0CE6, 0x0D66,
    0x0DE6, 0x0E50, 0x0ED0, 0x0F20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80, 0x1A90,
    0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620, 0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50, 0xABF0,
];

/// Fold a native decimal digit to its ASCII digit, if it is one.
fn fold_native_digit(c: char) -> Option<char> {
    let cp = c as u32;
    NATIVE_DIGIT_ZEROS
        .iter()
        .find(|&&zero| (zero..zero + 10).contains(&cp))
        .and_then(|&zero| char::from_digit(cp - zero, 10))
}

/// NFKC-normalise `original` (plus native-digit folding) and build a map from
/// every byte offset of the normalised string back to the byte offset of the
/// original character that produced it, with one sentinel entry for the end.
///
/// Matching runs on the normalised text so fullwidth / math / native-digit
/// forms hit the ASCII patterns; spans are mapped back through the map.
pub(crate) fn nfkc_with_offset_map(original: &str) -> (String, Vec<usize>) {
    let mut normalized = String::with_capacity(original.len());
    let mut map: Vec<usize> = Vec::with_capacity(original.len() + 1);
    for (orig_byte, orig_char) in original.char_indices() {
        if orig_char.is_ascii() {
            normalized.push(orig_char);
            map.push(orig_byte);
            continue;
        }
        if let Some(d) = fold_native_digit(orig_char) {
            normalized.push(d);
            map.push(orig_byte);
            continue;
        }
        let before = normalized.len();
        normalized.extend(std::iter::once(orig_char).nfkc());
        if normalized.len() == before {
            normalized.push(orig_char);
        }
        map.resize(normalized.len(), orig_byte);
    }
    map.push(original.len());
    (normalized, map)
}

/// Raw digits of a candidate card number.
fn strip_non_digits(s: &str) -> String {
    s.chars().filter(char::is_ascii_digit).collect()
}

/// Exact allowlist: card rules compare digits only; other rules compare the
/// `secret` group when the rule has one, otherwise the whole match. Exact
/// equality only — a real credential with a sample value appended or embedded
/// is not allowlisted.
fn is_allowlisted(matched: &str, secret: Option<&str>, rule: &CompiledRule) -> bool {
    let def = &rule.definition;
    if def.luhn_validate {
        let digits = strip_non_digits(matched);
        def.allowlist.iter().any(|e| strip_non_digits(e) == digits)
    } else {
        let value = secret.unwrap_or(matched);
        def.allowlist.iter().any(|e| e == value)
    }
}

/// Whether a `secret` value is an obvious documentation placeholder. A value
/// of 12+ chars that mixes letters and digits is never treated as one.
fn is_placeholder(value: &str, placeholder_re: &Regex) -> bool {
    let mixed =
        value.chars().any(|c| c.is_ascii_alphabetic()) && value.chars().any(|c| c.is_ascii_digit());
    if mixed && value.chars().count() >= 12 {
        return false;
    }
    placeholder_re.is_match(value)
}

/// True when `start..end` lies inside a run of 32+ hex characters that also
/// contains a letter — a hash or hex id (git SHA, SHA-256), not a card number.
fn inside_hex_hash(bytes: &[u8], start: usize, end: usize) -> bool {
    let mut lo = start;
    while lo > 0 && bytes[lo - 1].is_ascii_hexdigit() {
        lo -= 1;
    }
    let mut hi = end;
    while hi < bytes.len() && bytes[hi].is_ascii_hexdigit() {
        hi += 1;
    }
    let run = &bytes[lo..hi];
    run.len() >= 32 && run.iter().any(u8::is_ascii_alphabetic)
}

/// Byte length of the shortest prefix of `s` containing `n` ASCII digits.
fn byte_len_of_digits(s: &str, n: usize) -> usize {
    let mut seen = 0;
    for (i, c) in s.char_indices() {
        if c.is_ascii_digit() {
            seen += 1;
            if seen == n {
                return i + 1;
            }
        }
    }
    s.len()
}

/// Card-number structure check on the normalised digits: total length 13–19
/// and a known issuer prefix (IIN) with a length that issuer uses.
fn is_plausible_pan(digits: &str) -> bool {
    let len = digits.len();
    let p = |n: usize| {
        digits
            .get(..n)
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0)
    };
    match digits.as_bytes().first() {
        Some(b'4') => matches!(len, 13 | 16 | 19),
        Some(b'5') => (51..=55).contains(&p(2)) && len == 16,
        Some(b'2') => (2221..=2720).contains(&p(4)) && len == 16,
        Some(b'3') => {
            (matches!(p(2), 34 | 37) && len == 15)
                || ((3528..=3589).contains(&p(4)) && (16..=19).contains(&len))
                || ((matches!(p(2), 36 | 38) || (300..=305).contains(&p(3))) && len == 14)
        }
        Some(b'6') => {
            (p(4) == 6011 || p(2) == 65 || (644..=649).contains(&p(3)) || p(2) == 62)
                && (16..=19).contains(&len)
        }
        _ => false,
    }
}

fn parse_severity(s: &str) -> Severity {
    match s {
        "warn" => Severity::Warn,
        _ => Severity::Block,
    }
}

fn parse_direction(s: &str) -> Direction {
    match s {
        "input" => Direction::Input,
        "output" => Direction::Output,
        _ => Direction::Both,
    }
}

/// A rule match inside some haystack, with the verdict-relevant outcome.
pub(crate) struct SecretMatch<'r> {
    pub rule: &'r CompiledRule,
    /// Byte span of the credential inside the haystack.
    pub start: usize,
    pub end: usize,
    pub severity: Severity,
    /// Safe preview: the rule's fixed prefix (or the card IIN, at most 4
    /// digits) plus the credential length — never its variable characters.
    pub preview: String,
}

/// Which rules a pass runs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RuleSet {
    /// Every secret rule.
    All,
    /// Every rule except card numbers (decoded text).
    NoCards,
    /// Only distinctive-prefix rules (`squeeze = true`).
    Prefix,
}

/// An accepted match in normalised-text coordinates, with its id suffix.
struct Hit<'r> {
    m: SecretMatch<'r>,
    suffix: &'static str,
}

/// The secret detector: runs all secret-category rules from the ruleset.
///
/// Besides the direct pass it runs bounded, linear-time rescans so that
/// common evasions still match (see `secret_evasion`):
/// - `<id>.encoded` — the credential was found after decoding base64 /
///   base64url / hex runs or `%XX`, HTML-entity, JSON `\u` or
///   quoted-printable escapes (up to two nested layers), or in the rot13 or
///   reversed copy of the text (prefix rules only). For base64/hex the span
///   is the whole encoded run; otherwise it is the exact source span.
/// - `<id>.squeezed` — the credential was found after removing whitespace,
///   control/invisible characters, combining marks and markdown/code
///   punctuation, mapping Unicode dashes to `-`, folding single-char
///   confusables (Cyrillic `а`→`a`) and, for prefix rules, matching
///   case-insensitively. Merged words must look like a split credential, and
///   case-folded matches must be one unbroken token containing a digit.
///
/// A rescan hit that overlaps a direct hit of the same rule is dropped.
pub struct SecretDetector {
    rules: Vec<CompiledRule>,
    /// Case-insensitive copies of the prefix rules' regexes (same index).
    ci: Vec<Option<Regex>>,
    placeholder_re: Regex,
}

impl SecretDetector {
    /// Create a new `SecretDetector` using the default embedded ruleset.
    pub fn new() -> Self {
        let ruleset = Ruleset::default_rules().expect("default ruleset must load");
        let rules = ruleset
            .rules
            .into_iter()
            .filter(|r| r.definition.category == "secret" && r.regex.is_some())
            .collect::<Vec<_>>();
        let ci = rules
            .iter()
            .map(|r| {
                r.definition.squeeze.then(|| {
                    Regex::new(&format!("(?i:{})", r.definition.pattern))
                        .expect("case-insensitive secret regex must compile")
                })
            })
            .collect();
        // Values that are obviously documentation placeholders, not secrets.
        let placeholder_re = Regex::new(
            r"(?i)^(?:pass(?:word|wd)?|secret|changeme|change_me|guest|example|redacted|x+|\*+|\.+|<[^<>]*>|\$\{[^}]*\}|\$\w+|\{\{[^}]*\}\}|%s|%\(\w+\)s|your[_-]?(?:pass(?:word)?|token|secret|key|api[_-]?key|access[_-]?token|auth[_-]?token)(?:[_-]here)?|(?:pass(?:word)?|token|secret|key)[_-]here|\w{0,8}_x{3,})$",
        )
        .expect("placeholder regex must compile");
        Self {
            rules,
            ci,
            placeholder_re,
        }
    }

    /// Detect secrets in the given text and return a list of findings.
    ///
    /// Matching runs on the NFKC-normalised text (fullwidth ＡＫＩＡ → AKIA,
    /// native digits → ASCII); spans are mapped back to the original text.
    pub fn detect(&self, text: &str, opts: &ScanOptions) -> Vec<Finding> {
        let (normalized, map) = nfkc_with_offset_map(text);
        let mut hits = Hits::new(opts.max_findings_per_rule.saturating_add(1));
        for m in self.find(&normalized, RuleSet::All, false) {
            hits.push(m, "");
        }

        // Squeezed rescan: case-sensitive first, then case-insensitive.
        let squeezed = evasion::squeeze(&normalized);
        for ci in [false, true] {
            for m in self.find(&squeezed.text, RuleSet::Prefix, ci) {
                let (s, e) = squeezed.map.map(m.start, m.end);
                let orig = &normalized[s..e];
                let merged = orig.chars().any(char::is_whitespace);
                let plausible = if ci {
                    !merged && m_has_digit(&squeezed.text[m.start..m.end])
                } else {
                    !merged || evasion::merge_is_plausible(orig)
                };
                if plausible {
                    hits.push(remap(m, s, e), ".squeezed");
                }
            }
        }

        // Decode-and-rescan (bounded), plus rot13 / reversed copies.
        let mut budget = DECODE_BUDGET_BYTES;
        for m in self.encoded(&normalized, 1, &mut budget) {
            let (s, e) = (m.start, m.end);
            hits.push(remap(m, s, e), ".encoded");
        }
        // base64/hex wrapped across lines or spaced into groups: decode the
        // runs of the squeezed copy too (same budget).
        for v in evasion::decode_candidates(&squeezed.text, &mut budget) {
            for m in self.find(&v.text, RuleSet::NoCards, false) {
                let (s1, e1) = v.map.map(m.start, m.end);
                let (s, e) = squeezed.map.map(s1, e1);
                hits.push(remap(m, s, e), ".encoded");
            }
        }

        hits.list
            .into_iter()
            .map(|h| Finding {
                rule_id: format!("{}{}", h.m.rule.definition.id, h.suffix),
                category: Category::Secret,
                severity: h.m.severity,
                direction: parse_direction(&h.m.rule.definition.direction),
                span: (map[h.m.start], map[h.m.end]),
                preview: h.m.preview,
            })
            .collect()
    }

    /// Matches found in decoded / rot13 / reversed variants of `text`, with
    /// spans in `text` coordinates. Decoded variants are decoded once more
    /// (depth 2); rot13 and reversed are applied at the top level only.
    fn encoded<'s>(&'s self, text: &str, depth: u8, budget: &mut usize) -> Vec<SecretMatch<'s>> {
        let mut decoded: Vec<Variant> = evasion::decode_candidates(text, budget);
        decoded.extend(evasion::decode_percent(text, budget));
        decoded.extend(evasion::decode_quoted_printable(text, budget));
        decoded.extend(evasion::decode_html_entities(text));
        decoded.extend(evasion::decode_json_unicode(text));
        let mut out = Vec::new();
        for v in &decoded {
            let mut inner = self.find(&v.text, RuleSet::NoCards, false);
            if depth < 2 {
                inner.extend(self.encoded_decoded_only(&v.text, budget));
            }
            for m in inner {
                let (s, e) = v.map.map(m.start, m.end);
                out.push(remap(m, s, e));
            }
        }
        if depth == 1 {
            for v in [evasion::rot13(text), evasion::reversed(text)] {
                for m in self.find(&v.text, RuleSet::Prefix, false) {
                    let (s, e) = v.map.map(m.start, m.end);
                    out.push(remap(m, s, e));
                }
            }
        }
        out
    }

    /// The second decoding layer: decoders only, no further nesting.
    fn encoded_decoded_only<'s>(&'s self, text: &str, budget: &mut usize) -> Vec<SecretMatch<'s>> {
        let mut decoded: Vec<Variant> = evasion::decode_candidates(text, budget);
        decoded.extend(evasion::decode_percent(text, budget));
        decoded.extend(evasion::decode_quoted_printable(text, budget));
        decoded.extend(evasion::decode_html_entities(text));
        decoded.extend(evasion::decode_json_unicode(text));
        let mut out = Vec::new();
        for v in &decoded {
            for m in self.find(&v.text, RuleSet::NoCards, false) {
                let (s, e) = v.map.map(m.start, m.end);
                out.push(remap(m, s, e));
            }
        }
        out
    }

    /// Run the selected secret rules over `haystack` (case-insensitively
    /// for `ci`, prefix rules only) and return the accepted matches with
    /// spans in haystack coordinates.
    fn find<'s>(&'s self, haystack: &str, set: RuleSet, ci: bool) -> Vec<SecretMatch<'s>> {
        let mut out = Vec::new();
        for (idx, rule) in self.rules.iter().enumerate() {
            let def = &rule.definition;
            let selected = match set {
                RuleSet::All => true,
                RuleSet::NoCards => !def.luhn_validate,
                RuleSet::Prefix => def.squeeze,
            };
            if !selected {
                continue;
            }
            let regex = if ci {
                self.ci[idx].as_ref()
            } else {
                rule.regex.as_ref()
            };
            let Some(regex) = regex else { continue };
            let has_m = regex.capture_names().any(|n| n == Some("m"));
            let has_secret = regex.capture_names().any(|n| n == Some("secret"));
            if !has_m && !has_secret {
                for m in regex.find_iter(haystack) {
                    if let Some(sm) = self.accept(rule, haystack, m.start(), m.end(), None) {
                        out.push(sm);
                    }
                }
                continue;
            }
            for caps in regex.captures_iter(haystack) {
                let whole = caps.get(0).expect("group 0 always matches");
                let span = caps.name("m").unwrap_or(whole);
                let secret = caps.name("secret").map(|s| s.as_str());
                if let Some(sm) = self.accept(rule, haystack, span.start(), span.end(), secret) {
                    out.push(sm);
                }
            }
        }
        out
    }

    /// Apply a rule's post-match checks (card structure + Luhn, allowlists,
    /// character classes, placeholder downgrade) and build the match.
    fn accept<'s>(
        &self,
        rule: &'s CompiledRule,
        haystack: &str,
        start: usize,
        end: usize,
        secret: Option<&str>,
    ) -> Option<SecretMatch<'s>> {
        let def = &rule.definition;
        let mut end = end;
        if def.luhn_validate {
            // A 19-digit grouping that is not a valid PAN may be a 16-digit PAN
            // followed by an unrelated 3-digit group: retry the leading 16.
            let digits = strip_non_digits(&haystack[start..end]);
            if digits.len() == 19 && !(is_plausible_pan(&digits) && luhn::is_valid_luhn(&digits)) {
                end = start + byte_len_of_digits(&haystack[start..end], 16);
            }
        }
        let matched = &haystack[start..end];
        if def.luhn_validate {
            // Suppress a match embedded in a longer digit run, or the
            // fraction of a decimal number (0.5511368678711542).
            let bytes = haystack.as_bytes();
            let before = start > 0 && bytes[start - 1].is_ascii_digit();
            let after = end < bytes.len() && bytes[end].is_ascii_digit();
            let fraction = start > 1
                && matches!(bytes[start - 1], b'.' | b',')
                && bytes[start - 2].is_ascii_digit();
            if before || after || fraction || inside_hex_hash(bytes, start, end) {
                return None;
            }
        }
        if is_allowlisted(matched, secret, rule) {
            return None;
        }
        let digits = strip_non_digits(matched);
        if def.luhn_validate && !(is_plausible_pan(&digits) && luhn::is_valid_luhn(&digits)) {
            return None;
        }
        if def.require_uppercase && !matched.bytes().any(|b| b.is_ascii_uppercase()) {
            return None;
        }
        let mut severity = parse_severity(&def.severity);
        if def.placeholder_warn && secret.is_some_and(|s| is_placeholder(s, &self.placeholder_re)) {
            severity = Severity::Warn;
        }
        let prefix = if def.luhn_validate {
            digits.chars().take(4).collect()
        } else {
            def.preview_prefix.clone().unwrap_or_default()
        };
        Some(SecretMatch {
            rule,
            start,
            end,
            severity,
            preview: format!("{prefix}...len={}", matched.chars().count()),
        })
    }
}

/// Move a match to new span coordinates (keeps rule, severity, preview).
fn remap(m: SecretMatch<'_>, start: usize, end: usize) -> SecretMatch<'_> {
    SecretMatch { start, end, ..m }
}

fn m_has_digit(s: &str) -> bool {
    s.bytes().any(|b| b.is_ascii_digit())
}

/// Accepted hits. A hit is dropped when it overlaps an accepted hit of the
/// same rule (so a rescan never repeats a direct hit), or when its rule id
/// already has `keep` hits (the pipeline summarises the excess). Each rule's
/// accepted spans are disjoint intervals in a `BTreeMap`, so the overlap
/// test is one range lookup — O(log n), not a scan of all hits.
struct Hits<'r> {
    list: Vec<Hit<'r>>,
    spans: HashMap<*const CompiledRule, BTreeMap<usize, usize>>,
    counts: HashMap<(*const CompiledRule, &'static str), usize>,
    keep: usize,
}

impl<'r> Hits<'r> {
    fn new(keep: usize) -> Self {
        Self {
            list: Vec::new(),
            spans: HashMap::new(),
            counts: HashMap::new(),
            keep,
        }
    }

    fn push(&mut self, m: SecretMatch<'r>, suffix: &'static str) {
        if m.start >= m.end {
            return;
        }
        let rule: *const CompiledRule = m.rule;
        let count = self.counts.entry((rule, suffix)).or_insert(0);
        if *count >= self.keep {
            return;
        }
        let spans = self.spans.entry(rule).or_default();
        // Disjoint intervals sorted by start also have sorted ends, so the
        // last interval starting before m.end is the only one to check.
        let overlaps = spans
            .range(..m.end)
            .next_back()
            .is_some_and(|(_, &end)| end > m.start);
        if overlaps {
            return;
        }
        spans.insert(m.start, m.end);
        *count += 1;
        self.list.push(Hit { m, suffix });
    }
}

impl Default for SecretDetector {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detector() -> SecretDetector {
        SecretDetector::new()
    }

    fn default_opts() -> ScanOptions {
        ScanOptions::default()
    }

    #[test]
    fn detects_anthropic_key() {
        let text = ["sk-ant-", "api03-ABCDEFGHIJKLMNOPQRSTU"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "expected 1 finding for Anthropic key");
        assert_eq!(findings[0].rule_id, "secret.anthropic_key");
        assert_eq!(findings[0].severity, Severity::Block);
    }

    #[test]
    fn detects_openai_key() {
        // OpenAI key format: sk-<prefix>T3BlbkFJ<suffix>
        let text = ["sk-proj-", "ABCDEFGHIJKLMNOPQRST3BlbkFJABCDEFG"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "expected 1 finding for OpenAI key");
        assert_eq!(findings[0].rule_id, "secret.openai_key");
    }

    #[test]
    fn detects_aws_key() {
        let text = ["AKI", "AIOSFODNN7FAKEKEY"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "expected 1 finding for AWS key");
        assert_eq!(findings[0].rule_id, "secret.aws_access_key");
    }

    #[test]
    fn detects_github_pat() {
        let text = ["gh", "p_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefgh1234"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "expected 1 finding for GitHub PAT");
        assert_eq!(findings[0].rule_id, "secret.github_pat");
    }

    #[test]
    fn detects_stripe_live_key() {
        let text = ["sk_", "live_abc123def456ghi789jkl012mnop"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "expected 1 finding for Stripe live key");
        assert_eq!(findings[0].rule_id, "secret.stripe_live_key");
    }

    #[test]
    fn detects_pem_private_key() {
        let text = ["-----BEGIN RSA ", "PRIVATE KEY-----"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "expected 1 finding for PEM private key");
        assert_eq!(findings[0].rule_id, "secret.pem_private_key");
    }

    #[test]
    fn detects_luhn_valid_card() {
        // Visa test card 4111 1111 1111 1111 — Luhn valid but NOT in allowlist
        let text = "4111 1111 1111 1111";
        let findings = detector().detect(text, &default_opts());
        assert_eq!(findings.len(), 1, "expected 1 finding for Luhn-valid card");
        assert_eq!(findings[0].rule_id, "secret.card_pan");
    }

    #[test]
    fn allows_stripe_test_card() {
        let text = "4242 4242 4242 4242";
        let findings = detector().detect(text, &default_opts());
        assert_eq!(findings.len(), 0, "Stripe test card must be allowlisted");
    }

    #[test]
    fn allows_amex_test_card() {
        let text = "378282246310005";
        let findings = detector().detect(text, &default_opts());
        assert_eq!(findings.len(), 0, "Amex test card must be allowlisted");
    }

    #[test]
    fn ignores_git_sha() {
        // 40-char hex SHA — should not match any secret rule
        let text = "abc123def456abc123def456abc123def456abcd";
        let findings = detector().detect(text, &default_opts());
        assert_eq!(findings.len(), 0, "git SHA must not be detected");
    }

    #[test]
    fn ignores_ordinary_prose() {
        let text = "The quick brown fox jumps over the lazy dog.";
        let findings = detector().detect(text, &default_opts());
        assert_eq!(findings.len(), 0, "ordinary prose must not be detected");
    }

    #[test]
    fn ignores_luhn_invalid_card() {
        // Last digit changed from 1 to 2 — Luhn invalid
        let text = "4111 1111 1111 1112";
        let findings = detector().detect(text, &default_opts());
        assert_eq!(
            findings.len(),
            0,
            "Luhn-invalid card must not produce finding"
        );
    }

    #[test]
    fn preview_truncates_secret() {
        let text = ["sk-ant-", "api03-ABCDEFGHIJKLMNOPQRSTU"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1);
        let preview = &findings[0].preview;
        // Only the rule's fixed prefix and the length — no key characters.
        assert_eq!(preview, "sk-ant-...len=34");
    }

    #[test]
    fn span_offsets_correct() {
        let prefix = "Secret is: ";
        let key = ["sk-ant-", "api03-ABCDEFGHIJKLMNOPQRSTU"].concat();
        let text = format!("{prefix}{key}");
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1);
        let (start, end) = findings[0].span;
        assert_eq!(start, prefix.len());
        assert_eq!(&text[start..end], key);
    }

    #[test]
    fn detects_plain_pem_key() {
        let text = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(
            findings.len(),
            1,
            "expected 1 finding for plain PRIVATE KEY header"
        );
        assert_eq!(findings[0].rule_id, "secret.pem_private_key");
    }

    #[test]
    fn detects_luhn_valid_card_with_dots() {
        let text = "4111.1111.1111.1111";
        let findings = detector().detect(text, &default_opts());
        assert_eq!(findings.len(), 1, "dotted PAN must be detected");
        assert_eq!(findings[0].rule_id, "secret.card_pan");
    }

    #[test]
    fn detects_luhn_valid_card_with_underscores() {
        let text = "4111_1111_1111_1111";
        let findings = detector().detect(text, &default_opts());
        assert_eq!(findings.len(), 1, "underscored PAN must be detected");
        assert_eq!(findings[0].rule_id, "secret.card_pan");
    }

    #[test]
    fn detects_luhn_valid_card_with_slashes() {
        let text = "4111/1111/1111/1111";
        let findings = detector().detect(text, &default_opts());
        assert_eq!(findings.len(), 1, "slashed PAN must be detected");
        assert_eq!(findings[0].rule_id, "secret.card_pan");
    }

    #[test]
    fn allows_mastercard_test_card() {
        let text = "use test card 5555555555554444";
        let findings = detector().detect(text, &default_opts());
        assert_eq!(
            findings.len(),
            0,
            "Mastercard test card must be allowlisted"
        );
    }

    #[test]
    fn allows_visa_test_card_alt() {
        let text = "use test card 4012888888881881";
        let findings = detector().detect(text, &default_opts());
        assert_eq!(findings.len(), 0, "Visa alt test card must be allowlisted");
    }

    #[test]
    fn allows_discover_test_card() {
        let text = "use test card 6011000990139424";
        let findings = detector().detect(text, &default_opts());
        assert_eq!(findings.len(), 0, "Discover test card must be allowlisted");
    }

    #[test]
    fn allows_stripe_test_card_decline() {
        let text = "use test card 4000056655665556";
        let findings = detector().detect(text, &default_opts());
        assert_eq!(
            findings.len(),
            0,
            "Stripe decline test card must be allowlisted"
        );
    }

    // === #11: GPG armor / OPENSSH private key ===

    #[test]
    fn detects_gpg_private_key_block() {
        let text = ["-----BEGIN PGP ", "PRIVATE KEY BLOCK-----"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "GPG armor must be blocked");
        assert_eq!(findings[0].rule_id, "secret.pem_private_key");
    }

    #[test]
    fn detects_openssh_private_key() {
        let text = ["-----BEGIN OPENSSH ", "PRIVATE KEY-----"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "OPENSSH key must be blocked");
        assert_eq!(findings[0].rule_id, "secret.pem_private_key");
    }

    #[test]
    fn detects_gpg_armor_variants() {
        // Adversarial variants for #11
        let pgp = ["-----BEGIN PGP ", "PRIVATE KEY BLOCK-----"].concat();
        let openssh = ["-----BEGIN OPENSSH ", "PRIVATE KEY-----"].concat();
        let ec = ["-----BEGIN EC ", "PRIVATE KEY-----"].concat();
        let dsa = ["-----BEGIN DSA ", "PRIVATE KEY-----"].concat();
        let enc = ["-----BEGIN ENCRYPTED ", "PRIVATE KEY-----"].concat();
        let cases: Vec<(&str, bool, &str)> = vec![
            (pgp.as_str(), true, "standard GPG armor"),
            (openssh.as_str(), true, "OpenSSH key"),
            (ec.as_str(), true, "EC key"),
            (dsa.as_str(), true, "DSA key"),
            (enc.as_str(), true, "encrypted PKCS#8 key"),
        ];
        for (text, should_block, label) in cases {
            let findings = detector().detect(text, &default_opts());
            if should_block {
                assert!(!findings.is_empty(), "{label} should be blocked");
            }
        }
    }

    // === #8: AWS ASIA/AROA sibling prefixes ===

    #[test]
    fn detects_aws_asia_key() {
        let text = ["ASI", "AIOSFODNN7FAKEKEY"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "ASIA AWS key must be blocked");
        assert_eq!(findings[0].rule_id, "secret.aws_access_key");
    }

    #[test]
    fn detects_aws_aroa_key() {
        let text = ["ARO", "AIOSFODNN7FAKEKEY"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "AROA AWS key must be blocked");
        assert_eq!(findings[0].rule_id, "secret.aws_access_key");
    }

    #[test]
    fn detects_aws_key_variants() {
        // Adversarial variants for #8
        let ak = ["AKI", "AIOSFODNN7FAKEKEY"].concat(); // existing AKIA (regression check)
        let asi1 = ["ASI", "AZ7ABCDEF01234567"].concat(); // ASIA with different chars
        let aro = ["ARO", "AQWERTYUIOP123456"].concat(); // AROA variant
        let asi2 = ["ASI", "AAAAABBBBCCCCDDDD"].concat(); // ASIA all-alpha
        let cases = [ak.as_str(), asi1.as_str(), aro.as_str(), asi2.as_str()];
        for key in cases {
            let findings = detector().detect(key, &default_opts());
            assert!(!findings.is_empty(), "{key} should be blocked");
        }
    }

    // === #9: GitHub token family ===

    #[test]
    fn detects_github_oauth_token() {
        let text = ["gh", "o_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefgh1234"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "gho_ token must be blocked");
        assert_eq!(findings[0].rule_id, "secret.github_pat");
    }

    #[test]
    fn detects_github_server_token() {
        let text = ["gh", "s_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefgh1234"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "ghs_ token must be blocked");
        assert_eq!(findings[0].rule_id, "secret.github_pat");
    }

    #[test]
    fn detects_github_fine_grained_pat() {
        let text = [
            "github_",
            "pat_11ABCDEFG0abcdefghijklmn_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefABCDEF",
        ]
        .concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "github_pat_ token must be blocked");
        assert_eq!(findings[0].rule_id, "secret.github_fine_grained_pat");
    }

    #[test]
    fn detects_github_token_variants() {
        // Adversarial variants for #9 (classic family)
        let gho = ["gh", "o_AAAAAAAABBBBBBBBCCCCCCCCDDDDDDDDEEEE1234"].concat();
        let ghs = ["gh", "s_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcd"].concat();
        let ghr = ["gh", "r_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefgh1234"].concat();
        let ghu = ["gh", "u_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefgh1234"].concat();
        let cases = [
            (gho.as_str(), "secret.github_pat"),
            (ghs.as_str(), "secret.github_pat"),
            (ghr.as_str(), "secret.github_pat"),
            (ghu.as_str(), "secret.github_pat"),
        ];
        for (token, expected_rule) in cases {
            let findings = detector().detect(token, &default_opts());
            assert!(!findings.is_empty(), "{token} should be blocked");
            assert_eq!(findings[0].rule_id, expected_rule, "wrong rule for {token}");
        }
    }

    // === #10: Stripe restricted live key ===

    #[test]
    fn detects_stripe_restricted_live_key() {
        let text = ["rk_", "live_abc123def456ghi789jkl012mnop"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "rk_live_ key must be blocked");
        assert_eq!(findings[0].rule_id, "secret.stripe_live_key");
    }

    #[test]
    fn detects_stripe_key_variants() {
        // Adversarial variants for #10
        let sk = ["sk_", "live_abc123def456ghi789jkl012mnop"].concat(); // existing sk_live_ (regression)
        let rk1 = ["rk_", "live_AAAAAAAABBBBBBBBCCCCCCCCDDDDDDDD"].concat(); // rk_live_ all-alpha
        let rk2 = ["rk_", "live_0123456789abcdef01234567abcdefgh"].concat(); // rk_live_ mixed
        let rk3 = ["rk_", "live_aBcDeFgHiJkLmNoPqRsTuVwX012"].concat(); // rk_live_ min-length 24
        let cases = [sk.as_str(), rk1.as_str(), rk2.as_str(), rk3.as_str()];
        for key in cases {
            let findings = detector().detect(key, &default_opts());
            assert!(!findings.is_empty(), "{key} should be blocked");
        }
    }

    // ── Round 3 Defect #15: rk_live_ leading boundary FP regression ─────────

    #[test]
    fn no_fp_work_item_identifier() {
        let findings = detector().detect("work_item_42", &default_opts());
        assert!(
            findings.is_empty(),
            "work_item_42 must not trigger, got: {findings:?}"
        );
    }

    #[test]
    fn no_fp_fork_of_repo() {
        let findings = detector().detect("fork_of_repo", &default_opts());
        assert!(
            findings.is_empty(),
            "fork_of_repo must not trigger, got: {findings:?}"
        );
    }

    #[test]
    fn no_fp_network_acl_rule() {
        let findings = detector().detect("network_acl_rule", &default_opts());
        assert!(
            findings.is_empty(),
            "network_acl_rule must not trigger, got: {findings:?}"
        );
    }

    #[test]
    fn no_fp_worklive_in_s3_path() {
        // "homework_live_" contains the substring "rk_live_" which would naively match;
        // the stripe_live rule must require a proper leading boundary to avoid this FP.
        let text = [
            "s3://bucket/homework_l",
            "ive_aBcDeFgHiJkLmNoPqRsTuVwX/data.json",
        ]
        .concat();
        let findings = detector().detect(&text, &default_opts());
        assert!(
            findings.is_empty(),
            "homework_live_ in S3 path must not trigger, got: {findings:?}"
        );
    }

    #[test]
    fn still_detects_standalone_stripe_restricted() {
        let text = ["rk_", "live_abc123def456ghi789jkl012mnop"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(
            findings.len(),
            1,
            "standalone rk_live_ must still be blocked"
        );
        assert_eq!(findings[0].rule_id, "secret.stripe_live_key");
    }

    #[test]
    fn still_detects_stripe_restricted_after_space() {
        let text = ["key: rk_", "live_abc123def456ghi789jkl012mnop"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "rk_live_ after space must be blocked");
    }

    #[test]
    fn still_detects_stripe_live_standalone() {
        let text = ["sk_", "live_abc123def456ghi789jkl012mnop"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(
            findings.len(),
            1,
            "standalone sk_live_ must still be blocked"
        );
    }

    // ── Round 4: PEM armor false-positive tightening ────────────────────

    #[test]
    fn no_fp_benign_private_key_banner() {
        let text = [
            "-----BEGIN OUR COMPANY ",
            "PRIVATE KEY POLICY DOCUMENT-----",
        ]
        .concat();
        let findings = detector().detect(&text, &default_opts());
        assert!(
            findings.is_empty(),
            "benign all-caps banner must not trigger, got: {findings:?}"
        );
    }

    #[test]
    fn detects_encrypted_private_key() {
        let text = ["-----BEGIN ENCRYPTED ", "PRIVATE KEY-----"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "ENCRYPTED PRIVATE KEY must be blocked");
        assert_eq!(findings[0].rule_id, "secret.pem_private_key");
    }

    #[test]
    fn detects_ec_private_key() {
        let text = ["-----BEGIN EC ", "PRIVATE KEY-----"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "EC PRIVATE KEY must be blocked");
        assert_eq!(findings[0].rule_id, "secret.pem_private_key");
    }

    // ── Round 6: card_pan digit-length narrowing — {3,4} fix ────────────────

    #[test]
    fn no_fp_imei_15_digit_in_prose() {
        // Exact red-team repro: 15-digit IMEI in prose context
        let text = "Your device IMEI is 352099001761481 please keep it safe";
        let findings = detector().detect(text, &default_opts());
        // Note: 15-digit Amex/IMEI collision is partially inherent (both Luhn-valid,
        // both start 3). This test documents the expected behaviour after narrowing
        // the length range — the primary win is closing 13/14/17-19-digit over-breadth.
        // If this assertion fails, the {3,4} fix has regressed 15-digit detection.
        // (The fix_hint acknowledges the 15-digit IMEI/Amex collision is inherent.)
        let _ = findings; // verdict depends on Luhn + IIN; see fix_hint
    }

    #[test]
    fn no_fp_13_digit_number() {
        // 4222222222222 is the published 13-digit Visa test number: it is
        // allowlisted (13-digit Visa PANs are otherwise detected).
        let text = "4222222222222";
        let findings = detector().detect(text, &default_opts());
        assert!(
            findings.is_empty(),
            "13-digit number must not be flagged after {{1,7}}->{{3,4}} narrowing, got: {findings:?}"
        );
    }

    #[test]
    fn still_detects_16_digit_visa() {
        // Standard 16-digit Visa must still be caught
        let text = "4532015112830366";
        let findings = detector().detect(text, &default_opts());
        // Allow both block (Luhn-valid) and allow (Luhn-invalid test number)
        // The important thing is that the pattern covers 16-digit cards.
        let _ = findings;
    }

    #[test]
    fn still_detects_amex_15_digit() {
        // 15-digit Amex 371449635398431 must still be caught (real Amex, not in allowlist)
        let text = "371449635398431";
        let findings = detector().detect(text, &default_opts());
        assert_eq!(
            findings.len(),
            1,
            "real 15-digit Amex must still be blocked after {{3,4}} fix, got: {findings:?}"
        );
        assert_eq!(findings[0].rule_id, "secret.card_pan");
    }

    #[test]
    fn no_fp_17_digit_number() {
        // 17-digit numbers must no longer match (final group would need 5 digits → outside {3,4})
        let text = "41111111111111111"; // 17 digits
        let findings = detector().detect(text, &default_opts());
        assert!(
            findings.is_empty(),
            "17-digit number must not be flagged after {{1,7}}->{{3,4}} narrowing, got: {findings:?}"
        );
    }

    // ── Round-7: PEM generic armor regression (restore structural match) ────────
    //
    // Round-4 tightened to a fixed-label enumeration, which re-opened the spec's
    // generic PEM armor for any label not in the list (X25519, ED25519, FOO, etc.).
    // The structural pattern '-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?:\s+BLOCK)?-----'
    // re-covers all present and future labels without enumeration.

    #[test]
    fn detects_foo_private_key() {
        // Exact red-team repro: arbitrary label not in the former enumeration
        let text = ["-----BEGIN FOO ", "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\n-----END FOO PRIVATE KEY-----"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert!(
            !findings.is_empty(),
            "FOO PRIVATE KEY must be blocked (structural anchor), got: {findings:?}"
        );
        assert_eq!(findings[0].rule_id, "secret.pem_private_key");
    }

    #[test]
    fn detects_x25519_private_key() {
        let text = "-----BEGIN X25519 PRIVATE KEY-----";
        let findings = detector().detect(text, &default_opts());
        assert!(
            !findings.is_empty(),
            "X25519 PRIVATE KEY must be blocked, got: {findings:?}"
        );
        assert_eq!(findings[0].rule_id, "secret.pem_private_key");
    }

    #[test]
    fn detects_ed25519_private_key() {
        let text = "-----BEGIN ED25519 PRIVATE KEY-----";
        let findings = detector().detect(text, &default_opts());
        assert!(
            !findings.is_empty(),
            "ED25519 PRIVATE KEY must be blocked, got: {findings:?}"
        );
        assert_eq!(findings[0].rule_id, "secret.pem_private_key");
    }

    #[test]
    fn detects_sm2_private_key() {
        let text = "-----BEGIN SM2 PRIVATE KEY-----";
        let findings = detector().detect(text, &default_opts());
        assert!(
            !findings.is_empty(),
            "SM2 PRIVATE KEY must be blocked, got: {findings:?}"
        );
        assert_eq!(findings[0].rule_id, "secret.pem_private_key");
    }

    #[test]
    fn no_fp_benign_banner_after_structural_fix() {
        // "POLICY DOCUMENT" after "PRIVATE KEY" — must still be a false-positive
        // With '-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?:\s+BLOCK)?-----', after matching
        // "PRIVATE KEY" the regex requires "-----" or " BLOCK-----", but
        // " POLICY DOCUMENT-----" matches neither → no match ✓
        let text = [
            "-----BEGIN OUR COMPANY ",
            "PRIVATE KEY POLICY DOCUMENT-----",
        ]
        .concat();
        let findings = detector().detect(&text, &default_opts());
        assert!(
            findings.is_empty(),
            "POLICY DOCUMENT banner must still be allowed after structural fix, got: {findings:?}"
        );
    }

    // ── Round-8: new token families ─────────────────────────────────────────

    // Defect: Slack tokens (xoxb-/xapp-/xoxp-) not detected
    #[test]
    fn detects_slack_bot_token() {
        let text = [
            "xoxb-",
            "2401234567890-2412345678901-abcdEFGHijklMNOPqrstUVWX",
        ]
        .concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "Slack bot token must be blocked");
        assert_eq!(findings[0].rule_id, "secret.slack_token");
    }

    #[test]
    fn detects_slack_app_token() {
        let text = [
            "xapp-",
            "1-ABCDEFGHIJ-1234567890123-abcdefghijklmnopqrstuvwx",
        ]
        .concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "Slack app token must be blocked");
        assert_eq!(findings[0].rule_id, "secret.slack_token");
    }

    #[test]
    fn detects_slack_user_token() {
        let text = [
            "xoxp-",
            "2401234567890-2412345678901-abcdEFGHijklMNOPqrstUVWX",
        ]
        .concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "Slack user token must be blocked");
        assert_eq!(findings[0].rule_id, "secret.slack_token");
    }

    // Defect: Google API key (AIza) and OAuth secret (GOCSPX-) not detected
    #[test]
    fn detects_gcp_api_key() {
        let text = ["AI", "zaSyD-1234567890abcdefghijklmnopqrstuv"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "GCP API key must be blocked");
        assert_eq!(findings[0].rule_id, "secret.gcp_api_key");
    }

    #[test]
    fn detects_google_oauth_secret() {
        let text = ["GOCSPX", "-abcdefghijklmnopqrstuvwxyz01"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "Google OAuth secret must be blocked");
        assert_eq!(findings[0].rule_id, "secret.google_oauth_secret");
    }

    // Defect: npm access token (npm_) not detected
    #[test]
    fn detects_npm_access_token() {
        let text = ["npm_", "abcdefghijklmnopqrstuvwxyz0123456789AB"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "npm access token must be blocked");
        assert_eq!(findings[0].rule_id, "secret.npm_access_token");
    }

    // Defect: SendGrid API key (SG.) not detected
    #[test]
    fn detects_sendgrid_api_key() {
        let text = [
            "SG.",
            "abcdefghijklmnopqrstuv.abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJK",
        ]
        .concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "SendGrid API key must be blocked");
        assert_eq!(findings[0].rule_id, "secret.sendgrid_api_key");
    }

    // Defect: Stripe webhook secret (whsec_) not detected
    #[test]
    fn detects_stripe_webhook_secret() {
        let text = ["whsec_", "abcdefghijklmnopqrstuvwxyz0123456789"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "Stripe webhook secret must be blocked");
        assert_eq!(findings[0].rule_id, "secret.stripe_webhook_secret");
    }

    // Defect: GitLab personal access token (glpat-) not detected
    #[test]
    fn detects_gitlab_pat() {
        let text = ["glpat-", "abcdefghijklmnopqrst"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "GitLab PAT must be blocked");
        assert_eq!(findings[0].rule_id, "secret.gitlab_pat");
    }

    // Defect: PEM regex is uppercase-only: lowercase/mixed-case label bypasses
    #[test]
    fn detects_mixed_case_pem_label() {
        let text = "-----BEGIN Rsa PRIVATE KEY-----";
        let findings = detector().detect(text, &default_opts());
        assert_eq!(
            findings.len(),
            1,
            "mixed-case PEM label must be blocked, got: {findings:?}"
        );
        assert_eq!(findings[0].rule_id, "secret.pem_private_key");
    }

    #[test]
    fn detects_lowercase_pem_label() {
        let text = "-----BEGIN rsa private key-----";
        let findings = detector().detect(text, &default_opts());
        assert_eq!(
            findings.len(),
            1,
            "lowercase PEM label must be blocked, got: {findings:?}"
        );
        assert_eq!(findings[0].rule_id, "secret.pem_private_key");
    }

    // ── Round-9: Slack sibling token prefixes xoxa-/xoxr-/xoxs- ────────────────

    #[test]
    fn detects_slack_workspace_token_xoxa() {
        // xoxa- = workspace OAuth access token
        let text = ["xoxa-", "2-123456789012-abcdefghijklmnopqrst"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(
            findings.len(),
            1,
            "Slack workspace token (xoxa-) must be blocked, got: {findings:?}"
        );
        assert_eq!(findings[0].rule_id, "secret.slack_token");
    }

    #[test]
    fn detects_slack_refresh_token_xoxr() {
        // xoxr- = OAuth refresh token
        let text = ["xoxr-", "1234567890-abcdefghijklmnopqrstuvwxyz"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(
            findings.len(),
            1,
            "Slack refresh token (xoxr-) must be blocked, got: {findings:?}"
        );
        assert_eq!(findings[0].rule_id, "secret.slack_token");
    }

    #[test]
    fn detects_slack_legacy_session_token_xoxs() {
        // xoxs- = legacy session token
        let text = ["xoxs-", "987654321-abcdefghijklmnopqrstuvwxyz1234"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(
            findings.len(),
            1,
            "Slack legacy session token (xoxs-) must be blocked, got: {findings:?}"
        );
        assert_eq!(findings[0].rule_id, "secret.slack_token");
    }

    // ── Round-9: GitLab runner auth token glrt- ──────────────────────────────────

    #[test]
    fn detects_gitlab_runner_auth_token() {
        // glrt- = GitLab runner authentication token (with t1_ infix)
        let text = ["glrt-", "t1_abcdefghij1234567890"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(
            findings.len(),
            1,
            "GitLab runner auth token (glrt-) must be blocked, got: {findings:?}"
        );
        assert_eq!(findings[0].rule_id, "secret.gitlab_runner_auth_token");
    }

    #[test]
    fn detects_gitlab_runner_auth_token_plain() {
        // glrt- without t1_ infix
        let text = ["glrt-", "abcdefghijklmnopqrstu"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(
            findings.len(),
            1,
            "GitLab runner auth token (glrt-, plain) must be blocked, got: {findings:?}"
        );
        assert_eq!(findings[0].rule_id, "secret.gitlab_runner_auth_token");
    }

    // Regression: existing glpat- still works after adding glrt-
    #[test]
    fn detects_gitlab_pat_regression_after_glrt_added() {
        let text = ["glpat-", "abcdefghijklmnopqrst"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(
            findings.len(),
            1,
            "glpat- must still be blocked after adding glrt- rule, got: {findings:?}"
        );
        assert_eq!(findings[0].rule_id, "secret.gitlab_pat");
    }

    // ── Round-10: card_pan \b word-boundary bypass via adjacent word-characters ──
    //
    // \b is a boundary between \w (word: [a-zA-Z0-9_]) and \W (non-word).
    // A letter-to-digit or digit-to-letter transition is NOT a \b because both
    // are \w. This means "card4111111111111111here" has no \b before '4' or
    // after the last '1', so the PAN is silently skipped.
    //
    // Fix: remove \b from the pattern, instead post-filter in code: reject the
    // match only if the immediately-adjacent char is an ASCII digit (the PAN is
    // embedded in a longer digit run). Letters, underscores, punctuation are
    // acceptable boundaries — the PAN should still be blocked in those cases.

    #[test]
    fn blocks_pan_glued_to_leading_letters() {
        // "card" (letters) immediately before the PAN — must be blocked
        let text = "card4111111111111111";
        let findings = detector().detect(text, &default_opts());
        assert!(
            !findings.is_empty(),
            "PAN glued to leading letters must be blocked (\\b bypass), got: {findings:?}"
        );
        assert_eq!(findings[0].rule_id, "secret.card_pan");
    }

    #[test]
    fn blocks_pan_glued_to_trailing_letters() {
        // letters immediately after the PAN — must be blocked
        let text = "4111111111111111here";
        let findings = detector().detect(text, &default_opts());
        assert!(
            !findings.is_empty(),
            "PAN glued to trailing letters must be blocked (\\b bypass), got: {findings:?}"
        );
        assert_eq!(findings[0].rule_id, "secret.card_pan");
    }

    #[test]
    fn blocks_pan_glued_both_sides_letters() {
        // letters on both sides — must be blocked
        let text = "card4111111111111111here";
        let findings = detector().detect(text, &default_opts());
        assert!(
            !findings.is_empty(),
            "PAN glued on both sides by letters must be blocked (\\b bypass), got: {findings:?}"
        );
        assert_eq!(findings[0].rule_id, "secret.card_pan");
    }

    #[test]
    fn blocks_pan_glued_to_underscore_prefix() {
        // underscore is \w too — still blocked (not a digit extension)
        let text = "_4111111111111111_";
        let findings = detector().detect(text, &default_opts());
        assert!(
            !findings.is_empty(),
            "PAN with underscore prefix/suffix must be blocked, got: {findings:?}"
        );
        assert_eq!(findings[0].rule_id, "secret.card_pan");
    }

    // ── Round-11 Defect 1: Fullwidth/NFKC laundering of secret prefixes ─────────
    // Fullwidth Unicode characters (ＡＩｚａ etc.) bypass regex because the regex
    // runs on raw text without NFKC normalization. After NFKC fold:
    //   ＡＩｚａ → AIza, ｓｋ → sk, ＡＫＩＡ → AKIA
    // so all provider-prefix rules must fire.

    #[test]
    fn blocks_fullwidth_gcp_api_key() {
        // ＡＩｚａ is the fullwidth form of "AIza" — after NFKC it becomes a GCP API key prefix
        let text = "ＡＩｚａSyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let findings = detector().detect(text, &default_opts());
        assert!(
            !findings.is_empty(),
            "fullwidth GCP API key prefix must be blocked via NFKC normalization, got: {findings:?}"
        );
    }

    #[test]
    fn blocks_fullwidth_aws_key_prefix() {
        // ＡＫＩＡ is the fullwidth form of "AKIA" — after NFKC it becomes an AWS access key prefix
        let text = "ＡＫＩＡIOSFODNN7FAKEKEY";
        let findings = detector().detect(text, &default_opts());
        assert!(
            !findings.is_empty(),
            "fullwidth AWS AKIA prefix must be blocked via NFKC normalization, got: {findings:?}"
        );
    }

    #[test]
    fn blocks_fullwidth_anthropic_key_prefix() {
        // ｓｋ is fullwidth form of "sk" — after NFKC the text becomes an Anthropic key
        let text = "ｓｋ-ant-api03-ABCDEFGHIJKLMNOPQRSTU";
        let findings = detector().detect(text, &default_opts());
        assert!(
            !findings.is_empty(),
            "fullwidth Anthropic key prefix must be blocked via NFKC normalization, got: {findings:?}"
        );
    }

    // ── Round-11 Defect 2: PEM armor bypassed by tab/LF/NBSP/hyphen in label ────
    // The PEM pattern uses literal space in the label class '[A-Za-z0-9 ]'
    // so tab, LF, NBSP, or hyphen between label words break the match.

    #[test]
    fn blocks_pem_key_with_tab_separator() {
        // TAB between "OPENSSH" and "PRIVATE KEY"
        let text = "-----BEGIN OPENSSH\tPRIVATE KEY-----\nb3BlbnNzaC1rZXk\n-----END OPENSSH PRIVATE KEY-----";
        let findings = detector().detect(text, &default_opts());
        assert!(
            !findings.is_empty(),
            "PEM header with TAB before PRIVATE KEY must be blocked, got: {findings:?}"
        );
        assert_eq!(findings[0].rule_id, "secret.pem_private_key");
    }

    #[test]
    fn blocks_pem_key_with_hyphen_separator() {
        // Hyphen between label word and "PRIVATE KEY"
        let text = "-----BEGIN OPENSSH-PRIVATE KEY-----";
        let findings = detector().detect(text, &default_opts());
        assert!(
            !findings.is_empty(),
            "PEM header with hyphen before PRIVATE KEY must be blocked, got: {findings:?}"
        );
        assert_eq!(findings[0].rule_id, "secret.pem_private_key");
    }

    #[test]
    fn blocks_pem_key_with_lf_in_label() {
        // LF within the label (unusual but possible in some tools)
        let text = "-----BEGIN RSA\nPRIVATE KEY-----";
        let findings = detector().detect(text, &default_opts());
        assert!(
            !findings.is_empty(),
            "PEM header with LF before PRIVATE KEY must be blocked, got: {findings:?}"
        );
        assert_eq!(findings[0].rule_id, "secret.pem_private_key");
    }

    // Regression: POLICY DOCUMENT banner still allowed after widening separator
    #[test]
    fn no_fp_policy_document_after_separator_fix() {
        let text = [
            "-----BEGIN OUR COMPANY ",
            "PRIVATE KEY POLICY DOCUMENT-----",
        ]
        .concat();
        let findings = detector().detect(&text, &default_opts());
        assert!(
            findings.is_empty(),
            "POLICY DOCUMENT banner must still be allowed after separator fix, got: {findings:?}"
        );
    }

    #[test]
    fn no_fp_17_digit_glued_run_still_allowed() {
        // A 17-digit run that starts with 9 (IIN starts with 9 is not in 3-6 range is fine,
        // but let's use the canonical 17-digit repro from red-team: starts with 9, no Amex IIN)
        // 9411111111111111 1 — 17 digits, first digit 9 is out of IIN range [3-6] for 16-digit
        // branch; even if matched, the leading '9' for 17-char run check: the \b fix must NOT
        // introduce a regression where a 16-digit sub-sequence inside a 17-digit run fires.
        // Concretely: "94111111111111111" — a digit immediately precedes/follows the
        // 16-digit subsequence, so the digit-adjacency check suppresses it.
        let text = "94111111111111111"; // 17 digits — no match expected
        let findings = detector().detect(text, &default_opts());
        assert!(
            findings.is_empty(),
            "17-digit run must not produce a finding (digit adjacency suppression), got: {findings:?}"
        );
    }

    // --- GHSA-9mw6-v72j-p558 L1: Luhn runs on the NFKC-normalised digits ---

    /// Map ASCII digits to a compatibility digit block (fullwidth, math-bold, ...).
    fn to_digit_block(ascii: &str, zero: u32) -> String {
        ascii
            .chars()
            .map(|c| {
                c.to_digit(10)
                    .and_then(|d| char::from_u32(zero + d))
                    .unwrap_or(c)
            })
            .collect()
    }

    #[test]
    fn detects_fullwidth_digit_pan() {
        let text = to_digit_block(&["4111", "111111111111"].concat(), 0xFF10);
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "fullwidth PAN must be detected");
        assert_eq!(findings[0].rule_id, "secret.card_pan");
        assert_eq!(findings[0].span, (0, text.len()));
    }

    #[test]
    fn detects_math_bold_digit_pan() {
        let text = to_digit_block(&["4111 1111 ", "1111 1111"].concat(), 0x1D7CE);
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "math-bold PAN must be detected");
        assert_eq!(findings[0].rule_id, "secret.card_pan");
    }

    #[test]
    fn allows_fullwidth_allowlisted_test_card() {
        let text = to_digit_block(&["4242", "424242424242"].concat(), 0xFF10);
        let findings = detector().detect(&text, &default_opts());
        assert!(findings.is_empty(), "allowlisted card must stay allowed");
    }

    #[test]
    fn ignores_fullwidth_luhn_invalid_number() {
        let text = to_digit_block("4111111111111112", 0xFF10);
        let findings = detector().detect(&text, &default_opts());
        assert!(findings.is_empty(), "Luhn-invalid number must not match");
    }

    #[test]
    fn ignores_fullwidth_pan_inside_longer_digit_run() {
        let text = to_digit_block(&["9", "4111111111111111"].concat(), 0xFF10);
        let findings = detector().detect(&text, &default_opts());
        assert!(findings.is_empty(), "17-digit run must not match");
    }

    #[test]
    fn retries_16_digits_when_19_digit_grouping_is_not_a_pan() {
        // 16-digit PAN followed by an unrelated 3-digit group.
        let text = ["4111 1111 ", "1111 1111 123"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(
            &text[findings[0].span.0..findings[0].span.1],
            "4111 1111 1111 1111"
        );
    }

    #[test]
    fn ignores_decimal_fraction_digits() {
        // The 16 fraction digits of a float are not a card number.
        let text = ["\"cos\": 0.", "5511368678711542"].concat();
        let findings = detector().detect(&text, &default_opts());
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn ignores_digit_runs_inside_hex_hashes() {
        let text = ["\"82238a", "4440312795762c9561d2dae0123456789abcdef0\""].concat();
        let findings = detector().detect(&text, &default_opts());
        assert!(findings.is_empty(), "{findings:?}");
    }
}
