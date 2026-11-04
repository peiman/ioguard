use serde::{Deserialize, Serialize};

/// The verdict of a scan: the maximum severity finding determines the verdict.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Allow,
    Warn,
    Block,
}

/// Severity of a finding.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Warn,
    Block,
}

/// Direction the scan applies to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Input,
    Output,
    Both,
}

/// Category of a finding.
///
/// `#[non_exhaustive]`: new detector categories are added over time, so match
/// with a wildcard arm. (`Verdict` and `Severity` stay exhaustive on purpose:
/// a consumer's verdict mapping must be total, never a fall-through to allow.)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Category {
    Secret,
    UnicodeTags,
    ZeroWidth,
    Bidi,
    Homoglyph,
    SpecialToken,
    /// Input encoding problems (e.g. invalid UTF-8). Always reported by
    /// `scan_bytes`, independent of `enabled_categories` — fail-closed.
    Encoding,
    /// C0/C1 control characters (terminal escapes, bare CR, NUL, ...).
    Control,
    /// Resource limits hit (input too large, findings truncated). Always
    /// reported, independent of `enabled_categories`.
    Limits,
}

/// A single detection finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub category: Category,
    pub severity: Severity,
    pub direction: Direction,
    /// Byte offsets (start, end) into the scanned text.
    pub span: (usize, usize),
    /// First 8 chars + "..." — NEVER the full secret.
    pub preview: String,
}

/// The result of a scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
    pub stats: Stats,
}

/// Scan statistics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stats {
    pub bytes_scanned: usize,
    pub findings_count: usize,
    pub duration_us: u64,
}

/// Options controlling the scan.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub direction: Direction,
    pub enabled_categories: Vec<Category>,
    /// BCP 47 locale tag; affects bidi rule exemption for RTL locales.
    pub locale: Option<String>,
    /// Maximum input size in bytes. Longer input is scanned only up to this
    /// size and blocked with `limits.input_too_large`. `usize::MAX` disables.
    pub max_input_bytes: usize,
    /// Maximum findings kept per rule id; the rest are replaced by one
    /// `limits.findings_truncated` summary finding. `usize::MAX` disables.
    pub max_findings_per_rule: usize,
    /// Tag names of the deployment's own envelope / tool markup. An open or
    /// close tag with one of these names in untrusted input (any case or
    /// spacing) is blocked as `special_token.delimiter`. Defaults to
    /// [`DEFAULT_DEPLOYMENT_DELIMITERS`]; set the full list to replace them.
    pub deployment_delimiters: Vec<String>,
    /// Hosts a look-alike of which is blocked as `homoglyph.host_confusable`
    /// (same UTS #39 skeleton, different host). Defaults to
    /// [`DEFAULT_TRUSTED_HOSTS`].
    pub trusted_hosts: Vec<String>,
    /// Words whose whole-word confusable spoofs (math-bold, fullwidth,
    /// single-script Cyrillic, ...) are blocked by the homoglyph detector.
    /// Defaults to [`DEFAULT_HIGH_VALUE_TARGETS`].
    pub high_value_targets: Vec<String>,
}

/// Default [`ScanOptions::trusted_hosts`].
pub const DEFAULT_TRUSTED_HOSTS: &[&str] = &[
    "github.com",
    "anthropic.com",
    "claude.ai",
    "slack.com",
    "googleapis.com",
    "google.com",
    "amazonaws.com",
    "openai.com",
    "npmjs.com",
    "pypi.org",
    "crates.io",
];

/// Default [`ScanOptions::high_value_targets`]: brand / security words.
pub const DEFAULT_HIGH_VALUE_TARGETS: &[&str] = &[
    "account",
    "amazon",
    "apple",
    "bank",
    "google",
    "login",
    "microsoft",
    "netflix",
    "password",
    "paypal",
    "secure",
    "signin",
    "token",
    "verify",
];

fn to_owned_list(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

/// Default [`ScanOptions::deployment_delimiters`]: Claude tool-use markup
/// and common names for the envelope that wraps untrusted text.
pub const DEFAULT_DEPLOYMENT_DELIMITERS: &[&str] = &[
    "system",
    "function_calls",
    "invoke",
    "function_results",
    "untrusted_input",
    "user_message",
    "user_input",
];

/// [`DEFAULT_DEPLOYMENT_DELIMITERS`] as owned strings.
pub fn default_deployment_delimiters() -> Vec<String> {
    to_owned_list(DEFAULT_DEPLOYMENT_DELIMITERS)
}

/// Default for [`ScanOptions::max_input_bytes`]: 1 MiB.
pub const DEFAULT_MAX_INPUT_BYTES: usize = 1024 * 1024;
/// Default for [`ScanOptions::max_findings_per_rule`].
pub const DEFAULT_MAX_FINDINGS_PER_RULE: usize = 32;

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            direction: Direction::Both,
            enabled_categories: vec![
                Category::Secret,
                Category::UnicodeTags,
                Category::ZeroWidth,
                Category::Bidi,
                Category::Homoglyph,
                Category::SpecialToken,
                Category::Control,
            ],
            locale: None,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_findings_per_rule: DEFAULT_MAX_FINDINGS_PER_RULE,
            deployment_delimiters: default_deployment_delimiters(),
            trusted_hosts: to_owned_list(DEFAULT_TRUSTED_HOSTS),
            high_value_targets: to_owned_list(DEFAULT_HIGH_VALUE_TARGETS),
        }
    }
}

impl ScanOptions {
    /// Returns true if the given category is enabled in these options.
    pub fn category_enabled(&self, category: &Category) -> bool {
        self.enabled_categories.contains(category)
    }
}

/// Derive the verdict from a list of findings.
pub fn findings_to_verdict(findings: &[Finding]) -> Verdict {
    let max_severity = findings.iter().map(|f| &f.severity).max();
    match max_severity {
        None => Verdict::Allow,
        Some(Severity::Warn) => Verdict::Warn,
        Some(Severity::Block) => Verdict::Block,
    }
}

/// Truncate a matched secret to a safe preview: first 8 chars + "..."
pub fn make_preview(matched: &str) -> String {
    let chars: String = matched.chars().take(8).collect();
    format!("{chars}...")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_serializes_lowercase() {
        assert_eq!(serde_json::to_string(&Verdict::Allow).unwrap(), "\"allow\"");
        assert_eq!(serde_json::to_string(&Verdict::Warn).unwrap(), "\"warn\"");
        assert_eq!(serde_json::to_string(&Verdict::Block).unwrap(), "\"block\"");
    }

    #[test]
    fn severity_ordering() {
        assert!(Severity::Block > Severity::Warn);
    }

    #[test]
    fn default_scan_options() {
        let opts = ScanOptions::default();
        assert_eq!(opts.direction, Direction::Both);
        assert!(opts.category_enabled(&Category::Secret));
        assert!(opts.category_enabled(&Category::UnicodeTags));
        assert!(opts.category_enabled(&Category::ZeroWidth));
        assert!(opts.category_enabled(&Category::Bidi));
        assert!(opts.category_enabled(&Category::Homoglyph));
        assert!(opts.category_enabled(&Category::SpecialToken));
        assert!(opts.category_enabled(&Category::Control));
        assert!(opts.locale.is_none());
    }

    #[test]
    fn findings_to_verdict_empty() {
        assert_eq!(findings_to_verdict(&[]), Verdict::Allow);
    }

    #[test]
    fn findings_to_verdict_block() {
        let f = Finding {
            rule_id: "test".to_string(),
            category: Category::Secret,
            severity: Severity::Block,
            direction: Direction::Both,
            span: (0, 10),
            preview: "12345678...".to_string(),
        };
        assert_eq!(findings_to_verdict(&[f]), Verdict::Block);
    }

    #[test]
    fn make_preview_truncates() {
        let secret = ["sk-ant-", "api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ"].concat();
        let preview = make_preview(&secret);
        assert_eq!(preview, "sk-ant-a...");
        assert!(preview.len() <= 11);
    }
}
