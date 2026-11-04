use regex::Regex;
use serde::Deserialize;
use std::path::Path;
use thiserror::Error;

/// Error type for ruleset loading.
#[derive(Debug, Error)]
pub enum RulesetError {
    #[error("failed to read ruleset file: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse ruleset TOML: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("failed to compile regex for rule '{id}': {error}")]
    Regex { id: String, error: regex::Error },
}

/// A single rule definition as read from TOML.
#[derive(Debug, Deserialize)]
pub struct RuleDefinition {
    pub id: String,
    pub category: String,
    pub severity: String,
    pub direction: String,
    pub pattern: String,
    pub description: String,
    #[serde(default)]
    pub luhn_validate: bool,
    #[serde(default)]
    pub allowlist: Vec<String>,
    /// "regex" (default) or "builtin" (detection handled by Rust code).
    #[serde(default = "default_detect_mode")]
    pub detect_mode: String,
    /// Secret rules: the fixed, non-secret prefix shown in previews
    /// (e.g. "sk-ant-"); previews never include the variable part.
    #[serde(default)]
    pub preview_prefix: Option<String>,
    /// Reject a match without any uppercase letter: random key bodies always
    /// have one, hyphenated lowercase prose that fits the shape does not.
    #[serde(default)]
    pub require_uppercase: bool,
    /// Downgrade to warn when the regex group `secret` is a placeholder
    /// (password, changeme, <token>, ${VAR}, YOUR_...).
    #[serde(default)]
    pub placeholder_warn: bool,
    /// Distinctive-prefix secret rules: also run on the squeezed, rot13 and
    /// reversed copies of the text (`<id>.squeezed` / `<id>.encoded`).
    #[serde(default)]
    pub squeeze: bool,
}

fn default_detect_mode() -> String {
    "regex".to_string()
}

/// Container for TOML deserialization (the file has a `[[rules]]` array).
#[derive(Debug, Deserialize)]
struct RulesetFile {
    rules: Vec<RuleDefinition>,
}

/// A compiled rule: the definition with an optional pre-compiled regex.
/// Builtin rules have `regex = None`; regex-driven rules have `regex = Some(...)`.
#[derive(Debug)]
pub struct CompiledRule {
    pub definition: RuleDefinition,
    pub regex: Option<Regex>,
}

/// A loaded and compiled ruleset.
#[derive(Debug)]
pub struct Ruleset {
    pub rules: Vec<CompiledRule>,
}

impl Ruleset {
    /// Load rules from all `*.toml` files in the given directory.
    pub fn load_from_dir(path: &Path) -> Result<Self, RulesetError> {
        let mut rules = Vec::new();
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            let file_path = entry.path();
            if file_path.extension().map(|e| e == "toml").unwrap_or(false) {
                let content = std::fs::read_to_string(&file_path)?;
                let rule_file: RulesetFile = toml::from_str(&content)?;
                for def in rule_file.rules {
                    let regex = if def.detect_mode == "builtin" {
                        None
                    } else {
                        Some(Regex::new(&def.pattern).map_err(|e| RulesetError::Regex {
                            id: def.id.clone(),
                            error: e,
                        })?)
                    };
                    rules.push(CompiledRule {
                        definition: def,
                        regex,
                    });
                }
            }
        }
        Ok(Self { rules })
    }

    /// Load the default rules embedded at compile time.
    pub fn default_rules() -> Result<Self, RulesetError> {
        // Embed all rule files at compile time so the binary is self-contained.
        const SECRET_TOML: &str = include_str!("../../../rules/secret.toml");
        const UNICODE_TAGS_TOML: &str = include_str!("../../../rules/unicode_tags.toml");
        const ZERO_WIDTH_TOML: &str = include_str!("../../../rules/zero_width.toml");
        const BIDI_TOML: &str = include_str!("../../../rules/bidi.toml");
        const HOMOGLYPH_TOML: &str = include_str!("../../../rules/homoglyph.toml");
        const SPECIAL_TOKEN_TOML: &str = include_str!("../../../rules/special_token.toml");
        const ENCODING_TOML: &str = include_str!("../../../rules/encoding.toml");
        const LIMITS_TOML: &str = include_str!("../../../rules/limits.toml");
        const CONTROL_TOML: &str = include_str!("../../../rules/control.toml");

        let toml_sources = [
            SECRET_TOML,
            UNICODE_TAGS_TOML,
            ZERO_WIDTH_TOML,
            BIDI_TOML,
            HOMOGLYPH_TOML,
            SPECIAL_TOKEN_TOML,
            ENCODING_TOML,
            LIMITS_TOML,
            CONTROL_TOML,
        ];
        let mut rules = Vec::new();

        for source in &toml_sources {
            let rule_file: RulesetFile = toml::from_str(source)?;
            for def in rule_file.rules {
                let regex = if def.detect_mode == "builtin" {
                    None
                } else {
                    Some(Regex::new(&def.pattern).map_err(|e| RulesetError::Regex {
                        id: def.id.clone(),
                        error: e,
                    })?)
                };
                rules.push(CompiledRule {
                    definition: def,
                    regex,
                });
            }
        }

        Ok(Self { rules })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_rules_loads_correctly() {
        let ruleset = Ruleset::default_rules().expect("default rules must load");
        // 32 secret + 1 unicode_tags + 6 zero_width + 1 bidi + 2 homoglyph + 8 special_token
        // + 1 encoding + 2 limits + 1 control = 54
        // (8 original secret rules + 8 new: slack_token, gcp_api_key, google_oauth_secret,
        //  npm_access_token, sendgrid_api_key, stripe_webhook_secret, gitlab_pat,
        //  gitlab_runner_auth_token; + 13 credential formats from GHSA-9mw6-v72j-p558)
        assert_eq!(ruleset.rules.len(), 54, "expected 54 rules total");
    }

    #[test]
    fn default_rules_have_correct_ids() {
        let ruleset = Ruleset::default_rules().expect("default rules must load");
        let ids: Vec<&str> = ruleset
            .rules
            .iter()
            .map(|r| r.definition.id.as_str())
            .collect();
        // Secret rules
        assert!(ids.contains(&"secret.anthropic_key"));
        assert!(ids.contains(&"secret.openai_key"));
        assert!(ids.contains(&"secret.aws_access_key"));
        assert!(ids.contains(&"secret.github_pat"));
        assert!(ids.contains(&"secret.stripe_live_key"));
        assert!(ids.contains(&"secret.pem_private_key"));
        assert!(ids.contains(&"secret.card_pan"));
        assert!(ids.contains(&"secret.github_fine_grained_pat"));
        assert!(ids.contains(&"secret.slack_webhook_url"));
        assert!(ids.contains(&"secret.google_oauth_token"));
        assert!(ids.contains(&"secret.aws_secret_access_key"));
        assert!(ids.contains(&"secret.aws_session_token"));
        assert!(ids.contains(&"secret.jwt"));
        assert!(ids.contains(&"secret.url_credentials"));
        assert!(ids.contains(&"secret.authorization_header"));
        assert!(ids.contains(&"secret.password_assignment"));
        assert!(ids.contains(&"secret.huggingface_token"));
        assert!(ids.contains(&"secret.linear_api_key"));
        assert!(ids.contains(&"secret.azure_storage_key"));
        assert!(ids.contains(&"secret.discord_bot_token"));
        assert!(ids.contains(&"secret.putty_private_key"));
        assert!(ids.contains(&"secret.private_key_body"));
        assert!(ids.contains(&"secret.slack_signing_secret"));
        assert!(ids.contains(&"secret.api_key_header"));
        // Unicode tags rules
        assert!(ids.contains(&"unicode_tags.tag_block"));
        // Zero width rules
        assert!(ids.contains(&"zero_width.zwsp"));
        assert!(ids.contains(&"zero_width.zwnj"));
        assert!(ids.contains(&"zero_width.zwj"));
        assert!(ids.contains(&"zero_width.bom"));
        assert!(ids.contains(&"zero_width.soft_hyphen"));
        // Bidi rules
        assert!(ids.contains(&"bidi.control_char"));
        // Homoglyph rules
        assert!(ids.contains(&"homoglyph.mixed_script_confusable"));
        assert!(ids.contains(&"homoglyph.host_confusable"));
        // Special token rules
        assert!(ids.contains(&"special_token.chatml"));
        assert!(ids.contains(&"special_token.inst_marker"));
        assert!(ids.contains(&"special_token.turn_marker"));
        assert!(ids.contains(&"special_token.short_turn_marker"));
        assert!(ids.contains(&"special_token.system_marker"));
        assert!(ids.contains(&"special_token.bos_eos"));
        assert!(ids.contains(&"special_token.delimiter"));
        assert!(ids.contains(&"special_token.delimiter_config_invalid"));
        // Encoding rules
        assert!(ids.contains(&"encoding.invalid_utf8"));
        assert!(ids.contains(&"limits.input_too_large"));
        assert!(ids.contains(&"limits.findings_truncated"));
        assert!(ids.contains(&"control.c0c1"));
    }

    #[test]
    fn all_regexes_compile() {
        let ruleset = Ruleset::default_rules().expect("default rules must load");
        // The act of loading already compiles — just assert we have rules.
        assert!(!ruleset.rules.is_empty());
    }

    #[test]
    fn builtin_rules_have_no_regex() {
        let ruleset = Ruleset::default_rules().expect("default rules must load");
        for rule in &ruleset.rules {
            if rule.definition.detect_mode == "builtin" {
                assert!(
                    rule.regex.is_none(),
                    "builtin rule '{}' should have no regex",
                    rule.definition.id
                );
            } else {
                assert!(
                    rule.regex.is_some(),
                    "regex rule '{}' should have a compiled regex",
                    rule.definition.id
                );
            }
        }
    }
}
