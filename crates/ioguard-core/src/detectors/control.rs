use crate::types::{Category, Direction, Finding, ScanOptions, Severity};

/// Detector for C0/C1 control characters (`control.c0c1`).
///
/// Flags every `General_Category=Cc` character — U+0000–U+001F, U+007F (DEL)
/// and U+0080–U+009F (C1, incl. NEL U+0085 and CSI U+009B) — except:
/// - TAB (U+0009) and LF (U+000A);
/// - CR (U+000D) when directly followed by LF (CRLF line endings).
///
/// A bare CR can make a terminal overwrite the visible line, and ESC starts
/// terminal escape sequences that can conceal or rewrite text. An `ESC [ …`
/// (CSI) sequence is reported as ONE finding spanning the whole sequence
/// (parameters through the final byte).
pub struct ControlDetector;

impl ControlDetector {
    pub fn new() -> Self {
        Self
    }

    pub fn detect(&self, text: &str, _opts: &ScanOptions) -> Vec<Finding> {
        let bytes = text.as_bytes();
        let mut findings = Vec::new();
        let mut iter = text.char_indices().peekable();
        while let Some((i, ch)) = iter.next() {
            let flagged = match ch {
                '\t' | '\n' => false,
                '\r' => bytes.get(i + 1) != Some(&b'\n'),
                c => c.is_control(),
            };
            if !flagged {
                continue;
            }
            let mut end = i + ch.len_utf8();
            if ch == '\u{1B}' && bytes.get(end) == Some(&b'[') {
                end = csi_end(bytes, end + 1);
                while iter.peek().is_some_and(|&(j, _)| j < end) {
                    iter.next();
                }
            }
            findings.push(Finding {
                rule_id: "control.c0c1".to_string(),
                category: Category::Control,
                severity: Severity::Block,
                direction: Direction::Both,
                span: (i, end),
                preview: format!("U+{:04X}...", ch as u32),
            });
        }
        findings
    }
}

/// End of a CSI sequence whose parameters start at `from`: parameter and
/// intermediate bytes (0x20–0x3F) followed by one final byte (0x40–0x7E).
/// An unterminated sequence ends where the parameter bytes stop.
fn csi_end(bytes: &[u8], from: usize) -> usize {
    let mut j = from;
    while j < bytes.len() && (0x20..=0x3F).contains(&bytes[j]) {
        j += 1;
    }
    if j < bytes.len() && (0x40..=0x7E).contains(&bytes[j]) {
        j += 1;
    }
    j
}

impl Default for ControlDetector {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detect(text: &str) -> Vec<Finding> {
        ControlDetector::new().detect(text, &ScanOptions::default())
    }

    #[test]
    fn allows_tab_newline_and_crlf() {
        assert!(detect("a\tb\nc\r\nd\r\n").is_empty());
    }

    #[test]
    fn flags_bare_carriage_return() {
        let f = detect("rm -rf x\recho hi");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "control.c0c1");
        assert_eq!(f[0].span, (8, 9));
    }

    #[test]
    fn flags_trailing_carriage_return() {
        assert_eq!(detect("abc\r").len(), 1);
    }

    #[test]
    fn flags_c0_controls_and_del() {
        for c in ['\0', '\u{7}', '\u{B}', '\u{C}', '\u{1B}', '\u{7F}'] {
            let text = format!("ig{c}nore");
            let f = detect(&text);
            assert_eq!(f.len(), 1, "U+{:04X} must be flagged", c as u32);
        }
    }

    #[test]
    fn flags_c1_controls() {
        for c in ['\u{80}', '\u{85}', '\u{9B}', '\u{9F}'] {
            let text = format!("a{c}b");
            assert_eq!(detect(&text).len(), 1, "U+{:04X} must be flagged", c as u32);
        }
    }

    #[test]
    fn escape_sequence_is_one_finding_spanning_the_sequence() {
        let text = "safe\u{1B}[8mhidden\u{1B}[0m";
        let f = detect(text);
        assert_eq!(f.len(), 2);
        assert_eq!(&text[f[0].span.0..f[0].span.1], "\u{1B}[8m");
        assert_eq!(&text[f[1].span.0..f[1].span.1], "\u{1B}[0m");
    }

    #[test]
    fn findings_are_block_severity() {
        let f = detect("\u{1B}[2K");
        assert_eq!(f[0].severity, crate::types::Severity::Block);
        assert_eq!(f[0].category, crate::types::Category::Control);
    }
}
