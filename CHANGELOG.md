# Changelog

All notable changes to ioguard are documented here. Format loosely follows
[Keep a Changelog](https://keepachangelog.com); versions follow [SemVer](https://semver.org).

## [Unreleased]

### Changed

- Updated the build framework to 0.2.41 and declared the core dependency allowlist outside the replaceable tree.

## [0.2.0] - 2026-11-04

A security-hardening release. It closes detection gaps, makes every error fail closed,
bounds resource use, and changes some output and API details — see **Breaking changes**.

### Breaking changes
- **CLI exit codes.** Every error now exits `20` and prints a JSON response with
  `"verdict":"block"` and an `error` field (previously `2` for argument errors and `101`
  for unreadable input, with no JSON). `0`/`10`/`20` remain allow/warn/block.
- **C-ABI responses.** Errors return the same block response instead of
  `{"error": …}` without a verdict, and a caught panic no longer returns NULL. An unknown
  category name in `opts_json` is rejected (block) instead of being ignored. A NULL text
  pointer with length 0 is scanned as empty input.
- **JSON output.** New categories `encoding`, `limits` and `control`, new rule ids (see
  below), and secret `preview`s now show only the credential's fixed prefix plus `len=N`.
- **Rust API.** `Category` is `#[non_exhaustive]` and has new variants; `ScanOptions` has
  new fields (`max_input_bytes`, `max_findings_per_rule`, `deployment_delimiters`,
  `trusted_hosts`, `high_value_targets`) — build it with `..ScanOptions::default()`.
  New functions `scan_bytes` and `fail_closed_json`.
- Rule `secret.authorization_bearer` is now `secret.authorization_header`; rule
  `unicode_tags.surrogate` is removed (it could not fire; such bytes are invalid UTF-8 and
  blocked by `scan_bytes`). `<s>`/`</s>` moved to `special_token.bos_eos` and `System:` to
  `special_token.system_marker`, both now `warn`.

### Security
- **Fail-closed input handling.** Input that is not valid UTF-8 (a stray byte, UTF-16,
  Latin-1) is decoded, scanned and blocked with `encoding.invalid_utf8`.
- **Variation selectors are checked.** A variation selector is allowed only as a single
  selector after a valid base: VS15/VS16 after an emoji (or a skin-tone modifier), or a
  registered ideographic variation sequence after a CJK ideograph (the Unicode IVD is
  embedded). Selectors without a valid base, and runs of two or more, are blocked.
- **More credential formats:** all `sk-ant-` key types; OpenAI project, service-account,
  admin and `sk-None-` keys; Slack rotation, client and cookie tokens and webhook URLs;
  Google OAuth access and refresh tokens; AWS secret access keys and session tokens;
  signed JWTs; URLs with a password; `Authorization` headers (Bearer, token, Basic, also
  as quoted keys); Hugging Face, Linear, Azure storage and Discord bot tokens; PuTTY
  private keys, including key material without its PEM header. Literal password assignments (several languages, `*_PASS`,
  `client_secret`) are reported as `warn`, as are documentation placeholders in URLs and
  headers.
- **Encoded, split and look-alike secrets.** Secret rules also run on decoded text
  (base64/base64url — also line-wrapped, spaced or misaligned — hex, `%XX`, HTML
  entities, JSON `\u`, quoted-printable, two layers deep), on the rot13 and reversed text, and on a "squeezed" copy with whitespace,
  invisible characters, markdown punctuation and combining marks removed, dashes
  normalised, look-alike letters folded and case ignored. These report
  `<rule>.encoded` / `<rule>.squeezed`.
- **Card numbers:** 13- and 19-digit cards, Mastercard 2-series, more groupings and
  separators, fullwidth, mathematical and native-script digits; an issuer/length check
  before Luhn.
- **Control characters:** terminal escape sequences, a bare carriage return, NUL, BEL,
  DEL and the C1 range are blocked (`control.c0c1`); line/paragraph separators and a
  stray braille blank are flagged as invisible.
- **Homoglyphs:** look-alike host names (a letter from another script, an accented
  letter, the same skeleton as a trusted host, also when written in punycode) are
  blocked (`homoglyph.host_confusable`), as are Latin words containing look-alike letters
  from another script.
- **Chat delimiters:** Claude-style `Human:`/`Assistant:` markers at the start of a line
  in any case and with markdown (mid-line in their usual capitalisation), `H:` at the
  start or after a blank line, spaced ChatML tokens, and the deployment's own envelope /
  tool-markup tags (`special_token.delimiter`, configurable; also when written with HTML
  entities, JSON escapes or percent-encoding, a namespace, a suffix or look-alike angle
  brackets) are blocked. An unusable custom tag list fails closed. `system-reminder` is
  not blocked by default; a deployment that uses it as an envelope adds it to its list.
- **Bidi:** with an RTL locale only the marks and balanced isolates are exempt;
  overrides and embeddings are blocked in every locale.
- **Limits:** input is capped (default 1 MiB, `limits.input_too_large`) and findings are
  capped per rule (default 32, plus one `limits.findings_truncated` summary).
- **Linear-time scanning.** Crafted repeats (many host labels, many turn markers or
  tags, long runs of braille blanks or keys) no longer cause quadratic work; a 1 MiB
  adversarial input scans in well under a second.
- Allowlists of documentation sample values are exact, and only obvious placeholder
  values (not real-looking passwords or tokens) downgrade to `warn`.
- Key-named Slack signing secrets and long `X-API-Key` values are reported as `warn`.
- The C-ABI's internal panic test hook is no longer compiled into the library.

### Fixed
- Fewer false positives: Persian/Arabic/Indic text using ZWNJ/ZWJ, hyphenated or
  underscored mixed-script words (`Москва-City`, Arabic file names), `System:` status
  lines and HTML strikethrough now pass or only warn; decimal fractions and hex hashes
  are no longer read as card numbers; AWS documentation sample keys and the jwt.io sample
  token are allowlisted.

### Changed
- Detectors are built once per process: a typical scan takes microseconds instead of
  milliseconds.
- CLI flags `--max-input-bytes`, `--delimiter` and `--trusted-host`; C-ABI options
  `max_input_bytes`, `max_findings_per_rule`, `deployment_delimiters`, `trusted_hosts`,
  `high_value_targets`.
- GitHub Actions are pinned by commit; release binaries carry signed build provenance;
  the C header is generated into the build directory (the committed copy is checked
  for drift).
- The embedded Unicode IVD data ships with its licence notice and a pinned source
  hash, and CI regenerates it to check it is unmodified.
- The README states what ioguard does not detect and documents the exit codes and the
  fail-closed contract.

## [0.1.1] - 2026-06-10

Release-pipeline fix. v0.1.0 was tagged but published **no downloadable
artifacts** — the release workflow referenced the wrong binary name and failed
before upload. This release makes `git tag v*` actually publish.

### Fixed
- **Release artifacts now publish.** The GitHub release for a version tag now
  builds and attaches the `ioguard` binary plus its `.sha256` checksum. The
  binary name is derived structurally from `cargo metadata`, so it stays correct
  across renames (no hardcoded path to drift). A tag-vs-`CARGO_PKG_VERSION` gate
  refuses to release a tag whose version doesn't match the crate.
- **CI no longer flags ioguard's own detector patterns as leaked secrets.** The
  secret-detector's built-in API-key/PEM patterns and the `must-block` test
  corpus are fingerprint-allowlisted, so the secret-scan and SBOM jobs pass on
  pull requests (previously every PR went red, blocking dependency updates).

### Security
- No detector behavior changed. ioguard scans exactly as in 0.1.0; this release
  only repairs the release and CI pipelines.

## [0.1.0] - 2026-06-06

First release. A deterministic LLM-I/O safety scanner — CLI, Rust library, and C-ABI from
one detection core. No ML, no network, sub-millisecond per typical I/O pair.

### Detectors
- **secret** — API keys (Anthropic, OpenAI, AWS incl. ASIA/AROA, GitHub incl. gho_/ghs_/pat,
  Google, Stripe incl. rk_live_, …), PEM/GPG private keys, Luhn-validated card PANs with a
  published-test-card allowlist.
- **unicode_tags** — U+E0000–E007F Tag-block instruction smuggling; validated RGI
  subdivision-flag carve-out (no false positives on flag emoji).
- **zero_width** — invisible / `Default_Ignorable` format characters (incl. interlinear
  annotation, Hangul fillers, Khmer signs) used to fragment secrets/instructions;
  emoji-ZWJ and keycap aware.
- **bidi** — Trojan-Source bidirectional controls; structural BCP-47 locale exemption.
- **homoglyph** — UTS#39 mixed-script + NFKC confusable spoofs (Cyrillic/Greek/fullwidth/math),
  with a single-script guard and a curated high-value target wordlist.
- **special_token** — chat-template / control tokens (ChatML, Llama3, Gemini, Mistral,
  Cohere, Falcon, FIM); case-sensitive and whitespace/NFKC aware to avoid false positives.

### Surfaces
- `ioguard scan` CLI — stdin → Contract-A JSON on stdout; exit codes `0` allow / `10` warn / `20` block.
- `ioguard-core` Rust library — `scan(text, &opts) -> ScanResult`.
- `ioguard-ffi` C-ABI — `ioguard_scan` / `ioguard_free`, panic-isolated, cbindgen header.

### Quality
- Conformance corpus as a CI gate (`corpus/must-block`, `corpus/must-allow`).
- Hardened across six adversarial red-team rounds (the last two fully autonomous) to
  **zero in-scope high-severity findings**.
- Property-based detection (Default_Ignorable, Extended_Pictographic, UTS#39 skeleton,
  structural BCP-47) over fixed codepoint lists where possible.

### Known limitations (tracked for v1.1)
- A generic high-entropy hex/base64 bearer-token rule is deferred (needs an entropy detector
  to avoid git-SHA false positives).
- Lower-severity coverage gaps remain in the enumeration long tail (additional sibling
  credential prefixes, further invisible-character families).

[0.1.0]: https://github.com/peiman/ioguard/releases/tag/v0.1.0
