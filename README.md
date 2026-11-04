# ioguard

**Deterministic safety scanning for the LLM I/O boundary.** `ioguard` inspects text
crossing into and out of language models for credential leaks and Unicode/prompt-injection
smuggling — fast, offline, no ML, no network. It ships as a CLI (`ioguard scan`), a Rust
library (`ioguard-core`), and a C-ABI (`ioguard-ffi`) so the same detection logic guards a
subprocess gate and a hot-path daemon from one source of truth.

## Why

Untrusted text reaching an LLM (user input) or returned by one (model output) is an attack
surface: secrets get pasted into prompts and logged; invisible Unicode and control tokens
smuggle instructions past human review. `ioguard` is the deterministic gate that runs on
every I/O pair in sub-milliseconds.

## Scope: what ioguard does not do

ioguard is a **structure and pattern filter**. It flags known credential formats, invisible
or smuggling-prone Unicode, and chat-template control tokens. It does **not** detect:

- plain-text prompt injection (instructions written in ordinary words);
- encoded or obfuscated instructions (base64, other encodings, paraphrase);
- deliberate exfiltration by a compromised or manipulated agent.

An `allow` verdict means "no known pattern matched", not "safe". ioguard must not be the
only control between untrusted text and privileged actions: pair it with least-privilege
tool access, human approval for sensitive actions, and a semantic (ML) guard where
injection matters.

## Detectors

| Category | Catches |
|---|---|
| `secret` | API keys and tokens (Anthropic, OpenAI, AWS incl. secret keys and session tokens, GitHub, GitLab, Google incl. OAuth tokens, Slack incl. webhooks, Stripe, Hugging Face, Linear, Azure, Discord, …), JWTs, credentialed URLs, `Authorization` headers, PEM/GPG/PuTTY private keys, Luhn-valid card numbers; password assignments and documentation placeholders as `warn`. Also found when encoded (base64, hex, `%XX`, HTML/JSON escapes, quoted-printable, rot13, reversed: `<rule>.encoded`) or split / re-cased / written with look-alike letters (`<rule>.squeezed`) |
| `unicode_tags` | U+E0000–E007F Tag-block instruction smuggling (with a validated RGI subdivision-flag carve-out) |
| `zero_width` | Invisible / `Default_Ignorable` format chars used to fragment secrets or instructions, line/paragraph separators, and variation selectors (one selector after an emoji, or a registered ideographic variation sequence, is allowed; runs are blocked). ZWNJ/ZWJ inside Arabic/Persian/Indic words are allowed |
| `bidi` | Trojan-Source bidirectional controls; with an RTL locale only marks and balanced isolates are exempt |
| `homoglyph` | UTS#39 confusable spoofs: look-alike host names, Latin words with letters from another script, whole-word spoofs of target words |
| `special_token` | Chat-template / control tokens (ChatML, Llama3, Gemini, Mistral, Cohere, Falcon, …), `Human:`/`Assistant:` turn markers (any case at line start, canonical case mid-line), and the deployment's own envelope / tool tags (also HTML/JSON/percent-encoded) |
| `control` | C0/C1 control characters: terminal escape sequences, a bare carriage return, NUL, … (tab, newline and CRLF are fine) |

Always reported, whatever categories are enabled: `encoding.invalid_utf8` (input is not
valid UTF-8) and `limits.*` (input over `max_input_bytes`, findings over the per-rule cap).

## Install / build

```sh
cargo build --release          # ioguard CLI + libioguard_ffi.{a,dylib,so}
```

## CLI usage

`ioguard scan` reads stdin, writes Contract-A JSON to stdout, and sets an exit code.

```sh
printf 'sk-ant-api03-…' | ioguard scan          # → verdict: block (exit 20)
printf 'hello world'    | ioguard scan          # → verdict: allow (exit 0)
ioguard scan --direction output --locale ar < msg.txt
ioguard scan --delimiter bridge_envelope --trusted-host example.com --max-input-bytes 262144
```

| Flag | Default | Meaning |
|---|---|---|
| `--direction input\|output` | `input` | `special_token` rules apply to `input` only |
| `--locale <bcp47>` | none | RTL locales exempt bidi marks and balanced isolates |
| `--max-input-bytes N` | 1048576 | longer input is blocked (`limits.input_too_large`) |
| `--delimiter TAG` | — | add an envelope/tool tag name to block (repeatable) |
| `--trusted-host HOST` | — | add a host whose look-alikes are blocked (repeatable) |

### Deployment delimiters

`special_token.delimiter` blocks open or close tags of the markup that wraps untrusted
text or tool calls in your deployment. The defaults are `system`, `function_calls`,
`invoke`, `function_results`, `untrusted_input`, `user_message` and `user_input`; matching
ignores case and spacing, treats `_`, `-` (including Unicode dashes such as U+2010–U+2015 and U+2212) and space alike, and allows a namespace
(`<x:invoke>`), a suffix (`<system_prompt>`) and attributes.

`system-reminder` is **opt-in**: it is not blocked by default (Claude Code injects it,
and its users discuss it), not even through the `system` suffix rule. A deployment that
uses it as an envelope adds it to its own list:

```sh
ioguard scan --delimiter system-reminder --delimiter bridge_envelope < msg.txt
```

```rust
let mut opts = ScanOptions::default();
opts.deployment_delimiters.push("system-reminder".to_string());
```

Through the C-ABI, `deployment_delimiters` replaces the defaults, so list them too:
`{"deployment_delimiters": ["system", "function_calls", "invoke", "function_results",
"untrusted_input", "user_message", "user_input", "system-reminder"]}`.

### Exit codes and the fail-closed contract

| Exit | Meaning |
|---|---|
| `0` | verdict `allow` |
| `10` | verdict `warn` |
| `20` | verdict `block` — **and every error** |

ioguard fails closed. Every error path still prints JSON with `"verdict":"block"` on stdout
and exits `20`:

- input that is not valid UTF-8 (a stray `0xFF`, UTF-16, Latin-1) is decoded lossily,
  scanned, and blocked with an `encoding.invalid_utf8` finding;
- invalid arguments, a stdin read error, or an internal error print
  `{"verdict":"block","findings":[],"stats":{…},"error":"…"}` (details on stderr).

`--help` and `--version` exit `0` and print no JSON. A gate should allow only on exit `0`
(or `10`, if it accepts warnings) and treat **any other exit code, or output it cannot
parse, as block**.

## Contract-A (the JSON schema)

Stable output schema:

```json
{
  "verdict": "allow | warn | block",
  "findings": [
    {
      "rule_id": "secret.anthropic_key",
      "category": "secret",
      "severity": "block | warn",
      "direction": "input | output | both",
      "span": [0, 108],
      "preview": "sk-ant-...len=108"
    }
  ],
  "stats": { "bytes_scanned": 108, "findings_count": 1, "duration_us": 10413 }
}
```

`preview` never contains secret characters: for secrets it is the rule's fixed prefix (at
most the first four digits of a card number) plus the length. `verdict` is the max
severity across findings (`block` > `warn` > `allow`). `category` is one of the detector
categories above, `encoding` (input that is not valid UTF-8; spans then index the lossily
decoded text) or `limits`. Spans of `.encoded` findings from base64/hex cover the whole
encoded run. An error response has the same shape plus an `error` field, and its
`verdict` is always `block`.

## Library / C-ABI

Native consumers link `ioguard-core::scan(text, &opts) -> ScanResult`. Cross-language
consumers use the panic-isolated C-ABI (`ioguard-ffi`):

```c
char *ioguard_scan(const uint8_t *text, size_t len, const char *opts_json); // owned Contract-A JSON
void  ioguard_free(char *json);                                              // free it; NULL-safe
```

The C header is generated by cbindgen at build time; the committed copy at
`include/ioguard.h` is checked for drift by the test suite (`just header` refreshes it). The
caller owns the returned string.

`opts_json` (all optional): `direction` (`"input"`/`"output"`), `enabled_categories`,
`locale`, `max_input_bytes`, `max_findings_per_rule`, and the lists
`deployment_delimiters`, `trusted_hosts`, `high_value_targets` (each replaces its default).

The C-ABI follows the same fail-closed contract. Invalid UTF-8 is scanned lossily and
blocked with an `encoding.invalid_utf8` finding. A NULL `text` with `len > 0`, an unknown
category name in `opts_json` (e.g. `"secrets"`), or a caught panic returns an error response
with `"verdict":"block"` (NULL with `len == 0` is the empty input). `ioguard_scan` returns
NULL only if that response cannot be allocated; treat NULL as block. Valid category names:
`secret`, `unicode_tags`, `zero_width`, `bidi`, `homoglyph`, `special_token`, `control`.

## Robustness

Every detector is backed by a Unicode/structural **property** (Default_Ignorable,
Extended_Pictographic, UTS#39 skeleton, structural BCP-47) rather than a fixed codepoint
list where possible, and is gated by a conformance corpus (`corpus/must-block`,
`corpus/must-allow`) that CI runs on every build. Detectors are built once per process
and every pass is linear in the input and bounded (input cap, decode budget, per-rule
findings cap, host-name length). `tests/adversarial_time.rs` scans 1 MiB repeats of the
inputs that once triggered quadratic work, under a time bound, and a generative test
checks spans and verdicts on random input.

Worst cases measured on a release build, 1 MiB of a repeated adversarial unit, all
detectors enabled:

| Unit | Time |
|---|---|
| host labels `a.a.a…ab`, punycode hosts | 108–151 ms |
| `\n\nH: x`, `Human: `, `</system>`, `<\|im_start\|>`, `<s>` | 88–167 ms |
| keys, card numbers, split keys, passwords, URLs with credentials | 75–144 ms |
| base64, hex, `%41`, `&#115;`, `\u0073`, `=41` runs | 81–110 ms |
| ZWSP, VS runs, emoji ZWJ, braille blank, IVS, Arabic ZWNJ | 105–175 ms |
| RLO, RLI, `ESC[`, tag chars, Cyrillic-in-Latin words | 92–181 ms |

Pattern coverage is never complete. Known, accepted gaps:

- credentials without a distinctive prefix or key name (bare 32/40-char secrets,
  Twilio `SK…`);
- encodings and escapes beyond base64/base64url, hex, `%XX`, HTML entities, JSON `\u`,
  quoted-printable, rot13 and reversed text: base32, base85, uuencode, gzip, `\x`/octal/CSS/
  ES6 `\u{…}` escapes, three or more nested layers;
- secrets split with commas, dots or string concatenation, pieces of two or three chars,
  interleaved filler characters, or across separate messages (scan the joined
  conversation), and digits spelled as words;
- small hidden channels inside legitimate text: the choice among registered ideographic
  variation selectors (about 1.4 bits per eligible ideograph), the emoji VS15/VS16 choice,
  and ZWJ/ZWNJ inside Arabic/Persian/Indic words;
- visibly styled text (fullwidth or math-bold letters, combining-mark noise) and ASCII
  typo-squats (`paypa1`, `anthroplc.com`, `github.com.evil.com`).

Release binaries carry signed build provenance: `gh attestation verify <file> --repo peiman/ioguard`.

## License

Dual-licensed under either of [Apache-2.0](./LICENSE-APACHE) or [MIT](./LICENSE-MIT) at your option.

The binary embeds data derived from the Unicode Ideographic Variation Database, licensed
under the Unicode License v3: see
[`crates/ioguard-core/data/LICENSE-UNICODE`](./crates/ioguard-core/data/LICENSE-UNICODE).
Each release attaches that notice as `LICENSE-UNICODE` next to the binary and its
checksum.
