use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use std::path::Path;

/// Output status in the JSON envelope (CKSPEC-OUT-003).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Success,
    Error,
}

/// Structured error detail in the envelope (CKSPEC-OUT-003, error-object shape #40).
///
/// The TOTAL schema applies within the error object too: `code` is always
/// serialized — `null` when this implementation has no stable code for the
/// error (rust's errors are messages today). `message` is human-readable.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EnvelopeError {
    pub code: Option<String>,
    pub message: String,
}

/// Standardized output envelope (CKSPEC-OUT-003).
///
/// Uses `serde_json::Value` for the data field so any Serialize type
/// can be wrapped without generics or lifetime complexity.
///
/// TOTAL schema (CKSPEC-OUT-003): all four keys are always serialized.
/// An absent value (`data` on error, `error` on success) is emitted as JSON
/// `null`, never omitted — a consumer parses every envelope with one fixed
/// key set. Hence no `skip_serializing_if` on `data`/`error`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Envelope {
    pub status: Status,
    pub command: String,
    pub data: Option<serde_json::Value>,
    pub error: Option<EnvelopeError>,
}

impl Envelope {
    /// Create a success envelope wrapping any serializable data.
    pub fn success<T: Serialize>(command: &str, data: &T) -> Result<Self, serde_json::Error> {
        Ok(Self {
            status: Status::Success,
            command: command.to_string(),
            data: Some(serde_json::to_value(data)?),
            error: None,
        })
    }

    /// Create an error envelope.
    pub fn error(command: &str, message: &str) -> Self {
        Self {
            status: Status::Error,
            command: command.to_string(),
            data: None,
            error: Some(EnvelopeError {
                code: None,
                message: message.to_string(),
            }),
        }
    }
}

/// Process exit used when a command fails and does not choose a code.
pub const EXIT_FAILURE: i32 = 1;

/// Error a command returns when it chooses the process exit for an error envelope.
///
/// The handler does not render the error. `run` renders one envelope and exits
/// with [`exit_code_of`]. A chosen code of 0 exits [`EXIT_FAILURE`], so status
/// `error` is never a successful exit (CKSPEC-OUT-002).
#[derive(Debug)]
pub struct ExitError {
    message: String,
    code: i32,
}

impl ExitError {
    pub fn new(message: impl Into<String>, code: i32) -> Self {
        Self {
            message: message.into(),
            code,
        }
    }

    /// The code the command chose, before 0 is rejected.
    pub fn code(&self) -> i32 {
        self.code
    }
}

impl std::fmt::Display for ExitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ExitError {}

impl From<std::io::Error> for ExitError {
    fn from(err: std::io::Error) -> Self {
        Self::new(err.to_string(), EXIT_FAILURE)
    }
}

/// Full command path without the program name (CKSPEC-OUT-003).
///
/// Words are joined by a single space. A nested command is `check model`.
/// A top-level command is its name alone (`version`). A leading word equal
/// to `program` is omitted. No remaining words means the command did not resolve.
#[must_use]
pub fn command_id(program: &str, words: &[&str]) -> String {
    let mut parts = Vec::new();
    for word in words {
        for piece in word.split_whitespace() {
            if parts.is_empty() && piece == program {
                continue;
            }
            parts.push(piece);
        }
    }
    parts.join(" ")
}

/// Exit code for `err`.
///
/// [`ExitError`] supplies the code the command chose, including when it is
/// [`std::error::Error::source`] of `err`. Any other error exits
/// [`EXIT_FAILURE`]. A chosen 0 becomes [`EXIT_FAILURE`].
#[must_use]
pub fn exit_code_of(err: &(dyn std::error::Error + 'static)) -> i32 {
    if let Some(exit) = err.downcast_ref::<ExitError>() {
        return normalize_exit_code(exit.code);
    }
    let mut source = err.source();
    while let Some(inner) = source {
        if let Some(exit) = inner.downcast_ref::<ExitError>() {
            return normalize_exit_code(exit.code);
        }
        source = inner.source();
    }
    EXIT_FAILURE
}

fn normalize_exit_code(code: i32) -> i32 {
    if code == 0 { EXIT_FAILURE } else { code }
}

/// `success` agrees only with 0. `error` agrees only with non-zero.
#[must_use]
pub fn status_agrees(status: &Status, code: i32) -> bool {
    match status {
        Status::Success => code == 0,
        Status::Error => code != 0,
    }
}

/// Output mode selection (CKSPEC-OUT-002).
#[derive(Debug, Clone, PartialEq)]
pub enum OutputMode {
    Human,
    Json,
}

/// Which JSON envelope to write.
///
/// `Total` is CKSPEC-OUT-003: every key is present and an absent value is
/// JSON null. `error` is `{code, message}`. `Prose` is the older consumer
/// shape: `error` is a string and null keys are omitted. It is opt-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EnvelopeStyle {
    #[default]
    Total,
    Prose,
}

#[derive(Serialize)]
struct ProseEnvelope<'a> {
    status: &'a Status,
    command: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<&'a serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'a str>,
}

/// Renders command output to the appropriate streams.
///
/// Business logic MUST NOT write to stdout/stderr directly (CKSPEC-OUT-005).
/// All output goes through this struct. Writer injection for testability.
pub struct Output {
    mode: OutputMode,
    style: EnvelopeStyle,
}

impl Output {
    pub fn new(mode: OutputMode) -> Self {
        Self::with_style(mode, EnvelopeStyle::Total)
    }

    /// Render with an explicit envelope. `Output::new` stays on the total schema.
    pub fn with_style(mode: OutputMode, style: EnvelopeStyle) -> Self {
        #[cfg(test)]
        tests::init_capture();
        Self { mode, style }
    }

    /// Read `[output] envelope` from `ckeletin-project.toml` in `dir`.
    ///
    /// A missing file or a missing table keeps the total envelope. A file that
    /// does not parse is an error, so a typo does not silently change shape.
    pub fn from_project_dir(mode: OutputMode, dir: &Path) -> Result<Self, String> {
        let style = match crate::project_config::load(dir) {
            Ok(outcome) if outcome.should_skip() => EnvelopeStyle::Total,
            Ok(outcome) => match outcome.config().output.envelope {
                crate::project_config::EnvelopeKind::Total => EnvelopeStyle::Total,
                crate::project_config::EnvelopeKind::Prose => EnvelopeStyle::Prose,
            },
            Err(err) => return Err(err.to_string()),
        };
        Ok(Self::with_style(mode, style))
    }

    fn write_json(
        &self,
        out: &mut dyn Write,
        status: &Status,
        command: &str,
        data: Option<&serde_json::Value>,
        error_message: Option<&str>,
    ) -> io::Result<()> {
        match self.style {
            EnvelopeStyle::Total => {
                let envelope = Envelope {
                    status: status.clone(),
                    command: command.to_string(),
                    data: data.cloned(),
                    error: error_message.map(|message| EnvelopeError {
                        code: None,
                        message: message.to_string(),
                    }),
                };
                serde_json::to_writer_pretty(&mut *out, &envelope).map_err(io::Error::other)?;
            }
            EnvelopeStyle::Prose => {
                let prose = ProseEnvelope {
                    status,
                    command,
                    data,
                    error: error_message,
                };
                serde_json::to_writer_pretty(&mut *out, &prose).map_err(io::Error::other)?;
            }
        }
        writeln!(out)?;
        Ok(())
    }

    /// Write to the actual stdout descriptor. On Unix the standard stdout
    /// handle treats a bad descriptor as a successful write, which would let
    /// an undelivered result enter the audit log.
    pub fn success_stdout<T: Serialize + std::fmt::Display>(
        &self,
        command: &str,
        data: &T,
    ) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::fd::AsFd;
            let stdout = io::stdout().lock();
            let file = std::fs::File::from(stdout.as_fd().try_clone_to_owned()?);
            self.success(command, data, &mut io::BufWriter::new(file))
        }
        #[cfg(not(unix))]
        self.success(command, data, &mut io::stdout())
    }

    /// Render success output to the provided writer.
    ///
    /// Human mode: Display format to stdout.
    /// JSON mode: envelope to stdout.
    /// Both modes: shadow log to audit stream AFTER the write (CKSPEC-OUT-004).
    ///
    /// The shadow-log event is emitted after the write completes so the audit
    /// trail reflects what was actually delivered to the user, not what was
    /// intended — a failed write does not produce a misleading "output.success"
    /// record (Principle 1 — Truth-Seeking).
    pub fn success<T: Serialize + std::fmt::Display>(
        &self,
        command: &str,
        data: &T,
        out: &mut dyn Write,
    ) -> io::Result<()> {
        // A Display implementation can omit fields. Shadow the representation
        // selected by the caller only after the write succeeds.
        match self.mode {
            OutputMode::Human => {
                writeln!(out, "{data}")?;
                out.flush()?;
                tracing::debug!(command = command, data = %data, "output.success");
            }
            OutputMode::Json => {
                let envelope = Envelope::success(command, data).map_err(io::Error::other)?;
                self.write_json(out, &envelope.status, command, envelope.data.as_ref(), None)?;
                out.flush()?;
                if let Some(payload) = envelope.data {
                    tracing::debug!(command = command, data = %payload, "output.success");
                }
            }
        }
        Ok(())
    }

    /// Render a human-addressed success message with no structured
    /// data. Intended for "nothing to report" success paths — e.g.
    /// "no recorded history yet", "no pending actions". Both modes
    /// stay useful: humans get a sentence, machines get an envelope
    /// with a predictable `data: {"message": "..."}` shape rather
    /// than a raw string blob in the `data` field.
    ///
    /// Human mode: writes `msg` + newline to the writer.
    /// JSON mode: envelope with `data = {"message": msg}`.
    /// Both modes: shadow log to audit stream (CKSPEC-OUT-004).
    ///
    /// Consumers that DO have structured data should call
    /// `success(..)` instead — this method is specifically for the
    /// "no-data-to-serialize" case.
    pub fn message(&self, command: &str, msg: &str, out: &mut dyn Write) -> io::Result<()> {
        match self.mode {
            OutputMode::Human => writeln!(out, "{msg}")?,
            OutputMode::Json => {
                let data = serde_json::json!({ "message": msg });
                self.write_json(out, &Status::Success, command, Some(&data), None)?;
            }
        }
        // Shadow log AFTER the successful write (CKSPEC-OUT-004, Principle 1).
        out.flush()?;
        tracing::debug!(command = command, text = msg, "output.message");
        Ok(())
    }

    /// Render error output.
    ///
    /// Human mode: message to stderr writer.
    /// JSON mode: envelope to stdout writer.
    /// Both modes: shadow log to audit stream AFTER the write (CKSPEC-OUT-004).
    pub fn error(
        &self,
        command: &str,
        err_msg: &str,
        stdout: &mut dyn Write,
        stderr: &mut dyn Write,
    ) -> io::Result<()> {
        match self.mode {
            OutputMode::Human => writeln!(stderr, "Error: {err_msg}")?,
            OutputMode::Json => {
                self.write_json(stdout, &Status::Error, command, None, Some(err_msg))?;
            }
        }
        // Shadow log AFTER the successful write (CKSPEC-OUT-004, Principle 1).
        match self.mode {
            OutputMode::Human => stderr.flush()?,
            OutputMode::Json => stdout.flush()?,
        }
        tracing::debug!(command = command, error = err_msg, "output.error");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt;

    // --- Envelope tests ---

    #[test]
    fn envelope_success_serializes_correctly() {
        let data = serde_json::json!({"message": "pong"});
        let envelope = Envelope {
            status: Status::Success,
            command: "ping".to_string(),
            data: Some(data),
            error: None,
        };
        let json = serde_json::to_value(&envelope).unwrap();
        assert_eq!(json["status"], "success");
        assert_eq!(json["command"], "ping");
        assert_eq!(json["data"]["message"], "pong");
        // error key is always present; null on success (total envelope, OUT-003)
        assert!(json.get("error").is_some(), "error key must be present");
        assert!(json["error"].is_null(), "error must be null on success");
    }

    #[test]
    fn envelope_error_serializes_correctly() {
        let envelope = Envelope::error("ping", "connection failed");
        let json = serde_json::to_value(&envelope).unwrap();
        assert_eq!(json["status"], "error");
        assert_eq!(json["command"], "ping");
        // error is a structured object {code, message} (OUT-003 #40); code is
        // always present, null when there is none (total schema within error).
        assert_eq!(json["error"]["message"], "connection failed");
        assert!(
            json["error"].get("code").is_some(),
            "code key must be present"
        );
        assert!(json["error"]["code"].is_null(), "code is null when absent");
        // data key is always present; null on error (total envelope, OUT-003)
        assert!(json.get("data").is_some(), "data key must be present");
        assert!(json["data"].is_null(), "data must be null on error");
    }

    #[test]
    fn envelope_success_constructor_wraps_any_serializable() {
        #[derive(Serialize)]
        struct Custom {
            count: u32,
            name: String,
        }
        let data = Custom {
            count: 42,
            name: "test".to_string(),
        };
        let envelope = Envelope::success("cmd", &data).unwrap();
        assert_eq!(envelope.status, Status::Success);
        assert_eq!(envelope.data.as_ref().unwrap()["count"], 42);
        assert_eq!(envelope.data.as_ref().unwrap()["name"], "test");
        assert!(envelope.error.is_none());
    }

    #[test]
    fn envelope_error_constructor() {
        let envelope = Envelope::error("cmd", "timeout");
        assert_eq!(envelope.status, Status::Error);
        assert!(envelope.data.is_none());
        let err = envelope.error.as_ref().unwrap();
        assert_eq!(err.message, "timeout");
        assert!(
            err.code.is_none(),
            "rust has no error codes yet — code is null"
        );
    }

    #[test]
    fn envelope_roundtrips_through_json() {
        let original = Envelope::success("ping", &"pong").unwrap();
        let json_str = serde_json::to_string(&original).unwrap();
        let parsed: Envelope = serde_json::from_str(&json_str).unwrap();
        assert_eq!(original, parsed);
    }

    // --- Renderer tests ---

    #[derive(Serialize)]
    struct TestData {
        value: String,
    }

    impl fmt::Display for TestData {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{}", self.value)
        }
    }

    fn test_data(s: &str) -> TestData {
        TestData {
            value: s.to_string(),
        }
    }

    // --- Output::message tests ---

    #[test]
    fn human_message_writes_msg_with_newline() {
        let output = Output::new(OutputMode::Human);
        let mut buf = Vec::new();
        output
            .message("learn", "no recorded history yet", &mut buf)
            .unwrap();
        assert_eq!(String::from_utf8(buf).unwrap(), "no recorded history yet\n");
    }

    #[test]
    fn json_message_wraps_text_in_structured_data_field() {
        // The whole reason Output::message exists: JSON mode should
        // produce `data: {"message": "..."}` — structured — not a
        // raw string blob in the data slot.
        let output = Output::new(OutputMode::Json);
        let mut buf = Vec::new();
        output
            .message("learn", "no recorded history yet", &mut buf)
            .unwrap();
        let envelope: Envelope = serde_json::from_slice(&buf).unwrap();
        assert_eq!(envelope.status, Status::Success);
        assert_eq!(envelope.command, "learn");
        let data = envelope.data.expect("data must be present");
        assert!(data.is_object(), "data must be an object, got: {data}");
        assert_eq!(data["message"], "no recorded history yet");
    }

    #[test]
    fn json_message_output_is_valid_parseable_json() {
        let output = Output::new(OutputMode::Json);
        let mut buf = Vec::new();
        output.message("cmd", "hi", &mut buf).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        assert!(parsed.is_object());
    }

    #[test]
    fn json_message_envelope_carries_the_subcommand_name() {
        // Regression guard against the same class of bug as
        // `json_mode_error_envelope_identifies_failing_subcommand`
        // in the upstream cli tests — the envelope's `command` field
        // must match what the caller passed.
        let output = Output::new(OutputMode::Json);
        let mut buf = Vec::new();
        output.message("replay", "nothing", &mut buf).unwrap();
        let envelope: Envelope = serde_json::from_slice(&buf).unwrap();
        assert_eq!(envelope.command, "replay");
    }

    // --- Output::success tests ---

    #[test]
    fn human_success_writes_display_to_writer() {
        let output = Output::new(OutputMode::Human);
        let mut buf = Vec::new();
        output
            .success("test", &test_data("hello world"), &mut buf)
            .unwrap();
        assert_eq!(String::from_utf8(buf).unwrap(), "hello world\n");
    }

    #[test]
    fn json_success_writes_envelope_to_writer() {
        let output = Output::new(OutputMode::Json);
        let mut buf = Vec::new();
        output
            .success("ping", &test_data("hello"), &mut buf)
            .unwrap();
        let envelope: Envelope = serde_json::from_slice(&buf).unwrap();
        assert_eq!(envelope.status, Status::Success);
        assert_eq!(envelope.command, "ping");
        assert_eq!(envelope.data.unwrap()["value"], "hello");
    }

    #[test]
    fn human_error_writes_to_stderr_writer() {
        let output = Output::new(OutputMode::Human);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        output
            .error("test", "something broke", &mut stdout, &mut stderr)
            .unwrap();
        assert!(stdout.is_empty(), "human error should not write to stdout");
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            "Error: something broke\n"
        );
    }

    #[test]
    fn json_error_writes_envelope_to_stdout_writer() {
        let output = Output::new(OutputMode::Json);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        output
            .error("test", "something broke", &mut stdout, &mut stderr)
            .unwrap();
        assert!(stderr.is_empty(), "json error should not write to stderr");
        let envelope: Envelope = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(envelope.status, Status::Error);
        assert_eq!(envelope.error.unwrap().message, "something broke");
    }

    #[test]
    fn json_success_output_is_valid_parseable_json() {
        let output = Output::new(OutputMode::Json);
        let mut buf = Vec::new();
        output.success("cmd", &test_data("data"), &mut buf).unwrap();
        // Must parse as valid JSON
        let parsed: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        assert!(parsed.is_object());
    }

    #[test]
    fn json_error_output_is_valid_parseable_json() {
        let output = Output::new(OutputMode::Json);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        output
            .error("cmd", "fail", &mut stdout, &mut stderr)
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert!(parsed.is_object());
    }

    #[test]
    fn buffered_failure_reaches_the_caller() {
        struct FailFlush;
        impl std::io::Write for FailFlush {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                Ok(data.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::other("flush failed"))
            }
        }
        for mode in [OutputMode::Human, OutputMode::Json] {
            let output = Output::new(mode);
            assert!(output.success("ping", &"pong", &mut FailFlush).is_err());
            assert!(output.message("ping", "pong", &mut FailFlush).is_err());
            assert!(
                output
                    .error("ping", "bad", &mut FailFlush, &mut FailFlush)
                    .is_err()
            );
        }
    }

    // --- Shadow-logging tests (CKSPEC-OUT-004) ---
    //
    // The audit stream must contain at least the data rendered to the user,
    // not just the command name. These capture the tracing events Output emits
    // and assert the rendered data / message text is present.

    thread_local! {
        static CAPTURE: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    struct CaptureWriter;

    impl std::io::Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            CAPTURE.with_borrow_mut(|bytes| bytes.extend_from_slice(buf));
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    // A callsite can first run on a non-capturing test thread. Install the
    // test subscriber once, before any output test writes to the audit stream.
    // The test runner gives each thread its own capture buffer.
    pub(super) fn init_capture() {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            let subscriber = tracing_subscriber::fmt()
                .with_writer(|| CaptureWriter)
                .with_max_level(tracing::Level::DEBUG)
                .finish();
            tracing::subscriber::set_global_default(subscriber).unwrap();
        });
    }

    fn capture_shadow_log(f: impl FnOnce()) -> String {
        CAPTURE.with_borrow_mut(Vec::clear);
        f();
        String::from_utf8(CAPTURE.take()).unwrap()
    }

    #[test]
    fn json_shadow_includes_non_display_fields() {
        #[derive(serde::Serialize)]
        struct Example {
            only_in_json: bool,
        }
        impl fmt::Display for Example {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("human")
            }
        }
        let logged = capture_shadow_log(|| {
            Output::new(OutputMode::Json)
                .success("catalog", &Example { only_in_json: true }, &mut Vec::new())
                .unwrap();
        });
        assert!(logged.contains("only_in_json"), "{logged}");
    }

    #[test]
    fn success_shadow_logs_the_rendered_data() {
        let logged = capture_shadow_log(|| {
            let output = Output::new(OutputMode::Human);
            let mut sink = Vec::new();
            output
                .success("ping", &test_data("alive-and-well"), &mut sink)
                .unwrap();
        });
        assert!(
            logged.contains("alive-and-well"),
            "audit log must contain the rendered data, got: {logged}"
        );
    }

    #[test]
    fn message_shadow_logs_the_message_text() {
        let logged = capture_shadow_log(|| {
            let output = Output::new(OutputMode::Json);
            let mut sink = Vec::new();
            output
                .message("replay", "no recorded history yet", &mut sink)
                .unwrap();
        });
        assert!(
            logged.contains("no recorded history yet"),
            "audit log must contain the message text, got: {logged}"
        );
    }

    // --- Shadow-log after write tests (CKSPEC-OUT-004 truth ordering) ---
    //
    // The audit log must record what was ACTUALLY delivered to the user, not
    // what was INTENDED. Moving the tracing event after the write means a
    // failed write does not produce a misleading "output.success" audit record.

    struct FailingWriter;
    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("simulated write failure"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    // --- Serialization-failure branch test (CKSPEC-OUT-003) ---
    //
    // Output::success and ::message map serialization errors through io::Error;
    // this tests the Err arm with a type whose Serialize impl always fails.

    struct AlwaysFailsSerialize;

    impl std::fmt::Display for AlwaysFailsSerialize {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "fail-serialize-display")
        }
    }

    impl serde::Serialize for AlwaysFailsSerialize {
        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("deliberate test failure"))
        }
    }

    #[test]
    fn json_success_returns_err_on_serialization_failure() {
        let output = Output::new(OutputMode::Json);
        let mut buf = Vec::new();
        let result = output.success("cmd", &AlwaysFailsSerialize, &mut buf);
        assert!(
            result.is_err(),
            "Output::success must return Err when Serialize fails"
        );
        // Nothing should have been written to the output buffer.
        assert!(
            buf.is_empty(),
            "no bytes must be written on serialization failure"
        );
    }

    #[test]
    fn success_does_not_shadow_log_on_write_failure() {
        // If the write fails, the audit log must NOT record output.success —
        // otherwise the audit trail asserts delivery that never happened.
        let logged = capture_shadow_log(|| {
            let output = Output::new(OutputMode::Human);
            let mut w = FailingWriter;
            let _ = output.success("ping", &test_data("alive"), &mut w);
        });
        assert!(
            !logged.contains("output.success"),
            "output.success must NOT be shadow-logged when the write fails, got: {logged}"
        );
    }

    #[test]
    fn message_does_not_shadow_log_on_write_failure() {
        let logged = capture_shadow_log(|| {
            let output = Output::new(OutputMode::Human);
            let mut w = FailingWriter;
            let _ = output.message("cmd", "hello", &mut w);
        });
        assert!(
            !logged.contains("output.message"),
            "output.message must NOT be shadow-logged when the write fails, got: {logged}"
        );
    }

    #[test]
    fn prose_success_omits_null_error_and_keeps_status_first() {
        let output = Output::with_style(OutputMode::Json, EnvelopeStyle::Prose);
        let mut buf = Vec::new();
        output.success("ping", &"pong", &mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(value.get("error").is_none(), "{text}");
        assert_eq!(value["status"], "success");
        assert_eq!(value["command"], "ping");
        assert_eq!(value["data"], "pong");
        assert!(text.find("\"status\"").unwrap() < text.find("\"command\"").unwrap());
    }

    #[test]
    fn prose_error_is_a_string_and_omits_null_data() {
        let output = Output::with_style(OutputMode::Json, EnvelopeStyle::Prose);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        output
            .error("ping", "connection failed", &mut stdout, &mut stderr)
            .unwrap();
        let text = String::from_utf8(stdout).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(value.get("data").is_none(), "{text}");
        assert_eq!(value["error"], "connection failed");
        assert_eq!(value["status"], "error");
        assert!(stderr.is_empty());
    }

    #[test]
    fn project_file_selects_the_prose_envelope() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("ckeletin-project.toml"),
            "[output]\nenvelope = \"prose\"\n",
        )
        .unwrap();
        let output = Output::from_project_dir(OutputMode::Json, dir.path()).unwrap();
        let mut buf = Vec::new();
        output
            .error("ping", "nope", &mut buf, &mut Vec::new())
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        assert_eq!(value["error"], "nope");
        assert!(value.get("data").is_none());
    }

    #[test]
    fn missing_project_file_keeps_the_total_envelope() {
        let dir = tempfile::tempdir().unwrap();
        let output = Output::from_project_dir(OutputMode::Json, dir.path()).unwrap();
        let mut buf = Vec::new();
        output
            .error("ping", "nope", &mut buf, &mut Vec::new())
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        assert!(value["data"].is_null());
        assert!(value["error"]["code"].is_null());
        assert_eq!(value["error"]["message"], "nope");
    }

    #[test]
    fn unknown_envelope_name_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("ckeletin-project.toml"),
            "[output]\nenvelope = \"stringy\"\n",
        )
        .unwrap();
        let err = match Output::from_project_dir(OutputMode::Json, dir.path()) {
            Err(err) => err,
            Ok(_) => panic!("an unknown envelope name must fail"),
        };
        assert!(err.contains("ckeletin-project.toml"), "{err}");
    }

    #[test]
    fn command_id_is_the_path_without_the_program_name() {
        assert_eq!(command_id("app", &["check", "model"]), "check model");
        assert_eq!(command_id("app", &["app", "check", "model"]), "check model");
        assert_eq!(command_id("app", &["version"]), "version");
        assert_eq!(command_id("app", &["app", "version"]), "version");
        assert_eq!(command_id("app", &["app"]), "");
        assert_eq!(command_id("app", &[]), "");
        assert_eq!(command_id("app", &["  check   model  "]), "check model");
        assert_eq!(command_id("app", &["check", "app"]), "check app");
        assert_eq!(command_id("ckeletin-rust", &["ping"]), "ping");
    }

    #[test]
    fn exit_code_of_uses_the_code_the_command_chose() {
        let boxed: Box<dyn std::error::Error> = Box::new(ExitError::new("missing person", 4));
        assert_eq!(exit_code_of(boxed.as_ref()), 4);
        assert_eq!(boxed.to_string(), "missing person");
    }

    #[test]
    fn exit_code_of_rejects_zero_on_an_error() {
        let err = ExitError::new("no", 0);
        assert_eq!(err.code(), 0);
        assert_eq!(exit_code_of(&err), EXIT_FAILURE);
    }

    #[test]
    fn exit_code_of_defaults_when_the_error_has_no_code() {
        let err = std::io::Error::other("disk full");
        assert_eq!(exit_code_of(&err), EXIT_FAILURE);
        let wrapped = ExitError::from(std::io::Error::other("disk full"));
        assert_eq!(wrapped.to_string(), "disk full");
        assert_eq!(exit_code_of(&wrapped), EXIT_FAILURE);
    }

    #[test]
    fn exit_code_of_reads_exit_error_through_source() {
        #[derive(Debug)]
        struct Wrap(ExitError);
        impl std::fmt::Display for Wrap {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                std::fmt::Display::fmt(&self.0, f)
            }
        }
        impl std::error::Error for Wrap {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        let err = Wrap(ExitError::new("missing person", 7));
        assert_eq!(exit_code_of(&err), 7);
    }

    #[test]
    fn status_agrees_pairs_success_with_zero_and_error_with_nonzero() {
        assert!(status_agrees(&Status::Success, 0));
        assert!(!status_agrees(&Status::Success, 1));
        assert!(status_agrees(&Status::Error, 1));
        assert!(status_agrees(&Status::Error, 4));
        assert!(!status_agrees(&Status::Error, 0));
    }

    #[test]
    fn json_error_command_can_be_a_nested_path() {
        let output = Output::new(OutputMode::Json);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        output
            .error("check model", "no", &mut stdout, &mut stderr)
            .unwrap();
        let envelope: Envelope = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(envelope.status, Status::Error);
        assert_eq!(envelope.command, "check model");
        assert!(status_agrees(
            &envelope.status,
            exit_code_of(&ExitError::new("no", 3))
        ));
    }
}
