use clap::error::ErrorKind;
use clap::{Parser, Subcommand, ValueEnum};
use ioguard_core::{fail_closed_json, scan_bytes, Direction, ScanOptions, Verdict};
use std::io::{self, Read};
use std::process;

/// Exit code for a `block` verdict — and for every error path (fail-closed).
const EXIT_BLOCK: i32 = 20;

#[derive(Parser)]
#[command(
    name = "ioguard",
    version,
    about = "LLM I/O safety and secret scanning"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan stdin for secrets and safety violations.
    Scan {
        /// Direction of the text (input from user, or output from LLM).
        #[arg(long, default_value = "input")]
        direction: DirectionArg,

        /// Output format (only json is supported).
        #[arg(long, default_value = "json")]
        format: FormatArg,

        /// BCP 47 locale tag (e.g. "ar", "he", "fa", "ur"). RTL locales exempt bidi controls.
        #[arg(long)]
        locale: Option<String>,

        /// Maximum input size in bytes; longer input is blocked (limits.input_too_large).
        #[arg(long, default_value_t = ioguard_core::DEFAULT_MAX_INPUT_BYTES)]
        max_input_bytes: usize,

        /// Extra envelope/tool tag name to block as special_token.delimiter
        /// (repeatable; added to the defaults).
        #[arg(long = "delimiter", value_name = "TAG")]
        delimiters: Vec<String>,

        /// Extra trusted host whose look-alikes are blocked
        /// (repeatable; added to the defaults).
        #[arg(long = "trusted-host", value_name = "HOST")]
        trusted_hosts: Vec<String>,
    },
}

#[derive(ValueEnum, Clone)]
enum DirectionArg {
    Input,
    Output,
}

#[derive(ValueEnum, Clone)]
enum FormatArg {
    Json,
}

/// Print the fail-closed block response and exit with the block code.
fn fail_closed(error: &str) -> ! {
    println!("{}", fail_closed_json(error));
    process::exit(EXIT_BLOCK);
}

fn main() {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) => {
            e.exit()
        }
        Err(e) => {
            eprint!("{e}");
            fail_closed(&format!("invalid arguments ({:?})", e.kind()));
        }
    };

    match cli.command {
        Command::Scan {
            direction,
            locale,
            max_input_bytes,
            delimiters,
            trusted_hosts,
            ..
        } => {
            let dir = match direction {
                DirectionArg::Input => Direction::Input,
                DirectionArg::Output => Direction::Output,
            };

            // Read raw bytes: invalid UTF-8 is scanned lossily and blocked by
            // scan_bytes rather than aborting with no verdict. Read at most one
            // byte past the limit: enough for scan_bytes to see the input is
            // oversize, without buffering an unbounded stream.
            let mut input = Vec::new();
            let read_cap = u64::try_from(max_input_bytes)
                .unwrap_or(u64::MAX)
                .saturating_add(1);
            if let Err(e) = io::stdin().take(read_cap).read_to_end(&mut input) {
                fail_closed(&format!("failed to read stdin: {e}"));
            }

            let opts = ScanOptions {
                direction: dir,
                locale,
                max_input_bytes,
                deployment_delimiters: ioguard_core::default_deployment_delimiters()
                    .into_iter()
                    .chain(delimiters)
                    .collect(),
                trusted_hosts: ioguard_core::DEFAULT_TRUSTED_HOSTS
                    .iter()
                    .map(|h| (*h).to_string())
                    .chain(trusted_hosts)
                    .collect(),
                ..ScanOptions::default()
            };

            let Ok(result) = std::panic::catch_unwind(|| scan_bytes(&input, &opts)) else {
                fail_closed("internal error: scan panicked");
            };
            let exit_code = match result.verdict {
                Verdict::Allow => 0,
                Verdict::Warn => 10,
                Verdict::Block => EXIT_BLOCK,
            };

            match serde_json::to_string(&result) {
                Ok(json) => {
                    println!("{json}");
                    process::exit(exit_code);
                }
                Err(e) => fail_closed(&format!("serialization failed: {e}")),
            }
        }
    }
}
