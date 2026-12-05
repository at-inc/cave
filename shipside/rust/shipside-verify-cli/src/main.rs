//! `shipside-verify`: verify a Shipside bundle from the command line.
//!
//! ```text
//! shipside-verify --bundle FILE --trusted-root FILE --product P --channel C
//!                 [--now UNIX] [--root-version N] [--targets-version N] [--floor N]
//! ```
//!
//! Prints one line of JSON, `{"ok":true,"releaseId":…,"sequence":…,"newState":{…}}`
//! or `{"ok":false,"error":"E_…"}`, and exits 0 on success, 1 on a
//! verification failure and 2 on a usage error. `--trusted-root` is the raw
//! root payload (canonical JSON, no trailing newline). `--now` defaults to
//! the system clock.

#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use shipside_verify::primitives::hex_encode;
use shipside_verify::{verify_bundle, Inputs, State};

const USAGE: &str = "usage: shipside-verify --bundle FILE --trusted-root FILE --product P --channel C \
[--now UNIX] [--root-version N] [--targets-version N] [--floor N]";

struct Args {
    bundle: String,
    trusted_root: String,
    product: String,
    channel: String,
    now: Option<u64>,
    state: State,
}

fn parse_args(mut it: impl Iterator<Item = String>) -> Result<Args, String> {
    let (mut bundle, mut trusted_root, mut product, mut channel) = (None, None, None, None);
    let mut now = None;
    let mut state = State::default();
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("missing value for {flag}"));
        let number = |v: String| v.parse::<u64>().map_err(|_| format!("not a number: {v}"));
        match flag.as_str() {
            "--bundle" => bundle = Some(value()?),
            "--trusted-root" => trusted_root = Some(value()?),
            "--product" => product = Some(value()?),
            "--channel" => channel = Some(value()?),
            "--now" => now = Some(number(value()?)?),
            "--root-version" => state.root_version = number(value()?)?,
            "--targets-version" => state.targets_version = number(value()?)?,
            "--floor" => state.floor = number(value()?)?,
            "-h" | "--help" => return Err(String::new()),
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    match (bundle, trusted_root, product, channel) {
        (Some(bundle), Some(trusted_root), Some(product), Some(channel)) => {
            Ok(Args { bundle, trusted_root, product, channel, now, state })
        }
        _ => Err(String::from("--bundle, --trusted-root, --product and --channel are required")),
    }
}

fn main() -> ExitCode {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(msg) => {
            if !msg.is_empty() {
                eprintln!("shipside-verify: {msg}");
            }
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let read = |path: &str| {
        std::fs::read(path).map_err(|e| {
            eprintln!("shipside-verify: cannot read {path}: {e}");
            ExitCode::from(2)
        })
    };
    let bundle = match read(&args.bundle) {
        Ok(b) => b,
        Err(code) => return code,
    };
    let trusted_root = match read(&args.trusted_root) {
        Ok(b) => b,
        Err(code) => return code,
    };
    let now =
        args.now.unwrap_or_else(|| SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0));
    let inputs =
        Inputs { trusted_root: &trusted_root, state: args.state, now, product: &args.product, channel: &args.channel };
    match verify_bundle(&bundle, &inputs) {
        Ok(v) => {
            println!(
                "{{\"ok\":true,\"releaseId\":\"{}\",\"sequence\":{},\"newState\":{{\"rootVersion\":{},\"targetsVersion\":{},\"floor\":{}}}}}",
                hex_encode(&v.release_id),
                v.statement.sequence,
                v.new_state.root_version,
                v.new_state.targets_version,
                v.new_state.floor
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!("{{\"ok\":false,\"error\":\"{}\"}}", e.code());
            ExitCode::from(1)
        }
    }
}
