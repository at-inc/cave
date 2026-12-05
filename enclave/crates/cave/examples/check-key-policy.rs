//! Runs the enclave's own E1 key-policy check (`cave::policy::check`) outside the enclave, so a deploy fails before
//! restarting the parents if the new release key's policy is not what the enclave will accept.
//!   cargo run -q -p cave --example check-key-policy -- <pcr0 hex> <policy.json from kms:GetKeyPolicy>
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [pcr0, path] = args.as_slice() else {
        eprintln!("usage: check-key-policy <pcr0 hex> <policy.json>");
        return ExitCode::from(2);
    };
    let actual = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("check-key-policy: {path}: {e}");
            return ExitCode::from(2);
        }
    };
    match cave::policy::check(&actual, &cave::policy::Vars::production(pcr0)) {
        Ok(()) => {
            println!("key policy matches the enclave's E1 template");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("check-key-policy: {}", e.message);
            ExitCode::FAILURE
        }
    }
}
