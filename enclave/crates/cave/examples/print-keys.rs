//! Prints the caller and capability keys this build compiles in, for the deploy pre-flight (deploy.sh compares it
//! with `release/deploy/cave-keys.<channel>.json` and refuses a mismatch, an empty set, or dev keys in production):
//!   cargo run -q -p cave [--features staging] --example print-keys
//! Output: `{"channel", "callers": [{service, kid, public, methods}], "capabilityKeys": [{kid, public}], "dev": bool}`:
//! every caller key with the only methods it may sign. Staging builds: the dev keys, then `cave-keys-staging.json`.
//! It fails (exit 1) on any key set the image would refuse at boot.
use std::process::ExitCode;

use cave::nitro;

fn main() -> ExitCode {
    let staging = cfg!(feature = "staging");
    // Exactly the keys the image boots with (`nitro::auth_keys`): a production file the image would refuse (a service
    // without a key, a dev key, a key shared with the staging file) fails here, before any deploy.
    let keys = match nitro::auth_keys() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("print-keys: {}", e.message);
            return ExitCode::FAILURE;
        }
    };
    let keys_json = keys.describe();
    let ordered = serde_json::json!({
        "channel": nitro::CHANNEL,
        "callers": keys_json["callers"],
        "capabilityKeys": keys_json["capabilityKeys"],
        "dev": staging || keys.has_dev_key(),
    });
    println!("{}", serde_json::to_string_pretty(&ordered).expect("JSON"));
    ExitCode::SUCCESS
}
