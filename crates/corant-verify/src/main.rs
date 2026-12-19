use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use corant_verify::verify_bundle_path;

fn main() -> ExitCode {
    let mut json = false;
    let mut args: Vec<String> = env::args().skip(1).collect();
    args.retain(|a| {
        if a == "--json" {
            json = true;
            false
        } else {
            true
        }
    });
    if args.len() == 2 && args[0] == "bundle" {
        let report = verify_bundle_path(&PathBuf::from(&args[1]));
        if json {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
        } else {
            print!("{}", report.render());
        }
        return if report.ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        };
    }
    eprintln!("usage: corant-verify [--json] bundle <path>");
    ExitCode::from(2)
}
