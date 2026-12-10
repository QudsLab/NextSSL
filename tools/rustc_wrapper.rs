//! RUSTC_WRAPPER of the platform jobs (.github/workflows/platform.yml): sccache, except for a compiler call
//! whose argument list is too long to pass on.
//!
//! nextssl-registry, nextssl and nextssl-ffi depend on all 3395 algorithm crates, so their rustc call carries
//! about 7000 --extern/-L arguments. sccache re-spawns the compiler with that list: macOS refuses it ("Argument
//! list too long", E2BIG) and on Windows cargo already had to pass it as an @argfile, which reached rustc
//! without the dependency list ("can't find crate for `nextssl_core`"), both in CI run 48613292059. Those few
//! crates go straight to the compiler through a rustc @argfile and are not cached; every other crate still
//! goes through sccache.
//!
//! Built in CI with `rustc -O tools/rustc_wrapper.rs` (no dependencies). Not part of any build: it only
//! decides how the compiler is started, not what it compiles.
//!
//! Arguments: `<compiler> [rustc path, under clippy-driver] <rustc arguments...>`.

use std::process::{exit, Command};

/// Above this many bytes of arguments the call bypasses sccache (macOS ARG_MAX is 1 MiB including the
/// environment; the Windows command line is 32 KiB, beyond which cargo passes an @argfile).
const LIMIT: usize = 200_000;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("rustc_wrapper: no compiler given");
        exit(2);
    }
    let total: usize = args.iter().map(|a| a.len() + 1).sum();
    let has_argfile = args.iter().skip(1).any(|a| a.starts_with('@'));
    let status = if total < LIMIT && !has_argfile {
        let inner = std::env::var("NEXTSSL_RUSTC_WRAPPER_INNER").unwrap_or_else(|_| "sccache".into());
        Command::new(inner).args(&args).status()
    } else if has_argfile {
        // cargo already wrote the list to a file: the compiler reads it itself.
        Command::new(&args[0]).args(&args[1..]).status()
    } else {
        // Keep the compiler and, under clippy-driver, the rustc path it expects first; the rest go to a file.
        let keep = if args.len() > 1 && !args[1].starts_with('-') { 2 } else { 1 };
        let dir = std::env::var("CARGO_TARGET_TMPDIR")
            .or_else(|_| std::env::var("RUNNER_TEMP"))
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
        let path = dir.join(format!("nsl-rustc-args-{}.txt", std::process::id()));
        if let Err(e) = std::fs::write(&path, args[keep..].join("\n")) {
            eprintln!("rustc_wrapper: cannot write {}: {e}", path.display());
            exit(2);
        }
        let mut arg = std::ffi::OsString::from("@");
        arg.push(path.as_os_str());
        let st = Command::new(&args[0]).args(&args[1..keep]).arg(arg).status();
        let _ = std::fs::remove_file(&path);
        st
    };
    match status {
        Ok(s) => exit(s.code().unwrap_or(1)),
        Err(e) => {
            eprintln!("rustc_wrapper: cannot start {}: {e}", args[0]);
            exit(2);
        }
    }
}
