//! Takes the adapter of each enabled algorithm from its registry crate (`algos/<kind>/<family>/<id>/glue.rs`), so
//! the no_std build runs the same code as the KAT-tested one. The only edits: `std::` paths that exist in `core`,
//! the `alloc` prelude names, and the KAT directory of the adapter's own tests.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::{env, fs};

const PRELUDE: &str = "#[allow(unused_imports)]\nuse alloc::{borrow::ToOwned, boxed::Box, format, string::{String, ToString}, vec, vec::Vec};\n";

/// The directory of an algorithm id below `algos/`.
fn algo_dir(algos: &Path, id: &str) -> PathBuf {
    let mut hits = Vec::new();
    for kind in fs::read_dir(algos).expect("algos/").flatten() {
        for family in fs::read_dir(kind.path()).into_iter().flatten().flatten() {
            let dir = family.path().join(id);
            if dir.join("glue.rs").is_file() {
                hits.push(dir);
            }
        }
    }
    assert_eq!(hits.len(), 1, "{id}: {} crates found", hits.len());
    hits.remove(0)
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=Cargo.toml");
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let algos = root.join("../../algos");
    let manifest = fs::read_to_string(root.join("Cargo.toml")).unwrap();

    // the feature list `all = [...]` is the id list
    let list = manifest.split("\nall = [").nth(1).unwrap();
    let list = list.split(']').next().unwrap();
    let ids = list.split('"').skip(1).step_by(2);

    let (mut mods, mut ctors) = (String::new(), String::new());
    for id in ids {
        let var = format!("CARGO_FEATURE_{}", id.to_uppercase().replace('-', "_"));
        if env::var_os(var).is_none() {
            continue;
        }
        let dir = algo_dir(&algos, id);
        let glue = dir.join("glue.rs");
        println!("cargo:rerun-if-changed={}", glue.display());
        let src = fs::read_to_string(&glue).unwrap().replace("\r\n", "\n");
        let (code, tests) = match src.find("#[cfg(test)]") {
            Some(p) => src.split_at(p),
            None => (src.as_str(), ""),
        };
        let mut code = code
            .replace("std::hint::", "core::hint::")
            .replace("std::sync::atomic", "core::sync::atomic");
        assert!(!code.contains("std::"), "{id}: the adapter needs std");
        if id == "sha3-512" {
            // this crate pins another sha3 version than the rest
            code = code.replace("sha3::", "sha3_012::");
        }
        let kat_dir = format!("{:?}", dir.display().to_string());
        let kat_path = dir.join("kat").display().to_string().replace('\\', "/");
        let tests = tests
            .replace("env!(\"CARGO_MANIFEST_DIR\")", &kat_dir)
            .replace(
                "include_str!(\"kat/",
                &format!("include_str!(\"{kat_path}/"),
            );
        // inner docs and attributes first, then the prelude, then the items
        let body = code
            .lines()
            .position(|l| !l.starts_with("//!") && !l.starts_with("#![") && !l.trim().is_empty())
            .unwrap();
        let lines: Vec<&str> = code.lines().collect();
        let text = format!(
            "{}\n{PRELUDE}{}\n{tests}",
            lines[..body].join("\n"),
            lines[body..].join("\n")
        );
        let name = format!("a_{}", id.replace('-', "_"));
        let file = out.join(format!("{name}.rs"));
        fs::write(&file, text).unwrap();
        writeln!(
            mods,
            "#[path = {:?}]\nmod {name};",
            file.display().to_string()
        )
        .unwrap();
        writeln!(
            ctors,
            "/// Adapter of `{id}`.\npub use {name}::new as {};",
            id.replace('-', "_")
        )
        .unwrap();
    }
    fs::write(out.join("adapters.rs"), mods + &ctors).unwrap();
}
