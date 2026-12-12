//! Finds the native library of this release, downloading and checking it on first use.
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::{env, process};

use sha2::{Digest, Sha256};

use crate::{abi, Error};

fn fail(e: impl std::fmt::Display) -> Error {
    Error::Library(e.to_string())
}

fn var(name: &str) -> Option<PathBuf> {
    env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from)
}

/// Platform name of the release archives and the library file in them.
fn platform() -> Result<(&'static str, &'static str), Error> {
    Ok(match (env::consts::OS, env::consts::ARCH) {
        ("linux", "x86_64") => ("linux-x64", "libnextssl_ffi.so"),
        ("linux", "aarch64") => ("linux-arm64", "libnextssl_ffi.so"),
        ("windows", "x86_64") => ("windows-x64", "nextssl_ffi.dll"),
        ("windows", "aarch64") => ("windows-arm64", "nextssl_ffi.dll"),
        ("macos", "aarch64") => ("macos-arm64", "libnextssl_ffi.dylib"),
        (os, arch) => return Err(fail(format!("no prebuilt library for {os}/{arch}"))),
    })
}

fn cache_dir() -> Result<PathBuf, Error> {
    if let Some(d) = var("NEXTSSL_CACHE") {
        return Ok(d);
    }
    let home = || var("HOME");
    let dir = match env::consts::OS {
        "windows" => var("LOCALAPPDATA").map(|d| d.join("nextssl")),
        "macos" => home().map(|d| d.join("Library/Caches/nextssl")),
        _ => var("XDG_CACHE_HOME")
            .or_else(|| home().map(|d| d.join(".cache")))
            .map(|d| d.join("nextssl")),
    };
    dir.ok_or_else(|| fail("no cache directory: set NEXTSSL_CACHE"))
}

pub(crate) fn library(copyleft: bool) -> Result<PathBuf, Error> {
    if let Some(p) = var("NEXTSSL_LIBRARY") {
        return Ok(p);
    }
    let (plat, lib) = platform()?;
    let key = if copyleft {
        format!("{plat}-copyleft")
    } else {
        plat.to_string()
    };
    let dest = cache_dir()?.join(abi().version).join(&key);
    if !dest.join("VERIFIED").is_file() {
        fetch(&key, lib, &dest)?;
    }
    Ok(dest.join(lib))
}

fn get(url: &str) -> Result<impl Read, Error> {
    let agent = ureq::AgentBuilder::new()
        .https_only(true)
        .user_agent(&format!("nextssl-rust/{}", abi().version))
        .build();
    Ok(agent.get(url).call().map_err(fail)?.into_reader())
}

fn fetch(key: &str, lib: &str, dest: &Path) -> Result<(), Error> {
    let archive = format!("nextssl-{}-{key}.tar.gz", abi().version);
    let mut sums = String::new();
    get(&format!("{}/SHA256SUMS", abi().release_url))?
        .take(1 << 20)
        .read_to_string(&mut sums)
        .map_err(fail)?;
    let want = sums
        .lines()
        .filter_map(|l| l.split_once(char::is_whitespace))
        .find(|(_, f)| f.trim().trim_start_matches('*') == archive)
        .map(|(sum, _)| sum.to_string())
        .ok_or_else(|| fail(format!("{archive} is not in the release's SHA256SUMS")))?;
    fs::create_dir_all(dest).map_err(fail)?;
    let tmp = dest.join(format!("download-{}.tar.gz", process::id()));
    let done = install(&archive, &want, &tmp, dest, lib);
    // The archive is not needed any more; a file that cannot be removed does not make the result wrong.
    let _ = fs::remove_file(&tmp);
    done
}

fn install(archive: &str, want: &str, tmp: &Path, dest: &Path, lib: &str) -> Result<(), Error> {
    let got = download(&format!("{}/{archive}", abi().release_url), tmp)?;
    if got != want {
        return Err(fail(format!("{archive} has SHA-256 {got}, expected {want}")));
    }
    if !unpack(tmp, dest, lib).map_err(fail)? {
        return Err(fail(format!("{archive} holds no {lib}")));
    }
    fs::write(dest.join("VERIFIED"), format!("{want}\n")).map_err(fail)
}

/// Downloads `url` to `file` and returns the SHA-256 of what was written.
fn download(url: &str, file: &Path) -> Result<String, Error> {
    let mut body = get(url)?;
    let mut out = File::create(file).map_err(fail)?;
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = body.read(&mut buf).map_err(fail)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
        out.write_all(&buf[..n]).map_err(fail)?;
    }
    Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn unpack(archive: &Path, dest: &Path, lib: &str) -> io::Result<bool> {
    let mut found = false;
    let file = io::BufReader::new(File::open(archive)?);
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(file));
    for entry in tar.entries()? {
        let mut entry = entry?;
        let name = entry.path()?.file_name().and_then(|n| n.to_str()).map(String::from);
        let Some(base) = name.filter(|n| [lib, "LICENSE", "BUILD_INFO.txt"].contains(&n.as_str())) else {
            continue;
        };
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let part = dest.join(format!("{base}.{}", process::id()));
        io::copy(&mut entry, &mut File::create(&part)?)?;
        fs::rename(&part, dest.join(&base))?;
        found |= base == lib;
    }
    Ok(found)
}
