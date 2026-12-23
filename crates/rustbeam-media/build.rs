use std::path::Path;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_OPUS");
    println!("cargo:rerun-if-env-changed=PKG_CONFIG_PATH");

    if std::env::var_os("CARGO_FEATURE_OPUS").is_none() {
        return;
    }

    match Command::new("pkg-config")
        .args(["--libs-only-L", "opus"])
        .output()
    {
        Ok(output) if output.status.success() => {
            for path in String::from_utf8_lossy(&output.stdout).split_whitespace() {
                if let Some(path) = path.strip_prefix("-L") {
                    println!("cargo:rustc-link-search=native={path}");
                }
            }
        }
        _ => {
            // Homebrew's Apple Silicon default, plus common system locations for
            // hosts without pkg-config. The linker still searches its own defaults.
            for path in [
                "/opt/homebrew/lib",
                "/usr/local/lib",
                "/usr/lib",
                "/usr/lib64",
            ] {
                if Path::new(path).join("libopus.dylib").exists()
                    || Path::new(path).join("libopus.so").exists()
                    || Path::new(path).join("libopus.a").exists()
                {
                    println!("cargo:rustc-link-search=native={path}");
                    break;
                }
            }
        }
    }

    println!("cargo:rustc-link-lib=opus");
}
