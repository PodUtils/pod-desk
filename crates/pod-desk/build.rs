//! Records the IronRDP commit and the git commit of this build for `pod-desk version --json`.
fn main() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let ironrdp = std::fs::read_to_string(root.join("IRONRDP-COMMIT")).unwrap_or_default();
    println!("cargo:rustc-env=POD_DESK_IRONRDP_COMMIT={}", ironrdp.trim());
    let commit = std::env::var("POD_DESK_GIT_COMMIT")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::process::Command::new("git")
                .args(["-C", root.to_str()?, "rev-parse", "HEAD"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        });
    println!(
        "cargo:rustc-env=POD_DESK_GIT_COMMIT={}",
        commit.unwrap_or_else(|| "unknown".into())
    );
    println!("cargo:rerun-if-changed=../../IRONRDP-COMMIT");
    println!("cargo:rerun-if-env-changed=POD_DESK_GIT_COMMIT");
}
