//! install.sh in a throwaway home: builds, installs to ~/.local/bin, connects clients, and runs twice.
//! The service step is skipped, so nothing is registered with the real service manager.
#![cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
use std::process::Command;

fn run_install(home: &Path, target: &Path) {
    let real_home = PathBuf::from(std::env::var_os("HOME").unwrap());
    let cargo_home = std::env::var_os("CARGO_HOME").map_or_else(|| real_home.join(".cargo"), PathBuf::from);
    // The toolchain's own cargo, so rustup (which looks in HOME) is not needed.
    let toolchain = Path::new(env!("CARGO")).parent().unwrap();
    // No ~/.local/bin and no installed clients on PATH, as on a fresh machine.
    let path = std::env::join_paths([toolchain, Path::new("/usr/bin"), Path::new("/bin")]).unwrap();
    let out = Command::new("sh")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("install.sh"))
        .env_clear()
        .env("HOME", home)
        .env("PATH", path)
        .env("CARGO_HOME", cargo_home)
        .env("CARGO_TARGET_DIR", target)
        .env("CARGO_NET_OFFLINE", "true")
        .env("CARGO_BUILD_JOBS", "4")
        // A quick release build for the test; the real one keeps the profile of Cargo.toml.
        .env("CARGO_PROFILE_RELEASE_LTO", "false")
        .env("CARGO_PROFILE_RELEASE_CODEGEN_UNITS", "16")
        .env("AGENTCOURIER_SKIP_SERVICE", "1")
        .output()
        .unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "install.sh failed:\n{text}");
    assert!(text.contains("agentcourier invite <friend-name>"), "{text}");
    assert!(text.contains("export PATH="), "should say how to put ~/.local/bin on PATH:\n{text}");
}

#[test]
fn install_script_installs_and_runs_twice() {
    // A target folder of its own, kept between runs: the profile overrides would otherwise rebuild target/release.
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("install-target");
    let home = Path::new(env!("CARGO_TARGET_TMPDIR")).join("install-home");
    _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();

    run_install(&home, &target);
    let exe = home.join(".local/bin/agentcourier");
    let out = Command::new(&exe).arg("--version").output().unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("agentcourier "));
    run_install(&home, &target);
    assert!(exe.is_file());
    _ = std::fs::remove_dir_all(&home);
}
