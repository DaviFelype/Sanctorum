use std::process::Command;

fn bad_shell() {
    // ruleid: rust-no-shell
    let _ = Command::new("sh");
    // ruleid: rust-no-shell
    let _ = std::process::Command::new("/bin/bash");
    // ruleid: rust-no-shell-c-flag
    let _ = Command::new("wl-copy").arg("-c");
}

fn good_direct() {
    // ok: rust-no-shell
    // ok: rust-no-shell-c-flag
    let _ = Command::new("wl-copy").arg("--clear");
}
