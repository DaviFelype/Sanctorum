#![forbid(unsafe_code)]

use std::process::Command;

#[test]
fn binary_prints_version_and_exits_zero() {
    let output = Command::new(env!("CARGO_BIN_EXE_sanctorum"))
        .arg("--version")
        .output()
        .unwrap();

    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "sanctorum 0.1.0 (vault format v1)\n"
    );
}

#[test]
fn binary_rejects_unknown_argument_with_status_2() {
    let output = Command::new(env!("CARGO_BIN_EXE_sanctorum"))
        .arg("--unknown-flag")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "error: unknown argument '--unknown-flag'\n"
    );
}
