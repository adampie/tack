use std::process::Command;

#[test]
fn an_unfinished_comparison_never_looks_like_success() {
    let output = Command::new(env!("CARGO_BIN_EXE_tack")).output().unwrap();

    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}
