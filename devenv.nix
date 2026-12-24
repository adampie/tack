{
  languages.rust.enable = true;

  # Run by `devenv test`.
  enterTest = ''
    cargo --version
    rustc --version
    cargo clippy --version
    cargo fmt --version
    rust-analyzer --version
  '';
}
