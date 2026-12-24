mod support;

use support::{Fixture, tack};

#[test]
fn a_changed_system_is_shown_like_an_opentofu_plan() {
    let fixture = Fixture::new();
    let old = fixture.system(
        "old",
        &["bash-5.2", "git-2.47.0", "hello-0.0.1", "vim-9.1"],
        &["glibc-2.40", "openssl-3.3.1", "zlib-1.3"],
    );
    let new = fixture.system(
        "new",
        &[
            "bash-5.2",
            "git-2.47.0#rebuilt",
            "hello-0.0.3",
            "ripgrep-14.1.0",
        ],
        &["glibc-2.40", "openssl-3.3.2", "pcre2-10.44"],
    );

    let expected = format!(
        r#"  ~ system = "{}" -> "{}"

  ~ packages = {{
      ~ "git"     = "2.47.0" # rebuilt
      ~ "hello"   = "0.0.1" -> "0.0.3"
      + "ripgrep" = "14.1.0"
      - "vim"     = "9.1" -> null
        # (1 unchanged hidden)
    }}

  ~ dependencies = {{
      ~ "openssl"     = "3.3.1" -> "3.3.2"
      + "pcre2"       = "10.44"
      ~ "system-path" = (no version) # rebuilt
      - "zlib"        = "1.3" -> null
        # (1 unchanged hidden)
    }}

Plan: 2 to add, 5 to change, 2 to remove.
"#,
        old.display(),
        new.display()
    );
    assert_eq!(fixture.compare(&old, &new).success(), expected);
}

#[test]
fn the_same_system_has_no_changes() {
    let fixture = Fixture::new();
    let system = fixture.system("one", &["hello-1.0"], &["glibc-2.40"]);

    let shown = fixture.compare(&system, &system).success();

    assert_eq!(shown, "No changes. Both are the same system.\n");
}

#[test]
fn systems_that_differ_only_in_themselves_are_not_unchanged() {
    let fixture = Fixture::new();
    let old = fixture.system_with_profile("old", "shared", &["hello-1.0"], &["glibc-2.40"]);
    let new = fixture.system_with_profile("new", "shared", &["hello-1.0"], &["glibc-2.40"]);

    let shown = fixture.compare(&old, &new).success();

    assert!(!shown.contains("No changes"), "{shown}");
    assert!(shown.contains("# packages (1 unchanged hidden)"), "{shown}");
    assert!(
        shown.contains("Plan: 0 to add, 1 to change, 0 to remove."),
        "{shown}"
    );
}

#[test]
fn a_removed_package_that_stays_as_a_dependency_is_still_a_removal() {
    let fixture = Fixture::new();
    let old = fixture.system("old", &["curl-8.0", "hello-1.0"], &[]);
    let new = fixture.system("new", &["hello-1.0"], &["curl-8.0"]);

    let shown = fixture.compare(&old, &new).success();

    assert!(shown.contains(r#"- "curl" = "8.0" -> null"#), "{shown}");
    assert!(
        shown.contains("Plan: 0 to add, 2 to change, 1 to remove."),
        "{shown}"
    );
}

#[test]
fn losing_one_of_several_versions_is_shown() {
    let fixture = Fixture::new();
    let old = fixture.system("old", &[], &["openssl-1.1", "openssl-3.3"]);
    let new = fixture.system("new", &[], &["openssl-3.3"]);

    let shown = fixture.compare(&old, &new).success();

    assert!(shown.contains(r#"= ["1.1", "3.3"] -> "3.3""#), "{shown}");
}

#[test]
fn losing_one_of_several_builds_of_a_version_is_shown() {
    let fixture = Fixture::new();
    let old = fixture.system("old", &[], &["zlib-1.3", "zlib-1.3#other"]);
    let new = fixture.system("new", &[], &["zlib-1.3"]);

    let shown = fixture.compare(&old, &new).success();

    assert!(shown.contains(r#"= "1.3" x2 -> "1.3""#), "{shown}");
}

#[test]
fn a_failed_read_of_either_system_is_an_error() {
    for query in ["requisites", "references"] {
        for broken in ["old", "new"] {
            let fixture = Fixture::new();
            let old = fixture.system("old", &["hello-1.0"], &[]);
            let new = fixture.system("new", &["hello-2.0"], &[]);
            fixture.fail_query(broken, query);

            let error = fixture.compare(&old, &new).failure();

            assert!(error.contains("the store is broken"), "{error}");
        }
    }
}

#[test]
fn a_partial_read_is_an_error() {
    for lost in [
        "hello-1.0",
        "system-path#old",
        "nixos-system-demo-25.11#old",
    ] {
        let fixture = Fixture::new();
        let old = fixture.system("old", &["hello-1.0"], &["glibc-2.40"]);
        let new = fixture.system("new", &["hello-2.0"], &["glibc-2.40"]);
        fixture.drop_from_closure("old", lost);

        let error = fixture.compare(&old, &new).failure();

        assert!(error.contains("incomplete answer"), "{lost}: {error}");
    }
}

#[test]
fn output_that_is_not_a_store_path_is_an_error() {
    let fixture = Fixture::new();
    let old = fixture.system("old", &["hello-1.0"], &[]);
    let new = fixture.system("new", &["hello-2.0"], &[]);
    fixture.add_line_to_closure("new", "not a store path");

    let error = fixture.compare(&old, &new).failure();

    assert!(error.contains("is not a Nix store path"), "{error}");
}

#[test]
fn a_missing_nix_store_command_is_an_error() {
    let fixture = Fixture::new();
    let old = fixture.system("old", &["hello-1.0"], &[]);
    let new = fixture.system("new", &["hello-2.0"], &[]);
    fixture.remove_nix_store();

    let error = fixture.compare(&old, &new).failure();

    assert!(error.contains("cannot run nix-store"), "{error}");
}

#[test]
fn a_path_that_is_not_a_built_system_is_an_error() {
    let fixture = Fixture::new();
    let system = fixture.system("old", &["hello-1.0"], &[]);
    let package = fixture.store_path("hello-1.0");

    let error = fixture.compare(&system, &package).failure();
    assert!(error.contains("is not a built system"), "{error}");

    let error = fixture.compare(&system, "missing".as_ref()).failure();
    assert!(error.contains("cannot read the system missing"), "{error}");
}

const FLAKE_SYSTEM: &str = ".#nixosConfigurations.demo";
const FLAKE_INSTALLABLE: &str = r#".#nixosConfigurations."demo".config.system.build.toplevel"#;

#[test]
fn a_system_in_a_flake_is_built_and_compared() {
    let fixture = Fixture::new();
    let old = fixture.system("old", &["hello-0.0.1"], &[]);
    let new = fixture.system("new", &["hello-0.0.3"], &[]);
    fixture.flake_builds(FLAKE_INSTALLABLE, &[&new]);

    let shown = fixture.compare(&old, FLAKE_SYSTEM.as_ref()).success();

    assert_eq!(shown, fixture.compare(&old, &new).success());
    assert!(shown.contains(r#""0.0.1" -> "0.0.3""#), "{shown}");
}

#[test]
fn a_flake_that_does_not_build_is_an_error() {
    let fixture = Fixture::new();
    let old = fixture.system("old", &["hello-0.0.1"], &[]);
    let new = fixture.system("new", &["hello-0.0.3"], &[]);
    fixture.flake_builds(FLAKE_INSTALLABLE, &[&new]);
    fixture.fail_build();

    let error = fixture.compare(&old, FLAKE_SYSTEM.as_ref()).failure();

    assert!(error.contains("the build is broken"), "{error}");
    assert!(
        error.contains("cannot build .#nixosConfigurations"),
        "{error}"
    );
}

#[test]
fn a_flake_that_builds_anything_but_one_path_is_an_error() {
    let fixture = Fixture::new();
    let old = fixture.system("old", &["hello-0.0.1"], &[]);
    let new = fixture.system("new", &["hello-0.0.3"], &[]);
    for built in [&[][..], &[&old, &new]] {
        fixture.flake_builds(FLAKE_INSTALLABLE, built);

        let error = fixture.compare(&old, FLAKE_SYSTEM.as_ref()).failure();

        assert!(error.contains("instead of one"), "{error}");
    }
}

#[test]
fn a_flake_without_a_system_name_is_an_error() {
    let fixture = Fixture::new();
    let old = fixture.system("old", &["hello-0.0.1"], &[]);
    let folder = fixture.flake_folder();

    let error = fixture.compare(&old, &folder).failure();

    assert!(error.contains("name the system in it"), "{error}");
}

#[test]
fn running_it_without_a_system_is_an_error() {
    assert!(tack().run_to_end().failure().contains("Usage:"));
}

#[test]
fn applying_anything_but_one_system_is_an_error() {
    for systems in [&[][..], &["./old", "./new"]] {
        let error = tack().args(&["apply"]).args(systems).run_to_end().failure();
        assert!(error.contains("apply expects one system"), "{error}");
    }
}
