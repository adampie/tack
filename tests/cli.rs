mod support;

use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::time::{Duration, Instant};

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
      ~ "hello"   = "0.0.1" -> "0.0.3"
      + "ripgrep" = "14.1.0"
      - "vim"     = "9.1" -> null
        # (1 unchanged element and 1 rebuilt element hidden)
    }}

  ~ dependencies = {{
      ~ "openssl" = "3.3.1" -> "3.3.2"
      + "pcre2"   = "10.44"
      - "zlib"    = "1.3" -> null
        # (1 unchanged element and 1 rebuilt link folder hidden)
    }}

Plan: 2 to add, 3 to change, 2 to remove.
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
    assert!(
        shown.contains("# packages (1 unchanged element hidden)"),
        "{shown}"
    );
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
        shown.contains("Plan: 0 to add, 1 to change, 1 to remove."),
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
fn a_changed_config_file_shows_the_lines_that_changed() {
    let fixture = Fixture::new();

    let shown = fixture
        .compare_file(
            "app.conf",
            "a\nb\nc\nworkers = 1\nd\ne\nf\n",
            "a\nb\nc\nworkers = 2\nd\ne\nf\n",
        )
        .success();

    let expected = r#"
      ~ "app.conf" = <<-EOT
            # (1 unchanged line hidden)
            b
            c
          - workers = 1
          + workers = 2
            d
            e
            # (1 unchanged line hidden)
        EOT
"#;
    assert!(shown.contains(expected), "{shown}");
}

#[test]
fn changed_added_and_removed_files_in_a_folder_are_shown() {
    let fixture = Fixture::new();
    fixture.file_inside("etc#old", "etc/hosts", "one\n");
    fixture.file_inside("etc#old", "etc/gone", "");
    fixture.file_inside("etc#new", "etc/hosts", "two\n");
    fixture.file_inside("etc#new", "etc/fresh", "");
    let old = fixture.system("old", &[], &["etc#old"]);
    let new = fixture.system("new", &[], &["etc#new"]);

    let shown = fixture.compare(&old, &new).success();

    let expected = r#"
      ~ "etc" = {
          + "etc/fresh" = (new file)
          - "etc/gone" = (file) -> null
          ~ "etc/hosts" = <<-EOT
              - one
              + two
            EOT
        }
"#;
    assert!(shown.contains(expected), "{shown}");
}

#[test]
fn a_changed_activation_script_is_shown() {
    let fixture = Fixture::new();
    fixture.file_inside("nixos-system-demo-25.11#old", "activate", "echo one\n");
    fixture.file_inside("nixos-system-demo-25.11#new", "activate", "echo two\n");
    let old = fixture.system("old", &[], &[]);
    let new = fixture.system("new", &[], &[]);

    let shown = fixture.compare(&old, &new).success();

    assert!(shown.contains("~ system_files = {"), "{shown}");
    assert!(shown.contains("+ echo two"), "{shown}");
}

#[test]
fn the_closing_count_includes_files_of_the_system_itself() {
    let fixture = Fixture::new();
    fixture.file_inside("nixos-system-demo-25.11#old", "activate", "echo one\n");
    fixture.file_inside("nixos-system-demo-25.11#old", "gone", "");
    fixture.file_inside("nixos-system-demo-25.11#new", "activate", "echo two\n");
    fixture.file_inside("nixos-system-demo-25.11#new", "fresh", "");
    let old = fixture.system_with_profile("old", "shared", &[], &[]);
    let new = fixture.system_with_profile("new", "shared", &[], &[]);

    let shown = fixture.compare(&old, &new).success();

    // The changes are the system and its activation script.
    assert!(
        shown.contains("Plan: 1 to add, 2 to change, 1 to remove."),
        "{shown}"
    );
}

#[test]
fn a_script_that_only_points_at_an_updated_package_is_counted_and_not_shown() {
    let fixture = Fixture::new();
    let script = |version| format!("exec {}/bin/tool\n", fixture.store_path(version).display());
    fixture.store_file("start#old", &script("tool-1.0"));
    fixture.store_file("start#new", &script("tool-2.0"));
    let old = fixture.system("old", &[], &["start#old", "tool-1.0"]);
    let new = fixture.system("new", &[], &["start#new", "tool-2.0"]);

    let shown = fixture.compare(&old, &new).success();

    assert!(shown.contains(r#""tool" = "1.0" -> "2.0""#), "{shown}");
    assert!(!shown.contains(r#""start""#), "{shown}");
    assert!(
        shown.contains(
            "# (1 element with only store paths changed and 1 rebuilt link folder hidden)"
        ),
        "{shown}"
    );
}

#[test]
fn a_script_that_switches_between_versions_both_systems_have_is_shown() {
    let fixture = Fixture::new();
    let script = |version| format!("exec {}/bin/tool\n", fixture.store_path(version).display());
    fixture.store_file("start#old", &script("tool-1.0"));
    fixture.store_file("start#new", &script("tool-2.0"));
    let old = fixture.system("old", &[], &["start#old", "tool-1.0", "tool-2.0"]);
    let new = fixture.system("new", &[], &["start#new", "tool-1.0", "tool-2.0"]);

    let shown = fixture.compare(&old, &new).success();

    assert!(
        shown.contains("- exec /nix/store/…-tool-1.0/bin/tool"),
        "{shown}"
    );
    assert!(
        shown.contains("+ exec /nix/store/…-tool-2.0/bin/tool"),
        "{shown}"
    );
}

/// Something can still need the old build of a package that was rebuilt, so the new system has both.
#[test]
fn files_that_move_from_a_build_that_stays_to_a_new_one_are_counted() {
    let fixture = Fixture::new();
    for (id, tool) in [("old", "2.0"), ("new", "3.0")] {
        let bash = fixture.store_path(&format!("bash-1.0#{id}"));
        let tool = fixture.store_path(&format!("tool-{tool}"));
        let (bash, tool) = (bash.display(), tool.display());
        let script = format!("#!{bash}/bin/bash\nPATH={bash}/bin:{tool}/bin\n");
        fixture.store_file(&format!("start#{id}"), &script);
        fixture.file_inside(&format!("links#{id}"), "bash", &script);
        fixture.link_inside(&format!("links#{id}"), "sh", &format!("{bash}/bin/sh"));
        for each in ["a", "b"] {
            fixture.store_file(&format!("twin#{each}-{id}"), &format!("{each} {script}"));
        }
        fixture.store_file(
            &format!("changed#{id}"),
            &format!("#!{bash}/bin/bash\n1\n2\n3\nsay {id}\nexec {bash}/bin/bash\n"),
        );
    }
    let old = [
        "start#old",
        "links#old",
        "changed#old",
        "twin#a-old",
        "twin#b-old",
        "bash-1.0#old",
        "tool-2.0",
    ];
    let new = [
        "start#new",
        "links#new",
        "changed#new",
        "twin#a-new",
        "twin#b-new",
        "bash-1.0#old",
        "bash-1.0#new",
        "tool-3.0",
    ];
    let old = fixture.system("old", &[], &old);
    let new = fixture.system("new", &[], &new);

    let expected = r#"
  ~ dependencies = {
      ~ "bash"    = "1.0" -> "1.0" x2
      ~ "changed" = <<-EOT
            # (2 unchanged lines hidden)
            2
            3
          - say old
          + say new
            exec /nix/store/…-bash-1.0/bin/bash
        EOT
      ~ "tool"    = "2.0" -> "3.0"
        # (3 elements with only store paths changed and 1 rebuilt link folder hidden)
    }
"#;
    let shown = fixture.compare(&old, &new).success();
    assert!(shown.contains(expected), "{shown}");
}

/// The new script has lines that are also in the old one, but in other places.
#[test]
fn a_script_where_only_some_lines_move_to_a_new_build_is_counted() {
    let fixture = Fixture::new();
    let line = |id| {
        format!(
            "{}\n",
            fixture.store_path(&format!("tool-1.0#{id}")).display()
        )
    };
    fixture.store_file("start#old", &line("old").repeat(3));
    let moved = [line("new"), line("old"), line("new")].concat();
    fixture.store_file("start#new", &moved);
    let old = fixture.system("old", &[], &["start#old", "tool-1.0#old"]);
    let new = ["start#new", "tool-1.0#old", "tool-1.0#new"];
    let new = fixture.system("new", &[], &new);

    let shown = fixture.compare(&old, &new).success();
    assert!(!shown.contains("\"start\""), "{shown}");
}

#[test]
fn a_script_that_switches_between_builds_both_systems_have_is_shown() {
    let fixture = Fixture::new();
    for id in ["old", "new"] {
        let tool = fixture.store_path(&format!("tool-1.0#{id}"));
        fixture.store_file(
            &format!("start#{id}"),
            &format!("exec {}\n", tool.display()),
        );
    }
    let tools = ["tool-1.0#old", "tool-1.0#new"];
    let old = fixture.system("old", &[], &["start#old", tools[0], tools[1]]);
    let new = fixture.system("new", &[], &["start#new", tools[0], tools[1]]);

    // No other line says that anything about this package changed.
    let shown = fixture.compare(&old, &new).success();
    assert!(shown.contains("~ \"start\" = <<-EOT"), "{shown}");
}

#[test]
fn a_setting_that_looks_like_a_secret_is_shown() {
    let fixture = Fixture::new();
    let token = "ghp_k3J9xQ2mZ8vB4nL7tR1wY6pD5sF0";

    let shown = fixture
        .compare_file(
            "secrets.conf",
            "password = hunter2\n",
            &format!("password = {token}\n\"upskill@example\": true\n"),
        )
        .success();

    assert!(shown.contains("- password = hunter2\n"), "{shown}");
    assert!(
        shown.contains(&format!("+ password = {token}\n")),
        "{shown}"
    );
    assert!(shown.contains("+ \"upskill@example\": true\n"), "{shown}");
}

#[test]
fn a_change_without_lines_to_show_is_still_reported() {
    for (old, new, expected) in [
        ("a", "a\n", "(only line endings changed)"),
        ("a\0b", "a\0c", "(binary contents changed)"),
    ] {
        let fixture = Fixture::new();
        let shown = fixture.compare_file("app.conf", old, new).success();
        assert!(shown.contains(expected), "{shown}");
    }
}

#[test]
fn files_that_share_a_name_are_not_paired_by_guessing() {
    let fixture = Fixture::new();
    for (name, text) in [
        ("conf#1", "1"),
        ("conf#2", "2"),
        ("conf#3", "3"),
        ("conf#4", "4"),
    ] {
        fixture.store_file(name, text);
    }
    let old = fixture.system("old", &[], &["conf#1", "conf#2"]);
    let new = fixture.system("new", &[], &["conf#3", "conf#4"]);

    let shown = fixture.compare(&old, &new).success();

    assert!(
        shown.contains("several share this name, contents not compared"),
        "{shown}"
    );
}

#[test]
fn many_large_files_that_share_a_name_are_compared_quickly() {
    let fixture = Fixture::new();
    let names = |side: &str| -> Vec<String> {
        (0..60)
            .map(|number| format!("source#{side}{number}"))
            .collect()
    };
    let (old, new) = (names("old"), names("new"));
    for name in old.iter().chain(&new) {
        let text: String = (0..2000)
            .map(|line| format!("{name} has setting {line}\n"))
            .collect();
        fixture.store_file(name, &text);
    }
    let paths = |names: &[String]| -> PathBuf {
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        fixture.system(names[0], &[], &names)
    };
    let (old, new) = (paths(&old), paths(&new));

    let started = Instant::now();
    let shown = fixture.compare(&old, &new).success();

    assert!(shown.contains("x60 # rebuilt, several share"), "{shown}");
    // Diffing every pair took minutes.
    assert!(started.elapsed() < Duration::from_secs(20));
}

#[test]
fn a_changed_manual_is_counted_without_its_text() {
    for name in [
        "nixos-manual-html",
        "darwin-manpages",
        "home-configuration-reference-manpage",
    ] {
        let fixture = Fixture::new();

        let shown = fixture
            .compare_file(name, "old option\n", "new option\n")
            .success();

        assert!(
            shown.contains("# rebuilt, changes to the manual not shown"),
            "{shown}"
        );
        assert!(!shown.contains("option"), "{shown}");
        assert!(shown.contains("2 to change"), "{shown}");
    }
}

#[test]
fn a_file_that_cannot_be_read_is_an_error() {
    let fixture = Fixture::new();
    let old = fixture.system("old", &[], &["app.conf#old"]);
    let new = fixture.system("new", &[], &["app.conf#new"]);
    std::fs::remove_dir(fixture.store_path("app.conf#new")).unwrap();

    let error = fixture.compare(&old, &new).failure();

    assert!(error.contains("cannot read"), "{error}");
}

#[test]
fn a_file_cannot_send_commands_to_the_terminal() {
    let fixture = Fixture::new();

    let shown = fixture
        .compare_file("app.conf", "a\n", "a\x1b[2K\rb\n")
        .success();

    assert!(shown.contains(r"+ a\u{1b}[2K\rb"), "{shown}");
    assert!(!shown.contains('\x1b'), "{shown}");
}

#[test]
fn colours_mark_added_removed_and_changed() {
    let fixture = Fixture::new();
    let old = fixture.system("old", &["a-1", "b-1"], &[]);
    let new = fixture.system("new", &["b-2", "c-1"], &[]);

    let shown = fixture.compare_in_colour(&old, &new).success();

    for expected in [
        "\x1b[31m-\x1b[0m \"a\"",
        "\x1b[33m~\x1b[0m \"b\"",
        "\x1b[32m+\x1b[0m \"c\"",
    ] {
        assert!(shown.contains(expected), "{shown:?}");
    }
}

#[test]
fn applying_more_than_one_system_is_an_error() {
    let error = tack()
        .args(&["apply", "./old", "./new"])
        .run_to_end()
        .failure();
    assert!(error.contains("apply expects one system"), "{error}");
}

#[test]
fn plan_compares_like_tack_without_a_command() {
    let fixture = Fixture::new();
    let old = fixture.system("old", &["hello-0.0.1"], &[]);
    let new = fixture.system("new", &["hello-0.0.3"], &[]);
    let args = ["plan", old.to_str().unwrap(), new.to_str().unwrap()];

    let shown = fixture.run_in(&old, &args).success();

    assert_eq!(shown, fixture.compare(&old, &new).success());
}

#[test]
fn a_flake_without_a_system_for_this_machine_is_an_error() {
    let fixture = Fixture::new();
    let folder = fixture.flake_folder();
    for command in ["plan", "apply"] {
        fixture.flake_has_systems(&[]);
        let error = fixture.run_in(&folder, &[command]).failure();
        assert!(error.contains("has no system for this"), "{error}");

        fixture.flake_has_systems(&["not-this-machine"]);
        let error = fixture.run_in(&folder, &[command]).failure();
        assert!(error.contains("It has not-this-machine."), "{error}");
    }
}

#[test]
fn a_flake_that_cannot_be_read_is_an_error() {
    let fixture = Fixture::new();
    let folder = fixture.flake_folder();
    for command in ["plan", "apply"] {
        let error = fixture.run_in(&folder, &[command]).failure();
        assert!(error.contains("the flake is broken"), "{error}");
        assert!(error.contains("cannot read the flake"), "{error}");
    }
}

#[test]
fn a_mistyped_command_is_an_error() {
    let error = tack().args(&["pln"]).run_to_end().failure();
    assert!(error.contains("\"pln\" is not a tack command"), "{error}");
}

#[test]
fn an_update_changes_the_lock_file_of_the_flake_in_this_folder() {
    let fixture = Fixture::new();
    let folder = fixture.flake_folder();

    let shown = fixture.run_in(&folder, &["update"]).success();

    assert!(shown.contains("flake.lock is up to date"), "{shown}");
    let lock_file = std::fs::read_to_string(folder.join("flake.lock")).unwrap();
    assert_eq!(lock_file, "updated\n");
}

#[test]
fn an_update_that_fails_is_an_error() {
    let fixture = Fixture::new();
    let folder = fixture.flake_folder();
    fixture.fail_update();

    let error = fixture.run_in(&folder, &["update"]).failure();

    assert!(error.contains("the update is broken"), "{error}");
    assert!(error.contains("cannot update flake.lock"), "{error}");
}

#[test]
fn updating_with_an_argument_is_an_error() {
    for argument in [".#my-host", "nixpkgs", "--help"] {
        let error = tack().args(&["update", argument]).run_to_end().failure();
        assert!(error.contains("update takes no arguments"), "{error}");
    }
}

#[test]
fn packages_of_users_have_their_own_section() {
    let fixture = Fixture::new();
    fixture.user_profile("home-manager-path#old", &["bat-1.0", "fd-1.0"]);
    fixture.user_profile("home-manager-path#new", &["bat-2.0"]);
    fixture.user_profile("user-environment#old", &["home-manager-path#old", "jq-1.0"]);
    fixture.user_profile("user-environment#new", &["home-manager-path#new", "jq-1.0"]);
    let old = [
        "home-manager-path#old",
        "user-environment#old",
        "bat-1.0",
        "fd-1.0",
        "jq-1.0",
    ];
    let new = [
        "home-manager-path#new",
        "user-environment#new",
        "bat-2.0",
        "jq-1.0",
        // Still needed by something else, but no longer the user's.
        "fd-1.0",
    ];
    let old = fixture.system("old", &["git-1.0"], &old);
    let new = fixture.system("new", &["git-1.0"], &new);

    let shown = fixture.compare(&old, &new).success();

    let expected = r#"
    # packages (1 unchanged element hidden)

  ~ user_packages = {
      ~ "bat" = "1.0" -> "2.0"
      - "fd"  = "1.0" -> null
        # (1 unchanged element hidden)
    }

    # dependencies (3 rebuilt link folders hidden)
"#;
    assert!(shown.contains(expected), "{shown}");
}

/// Links each file to the same place in a package, as a profile does.
fn profile_links(fixture: &Fixture, profile: &str, files: &[(&str, &str)]) {
    for (file, package) in files {
        let target = fixture.store_path(package).join(file);
        fixture.link_inside(profile, file, target.to_str().unwrap());
    }
}

#[test]
fn a_link_folder_is_hidden_when_the_changed_packages_explain_it() {
    let fixture = Fixture::new();
    let (old_profile, new_profile) = ("system-path#old", "system-path#new");
    // git was the only one with a manual, so its whole folder was one link.
    for (package, file) in [
        ("git-1.0", "share/man/git.1"),
        ("git-1.0", "bin/shared"),
        ("fd-1.0", "share/man/fd.1"),
        ("fd-1.0", "bin/fd"),
        ("fd-1.0", "bin/shared"),
        ("jq-1.0", "bin/jq"),
        ("jq-2.0", "bin/jq"),
        ("jq-2.0", "bin/jq-more"),
    ] {
        fixture.file_inside(package, file, package);
    }
    profile_links(
        &fixture,
        old_profile,
        &[
            ("share/man", "git-1.0"),
            ("bin/shared", "git-1.0"),
            ("bin/jq", "jq-1.0"),
        ],
    );
    profile_links(
        &fixture,
        new_profile,
        &[
            ("share/man/git.1", "git-1.0"),
            ("share/man/fd.1", "fd-1.0"),
            ("bin/fd", "fd-1.0"),
            ("bin/shared", "fd-1.0"),
            ("bin/jq", "jq-2.0"),
            ("bin/jq-more", "jq-2.0"),
        ],
    );
    // This is made from the manuals of all packages.
    fixture.file_inside(old_profile, "share/info/dir", "git\n");
    fixture.file_inside(new_profile, "share/info/dir", "git fd\n");
    let old = fixture.system("old", &["git-1.0", "jq-1.0"], &[]);
    let new = fixture.system("new", &["git-1.0", "jq-2.0", "fd-1.0"], &[]);

    let shown = fixture.compare(&old, &new).success();

    assert!(
        shown.contains("\n    # dependencies (1 rebuilt link folder hidden)\n"),
        "{shown}"
    );
    assert!(shown.contains("Plan: 1 to add, 2 to change"), "{shown}");
}

#[test]
fn links_that_change_for_another_reason_are_shown() {
    let fixture = Fixture::new();
    for file in ["bin/git", "bin/new", "lib/a", "lib/b"] {
        fixture.file_inside("git-1.0", file, "");
    }
    fixture.file_inside("jq-1.0", "bin/git", "");
    let old_links = [("bin/git", "git-1.0"), ("lib", "git-1.0")];
    // Someone else's change must not hide the ones to git.
    let new_links = [
        ("bin/git", "jq-1.0"),
        ("bin/new", "git-1.0"),
        ("lib/a", "git-1.0"),
        ("bin/fd", "fd-1.0"),
    ];
    profile_links(&fixture, "system-path#old", &old_links);
    profile_links(&fixture, "system-path#new", &new_links);
    fixture.file_inside("system-path#old", "etc/own", "one\n");
    fixture.file_inside("system-path#new", "etc/own", "two\n");
    let old = fixture.system("old", &["git-1.0", "jq-1.0"], &[]);
    let new = fixture.system("new", &["git-1.0", "jq-1.0", "fd-1.0"], &[]);

    let shown = fixture.compare(&old, &new).success();

    let expected = r#"
      ~ "system-path" = {
          ~ "bin/git" = "/nix/store/…-git-1.0/bin/git" -> "/nix/store/…-jq-1.0/bin/git"
          + "bin/new" = (new file)
          ~ "etc/own" = <<-EOT
              - one
              + two
            EOT
          - "lib/b" = (file) -> null
        }
"#;
    assert!(shown.contains(expected), "{shown}");
}

#[test]
fn a_link_that_moves_to_a_package_that_is_only_counted_is_shown() {
    let fixture = Fixture::new();
    for id in ["old", "new"] {
        let (git, jq) = (format!("git-1.0#{id}"), format!("jq-1.0#{id}"));
        for package in [&git, &jq] {
            fixture.file_inside(package, "bin/shared", "");
            fixture.file_inside(package, "bin/own", "");
        }
        let shared = if id == "old" { &git } else { &jq };
        let profile = format!("system-path#{id}");
        profile_links(&fixture, &profile, &[("bin/shared", shared)]);
        fixture.link_inside(
            &profile,
            "bin/git",
            fixture.store_path(&git).join("bin/own").to_str().unwrap(),
        );
        // This is made from the files of all packages.
        fixture.file_inside(&profile, "share/info/dir", id);
    }
    let old = fixture.system("old", &["git-1.0#old", "jq-1.0#old"], &[]);
    let new = fixture.system("new", &["git-1.0#new", "jq-1.0#new"], &[]);

    let shown = fixture.compare(&old, &new).success();

    let expected = r#"
    # packages (2 rebuilt elements hidden)

  ~ dependencies = {
      ~ "system-path" = {
          ~ "bin/shared" = "/nix/store/…-git-1.0/bin/shared" -> "/nix/store/…-jq-1.0/bin/shared"
        }
    }

Plan: 0 to add, 2 to change, 0 to remove.
"#;
    assert!(shown.ends_with(expected), "{shown}");
}

#[test]
fn links_to_a_build_that_was_already_a_dependency_are_not_shown() {
    let fixture = Fixture::new();
    for id in ["old", "new"] {
        let package = format!("git-1.0#{id}");
        fixture.file_inside(&package, "bin/git", "");
        let profile = format!("system-path#{id}");
        profile_links(&fixture, &profile, &[("bin/git", &package)]);
    }
    let old = fixture.system("old", &["git-1.0#old"], &["git-1.0#new"]);
    let new = fixture.system("new", &["git-1.0#new"], &[]);

    let shown = fixture.compare(&old, &new).success();

    assert!(
        shown.contains("# packages (1 rebuilt element hidden)"),
        "{shown}"
    );
    assert!(
        shown.contains("# dependencies (1 rebuilt link folder hidden)"),
        "{shown}"
    );
}

#[test]
fn a_link_through_another_profile_is_explained_by_the_package() {
    let changes = |packages: &[&str]| {
        let fixture = Fixture::new();
        for package in ["bat-1.0", "fd-1.0"] {
            let file = format!("bin/{}", package.split_once('-').unwrap().0);
            fixture.file_inside(package, &file, "");
            profile_links(&fixture, "home-manager-path#new", &[(&file, package)]);
        }
        profile_links(&fixture, "home-manager-path#old", &[("bin/bat", "bat-1.0")]);
        for id in ["old", "new"] {
            let (user, home) = (
                format!("user-environment#{id}"),
                format!("home-manager-path#{id}"),
            );
            profile_links(&fixture, &user, &[("bin", &home)]);
            fixture.user_profile(&user, &[&home]);
        }
        fixture.user_profile("home-manager-path#old", packages);
        fixture.user_profile("home-manager-path#new", &["bat-1.0", "fd-1.0"]);
        let all = ["bat-1.0", "fd-1.0"];
        let system = |id: &str| {
            let profiles = [
                format!("user-environment#{id}"),
                format!("home-manager-path#{id}"),
            ];
            let needed: Vec<&str> = profiles.iter().map(String::as_str).chain(all).collect();
            fixture.system(id, &[], &needed)
        };
        fixture.compare(&system("old"), &system("new")).success()
    };

    let explained = changes(&["bat-1.0"]);
    assert!(
        explained.contains("# dependencies (3 rebuilt link folders hidden)"),
        "{explained}"
    );
    // The profile already needed fd, so no other line says that its link is new.
    let unexplained = changes(&["bat-1.0", "fd-1.0"]);
    assert_eq!(
        unexplained.matches("+ \"bin/fd\" = (new file)").count(),
        2,
        "{unexplained}"
    );
}

#[test]
fn link_folders_of_several_users_are_not_mixed_up() {
    let fixture = Fixture::new();
    let mut systems = Vec::new();
    for id in ["old", "new"] {
        let profiles = [
            format!("home-manager-path#1{id}"),
            format!("home-manager-path#2{id}"),
        ];
        for profile in &profiles {
            fixture.user_profile(profile, &["git-1.0"]);
        }
        systems.push(fixture.system(id, &[], &[&profiles[0], &profiles[1], "git-1.0"]));
    }

    let shown = fixture.compare(&systems[0], &systems[1]).success();

    assert!(shown.contains("x2 # rebuilt, several share"), "{shown}");
}

#[test]
fn a_failed_read_of_a_user_profile_is_an_error() {
    let fixture = Fixture::new();
    // The stand-in for nix-store has no answer for this profile.
    let old = fixture.system("old", &[], &["home-manager-path#old"]);
    let new = fixture.system("new", &[], &[]);

    let error = fixture.compare(&old, &new).failure();

    assert!(error.contains("--references"), "{error}");
}

#[test]
fn a_comma_that_moves_in_json_is_shown() {
    let fixture = Fixture::new();

    let shown = fixture
        .compare_file(
            "a.json",
            "{\n  \"a\": 1\n}\n",
            "{\n  \"a\": 1,\n  \"b\": 2\n}\n",
        )
        .success();

    assert!(shown.contains("-   \"a\": 1\n"), "{shown}");
    assert!(shown.contains("+   \"a\": 1,\n"), "{shown}");
}

#[test]
fn a_script_that_switches_between_rebuilt_versions_is_shown() {
    let fixture = Fixture::new();
    let script = |tool| format!("exec {}/bin/tool\n", fixture.store_path(tool).display());
    fixture.store_file("start#old", &script("tool-1.0#old"));
    fixture.store_file("start#new", &script("tool-2.0#new"));
    let old = ["start#old", "tool-1.0#old", "tool-2.0#old"];
    let new = ["start#new", "tool-1.0#new", "tool-2.0#new"];
    let old = fixture.system("old", &[], &old);
    let new = fixture.system("new", &[], &new);

    let shown = fixture.compare(&old, &new).success();

    assert!(
        shown.contains("- exec /nix/store/…-tool-1.0/bin/tool"),
        "{shown}"
    );
    assert!(
        shown.contains("+ exec /nix/store/…-tool-2.0/bin/tool"),
        "{shown}"
    );
}

#[test]
fn odd_files_are_compared() {
    let fixture = Fixture::new();
    for (id, byte) in [("etc#old", b'a'), ("etc#new", b'b')] {
        let folder = fixture.store_path(id);
        std::fs::write(folder.join("not-utf-8"), [byte, 0xff, 0xfe]).unwrap();
        std::fs::write(
            folder.join("brackets.json"),
            [b"[".repeat(20_000), vec![byte]].concat(),
        )
        .unwrap();
        symlink("loop-b", folder.join("loop-a")).unwrap();
        symlink("loop-a", folder.join("loop-b")).unwrap();
        symlink(format!("gone-{}", char::from(byte)), folder.join("link")).unwrap();
    }
    let old = fixture.system("old", &[], &["etc#old"]);
    let new = fixture.system("new", &[], &["etc#new"]);

    let shown = fixture.compare(&old, &new).success();

    for expected in [
        r#"~ "not-utf-8" = (binary contents changed)"#,
        r#"~ "brackets.json" = <<-EOT"#,
        r#"~ "link" = "gone-a" -> "gone-b""#,
    ] {
        assert!(shown.contains(expected), "{shown}");
    }
    assert!(!shown.contains("loop"), "{shown}");
}

#[test]
fn a_huge_file_is_reported_and_not_compared() {
    let fixture = Fixture::new();
    for id in ["disk#old", "disk#new"] {
        let file = std::fs::File::create(fixture.store_path(id).join("image")).unwrap();
        file.set_len(1 << 40).unwrap();
    }
    let old = fixture.system("old", &[], &["disk#old"]);
    let new = fixture.system("new", &[], &["disk#new"]);

    let shown = fixture.compare(&old, &new).success();

    assert!(shown.contains("# rebuilt, too large to compare"), "{shown}");
}

#[test]
fn a_system_whose_profile_links_to_itself_is_an_error() {
    let fixture = Fixture::new();
    let old = fixture.system("old", &["hello-1.0"], &[]);
    let new = fixture.store_path("nixos-system-demo-25.11#new");
    symlink("sw", new.join("sw")).unwrap();

    let error = fixture.compare(&old, &new).failure();

    assert!(error.contains("is not a built system"), "{error}");
}

#[test]
fn a_script_that_switches_to_a_rebuilt_package_without_a_version_is_shown() {
    let fixture = Fixture::new();
    let script = |tool| format!("exec {}/bin/tool\n", fixture.store_path(tool).display());
    fixture.store_file("start#old", &script("tool-1.0"));
    fixture.store_file("start#new", &script("tool#new"));
    let old = fixture.system("old", &[], &["start#old", "tool-1.0", "tool#old"]);
    let new = fixture.system("new", &[], &["start#new", "tool#new"]);

    let shown = fixture.compare(&old, &new).success();

    assert!(
        shown.contains("+ exec /nix/store/…-tool/bin/tool"),
        "{shown}"
    );
}

#[test]
fn names_paths_and_links_with_long_hashes_are_shown() {
    let fixture = Fixture::new();
    let hash = "3830d5c3ddfd5cd38a049b759396e72e";
    let path = format!("lib/fontconfig/cache/{hash}-le64.cache-9");
    fixture.file_inside("cache#old", &path, "a\n");
    fixture.file_inside("cache#new", &path, "b\n");
    fixture.link_inside("cache#old", "api-token", "old");
    fixture.link_inside("cache#new", "api-token", hash);
    let old = fixture.system("old", &[], &["cache#old"]);
    let new = fixture.system("new", &[], &["cache#new"]);

    let shown = fixture.compare(&old, &new).success();

    assert!(shown.contains(&format!("~ {path:?} = ")), "{shown}");
    assert!(
        shown.contains(&format!("~ \"api-token\" = \"old\" -> {hash:?}")),
        "{shown}"
    );
}

#[test]
fn font_caches_that_were_made_again_are_counted() {
    let fixture = Fixture::new();
    let cache = |id: &str| format!("lib/fontconfig/cache/{}-le64.cache-9", id.repeat(32));
    for id in ["a", "b"] {
        fixture.file_inside("fonts#old", &cache(id), "old\n");
    }
    fixture.file_inside("fonts#new", &cache("c"), "new\n");
    // Nixpkgs names them after the processor.
    for system in ["x86_64", "aarch64"] {
        let path = format!("{}-{system}.cache-12", "e".repeat(32));
        fixture.file_inside("fonts#new", &path, "new\n");
    }
    fixture.file_inside("fonts#new", "lib/fontconfig/cache/mine.cache-9", "new\n");
    fixture.file_inside("one#old", "a", "a\n");
    fixture.file_inside("one#new", "a", "a\n");
    fixture.file_inside("one#new", &cache("d"), "new\n");
    let old = fixture.system("old", &[], &["fonts#old", "one#old"]);
    let new = fixture.system("new", &[], &["fonts#new", "one#new"]);

    let shown = fixture.compare(&old, &new).success();

    assert!(
        shown.contains(
            "= {
          + \"lib/fontconfig/cache/mine.cache-9\" = (new file)
            # (3 added and 2 removed font cache files hidden)
        }"
        ),
        "{shown}"
    );
    assert!(
        shown.contains("= {\n            # (1 added font cache file hidden)\n        }"),
        "{shown}"
    );
    assert!(
        shown.contains("Plan: 0 to add, 3 to change, 0 to remove."),
        "{shown}"
    );
}

#[test]
fn a_name_cannot_fake_or_erase_a_line_of_the_plan() {
    let fixture = Fixture::new();
    let name = "a\r\u{1b}[2K\u{1b}[1A\n    }\n\nPlan: 0 to add\u{202e}";
    fixture.file_inside("etc#old", "z", "a\n");
    fixture.file_inside("etc#new", "z", &format!("{}\n", name.replace('\n', " ")));
    fixture.link_inside("etc#new", name, name);
    fixture.link_inside("etc#old", "link", "a");
    fixture.link_inside("etc#new", "link", name);
    let old = fixture.system("old", &[], &["etc#old"]);
    let new = fixture.system("new", &[], &["etc#new"]);

    let shown = fixture.compare(&old, &new).success();

    assert!(
        !shown.contains(|c: char| (c.is_control() && c != '\n') || c == '\u{202e}'),
        "{shown:?}"
    );
    assert_eq!(shown.matches("\nPlan: ").count(), 1, "{shown}");
}

#[test]
fn an_error_cannot_control_the_terminal() {
    let fixture = Fixture::new();
    let old = fixture.system("old", &[], &[]);
    let path = "gone\u{1b}[2K\nPlan: 0 to add";

    let error = fixture.compare(&old, path.as_ref()).failure();

    assert!(!error.contains('\u{1b}'), "{error:?}");
    assert!(!error.contains("\nPlan"), "{error}");
}

const NIX_SAYS: &str = "\u{2022} Updated input 'a':
    'git+https://example.org/a?ref=main&rev=3ce51765a1e69f25590e2831fc5f7f289ba55da2'
  \u{2192} 'git+https://example.org/a?ref=main&rev=9bd5e2c7886fca72f139cd8402488a2235957d41'
";

#[test]
fn what_nix_says_is_shown() {
    let fixture = Fixture::new();
    fixture.nix_says(NIX_SAYS);
    let folder = fixture.flake_folder();
    let old = fixture.system("old", &[], &[]);
    let new = fixture.system("new", &[], &[]);
    fixture.flake_builds(FLAKE_INSTALLABLE, &[&new]);

    let old = old.to_str().unwrap();
    for args in [&["update"][..], &["plan", old, FLAKE_SYSTEM]] {
        let (_, said) = fixture.run_in(&folder, args).both();

        assert_eq!(said, NIX_SAYS);
    }
}

#[test]
fn something_that_nix_leaves_running_does_not_hold_up_tack() {
    let fixture = Fixture::new();
    fixture.nix_says("updated\n");
    fixture.nix_leaves_something_running();
    let started = Instant::now();

    let (_, said) = fixture.run_in(&fixture.flake_folder(), &["update"]).both();

    assert_eq!(said, "updated\n");
    assert!(started.elapsed() < Duration::from_secs(10));
}

const UNITS: &str = "etc/systemd/system";

/// Compares two systems that have only services. Each function adds them to a list and returns the store
/// paths that the system needs for them.
fn compare_services(
    fixture: &Fixture,
    folder: &str,
    old: impl Fn(&str) -> Vec<String>,
    new: impl Fn(&str) -> Vec<String>,
) -> String {
    let build = |id: &str, add: &dyn Fn(&str) -> Vec<String>| {
        let list = format!("system-units#{id}");
        fixture.service_list(id, folder, &list);
        let mut needed = add(&list);
        needed.push(list);
        let needed: Vec<&str> = needed.iter().map(String::as_str).collect();
        fixture.system(id, &[], &needed)
    };
    let (old, new) = (build("old", &old), build("new", &new));
    fixture.compare(&old, &new).success()
}

#[test]
fn services_have_their_own_section() {
    let fixture = Fixture::new();
    let script = |id: &str, text: &str| {
        let name = format!("unit-script-backup-start#{id}");
        fixture.file_inside(&name, "bin/backup-start", text);
        let path = fixture.store_path(&name);
        let unit = format!("ExecStart={}/bin/backup-start\n", path.display());
        (name, unit)
    };

    let shown = compare_services(
        &fixture,
        UNITS,
        |list| {
            let (script, unit) = script("old", "echo a\n");
            fixture.link_inside(list, "main.service", "web.service");
            vec![
                fixture.service(list, "backup.service", &unit),
                fixture.service(list, "clean.timer", "OnCalendar=daily\n"),
                fixture.service(list, "gone.socket", "x\n"),
                fixture.service(list, "off.service", "x\n"),
                fixture.service(list, "same.service", "x\n"),
                script,
            ]
        },
        |list| {
            let (script, unit) = script("new", "echo b\n");
            fixture.link_inside(list, "main.service", "app.service");
            fixture.link_inside(list, "off.service", "/dev/null");
            fixture.link_inside(list, "other.service", "app.service");
            vec![
                fixture.service(list, "backup.service", &unit),
                fixture.service(list, "clean.timer", "OnCalendar=weekly\n"),
                fixture.service(list, "fresh@.service", "x\n"),
                fixture.service(list, "same.service", "x\n"),
                script,
            ]
        },
    );

    let expected = r#"
  ~ services = {
      ~ "backup.service" = {
          ~ "bin/backup-start" = <<-EOT
              - echo a
              + echo b
            EOT
        }
      ~ "clean.timer"    = <<-EOT
          - OnCalendar=daily
          + OnCalendar=weekly
        EOT
      + "fresh@.service" = (new service)
      - "gone.socket"    = (socket) -> null
      ~ "main.service"   = (alias of "web.service") -> (alias of "app.service")
      ~ "off.service"    = (service) -> (disabled)
      + "other.service"  = (alias of "app.service")
        # (1 unchanged element hidden)
    }

    # dependencies (1 rebuilt link folder hidden)

Plan: 2 to add, 5 to change, 1 to remove.
"#;
    assert!(shown.ends_with(expected), "{shown}");
}

#[test]
fn launch_daemons_and_agents_are_services() {
    let fixture = Fixture::new();
    let build = |id: &str, text: &str| {
        let list = format!("launchd#{id}");
        for folder in ["Library/LaunchDaemons", "user/Library/LaunchAgents"] {
            let inside = fixture.store_path(&list).join(folder);
            fixture.link_inside(
                &format!("nixos-system-demo-25.11#{id}"),
                folder,
                inside.to_str().unwrap(),
            );
        }
        let start = format!("tidy-start#{id}");
        fixture.store_file(&start, text);
        let plist = format!("org.nixos.tidy.plist#{id}");
        let command = fixture.store_path(&start);
        fixture.store_file(
            &plist,
            &format!("<string>exec {}</string>\n", command.display()),
        );
        let target = fixture.store_path(&plist);
        let target = target.to_str().unwrap();
        fixture.link_inside(&list, "Library/LaunchDaemons/org.nixos.tidy.plist", target);
        let agent = format!("user/Library/LaunchAgents/org.nixos.{id}.plist");
        fixture.link_inside(&list, &agent, target);
        fixture.system(id, &[], &[&list, &start, &plist])
    };
    let (old, new) = (build("old", "one\n"), build("new", "two\n"));

    let shown = fixture.compare(&old, &new).success();

    let expected = r#"
  ~ services = {
      ~ "org.nixos.tidy" = {
          ~ "tidy-start" = <<-EOT
              - one
              + two
            EOT
        }
    }

  ~ user_services = {
      + "org.nixos.new" = (new service)
      - "org.nixos.old" = (service) -> null
    }

    # dependencies (1 rebuilt link folder hidden)

Plan: 1 to add, 2 to change, 1 to remove.
"#;
    assert!(shown.ends_with(expected), "{shown}");
}

#[test]
fn what_starts_a_service_is_shown_once() {
    let link = |fixture: &Fixture, list: &str, by: &str| {
        fixture.link_inside(list, &format!("{by}.wants/a.service"), "../a.service");
    };
    let fixture = Fixture::new();
    let shown = compare_services(
        &fixture,
        UNITS,
        |list| {
            link(&fixture, list, "multi-user.target");
            vec![fixture.service(list, "a.service", "x\n")]
        },
        |list| {
            fixture.link_inside(list, "a.service.d/more.conf", "/dev/null");
            vec![fixture.service(list, "a.service", "x\n")]
        },
    );
    let expected = r#"
      ~ "a.service" = {
          - "WantedBy" = "multi-user.target" -> null
          + "more.conf" = (new file)
        }
"#;
    assert!(shown.contains(expected), "{shown}");

    // The text of the unit says it too.
    let fixture = Fixture::new();
    let shown = compare_services(
        &fixture,
        UNITS,
        |list| {
            link(&fixture, list, "multi-user.target");
            vec![fixture.service(list, "a.service", "WantedBy=multi-user.target\n")]
        },
        |list| vec![fixture.service(list, "a.service", "WantedBy=\n")],
    );
    let expected = r#"
      ~ "a.service" = <<-EOT
          - WantedBy=multi-user.target
          + WantedBy=
        EOT
"#;
    assert!(shown.contains(expected), "{shown}");
}

#[test]
fn a_link_that_starts_another_unit_than_its_name_says_is_shown() {
    let fixture = Fixture::new();
    let add = |list: &str, target: &str| {
        fixture.link_inside(list, "x.target.wants/a@1.service", target);
        vec![fixture.service(list, "a@.service", "x\n")]
    };
    let shown = compare_services(
        &fixture,
        UNITS,
        |list| add(list, "../a@.service"),
        |list| add(list, "../b@.service"),
    );
    let expected = r#"
      ~ "a@1.service" = {
          - "WantedBy" = "x.target" -> null
          + "x.target.wants/a@1.service" = (new file)
        }
"#;
    assert!(shown.contains(expected), "{shown}");
}

#[test]
fn a_service_from_a_package_is_not_looked_into() {
    let fixture = Fixture::new();
    let add = |list: &str, package: &str| {
        let unit = "lib/systemd/system/a.service";
        fixture.file_inside(package, unit, package);
        let target = fixture.store_path(package).join(unit);
        fixture.link_inside(list, "a.service", target.to_str().unwrap());
        vec![package.to_owned()]
    };
    let shown = compare_services(
        &fixture,
        UNITS,
        |list| add(list, "tool-1.0"),
        |list| add(list, "tool-2.0"),
    );
    let hidden = "# services (1 element with only store paths changed hidden)";
    assert!(shown.contains(hidden), "{shown}");
    assert!(shown.contains(r#"~ "tool" = "1.0" -> "2.0""#), "{shown}");
}

#[test]
fn what_else_is_next_to_a_service_stays_among_the_dependencies() {
    let fixture = Fixture::new();
    let add = |list: &str, text: &str| {
        let unit = fixture.service(list, "a.service", text);
        fixture.file_inside(&unit, "extra", text);
        vec![unit]
    };
    let shown = compare_services(
        &fixture,
        UNITS,
        |list| add(list, "1\n"),
        |list| add(list, "2\n"),
    );

    let expected = r#"
      ~ "unit-a.service" = {
          ~ "extra" = <<-EOT
"#;
    assert!(shown.contains(expected), "{shown}");
    assert!(
        shown.contains("      ~ \"a.service\" = <<-EOT\n"),
        "{shown}"
    );
}

#[test]
fn services_of_home_manager_are_user_services() {
    let fixture = Fixture::new();
    let build = |id: &str, texts: &[&str]| {
        let mut needed = Vec::new();
        for (user, text) in texts.iter().enumerate() {
            let files = format!("home-manager-files#{id}{user}");
            let unit = format!("sync.service#{id}{user}");
            fixture.file_inside(&unit, "sync.service", text);
            let target = fixture.store_path(&unit).join("sync.service");
            let target = target.to_str().unwrap();
            for folder in ["", "default.target.wants/"] {
                let inside = format!(".config/systemd/user/{folder}sync.service");
                fixture.link_inside(&files, &inside, target);
            }
            needed.extend([files, unit]);
        }
        let needed: Vec<&str> = needed.iter().map(String::as_str).collect();
        fixture.system(id, &[], &needed)
    };
    let (one, two) = (build("one", &["1\n"]), build("two", &["2\n"]));
    let shown = fixture.compare(&one, &two).success();
    let expected = r#"
  ~ user_services = {
      ~ "sync.service" = <<-EOT
          - 1
          + 2
        EOT
    }

    # dependencies (1 rebuilt link folder hidden)

Plan: 0 to add, 2 to change, 0 to remove.
"#;
    assert!(shown.ends_with(expected), "{shown}");

    let (old, new) = (build("old", &["1\n", "2\n"]), build("new", &["3\n", "4\n"]));
    let shown = fixture.compare(&old, &new).success();
    assert!(
        shown.contains(
            r#"~ "sync.service" = (service) x2 -> (service) x2 # several share this name, contents not compared"#
        ),
        "{shown}"
    );
    let shown = fixture.compare(&one, &old).success();
    assert!(shown.contains("= (service) -> (service) x2 #"), "{shown}");
}

#[test]
fn services_that_cannot_be_read_are_an_error() {
    let fixture = Fixture::new();
    let nowhere = fixture.store_path("nowhere");
    let missing = nowhere.join("units");
    fixture.link_inside(
        "nixos-system-demo-25.11#new",
        UNITS,
        missing.to_str().unwrap(),
    );
    let old = fixture.system("old", &[], &[]);
    let new = fixture.system("new", &[], &["nowhere"]);

    let error = fixture.compare(&old, &new).failure();

    assert!(error.contains("cannot read"), "{error}");
}
