use std::os::unix::fs::symlink;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;

use super::*;
use crate::diff::Diff;
use crate::nix::StorePath;
use crate::render::render;

/// A made-up Mac with a stand-in for Homebrew that only answers.
struct Fixture {
    root: PathBuf,
    mac: Mac,
    old: System,
    new: System,
    installed: Packages,
}

struct Packages {
    formulae: Vec<Value>,
    casks: Vec<Value>,
}

impl Fixture {
    /// `flags` are the ones nix-darwin gives `brew bundle`.
    fn new(flags: &str, brewfile: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("tack-homebrew-{}-{id}", std::process::id()));
        for folder in ["bin", "answers", "home"] {
            fs::create_dir_all(root.join(folder)).unwrap();
        }
        let root = fs::canonicalize(root).unwrap();
        for program in ["brew", "mas"] {
            let support = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/");
            symlink(
                format!("{support}{program}"),
                root.join("bin").join(program),
            )
            .unwrap();
        }
        let fixture = Self {
            mac: Mac {
                current_system: root.join("current-system"),
                system_env_file: root.join("system.env"),
                home: root.join("home"),
                applications: root.join("Applications"),
                patience: Duration::from_secs(20),
                user: Some("me".to_owned()),
            },
            old: system(&root, "a"),
            new: system(&root, "b"),
            installed: Packages {
                formulae: Vec::new(),
                casks: Vec::new(),
            },
            root,
        };
        symlink(fixture.old.root.path(), &fixture.mac.current_system).unwrap();
        fs::write(fixture.root.join("Brewfile"), brewfile).unwrap();
        fixture.activate(&format!("HOMEBREW_NO_AUTO_UPDATE=1 {{brew}} {flags}"));
        fixture
    }

    /// Writes the activation script. `{brew}` stands for `brew bundle` with its file.
    fn activate(&self, command: &str) {
        let root = self.root.display();
        let command = command.replace("{brew}", &format!("brew bundle --file='{root}/Brewfile'"));
        let script = format!(
            "echo >&2 \"Homebrew bundle...\"\n  PATH=\"{root}/bin:$PATH\" sudo \
             --preserve-env=PATH --user=me --set-home env {command}\n"
        );
        fs::write(
            Path::new(self.new.root.path()).join(settings::SCRIPT),
            script,
        )
        .unwrap();
    }

    fn answer(&self, name: &str, text: &str) {
        fs::write(self.root.join("answers").join(name), text).unwrap();
    }

    fn formula(&mut self, name: &str, old: &str, new: &str, needs: &[&str]) {
        let mut json = formula(name, new);
        let needs: Vec<Value> = needs
            .iter()
            .map(|need| json!({"full_name": need}))
            .collect();
        json["installed"] = json!([{"version": old, "runtime_dependencies": needs}]);
        json["linked_keg"] = json!(old);
        json["outdated"] = json!(old != new);
        self.installed.formulae.push(json);
    }

    fn cask(&mut self, name: &str, old: &str, new: &str, outdated: bool) {
        let mut json = cask(name, new);
        json["installed"] = json!(old);
        json["outdated"] = json!(outdated);
        self.installed.casks.push(json);
    }

    /// A package that Homebrew knows and that is not installed.
    fn available(&self, kind: &str, json: &Value) {
        let name = json.get("token").unwrap_or(&json["name"]).as_str().unwrap();
        self.answer(&format!("--{kind}-{name}"), &json.to_string());
    }

    fn compare(&self) -> Homebrew {
        let Packages { formulae, casks } = &self.installed;
        let installed = json!({"formulae": formulae, "casks": casks});
        self.answer("installed", &installed.to_string());
        self.mac.compare(&self.old, &self.new)
    }

    /// The part of the plan about Homebrew.
    fn plan(&self) -> String {
        let diff = Diff::between(&self.old, &self.old).unwrap();
        let plan = render(&diff, &self.compare());
        match plan.split_once("still change Homebrew.\n\n") {
            Some((_, homebrew)) => homebrew.to_owned(),
            None => plan,
        }
    }

    fn why_not_compared(&self) -> String {
        match self.compare() {
            Homebrew::NotCompared(why) => why,
            other => panic!("{other:?}"),
        }
    }

    fn asked(&self) -> String {
        fs::read_to_string(self.root.join("brew.log")).unwrap_or_default()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn system(root: &Path, id: &str) -> System {
    let path = root.join(format!("{}-demo-system", id.repeat(32)));
    fs::create_dir_all(&path).unwrap();
    System {
        root: StorePath::parse(path.to_str().unwrap()).unwrap(),
        packages: BTreeSet::new(),
        user_packages: BTreeSet::new(),
        closure: BTreeSet::new(),
    }
}

fn formula(name: &str, version: &str) -> Value {
    json!({
        "name": name.rsplit('/').next(), "full_name": name,
        "tap": tap_of(name).unwrap_or("homebrew/core"),
        "aliases": [], "oldnames": [], "versions": {"stable": version}, "revision": 0,
        "installed": [], "linked_keg": null, "pinned": false, "outdated": false,
    })
}

fn cask(name: &str, version: &str) -> Value {
    json!({
        "token": name.rsplit('/').next(), "full_token": name,
        "tap": tap_of(name).unwrap_or("homebrew/cask"),
        "old_tokens": [], "version": version, "installed": null, "outdated": false,
        "pinned": false, "depends_on": {},
    })
}

const ZAP: &str = "--zap --force-cleanup";

#[test]
fn added_upgraded_and_removed_packages_are_shown_with_versions() {
    let mut fixture = Fixture::new(
        ZAP,
        "tap \"me/tools\"\ntap \"me/new\"\nbrew \"jq\"\nbrew \"rg\"\nbrew \"same\"\n\
         cask \"zed\", greedy: true\ncask \"new-app\"\n",
    );
    fixture.formula("jq", "1.7", "1.8", &["onig"]);
    fixture.formula("onig", "6.8", "6.9", &[]);
    fixture.formula("same", "1.0", "1.0", &[]);
    fixture.formula("unused", "3.1", "3.2", &[]);
    fixture.cask("zed", "0.1", "0.2", true);
    fixture.cask("old-app", "5", "5", false);
    let mut ripgrep = formula("ripgrep", "14.1");
    ripgrep["aliases"] = json!(["rg"]);
    ripgrep["revision"] = json!(2);
    fixture.answer("--formula-rg", &ripgrep.to_string());
    fixture.available("formula", &formula("pcre2", "10.44"));
    fixture.available("cask", &cask("new-app", "2.0"));
    fixture.answer("deps", "pcre2\nonig\n");
    fixture.answer("taps", "me/tools\nme/old\n");
    fixture.answer(
        "extra",
        "Would uninstall casks:\nold-app\nWould uninstall formulae:\nunused\nWould untap:\nme/old\n\
         Would `brew cleanup`:\nWould remove: /cache/x (1MB)\nRun `brew bundle cleanup --force` …\n",
    );

    let expected = r#"  ~ homebrew_taps = {
      + "me/new" = (tap)
      - "me/old" = (tap) -> null
        # (1 unchanged element hidden)
    }

  ~ homebrew_formulae = {
      ~ "jq"      = "1.7" -> "1.8"
      ~ "onig"    = "6.8" -> "6.9" # only if a package that changes needs it
      + "pcre2"   = "10.44"
      + "ripgrep" = "14.1_2"
      - "unused"  = "3.1" -> null
        # (1 unchanged element hidden)
    }

  ~ homebrew_casks = {
      + "new-app" = "2.0"
      - "old-app" = "5" -> null
      ~ "zed"     = "0.1" -> "0.2"
    }

Plan: 4 to add, 3 to change, 3 to remove.
"#;
    assert_eq!(fixture.plan(), expected);
}

#[test]
fn nothing_to_do_is_no_change() {
    let mut fixture = Fixture::new(ZAP, "brew \"jq\"\n");
    fixture.formula("jq", "1.7", "1.7", &[]);

    assert_eq!(fixture.plan(), "No changes. Both are the same system.\n");
    assert!(fixture.compare().stays_the_same());
}

#[test]
fn packages_that_homebrew_leaves_alone_are_not_changes() {
    // Without upgrades and cleanup, only what is missing changes.
    let brewfile = "brew \"jq\"\ncask \"zed\", greedy: true\n";
    let mut fixture = Fixture::new("--no-upgrade", brewfile);
    fixture.formula("jq", "1.7", "1.8", &[]);
    fixture.formula("unlisted", "1.7", "1.8", &[]);
    fixture.cask("zed", "0.1", "0.2", true);
    assert!(fixture.compare().stays_the_same());
    assert!(!fixture.asked().contains("cleanup"));

    // Pinned packages, and unlisted ones that nothing here touches.
    let mut fixture = Fixture::new("", brewfile);
    fixture.formula("jq", "1.7", "1.8", &[]);
    fixture.formula("unlisted", "1.7", "1.8", &[]);
    fixture.cask("zed", "0.1", "0.1", false);
    fixture.installed.formulae[0]["pinned"] = json!(true);
    assert!(fixture.compare().stays_the_same());
}

#[test]
fn a_cask_that_updates_itself_changes_only_when_it_is_greedy() {
    let mut fixture = Fixture::new(
        "",
        "cask \"a\", greedy: true\ncask \"b\"\ncask \"c\", greedy: true\n",
    );
    for name in ["a", "b", "c"] {
        fixture.cask(name, "1", "2", false);
    }
    // The app of c is already newer than its record.
    fixture.answer("outdated", r#"{"formulae": [], "casks": [{"name": "a"}]}"#);

    let plan = fixture.plan();

    assert!(plan.contains(r#"~ "a" = "1" -> "2""#), "{plan}");
    assert!(plan.contains("(2 unchanged elements hidden)"), "{plan}");
    assert!(
        fixture.asked().contains("--cask a c\n"),
        "{}",
        fixture.asked()
    );
}

#[test]
fn a_cask_without_a_version_is_not_downloaded_to_compare_it() {
    let mut fixture = Fixture::new("", "cask \"a\", greedy: true\n");
    fixture.cask("a", "latest", "latest", false);

    let plan = fixture.plan();

    assert!(
        plan.contains(r#"~ "a" = "latest" # may be installed again"#),
        "{plan}"
    );
    assert!(!fixture.asked().contains("outdated"), "{}", fixture.asked());
}

#[test]
fn homebrew_is_not_asked_about_a_package_in_a_missing_tap() {
    let fixture = Fixture::new(
        "",
        "tap \"me/homebrew-new\"\nbrew \"me/new/tool\"\ncask \"unknown\"\n",
    );

    let plan = fixture.plan();

    assert!(plan.contains(r#"+ "me/new" = (tap)"#), "{plan}");
    let tool = r#"+ "me/new/tool" = (version not known) # from a tap that is not on this Mac yet"#;
    assert!(plan.contains(tool), "{plan}");
    assert!(
        plan.contains(r#"+ "unknown" = (version not known)"#),
        "{plan}"
    );
    assert!(plan.contains("Plan: 3 to add"), "{plan}");
    assert!(!fixture.asked().contains("tool"), "{}", fixture.asked());
}

#[test]
fn a_package_from_another_tap_is_installed_again() {
    let mut fixture = Fixture::new("--no-upgrade", "brew \"me/tools/jq\"\n");
    fixture.formula("jq", "1.7", "1.7", &[]);
    fixture.answer("taps", "me/tools\n");

    let plan = fixture.plan();

    let jq = r#"~ "jq" = "1.7" -> (version not known) # installed again, from another tap"#;
    assert!(plan.contains(jq), "{plan}");
}

#[test]
fn packages_that_a_new_one_needs_are_added_and_not_removed() {
    let mut fixture = Fixture::new(ZAP, "cask \"app\"\n");
    fixture.formula("lib", "1", "1", &[]);
    fixture.answer("extra", "Would uninstall formulae:\nlib\n");
    let mut app = cask("app", "2");
    app["depends_on"] = json!({"formula": ["tool"], "cask": ["runtime"]});
    fixture.available("cask", &app);
    fixture.available("cask", &cask("runtime", "3"));
    fixture.available("formula", &formula("tool", "4"));
    fixture.answer("deps", "lib\n");

    let plan = fixture.plan();

    assert!(plan.contains(r#"+ "runtime" = "3""#), "{plan}");
    assert!(plan.contains(r#"+ "tool" = "4""#), "{plan}");
    assert!(
        plan.contains("Plan: 3 to add, 0 to change, 0 to remove."),
        "{plan}"
    );
    assert!(
        fixture.asked().contains("--formula tool\n"),
        "{}",
        fixture.asked()
    );
}

#[test]
fn unknown_dependencies_are_mentioned() {
    let fixture = Fixture::new("", "brew \"jq\"\n");
    fixture.available("formula", &formula("jq", "1"));
    fixture.answer("deps.fail", "");

    let plan = fixture.plan();

    assert!(
        plan.contains("! Not checked: which other packages"),
        "{plan}"
    );
    assert!(plan.contains("deps is broken"), "{plan}");
}

#[test]
fn a_check_that_stops_activation_is_mentioned() {
    let fixture = Fixture::new("", "mas \"Kept\", id: 2\n");
    let script = Path::new(fixture.new.root.path()).join(settings::SCRIPT);
    let install = fs::read_to_string(&script).unwrap();
    let command = install.lines().last().unwrap().trim();
    let check = format!(
        "homebrewCleanupResult=$({command} cleanup 2>&1) || homebrewCleanupExitCode=$?\n{install}"
    );
    fs::write(&script, check).unwrap();
    fixture.answer("extra", "Would uninstall casks:\nold-app\n");
    fixture.answer("mas-list", "2  Kept  (1.0)\n3  Extra  (1.1)\n");

    let plan = fixture.plan();

    assert!(plan.contains("! Applying will stop"), "{plan}");
    assert!(plan.contains("does not list: old-app, Extra."), "{plan}");
    assert!(plan.contains("0 to remove"), "{plan}");
}

const APPS: &str = "mas \"New\", id: 1\nmas \"Kept\", id: 2\nmas \"Old one\", id: 3\n";

#[test]
fn app_store_apps_are_compared() {
    let fixture = Fixture::new(ZAP, APPS);
    fixture.answer(
        "mas-list",
        "2  Kept        (1.0)\n   3  Old one     (1.1)\n4  Gone app    (7)\n0  Test build  (3)\n",
    );
    fixture.answer(
        "mas-outdated",
        "3  Old one   (1.1 -> 1.2)\n4  Gone app  (7   -> 8)\n",
    );
    fixture.answer(
        "mas-lookup",
        "{\"adamID\": 1, \"name\": \"New: the app\", \"version\": \"5.0.1\"}\n",
    );

    let expected = r#"  ~ mac_app_store = {
      - "Gone app" = "7" -> null
      + "New"      = "5.0.1"
      ~ "Old one"  = "1.1" -> "1.2"
        # (1 unchanged element hidden)
    }

Plan: 1 to add, 1 to change, 1 to remove.
"#;
    assert_eq!(fixture.plan(), expected);

    // Without the clean-up, what the configuration does not list stays.
    fixture.activate("HOMEBREW_NO_AUTO_UPDATE=1 {brew}");
    let plan = fixture.plan();
    assert!(!plan.contains("Gone app"), "{plan}");
    assert!(plan.contains("# (2 unchanged elements hidden)"), "{plan}");
}

#[test]
fn a_new_app_without_a_version_is_still_shown() {
    for fails in [false, true] {
        let fixture = Fixture::new("", "mas \"New\", id: 1\nmas \"Other\", id: 5\n");
        // It can know one app and not the other.
        fixture.answer("mas-lookup", "{\"adamID\": 5, \"version\": \"2.0\"}\n");
        if fails {
            fixture.answer("mas-lookup.fail", "");
        }

        let plan = fixture.plan();

        assert!(plan.contains(r#"+ "New"   = (latest version)"#), "{plan}");
        assert!(plan.contains(r#"+ "Other" = "2.0""#), "{plan}");
    }
}

#[test]
fn an_app_that_homebrew_does_not_notice_is_not_removed() {
    let fixture = Fixture::new(ZAP, "mas \"Kept\", id: 2\n");
    fixture.answer("mas-list", "2  Kept  (1.0b1)\n3  Beta  (1.0b2)\n");

    let plan = fixture.plan();

    assert_eq!(plan, "No changes. Both are the same system.\n");
}

#[test]
fn an_app_with_the_name_of_another_is_still_removed() {
    let fixture = Fixture::new(ZAP, "mas \"App\", id: 1\n");
    fixture.answer("mas-list", "2  App  (1.0)\n");

    let plan = fixture.plan();

    assert!(plan.contains(r#"+ "App"     = (latest"#), "{plan}");
    assert!(plan.contains(r#"- "App (2)" = "1.0" -> null"#), "{plan}");
}

#[test]
fn app_store_apps_that_cannot_be_checked_are_mentioned() {
    for (command, what) in [
        ("list", "adds, updates or removes"),
        ("outdated", "updates"),
    ] {
        let fixture = Fixture::new("", "mas \"App\", id: 2\n");
        fixture.answer("mas-list", "2 App (1.0)\n");
        fixture.answer(&format!("mas-{command}.fail"), "");

        let plan = fixture.plan();

        let expected = format!("! Not checked: whether applying {what} Mac App Store apps");
        assert!(plan.contains(&expected), "{plan}");
        assert!(plan.contains("the App Store is broken"), "{plan}");
    }
}

#[test]
fn a_program_that_hangs_is_stopped() {
    let mut fixture = Fixture::new("", "mas \"App\", id: 2\n");
    fixture.mac.patience = Duration::from_secs(1);
    fixture.answer("mas-list.hang", "");
    let start = Instant::now();

    let plan = fixture.plan();

    assert!(start.elapsed() < Duration::from_secs(10));
    let expected = "because mas list did not answer within 1 seconds";
    assert!(plan.contains(expected), "{plan}");
    let started = fs::read_to_string(fixture.root.join("answers/mas-list.hang")).unwrap();
    let is_running = || {
        let mut kill = Command::new("/bin/kill");
        kill.args(["-0", started.trim()]).stderr(Stdio::null());
        // A stopped program can stay listed until something collects it.
        let state = fs::read_to_string(format!("/proc/{}/stat", started.trim()));
        kill.status().unwrap().success() && !state.is_ok_and(|state| state.contains(") Z "))
    };
    while is_running() {
        assert!(start.elapsed() < Duration::from_secs(10), "{started}");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn apps_that_spotlight_has_not_indexed_are_mentioned() {
    let fixture = Fixture::new("", "mas \"Seen\", id: 1\nmas \"Missed\", id: 2\n");
    let app = |path: &str, receipt: &str| {
        let folder = fixture
            .mac
            .applications
            .join(path)
            .join("Contents/_MASReceipt");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("receipt"), receipt).unwrap();
    };
    app("Seen.app", "receipt");
    app("Folder/Missed.app", "receipt");
    app("Not from the store.app", "");
    app("Missed.app/Contents/Inner.app", "receipt");
    // macOS shows this one under another name than its folder has.
    app("Numbers.app", "receipt");
    fixture.answer("mas-list", "1  Seen  (1.0)\n3  Tableur  (1.0)\n");
    let path = fixture.mac.applications.join("Numbers.app");
    fixture.answer("mas-paths", &json!({"adamID": 3, "path": path}).to_string());

    let plan = fixture.plan();

    let expected = "! Spotlight has not indexed some Mac App Store apps, so this can be wrong \
                    about them: Missed.\n";
    assert!(plan.contains(expected), "{plan}");
}

#[test]
fn other_kinds_of_entries_are_mentioned() {
    let fixture = Fixture::new(ZAP, "vscode \"a.b\"\nvscode \"c.d\"\n");
    fixture.answer("extra", "Would uninstall VSCode extensions:\ne.f\n");

    let plan = fixture.plan();

    assert!(plan.contains("the 2 vscode entries"), "{plan}");
    assert!(plan.contains(r#"- "e.f (VSCode extensions)""#), "{plan}");
}

#[test]
fn it_says_when_homebrew_can_update_itself_first() {
    let mut fixture = Fixture::new("", "brew \"jq\"\n");
    fixture.formula("jq", "1", "1", &[]);
    fixture.activate("{brew}");
    let plan = fixture.plan();
    assert!(
        plan.contains("! Homebrew can update itself first"),
        "{plan}"
    );
    assert!(!fixture.compare().stays_the_same());

    // Homebrew's own settings can turn that off.
    fs::create_dir(fixture.root.join("home/.homebrew")).unwrap();
    let env = fixture.root.join("home/.homebrew/brew.env");
    fs::write(&env, "HOMEBREW_NO_AUTO_UPDATE=1\n").unwrap();
    assert!(fixture.compare().stays_the_same());
}

#[test]
fn settings_that_tack_does_not_follow_stop_the_comparison() {
    for setting in [
        "HOMEBREW_BUNDLE_BREW_SKIP=jq",
        "HOMEBREW_FORCE_API_AUTO_UPDATE=1",
        "HOMEBREW_NO_AUTO_UPDATE=",
    ] {
        let fixture = Fixture::new("", "");
        fs::write(fixture.root.join("system.env"), setting).unwrap();

        let why = fixture.why_not_compared();

        assert!(why.contains(setting.split('=').next().unwrap()), "{why}");
        assert_eq!(fixture.asked(), "");
    }
}

#[test]
fn a_failure_of_homebrew_is_never_no_change() {
    for (broken, fails) in [
        ("installed", true),
        ("taps", true),
        ("extra", true),
        ("installed", false),
    ] {
        let fixture = Fixture::new(ZAP, "");
        if fails {
            fixture.answer(&format!("{broken}.fail"), "");
        } else {
            let new = "Would uninstall casks:\nx\nWould do something new:\ny\n";
            fixture.answer("extra", new);
        }

        let plan = fixture.plan();

        assert!(plan.contains("! Homebrew is not compared: "), "{plan}");
        assert!(
            !fails || plan.contains(&format!("{broken} is broken")),
            "{plan}"
        );
        assert!(
            plan.contains("to remove. Homebrew is not counted."),
            "{plan}"
        );
        assert!(!plan.contains("No changes"), "{plan}");
    }
}

#[test]
fn homebrew_is_compared_only_when_that_can_be_right() {
    let fixture = Fixture::new("", "");
    let other = fixture.mac.compare(&fixture.new, &fixture.new);
    assert!(matches!(other, Homebrew::NotCompared(why) if why.contains("is running")));

    let mut fixture = Fixture::new("", "");
    fixture.mac.user = Some("someone".to_owned());
    assert!(fixture.why_not_compared().contains("belongs to me"));

    let fixture = Fixture::new("", "brew \"jq\" if OS.mac?\n");
    assert!(
        fixture
            .why_not_compared()
            .contains("line 1 of its Brewfile")
    );

    let fixture = Fixture::new("--surprise", "");
    assert!(fixture.why_not_compared().contains("--surprise"));
    assert_eq!(fixture.asked(), "");
}

#[test]
fn a_system_that_does_not_manage_homebrew_has_nothing_to_say() {
    let fixture = Fixture::new("", "");
    fs::write(
        Path::new(fixture.new.root.path()).join(settings::SCRIPT),
        "echo hi\n",
    )
    .unwrap();
    assert_eq!(fixture.compare(), Homebrew::NotManaged);
}

#[test]
fn homebrew_that_is_not_installed_is_mentioned() {
    let fixture = Fixture::new("", "brew \"jq\"\n");
    fs::remove_file(fixture.root.join("bin/brew")).unwrap();
    assert!(fixture.plan().contains("! Homebrew is not installed at "));
}

#[test]
fn names_and_messages_cannot_control_the_terminal() {
    let mut fixture = Fixture::new(ZAP, "");
    fixture.cask("a\u{1b}[2K", "1\u{1b}[2K", "1", false);
    fixture.answer("extra", "Would uninstall casks:\na\u{1b}[2K\nb\u{202e}\n");
    let plan = fixture.plan();
    assert!(plan.contains("2 to remove"), "{plan}");
    assert!(!plan.contains(['\u{1b}', '\u{202e}']), "{plan:?}");
}

/// Prints what applying `TACK_REAL_ACTIVATE`, the script of a nix-darwin system, does to the real
/// Homebrew of the user who runs this. `scripts/compare-homebrew.sh` compares that with what then
/// happens.
#[test]
#[ignore = "needs a real Homebrew, see scripts/compare-homebrew.sh"]
fn the_real_homebrew() {
    let fixture = Fixture::new("", "");
    let script = std::env::var("TACK_REAL_ACTIVATE").unwrap();
    let activate = Path::new(fixture.new.root.path()).join(settings::SCRIPT);
    fs::copy(script, activate).unwrap();
    let mac = Mac {
        current_system: fixture.mac.current_system.clone(),
        ..Mac::this()
    };
    let diff = Diff::between(&fixture.old, &fixture.old).unwrap();
    let homebrew = mac.compare(&fixture.old, &fixture.new);
    println!("{}", render(&diff, &homebrew));
}
