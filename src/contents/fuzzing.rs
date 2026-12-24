//! Turns the bytes that a fuzzer makes up into documents and systems. The fuzzer keeps the bytes that
//! reach new code and changes those further. See `scripts/fuzz-guided.sh`.

use crate::diff::Diff;
use crate::homebrew::Homebrew;
use crate::render::render;

use super::*;

struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn below(&mut self, end: usize) -> usize {
        let Some((byte, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        usize::from(*byte) % end
    }

    fn flag(&mut self) -> bool {
        self.below(2) == 1
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }

    fn take(&mut self) -> &'a [u8] {
        let length = self.below(64).min(self.0.len());
        let (taken, rest) = self.0.split_at(length);
        self.0 = rest;
        taken
    }

    fn name(&mut self) -> &'static str {
        if self.below(3) == 0 {
            self.pick(SENSITIVE_NAMES)
        } else {
            self.pick(NAMES)
        }
    }

    fn value(&mut self, depth: usize) -> Value {
        let kind = if depth == 0 { 0 } else { self.below(6) };
        match kind {
            0 | 1 => Value::Text(self.pick(DISTRACTIONS), self.flag()),
            2 | 3 => self.map(depth - 1),
            4 => Value::List((0..=self.below(3)).map(|_| self.value(depth - 1)).collect()),
            _ => Value::Named(self.name(), self.flag(), Box::new(self.value(depth - 1))),
        }
    }

    fn map(&mut self, depth: usize) -> Value {
        let items = (0..=self.below(4)).map(|_| (self.name(), self.value(depth)));
        Value::Map(items.collect())
    }

    fn style(&mut self) -> Style {
        Style {
            format: self.pick(FORMATS),
            indent: self.pick(&["  ", "\t", ""]),
            bracket_below: self.flag(),
            after_name: self.pick(AFTER_NAMES),
            flat_lists: self.flag(),
            inline_items: self.flag(),
            flow: self.flag(),
            long_quote: self.pick(LONG_QUOTES),
            comment: self.pick(COMMENTS),
        }
    }
}

/// Nothing under a sensitive name is shown.
pub fn documents(data: &[u8]) {
    let mut bytes = Bytes(data);
    let style = bytes.style();
    let text = write_document(&style, &bytes.map(4));
    assert_hidden(&text);
}

fn assert_hidden(text: &str) {
    let shown = shown(text);
    assert!(
        !shown.contains("leak"),
        "LEAK\n{text}\n=== shown as\n{shown}"
    );
}

/// Files that differ are never called the same, whatever is in them, and nothing in a file makes
/// tack miss a plain secret after it.
pub fn text(data: &[u8]) {
    let mut bytes = Bytes(data);
    let kind = bytes.below(6);
    let Bytes(rest) = bytes;
    let (old, new) = rest.split_at(rest.len() / 2);
    assert_eq!(compare_bytes(old, new).is_none(), old == new);
    let secret = match kind {
        0 => "password: leak",
        1 => "secrets:\n  a:\n    b: leak",
        2 => "{\"token\": [\n\"leak\"\n]}",
        3 => "[credentials]\nuser = leak",
        4 => "<password>\nleak\n</password>",
        _ => "API_KEY='leak\nleak'",
    };
    match std::str::from_utf8(rest) {
        Ok(text) if !text.contains("leak") => assert_hidden(&format!("{text}\n{secret}\n")),
        _ => {}
    }
}

/// A file that starts to name another package has changed, unless the plan lists that package.
pub fn references(data: &[u8]) {
    let mut bytes = Bytes(data);
    let mut closures = [BTreeSet::new(), BTreeSet::new()];
    for closure in &mut closures {
        for _ in 0..bytes.below(8) {
            closure.insert(store_path("/nix/store", &mut bytes));
        }
    }
    let [old, new] = closures.map(|closure| {
        let paths: Vec<StorePath> = closure.into_iter().collect();
        let named: Vec<StorePath> = (0..bytes.below(5))
            .filter(|_| !paths.is_empty())
            .map(|_| paths[bytes.below(paths.len())].clone())
            .collect();
        (paths, named)
    });
    let text = |named: &[StorePath]| -> String {
        let lines = named.iter().map(|path| format!("{}/bin\n", path.path()));
        lines.collect()
    };
    let is_same = compare_in(
        (&old.0, &new.0),
        text(&old.1).as_bytes(),
        text(&new.1).as_bytes(),
    )
    .is_none();

    let is_rebuilt = |name: &str| {
        let only_in = |own: &[StorePath], other: &[StorePath]| {
            own.iter()
                .any(|path| path.full_name() == name && !other.contains(path))
        };
        only_in(&old.0, &new.0) && only_in(&new.0, &old.0)
    };
    let stays = |old_path: &StorePath, new_path: &StorePath| {
        let is_listed = !new.0.contains(old_path) && !old.0.contains(new_path);
        let same_version = old_path.full_name() == new_path.full_name();
        let has_rebuilt = is_rebuilt(old_path.full_name()) || is_rebuilt(new_path.full_name());
        old_path == new_path
            || (is_listed
                && old_path.name_and_output() == new_path.name_and_output()
                && (same_version || !has_rebuilt))
    };
    let expected =
        old.1.len() == new.1.len() && old.1.iter().zip(&new.1).all(|(old, new)| stays(old, new));
    assert_eq!(is_same, expected, "MISSED\n{old:#?}\n{new:#?}");
}

fn store_path(store: &str, bytes: &mut Bytes) -> StorePath {
    let name = bytes.pick(&[
        "a",
        "a-1",
        "a-1-bin",
        "a-2",
        "a-2-bin",
        "b",
        "b-1",
        "b-1.0-dev",
        "conf",
        "etc",
        "home-manager-path",
        "system-path",
        "x-manual-html",
    ]);
    let build = bytes.pick(&["0", "1", "2"]);
    StorePath::parse(&format!("{store}/{}-{name}", build.repeat(32))).unwrap()
}

/// Makes two systems on disk, and gives the plan and both systems to `check`.
pub fn systems(data: &[u8], check: impl Fn(&str, &System, &System)) {
    let folder = std::env::temp_dir().join(format!("tack-fuzz-{}", std::process::id()));
    let _ = fs::remove_dir_all(&folder);
    // Plans only show the hashes of paths in a folder with this name, like the one in `/nix/store`.
    let store = folder.join("store");
    fs::create_dir_all(&store).unwrap();
    let store = store.to_str().unwrap();

    let mut bytes = Bytes(data);
    let old = system(store, "3", &mut bytes);
    let new_root = bytes.pick(&["4", "4", "4", "3"]);
    let new = if new_root == "3" {
        system(store, "3", &mut Bytes(data))
    } else {
        system(store, "4", &mut bytes)
    };
    let plan = render(&Diff::between(&old, &new).unwrap(), &Homebrew::NotManaged);
    check(&plan, &old, &new);
}

fn system(store: &str, root: &str, bytes: &mut Bytes) -> System {
    let root = format!("{store}/{}-nixos-system-demo-1", root.repeat(32));
    let root = StorePath::parse(&root).unwrap();
    write_store_path(&root, true, bytes);
    let mut system = System {
        root: root.clone(),
        packages: BTreeSet::new(),
        user_packages: BTreeSet::new(),
        closure: BTreeSet::from([root]),
    };
    for _ in 0..bytes.below(10) {
        let path = store_path(store, bytes);
        write_store_path(&path, false, bytes);
        match bytes.below(4) {
            0 => drop(system.packages.insert(path.clone())),
            1 => drop(system.user_packages.insert(path.clone())),
            _ => {}
        }
        system.closure.insert(path);
    }
    system
}

/// Both systems can have the same path, and then it has the contents it got first.
fn write_store_path(path: &StorePath, is_folder: bool, bytes: &mut Bytes) {
    let path = Path::new(path.path());
    if path.exists() {
        return;
    }
    if !is_folder && bytes.flag() {
        return fs::write(path, bytes.take()).unwrap();
    }
    fs::create_dir(path).unwrap();
    for _ in 0..bytes.below(4) {
        let name = bytes.pick(&["a", "b\"", "~ \"c\" = ", "d\n      - \"e", "f/g", "h\\"]);
        let inside = path.join(name);
        fs::create_dir_all(inside.parent().unwrap()).unwrap();
        if inside.symlink_metadata().is_ok() {
            continue;
        }
        if bytes.below(4) == 0 {
            std::os::unix::fs::symlink(bytes.pick(&["a", "f", "gone"]), inside).unwrap();
        } else {
            fs::write(&inside, bytes.take()).unwrap();
            let mode = bytes.pick(&[0o644, 0o755]);
            fs::set_permissions(&inside, fs::Permissions::from_mode(mode)).unwrap();
        }
    }
}
