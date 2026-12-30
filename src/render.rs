use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::io::{self, IsTerminal};

use crate::contents::services::{self, Detail, State};
use crate::contents::{Contents, FileChange, Line, Mode};
use crate::diff::{Change, Diff, Section, Versions};
use crate::homebrew::{self, Homebrew, Kind, Version};
use crate::safe;

/// Lays the diff out like an OpenTofu plan, with colours when someone is looking at it.
pub fn render(diff: &Diff, homebrew: &Homebrew) -> String {
    render_with(&Paint::for_stdout(), diff, homebrew)
}

/// Uses OpenTofu's colours: green for added, red for removed and yellow for changed.
struct Paint(bool);

impl Paint {
    fn for_stdout() -> Self {
        let is_set =
            |name| env::var_os(name).is_some_and(|value| !value.is_empty() && value != "0");
        Self(!is_set("NO_COLOR") && (is_set("CLICOLOR_FORCE") || io::stdout().is_terminal()))
    }

    fn symbol(&self, symbol: char) -> String {
        let colour = match symbol {
            '+' => "32",
            '-' => "31",
            _ => "33",
        };
        self.with(colour, &symbol.to_string())
    }

    fn dim(&self, text: &str) -> String {
        self.with("90", text)
    }

    fn bold(&self, text: &str) -> String {
        self.with("1", text)
    }

    fn with(&self, code: &str, text: &str) -> String {
        if self.0 {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }
}

fn render_with(paint: &Paint, diff: &Diff, homebrew: &Homebrew) -> String {
    let Some(system) = &diff.system else {
        if homebrew.stays_the_same() {
            return "No changes. Both are the same system.\n".to_owned();
        }
        let mut lines = vec![
            "Both are the same system, but applying it can still change Homebrew.".to_owned(),
            String::new(),
        ];
        let mut totals = Totals::default();
        render_homebrew(paint, homebrew, &mut totals, &mut lines);
        lines.push(totals.closing_line(paint, homebrew));
        return lines.join("\n") + "\n";
    };
    let mut lines = vec![format!(
        "  {} system = {} -> {}",
        paint.symbol('~'),
        safe::quoted(&system.old),
        safe::quoted(&system.new)
    )];
    let mut totals = Totals {
        change: 1,
        ..Totals::default()
    };
    match &system.contents {
        Contents::Same => {}
        Contents::Skipped(why) => lines.push(format!(
            "    {}",
            paint.dim(&format!("# system_files: {why}"))
        )),
        Contents::Changed(files) => {
            lines.push(String::new());
            lines.push(format!("  {} system_files = {{", paint.symbol('~')));
            render_files(paint, files, 6, &mut lines);
            totals.count_files(files);
            lines.push("    }".to_owned());
        }
    }
    lines.push(String::new());
    for (title, section) in [
        ("packages", &diff.packages),
        ("user_packages", &diff.user_packages),
    ] {
        if title == "user_packages" && section.is_empty() {
            continue;
        }
        render_section(paint, title, section, &mut lines);
        lines.push(String::new());
        totals.count(section);
    }
    for (title, section) in [
        ("services", &diff.services.system),
        ("user_services", &diff.services.user),
    ] {
        if section.is_empty() {
            continue;
        }
        render_services(paint, title, section, &mut lines);
        lines.push(String::new());
        totals.count_services(section);
    }
    render_section(paint, "dependencies", &diff.dependencies, &mut lines);
    lines.push(String::new());
    totals.count(&diff.dependencies);
    render_homebrew(paint, homebrew, &mut totals, &mut lines);
    lines.push(totals.closing_line(paint, homebrew));
    lines.join("\n") + "\n"
}

fn render_homebrew(
    paint: &Paint,
    homebrew: &Homebrew,
    totals: &mut Totals,
    lines: &mut Vec<String>,
) {
    let mut notes = Vec::new();
    match homebrew {
        Homebrew::NotManaged => return,
        Homebrew::NotCompared(why) => notes.push(format!(
            "Homebrew is not compared: {why}. Applying can still install, upgrade or remove \
             Homebrew packages."
        )),
        Homebrew::Compared(changes) => {
            for section in &changes.sections {
                render_homebrew_section(paint, section, lines);
                lines.push(String::new());
                totals.count_homebrew(section);
            }
            notes.extend(changes.notes.iter().map(|note| format!("{note}.")));
            if changes.can_update_first {
                notes.push(
                    "Homebrew can update itself first when you apply, and then install newer \
                     versions than these."
                        .to_owned(),
                );
            }
        }
    }
    for note in &notes {
        // A message can have several lines, and only the first would look like a note.
        let note = safe::message(&note.replace(['\n', '\r'], " "));
        lines.push(format!("  {} {note}", paint.symbol('!')));
    }
    if !notes.is_empty() {
        lines.push(String::new());
    }
}

fn render_homebrew_section(paint: &Paint, section: &homebrew::Section, lines: &mut Vec<String>) {
    let title = section.title;
    let hidden = count(section.unchanged, "unchanged element");
    if section.changes.is_empty() {
        lines.push(format!(
            "    {}",
            paint.dim(&format!("# {title} ({hidden} hidden)"))
        ));
        return;
    }
    let keys: Vec<String> = section
        .changes
        .keys()
        .map(|key| safe::quoted(key))
        .collect();
    let width = keys
        .iter()
        .map(|key| key.chars().count())
        .max()
        .unwrap_or(0);
    lines.push(format!("  {} {title} = {{", paint.symbol('~')));
    for (key, change) in keys.iter().zip(section.changes.values()) {
        let show = |version: &Version| match version {
            Version::Known(version) => safe::quoted(version),
            Version::Words(words) => format!("({words})"),
        };
        let (symbol, value) = match &change.kind {
            Kind::Added(new) => ('+', show(new)),
            Kind::Removed(old) => ('-', format!("{} -> null", show(old))),
            Kind::Changed(old, new) if old == new => ('~', show(old)),
            Kind::Changed(old, new) => ('~', format!("{} -> {}", show(old), show(new))),
        };
        let note = change.note.map_or(String::new(), |note| {
            format!(" {}", paint.dim(&format!("# {note}")))
        });
        lines.push(format!(
            "      {} {key:<width$} = {value}{note}",
            paint.symbol(symbol)
        ));
    }
    if section.unchanged > 0 {
        lines.push(format!(
            "        {}",
            paint.dim(&format!("# ({hidden} hidden)"))
        ));
    }
    lines.push("    }".to_owned());
}

#[derive(Default)]
struct Totals {
    add: usize,
    change: usize,
    remove: usize,
}

/// Counts each line marked with a symbol directly inside a block, and the system itself. The files
/// inside one dependency are details of that dependency, so they are not counted again.
impl Totals {
    fn count_files(&mut self, files: &BTreeMap<String, FileChange>) {
        for change in files.values() {
            match change {
                FileChange::Added => self.add += 1,
                FileChange::Removed => self.remove += 1,
                FileChange::Link(..) | FileChange::Other(_) | FileChange::Text(..) => {
                    self.change += 1;
                }
            }
        }
    }

    fn count_services(&mut self, section: &services::Section) {
        for change in section.changes.values() {
            match change {
                services::Change::Added(_) => self.add += 1,
                services::Change::Removed(_) => self.remove += 1,
                services::Change::Changed(_) | services::Change::Several(..) => self.change += 1,
            }
        }
    }

    fn count_homebrew(&mut self, section: &homebrew::Section) {
        for change in section.changes.values() {
            match change.kind {
                Kind::Added(_) => self.add += 1,
                Kind::Removed(_) => self.remove += 1,
                Kind::Changed(..) => self.change += 1,
            }
        }
    }

    fn closing_line(&self, paint: &Paint, homebrew: &Homebrew) -> String {
        let not_counted = match homebrew {
            Homebrew::NotCompared(_) => " Homebrew is not counted.",
            Homebrew::Compared(_) | Homebrew::NotManaged => "",
        };
        format!(
            "{} {} to add, {} to change, {} to remove.{not_counted}",
            paint.bold("Plan:"),
            self.add,
            self.change,
            self.remove
        )
    }

    fn count(&mut self, section: &Section) {
        for change in section.changes.values() {
            match change {
                Change::Added(_) => self.add += 1,
                Change::Removed(_) => self.remove += 1,
                Change::Updated(..) | Change::Rebuilt(..) => self.change += 1,
            }
        }
    }
}

fn render_section(paint: &Paint, title: &str, section: &Section, lines: &mut Vec<String>) {
    let mut hidden = Vec::new();
    if section.unchanged > 0 {
        hidden.push(count(section.unchanged, "unchanged element"));
    }
    if section.rebuilt > 0 {
        hidden.push(count(section.rebuilt, "rebuilt element"));
    }
    if section.same_contents > 0 {
        hidden.push(count(
            section.same_contents,
            "element with only store paths changed",
        ));
    }
    match section.link_folders {
        0 => {}
        1 => hidden.push("1 rebuilt link folder".to_owned()),
        number => hidden.push(format!("{number} rebuilt link folders")),
    }
    let hidden = join(&hidden);
    if section.changes.is_empty() {
        let hidden = if hidden.is_empty() { "none" } else { &hidden };
        lines.push(format!(
            "    {}",
            paint.dim(&format!("# {title} ({hidden} hidden)"))
        ));
        return;
    }
    let keys: Vec<String> = section
        .changes
        .keys()
        .map(|key| safe::quoted(key))
        .collect();
    let width = keys
        .iter()
        .map(|key| key.chars().count())
        .max()
        .unwrap_or(0);
    lines.push(format!("  {} {title} = {{", paint.symbol('~')));
    for (key, change) in keys.iter().zip(section.changes.values()) {
        let (symbol, value) = match change {
            Change::Added(new) => ('+', show(new)),
            Change::Removed(old) => ('-', format!("{} -> null", show(old))),
            Change::Updated(old, new) => ('~', format!("{} -> {}", show(old), show(new))),
            Change::Rebuilt(versions, contents) => match contents {
                Some(Contents::Changed(files)) => {
                    render_contents(
                        paint,
                        &format!("      {} {key:<width$} = ", paint.symbol('~')),
                        files,
                        lines,
                    );
                    continue;
                }
                Some(Contents::Skipped(why)) => (
                    '~',
                    format!(
                        "{} {}",
                        show(versions),
                        paint.dim(&format!("# rebuilt, {why}"))
                    ),
                ),
                Some(Contents::Same) | None => (
                    '~',
                    format!("{} {}", show(versions), paint.dim("# rebuilt")),
                ),
            },
        };
        lines.push(format!(
            "      {} {key:<width$} = {value}",
            paint.symbol(symbol)
        ));
    }
    if !hidden.is_empty() {
        lines.push(format!(
            "        {}",
            paint.dim(&format!("# ({hidden} hidden)"))
        ));
    }
    lines.push("    }".to_owned());
}

fn join(parts: &[String]) -> String {
    match parts {
        [others @ .., last] if !others.is_empty() => format!("{} and {last}", others.join(", ")),
        _ => parts.concat(),
    }
}

fn render_services(
    paint: &Paint,
    title: &str,
    section: &services::Section,
    lines: &mut Vec<String>,
) {
    let mut hidden = Vec::new();
    if section.unchanged > 0 {
        hidden.push(count(section.unchanged, "unchanged element"));
    }
    if section.same_contents > 0 {
        hidden.push(count(
            section.same_contents,
            "element with only store paths changed",
        ));
    }
    let hidden = join(&hidden);
    if section.changes.is_empty() {
        lines.push(format!(
            "    {}",
            paint.dim(&format!("# {title} ({hidden} hidden)"))
        ));
        return;
    }
    let keys: Vec<String> = section
        .changes
        .keys()
        .map(|key| safe::quoted(key))
        .collect();
    let width = keys.iter().map(|key| key.chars().count()).max();
    let width = width.unwrap_or(0);
    lines.push(format!("  {} {title} = {{", paint.symbol('~')));
    for (key, (name, change)) in keys.iter().zip(&section.changes) {
        let start = |symbol| format!("      {} {key:<width$} = ", paint.symbol(symbol));
        match change {
            services::Change::Added(new) => {
                let new = match new.as_slice() {
                    [State::Present(what)] => format!("(new {what})"),
                    _ => show_states(new),
                };
                lines.push(format!("{}{new}", start('+')));
            }
            services::Change::Removed(old) => {
                lines.push(format!("{}{} -> null", start('-'), show_states(old)));
            }
            services::Change::Several(old, new) => lines.push(format!(
                "{}{} -> {} {}",
                start('~'),
                show_states(old),
                show_states(new),
                paint.dim("# several share this name, contents not compared")
            )),
            services::Change::Changed(details) => match details.get(name) {
                Some(detail) if details.len() == 1 => {
                    render_detail(paint, &start('~'), detail, 6, lines);
                }
                _ => {
                    lines.push(format!("{}{{", start('~')));
                    for (label, detail) in details {
                        let symbol = match detail {
                            Detail::File(FileChange::Added) => '+',
                            Detail::File(FileChange::Removed) => '-',
                            Detail::Setting(old, _) if old.is_empty() => '+',
                            Detail::Setting(_, new) if new.is_empty() => '-',
                            _ => '~',
                        };
                        let start = format!(
                            "          {} {} = ",
                            paint.symbol(symbol),
                            safe::quoted(label)
                        );
                        render_detail(paint, &start, detail, 10, lines);
                    }
                    lines.push("        }".to_owned());
                }
            },
        }
    }
    if !hidden.is_empty() {
        lines.push(format!(
            "        {}",
            paint.dim(&format!("# ({hidden} hidden)"))
        ));
    }
    lines.push("    }".to_owned());
}

fn render_detail(
    paint: &Paint,
    start: &str,
    detail: &Detail,
    indent: usize,
    lines: &mut Vec<String>,
) {
    let value = match detail {
        Detail::File(change) => return render_file(paint, start, change, indent, lines),
        Detail::State(old, new) => {
            format!("{} -> {}", show_state(old), show_state(new))
        }
        Detail::Setting(old, new) => {
            let show = |units: &BTreeSet<String>| {
                let units: Vec<String> = units.iter().map(|unit| safe::quoted(unit)).collect();
                match units.as_slice() {
                    [only] => only.clone(),
                    _ => format!("[{}]", units.join(", ")),
                }
            };
            match (old.is_empty(), new.is_empty()) {
                (true, _) => show(new),
                (_, true) => format!("{} -> null", show(old)),
                _ => format!("{} -> {}", show(old), show(new)),
            }
        }
    };
    lines.push(format!("{start}{value}"));
}

fn show_states(states: &[State]) -> String {
    let shown: Vec<String> = states.iter().map(show_state).collect();
    match shown.as_slice() {
        [first, rest @ ..] if !rest.is_empty() && rest.iter().all(|state| state == first) => {
            format!("{first} x{}", shown.len())
        }
        [only] => only.clone(),
        _ => format!("[{}]", shown.join(", ")),
    }
}

fn show_state(state: &State) -> String {
    match state {
        State::Present(what) => format!("({what})"),
        State::Disabled => "(disabled)".to_owned(),
        State::Alias(unit) => format!("(alias of {})", safe::quoted(unit)),
    }
}

fn count(number: usize, what: &str) -> String {
    match number {
        1 => format!("1 {what}"),
        _ => format!("{number} {}", what.replacen("element", "elements", 1)),
    }
}

fn render_contents(
    paint: &Paint,
    start: &str,
    files: &BTreeMap<String, FileChange>,
    lines: &mut Vec<String>,
) {
    match files.get("") {
        Some(change) => render_file(paint, start, change, 6, lines),
        None => {
            lines.push(format!("{start}{{"));
            let (caches, others): (Vec<_>, Vec<_>) = files.iter().partition(|(name, change)| {
                matches!(change, FileChange::Added | FileChange::Removed) && is_font_cache(name)
            });
            render_files(paint, others, 10, lines);
            if !caches.is_empty() {
                let is_added = |(_, change): &&(_, &FileChange)| **change == FileChange::Added;
                let added = caches.iter().filter(is_added).count();
                let counts: Vec<String> = [(added, "added"), (caches.len() - added, "removed")]
                    .iter()
                    .filter(|(number, _)| *number > 0)
                    .map(|(number, what)| format!("{number} {what}"))
                    .collect();
                let plural = if caches.len() == 1 { "" } else { "s" };
                let note = format!("# ({} font cache file{plural} hidden)", join(&counts));
                lines.push(format!("            {}", paint.dim(&note)));
            }
            lines.push("        }".to_owned());
        }
    }
}

/// Whether fontconfig made this file, such as `3830d5c3ddfd5cd38a049b759396e72e-le64.cache-9`. Nixpkgs
/// has it write the processor, such as `x86_64`, in place of `le64`. The hash is of the path of a
/// folder of fonts, so a rebuilt font package gives it another one, and the names say nothing to people.
fn is_font_cache(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or_default();
    let Some((hash, rest)) = name.split_once('-') else {
        return false;
    };
    let Some((system, version)) = rest.split_once(".cache-") else {
        return false;
    };
    hash.len() == 32
        && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
        && !system.is_empty()
        && system
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        && !version.is_empty()
        && version.bytes().all(|byte| byte.is_ascii_digit())
}

fn render_files<'a>(
    paint: &Paint,
    files: impl IntoIterator<Item = (&'a String, &'a FileChange)>,
    indent: usize,
    lines: &mut Vec<String>,
) {
    for (name, change) in files {
        let symbol = match change {
            FileChange::Added => '+',
            FileChange::Removed => '-',
            _ => '~',
        };
        let start = format!(
            "{:indent$}{} {} = ",
            "",
            paint.symbol(symbol),
            safe::quoted(name)
        );
        render_file(paint, &start, change, indent, lines);
    }
}

fn render_file(
    paint: &Paint,
    start: &str,
    change: &FileChange,
    indent: usize,
    lines: &mut Vec<String>,
) {
    let (text, mode) = match change {
        FileChange::Added => return lines.push(format!("{start}(new file)")),
        FileChange::Removed => return lines.push(format!("{start}(file) -> null")),
        FileChange::Link(old, new) => {
            let (old, new) = (safe::quoted(old), safe::quoted(new));
            return lines.push(format!("{start}{old} -> {new}"));
        }
        FileChange::Other(what) => return lines.push(format!("{start}({what})")),
        FileChange::Text(text, mode) => (text, mode),
    };
    let mode = match mode {
        Some(Mode::Executable) => "(now executable)",
        Some(Mode::NotExecutable) => "(no longer executable)",
        None => "",
    };
    if text.is_empty() {
        return lines.push(format!("{start}{mode}"));
    }
    let note = if mode.is_empty() {
        String::new()
    } else {
        format!(" # {mode}")
    };
    lines.push(format!("{start}<<-EOT{note}"));
    let pad = " ".repeat(indent + 4);
    for line in text {
        let line = match line {
            Line::Kept(line) => format!("{pad}  {}", safe::escape(line)),
            Line::Removed(line) => format!("{pad}{} {}", paint.symbol('-'), safe::escape(line)),
            Line::Added(line) => format!("{pad}{} {}", paint.symbol('+'), safe::escape(line)),
            Line::Hidden(number) => {
                let plural = if *number == 1 { "" } else { "s" };
                {
                    let note = format!("# ({number} unchanged line{plural} hidden)");
                    format!("{pad}  {}", paint.dim(&note))
                }
            }
        };
        lines.push(line.trim_end().to_owned());
    }
    lines.push(format!("{:indent$}  EOT", ""));
}

fn show(versions: &Versions) -> String {
    let shown: Vec<String> = versions
        .iter()
        .map(|(version, count)| {
            let version = match version {
                Some(version) => safe::quoted(version),
                None => "(no version)".to_owned(),
            };
            match count {
                1 => version,
                _ => format!("{version} x{count}"),
            }
        })
        .collect();
    match shown.as_slice() {
        [only] => only.clone(),
        _ => format!("[{}]", shown.join(", ")),
    }
}
