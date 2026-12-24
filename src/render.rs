use crate::diff::{Change, Diff, Section, Versions};

/// Lays the diff out like an OpenTofu plan.
pub fn render(diff: &Diff) -> String {
    let Some((old, new)) = &diff.system else {
        return "No changes. Both are the same system.\n".to_owned();
    };
    let mut lines = vec![format!("  ~ system = {old:?} -> {new:?}"), String::new()];
    let mut totals = Totals {
        change: 1,
        ..Totals::default()
    };
    for (title, section) in [
        ("packages", &diff.packages),
        ("dependencies", &diff.dependencies),
    ] {
        render_section(title, section, &mut lines);
        lines.push(String::new());
        totals.count(section);
    }
    lines.push(format!(
        "Plan: {} to add, {} to change, {} to remove.",
        totals.add, totals.change, totals.remove
    ));
    lines.join("\n") + "\n"
}

#[derive(Default)]
struct Totals {
    add: usize,
    change: usize,
    remove: usize,
}

impl Totals {
    fn count(&mut self, section: &Section) {
        for change in section.changes.values() {
            match change {
                Change::Added(_) => self.add += 1,
                Change::Removed(_) => self.remove += 1,
                Change::Updated(..) | Change::Rebuilt(_) => self.change += 1,
            }
        }
    }
}

fn render_section(title: &str, section: &Section, lines: &mut Vec<String>) {
    let unchanged = section.unchanged;
    if section.changes.is_empty() {
        lines.push(format!("    # {title} ({unchanged} unchanged hidden)"));
        return;
    }
    let width = section.changes.keys().map(String::len).max().unwrap_or(0) + 2;
    lines.push(format!("  ~ {title} = {{"));
    for (name, change) in &section.changes {
        let (symbol, value) = match change {
            Change::Added(new) => ('+', show(new)),
            Change::Removed(old) => ('-', format!("{} -> null", show(old))),
            Change::Updated(old, new) => ('~', format!("{} -> {}", show(old), show(new))),
            Change::Rebuilt(versions) => ('~', format!("{} # rebuilt", show(versions))),
        };
        let key = format!("{name:?}");
        lines.push(format!("      {symbol} {key:<width$} = {value}"));
    }
    if unchanged > 0 {
        lines.push(format!("        # ({unchanged} unchanged hidden)"));
    }
    lines.push("    }".to_owned());
}

fn show(versions: &Versions) -> String {
    let shown: Vec<String> = versions
        .iter()
        .map(|(version, count)| {
            let version = match version {
                Some(version) => format!("{version:?}"),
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
