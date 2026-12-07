use std::collections::{BTreeMap, BTreeSet};

pub fn looks_like_git_diff(raw: &str) -> bool {
    raw.lines().take(15).any(|l| l.starts_with("diff --git "))
}

fn is_lockfile_or_generated(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_lowercase();
    let lockfiles = [
        "pnpm-lock.yaml",
        "package-lock.json",
        "yarn.lock",
        "bun.lockb",
        "cargo.lock",
        "poetry.lock",
        "go.sum",
        "composer.lock",
        "gemfile.lock",
        "uv.lock",
    ];
    if lockfiles.iter().any(|lf| lower == *lf || lower.ends_with(&format!("/{lf}"))) {
        return true;
    }
    lower.ends_with(".min.js")
        || lower.ends_with(".min.css")
        || lower.ends_with(".bundle.js")
        || lower.ends_with(".pb.go")
        || lower.starts_with("dist/")
        || lower.contains("/dist/")
}

/// Collapse lockfiles & generated noise inside unified `git diff` outputs while keeping hunks.
pub fn slice_semantic_git_diff(raw: &str) -> String {
    let mut blocks: Vec<Vec<&str>> = Vec::new();
    let mut current: Vec<&str> = Vec::new();

    for line in raw.lines() {
        if line.starts_with("diff --git ") {
            if !current.is_empty() {
                blocks.push(current);
                current = Vec::new();
            }
        }
        current.push(line);
    }
    if !current.is_empty() {
        blocks.push(current);
    }

    let mut out: Vec<String> = Vec::new();
    let mut collapsed = 0usize;

    for blk in blocks {
        let header = blk.first().copied().unwrap_or("");
        let rel = header
            .strip_prefix("diff --git ")
            .and_then(|rest| rest.split(" b/").nth(1))
            .unwrap_or("");

        if !rel.is_empty() && is_lockfile_or_generated(rel) {
            collapsed += 1;
            let mut added = 0usize;
            let mut removed = 0usize;
            for l in blk.iter().skip(1) {
                if l.starts_with("+++") || l.starts_with("---") {
                    continue;
                }
                if l.starts_with('+') {
                    added += 1;
                } else if l.starts_with('-') {
                    removed += 1;
                }
            }
            out.push(format!(
                "{header}\n[ctxguard semantic diff: collapsed generated/lockfile '{rel}' (+{added}/-{removed} lines)]"
            ));
        } else {
            for l in blk {
                out.push(l.to_string());
            }
        }
    }

    if collapsed > 0 {
        out.push(format!(
            "[ctxguard semantic diff: collapsed {collapsed} lockfile/generated artifacts]"
        ));
    }
    out.join("\n")
}

pub fn looks_like_diagnostics(raw: &str) -> bool {
    let mut hits = 0usize;
    for line in raw.lines() {
        if line.contains("): error TS")
            || line.starts_with("error[E")
            || (line.contains(": error: ") && line.contains('['))
        {
            hits += 1;
            if hits >= 3 {
                return true;
            }
        }
    }
    false
}

/// Groups cascading compiler/linter errors (`tsc`, `cargo`, `mypy`) by root-cause code & symbol.
pub fn group_compiler_diagnostics(raw: &str) -> String {
    struct Group {
        tool: &'static str,
        code: String,
        root: String,
        sample: String,
        locs: Vec<String>,
        files: BTreeSet<String>,
        count: usize,
    }

    let mut groups: BTreeMap<String, Group> = BTreeMap::new();
    let mut total = 0usize;
    let mut last_cargo_key: Option<String> = None;

    for line in raw.lines() {
        let trimmed = line.trim_end();
        if let Some(pos) = trimmed.find("): error TS") {
            let file_loc = &trimmed[..pos];
            let file = file_loc.split('(').next().unwrap_or(file_loc).to_string();
            let rest = &trimmed[pos + 9..]; // TSxxxx: msg
            let (code, msg) = rest.split_once(": ").unwrap_or(("TS", rest));
            let root = extract_quoted(msg);
            let key = format!("tsc::{code}::{root}");
            total += 1;
            let entry = groups.entry(key).or_insert_with(|| Group {
                tool: "tsc",
                code: code.to_string(),
                root: root.clone(),
                sample: msg.to_string(),
                locs: Vec::new(),
                files: BTreeSet::new(),
                count: 0,
            });
            entry.count += 1;
            entry.files.insert(file);
            if entry.locs.len() < 3 {
                entry.locs.push(file_loc.to_string());
            }
            last_cargo_key = None;
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("error[") {
            if let Some((code, msg_part)) = rest.split_once("]: ") {
                let root = extract_quoted(msg_part);
                let key = format!("cargo::{code}::{root}");
                last_cargo_key = Some(key.clone());
                total += 1;
                let entry = groups.entry(key).or_insert_with(|| Group {
                    tool: "cargo",
                    code: code.to_string(),
                    root,
                    sample: msg_part.to_string(),
                    locs: Vec::new(),
                    files: BTreeSet::new(),
                    count: 0,
                });
                entry.count += 1;
                continue;
            }
        }

        if let Some(loc_rest) = trimmed.trim_start().strip_prefix("--> ") {
            if let Some(ref key) = last_cargo_key {
                if let Some(g) = groups.get_mut(key) {
                    let file = loc_rest.split(':').next().unwrap_or(loc_rest).to_string();
                    g.files.insert(file);
                    if g.locs.len() < 3 {
                        g.locs.push(loc_rest.to_string());
                    }
                }
            }
        }
    }

    if groups.is_empty() {
        return raw.to_string();
    }

    let mut sorted: Vec<Group> = groups.into_values().collect();
    sorted.sort_by(|a, b| b.count.cmp(&a.count));

    let mut out = vec![format!(
        "[ctxguard diagnostics: grouped {total} errors into {} root-cause clusters]",
        sorted.len()
    )];
    for g in sorted {
        out.push(format!(
            "• [{}:{}] root='{}' (x{} across {} files): {}",
            g.tool,
            g.code,
            g.root,
            g.count,
            g.files.len().max(1),
            g.sample
        ));
        if !g.locs.is_empty() {
            out.push(format!("  locations: {}", g.locs.join(" | ")));
        }
    }
    out.join("\n")
}

fn extract_quoted(s: &str) -> String {
    if let Some(start) = s.find('\'') {
        if let Some(end) = s[start + 1..].find('\'') {
            return s[start + 1..start + 1 + end].to_string();
        }
    }
    if let Some(start) = s.find('`') {
        if let Some(end) = s[start + 1..].find('`') {
            return s[start + 1..start + 1 + end].to_string();
        }
    }
    s.chars().take(64).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collapses_lockfiles_and_groups_tsc_errors() {
        let diff = "diff --git a/pnpm-lock.yaml b/pnpm-lock.yaml\n--- a/pnpm-lock.yaml\n+++ b/pnpm-lock.yaml\n+pkg-a:\n+pkg-b:\ndiff --git a/src/app.ts b/src/app.ts\n@@ -10,2 +10,3 @@ export function run()\n+ const x = 1;\n";
        let sliced = slice_semantic_git_diff(diff);
        assert!(sliced.contains("collapsed generated/lockfile 'pnpm-lock.yaml'"));
        assert!(sliced.contains("export function run()"));

        let tsc = "src/a.ts(10,5): error TS2339: Property 'userId' does not exist on type 'Session'.\nsrc/b.ts(22,9): error TS2339: Property 'userId' does not exist on type 'Session'.\nsrc/c.ts(4,1): error TS2339: Property 'userId' does not exist on type 'Session'.\n";
        assert!(looks_like_diagnostics(tsc));
        let grouped = group_compiler_diagnostics(tsc);
        assert!(grouped.contains("grouped 3 errors into 1 root-cause clusters"));
        assert!(grouped.contains("root='userId'"));
    }
}
