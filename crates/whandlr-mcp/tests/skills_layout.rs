//! Layout check for the bundled skills under skills/: every skill
//! folder follows the agentskills.io layout from CONTRIBUTING.md, the
//! folder name matches the frontmatter name, and the frontmatter
//! contains only name and description.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::path::PathBuf;

fn skills_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../skills")
}

fn frontmatter(text: &str) -> Vec<(&str, &str)> {
    let mut lines = text.lines();
    assert_eq!(
        lines.next(),
        Some("---"),
        "skill must open with frontmatter"
    );
    let mut fields = Vec::new();
    for line in lines {
        if line == "---" {
            return fields;
        }
        let (key, value) = line
            .split_once(':')
            .expect("frontmatter lines are key: value");
        fields.push((key.trim(), value.trim()));
    }
    panic!("frontmatter is never closed");
}

#[test]
fn bundled_skills_follow_the_agentskills_layout() {
    let dir = skills_dir();
    let mut names = BTreeSet::new();
    let entries = std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display()));
    for entry in entries {
        let entry = entry.expect("skills dir entry");
        let folder = entry.file_name().to_string_lossy().into_owned();
        let text = std::fs::read_to_string(entry.path().join("SKILL.md"))
            .unwrap_or_else(|e| panic!("read skill {folder}: {e}"));
        let fields = frontmatter(&text);
        let keys: Vec<&str> = fields.iter().map(|(key, _)| *key).collect();
        assert_eq!(
            keys,
            vec!["name", "description"],
            "{folder}: frontmatter must contain only name and description"
        );
        let name = fields[0].1;
        assert_eq!(name, folder, "folder name must match the frontmatter name");
        assert!(
            !fields[1].1.is_empty(),
            "{folder}: description must not be empty"
        );
        names.insert(name.to_owned());
    }
    assert!(
        names.contains("load-context"),
        "the load-context skill must be bundled, found: {names:?}"
    );
}
