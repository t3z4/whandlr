//! Consistency check between the registered MCP tool catalog and the
//! public catalog in docs/mcp-tools.md: every registered tool must be
//! documented in the tables there under its exact name, and no table
//! entry may name a tool that does not exist.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::path::PathBuf;

fn registered_tool_names() -> BTreeSet<String> {
    whandlr_mcp::tool_definitions(true)
        .iter()
        .map(|tool| {
            tool.get("name")
                .and_then(serde_json::Value::as_str)
                .expect("every tool definition carries a name")
                .to_owned()
        })
        .collect()
}

fn documented_tool_names() -> BTreeSet<String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/mcp-tools.md");
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut names = BTreeSet::new();
    for line in text.lines() {
        let Some(rest) = line.trim_start().strip_prefix("| `") else {
            continue;
        };
        let Some((name, _)) = rest.split_once('`') else {
            continue;
        };
        names.insert(name.to_owned());
    }
    names
}

#[test]
fn catalog_has_no_pairing_tool() {
    // Pairing is never an MCP tool: a pairing payload is a secret and
    // linking a device needs the daemon REST surface with an admin
    // token (or the local CLI), never an MCP caller.
    for include_write in [false, true] {
        for tool in whandlr_mcp::tool_definitions(include_write) {
            let name = tool
                .get("name")
                .and_then(serde_json::Value::as_str)
                .expect("tool name");
            assert!(
                !name.contains("pair"),
                "pairing must not be an MCP tool, found: {name}"
            );
            let description = tool
                .get("description")
                .and_then(serde_json::Value::as_str)
                .expect("tool description");
            assert!(
                !description.to_lowercase().contains("pairing code"),
                "tool {name} must not describe handing out a pairing code"
            );
        }
    }
}

#[test]
fn tool_annotations_match_the_documented_classes() {
    for tool in whandlr_mcp::tool_definitions(true) {
        let name = tool
            .get("name")
            .and_then(serde_json::Value::as_str)
            .expect("tool name");
        let description = tool
            .get("description")
            .and_then(serde_json::Value::as_str)
            .expect("tool description");
        let annotations = tool.get("annotations").expect("tool annotations");
        let read_only = annotations
            .get("readOnlyHint")
            .and_then(serde_json::Value::as_bool)
            .expect("readOnlyHint");
        if description.contains("Write class:") {
            assert!(
                !read_only,
                "{name} is a write tool but advertises readOnlyHint"
            );
        } else {
            assert!(
                read_only,
                "{name} is a read tool but does not advertise readOnlyHint"
            );
        }
        // docs/mcp-tools.md names these two as L4 destructive; their
        // annotations must say so, or a harness that prompts from
        // annotations would treat them as safe.
        if matches!(name, "session_logout" | "session_remove") {
            assert_eq!(
                annotations
                    .get("destructiveHint")
                    .and_then(serde_json::Value::as_bool),
                Some(true),
                "{name} must advertise destructiveHint"
            );
            assert_eq!(
                annotations
                    .get("idempotentHint")
                    .and_then(serde_json::Value::as_bool),
                Some(false),
                "{name} must not advertise idempotentHint"
            );
        }
    }
}

#[test]
fn docs_catalog_matches_the_registered_tools() {
    let registered = registered_tool_names();
    let documented = documented_tool_names();
    assert!(
        !registered.is_empty() && !documented.is_empty(),
        "both catalogs must be non-empty (registered {}, documented {})",
        registered.len(),
        documented.len()
    );
    let missing_from_docs: Vec<&String> = registered.difference(&documented).collect();
    assert!(
        missing_from_docs.is_empty(),
        "tools registered in code but missing from docs/mcp-tools.md: {missing_from_docs:?}"
    );
    let ghost_entries: Vec<&String> = documented.difference(&registered).collect();
    assert!(
        ghost_entries.is_empty(),
        "tools named in docs/mcp-tools.md tables but not registered: {ghost_entries:?}"
    );
}
