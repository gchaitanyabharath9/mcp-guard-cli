//! The fixtures under tests/fixtures are copies, so the crate's tests also run from a packaged
//! .crate. Inside the repository they must stay byte-identical to the originals.
use std::path::Path;

#[test]
fn fixtures_match_the_repository_originals() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fx = root.join("tests/fixtures");
    if !root.join("../policies/example.yaml").exists() {
        eprintln!("not inside the repository: originals unavailable, skipping");
        return;
    }
    let mut pairs = vec![
        ("../policies/example.yaml", "example.yaml"),
        ("../policies/example_pinned.yaml", "example_pinned.yaml"),
        (
            "../examples/tools_list_approved.json",
            "tools_list_approved.json",
        ),
        (
            "../examples/tools_list_tampered.json",
            "tools_list_tampered.json",
        ),
    ]
    .into_iter()
    .map(|(a, b)| (root.join(a), fx.join(b)))
    .collect::<Vec<_>>();
    for e in std::fs::read_dir(root.join("harness/evidence/golden")).unwrap() {
        let p = e.unwrap().path();
        pairs.push((p.clone(), fx.join("golden").join(p.file_name().unwrap())));
    }
    for (orig, copy) in &pairs {
        assert_eq!(
            std::fs::read(orig).unwrap(),
            std::fs::read(copy).unwrap(),
            "{} drifted",
            copy.display()
        );
    }
    assert!(pairs.len() >= 24);
}

#[test]
fn reported_core_version_matches_the_pinned_dependency() {
    let manifest =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    let pinned = format!("version = \"={}\"", mcp_guard_mcp::mcp_core_version());
    assert!(
        manifest
            .lines()
            .any(|l| l.starts_with("mcp-guard-cli") && l.contains(&pinned)),
        "Cargo.toml must pin mcp-guard-cli to ={}",
        mcp_guard_mcp::mcp_core_version()
    );
}
