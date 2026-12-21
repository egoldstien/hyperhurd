//! Integration tests use only the public API, as a downstream user would.

#[test]
fn public_api_names_the_crate() {
    assert_eq!(tlskit::name(), "tlskit");
}

/// The core crate's one dependency: the first-party primitives, from crates.io, asked for with every feature
/// (`sha1` and `md5` are not on by default, and TLS 1.0 to 1.2 need both).
const CRYPTOKIT: &str = r#"cryptokit = { version = "0.1.0", features = ["full"] }"#;

/// The core crate's one optional dependency: the first-party X.509 reader, from the sibling checkout, with the version
/// crates.io will ask for once packaged.
const X509KIT: &str = r#"x509kit = { version = "0.1.0", path = "../x509kit", optional = true }"#;

/// The whole of the core's `[features]` table: `pki`, off by default, is the only way to `x509kit`.
const FEATURES: [&str; 2] = ["default = []", r#"pki = ["dep:x509kit"]"#];

/// Without features the core crate depends on `cryptokit` and nothing else; with `pki` also on `x509kit`: no other
/// entry, no other feature, no dev or build dependencies, no target-specific table. The manifest is read as text with
/// `std` only.
#[test]
fn manifest_declares_cryptokit_and_x509kit_behind_pki_only() {
    let manifest =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    assert_eq!(core_dependency_offenders(&manifest), Vec::<String>::new());
    assert_eq!(feature_offenders(&manifest), Vec::<String>::new());
    for want in [CRYPTOKIT, X509KIT] {
        assert!(
            manifest.lines().any(|l| l.trim() == want),
            "the core declares `{want}`"
        );
    }
    let features: Vec<&str> = table_lines(&manifest, "[features]");
    assert_eq!(features, FEATURES);
}

/// The entry lines of the table whose header is exactly `header`.
fn table_lines<'a>(manifest: &'a str, header: &str) -> Vec<&'a str> {
    let mut inside = false;
    let mut found = Vec::new();
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            inside = line == header;
        } else if inside && !line.is_empty() && !line.starts_with('#') {
            found.push(line);
        }
    }
    found
}

/// The dependency lines of the core manifest other than the `[dependencies]` table holding `CRYPTOKIT` and `X509KIT`.
fn core_dependency_offenders(manifest: &str) -> Vec<String> {
    let mut found: Vec<String> = dependency_lines(manifest)
        .into_iter()
        .filter(|l| l != "[dependencies]")
        .collect();
    found.extend(
        table_lines(manifest, "[dependencies]")
            .into_iter()
            .filter(|l| *l != CRYPTOKIT && *l != X509KIT)
            .map(str::to_owned),
    );
    found
}

/// What in the manifest defines a feature other than the two lines of `FEATURES`, in any spelling.
fn feature_offenders(manifest: &str) -> Vec<String> {
    let names_features = |path: &str| {
        path.split('.')
            .any(|s| s.trim().trim_matches(|c| c == '"' || c == '\'') == "features")
    };
    let mut found: Vec<String> = table_lines(manifest, "[features]")
        .into_iter()
        .filter(|l| !FEATURES.contains(l))
        .map(str::to_owned)
        .collect();
    for line in manifest.lines().map(str::trim) {
        if let Some(header) = line.strip_prefix('[') {
            let header = header.trim_start_matches('[');
            let end = header.find(']').unwrap_or(header.len());
            if line != "[features]" && names_features(&header[..end]) {
                found.push(line.to_owned());
            }
        } else if !line.starts_with('#') {
            // A dotted or inline top-level key: `features.x = []`, `features = { }`.
            if line
                .split_once('=')
                .is_some_and(|(key, _)| names_features(key))
            {
                found.push(line.to_owned());
            }
        }
    }
    found
}

#[test]
fn the_core_dependency_check_refuses_anything_else() {
    let good = format!(
        "[features]\n{}\n{}\n[dependencies]\n# why\n{CRYPTOKIT}\n{X509KIT}\n[lints]\nworkspace = true\n",
        FEATURES[0], FEATURES[1]
    );
    assert_eq!(core_dependency_offenders(&good), Vec::<String>::new());
    assert_eq!(feature_offenders(&good), Vec::<String>::new());
    for bad in [
        format!("{good}[dependencies]\nserde = \"1\"\n"),
        format!("[dependencies]\n{CRYPTOKIT}\nserde = \"1\"\n"),
        format!("{good}[dev-dependencies]\n"),
        "[dependencies]\ncryptokit = \"0.1.0\"\n".to_owned(),
        "[dependencies]\ncryptokit = { path = \"../cryptokit\" }\n".to_owned(),
        "[dependencies]\ncryptokit = { git = \"https://x\" }\n".to_owned(),
        "[dependencies.cryptokit]\nversion = \"1\"\n".to_owned(),
        // x509kit in any other shape: not optional, without a version or a path, from git, another sibling.
        "[dependencies]\nx509kit = { version = \"0.1.0\", path = \"../x509kit\" }\n".to_owned(),
        "[dependencies]\nx509kit = { path = \"../x509kit\", optional = true }\n".to_owned(),
        "[dependencies]\nx509kit = { version = \"0.1.0\", optional = true }\n".to_owned(),
        "[dependencies]\nx509kit = { git = \"https://x\", optional = true }\n".to_owned(),
        "[dependencies]\npemkit = { version = \"0.1.0\", path = \"../pemkit\", optional = true }\n"
            .to_owned(),
    ] {
        assert!(!core_dependency_offenders(&bad).is_empty(), "missed: {bad}");
    }
    for bad in [
        "[features]\ndefault = [\"pki\"]\n",
        "[features]\nx509 = [\"dep:x509kit\"]\n",
        "[features]\npki = [\"dep:x509kit\", \"cryptokit/x\"]\n",
        "[features.pki]\n",
        "features.all = [\"pki\"]\n",
        "features = { default = [\"pki\"] }\n",
    ] {
        assert!(!feature_offenders(bad).is_empty(), "missed: {bad}");
    }
}

fn root() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// The quoted names of the single-line `members = [...]` of the root manifest's `[workspace]`.
fn member_names(root_manifest: &str) -> Vec<String> {
    let line = root_manifest
        .lines()
        .find(|l| l.trim_start().starts_with("members"))
        .expect("the root manifest lists `members = [...]` on one line");
    line.split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

/// First-party crates of the portfolio that live outside this repository, as `(package, path from a member directory)`.
/// A non-core member may depend on them by `path` (the portfolio convention for sibling projects: a checkout next to
/// this one); nothing else outside the workspace is allowed. The core `tlskit` may name only `x509kit`, and only as
/// `X509KIT` above.
const SIBLINGS: [(&str, &str); 2] = [("pemkit", "../../pemkit"), ("x509kit", "../../x509kit")];

/// The repositories every cargo job of CI checks out beside this one: the `SIBLINGS`, plus `berkit`, which no member names but which `pemkit` and `x509kit` do, by `../berkit/crates/berkit` from their own directories. Cargo loads
/// that manifest, so the checkout is needed although this workspace has no dependency on it.
const CI_CHECKOUTS: [&str; 3] = ["berkit", "pemkit", "x509kit"];

/// The workspace members are first-party only: a member's dependency entry must be a one-line inline table with a
/// `path` to another workspace member (the core `tlskit` included) and none of `version`, `git`, `registry`, `branch`,
/// `tag`, `rev`, `package`, `workspace`; the entry's name is that member's package name. Anything else fails: a
/// crates.io or git dependency, a `[dependencies.foo]` table, a dotted key, a `[workspace.dependencies]` table.
/// `members` are the package names allowed as dependencies.
/// Whether the inline table `value` carries `version = "X.Y.Z"` (digits and dots only).
fn plain_version(value: &str) -> bool {
    value
        .split("version")
        .nth(1)
        .and_then(|r| r.trim_start().strip_prefix('='))
        .and_then(|r| r.trim_start().strip_prefix('"'))
        .and_then(|r| r.split('"').next())
        .is_some_and(|v| {
            let parts: Vec<&str> = v.split('.').collect();
            parts.len() == 3
                && parts
                    .iter()
                    .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        })
}

fn member_dependency_offenders(manifest: &str, members: &[&str]) -> Vec<String> {
    const KINDS: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];
    const FORBIDDEN: [&str; 7] = [
        "git",
        "registry",
        "branch",
        "tag",
        "rev",
        "package",
        "workspace",
    ];
    let unquote = |s: &str| s.trim().trim_matches(|c| c == '"' || c == '\'').to_owned();
    let mut found = Vec::new();
    let mut in_deps = false;
    for raw in manifest.lines() {
        let line = raw.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some(header) = line.strip_prefix('[') {
            let header = header.trim_start_matches('[');
            let path = &header[..header.find(']').unwrap_or(header.len())];
            let segments: Vec<String> = path.split('.').map(unquote).collect();
            let last = segments.last().map_or("", String::as_str);
            // `[dependencies]` and `[target.<cfg>.dependencies]` open an entry list; `[dependencies.foo]` and
            // `[workspace.dependencies]` do not exist in a first-party member.
            let names_kind = segments.iter().any(|s| KINDS.contains(&s.as_str()));
            in_deps =
                KINDS.contains(&last) && segments.first().map(String::as_str) != Some("workspace");
            if names_kind && !in_deps {
                found.push(line.to_owned());
            }
        } else if in_deps {
            let Some((key, value)) = line.split_once('=') else {
                found.push(line.to_owned());
                continue;
            };
            let (key, value) = (key.trim(), value.trim());
            let keys: Vec<&str> = value
                .strip_prefix('{')
                .and_then(|v| v.strip_suffix('}'))
                .map(|v| {
                    v.split(',')
                        .filter_map(|kv| kv.split('=').next())
                        .map(str::trim)
                        .collect()
                })
                .unwrap_or_default();
            // A `version` beside the `path` is what crates.io needs of a published crate (cargo uses the path locally);
            // it must be a plain `X.Y.Z` requirement on a first-party package, never a range or a registry choice.
            let version_ok = !keys.contains(&"version") || plain_version(value);
            let ok = members.contains(&key)
                && keys.contains(&"path")
                && version_ok
                && !keys.iter().any(|k| FORBIDDEN.contains(k));
            if !ok {
                found.push(line.to_owned());
            }
        } else if let Some((key, _)) = line.split_once('=') {
            if key
                .split('.')
                .map(unquote)
                .any(|s| KINDS.contains(&s.as_str()))
            {
                found.push(line.to_owned());
            }
        }
    }
    found
}

/// Every workspace member is first-party: its dependencies are `path` dependencies on other members and nothing else
/// (no crates.io, no git, no registry), and its `path` names a directory whose package is that member.
#[test]
fn workspace_members_depend_only_on_members_by_path() {
    let root_manifest = std::fs::read_to_string(root().join("Cargo.toml")).unwrap();
    let members = member_names(&root_manifest);
    assert_ne!(members.len(), 0);
    let mut packages: Vec<String> = vec!["tlskit".to_owned()];
    for m in &members {
        let text = std::fs::read_to_string(root().join(m).join("Cargo.toml"))
            .unwrap_or_else(|e| panic!("member {m}: {e}"));
        let name = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("name = \""))
            .and_then(|r| r.strip_suffix('"'))
            .unwrap_or_else(|| panic!("member {m}: no package name"));
        assert_eq!(name, m, "a member's directory and package name agree");
        packages.push(name.to_owned());
    }
    // Declared first-party siblings outside this repository (see `SIBLINGS`): allowed for the non-core members only,
    // because the core is checked by `manifest_declares_cryptokit_and_x509kit_behind_pki_only` and never reaches this list.
    packages.extend(SIBLINGS.iter().map(|(n, _)| (*n).to_owned()));
    let allowed: Vec<&str> = packages.iter().map(String::as_str).collect();
    for m in &members {
        let text = std::fs::read_to_string(root().join(m).join("Cargo.toml")).unwrap();
        let offenders = member_dependency_offenders(&text, &allowed);
        assert!(
            offenders.is_empty(),
            "{m}/Cargo.toml may depend only on workspace members by `path`; it has: {offenders:?}"
        );
        for line in text
            .lines()
            .filter(|l| l.contains("path =") && l.contains('{'))
        {
            let path = line
                .split("path = \"")
                .nth(1)
                .and_then(|r| r.split('"').next())
                .unwrap();
            let name = line.split('=').next().unwrap().trim();
            if let Some((_, declared)) = SIBLINGS.iter().find(|(n, _)| *n == name) {
                // The path is exactly the declared one. The sibling checkout may be absent (a fresh clone), when the
                // crate cannot build either and there is no manifest to read.
                assert_eq!(path, *declared, "{m}: `{name}` has an undeclared path");
                if let Ok(target) =
                    std::fs::read_to_string(root().join(m).join(path).join("Cargo.toml"))
                {
                    assert!(
                        target.contains(&format!("name = \"{name}\"")),
                        "{m}: `{name}` points at {path}, which is another package"
                    );
                }
                continue;
            }
            let target = std::fs::read_to_string(root().join(m).join(path).join("Cargo.toml"))
                .unwrap_or_else(|e| panic!("{m}: path {path}: {e}"));
            assert!(
                target.contains(&format!("name = \"{name}\"")),
                "{m}: `{name}` points at {path}, which is another package"
            );
        }
    }
}

/// A crate directory next to the core is a member (or the workspace file is wrong), so no crate escapes the checks.
#[test]
fn every_crate_directory_is_a_member() {
    let members = member_names(&std::fs::read_to_string(root().join("Cargo.toml")).unwrap());
    let mut dirs: Vec<String> = std::fs::read_dir(root())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.path().join("Cargo.toml").is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    dirs.sort();
    let mut want = members.clone();
    want.sort();
    assert_eq!(
        dirs, want,
        "directories with a Cargo.toml against `members`"
    );
}

/// Members share the workspace lint table, except tlskit-io, which repeats it with `unsafe_code = "deny"`; and
/// `unsafe` appears nowhere in the workspace except `tlskit-io/src/os.rs`.
#[test]
fn lints_are_shared_and_unsafe_stays_in_one_file() {
    let root_manifest = std::fs::read_to_string(root().join("Cargo.toml")).unwrap();
    let flat = |t: &str| t.replace(|c: char| c == ' ' || c == char::from(13), "");
    for m in member_names(&root_manifest) {
        let text = std::fs::read_to_string(root().join(&m).join("Cargo.toml")).unwrap();
        if m == "tlskit-io" {
            assert!(text.contains("unsafe_code = \"deny\""));
            assert!(
                !flat(&text).contains(
                    "[lints]
workspace=true"
                ),
                "tlskit-io lists its own tables"
            );
            for line in [
                "missing_docs=\"warn\"",
                "pedantic={level=\"warn\",priority=-1}",
                "all={level=\"warn\",priority=-1}",
            ] {
                assert!(flat(&text).contains(line), "tlskit-io lints: {line}");
            }
        } else {
            assert!(
                flat(&text).contains("[lints]\nworkspace=true"),
                "{m} must inherit the lint table"
            );
        }
    }
    assert!(flat(&root_manifest).contains("[workspace.lints.rust]\nunsafe_code=\"forbid\""));
    let mut stack = vec![root()];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).unwrap().filter_map(Result::ok) {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if p.is_dir() {
                if name != "target" && !name.starts_with('.') && name != "data" {
                    stack.push(p);
                }
            } else if p.extension().is_some_and(|x| x == "rs") {
                let rel = p
                    .strip_prefix(root())
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                // This file talks about the word; the one module that needs it is allowed.
                if rel == "tlskit-io/src/os.rs" || rel == "tests/smoke.rs" {
                    continue;
                }
                let text = std::fs::read_to_string(&p).unwrap_or_default();
                let uses = text.lines().any(|l| {
                    let t = l.trim_start();
                    !t.starts_with("//")
                        && (t.contains("unsafe {")
                            || t.contains("unsafe fn")
                            || t.contains("unsafe impl")
                            || t.contains("unsafe extern")
                            || t.contains("allow(unsafe_code)"))
                });
                assert!(!uses, "{rel} uses unsafe; only tlskit-io/src/os.rs may");
            }
        }
    }
}

#[test]
fn member_dependency_scan_sees_every_spelling() {
    let members = ["tlskit", "tlskit-io"];
    let good = "[package]\nname = \"x\"\n[dependencies]\ntlskit = { path = \"..\" }\n[dev-dependencies]\ntlskit-io = { version = \"0.1.0\", path = \"../tlskit-io\" }\n[lints]\nworkspace = true\n";
    assert_eq!(
        member_dependency_offenders(good, &members),
        Vec::<String>::new()
    );
    for bad in [
        "[dependencies]\nserde = \"1\"",
        "[dependencies]\nserde = { version = \"1\" }",
        "[dependencies]\ntlskit = { path = \"..\", version = \"0.1\" }",
        "[dependencies]\ntlskit = { path = \"..\", version = \">=0.1.0\" }",
        "[dependencies]\ntlskit = { path = \"..\", version = \"0.1.0\", registry = \"x\" }",
        "[dependencies]\ntlskit = { version = \"0.1.0\" }",
        "[dependencies]\ntlskit = { git = \"https://x\" }",
        "[dependencies]\ntlskit = \"0.1\"",
        "[dependencies]\nrand = { path = \"../rand\" }",
        "[dependencies]\ntlskit = { path = \"..\", package = \"rand\" }",
        "[dev-dependencies]\nserde = \"1\"",
        "[build-dependencies]\ncc = \"1\"",
        "[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"",
        "[dependencies.serde]\nversion = \"1\"",
        "[workspace.dependencies]\ntlskit = { path = \"..\" }",
        "dependencies.serde = \"1\"",
        "[ \"dependencies\" ]\nserde = \"1\"",
    ] {
        assert!(
            !member_dependency_offenders(bad, &members).is_empty(),
            "missed: {bad}"
        );
    }
}

/// The manifest lines that open or extend a dependency table.
fn dependency_lines(manifest: &str) -> Vec<String> {
    const KINDS: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];
    // Any path segment equal to a kind (after trimming quotes) names a dependency table.
    let names_dependency = |path: &str| {
        path.split('.')
            .map(|s| s.trim().trim_matches(|c| c == '"' || c == '\''))
            .any(|s| KINDS.contains(&s))
    };
    let mut found = Vec::new();
    for raw in manifest.lines() {
        let line = raw.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some(header) = line.strip_prefix('[') {
            let header = header.trim_start_matches('[');
            let end = header.find(']').unwrap_or(header.len());
            if names_dependency(&header[..end]) {
                found.push(line.to_string());
            }
        } else if let Some((key, _)) = line.split_once('=') {
            // A dotted key at the top level, such as `dependencies.foo = "1"` or `dependencies = { }`.
            if names_dependency(key) {
                found.push(line.to_string());
            }
        }
    }
    found
}

#[test]
fn dependency_scan_sees_every_spelling() {
    let none =
        "[package]\nname = \"x\"\n# [dependencies]\n[lints.rust]\nunsafe_code = \"forbid\"\n";
    assert_eq!(dependency_lines(none).len(), 0);
    for bad in [
        "[dependencies]",
        "[dev-dependencies]\nfoo = \"1\"",
        "[build-dependencies]",
        "[target.'cfg(unix)'.dependencies]",
        "[dependencies.foo]",
        "[workspace.dependencies]",
        "dependencies.foo = \"1\"",
        "dev-dependencies = { foo = \"1\" }",
        "[ \"dependencies\" ]",
    ] {
        assert!(!dependency_lines(bad).is_empty(), "missed: {bad}");
    }
}

/// The non-core members reach the sibling repositories at `../../<name>` from their own directory, that is, in a
/// directory beside this repository's. `actions/checkout` refuses a `path` outside `$GITHUB_WORKSPACE`, so CI checks
/// this repository out into `tlskit/` and every sibling into a directory of its own beside it, and cargo runs in
/// `tlskit/`. Every job of every workflow that runs cargo needs all four checkouts (cargo loads every member's path
/// dependencies even for `-p tlskit`); the siblings are public repositories, so their checkouts need no token and no secret
/// (docs/notes/workspace.md). A job that runs no cargo (the change selector, the `ci-ok` aggregator, the Wycheproof
/// drift check) needs none; a workflow with a cargo job must also set the `tlskit` working-directory default.
#[test]
fn every_workflow_that_runs_cargo_checks_out_the_siblings_beside_the_repository() {
    for (name, declared) in SIBLINGS {
        assert!(
            declared.starts_with("../../"),
            "{name}: a sibling is a directory beside this repository"
        );
        assert!(
            CI_CHECKOUTS.contains(&name),
            "{name}: a declared sibling must be checked out by CI"
        );
    }
    assert!(
        !SIBLINGS.iter().any(|(n, _)| *n == "berkit"),
        "berkit is reached through pemkit and x509kit, never named by a member"
    );
    let dir = root().join(".github/workflows");
    let mut cargo_jobs = 0;
    for entry in std::fs::read_dir(&dir).unwrap().filter_map(Result::ok) {
        let file = entry.file_name().to_string_lossy().into_owned();
        if entry.path().extension().is_none_or(|e| e != "yml") {
            continue;
        }
        let text = std::fs::read_to_string(entry.path())
            .unwrap()
            .replace("\r\n", "\n");
        let (head, jobs) = text
            .split_once("\njobs:\n")
            .unwrap_or_else(|| panic!("{file}: no jobs"));
        // Split the jobs at their two-space-indented keys.
        let mut parts: Vec<(String, String)> = Vec::new();
        for line in jobs.lines() {
            if line.starts_with("  ")
                && !line.starts_with("   ")
                && line.trim_end().ends_with(':')
                && !line.trim_start().starts_with('#')
            {
                parts.push((line.trim().to_owned(), String::new()));
            } else if let Some((_, body)) = parts.last_mut() {
                body.push_str(line);
                body.push('\n');
            }
        }
        let mut file_has_cargo = false;
        for (job, body) in &parts {
            let runs_cargo = body
                .lines()
                .filter(|l| !l.trim_start().starts_with('#'))
                .map(|l| l.trim_start().trim_start_matches("- ").trim_start())
                .any(|l| l.starts_with("cargo ") || l.starts_with("run: cargo "));
            let checkouts = body.matches("uses: actions/checkout@").count();
            if !runs_cargo {
                continue;
            }
            file_has_cargo = true;
            cargo_jobs += 1;
            assert_eq!(
                checkouts,
                1 + CI_CHECKOUTS.len(),
                "{file} {job}: this repository and each sibling"
            );
            assert!(
                body.contains("          path: tlskit\n"),
                "{file} {job}: this repository goes to tlskit/"
            );
            for sibling in CI_CHECKOUTS {
                let checkout = format!(
                    "          repository: b1tninja-labs/{sibling}\n          path: {sibling}\n"
                );
                assert!(
                    body.contains(&checkout),
                    "{file} {job}: no checkout of {sibling} (public repository, no token)"
                );
            }
        }
        if file_has_cargo {
            assert!(
                format!(
                    "{head}
"
                )
                .contains("defaults:\n  run:\n    working-directory: tlskit\n"),
                "{file}: cargo runs in the directory the repository is checked out into"
            );
        }
    }
    assert!(
        cargo_jobs >= 8,
        "{cargo_jobs} cargo jobs found: is the parser reading the workflows?"
    );
}
