//! The crate's promises, as tests that fail the build: no process, no Docker, no write path into
//! Core, no new third-party crate, nothing household-specific, no em dash.
//!
//! Owner requests (work #267) amend these promises deliberately and narrowly: each ban keeps its
//! meaning everywhere except in the one named owner module that needs it, and new bans are added
//! (`hard_link` outside the inbox writer, model code in the owner modules, the random device outside
//! its one reader, `std::process` imports).

use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Source without its comment lines (the docs say what the crate must not do, in words).
fn code(p: &Path) -> String {
    std::fs::read_to_string(p)
        .unwrap()
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn src() -> Vec<(String, String)> {
    let mut v = Vec::new();
    let mut paths = Vec::new();
    rs_files(&root().join("src"), &mut paths);
    for p in paths {
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        v.push((name, code(&p)));
    }
    v
}

/// True when a line of `text` names `needle`, except the one line the binary may carry: `main.rs`
/// importing `std::process::ExitCode` (exactly, nothing else from the module, on that line only).
fn lines_naming(name: &str, text: &str, needle: &str) -> bool {
    text.lines().any(|l| {
        let exempt = name == "main.rs" && l.trim() == "use std::process::ExitCode;";
        l.contains(needle) && !exempt
    })
}

#[test]
fn the_process_exemption_is_one_exact_line_in_main_and_nothing_else() {
    let exit_code = "use std::process::ExitCode;";
    assert!(!lines_naming("main.rs", exit_code, "std::process"));
    assert!(!lines_naming(
        "main.rs",
        &format!("a\n    {exit_code}\nb"),
        "use std::process"
    ));
    // the same line elsewhere, or any other `std::process` text in main.rs, is still a hit
    assert!(lines_naming("desk.rs", exit_code, "std::process"));
    assert!(lines_naming(
        "main.rs",
        &format!("{exit_code}\nuse std::process::exit;"),
        "std::process"
    ));
    assert!(lines_naming(
        "main.rs",
        &format!("{exit_code}\nstd::process::Command::new(\"x\");"),
        "std::process"
    ));
    assert!(lines_naming(
        "main.rs",
        "use std::process::{self, ExitCode};",
        "use std::process"
    ));
}

#[test]
fn no_process_is_ever_started_and_docker_is_never_named_in_code() {
    for (name, text) in src() {
        for banned in [
            "Command::new",
            "std::process::Command",
            "use std::process",
            "docker",
            "Docker",
            "/var/run",
            "unsafe {",
            "unsafe fn",
            "libc",
            "owner.token",
            "foundation.db",
            "token-file",
        ] {
            let hit = if banned == "use std::process" {
                lines_naming(&name, &text, banned)
            } else {
                text.contains(banned)
            };
            assert!(!hit, "{name} contains `{banned}`");
        }
    }
}

#[test]
fn only_the_named_modules_touch_files_sockets_and_the_database() {
    for (name, text) in src() {
        let writes = [
            "fs::write",
            "File::create",
            "remove_file",
            "fs::rename",
            "create_dir",
            "set_permissions",
            "fs::copy",
            "OpenOptions",
            "hard_link",
        ];
        for w in writes {
            // `desk.db` opens its own file; the owner inbox writer (work #267) is the one module
            // that may create a stage, force its mode, link it no-overwrite and remove the stage.
            // Nothing may write, create, rename, copy or make a directory anywhere.
            let allowed = (name == "store.rs" && w == "OpenOptions")
                || (name == "spool_inbox.rs"
                    && matches!(
                        w,
                        "OpenOptions" | "remove_file" | "set_permissions" | "hard_link"
                    ));
            assert!(allowed || !text.contains(w), "{name} uses `{w}`");
        }
        // Outbound sockets: only the model client. Listening: only the server and main.
        assert!(
            name == "model_http.rs" || !text.contains("TcpStream::connect"),
            "{name} opens an outbound connection"
        );
        assert!(
            name == "main.rs" || !text.contains("TcpListener::bind"),
            "{name} binds a listener"
        );
        assert!(
            ["store.rs", "desk.rs"].contains(&name.as_str()) || !text.contains("rusqlite"),
            "{name} reaches the database"
        );
    }
}

#[test]
fn the_method_gate_comes_before_any_route_and_only_get_and_head_pass() {
    let http = std::fs::read_to_string(root().join("src/http.rs")).unwrap();
    let gate = http
        .find("req.method != \"GET\" && req.method != \"HEAD\"")
        .expect("the gate");
    let route_call = http
        .rfind("route(desk, &req.target)")
        .expect("the route call");
    assert!(gate < route_call);
    // No other method word is handled anywhere, except `POST` in the owner gate's route table
    // (work #267: `owner_policy.rs` says which owner route takes which method) and in the trust seam's
    // own route table (work #343: `trust_http.rs`). `http.rs` keeps the
    // single method gate and never names it.
    for (name, text) in src() {
        for m in ["\"POST\"", "\"PUT\"", "\"DELETE\"", "\"PATCH\""] {
            let allowed =
                m == "\"POST\"" && ["owner_policy.rs", "trust_http.rs"].contains(&name.as_str());
            assert!(allowed || !text.contains(m), "{name} mentions {m}");
        }
    }
    // The owner dispatch sits between the login check and the method gate, only with the flag on.
    let dispatch = http
        .find("owner_http::before_body")
        .expect("the owner dispatch");
    let legacy = http
        .find("OwnerStep::NotOwner => respond(desk")
        .expect("the legacy path");
    assert!(dispatch < legacy);
}

#[test]
fn the_advisor_cannot_reach_a_write_path_and_nothing_reads_it_back_into_an_action() {
    let advisor = std::fs::read_to_string(root().join("src/advisor.rs")).unwrap();
    // It imports Core's pure checks and application::advise, never a store, a core or an owner.
    for banned in [
        "application::Core",
        "OwnerProof",
        "authenticate",
        "foundation::infrastructure",
        "accept(",
        "stop(",
    ] {
        // The loop detector (work #246) is held to the same line: no owner proof, no write path.
        for module in ["src/advisor.rs", "src/loops.rs"] {
            assert!(
                !code(&root().join(module)).contains(banned),
                "{module} uses `{banned}`"
            );
        }
    }
    assert!(advisor.contains("application::{Advice, advise}"));
    assert!(advisor.contains("domain::diagnosis"));
}

#[test]
fn no_third_party_crate_is_added() {
    let toml = std::fs::read_to_string(root().join("Cargo.toml")).unwrap();
    let deps: Vec<&str> = toml
        .split("[dependencies]")
        .nth(1)
        .unwrap()
        .split("\n[")
        .next()
        .unwrap()
        .lines()
        .filter_map(|l| l.split('=').next())
        .map(str::trim)
        .filter(|n| !n.is_empty() && !n.starts_with('#'))
        .collect();
    let allowed = [
        "endora-foundation",
        "endora-kernel",
        "serde_json",
        "rusqlite",
        "sha2",
    ];
    for d in &deps {
        assert!(allowed.contains(d), "new dependency `{d}`");
    }
    // The workspace lock lists the same and nothing else for this crate.
    let lock = std::fs::read_to_string(root().join("../../Cargo.lock")).unwrap();
    let block = lock
        .split("[[package]]")
        .find(|b| b.contains("name = \"endora-desk\""))
        .expect("endora-desk is in the lock file");
    for line in block.lines().filter(|l| l.trim_start().starts_with('"')) {
        let n = line.trim().trim_matches(|c| c == '"' || c == ',');
        let n = n.split(' ').next().unwrap();
        assert!(allowed.contains(&n), "lock lists `{n}` for the Desk");
    }
}

#[test]
fn nothing_household_specific_nothing_personal_and_no_em_dash() {
    let mut paths = Vec::new();
    rs_files(&root().join("src"), &mut paths);
    rs_files(&root().join("tests"), &mut paths);
    paths.push(root().join("Cargo.toml"));
    for p in paths {
        let text = std::fs::read_to_string(&p).unwrap();
        let name = p.display().to_string();
        assert!(!text.contains('\u{2014}'), "{name}: an em dash");
        if name.contains("boundaries.rs") {
            continue;
        }
        // Built at run time so no private pattern sits contiguous in this source.
        let denied = [
            ["ss_", "listen"].concat(),
            ["free", "-", "space"].concat(),
            ["nas", "-", "deploy"].concat(),
            [".ts", ".net"].concat(),
            ["tailnet", "-", "name"].concat(),
            ["/", "home", "/"].concat(),
            ["@", "gmail"].concat(),
            ["Rustic", "Potato"].concat(),
        ];
        for h in &denied {
            assert!(!text.contains(h.as_str()), "{name}: `{h}`");
        }
    }
}

/// Nothing in the public source (comments included) names an internal lab artifact: provenance
/// is described in plain prose, not by a path nobody outside can open.
#[test]
fn no_source_names_an_internal_lab_artifact() {
    let mut paths = Vec::new();
    rs_files(&root().join("src"), &mut paths);
    rs_files(&root().join("tests"), &mut paths);
    for p in paths {
        let text = std::fs::read_to_string(&p).unwrap();
        // This test's own list of banned words is the one place they may appear.
        if p.file_name().is_some_and(|n| n == "boundaries.rs") {
            continue;
        }
        let banned_words = [
            ["incident", "-", "eval"].concat(),
            ["prompt", "_", "head"].concat(),
            ["research", "-", "climb"].concat(),
            [".local", "/"].concat(),
        ];
        for banned in &banned_words {
            assert!(
                !text.contains(banned.as_str()),
                "{} names an internal artifact: `{banned}`",
                p.display()
            );
        }
    }
}

/// Bounded-task cards (work #235): the module that reads a receipt block is pure. No source names a
/// form; the single owner page module (work #267) may name a button, an input and `fetch(`, for its
/// one fixed script under its CSP digest, and nothing else may.
#[test]
fn the_task_card_module_is_pure_and_no_page_can_send_anything() {
    let files = src();
    let get = |n: &str| {
        files
            .iter()
            .find(|(name, _)| name.ends_with(n))
            .unwrap_or_else(|| panic!("no source file {n}"))
            .1
            .clone()
    };
    let module = get("task_receipt.rs");
    for banned in [
        "std::fs",
        "std::net",
        "std::env",
        "std::io",
        "rusqlite",
        "ureq",
        "Command",
        "File::",
        "TcpStream",
        "write!(std",
    ] {
        assert!(
            !module.contains(banned),
            "task_receipt.rs must stay pure: it contains `{banned}`"
        );
    }
    for (name, text) in &files {
        for banned in ["<form", "<button", "<input", "method=\"post\"", "fetch("] {
            let allowed =
                name == "owner_page.rs" && matches!(banned, "<button" | "<input" | "fetch(");
            assert!(
                allowed || !text.contains(banned),
                "{name} contains `{banned}`"
            );
        }
    }
}

/// Owner requests (work #267): the owner modules never reach a model and the advisor never reaches
/// them; only the entropy module opens the random device; no module imports `std::process` (the
/// binary's `ExitCode` is the one use of it).
#[test]
fn owner_modules_reach_no_model_and_only_named_modules_reach_the_random_device() {
    for (name, text) in src() {
        if name.starts_with("owner_") {
            for banned in ["AdvisoryModel", "advisor", "model_http"] {
                assert!(!text.contains(banned), "{name} names `{banned}`");
            }
        }
        if name == "advisor.rs" {
            assert!(!text.contains("owner_"), "advisor.rs names an owner module");
        }
        assert!(
            name == "entropy_urandom.rs" || !text.contains("/dev/urandom"),
            "{name} opens the random device"
        );
        assert!(
            !lines_naming(&name, &text, "std::process"),
            "{name} names std::process"
        );
    }
}

/// Repeat-failure detection (work #246): a pure function of a parsed snapshot. It opens nothing
/// (a stricter line than "no writes": not even a read), reads no clock and starts no thread, and
/// it imports only the snapshot types and the failure signature.
#[test]
fn the_loops_module_is_pure_and_imports_only_the_view_and_the_signature() {
    let raw = std::fs::read_to_string(root().join("src/loops.rs")).unwrap();
    let module = code(&root().join("src/loops.rs"));
    for banned in [
        "std::fs",
        "fs::",
        "File::",
        "OpenOptions",
        "read_to_string",
        "std::net",
        "TcpStream",
        "TcpListener",
        "rusqlite",
        "std::process",
        "Command",
        "std::env",
        "std::io",
        "std::time",
        "SystemTime",
        "Instant",
        "std::thread",
    ] {
        assert!(
            !module.contains(banned),
            "loops.rs must stay pure: it contains `{banned}`"
        );
    }
    let imports: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("use crate::"))
        .collect();
    assert_eq!(
        imports,
        vec![
            "use crate::episode::signature;",
            "use crate::view::Snapshot;"
        ],
        "loops.rs may import only the snapshot and the signature"
    );
}

/// Nothing that stores, asks a model, reads Core's file or configures the Desk knows of loops, and
/// the loop detector knows nothing of them: no advisory, no owner proof, no accept call.
#[test]
fn advisor_and_action_code_never_names_loops_and_loops_never_names_them() {
    for module in [
        "advisor.rs",
        "store.rs",
        "ports.rs",
        "model_http.rs",
        "reader_file.rs",
        "config.rs",
    ] {
        let text = std::fs::read_to_string(root().join("src").join(module)).unwrap();
        assert!(
            !text.to_lowercase().contains("loops"),
            "{module} mentions loops"
        );
    }
    // Comments included: the module does not even talk about them.
    let loops = std::fs::read_to_string(root().join("src/loops.rs")).unwrap();
    for banned in ["advisor", "Advice", "store", "OwnerProof", "accept("] {
        assert!(!loops.contains(banned), "loops.rs mentions `{banned}`");
    }
}

/// Responsibilities (ADR 0158): a pure view of one snapshot key. It imports nothing from the crate,
/// opens nothing, reads no clock and starts no thread.
#[test]
fn the_responsibilities_module_is_pure_and_imports_nothing_from_the_crate() {
    let raw = std::fs::read_to_string(root().join("src/responsibilities.rs")).unwrap();
    // `owner_node` (a snapshot key) and the closure reasons `owner_healthy_no_intent` and
    // `owner_unobserved` are closed words of ADR 0158, not an owner module or proof.
    let mut module = code(&root().join("src/responsibilities.rs"));
    for closed_word in ["owner_node", "owner_healthy_no_intent", "owner_unobserved"] {
        module = module.replace(closed_word, "");
    }
    for banned in [
        "std::fs",
        "fs::",
        "File::",
        "OpenOptions",
        "read_to_string",
        "std::net",
        "TcpStream",
        "TcpListener",
        "rusqlite",
        "std::process",
        "Command",
        "std::env",
        "std::io",
        "std::time",
        "SystemTime",
        "Instant",
        "std::thread",
        "use crate::",
        "crate::",
        "endora_foundation",
        "OwnerProof",
        "accept(",
        "\"POST\"",
        "owner_",
        "advisor",
        "model",
    ] {
        assert!(
            !module.contains(banned),
            "responsibilities.rs must stay pure: it contains `{banned}`"
        );
    }
    let imports: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("use "))
        .collect();
    assert!(!imports.is_empty());
    for line in imports {
        assert!(
            line.starts_with("use serde_json::") || line.starts_with("use std::"),
            "responsibilities.rs may import only serde_json and std: `{line}`"
        );
    }
}

/// Nothing that stores, asks a model, reads Core's file, configures the Desk or takes an owner
/// request knows of responsibilities.
#[test]
fn action_code_never_names_responsibilities() {
    let mut modules: Vec<String> = [
        "advisor.rs",
        "store.rs",
        "ports.rs",
        "model_http.rs",
        "reader_file.rs",
        "config.rs",
    ]
    .iter()
    .map(|m| (*m).to_owned())
    .collect();
    for e in std::fs::read_dir(root().join("src")).unwrap() {
        let name = e.unwrap().file_name().to_string_lossy().into_owned();
        if name.starts_with("owner_") && name.ends_with(".rs") {
            modules.push(name);
        }
    }
    assert!(modules.len() > 6, "the owner modules are found");
    for module in modules {
        let text = std::fs::read_to_string(root().join("src").join(&module)).unwrap();
        assert!(
            !text.to_lowercase().contains("responsibilit"),
            "{module} mentions responsibilities"
        );
    }
}
