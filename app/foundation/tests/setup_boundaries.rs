//! The promises of the Slice 9a modules (work #311), as tests that fail the build: the only processes
//! started are fixed argument vectors, doctor writes nothing, nothing resolves a name or binds a
//! wildcard address, nothing strips a quarantine attribute or drives a service manager, and the
//! foundation gains no app-to-app edge and no crate.

use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// A module's source without comment lines and without its test module.
fn code(name: &str) -> String {
    let text = std::fs::read_to_string(root().join("src").join(name)).unwrap();
    let body = text.split("#[cfg(test)]").next().unwrap();
    body.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

const MODULES: [&str; 5] = [
    "home.rs",
    "units.rs",
    "models.rs",
    "doctor.rs",
    "onboard.rs",
];

#[test]
fn only_fixed_argument_vectors_are_ever_started() {
    let allowed: &[(&str, &[&str])] = &[
        ("home.rs", &["Command::new(\"/usr/bin/id\")"]),
        (
            "doctor.rs",
            &[
                "Command::new(&binary)",
                "Command::new(\"/sbin/mount\")",
                "Command::new(\"/usr/bin/xattr\")",
            ],
        ),
    ];
    for m in MODULES {
        let c = code(m);
        let found: Vec<String> = c
            .match_indices("Command::new(")
            .map(|(i, _)| c[i..].split(')').next().unwrap().to_owned() + ")")
            .collect();
        let ok: &[&str] = allowed
            .iter()
            .find(|(n, _)| *n == m)
            .map_or(&[], |(_, v)| v);
        for f in &found {
            assert!(ok.contains(&f.as_str()), "{m} starts `{f}`");
        }
        // units.rs holds the shells as a deny list (data); the modules that start processes name none.
        if !found.is_empty() {
            for banned in [
                "sh -c",
                "\"sh\"",
                "/bin/sh",
                "bash",
                concat!(".en", "v(\""),
                "envs(",
            ] {
                assert!(!c.contains(banned), "{m} contains `{banned}`");
            }
        }
    }
    // Every process gets an empty environment.
    let doctor = code("doctor.rs");
    assert_eq!(
        doctor.matches("Command::new(").count(),
        doctor.matches(".env_clear()").count()
    );
    // The Desk check's argv is the fixed one, with no shell between.
    assert!(doctor.contains(".args([\"--check-config\", conf.as_str(), \"--json\"])"));
    // The quarantine argv reads and never writes or removes.
    assert!(doctor.contains(".arg(\"-p\")"));
    for banned in [
        "removexattr",
        "setxattr",
        "remove_xattr",
        "\"-d\"",
        "\"-c\"",
        "\"-cr\"",
        "spctl",
    ] {
        assert!(!doctor.contains(banned), "doctor contains `{banned}`");
    }
}

#[test]
fn doctor_has_no_write_path_and_nothing_resolves_a_name_or_binds() {
    let doctor = code("doctor.rs");
    for banned in [
        "fs::write",
        "File::create",
        "OpenOptions",
        "create_dir",
        "set_permissions",
        "remove_file",
        "remove_dir",
        "fs::rename",
        "hard_link",
        "write_new_atomic",
        "write_replace_atomic",
        "rusqlite::Connection::open(",
    ] {
        assert!(!doctor.contains(banned), "doctor.rs uses `{banned}`");
    }
    assert!(doctor.contains("SQLITE_OPEN_READ_ONLY") && doctor.contains("immutable=1"));
    for m in MODULES {
        let c = code(m);
        for banned in [
            "to_socket_addrs",
            "ToSocketAddrs",
            "getaddrinfo",
            "lookup_host",
            "0.0.0.0",
            "TcpListener",
            "UdpSocket",
            "launchctl",
            "systemctl",
            "unsafe {",
            "unsafe fn",
            "Authorization",
        ] {
            assert!(!c.contains(banned), "{m} contains `{banned}`");
        }
    }
    // The only outbound connect is the loopback literal, in the discovery client.
    for m in MODULES {
        let c = code(m);
        let n = c.matches("TcpStream::connect").count();
        if m == "models.rs" {
            assert_eq!(n, 1, "models.rs connects once");
            assert!(c.contains("SocketAddr::from(([127, 0, 0, 1], port))"));
        } else {
            assert_eq!(n, 0, "{m} opens a connection");
        }
    }
    // The verbs never open Core.
    for m in MODULES {
        assert!(!code(m).contains("Core::open"), "{m} opens Core");
    }
}

#[test]
fn doctor_compares_with_the_linked_schema_version_never_a_literal() {
    let doctor = code("doctor.rs");
    assert!(doctor.contains("endora_foundation::infrastructure::SCHEMA_VERSION"));
    for literal in ["expected: 12", "expected = 12", "FOUNDATION_SCHEMA"] {
        assert!(!doctor.contains(literal), "doctor.rs holds `{literal}`");
    }
}

#[test]
fn no_app_to_app_edge_and_no_new_crate() {
    let toml = std::fs::read_to_string(root().join("Cargo.toml")).unwrap();
    let section = |name: &str| -> Vec<String> {
        toml.split(&format!("[{name}]"))
            .nth(1)
            .unwrap_or("")
            .split("\n[")
            .next()
            .unwrap()
            .lines()
            .filter_map(|l| l.split('=').next())
            .map(|n| n.trim().to_owned())
            .filter(|n| !n.is_empty() && !n.starts_with('#'))
            .collect()
    };
    let deps = section("dependencies");
    assert!(
        !deps.iter().any(|d| d == "endora-desk"),
        "endora-desk is a normal dependency: an app-to-app edge"
    );
    assert!(
        section("dev-dependencies")
            .iter()
            .any(|d| d == "endora-desk")
    );
    // Every dependency is already in the lock entry of this package.
    let lock = std::fs::read_to_string(root().join("../../Cargo.lock")).unwrap();
    let block = lock
        .split("[[package]]")
        .find(|b| b.contains("name = \"endora-foundation-cli\""))
        .unwrap();
    for d in &deps {
        assert!(
            block.contains(&format!("\"{d}\"")),
            "`{d}` is not in the lock entry of endora-foundation-cli"
        );
    }
    // The Desk binary is reached only as a file in bin/, never as a crate path.
    for m in MODULES {
        assert!(!code(m).contains("endora_desk"), "{m} names the Desk crate");
    }
}
