//! `endora-foundation onboard` (work #311, Slice 9a), and the entry point of the four setup verbs
//! (`onboard`, `doctor`, `models discover`, `models add`). They are answered in `run()` right after
//! `--help` and before anything else: they take `--home`, never `--db`, `--config`, `--token-file`
//! or their variables, and never open Core, so none of them can create `foundation.db` or its
//! `.holders` directory.
//!
//! `onboard` makes the layout (directories 0700), writes `core/foundation.conf` and
//! `desk/desk.conf` (0600) and two DISABLED service units, and nothing else: it makes no token,
//! writes no `model` line, contacts nothing and starts nothing. It never overwrites (`IO_EXISTS`),
//! never chmods a directory it did not create, and checks every target before the first write.

use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use crate::Fail;
use crate::doctor;
use crate::home::{self, Codes, LAYOUT_ALL, Platform, path_findings, symlink_findings};
use crate::models::{self, AddError, AddRequest, Limits};
use crate::units;

/// True when the first word is one of the setup verbs.
pub fn is_setup_verb(words: &[String]) -> bool {
    matches!(
        words.first().map(String::as_str),
        Some("onboard" | "doctor" | "models")
    )
}

/// Why `onboard` stopped.
pub enum OnboardError {
    /// A rule refused the home (exit 1).
    Refused(Codes),
    /// A file was not written (exit 2): `IO_EXISTS` or `IO_NOT_PUBLISHED`.
    Io(&'static str),
}

/// Makes the layout and writes the files; the entries created, relative to the home.
///
/// # Errors
/// See [`OnboardError`]. Every rule is checked, and every target found free, before anything is
/// created.
pub fn onboard(home: &str, platform: Platform, uid: u32) -> Result<Vec<String>, OnboardError> {
    let refuse = |c: Codes| Err(OnboardError::Refused(c));
    let f = path_findings(home);
    if !f.is_empty() {
        return refuse(f);
    }
    let f = symlink_findings(home);
    if !f.is_empty() {
        return refuse(f);
    }
    let parent_ok = Path::new(home)
        .parent()
        .and_then(|p| fs::symlink_metadata(p).ok())
        .is_some_and(|m| m.is_dir());
    if !parent_ok {
        return refuse(Codes::from(["PARENT_MISSING"]));
    }
    let f = home::root_codes(home, uid);
    if !f.is_empty() {
        return refuse(f);
    }
    let mut layout = Codes::new();
    for name in LAYOUT_ALL {
        if let Some(c) = home::dir_codes(Path::new(&format!("{home}/{name}")), uid) {
            layout.extend(c);
        }
    }
    if !layout.is_empty() {
        return refuse(layout);
    }
    let names = match platform {
        Platform::Macos => units::LAUNCHD_NAMES,
        Platform::Linux => units::SYSTEMD_NAMES,
    };
    let mut files = vec![
        (
            "core/foundation.conf".to_owned(),
            home::foundation_conf(home),
        ),
        ("desk/desk.conf".to_owned(), home::desk_conf(home)),
    ];
    // The generated Desk file must be one the Desk's grammar accepts.
    if home::read_desk_view(&files[1].1).is_err() {
        return refuse(Codes::from(["CONF_GENERATED_INVALID"]));
    }
    for name in names {
        let text = units::render(name, home).ok_or(OnboardError::Io("IO_NOT_PUBLISHED"))?;
        let bad = units::validate_file(name, &text, Some(home));
        if !bad.is_empty() {
            return refuse(bad);
        }
        files.push((format!("service/{name}"), text));
    }
    if platform == Platform::Linux {
        let bad = units::separation_findings(&files[2].1, &files[3].1);
        if !bad.is_empty() {
            return refuse(bad);
        }
    }
    if files
        .iter()
        .any(|(rel, _)| fs::symlink_metadata(format!("{home}/{rel}")).is_ok())
    {
        return Err(OnboardError::Io("IO_EXISTS"));
    }
    let mut created = Vec::new();
    let dirs = std::iter::once(String::new()).chain(LAYOUT_ALL.iter().map(|n| format!("/{n}")));
    for suffix in dirs {
        let path = format!("{home}{suffix}");
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => {
                // The umask is not trusted: a directory made here is made 0700 explicitly.
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                    .map_err(|_| OnboardError::Io("IO_NOT_PUBLISHED"))?;
                if !suffix.is_empty() {
                    created.push(format!("{}/", &suffix[1..]));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let real_dir = fs::symlink_metadata(&path)
                    .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink());
                if !real_dir {
                    return refuse(Codes::from(["DIR_SYMLINK"]));
                }
            }
            Err(_) => return Err(OnboardError::Io("IO_NOT_PUBLISHED")),
        }
    }
    for (rel, text) in &files {
        home::write_new_atomic(Path::new(&format!("{home}/{rel}")), text.as_bytes())
            .map_err(OnboardError::Io)?;
        created.push(rel.clone());
    }
    created.sort();
    Ok(created)
}

/// What `onboard` prints: the entries made (relative), and the next steps. No absolute path, no
/// token.
pub fn onboard_text(platform: Platform, created: &[String]) -> String {
    let mut out = vec![
        format!("onboard: ok (platform {})", platform.name()),
        "created (relative to $ENDORA_HOME):".to_owned(),
    ];
    out.extend(created.iter().map(|c| format!("  {c}")));
    out.extend(
        [
            "nothing is started. No model line was written and no model server was contacted.",
            "next steps, run by you, in this order:",
            "  1. put the verified release binaries in $ENDORA_HOME/bin (check the release checksum first).",
            "  2. endora-foundation --db $ENDORA_HOME/core/foundation.db init --token-out $ENDORA_HOME/core/owner.token",
            "     The owner token cannot be replaced: copy it off this machine with your backups. It is never printed here.",
            "  3. endora-foundation doctor, and read its summary.",
            "  4. optional: endora-foundation models discover (read only, loopback only), then approve one with models add --yes.",
            "  5. the services were rendered DISABLED under $ENDORA_HOME/service. Enabling them is your decision.",
        ]
        .map(str::to_owned),
    );
    out.join("\n") + "\n"
}

/// The words after the verb, already checked against the command table.
#[derive(Default)]
struct SetupArgs {
    root: Option<String>,
    json: bool,
    check_models: bool,
    strict: bool,
    targets: Vec<String>,
    model_id: Option<String>,
    label: Option<String>,
    options: Vec<String>,
    yes: bool,
}

fn parse_setup_args(words: &[String], skip: usize) -> SetupArgs {
    let mut a = SetupArgs::default();
    let mut it = words.iter().skip(skip);
    while let Some(w) = it.next() {
        let mut value = || it.next().cloned().unwrap_or_default();
        match w.as_str() {
            "--home" => a.root = Some(value()),
            "--target" => a.targets.push(value()),
            "--model-id" => a.model_id = Some(value()),
            "--label" => a.label = Some(value()),
            "--option" => a.options.push(value()),
            "--json" => a.json = true,
            "--check-models" => a.check_models = true,
            "--strict" => a.strict = true,
            "--yes" => a.yes = true,
            _ => {}
        }
    }
    a
}

fn codes_text(c: &Codes) -> String {
    c.iter().copied().collect::<Vec<_>>().join(",")
}

/// The home from `--home`, else `ENDORA_HOME`, else the platform default.
fn home_of(a: &SetupArgs, platform: Platform) -> Result<String, Codes> {
    match &a.root {
        Some(h) => Ok(h.clone()),
        None => home::resolve_home(&|k| std::env::var_os(k), platform),
    }
}

/// Runs one setup verb: what to print on stdout, and how it ended. `--db`, `--config`,
/// `--token-file` and `--token-out` are refused here (these verbs have their own `--home`).
pub fn run_setup(words: &[String], global_options: bool) -> (String, Result<(), Fail>) {
    if global_options {
        return (
            String::new(),
            Err(Fail::Error(
                "onboard, doctor and models take --home, never --db, --config, --token-file or --token-out (see --help)".into(),
            )),
        );
    }
    let platform = Platform::detect();
    let Some(uid) = home::effective_uid() else {
        return (
            String::new(),
            Err(Fail::Error("cannot tell the effective user id".into())),
        );
    };
    let two_words = words.first().map(String::as_str) == Some("models");
    let a = parse_setup_args(words, if two_words { 2 } else { 1 });
    let verb = if two_words {
        format!("models {}", words.get(1).map_or("", String::as_str))
    } else {
        words[0].clone()
    };
    let refused = |c: &Codes| Err(Fail::Error(format!("refused: {}", codes_text(c))));
    match verb.as_str() {
        "onboard" => {
            let home = match home_of(&a, platform) {
                Ok(h) => h,
                Err(c) => return (String::new(), refused(&c)),
            };
            match onboard(&home, platform, uid) {
                Ok(created) => (onboard_text(platform, &created), Ok(())),
                Err(OnboardError::Refused(c)) => (String::new(), refused(&c)),
                Err(OnboardError::Io(code)) => {
                    (String::new(), Err(Fail::Refused(format!("error: {code}"))))
                }
            }
        }
        "doctor" => {
            let report = match home_of(&a, platform) {
                Ok(h) => doctor::run(
                    &h,
                    &doctor::Options {
                        check_models: a.check_models,
                        platform,
                        uid,
                        desk_timeout: Duration::from_secs(5),
                        limits: Limits::default(),
                    },
                ),
                Err(c) => doctor::refused_home(c),
            };
            let out = if a.json { report.json() } else { report.text() };
            let result = match report.status() {
                doctor::Status::Fail => {
                    Err(Fail::Error("doctor: at least one check failed".into()))
                }
                doctor::Status::Warn if a.strict => Err(Fail::Error(
                    "doctor: a check warned and --strict is set".into(),
                )),
                _ => Ok(()),
            };
            (out, result)
        }
        "models discover" => {
            let targets: Vec<(String, String)> = if a.targets.is_empty() {
                models::DEFAULT_PROBES
                    .iter()
                    .map(|(k, t)| ((*k).to_owned(), (*t).to_owned()))
                    .collect()
            } else {
                a.targets.iter().map(|t| models::split_target(t)).collect()
            };
            let results = models::discover(&targets, &Limits::default());
            let out = if a.json {
                models::render_json(&results)
            } else {
                models::render_text(&results)
            };
            let result = if results.iter().any(|r| r.status == "refused") {
                Err(Fail::Error("models discover: a target was refused".into()))
            } else {
                Ok(())
            };
            (out, result)
        }
        "models add" => {
            if !a.yes {
                return (String::new(), refused(&Codes::from(["APPROVAL_REQUIRED"])));
            }
            let home = match home_of(&a, platform) {
                Ok(h) => h,
                Err(c) => return (String::new(), refused(&c)),
            };
            let f = path_findings(&home);
            if !f.is_empty() {
                return (String::new(), refused(&f));
            }
            let target = a.targets.first().cloned().unwrap_or_default();
            let model_id = a.model_id.clone().unwrap_or_default();
            let req = AddRequest {
                root: &home,
                target: &target,
                model_id: &model_id,
                label: a.label.as_deref(),
                options: &a.options,
                yes: a.yes,
            };
            match models::add(&req, uid, &Limits::default()) {
                Ok(line) => (format!("added: {line}\n"), Ok(())),
                Err(AddError::Refused(c)) => (String::new(), refused(&c)),
                Err(AddError::Io(code)) => {
                    (String::new(), Err(Fail::Refused(format!("error: {code}"))))
                }
            }
        }
        _ => (
            String::new(),
            Err(Fail::Error("unknown setup command (see --help)".into())),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_onboard_text_carries_the_init_command_with_its_database_and_no_path() {
        let t = onboard_text(Platform::Linux, &["core/".to_owned()]);
        assert!(t.contains("endora-foundation --db $ENDORA_HOME/core/foundation.db init --token-out $ENDORA_HOME/core/owner.token"));
        assert!(home::output_ok(&t));
    }

    #[test]
    fn setup_words_are_read_after_the_verb() {
        let w: Vec<String> = [
            "models", "add", "--home", "/h", "--target", "t", "--option", "a", "--option", "b",
            "--yes",
        ]
        .map(str::to_owned)
        .to_vec();
        let a = parse_setup_args(&w, 2);
        assert_eq!(a.root.as_deref(), Some("/h"));
        assert_eq!(a.targets, vec!["t".to_owned()]);
        assert_eq!(a.options, vec!["a".to_owned(), "b".to_owned()]);
        assert!(a.yes && !a.json);
    }
}
