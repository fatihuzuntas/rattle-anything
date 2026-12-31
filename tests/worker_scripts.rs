//! Checks on `scripts/worker/`, which run on a rented server and cannot be tested there from CI.

#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const PINNED_REV: &str = "3237c1496bb7566637d2bacf51c67d8c984d4e56";

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &str) -> String {
    fs::read_to_string(repo().join(path)).unwrap()
}

fn worker_files() -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(repo().join("scripts/worker"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    files.sort();
    files
}

/// The `content: |` block that cloud-init writes to `path`, without its indentation.
fn embedded(yaml: &str, path: &str) -> String {
    let start = yaml
        .find(&format!("  - path: {path}\n"))
        .unwrap_or_else(|| panic!("{path} is not written"));
    let rest = &yaml[start..];
    let body = &rest[rest.find("content: |\n").unwrap() + "content: |\n".len()..];
    let mut out = String::new();
    for line in body.split_inclusive('\n') {
        if line == "\n" {
            out.push('\n');
        } else if let Some(text) = line.strip_prefix("      ") {
            out.push_str(text);
        } else {
            break;
        }
    }
    // A block ends at the first line indented less; blank lines before it are not part of it.
    while out.ends_with("\n\n") {
        out.pop();
    }
    out
}

#[test]
fn cloud_init_embeds_the_bootstrap_script_byte_for_byte() {
    let yaml = read("scripts/worker/hetzner-cloud-init.yaml");
    let script = read("scripts/worker/bootstrap-rattle.sh");
    assert!(yaml.starts_with("#cloud-config\n"));
    assert!(
        embedded(&yaml, "/usr/local/bin/bootstrap-rattle.sh") == script,
        "copy scripts/worker/bootstrap-rattle.sh into hetzner-cloud-init.yaml, indented by six spaces"
    );
    assert!(yaml.contains("- [/usr/local/bin/bootstrap-rattle.sh, system]"));
    assert!(yaml.contains("      - <SSH_PUBLIC_KEY>\n"));
    // Hetzner takes at most 32 KiB of user data; this leaves room for a long RSA key.
    assert!(yaml.len() + 1024 <= 32 * 1024, "{} bytes", yaml.len());
}

#[test]
fn every_pin_names_the_same_rattle_revision() {
    let yaml = read("scripts/worker/hetzner-cloud-init.yaml");
    let env = embedded(&yaml, "/etc/rattle-worker.env");
    assert!(env.contains(&format!("RATTLE_REV={PINNED_REV}\n")), "{env}");
    let script = read("scripts/worker/bootstrap-rattle.sh");
    assert!(script.contains(&format!("RATTLE_REV=${{RATTLE_REV:-{PINNED_REV}}}\n")));
    // The root module repeats Rattle's toolchain pin at this revision.
    assert!(read("templates/MODULE.bazel.tmpl").contains(PINNED_REV));
}

#[test]
fn bootstrap_checks_the_cpu_features_doctor_checks() {
    let doctor = read("src/doctor.rs");
    let line = doctor
        .lines()
        .find(|line| line.starts_with("const CPU_FLAGS: &str = "))
        .unwrap();
    let flags = line.split('"').nth(1).unwrap();
    let script = read("scripts/worker/bootstrap-rattle.sh");
    assert!(
        script.contains(&format!("CPU_FLAGS=\"{flags}\"\n")),
        "{flags}"
    );
}

#[test]
fn worker_scripts_parse() {
    for path in worker_files() {
        let name = path.file_name().unwrap().to_str().unwrap();
        if !name.ends_with(".sh") {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        let shells: &[&str] = if text.starts_with("#!/bin/sh\n") {
            &["sh", "bash"]
        } else {
            assert!(text.starts_with("#!/bin/bash\n"), "{name}");
            &["bash"]
        };
        for shell in shells {
            let status = Command::new(shell).arg("-n").arg(&path).status().unwrap();
            assert!(status.success(), "{shell} -n {name}");
        }
    }
}

#[test]
fn worker_files_carry_no_personal_data() {
    for path in worker_files() {
        let text = fs::read_to_string(&path).unwrap();
        let name = Path::new(&path).display();
        for key in [
            "ssh-ed25519 AAAA",
            "ssh-rsa AAAA",
            "ecdsa-sha2-nistp256 AAAA",
        ] {
            assert!(!text.contains(key), "{name} holds a public key");
        }
        for word in text.split(|c: char| c.is_whitespace() || "\"'(),;<>[]{}=".contains(c)) {
            // The base64 body of a public key.
            let key = word.len() >= 60
                && word.starts_with("AAAA")
                && word
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b));
            assert!(!key, "{name} holds a public key");
            let parts: Vec<&str> = word.split('.').collect();
            let address = parts.len() == 4
                && parts
                    .iter()
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
            assert!(!address, "{name} names the address {word}");
            if let Some((user, domain)) = word.split_once('@') {
                assert!(
                    user.is_empty() || !domain.contains('.') || domain.starts_with('$'),
                    "{name} holds the address {word}"
                );
            }
        }
    }
}

/// Runs `snippet` in bash after sourcing `script`, which then only defines its functions.
fn sourced(script: &Path, snippet: &str, envs: &[(&str, &Path)]) -> std::process::Output {
    let mut command = Command::new("bash");
    command
        .arg("-c")
        .arg(format!(". \"$BOOTSTRAP\"\n{snippet}"))
        .env("BOOTSTRAP", script)
        .env("RATTLE_ENV_FILE", "/nonexistent/rattle-worker.env");
    for (key, value) in envs {
        command.env(key, value);
    }
    command.output().unwrap()
}

/// The shell command that docs/worker-setup.md gives for rendering the user data.
fn documented_render_command() -> String {
    let docs = read("docs/worker-setup.md");
    let lines: Vec<&str> = docs
        .lines()
        .filter(|line| line.starts_with("scripts/worker/user-data.sh "))
        .collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
    lines[0].to_owned()
}

fn keygen(path: &Path, comment: &str) -> String {
    let status = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", comment, "-f"])
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success());
    let mut public = path.as_os_str().to_owned();
    public.push(".pub");
    fs::read_to_string(public).unwrap().trim_end().to_owned()
}

#[cfg(unix)]
#[test]
fn the_documented_user_data_command_changes_only_the_key_line() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::os::unix::fs::symlink(repo().join("scripts"), dir.join("scripts")).unwrap();
    let home = dir.join("home");
    fs::create_dir_all(home.join(".ssh")).unwrap();
    // A comment with every character that broke the old sed command, and a YAML quote.
    let key = keygen(
        &home.join(".ssh/id_ed25519"),
        r#"probe & | \ $HOME ` " ' # : end"#,
    );
    let command = documented_render_command();
    let render = || {
        Command::new("sh")
            .arg("-c")
            .arg(&command)
            .current_dir(dir)
            .env("HOME", &home)
            .output()
            .unwrap()
    };
    let output = render();
    assert!(output.status.success(), "{output:?}");

    let original = read("scripts/worker/hetzner-cloud-init.yaml");
    let rendered = fs::read_to_string(dir.join("user-data.yaml")).unwrap();
    let before: Vec<&str> = original.lines().collect();
    let after: Vec<&str> = rendered.lines().collect();
    assert_eq!(before.len(), after.len());
    let changed: Vec<usize> = (0..before.len())
        .filter(|&i| before[i] != after[i])
        .collect();
    assert_eq!(changed.len(), 1, "{changed:?}");
    assert_eq!(before[changed[0]], "      - <SSH_PUBLIC_KEY>");
    let quoted = after[changed[0]]
        .strip_prefix("      - '")
        .and_then(|rest| rest.strip_suffix('\''))
        .unwrap();
    assert_eq!(quoted.replace("''", "'"), key);
    assert!(original.ends_with('\n') && rendered.ends_with('\n'));

    // The script inside is untouched, so its check still sees the key cloud-init installs,
    // and still refuses the placeholder.
    let script = embedded(&rendered, "/usr/local/bin/bootstrap-rattle.sh");
    assert!(script == read("scripts/worker/bootstrap-rattle.sh"));
    let installed = dir.join("bootstrap-rattle.sh");
    fs::write(&installed, script).unwrap();
    let worker = dir.join("worker");
    fs::create_dir_all(worker.join(".ssh")).unwrap();
    for (keys, ok) in [
        (format!("{key}\n"), true),
        ("<SSH_PUBLIC_KEY>\n".to_owned(), false),
        ("\n".to_owned(), false),
    ] {
        fs::write(worker.join(".ssh/authorized_keys"), keys).unwrap();
        let output = sourced(
            &installed,
            "check_login",
            &[("HOME", &worker), ("RATTLE_USER", Path::new("nobody-here"))],
        );
        assert_eq!(output.status.success(), ok, "{output:?}");
    }
}

#[cfg(unix)]
#[test]
fn the_documented_user_data_command_refuses_a_bad_key_file() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::os::unix::fs::symlink(repo().join("scripts"), dir.join("scripts")).unwrap();
    let home = dir.join("home");
    fs::create_dir_all(home.join(".ssh")).unwrap();
    let key = keygen(&dir.join("other"), "other");
    let public = home.join(".ssh/id_ed25519.pub");
    let command = documented_render_command();
    for contents in [
        None,
        Some(String::new()),
        Some("\n".to_owned()),
        Some("not a key\n".to_owned()),
        Some(format!("{key}\n{key}\n")),
        Some("ssh-ed25519 AAAAnotbase64!!! comment\n".to_owned()),
        Some(fs::read_to_string(dir.join("other")).unwrap()),
    ] {
        let _ = fs::remove_file(&public);
        if let Some(contents) = &contents {
            fs::write(&public, contents).unwrap();
        }
        // The documented command removes what a failed run leaves.
        let output = Command::new("sh")
            .arg("-c")
            .arg(&command)
            .current_dir(dir)
            .env("HOME", &home)
            .output()
            .unwrap();
        assert!(!output.stderr.is_empty(), "{contents:?}");
        assert!(!dir.join("user-data.yaml").exists(), "{contents:?}");
        let output = Command::new(repo().join("scripts/worker/user-data.sh"))
            .arg(&public)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{contents:?}");
        assert!(output.stdout.is_empty(), "{contents:?}");
    }
}

#[test]
fn the_callers_environment_wins_over_the_env_file() {
    let temp = tempfile::tempdir().unwrap();
    let env_file = temp.path().join("rattle-worker.env");
    fs::write(
        &env_file,
        format!("# a comment\nRATTLE_REV={PINNED_REV}\nSWAP_GB=3\nRESTORE_WAIT_S=$(id)\n"),
    )
    .unwrap();
    let output = Command::new("bash")
        .arg("-c")
        .arg(". \"$BOOTSTRAP\"\nprintf '%s|%s|%s\\n' \"$SWAP_GB\" \"$RATTLE_REV\" \"$RESTORE_WAIT_S\"")
        .env("BOOTSTRAP", repo().join("scripts/worker/bootstrap-rattle.sh"))
        .env("RATTLE_ENV_FILE", &env_file)
        .env("HOME", temp.path())
        .env("RATTLE_USER", "nobody-here")
        .env("SWAP_GB", "5")
        .env_remove("RATTLE_REV")
        .env_remove("RESTORE_WAIT_S")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    // The file is read, not run, so `$(id)` stays text.
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("5|{PINNED_REV}|$(id)\n")
    );
}

#[test]
fn a_failed_system_part_points_at_cloud_inits_log() {
    let temp = tempfile::tempdir().unwrap();
    let script = repo().join("scripts/worker/bootstrap-rattle.sh");
    let output = sourced(
        &script,
        "system_main",
        &[
            ("HOME", temp.path()),
            ("RATTLE_USER", Path::new("nobody-here")),
        ],
    );
    assert!(!output.status.success());
    let failed = fs::read_to_string(temp.path().join("bootstrap.FAILED")).unwrap();
    assert!(failed.contains("part=system\n"), "{failed}");
    assert!(
        failed.contains("log=/var/log/cloud-init-output.log\n"),
        "{failed}"
    );
}

#[test]
fn a_downloaded_compiler_with_another_sha256_fails_at_once() {
    if Command::new("sha256sum").arg("--version").output().is_err() {
        eprintln!("skipped: no sha256sum");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    fs::create_dir(temp.path().join("restore")).unwrap();
    let script = repo().join("scripts/worker/bootstrap-rattle.sh");
    let begin = std::time::Instant::now();
    let mut command = Command::new("bash");
    command
        .arg("-c")
        .arg(
            r#". "$BOOTSTRAP"
curl() {
    while [ $# -gt 0 ]; do
        if [ "$1" = -o ]; then printf 'not the compiler' > "$2"; fi
        shift
    done
}
restore"#,
        )
        .env("BOOTSTRAP", &script)
        .env("RATTLE_ENV_FILE", "/nonexistent/rattle-worker.env")
        .env("HOME", temp.path())
        .env("RATTLE_USER", "nobody-here")
        .env("RATTLE_COMPILER_SHA256", "0".repeat(64))
        .env("RATTLE_COMPILER_URL", "https://example.invalid/rattle")
        .env("RESTORE_WAIT_S", "45");
    let output = command.output().unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(
        begin.elapsed() < std::time::Duration::from_secs(20),
        "waited {:?}",
        begin.elapsed()
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("does not have the pinned sha256"),
        "{stderr}"
    );
    assert!(!temp.path().join("restore/rattle").exists());
}

#[test]
fn settings_are_checked_before_anything_runs() {
    let temp = tempfile::tempdir().unwrap();
    let script = repo().join("scripts/worker/bootstrap-rattle.sh");
    for (key, value, message) in [
        (
            "RESTORE_WAIT_S",
            "2h",
            "RESTORE_WAIT_S must be a whole number",
        ),
        ("SWAP_GB", "-1", "SWAP_GB must be a whole number"),
        ("RATTLE_REV", "3237c14", "RATTLE_REV must be a full"),
        (
            "RATTLE_COMPILER_URL",
            "http://example.invalid/rattle",
            "must be an https URL",
        ),
    ] {
        let mut command = Command::new("bash");
        command
            .arg("-c")
            .arg(". \"$BOOTSTRAP\"\ncheck_settings")
            .env("BOOTSTRAP", &script)
            .env("RATTLE_ENV_FILE", "/nonexistent/rattle-worker.env")
            .env("HOME", temp.path())
            .env("RATTLE_USER", "nobody-here")
            .env(key, value);
        let output = command.output().unwrap();
        assert!(!output.status.success(), "{key}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(message), "{key}: {stderr}");
    }
}

#[cfg(unix)]
#[test]
fn an_earlier_compiler_counts_only_for_its_own_revision() {
    use std::os::unix::fs::PermissionsExt;
    if Command::new("sha256sum").arg("--version").output().is_err() {
        eprintln!("skipped: no sha256sum");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let compiler = home.join("rattle/rattle/build/rattle");
    fs::create_dir_all(compiler.parent().unwrap()).unwrap();
    fs::write(&compiler, "compiler one").unwrap();
    fs::set_permissions(&compiler, fs::Permissions::from_mode(0o755)).unwrap();
    let script = repo().join("scripts/worker/bootstrap-rattle.sh");
    let other_rev = "1".repeat(40);
    let check = |snippet: &str, rev: &str| {
        let mut command = Command::new("bash");
        command
            .arg("-c")
            .arg(format!(". \"$BOOTSTRAP\"\n{snippet}"))
            .env("BOOTSTRAP", &script)
            .env("RATTLE_ENV_FILE", "/nonexistent/rattle-worker.env")
            .env("HOME", home)
            .env("RATTLE_USER", "nobody-here")
            .env("RATTLE_REV", rev);
        command.output().unwrap().status.success()
    };
    let digest = |text: &str| {
        let output = Command::new("sh")
            .arg("-c")
            .arg("printf '%s' \"$1\" | sha256sum | cut -d ' ' -f 1")
            .arg("sh")
            .arg(text)
            .output()
            .unwrap();
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    let one = digest("compiler one");
    let done = |rev: &str, sha: &str| {
        fs::write(
            home.join("bootstrap.DONE"),
            format!("status=done\nrev={rev}\ncompiler=bootstrapped\ncompiler_sha256={sha}\n"),
        )
        .unwrap();
    };

    assert!(check("record_compiler", PINNED_REV));
    assert_eq!(
        fs::read_to_string(home.join("bootstrap.compiler")).unwrap(),
        format!("{one} {PINNED_REV}\n")
    );
    done(PINNED_REV, &one);
    assert!(check("have_compiler && done_is_current", PINNED_REV));
    // A new revision neither reuses the old compiler nor takes the old marker.
    assert!(!check("have_compiler", &other_rev));
    assert!(!check("done_is_current", &other_rev));
    // A marker naming another revision or compiler does not count.
    done(&other_rev, &one);
    assert!(!check("done_is_current", PINNED_REV));
    done(PINNED_REV, &"0".repeat(64));
    assert!(!check("done_is_current", PINNED_REV));
    done(PINNED_REV, &one);
    // A compiler changed since it was recorded does not count either.
    fs::write(&compiler, "compiler two").unwrap();
    assert!(!check("have_compiler", PINNED_REV));
    assert!(!check("done_is_current", PINNED_REV));
    // Nor does a record without its revision, as earlier versions of the script wrote it.
    fs::write(&compiler, "compiler one").unwrap();
    fs::write(home.join("bootstrap.compiler"), format!("{one}\n")).unwrap();
    assert!(!check("have_compiler", PINNED_REV));
}

#[test]
fn the_service_does_not_hold_up_start_or_boot() {
    let script = read("scripts/worker/bootstrap-rattle.sh");
    let start = script.find("rattle-bootstrap.service << EOF\n").unwrap();
    let unit = &script[start..];
    let unit = &unit[..unit.find("\nEOF\n").unwrap()];
    assert!(unit.contains("\nType=exec\n"), "{unit}");
    for line in [
        "Type=oneshot",
        "TimeoutStartSec=infinity",
        "ConditionPathExists",
    ] {
        assert!(!unit.contains(line), "{unit}");
    }
    assert!(script.contains("systemctl start --no-block rattle-bootstrap.service\n"));
}

#[test]
fn bazel_and_rustup_stay_pinned_after_installation() {
    let script = read("scripts/worker/bootstrap-rattle.sh");
    let scaffold = read("src/scaffold.rs");
    let version = scaffold
        .lines()
        .find_map(|line| line.strip_prefix("pub const BAZEL_VERSION: &str = \""))
        .and_then(|rest| rest.strip_suffix("\";"))
        .unwrap();
    assert!(script.contains(&format!("\nBAZEL_VERSION={version}\n")));
    let sha = script
        .lines()
        .find_map(|line| line.strip_prefix("BAZEL_SHA256="))
        .unwrap();
    assert!(sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(script.contains("Environment=BAZELISK_VERIFY_SHA256=$BAZEL_SHA256\n"));
    assert!(script.contains("export BAZELISK_VERIFY_SHA256=$BAZEL_SHA256\n"));
    assert!(script.contains("printf 'BAZELISK_VERIFY_SHA256=%s\\n' \"$BAZEL_SHA256\""));
    assert!(script.contains("rustup\" set auto-self-update disable\n"));
    assert!(script.contains("bazel run --lockfile_mode=error //tests/programs/cat"));
}

#[test]
fn cloud_init_installs_gnu_awk() {
    let yaml = read("scripts/worker/hetzner-cloud-init.yaml");
    let packages =
        &yaml[yaml.find("\npackages:\n").unwrap()..yaml.find("\nwrite_files:\n").unwrap()];
    assert!(packages.contains("\n  - gawk\n"), "{packages}");
}

const MARKER_SHA: &str = "8b1454a710e373ccea17ec8d4d5d2209caf58aea402c8597b7d8f625d8a17ae0";

fn write_executable(path: &Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// A stand-in worker and toolchain on PATH for the scripts that run on your machine. They
/// exercise the scripts' own logic and prove nothing.
fn stubs(dir: &Path, marker: &str) -> PathBuf {
    let bin = dir.join("stubs");
    fs::create_dir_all(&bin).unwrap();
    fs::write(dir.join("marker"), marker).unwrap();
    fs::write(dir.join("compiler"), "compiler").unwrap();
    write_executable(
        &bin.join("ssh"),
        &format!(
            r#"#!/bin/sh
if [ "$1" = -V ]; then echo "OpenSSH_stub" >&2; exit 0; fi
while [ $# -gt 0 ]; do
    if [ "$1" = -- ]; then shift 2; break; fi
    shift
done
last="$*"
printf '%s\n' "$last" >> '{dir}/ssh.log'
case $last in
    'cat bootstrap.DONE') cat '{dir}/marker' ;;
    *uname*) echo "Linux 6.8.0 x86_64"; echo "cd target: $(printf '%s' "$last" | grep -o 'cd [^ ]*')" ;;
esac
"#,
            dir = dir.display()
        ),
    );
    write_executable(
        &bin.join("scp"),
        &format!(
            "#!/bin/sh\nfor last; do :; done\ncp '{}/compiler' \"$last\"\n",
            dir.display()
        ),
    );
    write_executable(
        &bin.join("cargo"),
        &format!(
            r#"#!/bin/sh
case "$*" in
    *--message-format=json*)
        echo '{{"reason":"compiler-artifact","executable":null}}'
        echo '{{"reason":"compiler-artifact","executable":"{dir}/rattle-anything-stub"}}' ;;
esac
"#,
            dir = dir.display()
        ),
    );
    write_executable(
        &dir.join("rattle-anything-stub"),
        &format!(
            r#"#!/bin/sh
printf '%s ssh=%s\n' "$*" "${{RATTLE_ANYTHING_SSH-unset}}" >> '{dir}/rattle-anything.log'
echo "ran $*"
for arg; do [ "$arg" = "${{STUB_FAIL_AT:-none}}" ] && exit 1; done
exit 0
"#,
            dir = dir.display()
        ),
    );
    bin
}

fn good_marker() -> String {
    format!(
        "status=done\nrev={PINNED_REV}\ncompiler=bootstrapped\ncompiler_sha256={MARKER_SHA}\nrattle_root=/srv/worker/rattle/rattle\nworkdir=/srv/worker/work\n"
    )
}

fn run_demo(dir: &Path, bin: &Path, envs: &[(&str, &str)]) -> std::process::Output {
    let mut command = Command::new(repo().join("scripts/worker/demo-real.sh"));
    command
        .args(["--out"])
        .arg(dir.join("evidence"))
        .arg("rattle-worker")
        .current_dir(dir)
        .env(
            "PATH",
            format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
        )
        .env("RATTLE_ANYTHING_SSH", "/somewhere/else/ssh");
    for (key, value) in envs {
        command.env(key, value);
    }
    command.output().unwrap()
}

/// Checks SHA256SUMS against every other file in `evidence`.
fn sums_cover_everything(evidence: &Path) {
    let sums = fs::read_to_string(evidence.join("SHA256SUMS")).unwrap();
    let mut listed = Vec::new();
    for line in sums.lines() {
        let (digest, name) = line.split_once("  ").unwrap();
        let bytes = fs::read(evidence.join(name)).unwrap();
        assert_eq!(digest, rattle_anything::manifest::sha256(&bytes), "{name}");
        listed.push(name.to_owned());
    }
    let mut files = Vec::new();
    let mut stack = vec![evidence.to_owned()];
    while let Some(folder) = stack.pop() {
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let name = path
                    .strip_prefix(evidence)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned();
                if name != "SHA256SUMS" {
                    files.push(name);
                }
            }
        }
    }
    files.sort();
    listed.sort();
    assert_eq!(files, listed);
}

#[cfg(unix)]
#[test]
fn the_committed_evidence_matches_its_checksums() {
    let mut runs = Vec::new();
    let mut stack = vec![repo().join("evidence")];
    while let Some(folder) = stack.pop() {
        if folder.join("SHA256SUMS").is_file() {
            runs.push(folder.clone());
        }
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            }
        }
    }
    assert!(!runs.is_empty(), "no SHA256SUMS under evidence/");
    for run in runs {
        println!("checking {}", run.display());
        sums_cover_everything(&run);
    }
}

#[cfg(unix)]
#[test]
fn the_demo_keeps_complete_evidence_without_local_paths() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().canonicalize().unwrap();
    let bin = stubs(&dir, &good_marker());
    let output = run_demo(&dir, &bin, &[]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{output:?}");
    assert!(
        stdout.contains("demo finished: every step exited 0"),
        "{stdout}"
    );
    let evidence = dir.join("evidence");
    sums_cover_everything(&evidence);
    assert!(!evidence.join(".rc").exists());
    let transcript = fs::read_to_string(evidence.join("transcript.txt")).unwrap();
    assert!(
        transcript.contains("$ rattle-anything -C project --worker hetzner gate\n"),
        "{transcript}"
    );
    // No command or note names a folder on this machine; only the ssh in use is recorded
    // where it is.
    let stub_ssh = format!("{}\n", bin.join("ssh").display());
    assert!(transcript.contains(&stub_ssh), "{transcript}");
    let rest = transcript.replace(&stub_ssh, "");
    for path in [dir.to_str().unwrap(), repo().to_str().unwrap()] {
        assert!(!rest.contains(path), "{transcript}");
    }
    // The marker's rattle_root is the one the facts use, and the marker is read from the
    // login's home.
    let ssh = fs::read_to_string(dir.join("ssh.log")).unwrap();
    assert!(ssh.contains("cd /srv/worker/rattle/rattle &&"), "{ssh}");
    assert!(
        ssh.lines().any(|line| line == "cat bootstrap.DONE"),
        "{ssh}"
    );
    assert!(transcript.contains("OpenSSH_stub"), "{transcript}");
    let manifest = fs::read_to_string(evidence.join("project/rattle-anything.toml")).unwrap();
    assert!(manifest.contains("rattle_root = \"/srv/worker/rattle/rattle\"\n"));
    // rattle-anything ran with the ssh this script uses, not one from the environment.
    let runs = fs::read_to_string(dir.join("rattle-anything.log")).unwrap();
    assert!(
        runs.lines().all(|line| line.ends_with(" ssh=unset")),
        "{runs}"
    );
}

#[cfg(unix)]
#[test]
fn the_demo_stops_on_an_incomplete_marker_or_a_failed_step() {
    for (marker, envs) in [
        (
            good_marker().replace("rattle_root=/srv/worker/rattle/rattle\n", ""),
            vec![],
        ),
        (good_marker().replace(PINNED_REV, ""), vec![]),
        (good_marker(), vec![("STUB_FAIL_AT", "prove")]),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().canonicalize().unwrap();
        let bin = stubs(&dir, &marker);
        let output = run_demo(&dir, &bin, &envs);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!output.status.success(), "{marker}");
        assert!(!stdout.contains("demo finished"), "{stdout}");
        sums_cover_everything(&dir.join("evidence"));
        let transcript = fs::read_to_string(dir.join("evidence/transcript.txt")).unwrap();
        assert!(
            !transcript.contains("--worker hetzner gate"),
            "{transcript}"
        );
    }
}

#[cfg(unix)]
#[test]
fn the_demo_fails_when_it_cannot_write_its_checksums() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().canonicalize().unwrap();
    let bin = stubs(&dir, &good_marker());
    // Hashing standard input works; hashing a named file fails.
    let broken =
        "#!/bin/sh\nif [ $# -gt 0 ] && [ \"$1\" != -a ]; then exit 1; fi\necho \"0000  -\"\n";
    write_executable(&bin.join("sha256sum"), broken);
    let output = run_demo(&dir, &bin, &[]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stdout}");
    assert!(!stdout.contains("demo finished"), "{stdout}");
    assert!(
        stderr.contains("SHA256SUMS could not be written"),
        "{stderr}"
    );
    assert!(!dir.join("evidence/SHA256SUMS").exists());
    assert!(!dir.join("evidence/SHA256SUMS.part").exists());
}

#[cfg(unix)]
#[test]
fn save_compiler_checks_the_copy_and_can_be_run_again() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().canonicalize().unwrap();
    let digest = rattle_anything::manifest::sha256(b"compiler");
    let marker = good_marker().replace(MARKER_SHA, &digest);
    let bin = stubs(&dir, &marker);
    let save = |marker: &str| {
        fs::write(dir.join("marker"), marker).unwrap();
        Command::new(repo().join("scripts/worker/save-compiler.sh"))
            .arg("rattle-worker")
            .arg(dir.join("saved"))
            .env(
                "PATH",
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            )
            .output()
            .unwrap()
    };
    let saved = dir.join(format!("saved/rattle-{PINNED_REV}"));
    let sidecar = dir.join(format!("saved/rattle-{PINNED_REV}.sha256"));
    let output = save(&marker);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(fs::read(&saved).unwrap(), b"compiler");
    let expected = format!("{digest}  rattle-{PINNED_REV}\n");
    assert_eq!(fs::read_to_string(&sidecar).unwrap(), expected);
    let ssh = fs::read_to_string(dir.join("ssh.log")).unwrap();
    assert_eq!(ssh, "cat bootstrap.DONE\n");

    // An interrupted run left the copy without its .sha256; running again writes it.
    fs::remove_file(&sidecar).unwrap();
    let output = save(&marker);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(fs::read_to_string(&sidecar).unwrap(), expected);

    // A copy that does not match is refused and leaves nothing behind.
    fs::remove_dir_all(dir.join("saved")).unwrap();
    let other = good_marker().replace(MARKER_SHA, &"0".repeat(64));
    let output = save(&other);
    assert!(!output.status.success());
    let left: Vec<_> = fs::read_dir(dir.join("saved")).unwrap().collect();
    assert!(left.is_empty(), "{left:?}");

    // A marker without a revision is refused before anything is copied.
    for bad in [
        marker.replace(PINNED_REV, ""),
        marker.replace(PINNED_REV, "3237c14"),
        marker.replace(
            "rattle_root=/srv/worker/rattle/rattle",
            "rattle_root=relative",
        ),
    ] {
        let output = save(&bad);
        assert!(!output.status.success(), "{bad}");
        assert!(!saved.exists());
    }
}
