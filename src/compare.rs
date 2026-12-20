//! Replay a recording against a staged port.

use std::io::{self, Write};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

use crate::cli::{CompareArgs, EXIT_FAIL, EXIT_PASS, EXIT_USAGE, EXIT_WORKER, Global};
use crate::manifest::{self, Manifest, WorkerKind};
use crate::model::{
    CASES_FILE, CONTRACTS_FILE, Case, ClauseStatus, ContractSet, OriginalOutcome, Outcome, Sig,
    read_cases, wire_args,
};
use crate::report::{Behavior, NOT_PROVED, Report, Verification};
use crate::scaffold::WORKSPACE_DIR;
use crate::toolchain::{self, BuildMode, BuildReport, Staged, WorkerUnavailable};
use crate::{contract, prove, record};

/// The observed port outcome for one recorded or held-out case.
#[derive(Debug)]
pub struct CaseReplay<'a> {
    /// Original call and its expected outcome.
    pub case: &'a Case,
    /// Outcome returned by the port harness.
    pub port: Outcome,
}

impl CaseReplay<'_> {
    /// Whether the port and the original agree under the shared outcome rules.
    pub fn matches(&self) -> bool {
        self.port.matches(&self.case.outcome)
    }
}

/// Replays validated cases on an already built stage, returning one result per input in order.
///
/// The same stage can be used for recorded and held-out cases. The worker receives only
/// arguments, and each outcome is matched locally against its original case.
pub fn replay<'a>(
    staged: &dyn Staged,
    sig: &Sig,
    cases: &'a [Case],
) -> Result<Vec<CaseReplay<'a>>> {
    let lines: Vec<_> = cases.iter().map(|case| wire_args(&case.args)).collect();
    let outcomes = staged.run_cases(&lines, sig.result())?;
    ensure!(
        outcomes.len() == cases.len(),
        "harness returned {} outcomes for {} cases",
        outcomes.len(),
        cases.len()
    );
    Ok(cases
        .iter()
        .zip(outcomes)
        .map(|(case, port)| CaseReplay { case, port })
        .collect())
}

/// Implements the `compare` subcommand.
pub fn run(global: &Global, args: &CompareArgs) -> Result<i32> {
    run_to(global, args, &mut io::stdout().lock())
}

fn run_to(global: &Global, args: &CompareArgs, output: &mut impl Write) -> Result<i32> {
    match compare(global, args, output) {
        Ok(code) => Ok(code),
        Err(error) => write_error(
            output,
            global.json,
            error_code(&error, EXIT_USAGE),
            None,
            &format!("{error:#}"),
        ),
    }
}

fn compare(global: &Global, args: &CompareArgs, output: &mut impl Write) -> Result<i32> {
    let dir = global.dir.as_deref().unwrap_or_else(|| Path::new("."));
    let manifest = Manifest::load(dir)?;
    let lock = dir.join(manifest::LOCK_FILE);
    ensure!(
        lock.try_exists()?,
        "{} not found; run `rattle-anything record` first",
        lock.display()
    );
    let stale = record::check_lock(dir, &manifest).context("checking the recording lock")?;
    if !stale.is_empty() {
        return write_error(
            output,
            global.json,
            EXIT_FAIL,
            None,
            &format!(
                "stale recording: {} changed; rerun `rattle-anything record`",
                stale.join(", ")
            ),
        );
    }

    let path = dir.join(CASES_FILE);
    let cases = read_cases(&path)?;
    ensure!(!cases.is_empty(), "{} is empty", path.display());
    let (first_line, selected) = if let Some(number) = args.case {
        let line = usize::try_from(number)
            .ok()
            .filter(|line| (1..=cases.len()).contains(line))
            .with_context(|| format!("--case must be in 1..={}, got {number}", cases.len()))?;
        (line, &cases[line - 1..line])
    } else {
        (1, cases.as_slice())
    };
    for (index, case) in selected.iter().enumerate() {
        case.validate(&manifest.func, &manifest.sig)
            .with_context(|| format!("{}:{}: invalid case", path.display(), first_line + index))?;
    }

    let workspace = dir.join(WORKSPACE_DIR);
    ensure!(
        workspace.is_dir(),
        "{} not found; run `rattle-anything scaffold` first",
        workspace.display()
    );
    let worker = manifest::load_worker(dir, global.worker.as_deref())?;
    let toolchain = toolchain::for_worker(&worker.config)?;
    // A proved build's pin is configuration: checked before anything is staged.
    if args.proved && worker.config.kind != WorkerKind::Fake {
        worker.config.proof_pin()?;
    }
    let mode = if args.proved {
        BuildMode::Proved
    } else {
        BuildMode::Unproved
    };
    let worker = worker.config.kind;
    // A real proved build is bound to the project as staged: contracts and workspace.
    let snapshot = if mode == BuildMode::Proved && worker != WorkerKind::Fake {
        Some(prove::project_fingerprint(dir)?)
    } else {
        None
    };
    // The toolchain refuses `..` in workspace paths, so a relative `-C ../proj` is resolved first.
    let staged = dir
        .canonicalize()
        .map_err(anyhow::Error::from)
        .and_then(|dir| toolchain.stage(&dir.join(WORKSPACE_DIR)));
    let mut staged = match staged {
        Ok(staged) => staged,
        Err(error) if error_code(&error, EXIT_FAIL) == EXIT_WORKER => {
            return Err(error.context("staging the workspace"));
        }
        // A port the toolchain cannot stage fails the comparison, as a failed build does.
        Err(error) => {
            return write_error(
                output,
                global.json,
                EXIT_FAIL,
                Some(Report::new(
                    Behavior::Fail,
                    verification(worker, mode, None, None),
                )),
                &format!("staging the workspace: {error:#}"),
            );
        }
    };
    let build = staged.build(mode.clone()).context("building the harness")?;
    let mut report = Report::new(Behavior::Fail, Verification::Failed);
    report.checked = build.checked;

    if !build.success {
        report.verification = verification(worker, mode, Some(&build), None);
        let error = format!("harness build failed\n{}", build.log.trim_end());
        return write_error(
            output,
            global.json,
            EXIT_FAIL,
            Some(report),
            error.trim_end(),
        );
    }
    // Contracts are read only for a real proved build, the one status they decide.
    let accepted = match &snapshot {
        Some(snapshot) if build.real_proved => match accepted_and_frozen(dir, snapshot) {
            Ok(accepted) => Some(accepted),
            Err(error) => {
                return write_error(
                    output,
                    global.json,
                    EXIT_FAIL,
                    Some(report),
                    &format!("{error:#}"),
                );
            }
        },
        _ => None,
    };
    report.verification = verification(worker, mode, Some(&build), accepted);
    let results = match replay(&*staged, &manifest.sig, selected) {
        Ok(results) => results,
        Err(error) => {
            return write_error(
                output,
                global.json,
                error_code(&error, EXIT_FAIL),
                Some(report),
                &format!("replaying cases: {error:#}"),
            );
        }
    };
    let matched = results.iter().filter(|result| result.matches()).count();
    let first_mismatch = results
        .iter()
        .enumerate()
        .find(|(_, result)| !result.matches())
        .map(|(index, result)| (first_line + index, result));
    report.behavior = if first_mismatch.is_none() {
        Behavior::Pass
    } else {
        Behavior::Fail
    };

    if global.json {
        let mut data = report_json(report)?;
        data["matched"] = json!(matched);
        data["total"] = json!(results.len());
        if let Some((line, result)) = first_mismatch {
            data["first_mismatch"] = json!({
                "file": CASES_FILE,
                "line": line,
                "original": result.case,
                "port": result.port,
            });
        }
        writeln!(output, "{data}")?;
    } else {
        writeln!(output, "{matched}/{} cases match", results.len())?;
        if let Some((line, result)) = first_mismatch {
            let case = result.case;
            let original = match &case.outcome {
                OriginalOutcome::Ok(value) => format!("ok {value}"),
                OriginalOutcome::Error(error) => format!("error {error:?}"),
            };
            let port = match result.port {
                Outcome::Ok(value) => format!("ok {value}"),
                Outcome::Skip => "skip".into(),
                Outcome::Abort => "abort".into(),
                Outcome::Overflow => "overflow".into(),
                Outcome::Timeout => "timeout".into(),
                Outcome::Crash(signal) => format!("crash (signal {signal})"),
            };
            writeln!(
                output,
                "first mismatch at {CASES_FILE}:{line}: {}({}): original {original}, port {port}",
                case.func,
                wire_args(&case.args),
            )?;
        }
        report.write(output, false)?;
    }
    Ok(if report.behavior == Behavior::Pass {
        EXIT_PASS
    } else {
        EXIT_FAIL
    })
}

// Whether any accepted clause exists for the proved build to prove. When one does, the
// port must still install exactly the frozen clauses and nothing may have changed since
// staging; otherwise this fails and nothing is reported proved.
fn accepted_and_frozen(dir: &Path, snapshot: &str) -> Result<bool> {
    ensure!(
        prove::project_fingerprint(dir)? == snapshot,
        "{CONTRACTS_FILE} or {WORKSPACE_DIR}/ changed during the build; nothing was proved"
    );
    let accepted = dir.join(CONTRACTS_FILE).exists()
        && ContractSet::load(dir)?
            .clauses
            .iter()
            .any(|clause| clause.status() != ClauseStatus::Candidate);
    if accepted {
        contract::verify_frozen(dir).context("the proved build cannot vouch for the contracts")?;
    }
    Ok(accepted)
}

// `build` is the harness build, if staging got that far; `accepted` says whether accepted,
// frozen clauses exist for a successful real proved build to prove.
fn verification(
    worker: WorkerKind,
    mode: BuildMode,
    build: Option<&BuildReport>,
    accepted: Option<bool>,
) -> Verification {
    if worker == WorkerKind::Fake {
        return Verification::Simulated;
    }
    if mode != BuildMode::Proved {
        return Verification::Unproved;
    }
    match (build, accepted) {
        (Some(build), Some(false)) if build.success && build.real_proved => Verification::Built,
        (Some(build), Some(true)) if build.success && build.real_proved => Verification::Proved,
        _ => Verification::Failed,
    }
}

fn error_code(error: &anyhow::Error, fallback: i32) -> i32 {
    if error.is::<WorkerUnavailable>() {
        EXIT_WORKER
    } else {
        fallback
    }
}

fn write_error(
    output: &mut impl Write,
    json: bool,
    code: i32,
    report: Option<Report>,
    message: &str,
) -> Result<i32> {
    if json {
        let mut data = match report {
            Some(report) => report_json(report)?,
            None => json!({ "honesty": [NOT_PROVED] }),
        };
        data["error"] = json!(message);
        writeln!(output, "{data}")?;
    } else {
        eprintln!("error: {message}");
        match report {
            Some(report) => report.write(output, false)?,
            None => writeln!(output, "{NOT_PROVED}")?,
        }
    }
    Ok(code)
}

fn report_json(report: Report) -> Result<Value> {
    let mut bytes = Vec::new();
    report.write(&mut bytes, true)?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use clap::Parser;
    use tempfile::TempDir;

    use super::*;
    use crate::cli::{Cli, Command, RecordArgs, ScaffoldArgs};
    use crate::manifest::{Checked, MANIFEST_FILE};
    use crate::model::{CONTRACTS_FILE, Clause, ClauseKind, ContractSet};
    use crate::report::SIMULATED;
    use crate::scaffold::{self, PORT_LIB};

    fn examples() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("examples")
    }

    fn prepare(name: &str) -> TempDir {
        let temp = tempfile::tempdir().unwrap();
        let example = examples().join(name);
        for file in [
            PathBuf::from(MANIFEST_FILE),
            Path::new("original").join(format!("{name}.py")),
            Path::new(WORKSPACE_DIR).join(PORT_LIB),
        ] {
            let target = temp.path().join(&file);
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::copy(example.join(file), target).unwrap();
        }
        let global = setup_global(temp.path());
        assert_eq!(
            record::run(
                &global,
                &RecordArgs {
                    cases: 256,
                    seed: None,
                    exhaustive: false
                }
            )
            .unwrap(),
            EXIT_PASS
        );
        assert_eq!(
            scaffold::run(&global, &ScaffoldArgs { force: false }).unwrap(),
            EXIT_PASS
        );
        temp
    }

    fn setup_global(dir: &Path) -> Global {
        Global {
            dir: Some(dir.to_owned()),
            worker: Some("fake".into()),
            json: false,
        }
    }

    fn replace_port(dir: &Path, cheat: &str) {
        fs::copy(
            examples().join("cheats").join(cheat).join("lib.rt"),
            dir.join(WORKSPACE_DIR).join(PORT_LIB),
        )
        .unwrap();
    }

    fn scaffold_guard(dir: &Path, requirement: &str) {
        let mut clause = Clause::candidate("test-requires", ClauseKind::Requires, requirement, 0);
        clause.accept();
        let contracts = ContractSet {
            clauses: vec![clause],
            ..ContractSet::default()
        };
        contracts.save(&dir.join(CONTRACTS_FILE)).unwrap();
        assert_eq!(
            scaffold::run(&setup_global(dir), &ScaffoldArgs { force: true }).unwrap(),
            EXIT_PASS
        );
    }

    fn invoke(dir: &Path, flags: &[&str]) -> (i32, String) {
        let cli = Cli::try_parse_from(
            ["rattle-anything", "-C", dir.to_str().unwrap(), "compare"]
                .into_iter()
                .chain(flags.iter().copied()),
        )
        .unwrap();
        let Command::Compare(args) = cli.command else {
            panic!("expected compare");
        };
        let mut bytes = Vec::new();
        let code = run_to(&cli.global, &args, &mut bytes).unwrap();
        (code, String::from_utf8(bytes).unwrap())
    }

    #[test]
    fn max_matches_the_full_recording_and_one_selected_case() {
        let temp = prepare("max");
        let (code, output) = invoke(temp.path(), &["--worker", "fake"]);
        assert_eq!(code, EXIT_PASS, "{output}");
        assert_eq!(
            output,
            format!(
                "256/256 cases match\nbehavior: pass\nverification: simulated\n{SIMULATED}\n{NOT_PROVED}\n"
            )
        );

        let (code, output) = invoke(
            temp.path(),
            &["--worker", "fake", "--case", "256", "--proved", "--json"],
        );
        assert_eq!(code, EXIT_PASS, "{output}");
        let data: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(
            data,
            json!({
                "matched": 1,
                "total": 1,
                "behavior": "pass",
                "verification": "simulated",
                "honesty": [SIMULATED, NOT_PROVED],
            })
        );
    }

    #[test]
    fn project_path_with_parent_components_matches() {
        let temp = prepare("max");
        let indirect = temp
            .path()
            .join("..")
            .join(temp.path().file_name().unwrap());
        let (code, output) = invoke(&indirect, &["--worker", "fake", "--case", "1"]);
        assert_eq!(code, EXIT_PASS, "{output}");
    }

    #[test]
    fn wrong_port_reports_first_mismatch_and_retains_selected_line_number() {
        let temp = prepare("max");
        let cases = read_cases(&temp.path().join(CASES_FILE)).unwrap();
        let first_wrong = cases
            .iter()
            .position(|case| case.args[0] != case.args[1])
            .unwrap()
            + 1;
        let matching = cases
            .iter()
            .filter(|case| case.args[0] == case.args[1])
            .count();
        replace_port(temp.path(), "wrong");
        let (code, output) = invoke(temp.path(), &["--worker", "fake"]);
        assert_eq!(code, EXIT_FAIL, "{output}");
        assert!(output.contains(&format!("{matching}/256 cases match")));
        assert!(output.contains(&format!("first mismatch at cases.jsonl:{first_wrong}:")));
        assert!(output.contains("behavior: fail\nverification: simulated"));

        let (code, output) = invoke(
            temp.path(),
            &[
                "--worker",
                "fake",
                "--case",
                &first_wrong.to_string(),
                "--json",
            ],
        );
        assert_eq!(code, EXIT_FAIL, "{output}");
        let data: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(data["matched"], 0);
        assert_eq!(data["total"], 1);
        assert_eq!(data["first_mismatch"]["line"], first_wrong);
        assert_eq!(
            data["first_mismatch"]["original"],
            json!(cases[first_wrong - 1])
        );
    }

    #[test]
    fn vacuous_port_fails_when_its_guard_skips_an_original_success() {
        let temp = prepare("max");
        replace_port(temp.path(), "vacuous");
        // Install the same precondition in the generated guard so the harness can refuse it.
        // As shipped, the guard holds only accepted clauses: compare then passes this port
        // and the gate's `contracts` check is what rejects it.
        scaffold_guard(temp.path(), "0 ≡ 1");
        let (code, output) = invoke(temp.path(), &["--worker", "fake", "--json"]);
        assert_eq!(code, EXIT_FAIL, "{output}");
        let data: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(data["matched"], 0);
        assert_eq!(data["total"], 256);
        assert_eq!(data["behavior"], "fail");
        assert_eq!(data["verification"], "simulated");
        let first = &data["first_mismatch"];
        assert_eq!(first["line"], 1);
        assert!(first["original"]["ok"].is_number());
        assert_eq!(first["port"], "skip");
    }

    #[test]
    fn div_matches_original_errors_with_abort_and_skip() {
        let temp = prepare("div");
        let cases = read_cases(&temp.path().join(CASES_FILE)).unwrap();
        let error_line = cases
            .iter()
            .position(|case| matches!(&case.outcome, OriginalOutcome::Error(error) if error.contains("ZeroDivisionError")))
            .unwrap()
            + 1;
        let (code, output) = invoke(temp.path(), &["--worker", "fake"]);
        assert_eq!(code, EXIT_PASS, "{output}");
        assert!(output.contains("256/256 cases match"));

        scaffold_guard(temp.path(), "y ≢ 0");
        let (code, output) = invoke(
            temp.path(),
            &["--worker", "fake", "--case", &error_line.to_string()],
        );
        assert_eq!(code, EXIT_PASS, "{output}");
        assert!(output.contains("1/1 cases match"));
    }

    #[test]
    fn stale_lock_precedes_decoding_and_worker_resolution() {
        let temp = prepare("max");
        fs::write(temp.path().join(CASES_FILE), "malformed JSON\n").unwrap();
        let (code, output) = invoke(temp.path(), &["--worker", "", "--json"]);
        assert_eq!(code, EXIT_FAIL, "{output}");
        let data: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(
            data["error"],
            "stale recording: cases changed; rerun `rattle-anything record`"
        );
        assert_eq!(data["honesty"], json!([NOT_PROVED]));
    }

    #[test]
    fn case_outside_recording_and_invalid_worker_are_usage_errors() {
        let temp = prepare("max");
        for number in ["0", "257", "18446744073709551615"] {
            let (code, output) = invoke(
                temp.path(),
                &["--worker", "fake", "--case", number, "--json"],
            );
            assert_eq!(code, EXIT_USAGE, "{output}");
            assert!(output.contains("--case must be in 1..=256"));
        }
        let (code, output) = invoke(temp.path(), &["--worker", "", "--json"]);
        assert_eq!(code, EXIT_USAGE, "{output}");
        assert!(output.contains("--worker is empty"));
    }

    #[test]
    fn unavailable_worker_exits_three() {
        let temp = prepare("max");
        let manifest = temp.path().join(MANIFEST_FILE);
        let mut content = fs::read_to_string(&manifest).unwrap();
        content.push_str(&format!(
            "\n[workers.unavailable]\nkind = 'local'\nrattle_root = '{}'\n",
            temp.path().join("missing-rattle").display()
        ));
        fs::write(manifest, content).unwrap();
        let (code, output) = invoke(temp.path(), &["--worker", "unavailable", "--json"]);
        assert_eq!(code, EXIT_WORKER, "{output}");
        assert!(output.contains("Rattle module missing"));
    }

    #[test]
    fn failed_harness_build_exits_one() {
        let temp = prepare("max");
        fs::write(
            temp.path().join(WORKSPACE_DIR).join(PORT_LIB),
            "pub fn max(_x: u8, _y: u8) -> u8 { true }",
        )
        .unwrap();
        let (code, output) = invoke(temp.path(), &["--worker", "fake", "--json"]);
        assert_eq!(code, EXIT_FAIL, "{output}");
        let data: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(data["behavior"], "fail");
        assert_eq!(data["verification"], "simulated");
        assert!(
            data["error"]
                .as_str()
                .unwrap()
                .contains("harness build failed")
        );
    }

    #[test]
    fn an_unstageable_port_fails_with_a_report_and_contracts_are_read_only_when_needed() {
        let temp = prepare("max");
        let port = temp.path().join(WORKSPACE_DIR).join(PORT_LIB);
        let honest = fs::read_to_string(&port).unwrap();
        fs::write(
            &port,
            "pub fn max(x: u8, y: u8) -> u8\n    requires { x ≡ x\n{\n    x\n}\n",
        )
        .unwrap();
        let (code, output) = invoke(temp.path(), &["--worker", "fake", "--json"]);
        assert_eq!(code, EXIT_FAIL, "{output}");
        let data: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(data["verification"], "simulated", "{output}");
        assert_eq!(data["behavior"], "fail", "{output}");
        assert!(
            data["error"]
                .as_str()
                .unwrap()
                .starts_with("staging the workspace: "),
            "{output}"
        );

        // Plain compare never needs the contracts, so a malformed file does not stop it.
        fs::write(&port, honest).unwrap();
        fs::write(temp.path().join(CONTRACTS_FILE), "[[clauses]\nnot toml").unwrap();
        let (code, output) = invoke(temp.path(), &["--worker", "fake"]);
        assert_eq!(code, EXIT_PASS, "{output}");
    }

    #[test]
    fn a_proved_build_vouches_only_for_frozen_clauses_unchanged_since_staging() {
        let project = crate::selftest::Project::max().unwrap();
        let dir = project.path();
        let before = prove::project_fingerprint(dir).unwrap();
        // Nothing accepted: the build has nothing to prove.
        assert!(!accepted_and_frozen(dir, &before).unwrap());

        project.accept().unwrap();
        let snapshot = prove::project_fingerprint(dir).unwrap();
        assert!(accepted_and_frozen(dir, &snapshot).unwrap());
        // Any change since staging means the build proved some other project.
        let error = accepted_and_frozen(dir, &before).unwrap_err();
        assert!(
            format!("{error:#}").contains("changed during the build"),
            "{error:#}"
        );

        // Accepted clauses in contracts.toml that the port no longer carries prove nothing.
        let port = dir.join(WORKSPACE_DIR).join(PORT_LIB);
        let text = fs::read_to_string(&port).unwrap();
        let stripped: String = text
            .lines()
            .filter(|line| !line.trim_start().starts_with("ensures"))
            .map(|line| format!("{line}\n"))
            .collect();
        assert_ne!(stripped, text);
        fs::write(&port, stripped).unwrap();
        let snapshot = prove::project_fingerprint(dir).unwrap();
        let error = accepted_and_frozen(dir, &snapshot).unwrap_err();
        assert!(
            format!("{error:#}").contains("cannot vouch for the contracts"),
            "{error:#}"
        );
    }

    #[test]
    fn proved_status_requires_the_flag_and_a_successful_real_proved_build() {
        let mut build = BuildReport {
            success: true,
            log: String::new(),
            open_goals: String::new(),
            real_proved: true,
            build_id: String::new(),
            checked: Some(Checked::Off),
            revision: None,
            compiler: None,
            prechecked: None,
        };
        let local = |mode, build: &BuildReport, accepted| {
            verification(WorkerKind::Local, mode, Some(build), accepted)
        };
        assert_eq!(
            local(BuildMode::Unproved, &build, None),
            Verification::Unproved
        );
        assert_eq!(
            local(BuildMode::Proved, &build, Some(true)),
            Verification::Proved
        );
        assert_eq!(
            local(BuildMode::Proved, &build, Some(false)),
            Verification::Built
        );
        // Accepted clauses that were never checked against the port prove nothing.
        assert_eq!(local(BuildMode::Proved, &build, None), Verification::Failed);
        assert_eq!(
            verification(WorkerKind::Local, BuildMode::Proved, None, None),
            Verification::Failed
        );
        assert_eq!(
            verification(
                WorkerKind::Fake,
                BuildMode::Proved,
                Some(&build),
                Some(true)
            ),
            Verification::Simulated
        );
        build.real_proved = false;
        assert_eq!(
            local(BuildMode::Proved, &build, Some(true)),
            Verification::Failed
        );
        build.real_proved = true;
        build.success = false;
        assert_eq!(
            local(BuildMode::Proved, &build, Some(true)),
            Verification::Failed
        );
    }
}
