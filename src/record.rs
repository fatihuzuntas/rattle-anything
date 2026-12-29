//! Record original function behavior into `cases.jsonl` and `rattle-anything.lock`.

use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};

use crate::cli::{EXIT_FAIL, EXIT_PASS, EXIT_USAGE, Global, RecordArgs};
use crate::manifest::{LOCK_FILE, Lock, MANIFEST_FILE, Manifest};
use crate::model::{CASES_FILE, Case, OriginalOutcome, Value, write_cases};
use crate::{domain, drivers, report};

/// Implements the `record` subcommand.
pub fn run(global: &Global, args: &RecordArgs) -> Result<i32> {
    run_with_timeout(global, args, drivers::DEFAULT_TIMEOUT)
}

/// Runs recording with an explicit base driver timeout; each pass gets
/// [`drivers::batch_timeout`]`(base, inputs)`.
pub fn run_with_timeout(global: &Global, args: &RecordArgs, base: Duration) -> Result<i32> {
    let dir = global.dir.as_deref().unwrap_or_else(|| Path::new("."));
    let manifest = match Manifest::load(dir) {
        Ok(manifest) => manifest,
        Err(err) => {
            eprintln!("error: {err:#}");
            return Ok(EXIT_USAGE);
        }
    };

    if !args.exhaustive && args.cases == 0 {
        eprintln!("error: --cases must be at least 1");
        return Ok(EXIT_USAGE);
    }
    if !args.exhaustive && u128::from(args.cases) > domain::EXHAUSTIVE_LIMIT {
        eprintln!(
            "error: --cases must be at most {} (2^20)",
            domain::EXHAUSTIVE_LIMIT
        );
        return Ok(EXIT_USAGE);
    }

    let original_path = manifest.original_path(dir);
    let original_bytes = match fs::read(&original_path) {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("error: reading original {}: {err}", original_path.display());
            return Ok(EXIT_USAGE);
        }
    };

    let seed = args.seed.unwrap_or(domain::DEFAULT_SEED);
    let inputs = match domain::inputs_for_record(&manifest.sig, args.cases, seed, args.exhaustive) {
        Ok(inputs) => inputs,
        Err(err) => {
            eprintln!("error: {err:#}");
            return Ok(EXIT_USAGE);
        }
    };

    let timeout = drivers::batch_timeout(base, inputs.len());
    let first = match drivers::evaluate_with_timeout(dir, &manifest, &inputs, timeout) {
        Ok(cases) => cases,
        Err(err) => {
            eprintln!("error: original failed during recording: {err:#}");
            return Ok(EXIT_FAIL);
        }
    };

    // Run a second pass in reversed order (or duplicated when there is a single input)
    // to detect both cross-process and in-process stateful nondeterminism.
    let second_inputs: Vec<Vec<Value>> = if inputs.len() == 1 {
        vec![inputs[0].clone(), inputs[0].clone()]
    } else {
        inputs.iter().rev().cloned().collect()
    };

    let second = match drivers::evaluate_with_timeout(dir, &manifest, &second_inputs, timeout) {
        Ok(cases) => cases,
        Err(err) => {
            eprintln!("error: original failed on determinism check: {err:#}");
            return Ok(EXIT_FAIL);
        }
    };

    if inputs.len() == 1 {
        for candidate in &second {
            if candidate != &first[0] {
                eprintln!(
                    "error: nondeterminism detected for {}({}): first run returned {}, second run returned {}",
                    manifest.func,
                    format_args(&first[0].args),
                    format_outcome(&first[0].outcome),
                    format_outcome(&candidate.outcome),
                );
                return Ok(EXIT_FAIL);
            }
        }
    } else {
        for (c1, c2) in first.iter().zip(second.iter().rev()) {
            if c1 != c2 {
                eprintln!(
                    "error: nondeterminism detected for {}({}): first run returned {}, second run returned {}",
                    manifest.func,
                    format_args(&c1.args),
                    format_outcome(&c1.outcome),
                    format_outcome(&c2.outcome),
                );
                return Ok(EXIT_FAIL);
            }
        }
    }

    let driver = drivers::driver_bytes(manifest.lang);
    let lock = Lock::for_cases(&first, &original_bytes, &manifest.sig, driver, seed)?;

    let cases_path = dir.join(CASES_FILE);
    let lock_path = dir.join(LOCK_FILE);
    write_cases(&cases_path, &first)?;
    lock.save(&lock_path)?;

    let ok_count = first
        .iter()
        .filter(|c| matches!(c.outcome, OriginalOutcome::Ok(_)))
        .count();
    let error_count = first.len() - ok_count;
    if let Some(warning) = all_errors_warning(&first) {
        eprintln!("warning: {warning}");
    }
    let exhaustive =
        args.exhaustive || domain::domain_size(&manifest.sig) == Some(first.len() as u128);

    if global.json {
        println!(
            "{}",
            serde_json::json!({
                "total_cases": first.len(),
                "ok_cases": ok_count,
                "error_cases": error_count,
                "seed": seed,
                "exhaustive": exhaustive,
                "cases_file": cases_path,
                "lock_file": lock_path,
                "honesty": [
                    "recorded cases only suggest contracts",
                    report::NOT_PROVED,
                ],
            })
        );
    } else {
        println!(
            "Recorded {} cases ({} ok, {} error, seed {}) to {}",
            first.len(),
            ok_count,
            error_count,
            seed,
            cases_path.display()
        );
        println!(
            "note: recorded cases only suggest contracts; {}",
            report::NOT_PROVED
        );
    }

    Ok(EXIT_PASS)
}

/// Recomputes the recording lock from current files on disk and returns any stale input names.
pub fn check_lock(dir: &Path, manifest: &Manifest) -> Result<Vec<&'static str>> {
    let lock = Lock::load(dir)?;
    let cases_path = dir.join(CASES_FILE);
    let cases_bytes =
        fs::read(&cases_path).with_context(|| format!("reading {}", cases_path.display()))?;
    let original_path = manifest.original_path(dir);
    let original_bytes =
        fs::read(&original_path).with_context(|| format!("reading {}", original_path.display()))?;
    let current = Lock::new(
        &cases_bytes,
        &original_bytes,
        &manifest.sig,
        drivers::driver_bytes(manifest.lang),
        lock.seed,
    );
    Ok(lock.stale_fields(&current))
}

/// Describes a recording in which every case is an error: any port that always fails matches it.
fn all_errors_warning(cases: &[Case]) -> Option<String> {
    let OriginalOutcome::Error(first) = &cases.first()?.outcome else {
        return None;
    };
    cases
        .iter()
        .all(|c| matches!(c.outcome, OriginalOutcome::Error(_)))
        .then(|| {
            format!(
                "all {} cases are errors (first: {first:?}); check `sig` and `fn` in {MANIFEST_FILE}",
                cases.len()
            )
        })
}

fn format_args(args: &[Value]) -> String {
    args.iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_outcome(outcome: &OriginalOutcome) -> String {
    match outcome {
        OriginalOutcome::Ok(value) => format!("ok({value})"),
        OriginalOutcome::Error(err) => format!("error({err:?})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, HashSet};
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use crate::manifest::SourceLang;
    use crate::model::read_cases;

    fn write_project(
        dir: &Path,
        lang: SourceLang,
        file: &str,
        func: &str,
        sig: &str,
        contents: &str,
    ) -> Manifest {
        let original = dir.join(file);
        if let Some(parent) = original.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&original, contents).unwrap();
        let manifest = Manifest {
            lang,
            file: PathBuf::from(file),
            func: func.to_owned(),
            sig: sig.parse().unwrap(),
            port: Default::default(),
            worker: None,
            workers: BTreeMap::new(),
        };
        manifest.create(dir).unwrap();
        manifest
    }

    fn global_for(dir: &Path) -> Global {
        Global {
            dir: Some(dir.to_path_buf()),
            worker: None,
            json: false,
        }
    }

    #[test]
    fn record_python_div_writes_ok_and_error_cases_and_valid_lock() {
        let temp = tempfile::tempdir().unwrap();
        let manifest = write_project(
            temp.path(),
            SourceLang::Python,
            "original/div.py",
            "div",
            "(x: u8, y: u8) -> u8",
            "def div(x, y):\n    return x // y\n",
        );

        let args = RecordArgs {
            cases: 64,
            seed: Some(11),
            exhaustive: false,
        };
        assert_eq!(run(&global_for(temp.path()), &args).unwrap(), EXIT_PASS);

        let cases = read_cases(&temp.path().join(CASES_FILE)).unwrap();
        assert_eq!(cases.len(), 64);
        assert!(
            cases.iter().any(
                |c| matches!(&c.outcome, OriginalOutcome::Error(e) if e == "ZeroDivisionError")
            )
        );
        assert!(
            cases
                .iter()
                .any(|c| matches!(c.outcome, OriginalOutcome::Ok(_)))
        );

        let lock = Lock::load(temp.path()).unwrap();
        assert_eq!(lock.seed, 11);
        assert!(check_lock(temp.path(), &manifest).unwrap().is_empty());
        assert!(!temp.path().join("original/__pycache__").exists());
    }

    fn case(x: u64, outcome: OriginalOutcome) -> Case {
        Case {
            func: "f".to_owned(),
            args: vec![Value::UInt(x)],
            outcome,
        }
    }

    #[test]
    fn warns_when_every_case_is_an_error() {
        let cases = [
            case(0, OriginalOutcome::Error("TypeError".to_owned())),
            case(1, OriginalOutcome::Error("ValueError".to_owned())),
        ];
        let warning = all_errors_warning(&cases).unwrap();
        for part in ["all 2 cases", "TypeError", "`sig`", "`fn`"] {
            assert!(warning.contains(part), "{warning}");
        }
    }

    #[test]
    fn does_not_warn_when_some_case_is_ok() {
        let error = case(0, OriginalOutcome::Error("ZeroDivisionError".to_owned()));
        let ok = case(1, OriginalOutcome::Ok(Value::UInt(1)));
        assert_eq!(all_errors_warning(&[error.clone(), ok.clone()]), None);
        assert_eq!(all_errors_warning(&[ok, error]), None);
        assert_eq!(all_errors_warning(&[]), None);
    }

    #[test]
    fn record_exhaustive_u8_by_u8_writes_65536_unique_cases() {
        let temp = tempfile::tempdir().unwrap();
        let manifest = write_project(
            temp.path(),
            SourceLang::Python,
            "original/max.py",
            "max",
            "(x: u8, y: u8) -> u8",
            "def max(x, y):\n    return x if x >= y else y\n",
        );

        let args = RecordArgs {
            cases: 256,
            seed: Some(0),
            exhaustive: true,
        };
        assert_eq!(run(&global_for(temp.path()), &args).unwrap(), EXIT_PASS);

        let cases = read_cases(&temp.path().join(CASES_FILE)).unwrap();
        assert_eq!(cases.len(), 65_536);
        let unique: HashSet<&Vec<Value>> = cases.iter().map(|c| &c.args).collect();
        assert_eq!(unique.len(), 65_536);
        assert!(check_lock(temp.path(), &manifest).unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn record_cmd_driver_writes_cases_and_valid_lock() {
        let temp = tempfile::tempdir().unwrap();
        let manifest = write_project(
            temp.path(),
            SourceLang::Cmd,
            "original/max.py",
            "max",
            "(x: u8, y: u8) -> u8",
            concat!(
                "#!/usr/bin/env python3\n",
                "import json, sys\n",
                "for line in sys.stdin:\n",
                "    req = json.loads(line)\n",
                "    x, y = req['args']\n",
                "    print(json.dumps({'ok': x if x >= y else y}), flush=True)\n",
            ),
        );
        fs::set_permissions(
            manifest.original_path(temp.path()),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();

        let args = RecordArgs {
            cases: 40,
            seed: Some(5),
            exhaustive: false,
        };
        assert_eq!(run(&global_for(temp.path()), &args).unwrap(), EXIT_PASS);
        let cases = read_cases(&temp.path().join(CASES_FILE)).unwrap();
        assert_eq!(cases.len(), 40);
        assert!(check_lock(temp.path(), &manifest).unwrap().is_empty());
    }

    #[test]
    fn record_exits_one_on_nondeterministic_originals() {
        // 1. Nondeterminism from OS randomness; 16 cases cannot all repeat by chance.
        let temp1 = tempfile::tempdir().unwrap();
        write_project(
            temp1.path(),
            SourceLang::Python,
            "original/rand.py",
            "f",
            "(x: u8) -> u8",
            "import os\ndef f(x):\n    return os.urandom(1)[0]\n",
        );
        let args = RecordArgs {
            cases: 16,
            seed: Some(1),
            exhaustive: false,
        };
        assert_eq!(run(&global_for(temp1.path()), &args).unwrap(), EXIT_FAIL);
        assert!(!temp1.path().join(CASES_FILE).exists());
        assert!(!temp1.path().join(LOCK_FILE).exists());

        // 2. In-process stateful nondeterminism (deterministic initial state, mutable counter).
        let temp2 = tempfile::tempdir().unwrap();
        write_project(
            temp2.path(),
            SourceLang::Python,
            "original/stateful.py",
            "f",
            "(x: u8) -> u8",
            "count = 0\ndef f(x):\n    global count\n    count += 1\n    return (x + count) % 256\n",
        );
        assert_eq!(run(&global_for(temp2.path()), &args).unwrap(), EXIT_FAIL);
        assert!(!temp2.path().join(CASES_FILE).exists());
        assert!(!temp2.path().join(LOCK_FILE).exists());

        // 3. Single-case stateful nondeterminism.
        let temp3 = tempfile::tempdir().unwrap();
        write_project(
            temp3.path(),
            SourceLang::Python,
            "original/single_stateful.py",
            "f",
            "(x: u8) -> u8",
            "count = 0\ndef f(x):\n    global count\n    count += 1\n    return count % 256\n",
        );
        let one_arg = RecordArgs {
            cases: 1,
            seed: Some(1),
            exhaustive: false,
        };
        assert_eq!(run(&global_for(temp3.path()), &one_arg).unwrap(), EXIT_FAIL);
        assert!(!temp3.path().join(CASES_FILE).exists());
    }

    #[test]
    fn record_exits_one_on_crashing_or_timing_out_original() {
        let temp = tempfile::tempdir().unwrap();
        write_project(
            temp.path(),
            SourceLang::Python,
            "original/crash.py",
            "f",
            "(x: u8) -> u8",
            "import sys\ndef f(x):\n    sys.exit(2)\n",
        );
        let args = RecordArgs {
            cases: 8,
            seed: Some(1),
            exhaustive: false,
        };
        assert_eq!(run(&global_for(temp.path()), &args).unwrap(), EXIT_FAIL);
        assert!(!temp.path().join(CASES_FILE).exists());
        assert!(!temp.path().join(LOCK_FILE).exists());

        let hang_dir = tempfile::tempdir().unwrap();
        write_project(
            hang_dir.path(),
            SourceLang::Python,
            "original/hang.py",
            "f",
            "(x: u8) -> u8",
            "def f(x):\n    while True:\n        pass\n",
        );
        assert_eq!(
            run_with_timeout(
                &global_for(hang_dir.path()),
                &args,
                Duration::from_millis(150)
            )
            .unwrap(),
            EXIT_FAIL
        );
        assert!(!hang_dir.path().join(CASES_FILE).exists());
        assert!(!hang_dir.path().join(LOCK_FILE).exists());
    }

    #[test]
    fn edited_original_signature_or_cases_makes_lock_stale() {
        let temp = tempfile::tempdir().unwrap();
        let original_src = "def max(x, y):\n    return x if x >= y else y\n";
        let manifest = write_project(
            temp.path(),
            SourceLang::Python,
            "original/max.py",
            "max",
            "(x: u8, y: u8) -> u8",
            original_src,
        );
        let args = RecordArgs {
            cases: 32,
            seed: Some(9),
            exhaustive: false,
        };
        assert_eq!(run(&global_for(temp.path()), &args).unwrap(), EXIT_PASS);
        assert!(check_lock(temp.path(), &manifest).unwrap().is_empty());

        // Editing the original source makes the lock stale on "original".
        let orig_path = manifest.original_path(temp.path());
        fs::write(
            &orig_path,
            "def max(x, y):\n    return y if y >= x else x\n",
        )
        .unwrap();
        assert_eq!(
            check_lock(temp.path(), &manifest).unwrap(),
            vec!["original"]
        );
        fs::write(&orig_path, original_src).unwrap();
        assert!(check_lock(temp.path(), &manifest).unwrap().is_empty());

        // Editing the signature in rattle-anything.toml makes the lock stale on "signature".
        let manifest_path = temp.path().join(MANIFEST_FILE);
        let manifest_text = fs::read_to_string(&manifest_path).unwrap();
        fs::write(
            &manifest_path,
            manifest_text.replace("(x: u8, y: u8) -> u8", "(x: u16, y: u16) -> u16"),
        )
        .unwrap();
        let edited_manifest = Manifest::load(temp.path()).unwrap();
        assert_eq!(
            check_lock(temp.path(), &edited_manifest).unwrap(),
            vec!["signature"]
        );
        fs::write(&manifest_path, manifest_text).unwrap();

        // Editing cases.jsonl makes the lock stale on "cases".
        let cases_path = temp.path().join(CASES_FILE);
        let mut cases = read_cases(&cases_path).unwrap();
        cases[0].outcome = OriginalOutcome::Ok(Value::UInt(255));
        write_cases(&cases_path, &cases).unwrap();
        assert_eq!(check_lock(temp.path(), &manifest).unwrap(), vec!["cases"]);
    }

    #[test]
    fn record_exits_usage_when_manifest_missing_or_exhaustive_too_large() {
        let temp = tempfile::tempdir().unwrap();
        let args = RecordArgs {
            cases: 16,
            seed: None,
            exhaustive: false,
        };
        assert_eq!(run(&global_for(temp.path()), &args).unwrap(), EXIT_USAGE);

        let large = tempfile::tempdir().unwrap();
        write_project(
            large.path(),
            SourceLang::Python,
            "original/max64.py",
            "max",
            "(x: u64, y: u64) -> u64",
            "def max(x, y):\n    return x if x >= y else y\n",
        );
        let exhaustive_args = RecordArgs {
            cases: 256,
            seed: Some(0),
            exhaustive: true,
        };
        assert_eq!(
            run(&global_for(large.path()), &exhaustive_args).unwrap(),
            EXIT_USAGE
        );
        assert!(!large.path().join(CASES_FILE).exists());

        let zero_args = RecordArgs {
            cases: 0,
            seed: Some(0),
            exhaustive: false,
        };
        assert_eq!(
            run(&global_for(large.path()), &zero_args).unwrap(),
            EXIT_USAGE
        );

        let huge_args = RecordArgs {
            cases: 99_999_999_999_999_999,
            seed: Some(0),
            exhaustive: false,
        };
        assert_eq!(
            run(&global_for(large.path()), &huge_args).unwrap(),
            EXIT_USAGE
        );
        assert!(!large.path().join(CASES_FILE).exists());
    }
}
