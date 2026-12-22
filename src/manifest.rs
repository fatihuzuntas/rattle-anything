//! Project configuration, worker selection, and recording fingerprints.

use std::collections::BTreeMap;
use std::env;
use std::fmt::{self, Write as _};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cli::{EXIT_PASS, EXIT_USAGE, Global, InitArgs, Lang};
use crate::model::{Case, Sig, encode_cases, is_identifier, write_atomic};

/// Project manifest filename.
pub const MANIFEST_FILE: &str = "rattle-anything.toml";
/// Recording lock filename. Its contents are JSON.
pub const LOCK_FILE: &str = "rattle-anything.lock";
/// User configuration path relative to the home directory.
pub const USER_CONFIG: &str = ".config/rattle-anything/config.toml";
/// Environment variable selecting a worker name or kind.
pub const WORKER_ENV: &str = "RATTLE_ANYTHING_WORKER";

/// How to invoke the original function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceLang {
    /// Run a Python function.
    Python,
    /// Run an executable using the JSONL case protocol.
    Cmd,
}

/// A project manifest loaded from `rattle-anything.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// The language or protocol used by the original.
    pub lang: SourceLang,
    /// Original source or executable path, relative to the project if needed.
    pub file: PathBuf,
    /// Function name, stored under `fn`.
    #[serde(rename = "fn")]
    pub func: String,
    /// Signature of the original and the port.
    pub sig: Sig,
    /// Rule attributes for the port's crates, rendered into their generated BUILD files.
    #[serde(default, skip_serializing_if = "PortOptions::is_default")]
    pub port: PortOptions,
    /// Optional default worker for this project.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worker: Option<WorkerConfig>,
    /// Named worker profiles, selected by the CLI or environment.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub workers: BTreeMap<String, WorkerConfig>,
}

impl Manifest {
    /// Loads and validates a project's manifest.
    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join(MANIFEST_FILE);
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(err) if err.kind() == ErrorKind::NotFound => bail!(
                "no {MANIFEST_FILE} in {}. Run `rattle-anything init` or pass -C DIR",
                dir.display()
            ),
            Err(err) => return Err(err).with_context(|| format!("reading {}", path.display())),
        };
        let manifest: Self =
            toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        manifest
            .validate()
            .with_context(|| format!("validating {}", path.display()))?;
        Ok(manifest)
    }

    /// Creates the project directory and writes a new manifest exclusively.
    pub fn create(&self, dir: &Path) -> Result<PathBuf> {
        self.validate()?;
        let data = toml::to_string_pretty(self)?;
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let path = dir.join(MANIFEST_FILE);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .with_context(|| format!("creating {} (it must not already exist)", path.display()))?;
        if let Err(error) = file.write_all(data.as_bytes()) {
            drop(file);
            fs::remove_file(&path).with_context(|| {
                format!(
                    "removing partial manifest {} after write failed: {error}",
                    path.display()
                )
            })?;
            return Err(error).with_context(|| format!("writing {}", path.display()));
        }
        Ok(path)
    }

    /// Resolves the source file relative to the project directory.
    pub fn original_path(&self, dir: &Path) -> PathBuf {
        dir.join(&self.file)
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            is_identifier(&self.func),
            "invalid function name {:?}",
            self.func
        );
        ensure!(
            !self.file.as_os_str().is_empty(),
            "original file path is empty"
        );
        self.port.validate().context("invalid [port] table")
    }
}

/// The axioms of Rattle's logic that a port may allow, as its `axioms` rule attribute.
pub const PORT_AXIOMS: [&str; 2] = ["Prim.Axiom.lem", "Prim.Axiom.ac"];

/// The `[port]` table: Rattle rule attributes that a port may need and cannot write itself,
/// since every BUILD file of the workspace is generated.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortOptions {
    /// Rattle's `const_eval`: the port's constants or statics call into the library, as
    /// `thread_local!` or `AtomicUsize::new(0)` do.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub const_eval: bool,
    /// Rattle's `axioms`: classical axioms that the port's specs and proofs may use. Every
    /// crate that depends on the port lists them too, and the gate's verdict names them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub axioms: Vec<String>,
}

impl PortOptions {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }

    fn validate(&self) -> Result<()> {
        for (index, axiom) in self.axioms.iter().enumerate() {
            ensure!(
                PORT_AXIOMS.contains(&axiom.as_str()),
                "unknown axiom {axiom:?}; a port may allow {}",
                PORT_AXIOMS.join(" and ")
            );
            ensure!(
                !self.axioms[..index].contains(axiom),
                "axiom {axiom:?} is listed twice"
            );
        }
        Ok(())
    }
}

/// Implements the `init` subcommand.
pub fn init(global: &Global, args: &InitArgs) -> Result<i32> {
    let (Some(lang), Some(file), Some(func), Some(sig)) =
        (args.lang, &args.file, &args.func, &args.sig)
    else {
        eprintln!("error: init requires --lang, --file, --fn, and --sig");
        return Ok(EXIT_USAGE);
    };
    let manifest = Manifest {
        lang: match lang {
            Lang::Python => SourceLang::Python,
            Lang::Cmd => SourceLang::Cmd,
        },
        file: file.clone(),
        func: func.clone(),
        sig: sig.parse()?,
        port: PortOptions::default(),
        worker: None,
        workers: BTreeMap::new(),
    };
    let dir = global
        .dir
        .as_deref()
        .map_or_else(|| args.dir.clone(), |base| base.join(&args.dir));
    let path = manifest.create(&dir)?;
    if global.json {
        println!("{}", serde_json::json!({"manifest": path}));
    } else {
        println!("Created {}", path.display());
    }
    Ok(EXIT_PASS)
}

/// Where the toolchain runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkerKind {
    /// A remote toolchain reached over SSH.
    Ssh,
    /// A real toolchain on the local machine.
    Local,
    /// The simulator, which cannot produce a proved verdict.
    Fake,
}

impl WorkerKind {
    /// Returns the backend name used in configuration.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Local => "local",
            Self::Fake => "fake",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "ssh" => Some(Self::Ssh),
            "local" => Some(Self::Local),
            "fake" => Some(Self::Fake),
            _ => None,
        }
    }
}

/// Bazel's checked-proof mode for a real build.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Checked {
    /// Check proofs in the build.
    #[default]
    Off,
    /// Trust prechecked proofs for targets that provide them.
    Take,
}

impl Checked {
    /// Returns the value for Bazel's `--define checked` flag.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Take => "take",
        }
    }
}

/// Fields supported in a `[worker]` configuration table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerConfig {
    /// Toolchain backend.
    pub kind: WorkerKind,
    /// SSH host, optionally including a login name.
    pub host: Option<String>,
    /// Rattle module root, which contains Rattle's MODULE.bazel.
    pub rattle_root: Option<PathBuf>,
    /// Worker directory for staged builds.
    pub workdir: Option<PathBuf>,
    /// Expected revision of the Rattle checkout.
    pub rattle_rev: Option<String>,
    /// Expected sha256 of the bootstrapped compiler, `build/rattle`, which the revision does
    /// not cover. Unset, any compiler is accepted and its digest is recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rattle_sha256: Option<String>,
    /// Invocation timeout in seconds. Defaults to 300.
    #[serde(default = "worker_timeout")]
    pub timeout_s: u64,
    /// Timeout of one Bazel build or trial in seconds. Defaults to 3600: a cold first build
    /// compiles AnTT and checks Rattle's logic and standard library.
    #[serde(default = "build_timeout")]
    pub build_timeout_s: u64,
    /// Checked-proof mode. Defaults to off.
    #[serde(default)]
    pub checked: Checked,
}

const fn worker_timeout() -> u64 {
    300
}

const fn build_timeout() -> u64 {
    3600
}

/// Longest accepted worker timeout, one day.
pub const MAX_WORKER_TIMEOUT_S: u64 = 86_400;

// Values reach ssh argv and remote shell commands, so only a small character set is allowed.
fn check_host(host: &str) -> Result<()> {
    ensure!(
        !host.is_empty()
            && !host.starts_with('-')
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_@".contains(&b)),
        "worker host {host:?} must match [A-Za-z0-9._@-]+ and not start with '-'"
    );
    Ok(())
}

fn check_worker_path(field: &str, path: &Path) -> Result<()> {
    let text = path
        .to_str()
        .with_context(|| format!("worker {field} {} is not UTF-8", path.display()))?;
    ensure!(
        text.starts_with('/')
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
            && !text.split('/').any(|segment| segment == ".."),
        "worker {field} {text:?} must be absolute, match [A-Za-z0-9._/-]+ and hold no '..'"
    );
    Ok(())
}

impl WorkerConfig {
    /// Creates a worker configuration with the default timeout and proof mode.
    pub fn new(kind: WorkerKind) -> Self {
        Self {
            kind,
            host: None,
            rattle_root: None,
            workdir: None,
            rattle_rev: None,
            rattle_sha256: None,
            timeout_s: worker_timeout(),
            build_timeout_s: build_timeout(),
            checked: Checked::default(),
        }
    }

    /// Checks field syntax, the fields an ssh or local worker needs, and the timeout range.
    pub fn validate(&self) -> Result<()> {
        if let Some(host) = &self.host {
            check_host(host)?;
        }
        if let Some(root) = &self.rattle_root {
            check_worker_path("rattle_root", root)?;
        }
        if let Some(workdir) = &self.workdir {
            check_worker_path("workdir", workdir)?;
        }
        if self.kind == WorkerKind::Ssh {
            ensure!(
                self.host.is_some() && self.rattle_root.is_some() && self.workdir.is_some(),
                "an ssh worker needs host, rattle_root and workdir"
            );
        }
        if self.kind == WorkerKind::Local {
            ensure!(
                self.rattle_root.is_some(),
                "a local worker needs rattle_root"
            );
        }
        if let Some(digest) = &self.rattle_sha256 {
            ensure!(
                digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
                "worker rattle_sha256 must be 64 hexadecimal digits, got {digest:?}"
            );
        }
        ensure!(
            (1..=MAX_WORKER_TIMEOUT_S).contains(&self.timeout_s),
            "worker timeout_s must be between 1 and {MAX_WORKER_TIMEOUT_S}, got {}",
            self.timeout_s
        );
        ensure!(
            (1..=MAX_WORKER_TIMEOUT_S).contains(&self.build_timeout_s),
            "worker build_timeout_s must be between 1 and {MAX_WORKER_TIMEOUT_S}, got {}",
            self.build_timeout_s
        );
        Ok(())
    }

    /// The `rattle_rev` a proved build is pinned to: a full 40- or 64-digit hexadecimal
    /// commit hash, compared with the checkout's revision ignoring case.
    ///
    /// Every command checks it before staging a proved build and exits 2 when it fails.
    pub fn proof_pin(&self) -> Result<&str> {
        let pin = self.rattle_rev.as_deref().context(
            "a proved build needs rattle_rev, the full commit hash of the Rattle checkout",
        )?;
        ensure!(
            matches!(pin.len(), 40 | 64) && pin.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "a proved build needs rattle_rev as a full 40- or 64-digit commit hash, got {pin:?}"
        );
        Ok(pin)
    }
}

/// The worker tables of either config file, and all that the user file may hold.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerTables {
    worker: Option<WorkerConfig>,
    #[serde(default)]
    workers: BTreeMap<String, WorkerConfig>,
}

/// The project file as worker resolution reads it. It may lack the keys that [`Manifest`]
/// requires, since `doctor` runs without them, but it may not hold others.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectTables {
    #[serde(rename = "lang")]
    _lang: Option<IgnoredAny>,
    #[serde(rename = "file")]
    _file: Option<IgnoredAny>,
    #[serde(rename = "fn")]
    _func: Option<IgnoredAny>,
    #[serde(rename = "sig")]
    _sig: Option<IgnoredAny>,
    #[serde(rename = "port")]
    _port: Option<IgnoredAny>,
    worker: Option<WorkerConfig>,
    #[serde(default)]
    workers: BTreeMap<String, WorkerConfig>,
}

impl From<ProjectTables> for WorkerTables {
    fn from(file: ProjectTables) -> Self {
        Self {
            worker: file.worker,
            workers: file.workers,
        }
    }
}

impl WorkerTables {
    fn load<T: DeserializeOwned + Into<Self>>(path: &Path) -> Result<Self> {
        let tables: Self = match fs::read_to_string(path) {
            Ok(text) => toml::from_str::<T>(&text)
                .with_context(|| format!("parsing {}", path.display()))?
                .into(),
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", path.display()));
            }
        };
        // A profile named after a backend would let `--worker fake` select another backend.
        if let Some(name) = tables
            .workers
            .keys()
            .find(|name| WorkerKind::from_name(name).is_some())
        {
            bail!(
                "{}: [workers.{name}] uses a reserved backend name; rename the profile",
                path.display()
            );
        }
        Ok(tables)
    }

    fn select(mut self, name: Option<&str>) -> Option<WorkerConfig> {
        let Some(name) = name else {
            return self.worker;
        };
        let kind = WorkerKind::from_name(name);
        self.workers
            .remove(name)
            .or_else(|| self.worker.filter(|worker| Some(worker.kind) == kind))
    }
}

/// The step of worker resolution that decided which worker is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerSource {
    /// The `--worker` flag.
    Flag,
    /// The `RATTLE_ANYTHING_WORKER` environment variable.
    Env,
    /// The project's `rattle-anything.toml` `[worker]` table.
    Project,
    /// The user's `~/.config/rattle-anything/config.toml` `[worker]` table.
    User,
}

impl fmt::Display for WorkerSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Flag => f.write_str("--worker"),
            Self::Env => f.write_str(WORKER_ENV),
            Self::Project => f.write_str(MANIFEST_FILE),
            Self::User => write!(f, "~/{USER_CONFIG}"),
        }
    }
}

/// A selected worker with the name, source and defining file to report to the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedWorker {
    /// Selected profile or backend name; the backend name for a default `[worker]`.
    pub name: String,
    /// The resolution step that chose this worker.
    pub source: WorkerSource,
    /// The file whose table defined the worker; `None` for a backend's built-in defaults.
    pub file: Option<PathBuf>,
    /// The worker's configuration.
    pub config: WorkerConfig,
}

impl ResolvedWorker {
    /// Describes the selection, the defining file, the backend and where it builds, as
    /// `from SOURCE; defined in FILE; kind KIND[, host HOST][, rattle_root ROOT]`.
    pub fn provenance(&self) -> String {
        let mut text = format!("from {}; ", self.source);
        match &self.file {
            Some(file) => write!(text, "defined in {}", file.display()),
            None => write!(text, "built-in {} defaults", self.config.kind.as_str()),
        }
        .expect("writing to a String cannot fail");
        write!(text, "; kind {}", self.config.kind.as_str())
            .expect("writing to a String cannot fail");
        if let Some(host) = &self.config.host {
            write!(text, ", host {host}").expect("writing to a String cannot fail");
        }
        if let Some(root) = &self.config.rattle_root {
            write!(text, ", rattle_root {}", root.display())
                .expect("writing to a String cannot fail");
        }
        text
    }
}

impl fmt::Display for ResolvedWorker {
    /// Formats as `worker: NAME (PROVENANCE)`; see [`ResolvedWorker::provenance`].
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "worker: {} ({})", self.name, self.provenance())
    }
}

/// Resolves a worker from the CLI, environment, project, or user configuration.
///
/// Precedence: the `--worker` flag, then `RATTLE_ANYTHING_WORKER` (empty counts as unset),
/// then the project's `[worker]`, then the user's `[worker]`. A name selects a `[workers.NAME]`
/// profile from the project, then the user file; a backend name may instead select a matching
/// default `[worker]` or that backend's defaults.
pub fn load_worker(dir: &Path, flag: Option<&str>) -> Result<ResolvedWorker> {
    let env_value = match env::var(WORKER_ENV) {
        Ok(name) => Some(name),
        Err(env::VarError::NotPresent) => None,
        Err(error) => return Err(error).context(WORKER_ENV),
    };
    let home = env::var_os("HOME").map(PathBuf::from);
    resolve_worker(dir, home.as_deref(), flag, env_value.as_deref())
}

fn resolve_worker(
    dir: &Path,
    home: Option<&Path>,
    flag: Option<&str>,
    env_value: Option<&str>,
) -> Result<ResolvedWorker> {
    ensure!(flag != Some(""), "--worker is empty");
    let selection = match (flag, env_value.filter(|value| !value.is_empty())) {
        (Some(name), _) => Some((name, WorkerSource::Flag)),
        (None, Some(name)) => Some((name, WorkerSource::Env)),
        (None, None) => None,
    };
    let name = selection.map(|(name, _)| name);
    let project_file = dir.join(MANIFEST_FILE);
    let mut found = WorkerTables::load::<ProjectTables>(&project_file)?
        .select(name)
        .map(|config| (config, WorkerSource::Project, Some(project_file)));
    if found.is_none()
        && let Some(home) = home
    {
        let user_file = home.join(USER_CONFIG);
        found = WorkerTables::load::<WorkerTables>(&user_file)?
            .select(name)
            .map(|config| (config, WorkerSource::User, Some(user_file)));
    }
    if found.is_none() {
        found = name
            .and_then(WorkerKind::from_name)
            .map(|kind| (WorkerConfig::new(kind), WorkerSource::Project, None));
    }
    let (config, file_source, file) = found.ok_or_else(|| match name {
        Some(name) => anyhow!("unknown worker {name:?}"),
        None => anyhow!("no [worker] configured in {MANIFEST_FILE} or ~/{USER_CONFIG}"),
    })?;
    config.validate().context("invalid worker configuration")?;
    let (name, source) = match selection {
        Some((name, source)) => (name.to_owned(), source),
        None => (config.kind.as_str().to_owned(), file_source),
    };
    Ok(ResolvedWorker {
        name,
        source,
        file,
        config,
    })
}

/// Raw SHA-256 rendered as lowercase hexadecimal.
pub fn sha256(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        write!(hex, "{byte:02x}").expect("writing to a String cannot fail");
    }
    hex
}

/// SHA-256 of a directory tree, as frozen in `contracts.toml`'s `specs_sha256`.
///
/// Regular files are listed recursively by `/`-separated relative path in byte order; the
/// hashed text holds one `PATH\0FILE_SHA256\n` line per file. Symlinks and other non-regular
/// entries are rejected, and a missing directory is an error.
pub fn tree_sha256(dir: &Path) -> Result<String> {
    tree_sha256_skipping(dir, &[])
}

/// [`tree_sha256`], leaving out regular files with one of the `skipped` names wherever they
/// are, such as the `.DS_Store` Finder writes and staging never copies.
pub fn tree_sha256_skipping(dir: &Path, skipped: &[&str]) -> Result<String> {
    fn walk(
        dir: &Path,
        prefix: &str,
        skipped: &[&str],
        files: &mut Vec<(String, PathBuf)>,
    ) -> Result<()> {
        let entries = fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))?;
        for entry in entries {
            let entry = entry.with_context(|| format!("reading {}", dir.display()))?;
            let path = entry.path();
            let name = entry.file_name();
            let name = name
                .to_str()
                .with_context(|| format!("{} is not UTF-8", path.display()))?;
            let relative = format!("{prefix}{name}");
            let kind = entry
                .file_type()
                .with_context(|| format!("inspecting {}", path.display()))?;
            if kind.is_dir() {
                walk(&path, &format!("{relative}/"), skipped, files)?;
            } else if kind.is_file() {
                if !skipped.contains(&name) {
                    files.push((relative, path));
                }
            } else {
                return Err(anyhow!("{} is not a regular file", path.display()));
            }
        }
        Ok(())
    }

    let mut files = Vec::new();
    walk(dir, "", skipped, &mut files)?;
    files.sort();
    let mut listing = String::new();
    for (relative, path) in files {
        let data = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        writeln!(listing, "{relative}\0{}", sha256(&data))
            .expect("writing to a String cannot fail");
    }
    Ok(sha256(listing.as_bytes()))
}

/// Fingerprints binding a recording to its inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lock {
    /// SHA-256 of the exact cases.jsonl bytes.
    pub cases_sha256: String,
    /// SHA-256 of the original source or executable.
    pub original_sha256: String,
    /// SHA-256 of the canonical signature string.
    pub signature_sha256: String,
    /// SHA-256 of the recording driver's bytes.
    pub driver_sha256: String,
    /// Seed used by the recording, stored as a JSON unsigned integer.
    pub seed: u64,
    /// SHA-256 of the seed expressed as unsigned decimal UTF-8.
    pub seed_sha256: String,
}

impl Lock {
    /// Computes the recording lock from the exact input bytes and the parsed signature.
    pub fn new(cases: &[u8], original: &[u8], sig: &Sig, driver: &[u8], seed: u64) -> Self {
        Self {
            cases_sha256: sha256(cases),
            original_sha256: sha256(original),
            signature_sha256: sha256(sig.to_string().as_bytes()),
            driver_sha256: sha256(driver),
            seed,
            seed_sha256: sha256(seed.to_string().as_bytes()),
        }
    }

    /// Computes the lock for a recording, hashing exactly the bytes `write_cases` stores.
    pub fn for_cases(
        cases: &[Case],
        original: &[u8],
        sig: &Sig,
        driver: &[u8],
        seed: u64,
    ) -> Result<Self> {
        Ok(Self::new(
            &encode_cases(cases)?,
            original,
            sig,
            driver,
            seed,
        ))
    }

    /// Atomically writes the lock as pretty JSON with a trailing newline to `path`, the file
    /// itself.
    pub fn save(&self, path: &Path) -> Result<()> {
        let mut data = serde_json::to_vec_pretty(self)
            .with_context(|| format!("serializing {}", path.display()))?;
        data.push(b'\n');
        write_atomic(path, &data)
    }

    /// Reads the project's persisted recording lock.
    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join(LOCK_FILE);
        let data = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        serde_json::from_slice(&data).with_context(|| format!("parsing {}", path.display()))
    }

    /// Lists which recording inputs have changed compared with a recomputed lock.
    pub fn stale_fields(&self, current: &Self) -> Vec<&'static str> {
        [
            ("cases", self.cases_sha256 != current.cases_sha256),
            ("original", self.original_sha256 != current.original_sha256),
            (
                "signature",
                self.signature_sha256 != current.signature_sha256,
            ),
            ("driver", self.driver_sha256 != current.driver_sha256),
            (
                "seed",
                self.seed != current.seed || self.seed_sha256 != current.seed_sha256,
            ),
        ]
        .into_iter()
        .filter_map(|(field, differs)| differs.then_some(field))
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Cli, dispatch};
    use clap::Parser;

    #[test]
    fn init_writes_manifest_once() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("project");
        let cli = Cli::try_parse_from([
            "rattle-anything",
            "init",
            dir.to_str().unwrap(),
            "--lang",
            "python",
            "--file",
            "original/max.py",
            "--fn",
            "max",
            "--sig",
            "(x: u8, y: u8) -> u8",
        ])
        .unwrap();
        assert_eq!(dispatch(&cli).unwrap(), EXIT_PASS);
        let path = dir.join(MANIFEST_FILE);
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(
            text,
            concat!(
                "lang = \"python\"\n",
                "file = \"original/max.py\"\n",
                "fn = \"max\"\n",
                "sig = \"(x: u8, y: u8) -> u8\"\n",
            )
        );
        let manifest = Manifest::load(&dir).unwrap();
        assert_eq!(manifest.lang, SourceLang::Python);
        assert_eq!(manifest.original_path(&dir), dir.join("original/max.py"));
        assert_eq!(
            toml::from_str::<Manifest>(&toml::to_string(&manifest).unwrap()).unwrap(),
            manifest
        );

        let error = dispatch(&cli).unwrap_err();
        assert!(error.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == ErrorKind::AlreadyExists)
        }));
        assert_eq!(fs::read_to_string(path).unwrap(), text);
    }

    #[test]
    fn port_table_takes_only_rattles_logic_axioms() {
        let base = "lang = \"python\"\nfile = \"o.py\"\nfn = \"f\"\nsig = \"(x: u8) -> u8\"\n";
        let load = |port: &str| {
            let temp = tempfile::tempdir().unwrap();
            fs::write(temp.path().join(MANIFEST_FILE), format!("{base}{port}")).unwrap();
            Manifest::load(temp.path())
        };
        let manifest =
            load("[port]\nconst_eval = true\naxioms = [\"Prim.Axiom.ac\", \"Prim.Axiom.lem\"]\n")
                .unwrap();
        assert!(manifest.port.const_eval);
        assert_eq!(manifest.port.axioms, ["Prim.Axiom.ac", "Prim.Axiom.lem"]);
        assert_eq!(
            toml::from_str::<Manifest>(&toml::to_string(&manifest).unwrap()).unwrap(),
            manifest
        );
        assert_eq!(load("").unwrap().port, PortOptions::default());
        for (port, message) in [
            ("[port]\naxioms = [\"app::ffi::*\"]\n", "unknown axiom"),
            (
                "[port]\naxioms = [\"Prim.Axiom.lem\", \"Prim.Axiom.lem\"]\n",
                "listed twice",
            ),
            ("[port]\nunproved = [\"io\"]\n", "unknown field"),
        ] {
            let error = format!("{:#}", load(port).unwrap_err());
            assert!(error.contains(message), "{port}: {error}");
        }
    }

    #[test]
    fn init_places_directory_under_global_dir_in_either_order() {
        for global_first in [true, false] {
            let temp = tempfile::tempdir().unwrap();
            let base = temp.path().join("base");
            let base = base.to_str().unwrap();
            let mut args = vec!["rattle-anything"];
            if global_first {
                args.extend(["-C", base, "init", "base"]);
            } else {
                args.extend(["init", "base", "-C", base]);
            }
            args.extend([
                "--lang",
                "python",
                "--file",
                "o.py",
                "--fn",
                "max",
                "--sig",
                "(x: u8, y: u8) -> u8",
            ]);
            let cli = Cli::try_parse_from(args).unwrap();
            assert_eq!(dispatch(&cli).unwrap(), EXIT_PASS);
            assert!(temp.path().join("base/base").join(MANIFEST_FILE).is_file());
            assert!(!temp.path().join("base").join(MANIFEST_FILE).exists());
        }
    }

    #[test]
    fn init_does_not_create_manifest_for_invalid_signature() {
        let temp = tempfile::tempdir().unwrap();
        let cli = Cli::try_parse_from([
            "rattle-anything",
            "init",
            temp.path().to_str().unwrap(),
            "--lang",
            "cmd",
            "--file",
            "original/run",
            "--fn",
            "f",
            "--sig",
            "(x: i8) -> u8",
        ])
        .unwrap();
        assert!(dispatch(&cli).is_err());
        assert!(!temp.path().join(MANIFEST_FILE).exists());
    }

    #[test]
    fn init_rejects_reserved_function_names() {
        for func in ["result", "fn", "self", "true"] {
            let temp = tempfile::tempdir().unwrap();
            let cli = Cli::try_parse_from([
                "rattle-anything",
                "init",
                temp.path().to_str().unwrap(),
                "--lang",
                "python",
                "--file",
                "o.py",
                "--fn",
                func,
                "--sig",
                "(x: u8, y: u8) -> u8",
            ])
            .unwrap();
            assert!(dispatch(&cli).is_err(), "{func}");
            assert!(!temp.path().join(MANIFEST_FILE).exists(), "{func}");
        }
    }

    #[test]
    fn worker_file_fields_and_precedence() {
        let project = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let local_path = project.path().join(MANIFEST_FILE);
        let user_path = home.path().join(USER_CONFIG);
        fs::create_dir_all(user_path.parent().unwrap()).unwrap();
        fs::write(
            &user_path,
            "[worker]\nkind = 'local'\nrattle_root = '/opt/rattle'\n\
             [workers.fast]\nkind = 'local'\nrattle_root = '/opt/rattle'\ntimeout_s = 19\n",
        )
        .unwrap();
        let select = |flag, env| {
            resolve_worker(project.path(), Some(home.path()), flag, env).map(|w| w.config)
        };
        let local = WorkerConfig {
            rattle_root: Some("/opt/rattle".into()),
            ..WorkerConfig::new(WorkerKind::Local)
        };
        assert_eq!(select(None, None).unwrap(), local);
        fs::write(
            &local_path,
            concat!(
                "[worker]\n",
                "kind = 'ssh'\n",
                "host = 'build@example.test'\n",
                "rattle_root = '/opt/rattle/rattle'\n",
                "workdir = '/srv/builds'\n",
                "rattle_rev = '3237c1496bb7566637d2bacf51c67d8c984d4e56'\n",
                "timeout_s = 75\n",
                "build_timeout_s = 7200\n",
                "checked = 'take'\n",
                "rattle_sha256 = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'\n",
                "[workers.fast]\n",
                "kind = 'fake'\n",
            ),
        )
        .unwrap();
        let worker = select(None, None).unwrap();
        assert_eq!(
            worker,
            WorkerConfig {
                kind: WorkerKind::Ssh,
                host: Some("build@example.test".into()),
                rattle_root: Some("/opt/rattle/rattle".into()),
                workdir: Some("/srv/builds".into()),
                rattle_rev: Some("3237c1496bb7566637d2bacf51c67d8c984d4e56".into()),
                rattle_sha256: Some(
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into()
                ),
                timeout_s: 75,
                build_timeout_s: 7200,
                checked: Checked::Take,
            }
        );
        assert_eq!(
            toml::from_str::<WorkerConfig>(&toml::to_string(&worker).unwrap()).unwrap(),
            worker
        );
        assert_eq!(
            select(Some("fast"), None).unwrap(),
            WorkerConfig::new(WorkerKind::Fake)
        );
        assert_eq!(select(Some("ssh"), Some("fast")).unwrap(), worker);
        assert_eq!(
            select(Some("fake"), Some("ssh")).unwrap(),
            WorkerConfig::new(WorkerKind::Fake)
        );
        assert!(select(Some("unknown"), Some("local")).is_err());
        assert_eq!(select(Some("local"), None).unwrap(), local);

        fs::write(local_path, "[worker]\nkind = 'ssh'\nchecked = 'invalid'\n").unwrap();
        assert!(select(None, None).is_err());
    }

    #[test]
    fn worker_config_is_validated_at_load() {
        let ssh = "kind = 'ssh'\nhost = 'build@h.example-1'\nrattle_root = '/opt/rattle/rattle'\n\
                   workdir = '/srv/builds_1'\n";
        for (extra, valid) in [
            ("", true),
            ("timeout_s = 1\n", true),
            ("timeout_s = 86400\n", true),
            ("timeout_s = 0\n", false),
            ("timeout_s = 86401\n", false),
            ("build_timeout_s = 86400\n", true),
            ("build_timeout_s = 0\n", false),
        ] {
            let project = tempfile::tempdir().unwrap();
            fs::write(
                project.path().join(MANIFEST_FILE),
                format!("[worker]\n{ssh}{extra}"),
            )
            .unwrap();
            assert_eq!(
                resolve_worker(project.path(), None, None, None).is_ok(),
                valid,
                "{extra}"
            );
        }
        for (field, value) in [
            ("host", "-oProxyCommand=x"),
            ("host", "a;b"),
            ("host", "a b"),
            ("host", "$(id)"),
            ("host", ""),
            ("rattle_root", "rattle"),
            ("rattle_root", "./rattle"),
            ("rattle_root", "/x/../y"),
            ("rattle_root", "/x/.."),
            ("rattle_root", "/x y"),
            ("workdir", "srv/builds"),
            ("workdir", "/srv/../etc"),
            ("workdir", "/srv;rm"),
            ("workdir", "/srv/$HOME"),
        ] {
            let project = tempfile::tempdir().unwrap();
            let mut table: toml::Table = toml::from_str(ssh).unwrap();
            table.insert(field.into(), value.into());
            fs::write(
                project.path().join(MANIFEST_FILE),
                format!("[worker]\n{table}"),
            )
            .unwrap();
            assert!(
                resolve_worker(project.path(), None, None, None).is_err(),
                "{field} = {value:?}"
            );
        }
        for missing in ["host", "rattle_root", "workdir"] {
            let mut table: toml::Table = toml::from_str(ssh).unwrap();
            table.remove(missing);
            let config: WorkerConfig = toml::from_str(&table.to_string()).unwrap();
            assert!(config.validate().is_err(), "{missing}");
        }
        let mut local = WorkerConfig::new(WorkerKind::Local);
        let error = local.validate().unwrap_err();
        assert!(error.to_string().contains("needs rattle_root"), "{error:#}");
        local.rattle_root = Some("/opt/rattle".into());
        assert!(local.validate().is_ok());
        local.workdir = Some("/srv/a..b".into());
        assert!(local.validate().is_ok());
        local.workdir = Some("relative".into());
        assert!(local.validate().is_err());
        local.workdir = None;
        local.rattle_sha256 = Some("abc".into());
        assert!(local.validate().is_err());
        local.rattle_sha256 = Some("A".repeat(64));
        assert!(local.validate().is_ok());
    }

    #[test]
    fn unknown_keys_are_rejected_and_named() {
        let project = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let project_path = project.path().join(MANIFEST_FILE);
        let user_path = home.path().join(USER_CONFIG);
        fs::create_dir_all(user_path.parent().unwrap()).unwrap();
        let resolve = || resolve_worker(project.path(), Some(home.path()), None, None);

        // Every key of a manifest, so that `ProjectTables` cannot fall behind `Manifest`.
        let full = "lang = 'python'\nfile = 'f.py'\nfn = 'f'\nsig = '(x: u8) -> u8'\n\
                    [port]\nconst_eval = true\n[worker]\nkind = 'fake'\n\
                    [workers.w]\nkind = 'fake'\n";
        fs::write(&project_path, full).unwrap();
        let manifest = Manifest::load(project.path()).unwrap();
        fs::write(&project_path, toml::to_string(&manifest).unwrap()).unwrap();
        assert!(resolve().is_ok());

        for (text, key) in [
            (full.replace("[worker]", "[workr]"), "workr"),
            (format!("sgi = 'x'\n{full}"), "sgi"),
        ] {
            fs::write(&project_path, text).unwrap();
            for error in [
                Manifest::load(project.path()).unwrap_err(),
                resolve().unwrap_err(),
            ] {
                let error = format!("{error:#}");
                assert!(error.contains(&format!("unknown field `{key}`")), "{error}");
                assert!(error.contains(MANIFEST_FILE), "{error}");
            }
        }

        fs::remove_file(&project_path).unwrap();
        for (text, key) in [
            ("[workr]\nkind = 'fake'\n", "workr"),
            // A manifest key has no meaning in the user file.
            ("lang = 'python'\n[worker]\nkind = 'fake'\n", "lang"),
        ] {
            fs::write(&user_path, text).unwrap();
            let error = format!("{:#}", resolve().unwrap_err());
            assert!(error.contains(&format!("unknown field `{key}`")), "{error}");
            assert!(error.contains(&user_path.display().to_string()), "{error}");
        }
    }

    #[test]
    fn example_manifests_load() {
        let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
        let mut loaded = 0;
        for entry in fs::read_dir(examples).unwrap() {
            let dir = entry.unwrap().path();
            if dir.join(MANIFEST_FILE).exists() {
                Manifest::load(&dir).unwrap();
                loaded += 1;
            }
        }
        assert!(loaded >= 3, "{loaded}");
    }

    #[test]
    fn worker_precedence_steps_and_sources() {
        let project = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let user_path = home.path().join(USER_CONFIG);
        fs::create_dir_all(user_path.parent().unwrap()).unwrap();
        let resolve = |flag, env| resolve_worker(project.path(), Some(home.path()), flag, env);
        let shown = |flag, env| resolve(flag, env).unwrap().to_string();

        assert!(resolve(None, None).is_err());
        assert!(resolve(None, Some("")).is_err());
        assert!(resolve(Some(""), Some("fake")).is_err());

        fs::write(
            &user_path,
            "[worker]\nkind = 'local'\nrattle_root = '/opt/rattle'\n[workers.u]\nkind = 'fake'\n",
        )
        .unwrap();
        assert_eq!(
            shown(None, None),
            format!(
                "worker: local (from ~/.config/rattle-anything/config.toml; defined in {}; \
                 kind local, rattle_root /opt/rattle)",
                user_path.display()
            )
        );
        assert_eq!(resolve(None, None).unwrap().source, WorkerSource::User);
        assert_eq!(resolve(None, None).unwrap().file, Some(user_path.clone()));

        fs::write(
            project.path().join(MANIFEST_FILE),
            "[worker]\nkind = 'fake'\n[workers.p]\nkind = 'local'\nrattle_root = '/opt/rattle'\n\
             timeout_s = 5\n",
        )
        .unwrap();
        let project_default = resolve(None, None).unwrap();
        assert_eq!(project_default.source, WorkerSource::Project);
        assert_eq!(project_default.config, WorkerConfig::new(WorkerKind::Fake));
        let project_file = project.path().join(MANIFEST_FILE);
        assert_eq!(
            shown(None, None),
            format!(
                "worker: fake (from rattle-anything.toml; defined in {}; kind fake)",
                project_file.display()
            )
        );
        assert_eq!(shown(None, Some("")), shown(None, None));

        let from_env = resolve(None, Some("p")).unwrap();
        assert_eq!(from_env.source, WorkerSource::Env);
        assert_eq!(from_env.config.timeout_s, 5);
        assert_eq!(
            shown(None, Some("u")),
            format!(
                "worker: u (from RATTLE_ANYTHING_WORKER; defined in {}; kind fake)",
                user_path.display()
            )
        );

        let from_flag = resolve(Some("u"), Some("p")).unwrap();
        assert_eq!(from_flag.source, WorkerSource::Flag);
        assert_eq!(from_flag.config, WorkerConfig::new(WorkerKind::Fake));
        // A project profile shadowing a user profile of the same name is told apart by its file.
        let from_project = format!(
            "worker: p (from --worker; defined in {}; kind local, rattle_root /opt/rattle)",
            project_file.display()
        );
        assert_eq!(shown(Some("p"), Some("u")), from_project);
        assert_eq!(shown(Some("p"), Some("")), from_project);
        // `--worker fake` takes the project's `[worker]` of that kind.
        assert_eq!(
            shown(Some("fake"), None),
            format!(
                "worker: fake (from --worker; defined in {}; kind fake)",
                project_file.display()
            )
        );
    }

    #[test]
    fn backend_names_are_reserved_for_their_backends() {
        let project = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let user_path = home.path().join(USER_CONFIG);
        fs::create_dir_all(user_path.parent().unwrap()).unwrap();
        let resolve = |flag| resolve_worker(project.path(), Some(home.path()), flag, None);
        for reserved in ["fake", "local", "ssh"] {
            let table = format!(
                "[workers.{reserved}]\nkind = 'ssh'\nhost = 'h'\nrattle_root = '/r'\nworkdir = '/w'\n"
            );
            fs::write(project.path().join(MANIFEST_FILE), &table).unwrap();
            let error = resolve(Some("fake")).unwrap_err();
            assert!(
                format!("{error:#}").contains("reserved backend name"),
                "{reserved}: {error:#}"
            );
            fs::remove_file(project.path().join(MANIFEST_FILE)).unwrap();
            fs::write(&user_path, &table).unwrap();
            assert!(resolve(Some("fake")).is_err(), "{reserved}");
            fs::remove_file(&user_path).unwrap();
        }
        let worker = resolve(Some("fake")).unwrap();
        assert_eq!(worker.config.kind, WorkerKind::Fake);
        assert_eq!(worker.file, None);
        assert_eq!(
            worker.to_string(),
            "worker: fake (from --worker; built-in fake defaults; kind fake)"
        );
    }

    #[test]
    fn lock_round_trips_and_detects_each_stale_input() {
        assert_eq!(
            sha256(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let sig: Sig = "(x: u8) -> u8".parse().unwrap();
        let changed_sig: Sig = "(x: u8) -> u16".parse().unwrap();
        let seed = u64::MAX;
        let lock = Lock::new(b"cases", b"source", &sig, b"driver", seed);
        let temp = tempfile::tempdir().unwrap();
        fs::write(
            temp.path().join(LOCK_FILE),
            serde_json::to_vec(&lock).unwrap(),
        )
        .unwrap();
        let loaded = Lock::load(temp.path()).unwrap();
        assert_eq!(loaded, lock);
        assert!(loaded.stale_fields(&lock).is_empty());
        for (changed, field) in [
            (
                Lock::new(b"cases\n", b"source", &sig, b"driver", seed),
                "cases",
            ),
            (
                Lock::new(b"cases", b"modified", &sig, b"driver", seed),
                "original",
            ),
            (
                Lock::new(b"cases", b"source", &changed_sig, b"driver", seed),
                "signature",
            ),
            (
                Lock::new(b"cases", b"source", &sig, b"modified", seed),
                "driver",
            ),
            (Lock::new(b"cases", b"source", &sig, b"driver", 0), "seed"),
        ] {
            assert_eq!(loaded.stale_fields(&changed), [field]);
        }
        let mut edited = loaded.clone();
        edited.seed = 0;
        assert_eq!(edited.stale_fields(&lock), ["seed"]);
    }

    #[test]
    fn lock_save_round_trips_and_hashes_written_cases() {
        let temp = tempfile::tempdir().unwrap();
        let cases_path = temp.path().join(crate::model::CASES_FILE);
        let cases = vec![
            Case::from_json_line(r#"{"fn":"max","args":[1,2],"ok":2}"#).unwrap(),
            Case::from_json_line(r#"{"fn":"max","args":[3,0],"ok":3}"#).unwrap(),
        ];
        crate::model::write_cases(&cases_path, &cases).unwrap();
        let sig: Sig = "(x: u8, y: u8) -> u8".parse().unwrap();
        let lock = Lock::for_cases(&cases, b"source", &sig, b"driver", 7).unwrap();
        assert_eq!(lock.cases_sha256, sha256(&fs::read(&cases_path).unwrap()));

        let lock_path = temp.path().join(LOCK_FILE);
        lock.save(&lock_path).unwrap();
        let text = fs::read_to_string(&lock_path).unwrap();
        assert!(text.ends_with("}\n"));
        assert_eq!(Lock::load(temp.path()).unwrap(), lock);
        lock.save(&lock_path).unwrap();
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), text);
    }

    #[test]
    fn tree_hash_tracks_paths_and_contents() {
        let temp = tempfile::tempdir().unwrap();
        let specs = temp.path().join("specs");
        assert!(tree_sha256(&specs).is_err());
        fs::create_dir_all(specs.join("nested")).unwrap();
        let empty = tree_sha256(&specs).unwrap();
        assert_eq!(empty, sha256(b""));
        fs::write(specs.join("A.antt"), "a").unwrap();
        fs::write(specs.join("nested/B.antt"), "b").unwrap();
        let hash = tree_sha256(&specs).unwrap();
        assert_eq!(
            hash,
            sha256(
                format!(
                    "A.antt\0{}\nnested/B.antt\0{}\n",
                    sha256(b"a"),
                    sha256(b"b")
                )
                .as_bytes()
            )
        );
        fs::write(specs.join("nested/B.antt"), "c").unwrap();
        assert_ne!(tree_sha256(&specs).unwrap(), hash);
        fs::write(specs.join("nested/B.antt"), "b").unwrap();
        fs::rename(specs.join("nested/B.antt"), specs.join("B.antt")).unwrap();
        assert_ne!(tree_sha256(&specs).unwrap(), hash);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(specs.join("A.antt"), specs.join("link")).unwrap();
            assert!(tree_sha256(&specs).is_err());
        }
    }
}
