// Adapted from rust-anything src/cases.rs (MIT, Copyright (c) 2026 Erkam Yaman). See THIRD_PARTY_NOTICES.md.
//! Shared signatures, recording and harness formats, and contract lifecycle.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Recording filename relative to the project directory.
pub const CASES_FILE: &str = "cases.jsonl";
/// Contract filename relative to the project directory.
pub const CONTRACTS_FILE: &str = "contracts.toml";

/// Types available to the original function and the port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScalarType {
    /// An eight-bit unsigned integer.
    U8,
    /// A sixteen-bit unsigned integer.
    U16,
    /// A thirty-two-bit unsigned integer.
    U32,
    /// A sixty-four-bit unsigned integer.
    U64,
    /// A Boolean.
    Bool,
}

impl ScalarType {
    /// Tests the value's JSON type and, for integers, its width.
    pub fn accepts(self, value: Value) -> bool {
        match (self, value) {
            (Self::U8, Value::UInt(n)) => u8::try_from(n).is_ok(),
            (Self::U16, Value::UInt(n)) => u16::try_from(n).is_ok(),
            (Self::U32, Value::UInt(n)) => u32::try_from(n).is_ok(),
            (Self::U64, Value::UInt(_)) | (Self::Bool, Value::Bool(_)) => true,
            _ => false,
        }
    }

    /// Parses the decimal or Boolean token used by the harness.
    pub fn parse_value(self, token: &str) -> Result<Value> {
        let value = if self == Self::Bool {
            Value::Bool(token.parse().context("expected true or false")?)
        } else {
            ensure!(
                !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_digit()),
                "expected an unsigned decimal integer"
            );
            Value::UInt(
                token
                    .parse()
                    .context("expected an unsigned 64-bit integer")?,
            )
        };
        ensure!(
            self.accepts(value),
            "value {value} is out of range for {self}"
        );
        Ok(value)
    }
}

impl fmt::Display for ScalarType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::U8 => "u8",
            Self::U16 => "u16",
            Self::U32 => "u32",
            Self::U64 => "u64",
            Self::Bool => "bool",
        })
    }
}

impl FromStr for ScalarType {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "u8" => Ok(Self::U8),
            "u16" => Ok(Self::U16),
            "u32" => Ok(Self::U32),
            "u64" => Ok(Self::U64),
            "bool" => Ok(Self::Bool),
            _ => Err(anyhow!(
                "unsupported scalar type {s:?}; expected u8, u16, u32, u64, or bool"
            )),
        }
    }
}

/// A recording value, represented as a JSON unsigned integer or Boolean.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(untagged)]
pub enum Value {
    /// An unsigned integer, with its width determined by the signature.
    UInt(u64),
    /// A Boolean.
    Bool(bool),
}

/// Reads a [`Value`], and says what is supported when a value isn't.
///
/// A derived untagged `Deserialize` only reports "data did not match any
/// variant of untagged enum Value", which doesn't name the problem.
impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ValueVisitor;

        impl serde::de::Visitor<'_> for ValueVisitor {
            type Value = Value;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "an unsigned integer up to {} or a boolean", u64::MAX)
            }

            fn visit_bool<E: serde::de::Error>(self, b: bool) -> Result<Value, E> {
                Ok(Value::Bool(b))
            }

            fn visit_u64<E: serde::de::Error>(self, n: u64) -> Result<Value, E> {
                Ok(Value::UInt(n))
            }

            fn visit_i64<E: serde::de::Error>(self, n: i64) -> Result<Value, E> {
                u64::try_from(n).map(Value::UInt).map_err(|_| {
                    E::custom(format_args!(
                        "negative number {n}: only unsigned integers (u8 to u64) and booleans are supported"
                    ))
                })
            }

            fn visit_f64<E: serde::de::Error>(self, n: f64) -> Result<Value, E> {
                Err(E::custom(format_args!(
                    "{n} is not an unsigned 64-bit integer: write a whole number from 0 to {}, \
                     without a fraction or exponent",
                    u64::MAX
                )))
            }

            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Value, E> {
                Err(E::custom(format_args!(
                    "string {s:?}: write numbers and booleans without quotes"
                )))
            }
        }

        deserializer.deserialize_any(ValueVisitor)
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UInt(n) => n.fmt(f),
            Self::Bool(b) => b.fmt(f),
        }
    }
}

/// A named parameter in signature order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parameter {
    /// Name used in the signature and clauses.
    pub name: String,
    /// The parameter's scalar type.
    pub ty: ScalarType,
}

/// A validated signature, serialized as `(x: u8, y: u8) -> u8`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sig {
    params: Vec<Parameter>,
    result: ScalarType,
}

impl Sig {
    /// Returns the one to three parameters, in call order.
    pub fn params(&self) -> &[Parameter] {
        &self.params
    }

    /// Returns the result type.
    pub fn result(&self) -> ScalarType {
        self.result
    }

    /// Checks the argument count and each argument's type and range.
    pub fn validate_args(&self, args: &[Value]) -> Result<()> {
        ensure!(
            args.len() == self.params.len(),
            "expected {} arguments, got {}",
            self.params.len(),
            args.len()
        );
        for (param, value) in self.params.iter().zip(args) {
            ensure!(
                param.ty.accepts(*value),
                "argument {} ({value}) does not fit {}",
                param.name,
                param.ty
            );
        }
        Ok(())
    }
}

// Rust and Rattle keywords, literals, and the `ensures` result binder.
const RESERVED_NAMES: &[&str] = &[
    "Self", "abstract", "as", "async", "await", "become", "box", "break", "const", "continue",
    "crate", "do", "dyn", "else", "ensures", "enum", "extern", "false", "final", "fn", "for",
    "gen", "if", "impl", "in", "let", "loop", "macro", "match", "mod", "move", "mut", "override",
    "priv", "pub", "ref", "requires", "result", "return", "self", "static", "struct", "super",
    "trait", "true", "try", "type", "typeof", "unsafe", "unsized", "use", "virtual", "where",
    "while", "yield",
];

// Names the port's source checks refuse in some position; a project using one could never pass.
const SCANNED_NAMES: &[&str] = &[
    "cfg",
    "cfg_attr",
    "cfg_match",
    "cfg_select",
    "env",
    "fs",
    "include",
    "include_bytes",
    "include_str",
    "macro_rules",
    "option_env",
    "path",
    "process",
    "std",
];

// Prelude functions used by generated clauses; a parameter must not shadow them.
const PRELUDE_NAMES: &[&str] = &["max", "min"];

/// Accepts a function name usable in generated Rust and Rattle code.
pub(crate) fn is_identifier(name: &str) -> bool {
    let mut bytes = name.bytes();
    name != "_"
        && !RESERVED_NAMES.contains(&name)
        && !SCANNED_NAMES.contains(&name)
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

impl FromStr for Sig {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let (params, result) = s
            .split_once("->")
            .context("expected '(name: type, ...) -> type'")?;
        let params = params.trim();
        let params = params
            .strip_prefix('(')
            .and_then(|inner| inner.strip_suffix(')'))
            .context("expected parenthesized parameters")?
            .trim();
        let params = params.strip_suffix(',').unwrap_or(params);
        let mut parsed: Vec<Parameter> = Vec::new();
        for param in params.split(',') {
            let (name, ty) = param
                .split_once(':')
                .context("expected a named parameter 'name: type'")?;
            let name = name.trim();
            ensure!(
                is_identifier(name) && !PRELUDE_NAMES.contains(&name),
                "invalid parameter name {name:?}"
            );
            ensure!(
                !parsed.iter().any(|param| param.name == name),
                "duplicate parameter name {name:?}"
            );
            parsed.push(Parameter {
                name: name.to_owned(),
                ty: ty.trim().parse()?,
            });
            ensure!(parsed.len() <= 3, "expected one to three parameters");
        }
        Ok(Self {
            params: parsed,
            result: result.trim().parse()?,
        })
    }
}

impl fmt::Display for Sig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("(")?;
        for (index, param) in self.params.iter().enumerate() {
            if index > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{}: {}", param.name, param.ty)?;
        }
        write!(f, ") -> {}", self.result)
    }
}

impl Serialize for Sig {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Sig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// The two outcomes that can be recorded from the original.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OriginalOutcome {
    /// A returned scalar.
    Ok(Value),
    /// An error reported by the original.
    Error(String),
}

/// One original call, represented by one JSON object in the recording.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "CaseFields")]
pub struct Case {
    /// Function name, stored under the `fn` key.
    #[serde(rename = "fn")]
    pub func: String,
    /// Arguments in signature order.
    pub args: Vec<Value>,
    /// Exactly one of the `ok` and `error` keys.
    #[serde(flatten)]
    pub outcome: OriginalOutcome,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaseFields {
    #[serde(rename = "fn")]
    func: String,
    args: Vec<Value>,
    #[serde(default, deserialize_with = "present")]
    ok: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    error: Option<String>,
}

// An absent field defaults to None. A present field must hold its declared type.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

impl TryFrom<CaseFields> for Case {
    type Error = anyhow::Error;

    fn try_from(fields: CaseFields) -> Result<Self> {
        let outcome = match (fields.ok, fields.error) {
            (Some(value), None) => OriginalOutcome::Ok(value),
            (None, Some(error)) => OriginalOutcome::Error(error),
            _ => {
                return Err(anyhow!(
                    "a case must contain exactly one of 'ok' or 'error'"
                ));
            }
        };
        Ok(Self {
            func: fields.func,
            args: fields.args,
            outcome,
        })
    }
}

impl Case {
    /// Decodes one original call from a recording or a command driver response.
    pub fn from_json_line(line: &str) -> serde_json::Result<Self> {
        serde_json::from_str(line)
    }

    /// Encodes one original call without a trailing newline.
    pub fn to_json_line(&self) -> serde_json::Result<String> {
        serde_json::to_string(self)
    }

    /// Checks the function name and all scalars against the manifest signature.
    pub fn validate(&self, func: &str, sig: &Sig) -> Result<()> {
        ensure!(
            self.func == func,
            "expected function {func:?}, got {:?}",
            self.func
        );
        sig.validate_args(&self.args)?;
        if let OriginalOutcome::Ok(value) = self.outcome {
            ensure!(
                sig.result().accepts(value),
                "result {value} does not fit {}",
                sig.result()
            );
        }
        Ok(())
    }
}

/// A port invocation result as seen by the replay runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    /// The harness returned a scalar.
    Ok(Value),
    /// The guard refused the arguments.
    Skip,
    /// The port panicked, including on arithmetic overflow (SIGILL).
    Abort,
    /// The port overflowed its stack (SIGTRAP).
    Overflow,
    /// The invocation exceeded its deadline.
    Timeout,
}

impl Outcome {
    /// Compares a port outcome against the original outcome.
    pub fn matches(self, original: &OriginalOutcome) -> bool {
        match (original, self) {
            (OriginalOutcome::Ok(expected), Self::Ok(actual)) => *expected == actual,
            (OriginalOutcome::Error(_), Self::Skip | Self::Abort) => true,
            _ => false,
        }
    }

    /// Decodes a harness stdout line: `ok VALUE` or `skip`.
    ///
    /// The runner derives abort, overflow, and timeout from process state.
    pub fn from_wire_line(line: &str, result: ScalarType) -> Result<Self> {
        let line = line
            .strip_suffix("\r\n")
            .or_else(|| line.strip_suffix('\n'))
            .unwrap_or(line);
        ensure!(
            !line.contains(['\r', '\n']),
            "expected one harness response line"
        );
        let mut tokens = line.split_ascii_whitespace();
        let outcome = match (tokens.next(), tokens.next()) {
            (Some("ok"), Some(value)) => Self::Ok(result.parse_value(value)?),
            (Some("skip"), None) => Self::Skip,
            _ => return Err(anyhow!("invalid harness response {line:?}")),
        };
        ensure!(tokens.next().is_none(), "invalid harness response {line:?}");
        Ok(outcome)
    }
}

/// Encodes harness stdin as whitespace-separated scalars without the line ending.
pub fn wire_args(args: &[Value]) -> String {
    args.iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The location and role of a clause in a function contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClauseKind {
    /// An input precondition.
    Requires,
    /// An output postcondition.
    Ensures,
}

/// The lifecycle state of a contract clause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClauseStatus {
    /// Suggested by inference.
    Candidate,
    /// Selected by a human for installation.
    Accepted,
    /// Verified by a full proved build on a real worker.
    Proved,
}

/// Evidence that a full proved build of the current contract succeeded on a real worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvedBuild {
    build: String,
    workspace: String,
}

impl ProvedBuild {
    /// Wraps the identifier of a real-worker proved build.
    ///
    /// The proof is bound to [`port_fingerprint`] of the project in `dir` as it is now.
    /// Only the real-worker verdict path may call this; simulated and trial builds must not.
    pub fn real_worker(build: impl Into<String>, dir: &Path) -> Result<Self> {
        let build = build.into();
        ensure!(!build.trim().is_empty(), "proved build id is empty");
        Ok(Self {
            build,
            workspace: port_fingerprint(dir)?,
        })
    }
}

/// SHA-256 of the project's `rattle/port/` tree (sources, specs, proofs and its BUILD file),
/// as [`crate::manifest::tree_sha256`] computes it; the hash of no bytes when it is missing.
/// Finder's `.DS_Store` files are left out, as staging and the gate's `sources` check do.
///
/// A `proved` clause keeps its status only while this matches the value its proof stored.
pub fn port_fingerprint(dir: &Path) -> Result<String> {
    let port = dir.join(crate::scaffold::WORKSPACE_DIR).join("port");
    match fs::symlink_metadata(&port) {
        Ok(_) => crate::manifest::tree_sha256_skipping(&port, &[".DS_Store"]),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(crate::manifest::sha256(b""))
        }
        Err(error) => Err(error).with_context(|| format!("inspecting {}", port.display())),
    }
}

/// The clause digest, build and port fingerprint that justify a `proved` status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    digest: String,
    build: String,
    /// [`port_fingerprint`] when the clause was proved; missing in files from older versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    workspace: Option<String>,
}

/// A named requires or ensures clause and its recording evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ClauseFields")]
pub struct Clause {
    /// Stable identifier used by `accept`.
    pub id: String,
    kind: ClauseKind,
    text: String,
    /// Number of supporting cases, or None for an opaque hand-written clause.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub support: Option<usize>,
    status: ClauseStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    proof: Option<Proof>,
}

// Unknown keys are rejected here because `Clause` deserializes through this struct.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClauseFields {
    id: String,
    kind: ClauseKind,
    text: String,
    #[serde(default)]
    support: Option<usize>,
    status: ClauseStatus,
    #[serde(default)]
    proof: Option<Proof>,
}

impl TryFrom<ClauseFields> for Clause {
    type Error = anyhow::Error;

    // A `proved` status survives only with a proof whose digest matches the clause.
    fn try_from(fields: ClauseFields) -> Result<Self> {
        let digest = clause_digest(fields.kind, &fields.text);
        let proof = fields
            .proof
            .filter(|proof| fields.status == ClauseStatus::Proved && proof.digest == digest);
        let status = match (fields.status, &proof) {
            (ClauseStatus::Proved, None) => ClauseStatus::Accepted,
            (status, _) => status,
        };
        Ok(Self {
            id: fields.id,
            kind: fields.kind,
            text: fields.text,
            support: fields.support,
            status,
            proof,
        })
    }
}

impl ClauseKind {
    /// Returns the Rattle keyword for the clause.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Requires => "requires",
            Self::Ensures => "ensures",
        }
    }
}

fn clause_digest(kind: ClauseKind, text: &str) -> String {
    crate::manifest::sha256(format!("{}\n{text}", kind.as_str()).as_bytes())
}

impl Clause {
    /// Creates an inference candidate with its recording support count.
    pub fn candidate(
        id: impl Into<String>,
        kind: ClauseKind,
        text: impl Into<String>,
        support: usize,
    ) -> Self {
        Self {
            id: id.into(),
            kind,
            text: text.into(),
            support: Some(support),
            status: ClauseStatus::Candidate,
            proof: None,
        }
    }

    /// Whether the clause constrains inputs or results.
    pub fn kind(&self) -> ClauseKind {
        self.kind
    }

    /// Predicate text inside the clause braces.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Returns the clause's current lifecycle state.
    pub fn status(&self) -> ClauseStatus {
        self.status
    }

    /// Moves a candidate to accepted, preserving an already accepted or proved clause.
    pub fn accept(&mut self) {
        if self.status == ClauseStatus::Candidate {
            self.status = ClauseStatus::Accepted;
        }
    }

    /// Marks an accepted clause proved by a full proved build on a real worker.
    pub fn mark_proved(&mut self, build: &ProvedBuild) -> Result<()> {
        ensure!(
            self.status != ClauseStatus::Candidate,
            "clause {:?} must be accepted before it can be marked proved",
            self.id
        );
        self.status = ClauseStatus::Proved;
        self.proof = Some(Proof {
            digest: clause_digest(self.kind, &self.text),
            build: build.build.clone(),
            workspace: Some(build.workspace.clone()),
        });
        Ok(())
    }

    /// Returns a proved clause to accepted, e.g. after a later proved build fails.
    pub fn demote(&mut self) {
        if self.status == ClauseStatus::Proved {
            self.status = ClauseStatus::Accepted;
        }
        self.proof = None;
    }
}

/// The ordered set stored as `contracts.toml`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ContractSetFields")]
pub struct ContractSet {
    /// Frozen [`ContractSet::accepted_clauses_sha256`] recorded when clauses were accepted.
    ///
    /// None until the first `accept`. A mismatch means an accepted clause was edited.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clauses_sha256: Option<String>,
    /// Frozen [`crate::manifest::tree_sha256`] of `rattle/port/specs/` recorded at `accept`.
    ///
    /// None until the first `accept`. A mismatch means a spec file was added, removed or edited.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub specs_sha256: Option<String>,
    /// Clauses in their deterministic emission order.
    #[serde(default)]
    pub clauses: Vec<Clause>,
}

// Unknown keys are rejected here because `ContractSet` deserializes through this struct.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContractSetFields {
    #[serde(default)]
    clauses_sha256: Option<String>,
    #[serde(default)]
    specs_sha256: Option<String>,
    #[serde(default)]
    clauses: Vec<Clause>,
}

impl TryFrom<ContractSetFields> for ContractSet {
    type Error = anyhow::Error;

    fn try_from(fields: ContractSetFields) -> Result<Self> {
        for (index, clause) in fields.clauses.iter().enumerate() {
            ensure!(
                !fields.clauses[..index]
                    .iter()
                    .any(|other| other.id == clause.id),
                "duplicate clause id {:?}",
                clause.id
            );
        }
        Ok(Self {
            clauses_sha256: fields.clauses_sha256,
            specs_sha256: fields.specs_sha256,
            clauses: fields.clauses,
        })
    }
}

impl ContractSet {
    /// Loads the project's `contracts.toml`.
    ///
    /// A `proved` clause whose proof was made for another port tree, or that predates port
    /// fingerprints, is loaded as accepted.
    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join(CONTRACTS_FILE);
        let text =
            fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
        let mut set: Self =
            toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        if set
            .clauses
            .iter()
            .any(|clause| clause.status == ClauseStatus::Proved)
        {
            let current = port_fingerprint(dir).ok();
            for clause in &mut set.clauses {
                let bound = clause
                    .proof
                    .as_ref()
                    .is_some_and(|proof| proof.workspace.is_some() && proof.workspace == current);
                if !bound {
                    clause.demote();
                }
            }
        }
        Ok(set)
    }

    /// Atomically writes the set as TOML with a trailing newline to `path`, the file itself.
    pub fn save(&self, path: &Path) -> Result<()> {
        let mut text =
            toml::to_string(self).with_context(|| format!("serializing {}", path.display()))?;
        if !text.ends_with('\n') {
            text.push('\n');
        }
        write_atomic(path, text.as_bytes())
    }

    /// SHA-256 over the accepted and proved clauses, in order, ignoring ids and evidence.
    ///
    /// The hashed bytes are the compact JSON array `[["KIND","TEXT"],...]`.
    pub fn accepted_clauses_sha256(&self) -> String {
        let accepted: Vec<(&str, &str)> = self
            .clauses
            .iter()
            .filter(|clause| clause.status != ClauseStatus::Candidate)
            .map(|clause| (clause.kind.as_str(), clause.text.as_str()))
            .collect();
        let json = serde_json::to_vec(&accepted).expect("string pairs always serialize");
        crate::manifest::sha256(&json)
    }
}

/// Encodes a recording exactly as [`write_cases`] stores it: one compact JSON object per line,
/// each terminated by `\n`.
pub fn encode_cases(cases: &[Case]) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    for case in cases {
        serde_json::to_writer(&mut data, case).context("encoding a case")?;
        data.push(b'\n');
    }
    Ok(data)
}

/// Reads a recording, rejecting blank and malformed lines with their 1-based line number.
pub fn read_cases(path: &Path) -> Result<Vec<Case>> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    text.split_terminator('\n')
        .enumerate()
        .map(|(index, line)| {
            let number = index + 1;
            ensure!(
                !line.trim().is_empty(),
                "{}:{number}: blank line",
                path.display()
            );
            Case::from_json_line(line)
                .with_context(|| format!("{}:{number}: invalid case", path.display()))
        })
        .collect()
}

/// Atomically writes the bytes produced by [`encode_cases`] to `path`.
pub fn write_cases(path: &Path, cases: &[Case]) -> Result<()> {
    write_atomic(path, &encode_cases(cases)?)
}

/// Replaces `path` with `data` by writing a fresh temporary file in the same directory and
/// renaming it over the target. On failure the previous file, if any, is left untouched.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let name = path
        .file_name()
        .with_context(|| format!("{} has no file name", path.display()))?;
    let mut temp_name = std::ffi::OsString::from(".");
    temp_name.push(name);
    temp_name.push(format!(
        ".tmp-{}-{}",
        process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let temp: PathBuf = path.with_file_name(temp_name);
    let result = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .with_context(|| format!("creating {}", temp.display()))
        .and_then(|mut file| {
            file.write_all(data)
                .and_then(|()| file.sync_all())
                .with_context(|| format!("writing {}", temp.display()))
        })
        .and_then(|()| {
            fs::rename(&temp, path).with_context(|| format!("replacing {}", path.display()))
        });
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sig_round_trips_as_text() {
        for (source, types, result) in [
            (
                "(x: u8, y: u8) -> u8",
                vec![ScalarType::U8, ScalarType::U8],
                ScalarType::U8,
            ),
            (
                "(flag: bool) -> bool",
                vec![ScalarType::Bool],
                ScalarType::Bool,
            ),
            (
                "(a: u16, b: u32, c: u64) -> u64",
                vec![ScalarType::U16, ScalarType::U32, ScalarType::U64],
                ScalarType::U64,
            ),
        ] {
            let sig: Sig = source.parse().unwrap();
            assert_eq!(sig.params().iter().map(|p| p.ty).collect::<Vec<_>>(), types);
            assert_eq!(sig.result(), result);
            assert_eq!(sig.to_string(), source);
            let json = serde_json::to_string(&sig).unwrap();
            assert_eq!(json, format!("\"{source}\""));
            assert_eq!(serde_json::from_str::<Sig>(&json).unwrap(), sig);
        }
        let sig: Sig = " ( x : u8 , y : u8, ) -> u8 ".parse().unwrap();
        assert_eq!(sig.to_string(), "(x: u8, y: u8) -> u8");
        assert_eq!(sig.params()[0].name, "x");
    }

    #[test]
    fn names_the_source_checks_refuse_are_not_identifiers() {
        for name in SCANNED_NAMES {
            assert!(!is_identifier(name), "{name}");
        }
        assert!(is_identifier("max") && is_identifier("configure"));
    }

    #[test]
    fn sig_rejects_invalid_shapes_names_and_types() {
        for source in [
            "() -> u8",
            "(a: u8, b: u8, c: u8, d: u8) -> u8",
            "(x: u8, x: u8) -> u8",
            "(x: u8,, y: u8) -> u8",
            "(x-y: u8) -> u8",
            "(1x: u8) -> u8",
            "(u8) -> u8",
            "(x: i8) -> u8",
            "(x: u8) -> i64",
            "(x: Vec<u8>) -> u8",
            "(x: u8) -> [u8; 1]",
            "(x: String) -> u8",
            "(result: u8) -> u8",
            "(max: u8, y: u8) -> u8",
            "(x: u8, min: u8) -> u8",
            "(fn: u8) -> u8",
            "(self: u8) -> u8",
            "(true: bool) -> bool",
            "(false: bool) -> bool",
            "(cfg: u8) -> u8",
            "(std: u8) -> u8",
            "(path: u8) -> u8",
        ] {
            assert!(source.parse::<Sig>().is_err(), "{source}");
        }
    }

    #[test]
    fn case_wire_keys_and_scalars_round_trip() {
        for line in [
            r#"{"fn":"f","args":[18446744073709551615,true],"ok":false}"#,
            r#"{"fn":"div","args":[4,0],"error":"zero\ndivisor"}"#,
        ] {
            let case = Case::from_json_line(line).unwrap();
            assert_eq!(case.to_json_line().unwrap(), line);
            assert_eq!(
                Case::from_json_line(&case.to_json_line().unwrap()).unwrap(),
                case
            );
        }
    }

    #[test]
    fn rejects_ambiguous_or_unsupported_case_lines() {
        for line in [
            r#"{"fn":"f","args":[1],"ok":1,"error":"extra"}"#,
            r#"{"fn":"f","args":[1],"ok":1,"error":null}"#,
            r#"{"fn":"f","args":[1],"ok":1,"ok":2}"#,
            r#"{"fn":"f","args":[1],"ok":1,"skip":true}"#,
            r#"{"fn":"f","args":[1]}"#,
            r#"{"fn":"f","args":[1],"ok":null}"#,
            r#"{"fn":"f","args":[1],"error":false}"#,
            r#"{"fn":"f","args":[-1],"ok":1}"#,
            r#"{"fn":"f","args":[1.0],"ok":1}"#,
            r#"{"fn":"f","args":[[1]],"ok":1}"#,
        ] {
            assert!(Case::from_json_line(line).is_err(), "{line}");
        }
    }

    #[test]
    fn unsupported_values_say_what_is_supported() {
        for (line, wanted) in [
            (r#"{"fn":"f","args":[0],"ok":-10}"#, "negative number -10"),
            (
                r#"{"fn":"f","args":[1.5],"ok":1}"#,
                "1.5 is not an unsigned 64-bit integer",
            ),
            (
                r#"{"fn":"f","args":[18446744073709551616],"ok":1}"#,
                "is not an unsigned 64-bit integer",
            ),
            (
                r#"{"fn":"f","args":[1],"ok":"5"}"#,
                r#"string "5": write numbers"#,
            ),
            (
                r#"{"fn":"f","args":[1],"ok":null}"#,
                "an unsigned integer up to",
            ),
            (
                r#"{"fn":"f","args":[[1]],"ok":1}"#,
                "an unsigned integer up to",
            ),
        ] {
            let message = format!("{:#}", Case::from_json_line(line).unwrap_err());
            assert!(message.contains(wanted), "{line}: {message}");
            assert!(!message.contains("untagged enum"), "{line}: {message}");
        }
    }

    #[test]
    fn case_validation_checks_name_arity_type_and_width() {
        let sig: Sig = "(x: u8, y: bool) -> u16".parse().unwrap();
        for (line, valid) in [
            (r#"{"fn":"f","args":[255,true],"ok":65535}"#, true),
            (r#"{"fn":"f","args":[255,true],"error":"exception"}"#, true),
            (r#"{"fn":"g","args":[255,true],"ok":65535}"#, false),
            (r#"{"fn":"f","args":[255],"ok":65535}"#, false),
            (r#"{"fn":"f","args":[256,true],"ok":65535}"#, false),
            (r#"{"fn":"f","args":[255,1],"ok":65535}"#, false),
            (r#"{"fn":"f","args":[255,true],"ok":65536}"#, false),
        ] {
            assert_eq!(
                Case::from_json_line(line)
                    .unwrap()
                    .validate("f", &sig)
                    .is_ok(),
                valid
            );
        }
    }

    #[test]
    fn outcome_matching_matrix_and_serde() {
        let port = [
            Outcome::Ok(Value::UInt(3)),
            Outcome::Ok(Value::UInt(4)),
            Outcome::Ok(Value::Bool(true)),
            Outcome::Skip,
            Outcome::Abort,
            Outcome::Overflow,
            Outcome::Timeout,
        ];
        for (original, expected) in [
            (
                OriginalOutcome::Ok(Value::UInt(3)),
                [true, false, false, false, false, false, false],
            ),
            (
                OriginalOutcome::Ok(Value::Bool(true)),
                [false, false, true, false, false, false, false],
            ),
            (
                OriginalOutcome::Error("exception".into()),
                [false, false, false, true, true, false, false],
            ),
        ] {
            assert_eq!(port.map(|actual| actual.matches(&original)), expected);
            let json = serde_json::to_string(&original).unwrap();
            assert_eq!(
                serde_json::from_str::<OriginalOutcome>(&json).unwrap(),
                original
            );
        }
        for (actual, json) in port.into_iter().zip([
            r#"{"ok":3}"#,
            r#"{"ok":4}"#,
            r#"{"ok":true}"#,
            r#""skip""#,
            r#""abort""#,
            r#""overflow""#,
            r#""timeout""#,
        ]) {
            assert_eq!(serde_json::to_string(&actual).unwrap(), json);
            assert_eq!(serde_json::from_str::<Outcome>(json).unwrap(), actual);
        }
    }

    #[test]
    fn harness_wire_uses_whitespace_separated_tokens() {
        assert_eq!(
            wire_args(&[Value::UInt(u64::MAX), Value::Bool(true)]),
            "18446744073709551615 true"
        );
        assert_eq!(
            Outcome::from_wire_line("ok 255\r\n", ScalarType::U8).unwrap(),
            Outcome::Ok(Value::UInt(255))
        );
        assert_eq!(
            Outcome::from_wire_line("ok true", ScalarType::Bool).unwrap(),
            Outcome::Ok(Value::Bool(true))
        );
        assert_eq!(
            Outcome::from_wire_line("skip\n", ScalarType::U8).unwrap(),
            Outcome::Skip
        );
        for line in [
            "ok", "ok 256", "ok -1", "ok +1", "ok 1 2", "ok\n1", "skip 1", "abort", "timeout",
            "overflow",
        ] {
            assert!(
                Outcome::from_wire_line(line, ScalarType::U8).is_err(),
                "{line}"
            );
        }
    }

    #[test]
    fn contracts_toml_preserves_lifecycle_and_evidence() {
        let mut clause = Clause::candidate("max", ClauseKind::Ensures, "result ≡ max x y", 256);
        let temp = tempfile::tempdir().unwrap();
        let build = ProvedBuild::real_worker("build-1", temp.path()).unwrap();
        assert!(clause.mark_proved(&build).is_err());
        for status in [
            ClauseStatus::Candidate,
            ClauseStatus::Accepted,
            ClauseStatus::Proved,
        ] {
            assert_eq!(clause.status(), status);
            let set = ContractSet {
                clauses: vec![clause.clone()],
                ..ContractSet::default()
            };
            let text = toml::to_string(&set).unwrap();
            assert!(text.contains("[[clauses]]"));
            fs::write(temp.path().join(CONTRACTS_FILE), text).unwrap();
            assert_eq!(ContractSet::load(temp.path()).unwrap(), set);
            match status {
                ClauseStatus::Candidate => clause.accept(),
                ClauseStatus::Accepted => clause.mark_proved(&build).unwrap(),
                ClauseStatus::Proved => {
                    clause.accept();
                    clause.mark_proved(&build).unwrap();
                    assert_eq!(clause.status(), ClauseStatus::Proved);
                }
            }
        }
        let opaque: ContractSet = toml::from_str(
            "[[clauses]]\nid = 'domain'\nkind = 'requires'\ntext = 'y ≢ 0'\nstatus = 'accepted'\n",
        )
        .unwrap();
        assert_eq!(opaque.clauses[0].support, None);
    }

    #[test]
    fn proved_status_needs_matching_evidence() {
        let forged: ContractSet = toml::from_str(
            "[[clauses]]\nid = 'a'\nkind = 'requires'\ntext = '0 ≡ 1'\nstatus = 'proved'\n",
        )
        .unwrap();
        assert_eq!(forged.clauses[0].status(), ClauseStatus::Accepted);
        assert!(!toml::to_string(&forged).unwrap().contains("proved"));

        let mut clause = Clause::candidate("max", ClauseKind::Ensures, "result ≡ max x y", 256);
        clause.accept();
        clause
            .mark_proved(&ProvedBuild::real_worker("build-1", Path::new("/nonexistent")).unwrap())
            .unwrap();
        let text = toml::to_string(&ContractSet {
            clauses: vec![clause.clone()],
            ..ContractSet::default()
        })
        .unwrap();
        let edited: ContractSet =
            toml::from_str(&text.replace("result ≡ max x y", "result ≡ min x y")).unwrap();
        assert_eq!(edited.clauses[0].status(), ClauseStatus::Accepted);
        let rekinded: ContractSet =
            toml::from_str(&text.replace("\"ensures\"", "\"requires\"")).unwrap();
        assert_eq!(rekinded.clauses[0].status(), ClauseStatus::Accepted);

        clause.demote();
        assert_eq!(clause.status(), ClauseStatus::Accepted);
        assert!(!toml::to_string(&clause).unwrap().contains("build-1"));
        assert!(ProvedBuild::real_worker(" ", Path::new("/nonexistent")).is_err());

        let duplicate = toml::from_str::<ContractSet>(
            "[[clauses]]\nid = 'a'\nkind = 'requires'\ntext = 'y ≢ 0'\nstatus = 'accepted'\n\
             [[clauses]]\nid = 'a'\nkind = 'ensures'\ntext = 'x ≤ result'\nstatus = 'accepted'\n",
        );
        assert!(duplicate.is_err());
    }

    #[test]
    fn contract_set_save_round_trips_with_frozen_hashes() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(CONTRACTS_FILE);
        let mut accepted = Clause::candidate("max", ClauseKind::Ensures, "result ≡ max x y", 256);
        accepted.accept();
        let mut set = ContractSet {
            clauses: vec![
                accepted,
                Clause::candidate("lo", ClauseKind::Ensures, "x ≤ result", 256),
            ],
            ..ContractSet::default()
        };
        set.clauses_sha256 = Some(set.accepted_clauses_sha256());
        set.specs_sha256 = Some("0".repeat(64));
        set.save(&path).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.ends_with('\n'));
        assert!(text.starts_with("clauses_sha256 = "));
        assert_eq!(ContractSet::load(temp.path()).unwrap(), set);
        set.save(&path).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 1);

        assert_eq!(
            set.accepted_clauses_sha256(),
            crate::manifest::sha256(r#"[["ensures","result ≡ max x y"]]"#.as_bytes())
        );
        let unaccepted = set.accepted_clauses_sha256();
        set.clauses[1].accept();
        assert_ne!(set.accepted_clauses_sha256(), unaccepted);
        let mut edited = set.clone();
        edited.clauses[0].text = "result ≡ min x y".into();
        assert_ne!(
            edited.accepted_clauses_sha256(),
            set.accepted_clauses_sha256()
        );
        let mut swapped = set.clone();
        swapped.clauses.swap(0, 1);
        assert_ne!(
            swapped.accepted_clauses_sha256(),
            set.accepted_clauses_sha256()
        );
        let mut renamed = set.clone();
        renamed.clauses[0].id = "other".into();
        assert_eq!(
            renamed.accepted_clauses_sha256(),
            set.accepted_clauses_sha256()
        );
    }

    #[test]
    fn contract_files_reject_unknown_keys() {
        for text in [
            "extra = 1\n",
            "[[clauses]]\nid = 'a'\nkind = 'requires'\ntext = 'y ≢ 0'\nstatus = 'accepted'\nnote = 'x'\n",
            "[[clauses]]\nid = 'a'\nkind = 'requires'\ntext = 'y ≢ 0'\nstatus = 'proved'\n\
             [clauses.proof]\ndigest = 'd'\nbuild = 'b'\nextra = 1\n",
        ] {
            assert!(toml::from_str::<ContractSet>(text).is_err(), "{text}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn failed_atomic_write_keeps_previous_file() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(CONTRACTS_FILE);
        let old = ContractSet::default();
        old.save(&path).unwrap();
        let before = fs::read(&path).unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o555)).unwrap();
        let new = ContractSet {
            clauses: vec![Clause::candidate("a", ClauseKind::Requires, "y ≢ 0", 1)],
            ..ContractSet::default()
        };
        let saved = new.save(&path);
        let cases = write_cases(&temp.path().join(CASES_FILE), &[]);
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(saved.is_err());
        assert!(cases.is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 1);
    }

    #[test]
    fn atomic_write_goes_through_a_temporary_file() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("target");
        fs::write(&path, "old").unwrap();
        // A directory squatting on the rename target makes only the final rename fail.
        let blocked = temp.path().join("blocked");
        fs::create_dir(&blocked).unwrap();
        fs::write(blocked.join("child"), "").unwrap();
        assert!(write_atomic(&blocked, b"new").is_err());
        assert!(blocked.is_dir());
        write_atomic(&path, b"new").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
        let mut names: Vec<_> = fs::read_dir(temp.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["blocked", "target"]);
    }

    #[test]
    fn cases_file_round_trips_and_rejects_bad_lines() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(CASES_FILE);
        let cases = vec![
            Case::from_json_line(r#"{"fn":"div","args":[4,2],"ok":2}"#).unwrap(),
            Case::from_json_line(r#"{"fn":"div","args":[4,0],"error":"zero"}"#).unwrap(),
        ];
        write_cases(&path, &cases).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert_eq!(
            bytes,
            concat!(
                "{\"fn\":\"div\",\"args\":[4,2],\"ok\":2}\n",
                "{\"fn\":\"div\",\"args\":[4,0],\"error\":\"zero\"}\n",
            )
            .as_bytes()
        );
        assert_eq!(bytes, encode_cases(&cases).unwrap());
        assert_eq!(read_cases(&path).unwrap(), cases);
        write_cases(&path, &[]).unwrap();
        assert!(read_cases(&path).unwrap().is_empty());

        for (text, line) in [
            (
                "{\"fn\":\"f\",\"args\":[1],\"ok\":1}\n\n{\"fn\":\"f\",\"args\":[2],\"ok\":2}\n",
                ":2:",
            ),
            ("{\"fn\":\"f\",\"args\":[1],\"ok\":1}\n  \n", ":2:"),
            ("{\"fn\":\"f\",\"args\":[1],\"ok\":1}\ngarbage\n", ":2:"),
            ("{\"fn\":\"f\",\"args\":[1]}\n", ":1:"),
        ] {
            fs::write(&path, text).unwrap();
            let error = format!("{:#}", read_cases(&path).unwrap_err());
            assert!(error.contains(line), "{text:?}: {error}");
        }
    }
}
