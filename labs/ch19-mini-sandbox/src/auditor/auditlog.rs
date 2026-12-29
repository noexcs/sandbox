//! Append-only JSONL audit trail with a SHA-256 hash chain (§19.2 module 4).
//!
//! Every line is a self-contained JSON object:
//! `{"seq":N,"prev":"<hex>","event":"...",...,"hash":"<hex>"}`.
//! `hash = SHA-256(seq | prev | canonical_event_json)`. A tampered line, a
//! deleted line, or a reordered line breaks the chain at the first mismatch.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Genesis `prev` value for the first record.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Audit events emitted by the engine and proxy. The `event` tag stays at the
/// top level of the JSON object (matching the red-team grep in §19.4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event")]
pub enum AuditEvent {
    Start {
        id: String,
        ts: u64,
        backend: String,
    },
    EgressBlocked {
        id: String,
        target: String,
        reason: String,
    },
    SyscallBlocked {
        id: String,
        syscall: String,
        errno: i32,
    },
    CredentialHit {
        id: String,
        placeholder: String,
        target: String,
    },
    MemoryPressure {
        id: String,
        some_avg10: f32,
    },
    Killed {
        id: String,
        cause: String,
    },
    Exit {
        id: String,
        code: i32,
        receipt: Option<String>,
    },
}

/// One hash-chained audit record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub seq: u64,
    pub prev: String,
    #[serde(flatten)]
    pub event: AuditEvent,
    pub hash: String,
}

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("audit io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("audit serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("audit chain broken at line {line}: {reason}")]
    ChainBroken { line: usize, reason: String },
}

/// Result of verifying an audit trail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub records: usize,
    pub head: String,
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn compute_hash(seq: u64, prev: &str, event: &AuditEvent) -> Result<String, AuditError> {
    let event_json = serde_json::to_string(event)?;
    Ok(sha256_hex(format!("{seq}|{prev}|{event_json}").as_bytes()))
}

enum Sink {
    File(File),
    Memory(Vec<String>),
}

struct ChainState {
    seq: u64,
    prev: String,
    sink: Sink,
}

impl ChainState {
    fn lines(&self) -> &[String] {
        match &self.sink {
            Sink::Memory(v) => v,
            Sink::File(_) => &[],
        }
    }
}

/// Thread-safe audit log. Cheap to share as `Arc<AuditLog>`.
pub struct AuditLog {
    path: Option<PathBuf>,
    state: Mutex<ChainState>,
}

impl AuditLog {
    /// Open (or create) a JSONL audit file, resuming an existing valid chain.
    pub fn open(path: &Path) -> Result<Self, AuditError> {
        let existing = match std::fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(AuditError::Io(e)),
        };
        let lines: Vec<String> = existing
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|s| s.to_string())
            .collect();
        let (seq, prev) = if lines.is_empty() {
            (0u64, GENESIS.to_string())
        } else {
            let report = verify_lines(&lines)?;
            (lines.len() as u64, report.head)
        };
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            path: Some(path.to_path_buf()),
            state: Mutex::new(ChainState {
                seq,
                prev,
                sink: Sink::File(file),
            }),
        })
    }

    /// In-memory audit log for tests and dry runs.
    pub fn memory() -> Self {
        Self {
            path: None,
            state: Mutex::new(ChainState {
                seq: 0,
                prev: GENESIS.to_string(),
                sink: Sink::Memory(Vec::new()),
            }),
        }
    }

    /// Append one event, advancing the hash chain only after the write succeeds.
    pub fn emit(&self, event: &AuditEvent) -> Result<AuditRecord, AuditError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| AuditError::Io(std::io::Error::other("audit lock poisoned")))?;
        let seq = state.seq;
        let prev = state.prev.clone();
        let hash = compute_hash(seq, &prev, event)?;
        let record = AuditRecord {
            seq,
            prev: prev.clone(),
            event: event.clone(),
            hash: hash.clone(),
        };
        let line = serde_json::to_string(&record)?;
        match &mut state.sink {
            Sink::File(file) => {
                file.write_all(line.as_bytes())?;
                file.write_all(b"\n")?;
                file.flush()?;
            }
            Sink::Memory(lines) => lines.push(line),
        }
        state.seq = seq + 1;
        state.prev = hash;
        Ok(record)
    }

    /// Current chain head; also serves as the execution receipt (§19.2 module 4).
    pub fn head(&self) -> String {
        match self.state.lock() {
            Ok(s) => s.prev.clone(),
            Err(_) => GENESIS.to_string(),
        }
    }

    /// Number of records emitted by this handle (for a fresh log this is the
    /// total record count).
    pub fn len(&self) -> usize {
        match self.state.lock() {
            Ok(s) => match &s.sink {
                Sink::Memory(v) => v.len(),
                Sink::File(_) => s.seq as usize,
            },
            Err(_) => 0,
        }
    }

    /// True when no records have been emitted.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Snapshot of in-memory lines (empty for file-backed logs, which should be
    /// verified from disk with [`AuditLog::verify_file`]).
    pub fn memory_lines(&self) -> Vec<String> {
        match self.state.lock() {
            Ok(s) => s.lines().to_vec(),
            Err(_) => Vec::new(),
        }
    }

    /// Verify an on-disk JSONL audit trail.
    pub fn verify_file(path: &Path) -> Result<VerifyReport, AuditError> {
        let file = File::open(path)?;
        let reader = std::io::BufReader::new(file);
        let lines: Vec<String> = reader
            .lines()
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter(|l| !l.trim().is_empty())
            .collect();
        verify_lines(&lines)
    }

    /// Path backing this log, when it is file-backed.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}

/// Verify an in-memory list of JSONL lines.
pub fn verify_lines(lines: &[String]) -> Result<VerifyReport, AuditError> {
    let mut expected_prev = GENESIS.to_string();
    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let expected_seq = idx as u64;
        let record: AuditRecord =
            serde_json::from_str(line).map_err(|e| AuditError::ChainBroken {
                line: line_no,
                reason: format!("invalid JSON record: {e}"),
            })?;
        if record.seq != expected_seq {
            return Err(AuditError::ChainBroken {
                line: line_no,
                reason: format!("seq {} != expected {}", record.seq, expected_seq),
            });
        }
        if record.prev != expected_prev {
            return Err(AuditError::ChainBroken {
                line: line_no,
                reason: "prev hash does not match previous record".to_string(),
            });
        }
        let recomputed = compute_hash(record.seq, &record.prev, &record.event)?;
        if record.hash != recomputed {
            return Err(AuditError::ChainBroken {
                line: line_no,
                reason: "record hash mismatch (tampered content)".to_string(),
            });
        }
        expected_prev = record.hash;
    }
    Ok(VerifyReport {
        records: lines.len(),
        head: expected_prev,
    })
}
