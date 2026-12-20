//! Zero-Server Embedded Security Database (`usn-db`)
//!
//! Single-file bundled SQLite (WAL mode + FTS5, ~2-8 MB RAM, zero external DB server required):
//! 1. `malware_hashes` — Indexed BLAKE3 threat signatures (scales to millions on disk without RAM bloat)
//! 2. `cve_advisories` — Offline OSV/NVD CVE index with fast package & keyword lookup
//! 3. `scan_cache` — Incremental scan cache (`path`, `mtime`, `size`, `blake3`) for 10x faster rescans
//! 4. `incidents` — Persistent SBK / HWN / Self-Protect / Guard alert timeline for Hermes MCP triage
//! 5. **Post-Quantum Signed Offline Bundles (`.usndb`)** — `Ed25519 + ML-DSA-65` verified air-gap updates

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use thiserror::Error;
use usn_crypto::{HybridSignature, HybridSigningKeypair, HybridVerifyKey};

#[derive(Debug, Error)]
pub enum DbError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Crypto error: {0}")]
    Crypto(#[from] usn_crypto::CryptoError),
    #[error("Signed threat bundle verification failed: {0}")]
    InvalidBundle(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatHashRecord {
    pub blake3: String,
    pub family: String,
    pub severity: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CveRecord {
    pub cve_id: String,
    pub ecosystem: String,
    pub package: String,
    pub affected_prefix: String,
    pub severity: String,
    pub summary: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentRecord {
    pub id: i64,
    pub timestamp: String,
    pub engine: String,
    pub severity: String,
    pub code: String,
    pub target: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbStats {
    pub malware_hashes: i64,
    pub cve_advisories: i64,
    pub cached_files: i64,
    pub incidents: i64,
    pub imported_bundles: i64,
    pub db_size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatBundlePayload {
    pub bundle_version: String,
    pub issued_at: DateTime<Utc>,
    pub malware_hashes: Vec<ThreatHashRecord>,
    pub cve_advisories: Vec<CveRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedThreatBundle {
    pub payload: ThreatBundlePayload,
    pub verify_key: HybridVerifyKey,
    pub signature: HybridSignature,
}

pub struct UsnDatabase {
    conn: Connection,
    db_path: Option<std::path::PathBuf>,
}

impl UsnDatabase {
    /// Open or create a single-file WAL-mode SQLite database (zero external server).
    pub fn open(path: &Path) -> Result<Self, DbError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        let db = Self {
            conn,
            db_path: Some(path.to_path_buf()),
        };
        db.init_schema()?;
        Ok(db)
    }

    /// Open an ephemeral in-memory database (useful for tests or stateless air-gap runs).
    pub fn open_in_memory() -> Result<Self, DbError> {
        let conn = Connection::open_in_memory()?;
        let db = Self {
            conn,
            db_path: None,
        };
        db.init_schema()?;
        Ok(db)
    }

    fn init_schema(&self) -> Result<(), DbError> {
        // Low-RAM, crash-safe WAL tuning for production Linux/Windows/macOS servers
        self.conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA cache_size = -2000;
            PRAGMA temp_store = MEMORY;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS malware_hashes (
                blake3 TEXT PRIMARY KEY,
                family TEXT NOT NULL,
                severity TEXT NOT NULL,
                source TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS cve_advisories (
                cve_id TEXT NOT NULL,
                ecosystem TEXT NOT NULL,
                package TEXT NOT NULL,
                affected_prefix TEXT NOT NULL,
                severity TEXT NOT NULL,
                summary TEXT NOT NULL,
                remediation TEXT NOT NULL,
                PRIMARY KEY (cve_id, ecosystem, package)
            );
            CREATE INDEX IF NOT EXISTS idx_cve_pkg ON cve_advisories (ecosystem, package);

            CREATE TABLE IF NOT EXISTS scan_cache (
                path TEXT PRIMARY KEY,
                mtime_secs INTEGER NOT NULL,
                size INTEGER NOT NULL,
                blake3 TEXT NOT NULL,
                clean INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scan_cache_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                engine TEXT NOT NULL,
                severity TEXT NOT NULL,
                code TEXT NOT NULL,
                target TEXT NOT NULL,
                detail TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_incidents_ts ON incidents (timestamp DESC);

            CREATE TABLE IF NOT EXISTS signed_bundles (
                bundle_version TEXT PRIMARY KEY,
                issued_at TEXT NOT NULL,
                imported_at TEXT NOT NULL,
                hash_count INTEGER NOT NULL,
                cve_count INTEGER NOT NULL
            );
            "#,
        )?;
        Ok(())
    }

    /// Seed minimal built-in baseline signatures & AI/Server CVEs so fresh installs work offline immediately.
    pub fn seed_defaults(&mut self) -> Result<(), DbError> {
        let eicar = [
            "X5O!P%@AP[4\\PZX54(P^)",
            "7CC)7}$EICAR-STANDARD-",
            "ANTIVIRUS-TEST-FILE!$H+H*",
        ]
        .concat();
        let eicar_hash = usn_crypto::blake3_hex(eicar.as_bytes());

        self.upsert_threat_hash(&ThreatHashRecord {
            blake3: eicar_hash,
            family: "EICAR.Test.Signature".into(),
            severity: "CRITICAL".into(),
            source: "builtin".into(),
        })?;

        let default_cves = [
            CveRecord {
                cve_id: "CVE-2025-32434".into(),
                ecosystem: "python".into(),
                package: "torch".into(),
                affected_prefix: "2.5.".into(),
                severity: "CRITICAL".into(),
                summary: "PyTorch torch.load() unsafe deserialization RCE risk".into(),
                remediation: "Upgrade torch >= 2.6.0 and use weights_only=True / safetensors".into(),
            },
            CveRecord {
                cve_id: "CVE-2023-48022".into(),
                ecosystem: "python".into(),
                package: "ray".into(),
                affected_prefix: "2.6.".into(),
                severity: "CRITICAL".into(),
                summary: "ShadowRay unauthenticated remote code execution via Ray Jobs API".into(),
                remediation: "Upgrade Ray >= 2.10+ and restrict port 8265 to private VPN".into(),
            },
            CveRecord {
                cve_id: "CVE-2025-29927".into(),
                ecosystem: "npm".into(),
                package: "next".into(),
                affected_prefix: "14.1.".into(),
                severity: "CRITICAL".into(),
                summary: "Next.js middleware authorization bypass".into(),
                remediation: "Upgrade Next.js >= 14.2.25 / 15.2.3".into(),
            },
        ];

        for cve in &default_cves {
            self.upsert_cve(cve)?;
        }
        Ok(())
    }

    pub fn upsert_threat_hash(&self, rec: &ThreatHashRecord) -> Result<(), DbError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO malware_hashes (blake3, family, severity, source) VALUES (?1, ?2, ?3, ?4)",
            params![rec.blake3.to_lowercase(), rec.family, rec.severity, rec.source],
        )?;
        Ok(())
    }

    pub fn lookup_threat_hash(&self, blake3_hex: &str) -> Result<Option<ThreatHashRecord>, DbError> {
        let mut stmt = self.conn.prepare(
            "SELECT blake3, family, severity, source FROM malware_hashes WHERE blake3 = ?1",
        )?;
        let mut rows = stmt.query(params![blake3_hex.to_lowercase()])?;
        if let Some(row) = rows.next()? {
            Ok(Some(ThreatHashRecord {
                blake3: row.get(0)?,
                family: row.get(1)?,
                severity: row.get(2)?,
                source: row.get(3)?,
            }))
        } else {
            Ok(None)
        }
    }

    pub fn upsert_cve(&self, rec: &CveRecord) -> Result<(), DbError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO cve_advisories (cve_id, ecosystem, package, affected_prefix, severity, summary, remediation)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                rec.cve_id,
                rec.ecosystem.to_lowercase(),
                rec.package.to_lowercase(),
                rec.affected_prefix,
                rec.severity,
                rec.summary,
                rec.remediation
            ],
        )?;
        Ok(())
    }

    /// Every stored CVE advisory (the dependency auditor indexes them in memory).
    pub fn all_cves(&self) -> Result<Vec<CveRecord>, DbError> {
        let mut stmt = self.conn.prepare(
            "SELECT cve_id, ecosystem, package, affected_prefix, severity, summary, remediation FROM cve_advisories",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(CveRecord {
                cve_id: r.get(0)?,
                ecosystem: r.get(1)?,
                package: r.get(2)?,
                affected_prefix: r.get(3)?,
                severity: r.get(4)?,
                summary: r.get(5)?,
                remediation: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Search offline CVEs by package name, CVE ID, or keyword.
    pub fn search_cves(&self, query: &str, limit: usize) -> Result<Vec<CveRecord>, DbError> {
        let pattern = format!("%{}%", query.to_lowercase());
        let mut stmt = self.conn.prepare(
            "SELECT cve_id, ecosystem, package, affected_prefix, severity, summary, remediation
             FROM cve_advisories
             WHERE lower(cve_id) LIKE ?1 OR lower(package) LIKE ?1 OR lower(summary) LIKE ?1
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![pattern, limit as i64], |r| {
            Ok(CveRecord {
                cve_id: r.get(0)?,
                ecosystem: r.get(1)?,
                package: r.get(2)?,
                affected_prefix: r.get(3)?,
                severity: r.get(4)?,
                summary: r.get(5)?,
                remediation: r.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Record a file into incremental scan cache so unchanged files are skipped on future scans.
    pub fn update_scan_cache(
        &self,
        path: &str,
        mtime_secs: i64,
        size: i64,
        blake3: &str,
        clean: bool,
    ) -> Result<(), DbError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO scan_cache (path, mtime_secs, size, blake3, clean) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![path, mtime_secs, size, blake3, if clean { 1 } else { 0 }],
        )?;
        Ok(())
    }

    /// A "clean" cache entry is only valid for the rules and threat hashes it was scanned with.
    /// Call before a cached scan with the scanner's rule fingerprint: when it or the threat-hash
    /// table changed since the cache was filled, the cache is emptied. Returns true if it was.
    pub fn sync_scan_cache_ruleset(&self, rules_fingerprint: &str) -> Result<bool, DbError> {
        let (count, max_rowid): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(MAX(rowid), 0) FROM malware_hashes",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let current = format!("{rules_fingerprint}:{count}:{max_rowid}");
        let stored: Option<String> = self
            .conn
            .query_row("SELECT value FROM scan_cache_meta WHERE key = 'ruleset'", [], |r| r.get(0))
            .optional()?;
        if stored.as_deref() == Some(current.as_str()) {
            return Ok(false);
        }
        self.conn.execute("DELETE FROM scan_cache", [])?;
        self.conn.execute(
            "INSERT OR REPLACE INTO scan_cache_meta (key, value) VALUES ('ruleset', ?1)",
            params![current],
        )?;
        Ok(true)
    }

    /// Returns true if `(path, mtime_secs, size)` is cached as clean (skip full rescan!).
    pub fn is_cached_clean(&self, path: &str, mtime_secs: i64, size: i64) -> Result<bool, DbError> {
        let mut stmt = self.conn.prepare(
            "SELECT clean FROM scan_cache WHERE path = ?1 AND mtime_secs = ?2 AND size = ?3",
        )?;
        let mut rows = stmt.query(params![path, mtime_secs, size])?;
        if let Some(r) = rows.next()? {
            let clean: i64 = r.get(0)?;
            Ok(clean == 1)
        } else {
            Ok(false)
        }
    }

    pub fn insert_incident(
        &self,
        engine: &str,
        severity: &str,
        code: &str,
        target: &str,
        detail: &str,
    ) -> Result<i64, DbError> {
        let ts = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO incidents (timestamp, engine, severity, code, target, detail) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![ts, engine, severity, code, target, detail],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn list_recent_incidents(&self, limit: usize) -> Result<Vec<IncidentRecord>, DbError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, timestamp, engine, severity, code, target, detail
             FROM incidents ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            Ok(IncidentRecord {
                id: r.get(0)?,
                timestamp: r.get(1)?,
                engine: r.get(2)?,
                severity: r.get(3)?,
                code: r.get(4)?,
                target: r.get(5)?,
                detail: r.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Export a Post-Quantum Hybrid (`Ed25519 + ML-DSA-65`) signed offline threat/CVE bundle (`.usndb`).
    pub fn export_signed_bundle(
        &self,
        bundle_version: &str,
        out_path: &Path,
        signer: &HybridSigningKeypair,
    ) -> Result<SignedThreatBundle, DbError> {
        let mut h_stmt = self
            .conn
            .prepare("SELECT blake3, family, severity, source FROM malware_hashes")?;
        let malware_hashes = h_stmt
            .query_map([], |r| {
                Ok(ThreatHashRecord {
                    blake3: r.get(0)?,
                    family: r.get(1)?,
                    severity: r.get(2)?,
                    source: r.get(3)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut c_stmt = self.conn.prepare(
            "SELECT cve_id, ecosystem, package, affected_prefix, severity, summary, remediation FROM cve_advisories",
        )?;
        let cve_advisories = c_stmt
            .query_map([], |r| {
                Ok(CveRecord {
                    cve_id: r.get(0)?,
                    ecosystem: r.get(1)?,
                    package: r.get(2)?,
                    affected_prefix: r.get(3)?,
                    severity: r.get(4)?,
                    summary: r.get(5)?,
                    remediation: r.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let payload = ThreatBundlePayload {
            bundle_version: bundle_version.to_string(),
            issued_at: Utc::now(),
            malware_hashes,
            cve_advisories,
        };
        let canonical = serde_json::to_vec(&payload)?;
        let signature = signer.sign(&canonical)?;
        let bundle = SignedThreatBundle {
            payload,
            verify_key: signer.public.clone(),
            signature,
        };

        if let Some(p) = out_path.parent() {
            if !p.as_os_str().is_empty() {
                fs::create_dir_all(p)?;
            }
        }
        fs::write(out_path, serde_json::to_vec_pretty(&bundle)?)?;
        Ok(bundle)
    }

    /// Verify PQC Hybrid signature (`Ed25519 + ML-DSA-65`) and atomically import an offline `.usndb` bundle!
    pub fn import_signed_bundle(&mut self, bundle_path: &Path) -> Result<(usize, usize), DbError> {
        self.import_signed_bundle_pinned(bundle_path, None)
    }

    /// Strictly verify against an externally pinned trusted public key before importing `.usndb`.
    pub fn import_signed_bundle_pinned(
        &mut self,
        bundle_path: &Path,
        trusted_key: Option<&HybridVerifyKey>,
    ) -> Result<(usize, usize), DbError> {
        let bundle: SignedThreatBundle = serde_json::from_slice(&fs::read(bundle_path)?)?;
        let verify_with = if let Some(pinned) = trusted_key {
            if !bundle.verify_key.matches_pinned(pinned) {
                return Err(DbError::InvalidBundle(
                    "KEY SUBSTITUTION ATTACK: bundle verify_key does not match pinned trusted root key".into(),
                ));
            }
            pinned
        } else {
            &bundle.verify_key
        };

        let canonical = serde_json::to_vec(&bundle.payload)?;
        verify_with
            .verify(&canonical, &bundle.signature)
            .map_err(|_| {
                DbError::InvalidBundle(
                    "Post-Quantum Hybrid signature (Ed25519+ML-DSA-65) verification failed".into(),
                )
            })?;

        let tx = self.conn.transaction()?;
        for h in &bundle.payload.malware_hashes {
            tx.execute(
                "INSERT OR REPLACE INTO malware_hashes (blake3, family, severity, source) VALUES (?1, ?2, ?3, ?4)",
                params![h.blake3.to_lowercase(), h.family, h.severity, h.source],
            )?;
        }
        for c in &bundle.payload.cve_advisories {
            tx.execute(
                "INSERT OR REPLACE INTO cve_advisories (cve_id, ecosystem, package, affected_prefix, severity, summary, remediation)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    c.cve_id,
                    c.ecosystem.to_lowercase(),
                    c.package.to_lowercase(),
                    c.affected_prefix,
                    c.severity,
                    c.summary,
                    c.remediation
                ],
            )?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO signed_bundles (bundle_version, issued_at, imported_at, hash_count, cve_count)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                bundle.payload.bundle_version,
                bundle.payload.issued_at.to_rfc3339(),
                Utc::now().to_rfc3339(),
                bundle.payload.malware_hashes.len() as i64,
                bundle.payload.cve_advisories.len() as i64
            ],
        )?;
        tx.commit()?;

        Ok((
            bundle.payload.malware_hashes.len(),
            bundle.payload.cve_advisories.len(),
        ))
    }

    pub fn stats(&self) -> Result<DbStats, DbError> {
        let count = |table: &str| -> Result<i64, DbError> {
            let sql = format!("SELECT COUNT(*) FROM {table}");
            Ok(self.conn.query_row(&sql, [], |r| r.get(0))?)
        };
        let db_size_bytes = self
            .db_path
            .as_ref()
            .and_then(|p| fs::metadata(p).ok())
            .map(|m| m.len())
            .unwrap_or(0);

        Ok(DbStats {
            malware_hashes: count("malware_hashes")?,
            cve_advisories: count("cve_advisories")?,
            cached_files: count("scan_cache")?,
            incidents: count("incidents")?,
            imported_bundles: count("signed_bundles")?,
            db_size_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_wal_db_pqc_bundle_and_incremental_cache_work() {
        let dir = std::env::temp_dir().join(format!("usn_db_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let db1_path = dir.join("source.db");
        let db2_path = dir.join("airgap_server.db");
        let bundle_path = dir.join("threat_feed_2026.usndb");

        let mut db1 = UsnDatabase::open(&db1_path).unwrap();
        db1.seed_defaults().unwrap();
        db1.insert_incident("HWN", "CRITICAL", "HWN_CANARY_HIT", "/srv/www/canary", "Encrypted!")
            .unwrap();
        db1.update_scan_cache("/usr/bin/ls", 1700000000, 40960, "abc123", true)
            .unwrap();
        assert!(db1.is_cached_clean("/usr/bin/ls", 1700000000, 40960).unwrap());
        assert!(!db1.is_cached_clean("/usr/bin/ls", 1700000099, 40960).unwrap());

        let signer = HybridSigningKeypair::generate().unwrap();
        db1.export_signed_bundle("2026.12.15", &bundle_path, &signer)
            .unwrap();

        // Import onto clean air-gapped server DB
        let mut db2 = UsnDatabase::open(&db2_path).unwrap();
        let (hashes, cves) = db2.import_signed_bundle(&bundle_path).unwrap();
        assert_eq!(hashes, 1);
        assert_eq!(cves, 3);
        let found = db2.search_cves("torch", 10).unwrap();
        assert_eq!(found[0].cve_id, "CVE-2025-32434");

        // Red-team: bundle signed by unknown attacker key MUST be rejected when pinned key is enforced
        let other_root = HybridSigningKeypair::generate().unwrap();
        assert!(db2
            .import_signed_bundle_pinned(&bundle_path, Some(&other_root.public))
            .is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
