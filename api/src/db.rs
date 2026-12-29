use crate::config::DbConfig;
use control_shared::{AuditEntry, DeviceRecord, RevokedCert, TelemetrySample};
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio_postgres::config::{Host, SslMode};
use tokio_postgres::{Client, NoTls};
use tokio_postgres_rustls::MakeRustlsConnect;

const SYSTEM_CA_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY,
    cert_subject TEXT,
    cert_serial TEXT,
    cert_issuer TEXT,
    cert_not_after BIGINT,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    canary BOOLEAN NOT NULL DEFAULT FALSE,
    record JSONB NOT NULL,
    updated_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS telemetry_samples (
    id BIGSERIAL PRIMARY KEY,
    device_id TEXT NOT NULL,
    ts BIGINT NOT NULL,
    cpu_percent REAL,
    temp_celsius REAL,
    mem_used_mib BIGINT,
    mem_total_mib BIGINT,
    battery_percent SMALLINT,
    rss_kib BIGINT,
    lat DOUBLE PRECISION,
    lng DOUBLE PRECISION
);
CREATE INDEX IF NOT EXISTS idx_telemetry_device_ts ON telemetry_samples (device_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_telemetry_ts ON telemetry_samples USING BRIN (ts);

CREATE TABLE IF NOT EXISTS audit_log (
    id BIGSERIAL PRIMARY KEY,
    ts BIGINT NOT NULL,
    actor TEXT NOT NULL,
    device_id TEXT NOT NULL,
    action TEXT NOT NULL,
    command_id TEXT,
    ok BOOLEAN,
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log (ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_device_ts ON audit_log (device_id, ts DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_command_id ON audit_log (command_id);

CREATE TABLE IF NOT EXISTS revoked_certs (
    subject TEXT PRIMARY KEY,
    serial TEXT,
    revoked_by TEXT NOT NULL,
    revoked_at BIGINT NOT NULL,
    reason TEXT
);
"#;

/// Choose a time-bucket width (seconds) for history queries so 24h/3d/7d windows return
/// full-range history without truncating older data or transferring 10k+ raw rows.
/// Returns `0` for <=6h (raw 10s-60s samples, <=2160 rows).
pub fn history_bucket_secs(hours: u64) -> u64 {
    match hours {
        0..=6 => 0,
        7..=24 => 60,
        25..=72 => 180,
        _ => 300,
    }
}

/// Reconnectable PostgreSQL client backed by pure-Rust `tokio-postgres` + `rustls` mTLS.
pub struct Db {
    cfg: DbConfig,
    client: RwLock<Option<Arc<Client>>>,
}

impl Db {
    pub async fn connect(cfg: DbConfig) -> Result<Arc<Self>, String> {
        let db = Arc::new(Self {
            cfg,
            client: RwLock::new(None),
        });
        let client = db.establish().await?;
        client
            .batch_execute(SCHEMA_SQL)
            .await
            .map_err(|e| format!("postgres schema migration failed: {e}"))?;
        *db.client.write().await = Some(client);
        Ok(db)
    }

    async fn establish(&self) -> Result<Arc<Client>, String> {
        let mut pg_cfg = build_pg_config(&self.cfg)?;

        if let Some(tls_cfg) = build_db_tls_config(&self.cfg, &pg_cfg)? {
            // Never allow silent downgrade to plaintext when TLS is configured/required.
            pg_cfg.ssl_mode(SslMode::Require);
            let connector = MakeRustlsConnect::new(tls_cfg);
            let (client, conn) = pg_cfg
                .connect(connector)
                .await
                .map_err(|e| format!("postgres TLS connect failed: {e}"))?;
            tokio::spawn(async move {
                if let Err(e) = conn.await {
                    eprintln!("[control-api] postgres TLS connection closed: {e}");
                }
            });
            Ok(Arc::new(client))
        } else {
            let (client, conn) = pg_cfg
                .connect(NoTls)
                .await
                .map_err(|e| format!("postgres connect failed: {e}"))?;
            tokio::spawn(async move {
                if let Err(e) = conn.await {
                    eprintln!("[control-api] postgres connection closed: {e}");
                }
            });
            Ok(Arc::new(client))
        }
    }

    async fn get_client(&self) -> Result<Arc<Client>, String> {
        {
            let guard = self.client.read().await;
            if let Some(ref c) = *guard
                && !c.is_closed()
            {
                return Ok(Arc::clone(c));
            }
        }
        let mut guard = self.client.write().await;
        if let Some(ref c) = *guard
            && !c.is_closed()
        {
            return Ok(Arc::clone(c));
        }
        let fresh = self.establish().await?;
        *guard = Some(Arc::clone(&fresh));
        Ok(fresh)
    }

    pub async fn load_devices(&self) -> Result<Vec<DeviceRecord>, String> {
        let client = self.get_client().await?;
        let rows = client
            .query("SELECT id, record FROM devices ORDER BY id", &[])
            .await
            .map_err(|e| format!("load devices: {e}"))?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let id: String = row.get(0);
            let val: serde_json::Value = row.get(1);
            let mut dev = serde_json::from_value::<DeviceRecord>(val)
                .map_err(|e| format!("corrupt device record '{id}' in postgres: {e}"))?;
            dev.online = false;
            out.push(dev);
        }
        Ok(out)
    }

    /// Upsert a JSON array of `DeviceRecord`s and remove `deleted` devices with their samples.
    pub async fn sync_devices(
        &self,
        records: &serde_json::Value,
        deleted: &[&String],
    ) -> Result<(), String> {
        if records.as_array().is_some_and(|r| !r.is_empty()) {
            self.get_client()
                .await?
                .execute(
                    "INSERT INTO devices (id, cert_subject, cert_serial, cert_issuer, cert_not_after, revoked, canary, record, updated_at)
                     SELECT r->>'id', r->>'cert_subject', r->>'cert_serial', r->>'cert_issuer', (r->>'cert_not_after')::bigint,
                            (r->>'revoked')::boolean, (r->>'canary')::boolean, r, (r->>'last_seen')::bigint
                     FROM jsonb_array_elements($1) AS t(r)
                     ON CONFLICT (id) DO UPDATE SET
                       cert_subject = EXCLUDED.cert_subject,
                       cert_serial = EXCLUDED.cert_serial,
                       cert_issuer = EXCLUDED.cert_issuer,
                       cert_not_after = EXCLUDED.cert_not_after,
                       revoked = EXCLUDED.revoked,
                       canary = EXCLUDED.canary,
                       record = EXCLUDED.record,
                       updated_at = EXCLUDED.updated_at",
                    &[records],
                )
                .await
                .map_err(|e| format!("upsert devices: {e}"))?;
        }
        if !deleted.is_empty() {
            let client = self.get_client().await?;
            for sql in [
                "DELETE FROM devices WHERE id = ANY($1)",
                "DELETE FROM telemetry_samples WHERE device_id = ANY($1)",
            ] {
                client
                    .execute(sql, &[&deleted])
                    .await
                    .map_err(|e| format!("delete devices: {e}"))?;
            }
        }
        Ok(())
    }

    pub async fn insert_telemetry_samples(
        &self,
        samples: &[(String, TelemetrySample)],
    ) -> Result<(), String> {
        fn col<'a, T>(
            samples: &'a [(String, TelemetrySample)],
            f: impl Fn(&'a TelemetrySample) -> T,
        ) -> Vec<T> {
            samples.iter().map(|(_, s)| f(s)).collect()
        }
        if samples.is_empty() {
            return Ok(());
        }
        let ids: Vec<&str> = samples.iter().map(|(id, _)| id.as_str()).collect();
        self.get_client()
            .await?
            .execute(
                "INSERT INTO telemetry_samples (device_id, ts, cpu_percent, temp_celsius, mem_used_mib, mem_total_mib, battery_percent, rss_kib, lat, lng)
                 SELECT * FROM unnest($1::text[], $2::bigint[], $3::real[], $4::real[], $5::bigint[], $6::bigint[], $7::smallint[], $8::bigint[], $9::float8[], $10::float8[])",
                &[
                    &ids,
                    &col(samples, |s| s.ts as i64),
                    &col(samples, |s| s.cpu_percent),
                    &col(samples, |s| s.temp_celsius),
                    &col(samples, |s| s.mem_used_mib.map(|v| v as i64)),
                    &col(samples, |s| s.mem_total_mib.map(|v| v as i64)),
                    &col(samples, |s| s.battery_percent.map(i16::from)),
                    &col(samples, |s| s.rss_kib.map(|v| v as i64)),
                    &col(samples, |s| s.lat),
                    &col(samples, |s| s.lng),
                ],
            )
            .await
            .map_err(|e| format!("insert telemetry samples: {e}"))?;
        Ok(())
    }

    pub async fn query_history(
        &self,
        device_id: &str,
        since_ts: u64,
        bucket_secs: u64,
        limit: i64,
    ) -> Result<Vec<TelemetrySample>, String> {
        let client = self.get_client().await?;
        let since = since_ts.min(i64::MAX as u64) as i64;
        let limit = limit.max(0);
        let rows = if bucket_secs > 0 {
            let bucket = bucket_secs.min(i64::MAX as u64) as i64;
            client
                .query(
                    "SELECT ts, cpu_percent, temp_celsius, mem_used_mib, mem_total_mib, battery_percent, rss_kib, lat, lng
                     FROM (
                       SELECT
                         MAX(ts) AS ts,
                         AVG(cpu_percent)::real AS cpu_percent,
                         AVG(temp_celsius)::real AS temp_celsius,
                         ROUND(AVG(mem_used_mib))::bigint AS mem_used_mib,
                         MAX(mem_total_mib) AS mem_total_mib,
                         ROUND(AVG(battery_percent))::smallint AS battery_percent,
                         ROUND(AVG(rss_kib))::bigint AS rss_kib,
                         (ARRAY_AGG(lat ORDER BY ts DESC, id DESC) FILTER (WHERE lat IS NOT NULL AND lng IS NOT NULL))[1] AS lat,
                         (ARRAY_AGG(lng ORDER BY ts DESC, id DESC) FILTER (WHERE lat IS NOT NULL AND lng IS NOT NULL))[1] AS lng
                       FROM telemetry_samples
                       WHERE device_id = $1 AND ts >= $2
                       GROUP BY (ts / $3)
                       ORDER BY MAX(ts) DESC
                       LIMIT $4
                     ) sub
                     ORDER BY ts ASC",
                    &[&device_id, &since, &bucket, &limit],
                )
                .await
                .map_err(|e| format!("query bucketed history: {e}"))?
        } else {
            client
                .query(
                    "SELECT ts, cpu_percent, temp_celsius, mem_used_mib, mem_total_mib, battery_percent, rss_kib, lat, lng
                     FROM (
                       SELECT ts, cpu_percent, temp_celsius, mem_used_mib, mem_total_mib, battery_percent, rss_kib, lat, lng
                       FROM telemetry_samples
                       WHERE device_id = $1 AND ts >= $2
                       ORDER BY ts DESC
                       LIMIT $3
                     ) sub
                     ORDER BY ts ASC",
                    &[&device_id, &since, &limit],
                )
                .await
                .map_err(|e| format!("query history: {e}"))?
        };

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(TelemetrySample {
                ts: row.get::<_, i64>(0).max(0) as u64,
                cpu_percent: row.get(1),
                temp_celsius: row.get(2),
                mem_used_mib: row.get::<_, Option<i64>>(3).map(|v| v.max(0) as u64),
                mem_total_mib: row.get::<_, Option<i64>>(4).map(|v| v.max(0) as u64),
                battery_percent: row.get::<_, Option<i16>>(5).map(|v| v.clamp(0, 100) as u8),
                rss_kib: row.get::<_, Option<i64>>(6).map(|v| v.max(0) as u64),
                lat: row.get(7),
                lng: row.get(8),
            });
        }
        Ok(out)
    }

    pub async fn prune_old_samples(&self, before_ts: u64) -> Result<(), String> {
        let client = self.get_client().await?;
        let cutoff = before_ts as i64;
        client
            .execute("DELETE FROM telemetry_samples WHERE ts < $1", &[&cutoff])
            .await
            .map_err(|e| format!("prune samples: {e}"))?;
        Ok(())
    }

    pub async fn insert_audit(&self, entry: &AuditEntry) -> Result<u64, String> {
        let client = self.get_client().await?;
        let ts = entry.ts as i64;
        let row = client
            .query_one(
                "INSERT INTO audit_log (ts, actor, device_id, action, command_id, ok, message)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 RETURNING id",
                &[
                    &ts,
                    &entry.actor,
                    &entry.device_id,
                    &entry.action,
                    &entry.command_id,
                    &entry.ok,
                    &entry.message,
                ],
            )
            .await
            .map_err(|e| format!("insert audit: {e}"))?;
        Ok(row.get::<_, i64>(0).max(0) as u64)
    }

    pub async fn update_audit_ack(
        &self,
        command_id: &str,
        device_id: &str,
        ok: bool,
        message: &str,
    ) -> Result<u64, String> {
        let client = self.get_client().await?;
        let affected = client
            .execute(
                "UPDATE audit_log SET ok = $1, message = $2 WHERE command_id = $3 AND device_id = $4 AND ok IS NULL",
                &[&ok, &message, &command_id, &device_id],
            )
            .await
            .map_err(|e| format!("update audit ack: {e}"))?;
        Ok(affected)
    }

    pub async fn query_audit(
        &self,
        device_id: Option<&str>,
        limit: i64,
    ) -> Result<Vec<AuditEntry>, String> {
        let client = self.get_client().await?;
        let rows = if let Some(dev) = device_id {
            client
                .query(
                    "SELECT id, ts, actor, device_id, action, command_id, ok, message
                     FROM audit_log
                     WHERE device_id = $1
                     ORDER BY ts DESC, id DESC
                     LIMIT $2",
                    &[&dev, &limit],
                )
                .await
        } else {
            client
                .query(
                    "SELECT id, ts, actor, device_id, action, command_id, ok, message
                     FROM audit_log
                     ORDER BY ts DESC, id DESC
                     LIMIT $1",
                    &[&limit],
                )
                .await
        }
        .map_err(|e| format!("query audit: {e}"))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(AuditEntry {
                id: row.get::<_, i64>(0).max(0) as u64,
                ts: row.get::<_, i64>(1).max(0) as u64,
                actor: row.get(2),
                device_id: row.get(3),
                action: row.get(4),
                command_id: row.get(5),
                ok: row.get(6),
                message: row.get(7),
            });
        }
        Ok(out)
    }

    pub async fn load_revoked(&self) -> Result<Vec<RevokedCert>, String> {
        let client = self.get_client().await?;
        let rows = client
            .query(
                "SELECT subject, serial, revoked_by, revoked_at, reason FROM revoked_certs",
                &[],
            )
            .await
            .map_err(|e| format!("load revoked_certs: {e}"))?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(RevokedCert {
                subject: row.get(0),
                serial: row.get(1),
                revoked_by: row.get(2),
                revoked_at: row.get::<_, i64>(3).max(0) as u64,
                reason: row.get(4),
            });
        }
        Ok(out)
    }

    pub async fn upsert_revoked(&self, rev: &RevokedCert) -> Result<(), String> {
        let client = self.get_client().await?;
        let ts = rev.revoked_at as i64;
        client
            .execute(
                "INSERT INTO revoked_certs (subject, serial, revoked_by, revoked_at, reason)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (subject) DO UPDATE SET
                   serial = EXCLUDED.serial,
                   revoked_by = EXCLUDED.revoked_by,
                   revoked_at = EXCLUDED.revoked_at,
                   reason = EXCLUDED.reason",
                &[&rev.subject, &rev.serial, &rev.revoked_by, &ts, &rev.reason],
            )
            .await
            .map_err(|e| format!("upsert revoked_certs: {e}"))?;
        Ok(())
    }

    pub async fn remove_revoked(&self, subject: &str) -> Result<(), String> {
        let client = self.get_client().await?;
        client
            .execute("DELETE FROM revoked_certs WHERE subject = $1", &[&subject])
            .await
            .map_err(|e| format!("delete revoked_certs: {e}"))?;
        Ok(())
    }
}

pub fn build_pg_config(cfg: &DbConfig) -> Result<tokio_postgres::Config, String> {
    let mut pg = if let Some(ref url) = cfg.url {
        url.parse::<tokio_postgres::Config>()
            .map_err(|e| format!("invalid CONTROL_DATABASE_URL: {e}"))?
    } else {
        let mut c = tokio_postgres::Config::new();
        if let Some(ref host) = cfg.host {
            c.host(host);
        }
        if let Some(port) = cfg.port {
            c.port(port);
        }
        if let Some(ref dbname) = cfg.name {
            c.dbname(dbname);
        }
        if let Some(ref user) = cfg.user {
            c.user(user);
        }
        if let Some(ref password) = cfg.password {
            c.password(password);
        }
        c
    };
    pg.application_name("control-api");
    pg.connect_timeout(std::time::Duration::from_secs(10));
    Ok(pg)
}

pub fn is_loopback_pg_config(pg: &tokio_postgres::Config) -> bool {
    let hosts = pg.get_hosts();
    !hosts.is_empty()
        && hosts.iter().all(|h| match h {
            Host::Tcp(name) => matches!(name.as_str(), "127.0.0.1" | "localhost" | "::1"),
            #[cfg(unix)]
            Host::Unix(_) => true,
        })
}

fn load_system_ca_roots() -> Option<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for candidate in SYSTEM_CA_PATHS {
        let p = Path::new(candidate);
        let Ok(file) = File::open(p) else {
            continue;
        };
        let mut reader = BufReader::new(file);
        for cert in rustls_pemfile::certs(&mut reader).flatten() {
            let _ = roots.add(cert);
        }
        if !roots.is_empty() {
            return Some(roots);
        }
    }
    None
}

pub fn build_db_tls_config(
    cfg: &DbConfig,
    pg_cfg: &tokio_postgres::Config,
) -> Result<Option<ClientConfig>, String> {
    if cfg.tls_ca.is_none() {
        if cfg.tls_cert.is_some() || cfg.tls_key.is_some() {
            return Err(
                "Postgres mTLS requires --db-tls-ca alongside --db-tls-cert/--db-tls-key"
                    .to_string(),
            );
        }
        let explicit_disable = pg_cfg.get_ssl_mode() == SslMode::Disable;
        if cfg.allow_plaintext || (explicit_disable && is_loopback_pg_config(pg_cfg)) {
            return Ok(None);
        }
        let roots = load_system_ca_roots().ok_or_else(|| {
            "Postgres TLS is required by default, but no --db-tls-ca or system CA bundle was found (pass --db-tls-ca or --db-allow-plaintext for local dev)".to_string()
        })?;
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("db tls versions: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        return Ok(Some(tls));
    }

    let ca_path = cfg.tls_ca.as_ref().unwrap();
    let ca_file =
        File::open(ca_path).map_err(|e| format!("open db_tls_ca {}: {e}", ca_path.display()))?;
    let mut ca_reader = BufReader::new(ca_file);
    let mut roots = RootCertStore::empty();
    let mut loaded_count = 0usize;
    for cert in rustls_pemfile::certs(&mut ca_reader) {
        let cert = cert.map_err(|e| format!("parse db_tls_ca: {e}"))?;
        roots
            .add(cert)
            .map_err(|e| format!("invalid db CA cert: {e}"))?;
        loaded_count += 1;
    }
    if loaded_count == 0 {
        return Err(format!("no CA certificates found in {}", ca_path.display()));
    }

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("db tls versions: {e}"))?
        .with_root_certificates(roots);

    let tls = match (&cfg.tls_cert, &cfg.tls_key) {
        (Some(cert_path), Some(key_path)) => {
            let cf = File::open(cert_path)
                .map_err(|e| format!("open db_tls_cert {}: {e}", cert_path.display()))?;
            let mut cr = BufReader::new(cf);
            let chain: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cr)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("parse db_tls_cert: {e}"))?;

            let kf = File::open(key_path)
                .map_err(|e| format!("open db_tls_key {}: {e}", key_path.display()))?;
            let mut kr = BufReader::new(kf);
            let key = rustls_pemfile::private_key(&mut kr)
                .map_err(|e| format!("parse db_tls_key: {e}"))?
                .ok_or_else(|| "no private key found in db_tls_key PEM".to_string())?;

            builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| format!("build db mTLS config: {e}"))?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => {
            return Err("Postgres mTLS requires both --db-tls-cert and --db-tls-key".to_string());
        }
    };

    Ok(Some(tls))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn gen_db_cert_pair() -> (PathBuf, PathBuf, PathBuf) {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "control-db-tls-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("pg.key");
        let crt = dir.join("pg.crt");
        assert!(
            Command::new("openssl")
                .args([
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-nodes",
                    "-keyout",
                    key.to_str().unwrap(),
                    "-out",
                    crt.to_str().unwrap(),
                    "-days",
                    "1",
                    "-subj",
                    "/CN=control",
                ])
                .status()
                .unwrap()
                .success()
        );
        (dir, crt, key)
    }

    fn unreachable_db() -> Db {
        Db {
            cfg: DbConfig {
                host: Some("127.0.0.1".into()),
                port: Some(1),
                name: Some("control".into()),
                user: Some("control".into()),
                allow_plaintext: true,
                ..Default::default()
            },
            client: RwLock::new(None),
        }
    }

    // --- history_bucket_secs (2 tests) ---
    #[test]
    fn history_bucket_secs_uses_raw_up_to_6h_and_buckets_longer_windows() {
        assert_eq!(history_bucket_secs(0), 0);
        assert_eq!(history_bucket_secs(1), 0);
        assert_eq!(history_bucket_secs(6), 0);
        assert_eq!(history_bucket_secs(7), 60);
        assert_eq!(history_bucket_secs(24), 60);
        assert_eq!(history_bucket_secs(25), 180);
        assert_eq!(history_bucket_secs(48), 180);
        assert_eq!(history_bucket_secs(72), 180);
        assert_eq!(history_bucket_secs(73), 300);
        assert_eq!(history_bucket_secs(168), 300);
    }

    #[test]
    fn history_bucket_secs_keeps_all_windows_under_2400_rows() {
        for hours in [24u64, 72, 168] {
            let b = history_bucket_secs(hours);
            assert!(b > 0, "expected bucketing for {hours}h");
            assert!(
                (hours * 3600) / b <= 2400,
                "bucket {b}s exceeds 2400 rows for {hours}h"
            );
        }
    }

    // --- build_pg_config (2 tests) ---
    #[test]
    fn build_pg_config_from_fields_and_url() {
        let cfg_url = DbConfig {
            url: Some("postgres://u:p@pg.internal:5432/control".into()),
            ..Default::default()
        };
        let pg1 = build_pg_config(&cfg_url).unwrap();
        assert_eq!(pg1.get_dbname(), Some("control"));
        assert_eq!(pg1.get_user(), Some("u"));

        let cfg_fields = DbConfig {
            host: Some("pg-rw.pg-internal.svc.cluster.local".into()),
            port: Some(5432),
            name: Some("control".into()),
            user: Some("control".into()),
            password: Some("secret".into()),
            ..Default::default()
        };
        let pg2 = build_pg_config(&cfg_fields).unwrap();
        assert_eq!(pg2.get_dbname(), Some("control"));
        assert_eq!(pg2.get_ports(), &[5432]);
    }

    #[test]
    fn build_pg_config_rejects_invalid_url() {
        let bad = DbConfig {
            url: Some("not://[invalid".into()),
            ..Default::default()
        };
        assert!(build_pg_config(&bad).is_err());
    }

    // --- is_loopback_pg_config (2 tests) ---
    #[test]
    fn is_loopback_pg_config_detects_localhost_and_127() {
        for url in [
            "postgres://u@127.0.0.1/db",
            "postgres://u@localhost/db",
            "postgres://u@[::1]/db",
        ] {
            let pg = url.parse::<tokio_postgres::Config>().unwrap();
            assert!(is_loopback_pg_config(&pg), "expected loopback for {url}");
        }
    }

    #[test]
    fn is_loopback_pg_config_rejects_remote_and_empty_hosts() {
        let remote = "postgres://u@pg.example.com/db"
            .parse::<tokio_postgres::Config>()
            .unwrap();
        assert!(!is_loopback_pg_config(&remote));
        assert!(!is_loopback_pg_config(&tokio_postgres::Config::new()));
    }

    // --- load_system_ca_roots (2 tests) ---
    #[test]
    fn load_system_ca_roots_consistent_across_calls() {
        let has_sys = SYSTEM_CA_PATHS.iter().any(|p| Path::new(p).is_file());
        let r1 = load_system_ca_roots();
        let r2 = load_system_ca_roots();
        assert_eq!(r1.is_some(), has_sys);
        assert_eq!(r1.is_some(), r2.is_some());
    }

    // --- build_db_tls_config (C15: 4 tests) ---
    #[test]
    fn build_db_tls_config_requires_tls_for_remote_by_default_c15() {
        let cfg = DbConfig {
            url: Some("postgres://u:p@pg.example.com/control?sslmode=disable".into()),
            ..Default::default()
        };
        let pg = build_pg_config(&cfg).unwrap();
        // Remote host with sslmode=disable MUST NOT silently fall back to NoTls without allow_plaintext!
        let tls = build_db_tls_config(&cfg, &pg);
        if SYSTEM_CA_PATHS.iter().any(|p| Path::new(p).is_file()) {
            assert!(tls.unwrap().is_some(), "remote postgres must require TLS");
        } else {
            assert!(tls.is_err());
        }
    }

    #[test]
    fn build_db_tls_config_allows_loopback_disable_and_explicit_allow_plaintext() {
        let local = DbConfig {
            url: Some("postgres://u:p@127.0.0.1/control?sslmode=disable".into()),
            ..Default::default()
        };
        let pg_local = build_pg_config(&local).unwrap();
        assert!(build_db_tls_config(&local, &pg_local).unwrap().is_none());

        let optin = DbConfig {
            host: Some("pg.internal".into()),
            allow_plaintext: true,
            ..Default::default()
        };
        let pg_optin = build_pg_config(&optin).unwrap();
        assert!(build_db_tls_config(&optin, &pg_optin).unwrap().is_none());
    }

    #[test]
    fn build_db_tls_config_loads_custom_ca_and_mtls_client_cert_c15() {
        let (dir, crt, key) = gen_db_cert_pair();
        let cfg_ca = DbConfig {
            host: Some("pg-rw.pg-internal.svc.cluster.local".into()),
            tls_ca: Some(crt.clone()),
            ..Default::default()
        };
        let pg = build_pg_config(&cfg_ca).unwrap();
        assert!(build_db_tls_config(&cfg_ca, &pg).unwrap().is_some());

        let cfg_mtls = DbConfig {
            host: Some("pg-rw.pg-internal.svc.cluster.local".into()),
            tls_ca: Some(crt),
            tls_cert: Some(dir.join("pg.crt")),
            tls_key: Some(key),
            ..Default::default()
        };
        assert!(build_db_tls_config(&cfg_mtls, &pg).unwrap().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_db_tls_config_rejects_partial_mtls_and_empty_ca() {
        let (dir, crt, _) = gen_db_cert_pair();
        let pg = tokio_postgres::Config::new();
        let cert_without_ca = DbConfig {
            tls_cert: Some(crt.clone()),
            ..Default::default()
        };
        assert!(build_db_tls_config(&cert_without_ca, &pg).is_err());

        let cert_without_key = DbConfig {
            tls_ca: Some(crt.clone()),
            tls_cert: Some(crt),
            ..Default::default()
        };
        assert!(build_db_tls_config(&cert_without_key, &pg).is_err());

        let empty_ca = dir.join("empty.pem");
        std::fs::write(&empty_ca, b"not a cert").unwrap();
        let bad_ca = DbConfig {
            tls_ca: Some(empty_ca),
            ..Default::default()
        };
        assert!(build_db_tls_config(&bad_ca, &pg).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- Db methods (connect, establish, get_client, load/sync/query/audit/revoked) (2+ cases each) ---
    #[tokio::test]
    async fn db_connect_fails_cleanly_on_bad_url_and_closed_port() {
        let bad = DbConfig {
            url: Some("bad://[url".into()),
            ..Default::default()
        };
        assert!(Db::connect(bad).await.is_err());

        let closed = DbConfig {
            host: Some("127.0.0.1".into()),
            port: Some(1),
            allow_plaintext: true,
            ..Default::default()
        };
        assert!(Db::connect(closed).await.is_err());
    }

    #[tokio::test]
    async fn db_sync_and_samples_short_circuit_on_empty_and_error_when_disconnected() {
        let db = unreachable_db();
        // Empty batches return Ok without requiring a live connection
        assert!(db.sync_devices(&serde_json::json!([]), &[]).await.is_ok());
        assert!(db.insert_telemetry_samples(&[]).await.is_ok());

        // Non-empty operations fail cleanly with Err (never panic)
        let del = "dev-1".to_string();
        assert!(
            db.sync_devices(&serde_json::json!([]), &[&del])
                .await
                .is_err()
        );
        assert!(
            db.sync_devices(&serde_json::json!([{"id":"dev-1"}]), &[])
                .await
                .is_err()
        );
        let sample = TelemetrySample {
            ts: 100,
            cpu_percent: Some(12.0),
            temp_celsius: Some(40.0),
            mem_used_mib: Some(1000),
            mem_total_mib: Some(8000),
            battery_percent: Some(90),
            rss_kib: Some(1500),
            lat: Some(40.0),
            lng: Some(-3.0),
        };
        assert!(
            db.insert_telemetry_samples(&[("dev-1".into(), sample)])
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn db_query_and_mutation_methods_error_cleanly_when_offline() {
        let db = unreachable_db();
        assert!(db.establish().await.is_err());
        assert!(db.get_client().await.is_err());
        assert!(db.load_devices().await.is_err());
        assert!(db.load_devices().await.is_err());
        assert!(db.query_history("dev-1", 0, 0, 10).await.is_err());
        assert!(db.query_history("dev-2", 100, 60, 50).await.is_err());
        assert!(
            db.query_history("dev-3", u64::MAX, u64::MAX, -5)
                .await
                .is_err()
        );
        assert!(db.prune_old_samples(100).await.is_err());
        assert!(db.prune_old_samples(0).await.is_err());

        let entry = AuditEntry {
            id: 1,
            ts: 100,
            actor: "alice".into(),
            device_id: "dev-1".into(),
            action: "reboot".into(),
            command_id: Some("cmd-abc".into()),
            ok: None,
            message: "dispatched".into(),
        };
        assert!(db.insert_audit(&entry).await.is_err());
        assert!(db.insert_audit(&entry).await.is_err());
        assert!(
            db.update_audit_ack("cmd-abc", "dev-1", true, "ok")
                .await
                .is_err()
        );
        assert!(
            db.update_audit_ack("cmd-xyz", "dev-2", false, "err")
                .await
                .is_err()
        );
        assert!(db.query_audit(None, 20).await.is_err());
        assert!(db.query_audit(Some("dev-1"), 10).await.is_err());

        assert!(db.load_revoked().await.is_err());
        assert!(db.load_revoked().await.is_err());
        let rev = RevokedCert {
            subject: "node1.devices.example.com".into(),
            serial: Some("aa:bb".into()),
            revoked_by: "alice".into(),
            revoked_at: 100,
            reason: Some("lost".into()),
        };
        assert!(db.upsert_revoked(&rev).await.is_err());
        assert!(db.upsert_revoked(&rev).await.is_err());
        assert!(
            db.remove_revoked("node1.devices.example.com")
                .await
                .is_err()
        );
        assert!(
            db.remove_revoked("node2.devices.example.com")
                .await
                .is_err()
        );
    }
}
