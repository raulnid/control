use crate::config::DbConfig;
use control_shared::{AuditEntry, DeviceRecord, RevokedCert, TelemetrySample};
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};
use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio_postgres::{Client, NoTls};
use tokio_postgres_rustls::MakeRustlsConnect;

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
CREATE INDEX IF NOT EXISTS idx_audit_command_id ON audit_log (command_id);

CREATE TABLE IF NOT EXISTS revoked_certs (
    subject TEXT PRIMARY KEY,
    serial TEXT,
    revoked_by TEXT NOT NULL,
    revoked_at BIGINT NOT NULL,
    reason TEXT
);
"#;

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
        let pg_cfg = build_pg_config(&self.cfg)?;

        if let Some(tls_cfg) = build_db_tls_config(&self.cfg)? {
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
            .query("SELECT record FROM devices ORDER BY id", &[])
            .await
            .map_err(|e| format!("load devices: {e}"))?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let val: serde_json::Value = row.get(0);
            if let Ok(mut dev) = serde_json::from_value::<DeviceRecord>(val) {
                dev.online = false;
                out.push(dev);
            }
        }
        Ok(out)
    }

    pub async fn upsert_device(&self, dev: &DeviceRecord) -> Result<(), String> {
        let client = self.get_client().await?;
        let record_json =
            serde_json::to_value(dev).map_err(|e| format!("serialize device: {e}"))?;
        let cert_not_after = dev.cert_not_after.map(|v| v as i64);
        let updated_at = dev.last_seen as i64;
        client
            .execute(
                "INSERT INTO devices (id, cert_subject, cert_serial, cert_issuer, cert_not_after, revoked, canary, record, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                 ON CONFLICT (id) DO UPDATE SET
                   cert_subject = EXCLUDED.cert_subject,
                   cert_serial = EXCLUDED.cert_serial,
                   cert_issuer = EXCLUDED.cert_issuer,
                   cert_not_after = EXCLUDED.cert_not_after,
                   revoked = EXCLUDED.revoked,
                   canary = EXCLUDED.canary,
                   record = EXCLUDED.record,
                   updated_at = EXCLUDED.updated_at",
                &[
                    &dev.id,
                    &dev.cert_subject,
                    &dev.cert_serial,
                    &dev.cert_issuer,
                    &cert_not_after,
                    &dev.revoked,
                    &dev.canary,
                    &record_json,
                    &updated_at,
                ],
            )
            .await
            .map_err(|e| format!("upsert device {}: {e}", dev.id))?;
        Ok(())
    }

    pub async fn delete_device(&self, device_id: &str) -> Result<(), String> {
        let client = self.get_client().await?;
        client
            .execute("DELETE FROM devices WHERE id = $1", &[&device_id])
            .await
            .map_err(|e| format!("delete device: {e}"))?;
        let _ = client
            .execute(
                "DELETE FROM telemetry_samples WHERE device_id = $1",
                &[&device_id],
            )
            .await;
        Ok(())
    }

    pub async fn insert_telemetry_sample(
        &self,
        device_id: &str,
        s: &TelemetrySample,
    ) -> Result<(), String> {
        let client = self.get_client().await?;
        let ts = s.ts as i64;
        let mem_used = s.mem_used_mib.map(|v| v as i64);
        let mem_total = s.mem_total_mib.map(|v| v as i64);
        let batt = s.battery_percent.map(|v| v as i16);
        let rss = s.rss_kib.map(|v| v as i64);
        client
            .execute(
                "INSERT INTO telemetry_samples (device_id, ts, cpu_percent, temp_celsius, mem_used_mib, mem_total_mib, battery_percent, rss_kib, lat, lng)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
                &[
                    &device_id,
                    &ts,
                    &s.cpu_percent,
                    &s.temp_celsius,
                    &mem_used,
                    &mem_total,
                    &batt,
                    &rss,
                    &s.lat,
                    &s.lng,
                ],
            )
            .await
            .map_err(|e| format!("insert telemetry sample: {e}"))?;
        Ok(())
    }

    pub async fn query_history(
        &self,
        device_id: &str,
        since_ts: u64,
        limit: i64,
    ) -> Result<Vec<TelemetrySample>, String> {
        let client = self.get_client().await?;
        let since = since_ts as i64;
        let rows = client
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
            .map_err(|e| format!("query history: {e}"))?;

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
        ok: bool,
        message: &str,
    ) -> Result<(), String> {
        let client = self.get_client().await?;
        client
            .execute(
                "UPDATE audit_log SET ok = $1, message = $2 WHERE command_id = $3",
                &[&ok, &message, &command_id],
            )
            .await
            .map_err(|e| format!("update audit ack: {e}"))?;
        Ok(())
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

fn build_pg_config(cfg: &DbConfig) -> Result<tokio_postgres::Config, String> {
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

fn build_db_tls_config(cfg: &DbConfig) -> Result<Option<ClientConfig>, String> {
    let Some(ref ca_path) = cfg.tls_ca else {
        if cfg.tls_cert.is_some() || cfg.tls_key.is_some() {
            return Err(
                "Postgres mTLS requires --db-tls-ca alongside --db-tls-cert/--db-tls-key"
                    .to_string(),
            );
        }
        return Ok(None);
    };

    let ca_file =
        File::open(ca_path).map_err(|e| format!("open db_tls_ca {}: {e}", ca_path.display()))?;
    let mut ca_reader = BufReader::new(ca_file);
    let mut roots = RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut ca_reader) {
        let cert = cert.map_err(|e| format!("parse db_tls_ca: {e}"))?;
        roots
            .add(cert)
            .map_err(|e| format!("invalid db CA cert: {e}"))?;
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
