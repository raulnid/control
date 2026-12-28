use crate::state::{AppState, server_rss_kib};
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use control_shared::DeviceRecord;
use std::fmt::Write;
use std::sync::Arc;

/// Prometheus text exposition endpoint (`GET /metrics`).
/// Zero extra crate dependencies: renders clean OpenMetrics / Prometheus 0.0.4 text.
pub async fn prometheus_metrics(State(state): State<Arc<AppState>>) -> Response {
    let out = state.with_devices(|devices| render(&state, devices));
    let mut resp = (StatusCode::OK, out).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    resp
}

fn render(state: &AppState, devices: &[&DeviceRecord]) -> String {
    let devices: Vec<(&DeviceRecord, String)> = devices
        .iter()
        .map(|d| {
            let labels = format!(
                "device=\"{}\",hostname=\"{}\"",
                esc(&d.id),
                esc(&d.hostname)
            );
            (*d, labels)
        })
        .collect();
    let mut out = String::with_capacity(4096 + devices.len() * 640);
    let connected = state.connected_count();
    let uptime = state.started_at.elapsed().as_secs();
    let api_rss_bytes = server_rss_kib() * 1024;
    let db_enabled = if state.has_db() { 1 } else { 0 };

    let _ = writeln!(
        out,
        "# HELP control_api_uptime_seconds Control API process uptime in seconds.\n\
         # TYPE control_api_uptime_seconds gauge\n\
         control_api_uptime_seconds {uptime}\n\
         # HELP control_api_rss_bytes Control API resident memory in bytes.\n\
         # TYPE control_api_rss_bytes gauge\n\
         control_api_rss_bytes {api_rss_bytes}\n\
         # HELP control_api_devices_total Total tracked devices.\n\
         # TYPE control_api_devices_total gauge\n\
         control_api_devices_total {}\n\
         # HELP control_api_agents_connected Currently connected agent streams.\n\
         # TYPE control_api_agents_connected gauge\n\
         control_api_agents_connected {connected}\n\
         # HELP control_api_postgres_enabled 1 if PostgreSQL persistence is active, 0 otherwise.\n\
         # TYPE control_api_postgres_enabled gauge\n\
         control_api_postgres_enabled {db_enabled}",
        devices.len()
    );

    let _ = writeln!(
        out,
        "# HELP control_device_online 1 if the device agent stream is currently online.\n\
         # TYPE control_device_online gauge"
    );
    for (d, labels) in &devices {
        let kind = format!("{:?}", d.kind).to_ascii_lowercase();
        let val = if d.online { 1 } else { 0 };
        let _ = writeln!(
            out,
            "control_device_online{{{labels},kind=\"{kind}\"}} {val}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP control_device_revoked 1 if the device certificate has been revoked.\n\
         # TYPE control_device_revoked gauge"
    );
    for (d, labels) in &devices {
        let val = if d.revoked { 1 } else { 0 };
        let _ = writeln!(out, "control_device_revoked{{{labels}}} {val}");
    }

    let _ = writeln!(
        out,
        "# HELP control_device_cert_expiry_timestamp_seconds Unix timestamp when the device mTLS client certificate expires.\n\
         # TYPE control_device_cert_expiry_timestamp_seconds gauge"
    );
    for (d, labels) in &devices {
        if let Some(exp) = d.cert_not_after {
            let _ = writeln!(
                out,
                "control_device_cert_expiry_timestamp_seconds{{{labels}}} {exp}"
            );
        }
    }

    let _ = writeln!(
        out,
        "# HELP control_device_cpu_percent Last reported CPU usage percentage.\n\
         # TYPE control_device_cpu_percent gauge"
    );
    for (d, labels) in &devices {
        if let Some(cpu) = d.footprint.as_ref().and_then(|f| f.cpu_percent) {
            let _ = writeln!(out, "control_device_cpu_percent{{{labels}}} {cpu:.2}");
        }
    }

    let _ = writeln!(
        out,
        "# HELP control_device_temp_celsius Last reported CPU/SoC temperature in Celsius.\n\
         # TYPE control_device_temp_celsius gauge"
    );
    for (d, labels) in &devices {
        if let Some(temp) = d.footprint.as_ref().and_then(|f| f.temp_celsius) {
            let _ = writeln!(out, "control_device_temp_celsius{{{labels}}} {temp:.2}");
        }
    }

    let _ = writeln!(
        out,
        "# HELP control_device_mem_used_bytes Last reported RAM used in bytes.\n\
         # TYPE control_device_mem_used_bytes gauge"
    );
    for (d, labels) in &devices {
        if let Some(mem) = d.footprint.as_ref().and_then(|f| f.mem_used_mib) {
            let _ = writeln!(
                out,
                "control_device_mem_used_bytes{{{labels}}} {}",
                mem * 1024 * 1024
            );
        }
    }

    let _ = writeln!(
        out,
        "# HELP control_device_battery_percent Last reported battery charge percentage.\n\
         # TYPE control_device_battery_percent gauge"
    );
    for (d, labels) in &devices {
        if let Some(b) = &d.battery {
            let _ = writeln!(
                out,
                "control_device_battery_percent{{{labels}}} {}",
                b.percent
            );
        }
    }

    let _ = writeln!(
        out,
        "# HELP control_device_agent_rss_bytes Last reported control-agent process RSS in bytes.\n\
         # TYPE control_device_agent_rss_bytes gauge"
    );
    for (d, labels) in &devices {
        if let Some(fp) = &d.footprint {
            let _ = writeln!(
                out,
                "control_device_agent_rss_bytes{{{labels}}} {}",
                fp.rss_kib * 1024
            );
        }
    }

    out
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{AppConfigMeta, now_unix_secs};
    use control_shared::{
        AgentFootprint, BatteryInfo, BatteryStatus, DeviceKind, TelemetryPayload,
    };
    use std::sync::atomic::{AtomicU64, Ordering};

    fn mk_state() -> Arc<AppState> {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "control-metrics-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        AppState::new(AppConfigMeta {
            data_dir: dir,
            binaries_dir: None,
            agent_url: None,
            public_url: None,
            step_ca_url: None,
            device_domain: None,
            allowed_issuer: None,
            ota_pubkey: None,
            auth_header_name: None,
            canary_soak_secs: 300,
            tls_enabled: false,
            require_mtls: false,
            seed_demo: false,
            db: None,
            initial_devices: None,
            initial_revoked: None,
        })
        .unwrap()
    }

    // --- esc (2 tests) ---
    #[test]
    fn esc_escapes_quotes_backslashes_and_newlines() {
        assert_eq!(esc("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }

    #[test]
    fn esc_strips_other_control_chars_and_preserves_plain_text() {
        assert_eq!(esc("node-1\r\t\x00ok"), "node-1ok");
        assert_eq!(esc("plain-host"), "plain-host");
    }

    // --- render (2 tests) ---
    #[test]
    fn render_empty_fleet_emits_api_gauges() {
        let st = mk_state();
        let text = st.with_devices(|devs| render(&st, devs));
        assert!(text.contains("control_api_devices_total 0\n"));
        assert!(text.contains("control_api_postgres_enabled 0\n"));
        assert!(text.contains("control_api_agents_connected 0\n"));
    }

    #[test]
    fn render_populated_fleet_emits_all_device_metrics() {
        let st = mk_state();
        let peer = crate::tls::PeerIdentity {
            cn: Some("node1.devices.example.com".into()),
            subject: "node1.devices.example.com".into(),
            serial_hex: Some("aa".into()),
            issuer: Some("CA".into()),
            not_after: Some(1_900_000_000),
            dns_sans: vec![],
            client_auth_eku: true,
        };
        st.upsert_telemetry(
            TelemetryPayload {
                device_id: "node1".into(),
                hostname: "node\"1".into(),
                os: "Linux".into(),
                arch: "x86_64".into(),
                agent_version: "0.1.0".into(),
                binary_sha256: None,
                kernel: None,
                model: None,
                default_kind: DeviceKind::Laptop,
                network: None,
                battery: Some(BatteryInfo {
                    percent: 77,
                    status: BatteryStatus::Discharging,
                    power_watts: None,
                }),
                location: None,
                footprint: Some(AgentFootprint {
                    rss_kib: 1500,
                    uptime_secs: 60,
                    load_avg_1m: None,
                    cpu_percent: Some(25.5),
                    temp_celsius: Some(52.0),
                    mem_used_mib: Some(2048),
                    mem_total_mib: Some(8192),
                    disk_used_gib: None,
                    disk_total_gib: None,
                }),
                timestamp: now_unix_secs(),
            },
            Some(&peer),
        )
        .unwrap();
        let text = st.with_devices(|devs| render(&st, devs));
        assert!(text.contains("control_api_devices_total 1\n"));
        assert!(text.contains("hostname=\"node\\\"1\""));
        assert!(
            text.contains(
                "control_device_cpu_percent{device=\"node1\",hostname=\"node\\\"1\"} 25.50"
            )
        );
        assert!(text.contains(
            "control_device_temp_celsius{device=\"node1\",hostname=\"node\\\"1\"} 52.00"
        ));
        assert!(text.contains(
            "control_device_battery_percent{device=\"node1\",hostname=\"node\\\"1\"} 77"
        ));
        assert!(text.contains("control_device_cert_expiry_timestamp_seconds{device=\"node1\",hostname=\"node\\\"1\"} 1900000000"));
    }

    // --- prometheus_metrics (2 tests) ---
    #[tokio::test]
    async fn prometheus_metrics_returns_openmetrics_content_type() {
        let st = mk_state();
        let resp = prometheus_metrics(State(st)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/plain; version=0.0.4; charset=utf-8"
        );
    }

    #[tokio::test]
    async fn prometheus_metrics_body_reflects_live_device_updates() {
        let st = mk_state();
        st.upsert_telemetry(
            TelemetryPayload {
                device_id: "srv1".into(),
                hostname: "srv1".into(),
                os: "Linux".into(),
                arch: "x86_64".into(),
                agent_version: "0.1.0".into(),
                binary_sha256: None,
                kernel: None,
                model: None,
                default_kind: DeviceKind::Server,
                network: None,
                battery: None,
                location: None,
                footprint: None,
                timestamp: now_unix_secs(),
            },
            None,
        )
        .unwrap();
        let resp = prometheus_metrics(State(st)).await;
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let s = std::str::from_utf8(&body).unwrap();
        assert!(s.contains(
            "control_device_online{device=\"srv1\",hostname=\"srv1\",kind=\"server\"} 1"
        ));
    }
}
