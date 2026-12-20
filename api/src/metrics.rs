use crate::state::{AppState, server_rss_kib};
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use std::fmt::Write;
use std::sync::Arc;

/// Prometheus text exposition endpoint (`GET /metrics`).
/// Zero extra crate dependencies: renders clean OpenMetrics / Prometheus 0.0.4 text.
pub async fn prometheus_metrics(State(state): State<Arc<AppState>>) -> Response {
    let mut out = String::with_capacity(4096);

    let devices = state.list_devices();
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
    for d in &devices {
        let id = esc(&d.id);
        let host = esc(&d.hostname);
        let kind = format!("{:?}", d.kind).to_ascii_lowercase();
        let val = if d.online { 1 } else { 0 };
        let _ = writeln!(
            out,
            "control_device_online{{device=\"{id}\",hostname=\"{host}\",kind=\"{kind}\"}} {val}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP control_device_revoked 1 if the device certificate has been revoked.\n\
         # TYPE control_device_revoked gauge"
    );
    for d in &devices {
        let id = esc(&d.id);
        let host = esc(&d.hostname);
        let val = if d.revoked { 1 } else { 0 };
        let _ = writeln!(
            out,
            "control_device_revoked{{device=\"{id}\",hostname=\"{host}\"}} {val}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP control_device_cert_expiry_timestamp_seconds Unix timestamp when the device mTLS client certificate expires.\n\
         # TYPE control_device_cert_expiry_timestamp_seconds gauge"
    );
    for d in &devices {
        if let Some(exp) = d.cert_not_after {
            let id = esc(&d.id);
            let host = esc(&d.hostname);
            let _ = writeln!(
                out,
                "control_device_cert_expiry_timestamp_seconds{{device=\"{id}\",hostname=\"{host}\"}} {exp}"
            );
        }
    }

    let _ = writeln!(
        out,
        "# HELP control_device_cpu_percent Last reported CPU usage percentage.\n\
         # TYPE control_device_cpu_percent gauge"
    );
    for d in &devices {
        if let Some(cpu) = d.footprint.as_ref().and_then(|f| f.cpu_percent) {
            let _ = writeln!(
                out,
                "control_device_cpu_percent{{device=\"{}\",hostname=\"{}\"}} {cpu:.2}",
                esc(&d.id),
                esc(&d.hostname)
            );
        }
    }

    let _ = writeln!(
        out,
        "# HELP control_device_temp_celsius Last reported CPU/SoC temperature in Celsius.\n\
         # TYPE control_device_temp_celsius gauge"
    );
    for d in &devices {
        if let Some(temp) = d.footprint.as_ref().and_then(|f| f.temp_celsius) {
            let _ = writeln!(
                out,
                "control_device_temp_celsius{{device=\"{}\",hostname=\"{}\"}} {temp:.2}",
                esc(&d.id),
                esc(&d.hostname)
            );
        }
    }

    let _ = writeln!(
        out,
        "# HELP control_device_mem_used_bytes Last reported RAM used in bytes.\n\
         # TYPE control_device_mem_used_bytes gauge"
    );
    for d in &devices {
        if let Some(mem) = d.footprint.as_ref().and_then(|f| f.mem_used_mib) {
            let _ = writeln!(
                out,
                "control_device_mem_used_bytes{{device=\"{}\",hostname=\"{}\"}} {}",
                esc(&d.id),
                esc(&d.hostname),
                mem * 1024 * 1024
            );
        }
    }

    let _ = writeln!(
        out,
        "# HELP control_device_battery_percent Last reported battery charge percentage.\n\
         # TYPE control_device_battery_percent gauge"
    );
    for d in &devices {
        if let Some(b) = &d.battery {
            let _ = writeln!(
                out,
                "control_device_battery_percent{{device=\"{}\",hostname=\"{}\"}} {}",
                esc(&d.id),
                esc(&d.hostname),
                b.percent
            );
        }
    }

    let _ = writeln!(
        out,
        "# HELP control_device_agent_rss_bytes Last reported control-agent process RSS in bytes.\n\
         # TYPE control_device_agent_rss_bytes gauge"
    );
    for d in &devices {
        if let Some(fp) = &d.footprint {
            let _ = writeln!(
                out,
                "control_device_agent_rss_bytes{{device=\"{}\",hostname=\"{}\"}} {}",
                esc(&d.id),
                esc(&d.hostname),
                fp.rss_kib * 1024
            );
        }
    }

    let mut resp = (StatusCode::OK, out).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    resp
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
