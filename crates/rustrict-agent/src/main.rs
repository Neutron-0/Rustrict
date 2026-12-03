use rustrict_agent::telemetry::{AgentConfig, TelemetryCollector};
use std::time::Duration;

#[tokio::main]
async fn main() {
    println!("[rustrict-agent] Starting authorized endpoint telemetry daemon...");

    let interval_secs = std::env::var("RUSTRICT_HEARTBEAT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(15)
        .max(1);

    let enrollment_token = match std::env::var("RUSTRICT_ENROLLMENT_TOKEN") {
        Ok(t) if !t.trim().is_empty() => t,
        _ => {
            eprintln!(
                "[rustrict-agent ERR] RUSTRICT_ENROLLMENT_TOKEN environment variable is required."
            );
            std::process::exit(1);
        }
    };

    let controller_url = std::env::var("RUSTRICT_CONTROLLER_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:3001/api/agent/telemetry".into());

    let is_loopback_http = if let Some(rest) = controller_url.strip_prefix("http://") {
        let host = if let Some(after_open) = rest.strip_prefix('[') {
            after_open.find(']').map(|i| &rest[..i + 2]).unwrap_or("")
        } else {
            rest.split(&['/', ':', '?'][..]).next().unwrap_or("")
        };
        host.eq_ignore_ascii_case("127.0.0.1")
            || host.eq_ignore_ascii_case("localhost")
            || host.eq_ignore_ascii_case("[::1]")
    } else {
        false
    };
    if !is_loopback_http && !controller_url.starts_with("https://") {
        eprintln!(
            "[rustrict-agent ERR] Insecure controller URL '{}': HTTPS is required outside loopback.",
            controller_url
        );
        std::process::exit(1);
    }

    let config = AgentConfig {
        controller_url: controller_url.clone(),
        enrollment_token,
        heartbeat_interval_secs: interval_secs,
    };

    let controller_url = config.controller_url.clone();
    let collector = TelemetryCollector::new(config);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("Failed to build HTTP client");

    let metrics = collector.collect_metrics();
    match collector.format_heartbeat_payload(&metrics) {
        Ok(json) => println!("[rustrict-agent] Initial telemetry snapshot:\n{}", json),
        Err(e) => eprintln!("[rustrict-agent] Failed to serialize telemetry: {}", e),
    }

    println!(
        "[rustrict-agent] Streaming heartbeats to {} every {}s (Ctrl+C to stop).",
        controller_url, interval_secs
    );

    let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                match collector.send_heartbeat(&client).await {
                    Ok(()) => println!("[rustrict-agent] Heartbeat delivered to {}", controller_url),
                    Err(e) => eprintln!("[rustrict-agent] Heartbeat delivery deferred: {}", e),
                }
            }
            _ = tokio::signal::ctrl_c() => {
                println!("[rustrict-agent] Shutdown signal received. Exiting cleanly.");
                break;
            }
        }
    }
}
