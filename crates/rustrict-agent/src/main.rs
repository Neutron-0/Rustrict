use rustrict_agent::dns_etw::DnsEtwMonitor;
use rustrict_agent::enrollment::{
    default_credentials_path, load_credentials, save_credentials, DeviceCredentials,
};
use rustrict_agent::telemetry::{AgentConfig, TelemetryCollector};
use std::time::Duration;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 4 && args[1] == "--enroll" {
        let creds = DeviceCredentials {
            device_id: args[2].clone(),
            device_token: args[3].clone(),
        };
        let path = default_credentials_path();
        match save_credentials(&path, &creds) {
            Ok(()) => {
                println!(
                    "[rustrict-agent] Enrolled device '{}' securely at {}",
                    creds.device_id,
                    path.display()
                );
                return;
            }
            Err(e) => {
                eprintln!("[rustrict-agent ERR] Failed to store credentials: {}", e);
                std::process::exit(1);
            }
        }
    }

    println!("[rustrict-agent] Starting authorized endpoint telemetry daemon...");

    let interval_secs = std::env::var("RUSTRICT_HEARTBEAT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(15)
        .max(1);

    let collect_app_activity = std::env::var("RUSTRICT_COLLECT_APP_ACTIVITY")
        .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no"))
        .unwrap_or(true);

    let creds_path = default_credentials_path();
    let stored_creds = load_credentials(&creds_path).ok();

    let (explicit_device_id, device_token) = match (
        std::env::var("RUSTRICT_DEVICE_ID")
            .ok()
            .filter(|s| !s.trim().is_empty()),
        std::env::var("RUSTRICT_DEVICE_TOKEN")
            .or_else(|_| std::env::var("RUSTRICT_ENROLLMENT_TOKEN"))
            .ok()
            .filter(|s| !s.trim().is_empty()),
    ) {
        (id, Some(tok)) => (
            id.or_else(|| stored_creds.as_ref().map(|c| c.device_id.clone())),
            tok,
        ),
        (_, None) => {
            if let Some(c) = stored_creds {
                (Some(c.device_id.clone()), c.device_token.clone())
            } else {
                eprintln!(
                    "[rustrict-agent ERR] No per-device credentials found. Run with `--enroll <device_id> <token>` or set RUSTRICT_DEVICE_TOKEN."
                );
                std::process::exit(1);
            }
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
        enrollment_token: device_token,
        heartbeat_interval_secs: interval_secs,
        collect_app_activity,
        explicit_device_id,
    };

    let collector = TelemetryCollector::new(config);
    let etw_monitor = if collect_app_activity {
        Some(DnsEtwMonitor::start())
    } else {
        None
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("Failed to build HTTP client");

    println!(
        "[rustrict-agent] Streaming authenticated telemetry to {} every {}s (app_activity={}, Ctrl+C to stop).",
        controller_url, interval_secs, collect_app_activity
    );

    let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                match collector.send_extended_heartbeat(&client, etw_monitor.as_ref()).await {
                    Ok(()) => println!("[rustrict-agent] Telemetry delivered to {}", controller_url),
                    Err(e) => eprintln!("[rustrict-agent] Telemetry delivery deferred: {}", e),
                }
            }
            _ = tokio::signal::ctrl_c() => {
                println!("[rustrict-agent] Shutdown signal received. Exiting cleanly.");
                if let Some(ref etw) = etw_monitor {
                    etw.stop();
                }
                break;
            }
        }
    }
}
