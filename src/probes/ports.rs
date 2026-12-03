use rayon::prelude::*;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use crate::core::assessment::{PortStatus, ServiceEntry};

pub const TOP_PORTS: &[(u16, &str)] = &[
    (21, "ftp"),
    (22, "ssh"),
    (23, "telnet"),
    (25, "smtp"),
    (53, "dns"),
    (80, "http"),
    (110, "pop3"),
    (135, "msrpc"),
    (139, "netbios-ssn"),
    (143, "imap"),
    (443, "https"),
    (445, "microsoft-ds"),
    (554, "rtsp"),
    (1433, "ms-sql"),
    (1883, "mqtt"),
    (3306, "mysql"),
    (3389, "ms-wbt-server"),
    (5000, "upnp"),
    (5432, "postgresql"),
    (5900, "vnc"),
    (8000, "http-alt"),
    (8080, "http-proxy"),
    (8443, "https-alt"),
    (8883, "secure-mqtt"),
    (9000, "management"),
];

pub fn get_top_port_numbers() -> Vec<u16> {
    TOP_PORTS.iter().map(|&(p, _)| p).collect()
}

pub fn get_service_name_for_port(port: u16) -> &'static str {
    for &(p, name) in TOP_PORTS {
        if p == port {
            return name;
        }
    }
    match port {
        20 => "ftp-data",
        69 => "tftp",
        88 => "kerberos",
        123 => "ntp",
        161 => "snmp",
        389 => "ldap",
        636 => "ldaps",
        993 => "imaps",
        995 => "pop3s",
        5985 => "wsman-http",
        5986 => "wsman-https",
        _ => "unknown",
    }
}

pub fn parse_ports_arg(arg: &str) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();
    let parts = arg.split(',');

    for part in parts {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = trimmed.split_once('-') {
            let start: u16 = start_s
                .trim()
                .parse()
                .map_err(|e| format!("Invalid port number: {}", e))?;
            let end: u16 = end_s
                .trim()
                .parse()
                .map_err(|e| format!("Invalid port number: {}", e))?;
            if start == 0 || end == 0 {
                return Err("Port 0 is reserved and cannot be scanned".into());
            }
            if start > end {
                return Err(format!("Invalid port range: {}-{}", start, end));
            }
            let count = (end as u32) - (start as u32) + 1;
            if count > 2048 {
                return Err(format!(
                    "Port range {}-{} exceeds 2048 ports limit",
                    start, end
                ));
            }
            for p in start..=end {
                if !ports.contains(&p) {
                    ports.push(p);
                }
            }
        } else {
            let port: u16 = trimmed
                .parse()
                .map_err(|e| format!("Invalid port: {}", e))?;
            if port == 0 {
                return Err("Port 0 is reserved and cannot be scanned".into());
            }
            if !ports.contains(&port) {
                ports.push(port);
            }
        }
    }

    if ports.is_empty() {
        return Err("No valid ports specified".into());
    }

    if ports.len() > 4096 {
        return Err("Total ports to scan exceeds global budget limit of 4096 ports".into());
    }

    Ok(ports)
}

fn read_banner_loop<R: Read>(mut stream: R, max_bytes: usize, timeout: Duration) -> Option<String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 256];
    let start = std::time::Instant::now();

    loop {
        if start.elapsed() >= timeout || buf.len() >= max_bytes {
            break;
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(2).any(|w| w == b"\r\n") || buf.contains(&b'\n') {
                    break;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if !buf.is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }

    if buf.is_empty() {
        None
    } else {
        let text = String::from_utf8_lossy(&buf);
        text.lines()
            .find(|l| !l.trim().is_empty())
            .map(|l| l.trim().to_string())
    }
}

/// Reads a bounded HTTP header block (status line plus headers).
fn read_http_headers(
    stream: &mut TcpStream,
    max_bytes: usize,
    timeout: Duration,
) -> Option<String> {
    let _ = stream.set_read_timeout(Some(timeout));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 512];
    let start = std::time::Instant::now();

    loop {
        if start.elapsed() >= timeout || buf.len() >= max_bytes {
            break;
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if !buf.is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }

    if buf.is_empty() {
        None
    } else {
        Some(String::from_utf8_lossy(&buf).to_string())
    }
}

pub fn probe_tcp_port(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<ServiceEntry> {
    let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;

    let _ = stream.set_read_timeout(Some(Duration::from_millis(600)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(400)));

    let service_name = get_service_name_for_port(port);
    let mut banner: Option<String> = None;

    // Banner grab heuristics
    if port == 80 || port == 8080 || port == 8000 || port == 5000 {
        // Send fast HTTP HEAD
        let req =
            b"HEAD / HTTP/1.0\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n\r\n";
        if stream.write_all(req).is_ok() {
            if let Some(resp) = read_http_headers(&mut stream, 2048, Duration::from_millis(600)) {
                for line in resp.lines() {
                    if line.to_ascii_lowercase().starts_with("server:") {
                        banner = Some(line.trim().to_string());
                        break;
                    }
                }
            }
        }
    } else if port == 21 || port == 22 || port == 25 || port == 110 {
        // Protocols that speak first with a greeting banner
        banner = read_banner_loop(&mut stream, 512, Duration::from_millis(600));
    }

    Some(ServiceEntry {
        port,
        transport: "tcp".to_string(),
        service_name: service_name.to_string(),
        banner,
        status: PortStatus::Open,
    })
}

pub fn scan_host_ports<F>(
    ip: Ipv4Addr,
    ports: &[u16],
    timeout: Duration,
    on_progress: F,
) -> Vec<ServiceEntry>
where
    F: Fn(usize, usize) + Sync + Send,
{
    let dummy_cancel = AtomicBool::new(false);
    scan_host_ports_cancellable(ip, ports, timeout, &dummy_cancel, on_progress)
}

pub fn scan_host_ports_cancellable<F>(
    ip: Ipv4Addr,
    ports: &[u16],
    timeout: Duration,
    cancel: &AtomicBool,
    on_progress: F,
) -> Vec<ServiceEntry>
where
    F: Fn(usize, usize) + Sync + Send,
{
    let total = ports.len();
    let scanned = AtomicUsize::new(0);

    let mut open_services: Vec<ServiceEntry> = ports
        .par_iter()
        .filter_map(|&port| {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }

            let res = probe_tcp_port(ip, port, timeout);
            let done = scanned.fetch_add(1, Ordering::Relaxed) + 1;
            if done.is_multiple_of(5) || done == total {
                on_progress(done, total);
            }

            res
        })
        .collect();

    open_services.sort_by_key(|s| s.port);
    open_services
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ports_arg_rejects_port_zero() {
        assert!(parse_ports_arg("0").is_err());
        assert!(parse_ports_arg("80,0,443").is_err());
        assert!(parse_ports_arg("0-100").is_err());
    }

    #[test]
    fn test_parse_ports_arg_validates_ranges_and_budget() {
        let ports = parse_ports_arg("80, 443, 8000-8005").unwrap();
        assert_eq!(ports.len(), 8);
        assert!(ports.contains(&80));
        assert!(ports.contains(&443));
        assert!(ports.contains(&8005));

        // Range exceeding single range chunk limit (2048)
        assert!(parse_ports_arg("1-2500").is_err());
    }

    #[test]
    fn test_scan_host_ports_cancellation_honored() {
        let cancel = AtomicBool::new(true); // already cancelled
        let ports = vec![80, 443, 8080];
        let results = scan_host_ports_cancellable(
            Ipv4Addr::new(127, 0, 0, 1),
            &ports,
            Duration::from_millis(100),
            &cancel,
            |_, _| {},
        );
        assert!(
            results.is_empty(),
            "Cancelled scan must return immediately with 0 results"
        );
    }

    #[test]
    fn test_read_banner_loop_extracts_crlf_banner() {
        let banner_data = b"220 mail.example.com ESMTP Postfix\r\n250-SIZE 1024\r\n";
        let cursor = std::io::Cursor::new(banner_data.to_vec());
        let banner = read_banner_loop(cursor, 512, Duration::from_millis(500));
        assert_eq!(
            banner,
            Some("220 mail.example.com ESMTP Postfix".to_string())
        );
    }
}
