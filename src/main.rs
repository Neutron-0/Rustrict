use colored::*;
use rustrict::cli::{print_banner, RustrictCli};
use rustrict::platform;
use rustrict::types::NetworkInterface;

fn print_cli_usage() {
    println!(
        "{}",
        "Rustrict - Advanced Network Bandwidth Limiter & Controller".bold()
    );
    println!("\n{}", "USAGE:".bold());
    println!("  rustrict [OPTIONS]");
    println!("  rustrict nic [COMMAND] [ARGS...]");
    println!("\n{}", "OPTIONS:".bold());
    println!("  -h, --help                  Show this comprehensive help message and exit");
    println!("  -v, --version               Show version and architecture information");
    println!(
        "  -l, --list-interfaces       List all detected network adapters and link information"
    );
    println!("  -i, --interface <NAME|IDX>  Bind to the specified network interface name, alias, or index");
    println!("      --offline, --no-adapter Run in decoupled offline mode without binding to any physical adapter");
    println!("      --router-lab            Run in read-only router lab mode (zero active probes/mutations)");
    println!("      --strict                Start with strict scope mode enabled (enforce explicit CIDRs)");
    println!("      --permissive            Start with permissive scope mode (allow all RFC 1918 private LANs)");
    println!("      --blockmode <MODE>      Set block enforcement mode: 'blackhole' (L2 drop, zero host load) or 'mitm' (WinDivert kernel drop)");
    println!("      --server [PORT]         Start REST & WebSocket API bridge (default: 3001) for Web Dashboard");
    println!("      --server-only [PORT]    Run REST & WebSocket API bridge in standalone foreground daemon mode (default: 3001)");
    println!("\n{}", "SUBCOMMANDS (READ-ONLY):".bold());
    println!("  nic                         Run 2-second real-time health sampling on the active adapter");
    println!(
        "  nic list                    List detected physical network adapters and link states"
    );
    println!(
        "  nic status [NAME|IDX]       Sample health, error rates, and packet metrics for adapter"
    );
    println!("\n{}", "INTERACTIVE REPL COMMANDS:".bold());
    println!("  scan                        Discover active hosts on local subnet");
    println!("  hosts / devices             List discovered hosts and their enforcement status");
    println!("  block <IP|IDX...>           Block target devices from Internet and LAN access");
    println!(
        "  free / unblock <IP|IDX...>  Unblock target devices and restore genuine gateway routes"
    );
    println!(
        "  limit <IP> <RATE>           Enforce bandwidth caps (e.g. limit 192.168.1.50 1mbps - requires MITM mode)"
    );
    println!("  mode / blockmode [mitm|blackhole] Toggle block enforcement: 'mitm' (drop in kernel + rate limiting) or 'blackhole' (L2 drop)");
    println!("  resilience [on|off|status]  Layer 2 static ARP pinning and gateway anti-poisoning protection");
    println!("  flows                       Inspect live 5-tuple stateful connection flows and packet counters");
    println!("  alerts [test]               Real-time blue-team intrusion detection sensor log");
    println!(
        "  attack-graph                Calculates multi-hop attack paths and Crown Jewel exposure"
    );
    println!("  scope [on|off|add|list]     Manage target admission boundaries ('scope off' permits all LANs)");
    println!(
        "  scope add all               Quickly authorize all RFC 1918 private subnets into scope"
    );
    println!(
        "  status                      Show complete system, adapter, limiter, and scope telemetry"
    );
    println!("  upgrade / update            View update instructions and run self-upgrade");
    println!("  quit / exit                 Safely restore all network states and shut down");
    println!();
}

fn main() {
    platform::enable_ansi_support();

    let args: Vec<String> = std::env::args().collect();

    // 0. Standalone commands that do NOT require administrator privileges or live network bindings:
    if args
        .iter()
        .any(|a| a == "--help" || a == "-h" || a.eq_ignore_ascii_case("help"))
    {
        print_banner("");
        print_cli_usage();
        return;
    }

    if args
        .iter()
        .any(|a| a == "--version" || a == "-v" || a.eq_ignore_ascii_case("version"))
    {
        println!(
            "rustrict {} ({}-{})",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::ARCH,
            std::env::consts::OS
        );
        return;
    }

    if args
        .iter()
        .any(|a| a == "--list-interfaces" || a == "-l" || a.eq_ignore_ascii_case("interfaces"))
    {
        print_banner("");
        match platform::list_network_interfaces() {
            Ok(interfaces) => {
                println!("{}", "Detected Network Adapters:".bright_yellow().bold());
                println!(
                    "  {:<6} {:<24} {:<14} {:<20} {:<18} {}",
                    "Index".bold(),
                    "Name".bold(),
                    "Status".bold(),
                    "IPv4 Address".bold(),
                    "MAC Address".bold(),
                    "Description".bold()
                );
                println!("  {}", "-".repeat(95));
                for iface in interfaces {
                    let status_colored = if iface.status.eq_ignore_ascii_case("Up") {
                        iface.status.bright_green().bold()
                    } else {
                        iface.status.dimmed()
                    };
                    let ip_str = match (iface.ip, iface.prefix_len) {
                        (Some(ip), Some(p)) => format!("{}/{}", ip, p),
                        (Some(ip), None) => ip.to_string(),
                        _ => "(no IPv4)".dimmed().to_string(),
                    };
                    println!(
                        "  [{:>3}]  {:<24} {:<14} {:<20} {:<18} {}",
                        iface.index,
                        iface.name.bright_white().bold(),
                        status_colored,
                        ip_str.bright_cyan(),
                        iface.mac.to_string(),
                        iface.description
                    );
                }
                println!();
                println!(
                    "Run 'rustrict --interface <Name|Index>' to launch with a specific adapter."
                );
            }
            Err(e) => {
                eprintln!(
                    "{} Failed to query network interfaces: {}",
                    "[ERR]".bright_red().bold(),
                    e
                );
                std::process::exit(1);
            }
        }
        return;
    }

    if args.len() > 1
        && (args[1].eq_ignore_ascii_case("nic") || args[1].eq_ignore_ascii_case("adapter"))
    {
        let arg_slices: Vec<&str> = args[2..].iter().map(|s| s.as_str()).collect();
        let provider = rustrict::monitor::nic::WindowsPowershellNicProvider::default();
        if let Err(e) = rustrict::monitor::nic::run_nic_cli(&provider, None, &arg_slices) {
            eprintln!("{} {}", "[ERR]".bright_red().bold(), e);
            std::process::exit(1);
        }
        return;
    }

    // Strict validation of options: reject unknown flags starting with '-'
    let mut skip_next = false;
    for (idx, arg) in args.iter().enumerate().skip(1) {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg.starts_with('-') {
            let is_known = match arg.as_str() {
                "-h" | "--help" | "-v" | "--version" | "-l" | "--list-interfaces" | "--offline"
                | "--no-adapter" | "--router-lab" | "--strict" | "--permissive" => true,
                "-i" | "--interface" | "-b" | "--blockmode" | "-s" | "--server"
                | "--server-only" => {
                    // Check if next arg is a value rather than another flag
                    if idx + 1 < args.len() && !args[idx + 1].starts_with('-') {
                        skip_next = true;
                    }
                    true
                }
                _ => {
                    arg.starts_with("--interface=")
                        || arg.starts_with("--server=")
                        || arg.starts_with("--server-only=")
                        || arg.starts_with("--blockmode=")
                }
            };
            if !is_known {
                eprintln!(
                    "{} Unrecognized option '{}'. Run 'rustrict --help' for usage.",
                    "[ERR]".bright_red().bold(),
                    arg
                );
                std::process::exit(2);
            }
        }
    }

    // Reconcile un-reverted static neighbor pins and IPv4 forwarding mutations from previous crashed sessions
    #[cfg(windows)]
    let _ = platform::reconcile_startup_neighbor_pins();
    let _ = platform::reconcile_startup_forwarding();

    // Check for --server and --server-only options
    let mut server_port: Option<u16> = None;
    let mut is_server_only = false;
    for (i, arg) in args.iter().enumerate() {
        if arg == "--server-only" {
            is_server_only = true;
            server_port = Some(
                args.get(i + 1)
                    .and_then(|p| p.parse::<u16>().ok())
                    .unwrap_or(3001),
            );
            break;
        } else if let Some(val) = arg.strip_prefix("--server-only=") {
            is_server_only = true;
            server_port = Some(val.parse::<u16>().unwrap_or(3001));
            break;
        } else if arg == "--server" || arg == "-s" {
            server_port = Some(
                args.get(i + 1)
                    .and_then(|p| p.parse::<u16>().ok())
                    .unwrap_or(3001),
            );
        } else if let Some(val) = arg.strip_prefix("--server=") {
            server_port = Some(val.parse::<u16>().unwrap_or(3001));
        }
    }

    if is_server_only {
        let port = server_port.unwrap_or(3001);
        print_banner("");
        println!(
            "{} Starting standalone API & WebSocket server on port {}...",
            "[SERVER]".bright_cyan().bold(),
            port
        );
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Failed to initialize async runtime");
        let event_bus = rustrict::server::EventBus::new(100);
        let hosts_state = std::sync::Arc::new(parking_lot::RwLock::new(Vec::new()));
        // Lockout prevention must protect the real management plane. Resolve the default
        // route passively (zero active probes) instead of assuming a fixed LAN address.
        let server_iface = match platform::get_default_interface_read_only() {
            Ok(iface) => iface,
            Err(e) => {
                println!(
                    "{} Could not resolve the default gateway for router lockout protection ({}). Falling back to the offline loopback management plane; no LAN management address can be protected until a default route exists.",
                    "[WARN]".yellow().bold(),
                    e
                );
                platform::get_offline_interface()
            }
        };
        println!(
            "{} Router lockout protection: gateway {} | controller {}",
            "[INFO]".cyan().bold(),
            server_iface.gateway,
            server_iface.ip
        );
        let standalone_registry = std::sync::Arc::new(
            rustrict::gateway::admin::RouterRegistry::new(server_iface.gateway),
        );
        standalone_registry.set_controller_ip(server_iface.ip);
        let standalone_engine = std::sync::Arc::new(
            rustrict::gateway::admin::PolicyExecutionEngine::new(standalone_registry),
        );
        let (bind_cfg, app_state) = match build_controller_runtime_state(
            port,
            event_bus,
            hosts_state,
            Some(standalone_engine),
        ) {
            Ok(v) => v,
            Err(e) => {
                eprintln!(
                    "{} Server configuration failure: {}",
                    "[ERR]".bright_red().bold(),
                    e
                );
                std::process::exit(1);
            }
        };
        rt.block_on(async {
            if let Err(e) = rustrict::server::run_server_with_config(bind_cfg, app_state).await {
                eprintln!("{} Server failure: {}", "[ERR]".bright_red().bold(), e);
                std::process::exit(1);
            }
        });
        return;
    }

    print_banner("");

    let is_router_lab = args.iter().any(|a| a == "--router-lab");
    let is_offline = args.iter().any(|a| a == "--offline" || a == "--no-adapter");

    // Parse specified interface flag: -i <val> or --interface <val>
    let mut specified_interface: Option<String> = None;
    for (i, arg) in args.iter().enumerate() {
        if (arg == "-i" || arg == "--interface") && i + 1 < args.len() {
            specified_interface = Some(args[i + 1].clone());
            break;
        } else if let Some(val) = arg.strip_prefix("--interface=") {
            specified_interface = Some(val.to_string());
            break;
        }
    }

    // 1. Run Pre-flight Environment Diagnostics
    let env_status = if is_router_lab || is_offline {
        platform::check_router_lab_environment()
    } else {
        platform::check_environment()
    };

    if !is_router_lab && !is_offline && !env_status.is_admin {
        eprintln!(
            "{} Please run as Administrator (open PowerShell or Command Prompt as Administrator).",
            "[ERR]".bright_red().bold()
        );
        eprintln!("     Or run with '--offline' to inspect state and scopes without administrator privileges.");
        std::process::exit(1);
    }

    if is_router_lab {
        println!(
            "{} Operating in READ-ONLY Router-Lab mode (--router-lab active).",
            "[MODE]".bright_cyan().bold()
        );
        if !env_status.is_admin {
            println!(
                "{} Running with standard-user privileges (Administrator not required in router-lab mode).",
                "[INFO]".cyan().bold()
            );
        }
        println!(
            "     Local packet injection (Npcap/WinDivert), active probes, and OS forwarding mutations are disabled.\n"
        );
    } else if is_offline {
        println!(
            "{} Operating in DECOUPLED OFFLINE mode (--offline active).",
            "[MODE]".bright_yellow().bold()
        );
        println!("     Physical adapter binding and live packet injection are decoupled.\n");
    } else {
        if !env_status.npcap_available {
            eprintln!(
                "{} Warning: {}",
                "[WARN]".yellow().bold(),
                env_status.npcap_details
            );
        }
        if !env_status.windivert_available {
            eprintln!(
                "{} Warning: {}",
                "[WARN]".yellow().bold(),
                env_status.windivert_details
            );
        }
    }

    // 2. Discover network interface
    let mut app = if is_offline {
        let iface = platform::get_offline_interface();
        println!(
            "{} Active interface: {}",
            "OK".bright_green().bold(),
            iface.name.bright_cyan().bold()
        );
        println!(
            "     Decoupled session: Local IP {} (no live network probing)\n",
            iface.ip
        );
        RustrictCli::new(iface)
    } else if is_router_lab {
        let resolver = platform::SystemReadOnlyInterfaceResolver;
        match RustrictCli::bootstrap_router_lab(&resolver) {
            Ok(cli) => {
                let iface = cli.iface();
                println!(
                    "{} Resolved default interface (read-only): {}",
                    "OK".bright_green().bold(),
                    iface.name.bright_cyan().bold()
                );
                let gateway_mac_str = if iface.gateway_mac.is_zero() {
                    "unresolved (read-only mode; zero network probes)"
                        .yellow()
                        .to_string()
                } else {
                    format!("{} (cached)", iface.gateway_mac)
                };
                println!(
                    "     IP: {}  |  Netmask: {}  |  Gateway: {} ({})\n",
                    iface.ip.to_string().bright_white(),
                    iface.netmask.to_string().bright_white(),
                    iface.gateway.to_string().bright_white(),
                    gateway_mac_str
                );
                cli
            }
            Err(e) => {
                eprintln!(
                    "{} Failed to resolve network interface in read-only router-lab mode: {}",
                    "[ERR]".bright_red().bold(),
                    e
                );
                std::process::exit(1);
            }
        }
    } else {
        let iface: NetworkInterface = if let Some(ref id) = specified_interface {
            match platform::get_interface_by_name_or_index(id) {
                Ok(iface) => iface,
                Err(e) => {
                    eprintln!(
                        "{} Failed to bind interface '{}': {}",
                        "[ERR]".bright_red().bold(),
                        id,
                        e
                    );
                    std::process::exit(1);
                }
            }
        } else {
            match platform::get_default_interface() {
                Ok(iface) => iface,
                Err(e) => {
                    eprintln!(
                        "{} Failed to automatically resolve default network interface: {}",
                        "[ERR]".bright_red().bold(),
                        e
                    );
                    eprintln!(
                        "\n{} Available adapters on this machine:",
                        "[INFO]".cyan().bold()
                    );
                    if let Ok(adapters) = platform::list_network_interfaces() {
                        for a in adapters {
                            println!(
                                "  [{:>2}] {:<22} Status: {:<12} IP: {}",
                                a.index,
                                a.name.bold(),
                                a.status,
                                a.ip.map(|i| i.to_string()).unwrap_or_else(|| "-".into())
                            );
                        }
                    }
                    eprintln!(
                        "\nPlease run with '--interface <Name|Index>' to select an adapter, or '--offline' to run decoupled."
                    );
                    std::process::exit(1);
                }
            }
        };

        println!(
            "{} Resolved active interface: {}",
            "OK".bright_green().bold(),
            iface.name.bright_cyan().bold()
        );
        println!(
            "     IP: {}  |  Netmask: {}  |  Gateway: {} ({})\n",
            iface.ip.to_string().bright_white(),
            iface.netmask.to_string().bright_white(),
            iface.gateway.to_string().bright_white(),
            iface.gateway_mac.to_string().bright_white()
        );

        RustrictCli::new(iface)
    };

    // Apply startup flags if provided (permissive by default unless --strict is explicitly passed)
    if args.iter().any(|a| a == "--strict") {
        app.set_strict_mode(true);
        println!(
            "{} Strict mode explicitly enabled by CLI flag.",
            "[SCOPE]".bright_yellow().bold()
        );
    } else if args.iter().any(|a| a == "--permissive") {
        app.set_strict_mode(false);
        println!(
            "{} Permissive scope mode explicitly enabled by CLI flag.",
            "[SCOPE]".bright_green().bold()
        );
    }

    for (i, arg) in args.iter().enumerate() {
        if (arg == "--blockmode" || arg == "-b") && i + 1 < args.len() {
            let mode_str = args[i + 1].to_lowercase();
            if mode_str == "mitm" || mode_str == "kernel" {
                app.set_spoofer_mode(rustrict::spoofer::SpooferMode::Mitm);
            } else if mode_str == "blackhole" || mode_str == "l2" {
                app.set_spoofer_mode(rustrict::spoofer::SpooferMode::Blackhole);
            }
        }
    }

    // Spawn background API server if --server flag was provided
    let _async_runtime = if let Some(port) = server_port {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Failed to initialize async runtime");
        let event_bus = rustrict::server::EventBus::new(100);
        let hosts_state = std::sync::Arc::new(parking_lot::RwLock::new(Vec::new()));

        let (bind_cfg, app_state) = match build_controller_runtime_state(
            port,
            event_bus.clone(),
            hosts_state.clone(),
            Some(app.policy_engine().clone()),
        ) {
            Ok(v) => v,
            Err(e) => {
                eprintln!(
                    "{} Server configuration failure: {}",
                    "[ERR]".bright_red().bold(),
                    e
                );
                std::process::exit(1);
            }
        };
        let _guard = rt.enter();
        app.attach_correlation_engine(app_state.correlation.clone());
        rustrict::server::spawn_server_background_with_config(bind_cfg, app_state);
        app.attach_server_bridge(hosts_state, event_bus);
        Some(rt)
    } else {
        None
    };

    // Install panic hook to ensure network forwarding cleanup if an unhandled panic unwinds
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = platform::cleanup_forwarding();
        #[cfg(windows)]
        let _ = platform::reconcile_startup_neighbor_pins();
        default_hook(info);
    }));

    struct InteractiveExitGuard {
        active: bool,
    }
    impl Drop for InteractiveExitGuard {
        fn drop(&mut self) {
            if self.active {
                let report = platform::cleanup_forwarding();
                #[cfg(windows)]
                let _ = platform::reconcile_startup_neighbor_pins();
                if !report.is_success() {
                    for (iface_name, err) in &report.failed_interfaces {
                        eprintln!(
                            "{} Failed to restore forwarding on interface '{}': {}",
                            "[ERR]".bright_red().bold(),
                            iface_name,
                            err
                        );
                    }
                }
            }
        }
    }
    let _exit_guard = InteractiveExitGuard {
        active: !is_router_lab && !is_offline,
    };

    // 3. Start interactive REPL
    app.run_interactive();
}

fn build_controller_runtime_state(
    port: u16,
    event_bus: rustrict::server::EventBus,
    hosts_state: std::sync::Arc<parking_lot::RwLock<Vec<rustrict::types::Host>>>,
    router_engine: Option<std::sync::Arc<rustrict::gateway::admin::PolicyExecutionEngine>>,
) -> Result<
    (
        rustrict::server::ControllerBindConfig,
        std::sync::Arc<rustrict::server::AppState>,
    ),
    String,
> {
    let bind_cfg = rustrict::server::ControllerBindConfig::from_env(port)?;
    let registry_path = rustrict::server::resolve_device_registry_path()?;
    let legacy_path = rustrict::server::legacy_localappdata_registry_path();
    let registry = rustrict::server::DeviceRegistry::open_strict_with_migration(
        registry_path,
        legacy_path.as_deref(),
    )?;

    let token = match std::env::var("RUSTRICT_API_TOKEN") {
        Ok(val) if !val.trim().is_empty() => val,
        _ => {
            let mut buf = [0u8; 32];
            getrandom::getrandom(&mut buf)
                .map_err(|e| format!("CSPRNG failed to generate API auth token: {}", e))?;
            let generated: String = buf.iter().map(|b| format!("{:02x}", b)).collect();
            println!(
                "{} Generated ephemeral API Bearer Auth Token (one-time display): {}",
                "[SERVER AUTH]".bright_cyan().bold(),
                generated.bright_yellow().bold()
            );
            generated
        }
    };

    let mut app_state = rustrict::server::AppState::new_with_registry(
        event_bus,
        hosts_state,
        Some(token),
        router_engine,
        std::sync::Arc::new(registry),
    );
    app_state.trusted_proxy_mode = bind_cfg.trusted_proxy_mode;
    if let Ok(origins) = std::env::var("RUSTRICT_ALLOWED_ORIGINS") {
        app_state.trusted_origins = origins
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }

    rustrict::server::validate_controller_bind(&bind_cfg, &app_state)?;
    Ok((bind_cfg, std::sync::Arc::new(app_state)))
}
