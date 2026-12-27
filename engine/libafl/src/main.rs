mod broker;
mod cmplog;
mod plugins;
mod prism_mutator;
mod sand;
mod stats;
mod store;
mod topology;
mod trim;
mod tui;
mod worker;

use clap::{Parser, Subcommand};
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use store::SqliteStore;
use topology::LaunchPlan;

#[derive(Parser, Debug)]
#[command(name = "fuzzkit-libafl", about = "LibAFL forkserver engine for fuzzkit")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Launch a fuzzing fleet from topology.rb plan-launch JSON
    Run {
        /// Path to .launch.plan.json
        #[arg(long)]
        plan: PathBuf,
        /// Path to SQLite WAL corpus database
        #[arg(long)]
        db: PathBuf,
        /// Optional bin directory for resolving libprismmutator.so
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        /// LLMP broker TCP port (localhost)
        #[arg(long, default_value_t = 1337)]
        broker_port: u16,
        /// Remote LLMP broker address (HOST:PORT or IP:PORT) for B2B peering
        #[arg(
            long = "peer-broker",
            alias = "remote-broker-addr",
            value_name = "HOST:PORT",
            value_parser = parse_socket_addr
        )]
        peer_broker: Option<SocketAddr>,
        /// Optional worker stdout redirect file
        #[arg(long)]
        stdout_log: Option<PathBuf>,
    },
    /// Export deduplicated corpus blobs from SQLite to a directory
    Export {
        /// Path to SQLite WAL corpus database
        #[arg(long)]
        db: PathBuf,
        /// Destination directory
        #[arg(long)]
        out: PathBuf,
        /// Strip leading N header bytes before writing
        #[arg(long, default_value_t = 0)]
        strip_header: usize,
        /// Include crashing inputs in export
        #[arg(long, default_value_t = false)]
        include_crashes: bool,
    },
    /// Interactive TUI dashboard reading SQLite corpus.db
    Tui {
        /// Workspace directory or corpus.db path (auto-discovers ./corpus.db or ./.fuzzkit/out/corpus.db if omitted)
        target: Option<PathBuf>,
        /// Optional explicit path to SQLite WAL corpus database
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional logs directory (for tailing libafl.log / live_triage.log)
        #[arg(long)]
        logs_dir: Option<PathBuf>,
        /// Optional campaign title shown in header
        #[arg(long)]
        title: Option<String>,
        /// Refresh interval in milliseconds
        #[arg(long, default_value_t = 500)]
        refresh_ms: u64,
    },
    /// Print a compact JSON summary of a corpus.db workspace for host discovery TUIs
    Snapshot {
        /// Workspace directory or corpus.db path (auto-discovers ./corpus.db or ./.fuzzkit/out/corpus.db if omitted)
        target: Option<PathBuf>,
        /// Optional explicit path to SQLite WAL corpus database
        #[arg(long)]
        db: Option<PathBuf>,
    },
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.cmd {
        Command::Run {
            plan,
            db,
            bin_dir,
            broker_port,
            peer_broker,
            stdout_log,
        } => {
            let lp = match LaunchPlan::from_file(&plan) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            };
            let workers = lp.resolve_workers(bin_dir.as_deref());
            eprintln!(
                "[fuzzkit-libafl] starting {} workers (db={})",
                workers.len(),
                db.display()
            );
            worker::run_fleet(workers, db, bin_dir, broker_port, peer_broker, stdout_log)
        }
        Command::Export {
            db,
            out,
            strip_header,
            include_crashes,
        } => match SqliteStore::open(&db)
            .and_then(|s| s.export_blobs(&out, strip_header, include_crashes))
        {
            Ok(n) => {
                println!("exported {n} unique blobs to {}", out.display());
                Ok(())
            }
            Err(e) => Err(e),
        },
        Command::Tui {
            target,
            db,
            logs_dir,
            title,
            refresh_ms,
        } => {
            let (resolved_db, resolved_logs, resolved_title) =
                tui::resolve_tui_target(target, db, logs_dir, title);
            tui::run_tui(resolved_db, resolved_logs, resolved_title, refresh_ms)
        }
        Command::Snapshot { target, db } => {
            let (resolved_db, _, _) = tui::resolve_tui_target(target, db, None, None);
            let snap = tui::load_snapshot(&resolved_db, None, tui::LogSource::Libafl);
            let summary = tui::summarize_snapshot(&snap);
            match serde_json::to_string(&summary) {
                Ok(json) => {
                    println!("{json}");
                    Ok(())
                }
                Err(e) => Err(format!("serialize snapshot summary: {e}")),
            }
        }
    };

    if let Err(e) = res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn parse_socket_addr(s: &str) -> Result<SocketAddr, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("remote broker address cannot be empty".to_string());
    }
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let addrs: Vec<SocketAddr> = trimmed
        .to_socket_addrs()
        .map_err(|e| format!("invalid peer broker address '{trimmed}': {e}"))?
        .collect();
    addrs
        .iter()
        .copied()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.into_iter().next())
        .ok_or_else(|| {
            format!("invalid peer broker address '{trimmed}': resolved to no addresses")
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn parse_socket_addr_accepts_ip_and_hostname() {
        let ip = parse_socket_addr("127.0.0.1:1337").expect("IPv4 literal should parse");
        assert_eq!(ip, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1337));

        let host = parse_socket_addr("localhost:1337").expect("localhost should resolve");
        assert_eq!(host.port(), 1337);
        assert!(host.ip().is_loopback());
    }

    #[test]
    fn parse_socket_addr_rejects_invalid_strings() {
        for bad in ["", "   ", "127.0.0.1", "127.0.0.1:99999", "no-port-here", ":1337"] {
            assert!(
                parse_socket_addr(bad).is_err(),
                "expected error for invalid address '{bad}'"
            );
        }
    }

    #[test]
    fn cli_parses_peer_broker_and_alias() {
        let cli = Cli::try_parse_from([
            "fuzzkit-libafl",
            "run",
            "--plan",
            "/tmp/plan.json",
            "--db",
            "/tmp/corpus.db",
            "--peer-broker",
            "127.0.0.1:2337",
        ])
        .expect("--peer-broker should parse");
        match cli.cmd {
            Command::Run { peer_broker, .. } => {
                assert_eq!(
                    peer_broker,
                    Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2337))
                );
            }
            _ => panic!("expected Command::Run"),
        }

        let cli_alias = Cli::try_parse_from([
            "fuzzkit-libafl",
            "run",
            "--plan",
            "/tmp/plan.json",
            "--db",
            "/tmp/corpus.db",
            "--remote-broker-addr",
            "localhost:3337",
        ])
        .expect("--remote-broker-addr alias should parse");
        match cli_alias.cmd {
            Command::Run { peer_broker, .. } => {
                let addr = peer_broker.expect("expected Some(SocketAddr)");
                assert_eq!(addr.port(), 3337);
                assert!(addr.ip().is_loopback());
            }
            _ => panic!("expected Command::Run"),
        }
    }

    #[test]
    fn cli_parses_tui_positional_and_optional_flags() {
        let bare = Cli::try_parse_from(["fuzzkit-libafl", "tui"]).expect("bare tui should parse");
        match bare.cmd {
            Command::Tui {
                target,
                db,
                logs_dir,
                title,
                refresh_ms,
            } => {
                assert!(target.is_none());
                assert!(db.is_none());
                assert!(logs_dir.is_none());
                assert!(title.is_none());
                assert_eq!(refresh_ms, 500);
            }
            _ => panic!("expected Command::Tui"),
        }

        let with_target = Cli::try_parse_from([
            "fuzzkit-libafl",
            "tui",
            "/tmp/fuzz-prism",
            "--title",
            "nightly",
            "--refresh-ms",
            "250",
        ])
        .expect("tui with target should parse");
        match with_target.cmd {
            Command::Tui {
                target,
                title,
                refresh_ms,
                ..
            } => {
                assert_eq!(target, Some(PathBuf::from("/tmp/fuzz-prism")));
                assert_eq!(title.as_deref(), Some("nightly"));
                assert_eq!(refresh_ms, 250);
            }
            _ => panic!("expected Command::Tui"),
        }
    }

    #[test]
    fn cli_parses_snapshot_target_and_db_flag() {
        let with_target = Cli::try_parse_from(["fuzzkit-libafl", "snapshot", "/tmp/fuzz"])
            .expect("snapshot with target should parse");
        match with_target.cmd {
            Command::Snapshot { target, db } => {
                assert_eq!(target, Some(PathBuf::from("/tmp/fuzz")));
                assert!(db.is_none());
            }
            _ => panic!("expected Command::Snapshot"),
        }

        let with_db = Cli::try_parse_from([
            "fuzzkit-libafl",
            "snapshot",
            "--db",
            "/tmp/fuzz/corpus.db",
        ])
        .expect("snapshot with --db should parse");
        match with_db.cmd {
            Command::Snapshot { target, db } => {
                assert!(target.is_none());
                assert_eq!(db, Some(PathBuf::from("/tmp/fuzz/corpus.db")));
            }
            _ => panic!("expected Command::Snapshot"),
        }
    }
}
