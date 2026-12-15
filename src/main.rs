mod cli;
mod frame;
mod iface;
mod output;
mod resolve;
mod scan;
mod socket;
mod targets;
mod vendor;

use std::io::{self, BufReader, Write};
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{CommandFactory, Parser};
use serde_json::json;

use cli::Cli;
use frame::{Arp, Ether, Mac};
use iface::Interface;
use output::{Row, Template};
use vendor::Vendors;

const NAME: &str = env!("CARGO_PKG_NAME");
const VERSION: &str = env!("CARGO_PKG_VERSION");
const URL: &str = "https://github.com/rangertaha/arp-scan-rs";

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(if e.use_stderr() { 1 } else { 0 });
        }
    };
    match run(&cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{NAME}: {e:#}");
            ExitCode::from(1)
        }
    }
}

fn warn(msg: impl std::fmt::Display) {
    eprintln!("{NAME}: {msg}");
}

fn run(cli: &Cli) -> Result<ExitCode> {
    if cli.man {
        let mut page = Vec::new();
        clap_mangen::Man::new(Cli::command()).render(&mut page)?;
        io::stdout().write_all(&page)?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(shell) = cli.completions {
        clap_complete::generate(shell, &mut Cli::command(), NAME, &mut io::stdout());
        return Ok(ExitCode::SUCCESS);
    }
    if cli.localnet && (!cli.targets.is_empty() || cli.file.is_some()) {
        bail!("--localnet can't be used with --file or targets on the command line");
    }
    if !cli.localnet && cli.targets.is_empty() && cli.file.is_none() {
        bail!("no targets: give hosts on the command line, --file or --localnet");
    }
    let template = cli.format.as_deref().map(Template::parse).transpose()?;

    let iface = iface::pick(
        &iface::list().context("can't list interfaces")?,
        cli.interface.as_deref(),
    )?;
    let mac = iface.mac.expect("picked interfaces have a MAC");
    let promisc = cli.arpsha.is_some_and(|m| m != mac);
    let mut sock =
        socket::PacketSocket::open(iface.index, promisc).map_err(|e| socket_error(e, &iface))?;
    drop_privileges()?;

    let text = !cli.json;
    let mut out = io::stdout().lock();
    if text && !cli.plain {
        writeln!(
            out,
            "Interface: {}, type: EN10MB, MAC: {mac}, IPv4: {}",
            iface.name,
            iface
                .addr
                .map_or("(none)".to_string(), |(a, _)| a.to_string())
        )?;
        out.flush()?;
    }

    let hosts = host_list(cli, &iface)?;
    if hosts.is_empty() {
        bail!("no hosts to process");
    }
    let spa = source_address(cli, &iface)?;
    let vendors = if cli.quiet || template.as_ref().is_some_and(|t| !t.needs_vendor()) {
        None
    } else {
        Some(Vendors::load(
            cli.ouifile.as_deref().map(Path::new),
            cli.macfile.as_deref().map(Path::new),
        )?)
    };

    if let Some(v) = &vendors
        && cli.verbose > 1
    {
        eprintln!("---\tLoaded {} vendor entries", v.len());
    }

    if text && !cli.plain {
        writeln!(
            out,
            "Starting {NAME} {VERSION} with {} hosts ({URL})",
            hosts.len()
        )?;
        out.flush()?;
    }

    let eth = Ether {
        dst: cli.destaddr.unwrap_or(Mac::BROADCAST),
        src: cli.srcaddr.unwrap_or(mac),
        proto: cli.prototype,
        vlan: cli.vlan,
    };
    let base = Arp {
        hrd: cli.arphrd,
        pro: cli.arppro,
        hln: cli.arphln,
        pln: cli.arppln,
        op: cli.arpop,
        tha: cli.arptha.unwrap_or(Mac::ZERO),
        ..Arp::request(
            cli.arpsha.unwrap_or(mac),
            spa.unwrap_or(Ipv4Addr::UNSPECIFIED),
            Ipv4Addr::UNSPECIFIED,
        )
    };
    let padding = cli.padding.clone().map(|b| b.0).unwrap_or_default();
    let cfg = scan::Config {
        retry: cli.retry,
        timeout: Duration::from_millis(cli.timeout),
        backoff: cli.backoff,
        interval: cli.send_interval(),
        limit: cli.limit,
    };
    let verbose = cli.verbose;
    let request = |ip: Ipv4Addr| {
        let mut arp = base.clone();
        arp.tpa = ip;
        if spa.is_none() {
            arp.spa = ip;
        }
        if verbose > 1 {
            eprintln!("---\tSending ARP request to {ip}");
        }
        frame::build(&eth, &arp, &padding)
    };

    let mut rows = Vec::new();
    let mut write_err: Option<io::Error> = None;
    let on_reply = |r: scan::Response| {
        if cli.ignoredups && r.count > 1 {
            return;
        }
        let vendor = vendors.as_ref().map(|v| v.describe(&r.packet.arp.sha));
        let name = cli
            .resolve
            .then(|| resolve::name_of(r.packet.arp.spa))
            .flatten();
        let row = Row::new(&r, vendor, name, cli.rtt);
        if !text {
            rows.push(row.json());
            return;
        }
        let line = match &template {
            Some(t) => t.render(&row),
            None => row.line(),
        };
        if write_err.is_none()
            && let Err(e) = writeln!(out, "{line}").and_then(|_| out.flush())
        {
            write_err = Some(e);
        }
    };
    let on_pass = |n: u32| {
        if verbose > 0 {
            eprintln!("---\tPass {n} complete");
        }
    };
    sock.set_send_retry(cli.retry_send, cli.retry_send_interval);
    let summary =
        scan::run(&mut sock, &hosts, &cfg, request, on_reply, on_pass).context("scan failed")?;
    if let Some(e) = write_err {
        if e.kind() == io::ErrorKind::BrokenPipe {
            return Ok(ExitCode::SUCCESS);
        }
        return Err(e.into());
    }
    let packets = sock.stats().unwrap_or((0, 0));

    let mut out = io::stdout().lock();
    if cli.json {
        let doc = json!({
            "format": 1,
            "version": VERSION,
            "interface": {
                "name": iface.name,
                "mac": mac.to_string(),
                "ipv4": iface.addr.map(|(a, _)| a.to_string()),
            },
            "hosts": rows,
            "summary": {
                "scanned": summary.hosts,
                "responded": summary.responded,
                "requests_sent": summary.sent,
                "elapsed_s": (summary.elapsed.as_secs_f64() * 1000.0).round() / 1000.0,
                "packets_received": packets.0,
                "packets_dropped": packets.1,
            },
        });
        writeln!(out, "{}", serde_json::to_string_pretty(&doc)?)?;
    } else if !cli.plain {
        writeln!(out)?;
        writeln!(
            out,
            "{}",
            output::footer(
                NAME,
                VERSION,
                packets,
                summary.hosts,
                summary.elapsed,
                summary.responded
            )
        )?;
    }
    out.flush()?;
    if cli.limit.is_some_and(|l| summary.responded < l) {
        return Ok(ExitCode::from(1));
    }
    Ok(ExitCode::SUCCESS)
}

/// The hosts to scan: the interface's subnet, or the targets given on the
/// command line and in --file, in the order given (shuffled with --random).
fn host_list(cli: &Cli, iface: &Interface) -> Result<Vec<Ipv4Addr>> {
    let mut hosts = if cli.localnet {
        let Some((addr, mask)) = iface.addr else {
            bail!("--localnet needs an IPv4 address on {}", iface.name);
        };
        targets::localnet(addr, mask)?
    } else {
        let mut specs = cli.targets.clone();
        if let Some(f) = &cli.file {
            let list = if f == "-" {
                targets::read_list(io::stdin().lock())
            } else {
                let file = std::fs::File::open(f).with_context(|| format!("can't open {f}"))?;
                targets::read_list(BufReader::new(file))
            };
            specs.extend(list.with_context(|| format!("can't read {f}"))?);
        }
        targets::expand(&specs, cli.numeric, warn)?
    };
    if cli.random {
        let seed = cli.randomseed.unwrap_or_else(|| {
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default();
            t.as_nanos() as u64 ^ u64::from(std::process::id()) << 32
        });
        targets::shuffle(&mut hosts, seed);
    }
    Ok(hosts)
}

/// The ARP sender address: --arpspa, the interface's address, or 0.0.0.0
/// with a warning. None means each request uses its target's address
/// (--arpspa dest).
fn source_address(cli: &Cli, iface: &Interface) -> Result<Option<Ipv4Addr>> {
    match cli.arpspa.as_deref() {
        Some("dest") => Ok(None),
        Some(s) => s
            .parse()
            .map(Some)
            .map_err(|_| anyhow::anyhow!("--arpspa: {s:?} is not an IPv4 address or \"dest\"")),
        None => match iface.addr {
            Some((a, _)) => Ok(Some(a)),
            None => {
                warn(format_args!(
                    "{} has no IPv4 address, using 0.0.0.0 as the source address; set one with --arpspa",
                    iface.name
                ));
                Ok(Some(Ipv4Addr::UNSPECIFIED))
            }
        },
    }
}

fn socket_error(e: io::Error, iface: &Interface) -> anyhow::Error {
    if matches!(e.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)) {
        let exe = std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| NAME.to_string());
        return anyhow::anyhow!(
            "can't open a packet socket on {}: {e}. It needs CAP_NET_RAW: run as root, or sudo setcap cap_net_raw+ep {exe}",
            iface.name
        );
    }
    anyhow::anyhow!("can't open a packet socket on {}: {e}", iface.name)
}

/// Gives up set-user-ID and every capability once the socket is open; the
/// open socket keeps working without them.
fn drop_privileges() -> Result<()> {
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const CAP_VERSION_3: u32 = 0x2008_0522;

    let fail = |what: &str| anyhow::anyhow!("dropping {what}: {}", io::Error::last_os_error());
    // SAFETY: plain id syscalls with no pointers.
    unsafe {
        let gid = libc::getgid();
        if libc::getegid() != gid && libc::setresgid(gid, gid, gid) != 0 {
            return Err(fail("group privileges"));
        }
        let uid = libc::getuid();
        if libc::geteuid() != uid && libc::setresuid(uid, uid, uid) != 0 {
            return Err(fail("user privileges"));
        }
    }
    let mut header = CapHeader {
        version: CAP_VERSION_3,
        pid: 0,
    };
    let data = [CapData::default(); 2];
    // SAFETY: header and data are valid capset(2) arguments for version 3.
    let rc = unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) };
    if rc != 0 {
        return Err(fail("capabilities"));
    }
    Ok(())
}
