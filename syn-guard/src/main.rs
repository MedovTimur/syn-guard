use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, bail};
use aya::{
    Ebpf, include_bytes_aligned,
    maps::{Array, PerCpuArray, PerCpuValues},
    programs::{Xdp, XdpFlags},
};
use clap::{Parser, ValueEnum};
use signal_hook::{
    consts::signal::{SIGINT, SIGTERM},
    flag,
};

use syn_guard_common::{Config, Counters};

#[derive(ValueEnum, Clone, Copy, Debug)]
enum XdpMode {
    /// DRV first, fallback to SKB
    Auto,
    /// Driver/native mode (fastest, requires NIC/driver support)
    Drv,
    /// Generic skb mode (works on veth, most stable in VMs)
    Skb,
}

#[derive(Parser, Debug)]
struct Opt {
    /// IPv4 address assigned to the target interface
    #[arg(long)]
    addr: Ipv4Addr,

    /// Destination TCP port to protect
    #[arg(long)]
    dest_port: u16,

    /// XDP attach mode
    #[arg(long, value_enum, default_value_t = XdpMode::Auto)]
    xdp_mode: XdpMode,

    /// Stats print interval
    #[arg(long, default_value_t = 2)]
    stats_interval: u64,
}

// XDP attaches to an interface name
// try to find iface from IPv4
fn iface_by_ipv4(ip: Ipv4Addr) -> Result<String> {
    for iface in if_addrs::get_if_addrs().context("get_if_addrs failed")? {
        if let std::net::IpAddr::V4(v4) = iface.ip() {
            if v4 == ip {
                return Ok(iface.name);
            }
        }
    }
    bail!("No interface found with IPv4={ip}");
}

// The kernel must allow the process to allocate sufficient locked memory for eBPF objects
fn bump_memlock_rlimit() {
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
}

fn zero_counters() -> Counters {
    Counters {
        pass: 0,
        drop: 0,
        syn_seen: 0,
        banned: 0,
        bl_hits: 0,
        parse_err: 0,
        _pad: 0,
    }
}

fn sum_percpu(values: &PerCpuValues<Counters>) -> Counters {
    let mut t = zero_counters();
    for v in values.iter() {
        t.pass += v.pass;
        t.drop += v.drop;
        t.syn_seen += v.syn_seen;
        t.banned += v.banned;
        t.bl_hits += v.bl_hits;
        t.parse_err += v.parse_err;
    }
    t
}

fn sub(a: Counters, b: Counters) -> Counters {
    Counters {
        pass: a.pass.saturating_sub(b.pass),
        drop: a.drop.saturating_sub(b.drop),
        syn_seen: a.syn_seen.saturating_sub(b.syn_seen),
        banned: a.banned.saturating_sub(b.banned),
        bl_hits: a.bl_hits.saturating_sub(b.bl_hits),
        parse_err: a.parse_err.saturating_sub(b.parse_err),
        _pad: 0,
    }
}

fn main() -> Result<()> {
    bump_memlock_rlimit();

    let opt = Opt::parse();
    let iface = iface_by_ipv4(opt.addr)?;

    let mut bpf = Ebpf::load(include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/syn-guard"
    )))
    .context("loading eBPF object")?;

    // Write runtime configuration to CONFIG[0] so the eBPF program can match dst ip:port and thresholds
    {
        let cfg = Config {
            window_ns: 1_000_000_000,
            dst_ip: opt.addr.octets(),
            syn_threshold: 200,
            dst_port: opt.dest_port.to_be_bytes(),
            _pad0: [0; 2],
            _pad1: [0; 4],
        };

        let map = bpf.map_mut("CONFIG").context("CONFIG map not found")?;
        let mut config_map: Array<_, Config> =
            Array::try_from(map).context("CONFIG map type mismatch")?;
        config_map.set(0, cfg, 0).context("CONFIG[0] set failed")?;
    }

    let program: &mut Xdp = bpf
        .program_mut("syn_guard")
        .context("program syn_guard not found")?
        .try_into()
        .context("program syn_guard is not an XDP program")?;

    program.load().context("XDP program load failed")?;

    // Attach XDP
    let (mode_name, link_id) = {
        match opt.xdp_mode {
            XdpMode::Skb => {
                let id = program
                    .attach(&iface, XdpFlags::SKB_MODE)
                    .with_context(|| format!("attach XDP SKB_MODE to iface={iface}"))?;
                ("SKB_MODE", id)
            }
            XdpMode::Drv => {
                let id = program
                    .attach(&iface, XdpFlags::DRV_MODE)
                    .with_context(|| format!("attach XDP DRV_MODE to iface={iface}"))?;
                ("DRV_MODE", id)
            }
            XdpMode::Auto => match program.attach(&iface, XdpFlags::DRV_MODE) {
                Ok(id) => ("DRV_MODE", id),
                Err(e) => {
                    eprintln!("warn: DRV_MODE attach failed: {e:#}. Falling back to SKB_MODE.");
                    let id = program
                        .attach(&iface, XdpFlags::SKB_MODE)
                        .with_context(|| format!("attach XDP SKB_MODE to iface={iface}"))?;
                    ("SKB_MODE", id)
                }
            },
        }
    };

    println!(
        "Attached XDP ({mode_name}) to {iface}. Filtering dst {}:{}",
        opt.addr, opt.dest_port
    );

    // Stats map is optional
    let stats: Option<PerCpuArray<_, Counters>> = if let Some(m) = bpf.map("STATS") {
        Some(PerCpuArray::try_from(m).context("STATS map type mismatch")?)
    } else {
        eprintln!("warn: STATS map not found (build ebpf with feature \"stats\")");
        None
    };

    // Graceful shutdown: flip an atomic flag on SIGINT/SIGTERM
    let term = Arc::new(AtomicBool::new(false));
    flag::register(SIGINT, Arc::clone(&term)).context("register SIGINT")?;
    flag::register(SIGTERM, Arc::clone(&term)).context("register SIGTERM")?;

    let interval = Duration::from_secs(opt.stats_interval.max(1));
    let mut prev_total = zero_counters();

    // Main loop: poll counters and print per-interval deltas
    while !term.load(Ordering::Relaxed) {
        if let Some(s) = stats.as_ref() {
            let vals = s.get(&0, 0).context("STATS[0] read failed")?;
            let total = sum_percpu(&vals);
            let d = sub(total, prev_total);

            // Avoid spamming and print only if something changed in this interval
            if d.pass != 0
                || d.drop != 0
                || d.syn_seen != 0
                || d.banned != 0
                || d.bl_hits != 0
                || d.parse_err != 0
            {
                println!(
                    "stats(+{}s): pass={} drop={} syn_seen={} banned={} bl_hits={} parse_err={}",
                    opt.stats_interval,
                    d.pass,
                    d.drop,
                    d.syn_seen,
                    d.banned,
                    d.bl_hits,
                    d.parse_err
                );
            }

            prev_total = total;
        }
        std::thread::sleep(interval);
    }

    drop(stats);

    println!("Stopping... detaching XDP ({mode_name}) from {iface}");

    let program: &mut Xdp = bpf
        .program_mut("syn_guard")
        .context("program syn_guard not found")?
        .try_into()
        .context("program syn_guard is not an XDP program")?;

    if let Err(e) = program.detach(link_id) {
        eprintln!("warn: detach failed: {e:#}");
    } else {
        println!("Detached.");
    }

    Ok(())
}
