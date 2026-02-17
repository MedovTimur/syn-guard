#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action,
    helpers::bpf_ktime_get_ns,
    macros::{map, xdp},
    maps::{Array, HashMap, LruHashMap},
    programs::XdpContext,
};

use syn_guard_common::{Config, SynStats};

use network_types::{
    eth::{EthHdr, EtherType},
    ip::{IpProto, Ipv4Hdr},
    tcp::TcpHdr,
};

mod packet;
mod stats;
use crate::packet::read_at;

// Single-slot config map. Userspace writes dst_ip/dst_port and thresholds here
#[map]
static CONFIG: Array<Config> = Array::with_max_entries(1, 0);

/// Blacklist: key = source IPv4 (network-order bytes). Value is a dummy marker (presence == banned)
#[map]
static BLACKLIST: HashMap<[u8; 4], u8> = HashMap::with_max_entries(65536, 0);

/// Per-source SYN counters with LRU eviction to cap memory under many unique sources
#[map]
static SYN_STATS: LruHashMap<[u8; 4], SynStats> = LruHashMap::with_max_entries(65536, 0);

macro_rules! pass {
    () => {{
        stats::ctr_pass();
        return Ok(xdp_action::XDP_PASS);
    }};
}

macro_rules! drop_ {
    () => {{
        stats::ctr_drop();
        return Ok(xdp_action::XDP_DROP);
    }};
}

#[xdp]
pub fn syn_guard(ctx: XdpContext) -> u32 {
    // Never drop on parse errors: if we can't safely parse headers, we let the packet pass
    match try_syn_guard(&ctx) {
        Ok(action) => action,
        Err(_) => {
            stats::ctr_parse_err();
            xdp_action::XDP_PASS
        }
    }
}

fn try_syn_guard(ctx: &XdpContext) -> Result<u32, ()> {
    // Load runtime configuration from CONFIG[0]
    let cfg_ptr = CONFIG.get_ptr(0).ok_or(())?;
    let cfg = unsafe { &*cfg_ptr };

    // Ethernet header
    // Parse only IPv4 and ignore everything else (IPv6, ARP, VLAN, ...)
    let eth: EthHdr = read_at(ctx, 0)?;
    match eth.ether_type() {
        Ok(EtherType::Ipv4) => {}
        _ => pass!(),
    }

    // IPv4 header
    let ip_off = EthHdr::LEN;
    let ip: Ipv4Hdr = read_at(ctx, ip_off)?;

    // Ignore fragmented packets: reassembly is not possible in XDP, and fragments complicate parsing
    let frags = u16::from_be_bytes(ip.frags);
    let frag_off = frags & 0x1fff;
    let more_frags = (frags & 0x2000) != 0;
    if frag_off != 0 || more_frags {
        pass!();
    }

    // version + IHL
    if ip.version() != 4 {
        pass!();
    }

    let ihl_bytes = ip.ihl() as usize; // <-- уже байты
    if ihl_bytes < Ipv4Hdr::LEN || ihl_bytes > 60 {
        pass!();
    }

    // We only care about TCP (SYN flood)
    if ip.proto != IpProto::Tcp {
        pass!();
    }

    // dst match
    if ip.dst_addr != cfg.dst_ip {
        pass!();
    }

    // TCP
    let tcp_off = EthHdr::LEN + ihl_bytes;
    let tcp: TcpHdr = read_at(ctx, tcp_off)?;

    if tcp.dest != cfg.dst_port {
        pass!();
    }

    // key = src IPv4 bytes (network-order)
    let key: [u8; 4] = ip.src_addr;

    // if already blacklisted - drop immediately
    if BLACKLIST.get_ptr(&key).is_some() {
        stats::ctr_bl_hit();
        drop_!();
    }

    // SYN flood detection: SYN && !ACK
    if tcp.syn() == 0 || tcp.ack() != 0 {
        pass!();
    }
    stats::ctr_syn_seen();

    let now = unsafe { bpf_ktime_get_ns() };

    // Update per-source SYN stats in an LRU map to prevent unbounded growth
    let stats_ptr = SYN_STATS.get_ptr_mut(&key);
    if let Some(p) = stats_ptr {
        unsafe {
            let st = &mut *p;

            // Reset the window if it's expired; otherwise increment within the current window
            if now.saturating_sub(st.window_start_ns) > cfg.window_ns {
                st.window_start_ns = now;
                st.syn_count = 1;
            } else {
                st.syn_count = st.syn_count.saturating_add(1);
            }

            // Ban if threshold is reached
            if st.syn_count >= cfg.syn_threshold {
                let one: u8 = 1;
                let _ = BLACKLIST.insert(&key, &one, 0);
                let _ = SYN_STATS.remove(&key);

                stats::ctr_banned();

                drop_!();
            }
        }
    } else {
        let init = SynStats {
            window_start_ns: now,
            syn_count: 1,
            _pad: 0,
        };
        let _ = SYN_STATS.insert(&key, &init, 0);
    }

    pass!();
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
