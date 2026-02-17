#![no_std]

use bytemuck::{Pod, Zeroable};

#[repr(C)]
#[derive(Clone, Copy, Zeroable, Pod)]
pub struct Config {
    /// Sliding window size in nanoseconds
    pub window_ns: u64,
    /// Destination IPv4
    pub dst_ip: [u8; 4],
    /// SYN per window to mark attacker
    pub syn_threshold: u32,
    /// Destination TCP port
    pub dst_port: [u8; 2],
    /// Explicit padding to keep a stable C layout and avoid implicit tail padding
    pub _pad0: [u8; 2],
    pub _pad1: [u8; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Zeroable, Pod)]
pub struct SynStats {
    /// Start timestamp (ns) of the current counting window for this source
    pub window_start_ns: u64,
    /// SYN packets seen in the current window
    pub syn_count: u32,
    /// Padding for alignment
    pub _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Zeroable, Pod)]
pub struct Counters {
    /// Packets passed by the XDP program
    pub pass: u64,
    /// Packets dropped by the XDP program
    pub drop: u64,
    /// SYN && !ACK packets observed for the configured dst ip:port
    pub syn_seen: u64,
    /// Number of times we inserted a new entry into BLACKLIST
    pub banned: u64,
    /// Number of packets dropped due to an existing BLACKLIST entry
    pub bl_hits: u64,
    /// Header parse/bounds-check failures
    pub parse_err: u64,
    pub _pad: u64,
}

#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for Config {}
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for SynStats {}
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for Counters {}
