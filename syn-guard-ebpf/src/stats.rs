// We keep all `#[cfg(feature = "stats")]` logic in this module so the rest of the eBPF program can
// call `stats::ctr_*()` unconditionally. When the feature is disabled, these functions become no-ops

#[cfg(feature = "stats")]
mod imp {
    use aya_ebpf::macros::map;
    use aya_ebpf::maps::PerCpuArray;
    use syn_guard_common::Counters;

    // Per-CPU counters avoid contention (no atomic ops / locks) and are verifier-friendly
    #[map]
    pub static STATS: PerCpuArray<Counters> = PerCpuArray::with_max_entries(1, 0);

    macro_rules! inc {
        ($field:ident) => {{
            if let Some(p) = STATS.get_ptr_mut(0) {
                unsafe {
                    (*p).$field += 1;
                }
            }
        }};
    }

    #[inline(always)]
    pub fn ctr_pass() {
        inc!(pass);
    }
    #[inline(always)]
    pub fn ctr_drop() {
        inc!(drop);
    }
    #[inline(always)]
    pub fn ctr_syn_seen() {
        inc!(syn_seen);
    }
    #[inline(always)]
    pub fn ctr_banned() {
        inc!(banned);
    }
    #[inline(always)]
    pub fn ctr_bl_hit() {
        inc!(bl_hits);
    }
    #[inline(always)]
    pub fn ctr_parse_err() {
        inc!(parse_err);
    }
}

#[cfg(not(feature = "stats"))]
mod imp {
    // No-op stubs when "stats" is disabled
    // The compiler will inline and eliminate these calls, so there is zero runtime cost
    #[inline(always)]
    pub fn ctr_pass() {}
    #[inline(always)]
    pub fn ctr_drop() {}
    #[inline(always)]
    pub fn ctr_syn_seen() {}
    #[inline(always)]
    pub fn ctr_banned() {}
    #[inline(always)]
    pub fn ctr_bl_hit() {}
    #[inline(always)]
    pub fn ctr_parse_err() {}
}

pub use imp::*;
