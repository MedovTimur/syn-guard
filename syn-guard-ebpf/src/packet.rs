use aya_ebpf::programs::XdpContext;
use core::{mem, ptr};

// XDP gives us a raw packet slice via [data, data_end)
// We must bounds-check manually to satisfy the eBPF verifier
#[inline(always)]
pub fn read_at<T: Copy>(ctx: &XdpContext, offset: usize) -> Result<T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = mem::size_of::<T>();

    let p = start.checked_add(offset).ok_or(())?;
    let p_end = p.checked_add(len).ok_or(())?;
    if p_end > end {
        return Err(());
    }

    // Packet headers may be unaligned, so we use `read_unaligned`
    Ok(unsafe { ptr::read_unaligned(p as *const T) })
}
