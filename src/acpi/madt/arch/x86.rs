use alloc::vec::Vec;
use core::{
    hint,
    sync::atomic::{AtomicU8, Ordering},
};

use crate::{
    arch::{
        device::local_apic::{the_local_apic, ApicId},
        start::{kstart_ap, KernelArgsAp},
    },
    context::context::Kstack,
    cpu_set::{LogicalCpuId, MAX_CPU_COUNT},
    memory::{
        Frame, KernelMapper, Page, PageFlags, PhysicalAddress, RmmA, RmmArch, VirtualAddress,
        PAGE_SIZE,
    },
    startup::AP_READY,
};

use super::{Madt, MadtEntry};

const TRAMPOLINE: usize = 0x8000;
static TRAMPOLINE_DATA: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/trampoline"));

/// The APIC IDs of all enabled CPUs, including the one that runs this.
///
/// A CPU is listed either as a local APIC, with an 8-bit ID, or as a local x2APIC, with a 32-bit
/// ID. Some firmwares list CPUs both ways, or add x2APIC entries for CPUs that don't exist. So,
/// much like in Linux, x2APIC entries with an ID below 0xFF only count if no local APIC entry is
/// enabled.
fn enabled_apic_ids(madt: &Madt) -> impl Iterator<Item = u32> {
    let local_apic_id = |entry: &MadtEntry| match entry {
        MadtEntry::LocalApic(apic) if apic.flags & 1 == 1 && apic.id != 0xFF => {
            Some(u32::from(apic.id))
        }
        _ => None,
    };
    let has_local_apics = madt.iter().any(|entry| local_apic_id(&entry).is_some());

    madt.iter().filter_map(move |entry| match entry {
        MadtEntry::LocalX2Apic(apic) if apic.flags & 1 == 1 && apic.id != u32::MAX => {
            Some(apic.id).filter(|&id| id >= 0xFF || !has_local_apics)
        }
        _ => local_apic_id(&entry),
    })
}

/// The APIC IDs of the CPUs to start, which are all enabled ones except `me`.
fn ap_ids(madt: &Madt, me: u32, x2apic_mode: bool) -> Vec<u32> {
    let mut ids = Vec::new();
    for id in enabled_apic_ids(madt) {
        if id == me || ids.contains(&id) {
            continue;
        }
        // xAPIC mode has 8-bit IDs, and 0xFF is a broadcast.
        if !x2apic_mode && id >= 0xFF {
            warn!("Not starting CPU with APIC ID {id:#x}, which needs x2APIC mode");
            continue;
        }
        ids.push(id);
    }

    let max = MAX_CPU_COUNT as usize - 1;
    if ids.len() > max {
        warn!("Starting only {} of {} CPUs", max + 1, ids.len() + 1);
        ids.truncate(max);
    }
    ids
}

pub(super) fn init(madt: Madt) {
    let local_apic = unsafe { the_local_apic() };
    let me = local_apic.id();

    if local_apic.x2 {
        debug!("    X2APIC {}", me.get());
    } else {
        debug!("    XAPIC {}: {:>08X}", me.get(), local_apic.address);
    }

    if cfg!(not(feature = "multi_core")) {
        return;
    }

    // Map trampoline
    let trampoline_frame = Frame::containing(PhysicalAddress::new(TRAMPOLINE));
    let trampoline_page = Page::containing_address(VirtualAddress::new(TRAMPOLINE));
    let (result, page_table_physaddr) = unsafe {
        //TODO: do not have writable and executable!
        let mut mapper = KernelMapper::lock_rw();

        let result = mapper
            .map_phys(
                trampoline_page.start_address(),
                trampoline_frame.base(),
                PageFlags::new().execute(true).write(true),
                0,
            )
            .expect("failed to map trampoline");

        (result, mapper.table().phys().data())
    };
    result.flush();

    // Write trampoline, make sure TRAMPOLINE page is free for use
    for (i, val) in TRAMPOLINE_DATA.iter().enumerate() {
        unsafe {
            (*((TRAMPOLINE as *mut u8).add(i) as *const AtomicU8)).store(*val, Ordering::SeqCst);
        }
    }

    for madt_entry in madt.iter() {
        debug!("      {:x?}", madt_entry);
    }

    let ap_ids = ap_ids(&madt, me.get(), local_apic.x2);

    // SAFETY: no other CPU is running, and profiling::init() comes later on this one.
    unsafe {
        crate::profiling::allocate(ap_ids.len() as u32 + 1);
    }
    for ap_id in ap_ids {
        let cpu_id = LogicalCpuId::next();

        // Allocate a stack
        let kstack = Kstack::new(Some(ap_id)).expect("no more frames in acpi stack_start");
        let stack_end = kstack.initial_top() as usize;

        let pcr_ptr = crate::arch::gdt::allocate_and_init_pcr(cpu_id, stack_end);

        let idt_ptr = crate::arch::idt::allocate_and_init_idt(cpu_id, pcr_ptr, ApicId::new(ap_id));

        let mut args = KernelArgsAp {
            stack_end: stack_end as *mut u8,
            kstack: Some(kstack),
            cpu_id,
            pcr_ptr,
            idt_ptr,
        };

        let ap_ready = (TRAMPOLINE + 8) as *mut u64;
        let ap_args_ptr = unsafe { ap_ready.add(1) };
        let ap_page_table = unsafe { ap_ready.add(2) };
        let ap_code = unsafe { ap_ready.add(3) };

        // Set the ap_ready to 0, volatile
        unsafe {
            ap_ready.write(0);
            ap_args_ptr.write(&mut args as *mut _ as u64);
            ap_page_table.write(page_table_physaddr as u64);
            ap_code.write(kstart_ap as *const () as u64);

            // TODO: Is this necessary (this fence)?
            core::arch::asm!("");
        };
        AP_READY.store(false, Ordering::SeqCst);

        // Send INIT IPI
        {
            let mut icr = 0x4500;
            if local_apic.x2 {
                icr |= u64::from(ap_id) << 32;
            } else {
                icr |= u64::from(ap_id) << 56;
            }
            local_apic.set_icr(icr);
        }

        // Send START IPI
        {
            let ap_segment = (TRAMPOLINE >> 12) & 0xFF;
            let mut icr = 0x4600 | ap_segment as u64;

            if local_apic.x2 {
                icr |= u64::from(ap_id) << 32;
            } else {
                icr |= u64::from(ap_id) << 56;
            }

            local_apic.set_icr(icr);
        }

        // Wait for trampoline ready
        while unsafe { (*ap_ready.cast::<AtomicU8>()).load(Ordering::SeqCst) } == 0 {
            hint::spin_loop();
        }
        while !AP_READY.load(Ordering::SeqCst) {
            hint::spin_loop();
        }

        RmmA::invalidate_all();
    }
    info!("CPUs: {}", crate::cpu_count());

    // Unmap trampoline
    let (_frame, lvl, _, flush) = unsafe {
        KernelMapper::lock_rw()
            .unmap_phys(trampoline_page.start_address())
            .expect("failed to unmap trampoline page")
    };
    assert_eq!(lvl, 0, "not mapped with huge pages");
    flush.flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acpi::sdt::Sdt;

    fn madt(entries: &[&[u8]]) -> Madt {
        // Header, local APIC address and flags
        let mut table = vec![0; size_of::<Sdt>() + 8];
        table.extend(entries.concat());
        table[..4].copy_from_slice(b"APIC");
        let length = table.len() as u32;
        table[4..8].copy_from_slice(&length.to_le_bytes());

        // SAFETY: the table is leaked, and is as long as its header says.
        let sdt = unsafe { &*table.leak().as_ptr().cast::<Sdt>() };
        Madt::new(sdt).unwrap()
    }

    fn apic_ids(entries: &[&[u8]]) -> Vec<u32> {
        enabled_apic_ids(&madt(entries)).collect()
    }

    fn local(id: u8, flags: u8) -> [u8; 8] {
        [0, 8, id, id, flags, 0, 0, 0]
    }

    fn x2(id: u32, flags: u8) -> [u8; 16] {
        let [a, b, c, d] = id.to_le_bytes();
        [9, 16, 0, 0, a, b, c, d, flags, 0, 0, 0, a, b, c, d]
    }

    const IO_APIC: [u8; 12] = [1, 12, 0, 0, 0, 0, 0xC0, 0xFE, 0, 0, 0, 0];

    #[test]
    fn local_apics() {
        // QEMU
        assert_eq!(
            apic_ids(&[&local(0, 1), &local(1, 1), &local(2, 0), &IO_APIC]),
            [0, 1]
        );
    }

    #[test]
    fn x2apics() {
        // Cloud Hypervisor with boot=2,max=3
        assert_eq!(
            apic_ids(&[&x2(0, 3), &x2(1, 3), &x2(2, 2), &IO_APIC]),
            [0, 1]
        );
        assert_eq!(apic_ids(&[&x2(0, 1), &x2(u32::MAX, 1)]), [0]);
    }

    #[test]
    fn both() {
        // Low x2APIC IDs are duplicates or don't exist
        assert_eq!(
            apic_ids(&[
                &local(0, 1),
                &local(1, 1),
                &x2(1, 1),
                &x2(0xFE, 1),
                &x2(0xFF, 1),
                &x2(0x100, 1)
            ]),
            [0, 1, 0xFF, 0x100]
        );
        // unless none of the local APIC entries is usable
        assert_eq!(
            apic_ids(&[&local(0xFF, 1), &local(1, 0), &x2(0, 1), &x2(1, 1)]),
            [0, 1]
        );
    }

    #[test]
    fn aps() {
        // Without the CPU that runs this, and each one once
        let table = madt(&[&x2(0, 1), &x2(4, 1), &x2(4, 1), &x2(0xFE, 1), &x2(0xFF, 1)]);
        assert_eq!(ap_ids(&table, 0, true), [4, 0xFE, 0xFF]);
        assert_eq!(ap_ids(&table, 4, true), [0, 0xFE, 0xFF]);
        assert_eq!(ap_ids(&table, 0, false), [4, 0xFE]);

        // More than the kernel supports
        let entries: Vec<_> = (0..MAX_CPU_COUNT + 2).map(|id| x2(id, 1)).collect();
        let entries: Vec<&[u8]> = entries.iter().map(|entry| &entry[..]).collect();
        let ids = ap_ids(&madt(&entries), 0, true);
        assert!(ids.into_iter().eq(1..MAX_CPU_COUNT));
    }
}
