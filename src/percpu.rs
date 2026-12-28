use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    cell::{Cell, RefCell},
    sync::atomic::{AtomicBool, AtomicPtr, Ordering},
};
use spin::Once;

use rmm::Arch;
use syscall::PtraceFlags;

use crate::{
    arch::device::ArchPercpuMisc,
    context::{
        empty_cr3,
        memory::{AddrSpaceSwitchReadGuard, AddrSpaceWrapper},
        switch::ContextSwitchPercpu,
        ArcContextLockWriteGuard,
    },
    cpu_set::{LogicalCpuId, LogicalCpuSet, MAX_CPU_COUNT},
    cpu_stats::{CpuStats, CpuStatsData},
    numa::{NumaNode, NumaNodeID},
    ptrace::Session,
    syscall::debug::SyscallDebugInfo,
};

/// The percpu block, that stored all percpu variables.
// TODO: consider splitting this struct into a !Sync part (which safe code is not allowed to get
// references to for other hw threads' blocks) and a Sync part
pub struct PercpuBlock {
    /// A unique immutable number that identifies the current CPU - used for scheduling
    pub cpu_id: LogicalCpuId,

    /// Context management
    pub switch_internals: ContextSwitchPercpu,

    pub current_addrsp: RefCell<Option<Arc<AddrSpaceWrapper>>>,
    pub wants_tlb_shootdown: AtomicBool,

    // TODO: Put mailbox queues here, e.g. for TLB shootdown? Just be sure to 128-byte align it
    // first to avoid cache invalidation.
    pub profiling: Option<&'static crate::profiling::RingBuffer>,

    pub ptrace_flags: Cell<PtraceFlags>,
    pub ptrace_session: RefCell<Option<Weak<Session>>>,
    pub inside_syscall: Cell<bool>,

    pub syscall_debug_info: Cell<SyscallDebugInfo>,

    pub misc_arch_info: crate::arch::device::ArchPercpuMisc,

    pub stats: CpuStats,

    pub numa_node: Cell<Option<(NumaNodeID, &'static NumaNode)>>,

    pub cache_info: CacheInfo,
}

pub static ALL_PERCPU_BLOCKS: [AtomicPtr<PercpuBlock>; MAX_CPU_COUNT as usize] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_CPU_COUNT as usize];

#[inline]
pub fn get_percpu_block(idx: LogicalCpuId) -> Option<&'static PercpuBlock> {
    let ptr = ALL_PERCPU_BLOCKS
        .get(idx.get() as usize)?
        .load(Ordering::Relaxed);
    unsafe { ptr.as_ref() }
}
pub fn all_percpu_blocks() -> impl Iterator<Item = &'static PercpuBlock> {
    (0..ALL_PERCPU_BLOCKS.len()).filter_map(|i| get_percpu_block(LogicalCpuId::new(i as u32)))
}

#[allow(unused)]
pub unsafe fn init_tlb_shootdown(id: LogicalCpuId, block: *mut PercpuBlock) {
    ALL_PERCPU_BLOCKS[id.get() as usize].store(block, Ordering::Release)
}

pub fn get_all_stats() -> Vec<(LogicalCpuId, CpuStatsData)> {
    let mut res = (0..ALL_PERCPU_BLOCKS.len())
        .filter_map(|i| get_percpu_block(LogicalCpuId::new(i as u32)))
        .map(|block| {
            let stats = &block.stats;
            (block.cpu_id, stats.into())
        })
        .collect::<Vec<_>>();
    res.sort_unstable_by_key(|(id, _stats)| id.get());
    res
}

// PercpuBlock::current() is implemented somewhere in the arch-specific modules

pub fn shootdown_tlb_ipi(target: Option<LogicalCpuId>) {
    if cfg!(not(feature = "multi_core")) {
        return;
    }

    if let Some(target) = target {
        let my_percpublock = PercpuBlock::current();
        assert_ne!(target, my_percpublock.cpu_id);

        let Some(percpublock) = get_percpu_block(target) else {
            warn!("Trying to TLB shootdown a CPU that doesn't exist or isn't initialized.");
            return;
        };
        #[expect(clippy::bool_comparison)]
        while percpublock
            .wants_tlb_shootdown
            .swap(true, Ordering::Release)
            == true
        {
            // Load is faster than CAS or on x86, LOCK BTS
            while percpublock.wants_tlb_shootdown.load(Ordering::Relaxed) == true {
                my_percpublock.maybe_handle_tlb_shootdown();
                core::hint::spin_loop();
            }
        }

        crate::ipi::ipi_single(crate::ipi::IpiKind::Tlb, percpublock);
    } else {
        let current = crate::cpu_id();
        for id in 0..crate::cpu_count() {
            // TODO: Optimize: use global counter and percpu ack counters, send IPI using
            // destination shorthand "all CPUs".
            let id = LogicalCpuId::new(id);
            if id != current {
                shootdown_tlb_ipi(Some(id));
            }
        }
    }
}
impl PercpuBlock {
    pub fn maybe_handle_tlb_shootdown(&self) {
        #[expect(clippy::bool_comparison)]
        if self.wants_tlb_shootdown.swap(false, Ordering::Relaxed) == false {
            return;
        }

        // TODO: Finer-grained flush
        crate::memory::RmmA::invalidate_all();

        if let Some(addrsp) = &*self.current_addrsp.borrow() {
            addrsp.tlb_ack.fetch_add(1, Ordering::Release);
        }
    }
}

#[cfg(test)]
impl PercpuBlock {
    pub fn current() -> &'static Self {
        let ptr = MOCK_CURRENT_PERCPU.with(|p| p.get());
        assert!(!ptr.is_null());
        unsafe { &*ptr }
    }

    pub fn set_mock_current(block: *const PercpuBlock) {
        MOCK_CURRENT_PERCPU.with(|p| p.set(block));
    }
}

#[cfg(test)]
std::thread_local! {
    pub static MOCK_CURRENT_PERCPU: std::cell::Cell<*const PercpuBlock> = const { std::cell::Cell::new(core::ptr::null()) };
}

impl PercpuBlock {
    pub unsafe fn switch_arch_hook(
        &self,
        prev_guard: ArcContextLockWriteGuard,
        next_guard: ArcContextLockWriteGuard,
        next_addrsp_guard: Option<AddrSpaceSwitchReadGuard>,
    ) {
        debug_assert_eq!(self as *const Self, PercpuBlock::current() as *const Self);

        unsafe {
            self.switch_addr_space(prev_guard.addr_space().ok(), next_addrsp_guard);
        }
        drop(prev_guard);
    }

    pub(crate) unsafe fn switch_addr_space(
        &self,
        prev_addrsp: Option<&Arc<AddrSpaceWrapper>>,
        next_addrsp: Option<AddrSpaceSwitchReadGuard>,
    ) {
        let retain_pgtbl = match (&prev_addrsp, &next_addrsp) {
            (Some(p), Some(n)) => Arc::ptr_eq(p, &n.arc),
            (Some(_), None) | (None, Some(_)) => false,
            (None, None) => true,
        };

        if retain_pgtbl {
            // If we are not switching to a different address space, we can simply return early.
            return;
        }

        assert!(
            match (self.current_addrsp.borrow().as_ref(), &prev_addrsp) {
                (Some(p), Some(n)) => Arc::ptr_eq(p, n),
                (Some(_), None) | (None, Some(_)) => false,
                (None, None) => true,
            }
        );

        if let Some(prev) = prev_addrsp {
            prev.used_by.atomic_clear(self.cpu_id);

            // See [`Flusher::flush`].
            //
            // Without the fence, `wants_tlb_shootdown` check *may* happen
            // before the CPU is removed from the `used_by` set. Hence, if a
            // shootdown request arises *after* the check and *before* removing
            // the CPU from the set, it would be missed and the CPU who
            // requested the shootdown would spin forever since the request was
            // never ACKed.
            core::sync::atomic::fence(Ordering::SeqCst);

            self.maybe_handle_tlb_shootdown();
        }

        match next_addrsp {
            Some(AddrSpaceSwitchReadGuard { lock, arc }) => {
                arc.used_by.atomic_set(self.cpu_id);
                // Tell future TLB shootdown handlers that next_addrsp is the current address space.
                let old = self.current_addrsp.borrow_mut().replace(arc);
                unsafe {
                    lock.table.utable.make_current();
                }
                drop(lock);
                drop(old);
            }
            None => {
                let old = self.current_addrsp.borrow_mut().take();
                unsafe {
                    crate::memory::RmmA::set_table(rmm::TableKind::User, empty_cr3());
                }
                drop(old);
            }
        }
    }
    pub const fn init(cpu_id: LogicalCpuId) -> Self {
        Self {
            cpu_id,
            switch_internals: ContextSwitchPercpu::default(),
            current_addrsp: RefCell::new(None),
            wants_tlb_shootdown: AtomicBool::new(false),
            ptrace_flags: Cell::new(PtraceFlags::empty()),
            ptrace_session: RefCell::new(None),
            inside_syscall: Cell::new(false),

            syscall_debug_info: Cell::new(SyscallDebugInfo::default()),

            profiling: None,

            misc_arch_info: ArchPercpuMisc::default(),

            stats: CpuStats::default(),
            numa_node: Cell::new(None),
            cache_info: CacheInfo::default(),
        }
    }
}

#[derive(Debug)]
pub struct CacheInfo {
    pub l2_cacheid: Once<u32>,
    pub l3_cacheid: Once<u32>,

    /// Contains mask for all other CPUs that share the same L2 cache.
    /// On most systems, an L2 cache is private to a CPU (logical processor), so this is typically a
    /// singleton set.
    pub l2_cache_domain: Once<LogicalCpuSet>,

    /// Contains mask for all other CPUs that share the same L3 cache.
    /// On most systems, a single L3 cache is shared by many CPUs.
    pub l3_cache_domain: Once<LogicalCpuSet>,
}

impl CacheInfo {
    pub const fn default() -> Self {
        Self {
            l2_cacheid: Once::new(),
            l3_cacheid: Once::new(),
            l2_cache_domain: Once::new(),
            l3_cache_domain: Once::new(),
        }
    }
}
