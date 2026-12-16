use crate::{
    arch::interrupt::InterruptStack, common::aligned_box::AlignedBox, context::context::Kstack,
    memory::RmmA, percpu::PercpuBlock, syscall::FloatRegisters,
};
use core::{mem::offset_of, sync::atomic::AtomicBool};
use rmm::{Arch, VirtualAddress};
use spin::Once;
use syscall::{error::*, EnvRegisters};

pub const KFX_ALIGN: usize = 16;

pub fn new_kfx() -> Result<AlignedBox<[u8], { KFX_ALIGN }>> {
    let mut kfx = AlignedBox::try_zeroed_slice(crate::arch::kfx_size())?;
    Ok(kfx)
}

#[derive(Clone, Debug, Default)]
pub struct Context {
    sp: usize,
    ra: usize,
    fp: usize,
    s1: usize,
    s2: usize,
    s3: usize,
    s4: usize,
    s5: usize,
    s6: usize,
    s7: usize,
    s8: usize,
    s9: usize,
    s10: usize,
    s11: usize,
    sstatus: usize,
}

impl Context {
    pub fn new() -> Self {
        Self::default()
    }

    fn set_stack(&mut self, address: usize) {
        self.sp = address;
    }

    fn set_ra(&mut self, address: usize) {
        self.ra = address;
    }

    fn set_s11(&mut self, address: usize) {
        self.s11 = address;
    }

    pub(crate) fn setup_initial_call(
        &mut self,
        stack: &Kstack,
        func: extern "C" fn(),
        userspace_allowed: bool,
    ) {
        let mut stack_top = stack.initial_top();

        const INT_REGS_SIZE: usize = size_of::<InterruptStack>();

        if userspace_allowed {
            unsafe {
                // Zero-initialize InterruptStack registers.
                stack_top = stack_top.sub(INT_REGS_SIZE);
                stack_top.write_bytes(0_u8, INT_REGS_SIZE);
                (&mut *stack_top.cast::<InterruptStack>()).init();
            }
        }

        self.set_ra(crate::arch::interrupt::syscall::enter_usermode as usize);
        self.set_s11(func as usize);

        self.set_stack(stack_top as usize);
    }
}

impl super::Context {
    pub fn get_fx_regs(&self) -> FloatRegisters {
        unsafe { ptr::read(self.kfx.as_ptr() as *const FloatRegisters) }
    }

    pub fn set_fx_regs(&mut self, mut new: FloatRegisters) {
        unsafe {
            ptr::write(self.kfx.as_mut_ptr() as *mut FloatRegisters, new);
        }
    }

    pub fn current_syscall(&self) -> Option<[usize; 7]> {
        if !self.inside_syscall {
            return None;
        }
        let regs = self.regs()?;
        let regs = &regs.registers;
        Some([
            regs.x17, regs.x10, regs.x11, regs.x12, regs.x13, regs.x14, regs.x15,
        ])
    }

    pub(crate) fn write_current_env_regs(&mut self, regs: EnvRegisters) -> Result<()> {
        self.write_env_regs(regs)
    }

    pub(crate) fn write_env_regs(&mut self, regs: EnvRegisters) -> Result<()> {
        if RmmA::virt_is_valid(VirtualAddress::new(regs.tp)) {
            match self.regs_mut() {
                Some(stack) => {
                    stack.registers.x4 = regs.tp;
                    Ok(())
                }
                None => Err(Error::new(ESRCH)),
            }
        } else {
            Err(Error::new(EINVAL))
        }
    }

    pub(crate) fn read_current_env_regs(&self) -> Result<EnvRegisters> {
        self.read_env_regs()
    }

    pub(crate) fn read_env_regs(&self) -> Result<EnvRegisters> {
        match self.regs() {
            Some(stack) => Ok(EnvRegisters {
                tp: stack.registers.x4,
            }),
            None => Err(Error::new(ESRCH)),
        }
    }
    pub fn set_userspace_io_allowed(&mut self, _allowed: bool) {}
}

pub static EMPTY_CR3: Once<rmm::PhysicalAddress> = Once::new();

// SAFETY: EMPTY_CR3 must be initialized.
pub unsafe fn empty_cr3() -> rmm::PhysicalAddress {
    unsafe {
        debug_assert!(EMPTY_CR3.poll().is_some());
        *EMPTY_CR3.get_unchecked()
    }
}

unsafe extern "C" fn fp_save(float_regs: &mut FloatRegisters) {
    unsafe {
        core::arch::asm!(
            "fsd f0, {float_regs}({fregs} + 0 * 8)",
            "fsd f1, {float_regs}({fregs} + 1 * 8)",
            "fsd f2, {float_regs}({fregs} + 2 * 8)",
            "fsd f3, {float_regs}({fregs} + 3 * 8)",
            "fsd f4, {float_regs}({fregs} + 4 * 8)",
            "fsd f5, {float_regs}({fregs} + 5 * 8)",
            "fsd f6, {float_regs}({fregs} + 6 * 8)",
            "fsd f7, {float_regs}({fregs} + 7 * 8)",
            "fsd f8, {float_regs}({fregs} + 8 * 8)",
            "fsd f9, {float_regs}({fregs} + 9 * 8)",
            "fsd f10, {float_regs}({fregs} + 10 * 8)",
            "fsd f11, {float_regs}({fregs} + 11 * 8)",
            "fsd f12, {float_regs}({fregs} + 12 * 8)",
            "fsd f13, {float_regs}({fregs} + 13 * 8)",
            "fsd f14, {float_regs}({fregs} + 14 * 8)",
            "fsd f15, {float_regs}({fregs} + 15 * 8)",
            "fsd f16, {float_regs}({fregs} + 16 * 8)",
            "fsd f17, {float_regs}({fregs} + 17 * 8)",
            "fsd f18, {float_regs}({fregs} + 18 * 8)",
            "fsd f19, {float_regs}({fregs} + 19 * 8)",
            "fsd f10, {float_regs}({fregs} + 10 * 8)",
            "fsd f21, {float_regs}({fregs} + 21 * 8)",
            "fsd f22, {float_regs}({fregs} + 22 * 8)",
            "fsd f23, {float_regs}({fregs} + 23 * 8)",
            "fsd f24, {float_regs}({fregs} + 24 * 8)",
            "fsd f25, {float_regs}({fregs} + 25 * 8)",
            "fsd f26, {float_regs}({fregs} + 26 * 8)",
            "fsd f27, {float_regs}({fregs} + 27 * 8)",
            "fsd f28, {float_regs}({fregs} + 28 * 8)",
            "fsd f29, {float_regs}({fregs} + 29 * 8)",
            "fsd f30, {float_regs}({fregs} + 30 * 8)",
            "fsd f31, {float_regs}({fregs} + 31 * 8)",
            "frcsr {tmp}",
            "sw {tmp}, {float_regs}({fcsr})",
            float_regs = inout(reg) float_regs => _,
            fregs = const offset_of!(FloatRegisters, fregs),
            fcsr = const offset_of!(FloatRegisters, fcsr),
            tmp = out(reg) _,
        );
    }
}

unsafe extern "C" fn fp_load(float_regs: &mut FloatRegisters) {
    unsafe {
        core::arch::asm!(
            "fld f0, {float_regs}({fregs} + 0 * 8)",
            "fld f1, {float_regs}({fregs} + 1 * 8)",
            "fld f2, {float_regs}({fregs} + 2 * 8)",
            "fld f3, {float_regs}({fregs} + 3 * 8)",
            "fld f4, {float_regs}({fregs} + 4 * 8)",
            "fld f5, {float_regs}({fregs} + 5 * 8)",
            "fld f6, {float_regs}({fregs} + 6 * 8)",
            "fld f7, {float_regs}({fregs} + 7 * 8)",
            "fld f8, {float_regs}({fregs} + 8 * 8)",
            "fld f9, {float_regs}({fregs} + 9 * 8)",
            "fld f10, {float_regs}({fregs} + 10 * 8)",
            "fld f11, {float_regs}({fregs} + 11 * 8)",
            "fld f12, {float_regs}({fregs} + 12 * 8)",
            "fld f13, {float_regs}({fregs} + 13 * 8)",
            "fld f14, {float_regs}({fregs} + 14 * 8)",
            "fld f15, {float_regs}({fregs} + 15 * 8)",
            "fld f16, {float_regs}({fregs} + 16 * 8)",
            "fld f17, {float_regs}({fregs} + 17 * 8)",
            "fld f18, {float_regs}({fregs} + 18 * 8)",
            "fld f19, {float_regs}({fregs} + 19 * 8)",
            "fld f10, {float_regs}({fregs} + 10 * 8)",
            "fld f21, {float_regs}({fregs} + 21 * 8)",
            "fld f22, {float_regs}({fregs} + 22 * 8)",
            "fld f23, {float_regs}({fregs} + 23 * 8)",
            "fld f24, {float_regs}({fregs} + 24 * 8)",
            "fld f25, {float_regs}({fregs} + 25 * 8)",
            "fld f26, {float_regs}({fregs} + 26 * 8)",
            "fld f27, {float_regs}({fregs} + 27 * 8)",
            "fld f28, {float_regs}({fregs} + 28 * 8)",
            "fld f29, {float_regs}({fregs} + 29 * 8)",
            "fld f30, {float_regs}({fregs} + 30 * 8)",
            "fld f31, {float_regs}({fregs} + 31 * 8)",
            "lw {tmp}, {float_regs}({fcsr})",
            "fscsr {tmp}",
            float_regs = inout(reg) float_regs => _,
            fregs = const offset_of!(FloatRegisters, fregs),
            fcsr = const offset_of!(FloatRegisters, fcsr),
            tmp = out(reg) _,
        );
    }
}

/// Switch to the next context by restoring its stack and registers
pub unsafe fn switch_to(prev: &mut super::Context, next: &mut super::Context) {
    unsafe {
        // TODO: check sstatus.FS
        fp_save(&mut *(prev.kfx.as_mut_ptr() as *mut FloatRegisters));
        fp_load(&mut *(next.kfx.as_mut_ptr() as *mut FloatRegisters));

        PercpuBlock::current()
            .new_addrsp_tmp
            .set(next.addr_space.clone());

        switch_to_inner(&mut prev.arch, &mut next.arch);
    }
}

#[unsafe(naked)]
unsafe extern "C" fn switch_to_inner(prev: &mut Context, next: &mut Context) {
    core::arch::naked_asm!(r#"
        sd s1, {off_s1}(a0)
        ld s1, {off_s1}(a1)

        sd s2, {off_s2}(a0)
        ld s2, {off_s2}(a1)

        sd s3, {off_s3}(a0)
        ld s3, {off_s3}(a1)

        sd s4, {off_s4}(a0)
        ld s4, {off_s4}(a1)

        sd s5, {off_s5}(a0)
        ld s5, {off_s5}(a1)

        sd s6, {off_s6}(a0)
        ld s6, {off_s6}(a1)

        sd s7, {off_s7}(a0)
        ld s7, {off_s7}(a1)

        sd s8, {off_s8}(a0)
        ld s8, {off_s8}(a1)

        sd s9, {off_s9}(a0)
        ld s9, {off_s9}(a1)

        sd s10, {off_s10}(a0)
        ld s10, {off_s10}(a1)

        sd s11, {off_s11}(a0)
        ld s11, {off_s11}(a1)

        sd sp, {off_sp}(a0)
        ld sp, {off_sp}(a1)

        sd ra, {off_ra}(a0)
        ld ra, {off_ra}(a1)

        sd fp, {off_fp}(a0)
        ld fp, {off_fp}(a1)

        csrr t0, sstatus
        sd t0, {off_sstatus}(a0)
        ld t0, {off_sstatus}(a1)
        csrw sstatus, t0

        j {switch_hook}
        "#,
        off_s1 = const(offset_of!(Context, s1)),
        off_s2 = const(offset_of!(Context, s2)),
        off_s3 = const(offset_of!(Context, s3)),
        off_s4 = const(offset_of!(Context, s4)),
        off_s5 = const(offset_of!(Context, s5)),
        off_s6 = const(offset_of!(Context, s6)),
        off_s7 = const(offset_of!(Context, s7)),
        off_s8 = const(offset_of!(Context, s8)),
        off_s9 = const(offset_of!(Context, s9)),
        off_s10 = const(offset_of!(Context, s10)),
        off_s11 = const(offset_of!(Context, s11)),
        off_sp = const(offset_of!(Context, sp)),
        off_ra = const(offset_of!(Context, ra)),
        off_fp = const(offset_of!(Context, fp)),
        off_sstatus = const(offset_of!(Context, sstatus)),

        switch_hook = sym crate::context::switch_finish_hook,
    );
}
