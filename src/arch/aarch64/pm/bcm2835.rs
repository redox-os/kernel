//! BCM2835-family watchdog reset and Raspberry Pi firmware halt.
use super::CallError;
use crate::{
    arch::device::cpu::registers::control_regs,
    dtb::{translate_mmio_address, Fdt},
};
use fdt::properties::Status;
use spin::Once;

const RSTC: usize = 0x1c;
const RSTS: usize = 0x20;
const WDOG: usize = 0x24;
const PASSWORD: u32 = 0x5a00_0000;
const RESET_MASK: u32 = 0x30;
const FULL_RESET: u32 = 0x20;
// The firmware interprets boot partition 63 (bits 0,2,...,10) as halt.
const HALT: u32 = 0x555;

struct Controller {
    base: usize,
    power_off: bool,
}

static CONTROLLER: Once<Controller> = Once::new();

pub(super) fn init(fdt: &Fdt<'_>) {
    // Early DT memory discovery maps direct /soc children as device memory.
    let Some(soc) = fdt.find_node("/soc") else {
        return;
    };
    let Some(node) = fdt
        .all_compatible(&["brcm,bcm2835-pm", "brcm,bcm2835-pm-wdt"])
        .find(|node| {
            matches!(node.property::<Status>(), None | Some(Status::OKAY))
                && soc
                    .children()
                    .into_iter()
                    .any(|child| child.id() == node.id())
        })
    else {
        return;
    };
    let Some(base) = node
        .reg()
        .and_then(|reg| reg.iter::<usize, usize>().next()?.ok())
        .filter(|region| region.len >= WDOG + 4)
        .and_then(|region| translate_mmio_address(fdt, &node, &region))
        .filter(|addr| addr % 4 == 0)
        .and_then(|addr| crate::PHYS_OFFSET.checked_add(addr))
        .filter(|base| base.checked_add(WDOG + 3).is_some())
    else {
        warn!("Invalid BCM2835 watchdog register range");
        return;
    };
    let power_off = node.raw_property("system-power-controller").is_some();
    CONTROLLER.call_once(|| Controller { base, power_off });
    info!(
        "BCM2835 watchdog reset available, firmware halt: {}",
        power_off
    );
}

pub(super) fn reset(power_off: bool) -> Result<(), CallError> {
    let pm = CONTROLLER
        .get()
        .filter(|pm| !power_off || pm.power_off)
        .ok_or(CallError::Unavailable)?;

    // No locks or scheduler dependencies: this also runs during emergency reset.
    let reg = |offset| (pm.base + offset) as *mut u32;
    unsafe {
        if power_off {
            let status = reg(RSTS).read_volatile();
            reg(RSTS).write_volatile(PASSWORD | status | HALT);
        }
        // Ten watchdog ticks at 65536 Hz give roughly 150 microseconds.
        reg(WDOG).write_volatile(PASSWORD | 10);
        let control = reg(RSTC).read_volatile();
        reg(RSTC).write_volatile(PASSWORD | (control & !RESET_MASK) | FULL_RESET);
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));

        let start = control_regs::cntvct_el0();
        let timeout = u64::from(control_regs::cntfrq_el0()) / 100; // 10 ms
        while control_regs::cntvct_el0().wrapping_sub(start) < timeout {
            core::hint::spin_loop();
        }
    }
    Err(CallError::WatchdogTimeout)
}
