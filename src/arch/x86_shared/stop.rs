use crate::{
    arch::interrupt,
    context,
    scheme::acpi,
    sync::CleanLockToken,
    syscall::io::{Io, Pio},
    time,
};

/// How often [`kreset`] reads the status of a busy 8042 controller. This is about 0.1 s on real
/// hardware, where a port read takes about a microsecond.
const KBC_MAX_READS: usize = 100_000;

pub unsafe fn kreset() -> ! {
    unsafe {
        info!("kreset");

        // 8042 reset
        {
            let mut port = Pio::<u8>::new(0x64);
            // Bit 1 means that the controller is busy. All bits are set when there is no controller,
            // for example on a minimal VMM. Don't wait forever in either case.
            let ready = (0..KBC_MAX_READS)
                .map(|_| port.read())
                .take_while(|status| *status != 0xFF)
                .any(|status| status & 2 == 0);
            if ready {
                println!("Reset with 8042");
                port.write(0xFE);
            } else {
                println!("No 8042 ready, reset with triple fault");
            }
        }

        emergency_reset();
    }
}

#[cfg(target_arch = "x86")]
pub unsafe fn emergency_reset() -> ! {
    unsafe {
        // Use triple fault to guarantee reset
        core::arch::asm!(
            "
        cli
        sidt [esp+16]
        // set IDT limit to zero
        mov word ptr [esp+16], 0
        lidt [esp+16]
        int $3
    ",
            options(noreturn)
        );
    }
}

#[cfg(target_arch = "x86_64")]
pub unsafe fn emergency_reset() -> ! {
    unsafe {
        // Use triple fault to guarantee reset
        core::arch::asm!(
            "
        cli
        sidt [rsp+16]
        // set IDT limit to zero
        mov word ptr [rsp+16], 0
        lidt [rsp+16]
        int $3
    ",
            options(noreturn)
        );
    }
}

fn userspace_acpi_shutdown(token: &mut CleanLockToken) {
    if cfg!(not(feature = "acpi")) {
        return;
    }

    info!("Notifying any potential ACPI driver");
    // Tell whatever driver that handles ACPI, that it should enter the S5 state (i.e.
    // shutdown).
    if !acpi::register_kstop(token) {
        // There was no context to switch to.
        info!("No ACPI driver was alive to handle shutdown.");
        return;
    }
    info!("Waiting one second for ACPI driver to run the shutdown sequence.");
    let initial = time::monotonic(token);

    // Since this driver is a userspace process, and we do not use any magic like directly
    // context switching, we have to wait for the userspace driver to complete, with a timeout.
    //
    // We switch context, and wait for one second.
    loop {
        // TODO: Switch directly to whichever process is handling the kstop pipe. We would add an
        // event flag like EVENT_DIRECT, which has already been suggested for IRQs.
        // TODO: Waitpid with timeout? Because, what if the ACPI driver would crash?
        let _ = context::switch(token);

        // System calls run with interrupts disabled. A wakeup from another CPU arrives as an IPI,
        // and without it the driver could stay blocked on this CPU.
        // The clock can depend on the timer interrupt too.
        // We take the pending ones here.
        //
        // SAFETY: No locks and no references to per-CPU data are held here, so a handler may switch
        // to another context, as this loop does itself. Interrupts are disabled again afterwards.
        unsafe {
            interrupt::enable_and_nop();
            interrupt::disable();
        }

        // Without the KVM clock, the time can step back a little until a CPU has handled the timer
        // interrupt.
        let current = time::monotonic(token);
        if current.saturating_sub(initial) > time::NANOS_PER_SEC {
            info!("Timeout reached, thus falling back to other shutdown methods.");
            return;
        }
    }
}

pub unsafe fn kstop(token: &mut CleanLockToken) -> ! {
    unsafe {
        info!("Running kstop()");

        userspace_acpi_shutdown(token);

        // Magic shutdown code for bochs and qemu (older versions).
        for c in "Shutdown".bytes() {
            let port = 0x8900;
            info!("Shutdown with outb(0x{:X}, '{}')", port, c as char);
            Pio::<u8>::new(port).write(c);
        }

        // Magic shutdown using qemu default ACPI method
        {
            let port = 0x604;
            let data = 0x2000;
            info!("Shutdown with outb(0x{:X}, 0x{:X})", port, data);
            Pio::<u16>::new(port).write(data);
        }

        // Magic code for VMWare. Also a hard lock.
        warn!("Shutdown with cli hlt");
        loop {
            core::arch::asm!("cli; hlt");
        }
    }
}
