use crate::{arch::pm, sync::CleanLockToken};

fn halt_after_failure(operation: &str, error: pm::CallError) -> ! {
    error!("{} failed: {:?}", operation, error);
    loop {
        unsafe {
            crate::arch::interrupt::disable();
            crate::arch::interrupt::halt();
        }
    }
}

pub unsafe fn kreset() -> ! {
    println!("kreset");
    unsafe { emergency_reset() }
}

pub unsafe fn emergency_reset() -> ! {
    match pm::system_reset() {
        Ok(()) => unreachable!(),
        Err(error) => halt_after_failure("SYSTEM_RESET", error),
    }
}

pub unsafe fn kstop(_token: &mut CleanLockToken) -> ! {
    println!("kstop");
    match pm::system_off() {
        Ok(()) => unreachable!(),
        Err(error) => halt_after_failure("SYSTEM_OFF", error),
    }
}
