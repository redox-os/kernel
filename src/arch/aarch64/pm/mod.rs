use crate::{arch::device::psci, dtb::Fdt};

mod bcm2835;

#[derive(Debug)]
pub(crate) enum CallError {
    Unavailable,
    PsciReturned(i64),
    WatchdogTimeout,
}

pub(crate) fn init(fdt: &Fdt<'_>) {
    if !psci::available() {
        bcm2835::init(fdt);
    }
}

fn dispatch(
    operation: fn() -> Result<(), psci::CallError>,
    power_off: bool,
) -> Result<(), CallError> {
    match operation() {
        Ok(()) => unreachable!(),
        Err(psci::CallError::UnexpectedReturn(code)) => Err(CallError::PsciReturned(code)),
        Err(psci::CallError::Unavailable) => bcm2835::reset(power_off),
    }
}

pub(crate) fn system_reset() -> Result<(), CallError> {
    dispatch(psci::system_reset, false)
}

pub(crate) fn system_off() -> Result<(), CallError> {
    dispatch(psci::system_off, true)
}
