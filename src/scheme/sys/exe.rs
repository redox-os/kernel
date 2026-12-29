use alloc::vec::Vec;

use crate::{context, sync::CleanLockToken, syscall::error::Result};

pub fn resource(_token: &mut CleanLockToken) -> Result<Vec<u8>> {
    Ok(context::current_ref().name.as_bytes().to_vec())
}
