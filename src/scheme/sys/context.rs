use alloc::{
    borrow::ToOwned,
    string::{String, ToString},
    vec::Vec,
};
use arrayvec::ArrayString;
use core::fmt::Write;
use syscall::ESRCH;

use crate::{
    context::{self, Status},
    cpu_set::LogicalCpuSet,
    sync::CleanLockToken,
    syscall::error::Result,
};

pub fn resource(token: &mut CleanLockToken) -> Result<Vec<u8>> {
    let mut string = format!(
        "{:<6}{:<6}{:<6}{:<6}{:<6}{:<11}{:<12}{:<12}{:<8}{:<8}{}\n",
        "PID",
        "EUID",
        "EGID",
        "STAT",
        "CPU",
        "AFFINITY",
        "ACTTIME",
        "SCHTIME",
        "PRIVATE",
        "SHARED",
        "NAME"
    );

    let context_refs: Vec<_> = {
        let contexts = context::contexts(token.downgrade());
        contexts.iter().cloned().collect()
    };

    let mut rows = Vec::with_capacity(context_refs.len());
    {
        for context_ref in context_refs {
            let running = context_ref.cpu_id().is_some();

            let (
                addr_space,
                affinity,
                active_cpu_time,
                sched_cpu_time,
                memory,
                status,
                cpuid,
                pid,
                euid,
                egid,
                is_awake,
                name,
            ) = if !context_ref.is_kernel() {
                context::try_stop_context(&context_ref, token, |context, _| {
                    Ok((
                        context.addr_space().ok(),
                        context.sched_affinity.to_string(),
                        context.active_cpu_time,
                        context.sched_cpu_time,
                        context.kfx.len() + context.kstack.len(),
                        context.status.clone(),
                        context.cpu_id,
                        context.pid,
                        context.euid,
                        context.egid,
                        context.wake.is_some(),
                        context.name,
                    ))
                })?
            } else {
                (
                    None,
                    LogicalCpuSet::all().to_string(),
                    0,
                    0,
                    0,
                    Status::Runnable,
                    context_ref.cpu_id(),
                    0,
                    0,
                    0,
                    true,
                    ArrayString::from("[kmain]").unwrap(),
                )
            };

            let cpu_time_s = active_cpu_time / crate::time::NANOS_PER_SEC;
            let cpu_time_ns = active_cpu_time % crate::time::NANOS_PER_SEC;
            let sch_time_s = sched_cpu_time / crate::time::NANOS_PER_SEC;
            let sch_time_ns = sched_cpu_time % crate::time::NANOS_PER_SEC;

            let heap = match addr_space {
                Some(addr_space) => {
                    let addr_space_guard = addr_space.acquire_read(token.downgrade());
                    let mut private_memory = 0;
                    let mut shared_memory = 0;
                    // TODO: All user programs must have some grant in order for executable memory to even
                    // exist, but is this a good indicator of whether it is user or kernel?
                    let is_kernel = addr_space_guard.grants.is_empty();
                    for (_base, info) in addr_space_guard.grants.iter() {
                        // wrap as method?
                        match info.provider {
                            context::memory::Provider::Allocated { .. } => {
                                private_memory += info.page_count() * crate::memory::PAGE_SIZE
                            }
                            // Excluded because it is not allocable by user, whether
                            // this region is counted toward usable memory remain unknown
                            context::memory::Provider::PhysBorrowed { .. } => {}
                            _ => shared_memory += info.page_count() * crate::memory::PAGE_SIZE,
                        }
                    }
                    Some((private_memory, shared_memory, is_kernel))
                }
                None => None,
            };

            let mut stat_string = String::new();
            stat_string.push(match heap {
                Some((_, _, is_kernel)) => {
                    if is_kernel {
                        'K'
                    } else {
                        'U'
                    }
                }
                _ => 'R',
            });
            match status {
                context::Status::Runnable => {
                    stat_string.push('R');
                }
                context::Status::Blocked | context::Status::HardBlocked { .. } => {
                    if is_awake {
                        stat_string.push('S');
                    } else {
                        stat_string.push('B');
                    }
                }
                context::Status::Dead { .. } => {
                    stat_string.push('Z');
                }
            }
            if running {
                stat_string.push('+');
            }

            let cpu_string = match cpuid {
                Some(cpu_id) => {
                    format!("{cpu_id}")
                }
                _ => "?".to_owned(),
            };
            let cpu_time_string = format!(
                "{:02}:{:02}:{:02}.{:02}",
                cpu_time_s / 3600,
                (cpu_time_s / 60) % 60,
                cpu_time_s % 60,
                cpu_time_ns / 10_000_000
            );
            let sch_time_string = format!(
                "{:02}:{:02}:{:02}.{:02}",
                sch_time_s / 3600,
                (sch_time_s / 60) % 60,
                sch_time_s % 60,
                sch_time_ns / 10_000_000
            );

            let (priv_memory, shared_memory) = if let Some((privm, shrdm, _)) = heap {
                (memory + privm, shrdm)
            } else {
                (memory, 0)
            };

            rows.push((
                pid,
                euid,
                egid,
                stat_string,
                cpu_string,
                affinity,
                cpu_time_string,
                sch_time_string,
                super::format_bytes(priv_memory),
                super::format_bytes(shared_memory),
                name,
            ));
        }
    }
    rows.sort_by_key(|row| row.0);

    for (
        pid,
        euid,
        egid,
        stat_string,
        cpu_string,
        affinity,
        cpu_time_string,
        sch_time_string,
        priv_memory_string,
        shared_memory_string,
        name,
    ) in rows
    {
        let _ = writeln!(
            string,
            "{:<6}{:<6}{:<6}{:<6}{:<6}{:<11}{:<12}{:<12}{:<8}{:<8}{}",
            pid,
            euid,
            egid,
            stat_string,
            cpu_string,
            affinity,
            cpu_time_string,
            sch_time_string,
            priv_memory_string,
            shared_memory_string,
            name,
        );
    }

    Ok(string.into_bytes())
}
