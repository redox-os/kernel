// TODO: Rewrite this entire scheme. Legacy x86 APIs should be abstracted by a userspace scheme,
// this scheme should only handle raw IRQ registration and delivery to userspace.

use alloc::{borrow::ToOwned, string::String, vec::Vec};
use core::{
    str,
    str::FromStr,
    sync::atomic::{AtomicUsize, Ordering},
};
#[cfg(dtb)]
use fdt::properties::PHandle;

use smallvec::SmallVec;
use spin::{Mutex, Once};
use syscall::{
    data::{FdType, GlobalSchemes},
    dirent::{DirEntry, DirentBuf, DirentKind},
    CapRights,
};

use crate::context::file::InternalFlags;

use super::{CallerCtx, HandleMap, OpenResult, SchemeExt, StrOrBytes};
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
use crate::arch::interrupt::{available_irqs_iter, irq::acknowledge, is_reserved, set_reserved};
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
use crate::dtb::irqchip::{acknowledge, available_irqs_iter, is_reserved, set_reserved, IRQ_CHIP};
use crate::{
    cpu_set::LogicalCpuId,
    event,
    sync::{CleanLockToken, RwLock, L1},
    syscall::{
        data::Stat,
        error::*,
        flag::{EventFlags, EVENT_READ, MODE_CHR, MODE_DIR, O_CREAT, O_DIRECTORY, O_STAT},
        usercopy::{UserSliceRo, UserSliceWo},
    },
};

///
/// IRQ queues
pub(super) static COUNTS: Mutex<[usize; 224]> = Mutex::new([0; 224]);
static HANDLES: RwLock<L1, HandleMap<Handle>> = RwLock::new(HandleMap::new());

/// These are IRQs 0..=15 (corresponding to interrupt vectors 32..=47). They are opened without the
/// O_CREAT flag.
const BASE_IRQ_COUNT: u8 = 16;

/// These are the extended IRQs, 16..=223 (interrupt vectors 48..=255). Some of them are reserved
/// for other devices, and some other interrupt vectors like 0x80 (software interrupts) and
/// 0x40..=0x43 (IPI).
///
/// Since these are non-sharable, they must be opened with O_CREAT, which then reserves them. They
/// are only freed when the file descriptor is closed.
const TOTAL_IRQ_COUNT: u8 = 224;

const INO_TOPLEVEL: u64 = 0x8002_0000_0000_0000;
const INO_AVAIL: u64 = 0x8000_0000_0000_0000;
const INO_BSP: u64 = 0x8001_0000_0000_0000;
const INO_PHANDLE: u64 = 0x8003_0000_0000_0000;

/// Add to the input queue
pub fn irq_trigger(irq: u8, token: &mut CleanLockToken) {
    COUNTS.lock()[irq as usize] += 1;
    let fds: SmallVec<[usize; 8]> = {
        HANDLES
            .read(token.token())
            .iter()
            .filter_map(|(fd, handle)| Some((fd, handle.as_irq_handle()?)))
            .filter(|&(_, (_, handle_irq))| handle_irq == irq)
            .map(|(f, _)| *f)
            .collect()
    };

    for fd in fds {
        event::trigger(GlobalSchemes::Irq.scheme_id(), fd, EVENT_READ, token);
    }
}

#[allow(dead_code)]
enum Handle {
    SchemeRoot,
    Irq {
        ack: AtomicUsize,
        irq: u8,
        reservation: Option<IrqReservation>,
    },
    Avail(LogicalCpuId),
    TopLevel,
    Phandle(u8, Vec<u8>),
    Bsp,
}

#[derive(Clone, Copy)]
struct IrqReservation {
    cpu_id: LogicalCpuId,
    index: u8,
}

impl Handle {
    fn as_irq_handle(&self) -> Option<(&AtomicUsize, u8)> {
        match self {
            &Self::Irq { ref ack, irq, .. } => Some((ack, irq)),
            _ => None,
        }
    }
}

static CPUS: Once<Vec<u8>> = Once::new();

pub struct IrqScheme;

impl IrqScheme {
    pub fn init() {
        let cpus = if cfg!(all(
            feature = "acpi",
            any(target_arch = "x86", target_arch = "x86_64")
        )) {
            use crate::acpi::madt::{madt, MadtEntry};

            match madt() {
                Some(madt) => madt
                    .iter()
                    .filter_map(|entry| match entry {
                        MadtEntry::LocalApic(apic) => Some(apic.processor),
                        _ => None,
                    })
                    .collect::<Vec<_>>(),
                None => {
                    warn!("no MADT found, defaulting to 1 CPU");
                    vec![0]
                }
            }
        } else {
            vec![0]
        };

        CPUS.call_once(|| cpus);
    }
    fn open_ext_irq(
        flags: usize,
        cpu_id: LogicalCpuId,
        path_str: &str,
    ) -> Result<(Handle, InternalFlags)> {
        let irq_number = u8::from_str(path_str).or(Err(Error::new(ENOENT)))?;

        Ok(
            if irq_number < BASE_IRQ_COUNT && cpu_id == LogicalCpuId::BSP {
                // Give legacy IRQs only to `irq:{0..15}` and `irq:cpu-<BSP>/{0..15}` (same handles).
                //
                // The only CPUs don't have the legacy IRQs in their IDTs.

                (
                    Handle::Irq {
                        ack: AtomicUsize::new(0),
                        irq: irq_number,
                        reservation: None,
                    },
                    InternalFlags::empty(),
                )
            } else if irq_number < TOTAL_IRQ_COUNT {
                if flags & O_CREAT == 0 && flags & O_STAT == 0 {
                    return Err(Error::new(EINVAL));
                }
                let reservation = if flags & O_STAT == 0 {
                    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                    {
                        let index = irq_to_vector(irq_number);
                        if is_reserved(cpu_id, index) {
                            return Err(Error::new(EEXIST));
                        }
                        set_reserved(cpu_id, index, true);
                        Some(IrqReservation { cpu_id, index })
                    }
                    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
                    None
                } else {
                    None
                };
                (
                    Handle::Irq {
                        ack: AtomicUsize::new(0),
                        irq: irq_number,
                        reservation,
                    },
                    InternalFlags::empty(),
                )
            } else {
                return Err(Error::new(ENOENT));
            },
        )
    }

    #[cfg(dtb)]
    unsafe fn open_phandle_irq(
        flags: usize,
        phandle: PHandle,
        path_str: &str,
    ) -> Result<(Handle, InternalFlags)> {
        unsafe {
            let addr: Vec<u32> = path_str
                .split(',')
                .map(|x| u32::from_str(x).or(Err(Error::new(ENOENT))))
                .collect::<Result<_, _>>()?;
            let ic_idx = IRQ_CHIP
                .phandle_to_ic_idx(phandle)
                .ok_or(Error::new(ENOENT))?;
            Ok({
                if flags & O_CREAT == 0 && flags & O_STAT == 0 {
                    return Err(Error::new(EINVAL));
                }
                let irq_number = IRQ_CHIP
                    .irq_xlate(ic_idx, addr.as_slice())
                    .or(Err(Error::new(ENOENT)))?;
                let irq_number = u8::try_from(irq_number).or(Err(Error::new(ENOENT)))?;
                if irq_number >= TOTAL_IRQ_COUNT {
                    return Err(Error::new(ENOENT));
                }
                debug!("open_phandle_irq  virq={}", irq_number);
                let reservation = if flags & O_STAT == 0 {
                    let cpu_id = LogicalCpuId::BSP;
                    if is_reserved(cpu_id, irq_number) {
                        return Err(Error::new(EEXIST));
                    }
                    set_reserved(cpu_id, irq_number, true);
                    Some(IrqReservation {
                        cpu_id,
                        index: irq_number,
                    })
                } else {
                    None
                };
                (
                    Handle::Irq {
                        ack: AtomicUsize::new(0),
                        irq: irq_number,
                        reservation,
                    },
                    InternalFlags::empty(),
                )
            })
        }
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const fn irq_to_vector(irq: u8) -> u8 {
    irq + 32
}
const fn vector_to_irq(vector: u8) -> u8 {
    vector - 32
}

impl crate::scheme::KernelScheme for IrqScheme {
    fn scheme_root(&self, token: &mut CleanLockToken) -> Result<usize> {
        let id = HANDLES.write(token.token()).insert(Handle::SchemeRoot);
        Ok(id)
    }
    fn kopenat(
        &self,
        id: crate::scheme::FdArg,
        user_buf: StrOrBytes,
        flags: usize,
        _fcntl_flags: u32,
        ctx: CallerCtx,
        token: &mut CleanLockToken,
    ) -> Result<OpenResult> {
        let id = id.fd;
        {
            let handles = HANDLES.read(token.token());
            let handle = handles.get(id)?;

            if !matches!(handle, Handle::SchemeRoot) {
                return Err(Error::new(EACCES));
            }
        }

        let path = user_buf.as_str().or(Err(Error::new(EINVAL)))?;
        if ctx.uid != 0 {
            return Err(Error::new(EACCES));
        }

        let path_str = path.trim_start_matches('/');

        let (handle, int_flags) = if path_str.is_empty() {
            if flags & O_DIRECTORY == 0 && flags & O_STAT == 0 {
                return Err(Error::new(EISDIR));
            }
            // list every logical CPU in the format of e.g. `cpu-1b`

            let mut bytes = String::new();

            use core::fmt::Write;

            writeln!(bytes, "bsp").unwrap();

            for cpu_id in CPUS.get().expect("IRQ scheme not initialized") {
                writeln!(bytes, "cpu-{:02x}", cpu_id).unwrap();
            }

            #[cfg(dtb)]
            unsafe {
                for chip in &IRQ_CHIP.irq_chip_list.chips {
                    writeln!(bytes, "phandle-{}", chip.phandle.as_u32()).unwrap();
                }
            }

            (Handle::TopLevel, InternalFlags::POSITIONED)
        } else if path_str == "bsp" {
            (Handle::Bsp, InternalFlags::empty())
        } else if let Some(path_str) = path_str.strip_prefix("cpu-") {
            let cpu_id = u8::from_str_radix(&path_str[..2], 16).or(Err(Error::new(ENOENT)))?;
            let path_str = path_str[2..].trim_end_matches('/');

            if path_str.is_empty() {
                (
                    Handle::Avail(LogicalCpuId::new(cpu_id.into())),
                    InternalFlags::POSITIONED,
                )
            } else if let Some(path_str) = path_str.strip_prefix('/') {
                Self::open_ext_irq(flags, LogicalCpuId::new(cpu_id.into()), path_str)?
            } else {
                return Err(Error::new(ENOENT));
            }
        } else if cfg!(dtb) && path_str.starts_with("phandle-") {
            #[cfg(dtb)]
            unsafe {
                let (phandle_str, path_str) =
                    path_str[8..].split_once('/').unwrap_or((path_str, ""));
                let phandle = usize::from_str(phandle_str).or(Err(Error::new(ENOENT)))?;
                if path_str.is_empty() {
                    let has_any = IRQ_CHIP.irq_iter_for(phandle as u32).next().is_some();
                    if has_any {
                        let data = String::new();
                        (
                            Handle::Phandle(phandle as u8, data.into_bytes()),
                            InternalFlags::POSITIONED,
                        )
                    } else {
                        return Err(Error::new(ENOENT));
                    }
                } else {
                    Self::open_phandle_irq(flags, PHandle::new(phandle as u32), path_str)?
                }
            }
            #[cfg(not(dtb))]
            panic!("")
        } else if let Ok(plain_irq_number) = u8::from_str(path_str) {
            if plain_irq_number < BASE_IRQ_COUNT {
                (
                    Handle::Irq {
                        ack: AtomicUsize::new(0),
                        irq: plain_irq_number,
                        reservation: None,
                    },
                    InternalFlags::empty(),
                )
            } else {
                return Err(Error::new(ENOENT));
            }
        } else {
            return Err(Error::new(ENOENT));
        };
        let fd = HANDLES.write(token.token()).insert(handle);
        Ok(OpenResult::SchemeLocal(
            fd,
            int_flags,
            CapRights::ALL,
            FdType::default(),
        ))
    }
    fn getdents(
        &self,
        id: usize,
        buf: UserSliceWo,
        header_size: u16,
        opaque_id_start: u64,
        token: &mut CleanLockToken,
    ) -> Result<usize> {
        let Ok(opaque) = usize::try_from(opaque_id_start) else {
            return Ok(0);
        };

        use core::fmt::Write;

        let mut buf = DirentBuf::new(buf, header_size).ok_or(Error::new(EIO))?;
        let mut intermediate = String::new();

        let cpu_id_opt = match *HANDLES.read(token.token()).get(id)? {
            Handle::TopLevel => None,
            Handle::Avail(cpu_id) => Some(cpu_id),
            _ => return Err(Error::new(ENOTDIR)),
        };

        match cpu_id_opt {
            None => {
                let cpus = CPUS.get().expect("IRQ scheme not initialized");

                if opaque == 0 {
                    buf.entry(DirEntry {
                        inode: 0,
                        next_opaque_id: 1,
                        kind: DirentKind::CharDev,
                        name: "bsp",
                    })?;
                }

                // list every logical CPU in the format of e.g. `cpu-1b`
                for cpu_id in cpus.iter().filter(|i| opaque <= usize::from(**i)) {
                    intermediate.clear();
                    write!(&mut intermediate, "cpu-{:02x}", cpu_id).unwrap();
                    buf.entry(DirEntry {
                        kind: DirentKind::Directory,
                        name: &intermediate,
                        inode: 0,
                        next_opaque_id: u64::from(*cpu_id + 1),
                    })?;
                }
            }
            Some(cpu_id) => {
                for vector in available_irqs_iter(cpu_id).skip(opaque) {
                    let irq = vector_to_irq(vector);
                    if cpu_id == LogicalCpuId::BSP && irq < BASE_IRQ_COUNT {
                        continue;
                    }
                    intermediate.clear();
                    write!(intermediate, "{}", irq).unwrap();
                    buf.entry(DirEntry {
                        inode: 0,
                        kind: DirentKind::CharDev,
                        name: &intermediate,
                        next_opaque_id: u64::from(vector) + 1,
                    })?;
                }
            }
        }
        Ok(buf.finalize())
    }

    fn fcntl(
        &self,
        _id: usize,
        _cmd: usize,
        _arg: usize,
        _token: &mut CleanLockToken,
    ) -> Result<usize> {
        Ok(0)
    }

    fn fevent(
        &self,
        id: usize,
        flags: EventFlags,
        token: &mut CleanLockToken,
    ) -> Result<EventFlags> {
        let handles_guard = HANDLES.read(token.token());
        let handle = handles_guard.get(id)?;
        let (handle_ack, handle_irq) = handle.as_irq_handle().ok_or(Error::new(EBADF))?;

        let current = COUNTS.lock()[handle_irq as usize];
        if flags.contains(EVENT_READ) && handle_ack.load(Ordering::SeqCst) != current {
            Ok(EventFlags::EVENT_READ)
        } else {
            Ok(EventFlags::empty())
        }
    }

    fn fsync(&self, _file: usize, _token: &mut CleanLockToken) -> Result<()> {
        Ok(())
    }

    fn close(&self, id: usize, token: &mut CleanLockToken) -> Result<()> {
        let handle = HANDLES.write(token.token()).remove(id)?;

        if let Handle::Irq {
            reservation: Some(reservation),
            ..
        } = handle
        {
            set_reserved(reservation.cpu_id, reservation.index, false);
        }
        Ok(())
    }
    fn kwrite(
        &self,
        file: usize,
        buffer: UserSliceRo,
        _flags: u32,
        _stored_flags: u32,
        token: &mut CleanLockToken,
    ) -> Result<usize> {
        if !matches!(HANDLES.read(token.token()).get(file)?, Handle::Irq { .. }) {
            return Err(Error::new(EBADF));
        }

        if buffer.len() < size_of::<usize>() {
            return Err(Error::new(EINVAL));
        }
        let ack = buffer.read_usize()?;

        match HANDLES.read(token.token()).get(file)? {
            &Handle::Irq {
                irq: handle_irq,
                ack: ref handle_ack,
                ..
            } => {
                let current = COUNTS.lock()[handle_irq as usize];

                if ack != current {
                    return Ok(0);
                }
                handle_ack.store(ack, Ordering::SeqCst);
                unsafe {
                    acknowledge(handle_irq as usize);
                }
                Ok(size_of::<usize>())
            }
            _ => Err(Error::new(EBADF)),
        }
    }

    fn kfstat(&self, id: usize, buf: UserSliceWo, token: &mut CleanLockToken) -> Result<()> {
        let stat = match *HANDLES.read(token.token()).get(id)? {
            Handle::Irq {
                irq: handle_irq, ..
            } => Stat {
                st_mode: MODE_CHR | 0o600,
                st_size: size_of::<usize>() as u64,
                st_blocks: 1,
                st_blksize: size_of::<usize>() as u32,
                st_ino: handle_irq.into(),
                st_nlink: 1,
                ..Default::default()
            },
            Handle::Bsp => Stat {
                st_mode: MODE_CHR | 0o400,
                st_size: size_of::<usize>() as u64,
                st_blocks: 1,
                st_blksize: size_of::<usize>() as u32,
                st_ino: INO_BSP,
                st_nlink: 1,
                ..Default::default()
            },
            Handle::Avail(cpu_id) => Stat {
                st_mode: MODE_DIR | 0o700,
                st_size: 0,
                st_ino: INO_AVAIL | (u64::from(cpu_id.get()) << 32),
                st_nlink: 2,
                ..Default::default()
            },
            Handle::Phandle(phandle, ref buf) => Stat {
                st_mode: MODE_DIR | 0o700,
                st_size: buf.len() as u64,
                st_ino: INO_PHANDLE | (u64::from(phandle) << 32),
                st_nlink: 2,
                ..Default::default()
            },
            Handle::TopLevel => Stat {
                st_mode: MODE_DIR | 0o500,
                st_size: 0,
                st_ino: INO_TOPLEVEL,
                st_nlink: 1,
                ..Default::default()
            },
            _ => return Err(Error::new(EBADF)),
        };

        buf.copy_exactly(&stat)?;

        Ok(())
    }
    fn kfpath(&self, id: usize, buf: UserSliceWo, token: &mut CleanLockToken) -> Result<usize> {
        let scheme_path = match *HANDLES.read(token.token()).get(id)? {
            Handle::Irq { irq, .. } => format!("irq:{}", irq),
            Handle::Bsp => "irq:bsp".to_owned(),
            Handle::Avail(cpu_id) => format!("irq:cpu-{:2x}", cpu_id.get()),
            Handle::Phandle(phandle, _) => format!("irq:phandle-{}", phandle),
            Handle::TopLevel => "irq:".to_owned(),
            _ => return Err(Error::new(EBADF)),
        }
        .into_bytes();

        buf.copy_common_bytes_from_slice(&scheme_path)
    }
    fn kreadoff(
        &self,
        file: usize,
        buffer: UserSliceWo,
        _offset: u64,
        _flags: u32,
        _stored_flags: u32,
        token: &mut CleanLockToken,
    ) -> Result<usize> {
        let irq_opt = match *HANDLES.read(token.token()).get(file)? {
            Handle::Irq { irq, ref ack, .. } => Some((irq, ack.load(Ordering::SeqCst))),
            Handle::Bsp => None,
            Handle::Avail(_) | Handle::TopLevel | Handle::Phandle(_, _) | Handle::SchemeRoot => {
                return Err(Error::new(EISDIR))
            }
        };

        match irq_opt {
            Some((handle_irq, handle_ack)) => {
                if buffer.len() < size_of::<usize>() {
                    return Err(Error::new(EINVAL));
                }
                let current = COUNTS.lock()[handle_irq as usize];
                if handle_ack != current {
                    buffer.write_usize(current)?;
                    Ok(size_of::<usize>())
                } else {
                    Ok(0)
                }
            }
            None => {
                // Ensures that the length of the buffer is larger than the size of a usize
                if buffer.len() < size_of::<usize>() {
                    return Err(Error::new(EINVAL));
                }
                buffer.write_u32(LogicalCpuId::BSP.get())?;
                Ok(size_of::<usize>())
            }
        }
    }
}
