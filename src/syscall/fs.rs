//! Filesystem syscalls

use core::num::NonZeroUsize;

use alloc::{string::String, sync::Arc, vec::Vec};

use crate::{
    context::{
        self,
        file::{FileDescription, FileDescriptor, InternalFlags},
        memory::{
            handle_notify_files, AddrSpace, GenericFlusher, Grant, PageSpan, TlbShootdownActions,
            UnmapVec,
        },
    },
    memory::{Page, VirtualAddress, PAGE_SIZE},
    scheme::{CallerCtx, FileHandle, KernelScheme, OpenResult, StrOrBytes},
    sync::{CleanLockToken, LockToken, RwLock},
    syscall::{error::*, flag::*},
};

use super::usercopy::{UserSliceRo, UserSliceRw, UserSliceWo};

pub fn file_op_generic<T>(
    fd: FileHandle,
    token: &mut CleanLockToken,
    op: impl FnOnce(&dyn KernelScheme, usize, &mut CleanLockToken) -> Result<T>,
) -> Result<T> {
    let (scheme, number) = {
        let file = context::current_ref()
            .get_file(fd, &mut token.downgrade())
            .ok_or(Error::new(EBADF))?;
        let desc = file.description.read(token.token());
        (desc.scheme_ref.upgrade()?, desc.number)
    };

    op(&*scheme, number, token)
}

fn parse_rw_flags(raw_flags: usize, desc_flags: u32) -> Result<u32> {
    if raw_flags == usize::MAX {
        Ok(desc_flags)
    } else {
        let flags = u32::try_from(raw_flags)
            .ok()
            .and_then(RwFlags::from_bits)
            .ok_or(Error::new(EINVAL))?;
        Ok(FileDescription::rw_flags(desc_flags, flags))
    }
}
pub fn copy_path_to_buf(raw_path: UserSliceRo, max_len: usize) -> Result<String> {
    let mut path_buf = vec![0_u8; max_len];
    if raw_path.len() > path_buf.len() {
        return Err(Error::new(ENAMETOOLONG));
    }
    let path_len = raw_path.copy_common_bytes_to_slice(&mut path_buf)?;
    path_buf.truncate(path_len);
    String::from_utf8(path_buf).map_err(|_| Error::new(EINVAL))
    //core::str::from_utf8(&path_buf[..path_len]).map_err(|_| Error::new(EINVAL))
}
// TODO: Define elsewhere
const PATH_MAX: usize = PAGE_SIZE;

/// Open file descriptor to specified index
pub fn openat_into(
    fh: FileHandle,
    raw_path: UserSliceRo,
    flags: usize,
    fcntl_flags: u32,
    new_fd: FileHandle,
    token: &mut CleanLockToken,
) -> Result<FileHandle> {
    let path_buf = copy_path_to_buf(raw_path, PATH_MAX)?;

    let (caller_ctx, scheme, number) = {
        let context = context::current_ref();
        let caller_ctx = context.caller_ctx();
        let pipe = context
            .get_file(fh, &mut token.downgrade())
            .ok_or(Error::new(EBADF))?;
        let desc = pipe.description.read(token.token());
        (caller_ctx, desc.scheme_ref.upgrade()?, desc.number)
    };

    let new_description = {
        let res = scheme.kopenat(
            number,
            StrOrBytes::from_str(&path_buf),
            flags,
            fcntl_flags,
            caller_ctx,
            token,
        );

        match res? {
            OpenResult::SchemeLocal(number, internal_flags) => {
                Arc::new(RwLock::new(FileDescription {
                    offset: 0,
                    internal_flags,
                    scheme_ref: scheme.downgrade(),
                    number,
                    flags: flags as u32,
                }))
            }
            OpenResult::External(desc) => desc,
        }
    };

    context::current_ref()
        .insert_file(
            new_fd,
            FileDescriptor {
                description: new_description,
            },
            &mut token.downgrade(),
        )
        .ok_or(Error::new(EEXIST))
}

/// Close syscall
pub fn close(fd: FileHandle, token: &mut CleanLockToken) -> Result<()> {
    let file = context::current_ref()
        .remove_file(fd, &mut token.downgrade())
        .ok_or(Error::new(EBADF))?;

    file.close(token)
}

fn duplicate_file(
    file: FileDescriptor,
    user_buf: UserSliceRo,
    caller_ctx: CallerCtx,
    token: &mut CleanLockToken,
) -> Result<FileDescriptor> {
    if user_buf.is_empty() {
        return Ok(FileDescriptor {
            description: Arc::clone(&file.description),
        });
    }

    let description = { file.description.read(token.token()) };
    let scheme = description.scheme_ref.upgrade()?;
    let (number, flags) = (description.number, description.flags);
    drop(description);

    let new_description = match scheme.kdup(number, user_buf, caller_ctx, token)? {
        OpenResult::SchemeLocal(number, internal_flags) => Arc::new(RwLock::new(FileDescription {
            offset: 0,
            internal_flags,
            scheme_ref: scheme.downgrade(),
            number,
            flags,
        })),
        OpenResult::External(desc) => desc,
    };

    Ok(FileDescriptor {
        description: new_description,
    })
}

/// Duplicate file descriptor to specified index
pub fn dup_into(
    fd: FileHandle,
    new_fd: FileHandle,
    buf: UserSliceRo,
    token: &mut CleanLockToken,
) -> Result<FileHandle> {
    let (caller_ctx, file) = {
        let context = context::current_ref();
        let file = context
            .get_file(fd, &mut token.downgrade())
            .ok_or(Error::new(EBADF))?;
        (context.caller_ctx(), file)
    };
    let new_file = duplicate_file(file, buf, caller_ctx, token)?;
    context::current_ref()
        .insert_file(new_fd, new_file, &mut token.downgrade())
        .ok_or(Error::new(EEXIST))
}

pub fn call(
    fds: &[usize],
    payload: UserSliceRw,
    flags: CallFlags,
    metadata: UserSliceRo,
    token: &mut CleanLockToken,
) -> Result<usize> {
    let mut meta = [0_u64; 3];

    // TODO: bytemuck/plain
    let copied = metadata.copy_common_bytes_to_slice(unsafe {
        core::slice::from_raw_parts_mut(meta.as_mut_ptr().cast(), meta.len() * 8)
    })?;

    match flags {
        f if f.contains(CallFlags::WRITE | CallFlags::FD) => {
            if fds.len() != 1 {
                return Err(Error::new(EINVAL));
            }
            call_fdwrite(
                FileHandle::from(fds[0]),
                payload,
                flags,
                &meta[..copied / 8],
                token,
            )
        }
        f if f.contains(CallFlags::READ | CallFlags::FD) => {
            if fds.len() != 1 {
                return Err(Error::new(EINVAL));
            }
            call_fdread(
                FileHandle::from(fds[0]),
                payload,
                flags,
                &meta[..copied / 8],
                token,
            )
        }
        _ => call_normal(fds, payload, flags, &meta[..copied / 8], token),
    }
}

fn call_normal(
    fds: &[usize],
    payload: UserSliceRw,
    flags: CallFlags,
    metadata: &[u64],
    token: &mut CleanLockToken,
) -> Result<usize> {
    if fds.len() > 2 || fds.is_empty() {
        return Err(Error::new(EINVAL));
    }

    let mut nums = arrayvec::ArrayVec::<_, 2>::new();

    let consume = flags.contains(CallFlags::CONSUME);
    let mut fds = fds.iter();

    let (target_file, scheme) = {
        let context = context::current_ref();
        let get_or_remove = |fd, token: &mut CleanLockToken| {
            if consume {
                context.remove_file(fd, &mut token.downgrade())
            } else {
                context.get_file(fd, &mut token.downgrade())
            }
            .ok_or(Error::new(EBADF))
        };

        let target_file = get_or_remove(FileHandle::from(fds.next().copied().unwrap()), token)?;
        let scheme = {
            let desc = target_file.description.read(token.token());
            nums.push(desc.number);
            desc.scheme_ref.upgrade()?
        };

        for &fd in fds {
            let file = get_or_remove(FileHandle::from(fd), token)?;
            let desc = file.description.read(token.token());
            if !desc.scheme_ref.same_ref_as(&scheme) {
                return Err(Error::new(EXDEV));
            }
            nums.push(desc.number);
        }

        (target_file, scheme)
    };

    if flags.contains(CallFlags::STD_FS) {
        scheme.translate_std_fs_call(
            &nums,
            target_file.description,
            payload,
            flags,
            metadata,
            token,
        )
    } else {
        scheme.kcall(&nums, payload, flags, metadata, token)
    }
}

fn call_fdwrite(
    fd: FileHandle,
    payload: UserSliceRw,
    flags: CallFlags,
    metadata: &[u64],
    token: &mut CleanLockToken,
) -> Result<usize> {
    let fds = payload
        .in_exact_chunks(size_of::<usize>())
        .map(|chunk| Ok(FileHandle::from(chunk.read_usize()?)))
        .collect::<Result<Vec<_>>>()?;

    let len = fds.len();

    file_op_generic(fd, token, |scheme, number, token| {
        let descs_to_send: Vec<_> = {
            let context = context::current_ref();
            if flags.contains(CallFlags::FD_CLONE) {
                context.bulk_get_files(&fds, &mut token.downgrade())
            } else {
                context.bulk_remove_files(&fds, &mut token.downgrade())
            }?
            .into_iter()
            .map(|f| f.description)
            .collect()
        };

        //  Inform the scheme whether there are still references to the file description to be sent,
        //  either in the current file table or in other file tables, regardless of whether EXCLUSIVE is
        //  requested.
        let flags_to_scheme = if flags.contains(CallFlags::FD_EXCLUSIVE) {
            if descs_to_send.iter().any(|desc| Arc::strong_count(desc) > 1) {
                return Err(Error::new(EBUSY));
            }

            CallFlags::FD_EXCLUSIVE
        } else {
            CallFlags::empty()
        };

        scheme.kfdwrite(number, descs_to_send, flags_to_scheme, metadata, token)?;

        Ok(len)
    })
}

fn call_fdread(
    fd: FileHandle,
    payload: UserSliceRw,
    flags: CallFlags,
    metadata: &[u64],
    token: &mut CleanLockToken,
) -> Result<usize> {
    file_op_generic(fd, token, |scheme, number, token| {
        scheme.kfdread(number, payload, flags, metadata, token)
    })
}

/// File descriptor controls
pub fn fcntl(fd: FileHandle, cmd: usize, arg: usize, token: &mut CleanLockToken) -> Result<usize> {
    let file = context::current_ref()
        .get_file(fd, &mut token.downgrade())
        .ok_or(Error::new(EBADF))?;

    let (scheme, number, flags) = {
        let desc = file.description.read(token.token());
        (desc.scheme_ref.upgrade()?, desc.number, desc.flags)
    };

    // Communicate fcntl with scheme
    if cmd != F_GET_SCHEMEID {
        scheme.fcntl(number, cmd, arg, token)?;
    }

    // Perform kernel operation if scheme agrees
    let context = context::current_ref();
    let mut files = context.files.write(token.token());
    let (files, mut token) = files.token_split();
    match files.get_file_mut(fd) {
        Some(ref mut file) => match cmd {
            F_GETFL => Ok(flags as usize),
            F_SETFL => {
                let new_flags = (flags & O_ACCMODE as u32) | (arg as u32 & !O_ACCMODE as u32);
                file.description.write(token.token()).flags = new_flags;
                Ok(0)
            }
            F_GET_SCHEMEID => Ok(file
                .description
                .read(token.token())
                .scheme_ref
                .upgrade()?
                .scheme_id()
                .get()),
            _ => Err(Error::new(EINVAL)),
        },
        None => Err(Error::new(EBADF)),
    }
}

pub fn funmap(virtual_address: usize, length: usize, token: &mut CleanLockToken) -> Result<usize> {
    // Partial lengths in funmap are allowed according to POSIX, but not particularly meaningful;
    // since the memory needs to SIGSEGV if later read, the entire page needs to disappear.
    //
    // Thus, while (temporarily) allowing unaligned lengths for compatibility, aligning the length
    // should be done by libc.

    let length_aligned = length.next_multiple_of(PAGE_SIZE);
    if length != length_aligned {
        warn!(
            "funmap passed length {:#x} instead of {:#x}",
            length, length_aligned
        );
    }

    let addr_space = AddrSpace::current()?;
    let span = PageSpan::validate_nonempty(VirtualAddress::new(virtual_address), length_aligned)
        .ok_or(Error::new(EINVAL))?;
    let unpin = false;
    let notify = addr_space.munmap(span, unpin, token)?;
    handle_notify_files(notify, token);

    Ok(0)
}

pub fn mremap(
    old_address: usize,
    old_size: usize,
    new_address: usize,
    new_size: usize,
    flags: usize,
    token: &mut CleanLockToken,
) -> Result<usize> {
    if !old_address.is_multiple_of(PAGE_SIZE)
        || !old_size.is_multiple_of(PAGE_SIZE)
        || !new_address.is_multiple_of(PAGE_SIZE)
        || !new_size.is_multiple_of(PAGE_SIZE)
    {
        return Err(Error::new(EINVAL));
    }
    if old_size == 0 || new_size == 0 {
        return Err(Error::new(EINVAL));
    }

    let old_base = Page::containing_address(VirtualAddress::new(old_address));
    let new_base = Page::containing_address(VirtualAddress::new(new_address));

    let mremap_flags = MremapFlags::from_bits_truncate(flags);
    let prot_flags = MapFlags::from_bits_truncate(flags)
        & (MapFlags::PROT_READ | MapFlags::PROT_WRITE | MapFlags::PROT_EXEC);

    let map_flags = if mremap_flags.contains(MremapFlags::FIXED_REPLACE) {
        MapFlags::MAP_FIXED
    } else if mremap_flags.contains(MremapFlags::FIXED) {
        MapFlags::MAP_FIXED_NOREPLACE
    } else {
        MapFlags::empty()
    } | prot_flags;

    let addr_space = AddrSpace::current()?;
    let src_span = PageSpan::new(old_base, old_size.div_ceil(PAGE_SIZE));
    let new_page_count = new_size.div_ceil(PAGE_SIZE);
    let fixed = map_flags.contains(MapFlags::MAP_FIXED)
        || map_flags.contains(MapFlags::MAP_FIXED_NOREPLACE);
    let requested_dst_base = (new_address != 0 || fixed).then_some(new_base);

    if mremap_flags.contains(MremapFlags::KEEP_OLD) {
        // TODO: This is a hack! Find a better interface for replacing this, perhaps a capability
        // for non-CoW-borrowed i.e. owned frames, that can be inserted into address spaces.
        if new_page_count != 1 {
            return Err(Error::new(EOPNOTSUPP));
        }

        let raii_frame = addr_space.borrow_frame_enforce_rw_allocated(src_span.base, token)?;

        let mut token = token.token();
        let base = addr_space.acquire_write(token.downgrade()).mmap(
            &addr_space,
            requested_dst_base,
            NonZeroUsize::new(1).expect("value specified is not zero"),
            map_flags,
            None,
            |page, page_flags, mapper, flusher| {
                let frame = raii_frame.take();
                // XXX: add_ref(RefKind::Shared) is internally done by borrow_frame_enforce_rw_allocated(src_span.base).
                // The page does not get unref-ed as we call take() on the `raii_frame`.
                unsafe {
                    mapper
                        .map_phys(page.start_address(), frame.base(), page_flags, 0)
                        .ok_or(Error::new(ENOMEM))?
                        .ignore();

                    flusher.queue(frame, None, TlbShootdownActions::NEW_MAPPING);
                }

                Ok(Grant::allocated_one_page_nomap(page, page_flags))
            },
        )?;

        Ok(base.start_address().data())
    } else {
        let mut notify_files = UnmapVec::new();
        let base = addr_space.acquire_write(token.downgrade()).r#move(
            &addr_space,
            None,
            src_span,
            requested_dst_base,
            new_page_count,
            map_flags,
            Some(&mut notify_files),
        )?;
        handle_notify_files(notify_files, token);

        Ok(base.start_address().data())
    }
}

pub fn lseek(fd: FileHandle, pos: i64, whence: usize, token: &mut CleanLockToken) -> Result<usize> {
    let file = context::current_ref()
        .get_file(fd, &mut token.downgrade())
        .ok_or(Error::new(EBADF))?;

    let fsize = if whence == SEEK_END {
        let (scheme, number) = {
            let desc = file.description.read(token.token());
            (desc.scheme_ref.upgrade()?, desc.number)
        };
        Some(scheme.fsize(number, token)?)
    } else {
        None
    };

    let mut guard = file.description.write(token.token());

    let new_pos = match whence {
        SEEK_SET => pos,
        SEEK_CUR => pos
            .checked_add_unsigned(guard.offset)
            .ok_or(Error::new(EOVERFLOW))?,
        SEEK_END => pos
            .checked_add_unsigned(fsize.expect("fsize not None as whence is SEEK_END"))
            .ok_or(Error::new(EOVERFLOW))?,
        _ => return Err(Error::new(EINVAL)),
    };
    guard.offset = new_pos.try_into().map_err(|_| Error::new(EINVAL))?;

    Ok(guard.offset as usize)
}

pub fn sys_read(fd: FileHandle, buf: UserSliceWo, token: &mut CleanLockToken) -> Result<usize> {
    let file = context::current_ref()
        .get_file(fd, &mut token.downgrade())
        .ok_or(Error::new(EBADF))?;

    let (scheme, number, offset, flags, positioned) = {
        let desc = file.description.read(token.token());
        let positioned = desc.internal_flags.contains(InternalFlags::POSITIONED);
        (
            desc.scheme_ref.upgrade()?,
            desc.number,
            if positioned { desc.offset } else { u64::MAX },
            desc.flags,
            positioned,
        )
    };
    let bytes_read = scheme.kreadoff(number, buf, offset, flags, flags, token)?;
    if positioned {
        let offset = &mut file.description.write(token.token()).offset;
        *offset = offset.saturating_add(bytes_read as u64);
    }
    Ok(bytes_read)
}

pub fn sys_read2(
    fd: FileHandle,
    buf: UserSliceWo,
    offset: u64,
    raw_flags: usize,
    token: &mut CleanLockToken,
) -> Result<usize> {
    let (scheme, number, desc_flags) = {
        let file = context::current_ref()
            .get_file(fd, &mut token.downgrade())
            .ok_or(Error::new(EBADF))?;
        let desc = file.description.read(token.token());
        (desc.scheme_ref.upgrade()?, desc.number, desc.flags)
    };

    let call_flags = parse_rw_flags(raw_flags, desc_flags)?;
    scheme.kreadoff(number, buf, offset, call_flags, desc_flags, token)
}

pub fn sys_write(fd: FileHandle, buf: UserSliceRo, token: &mut CleanLockToken) -> Result<usize> {
    let file = context::current_ref()
        .get_file(fd, &mut token.downgrade())
        .ok_or(Error::new(EBADF))?;

    let (scheme, number, offset, flags, positioned) = {
        let desc = file.description.read(token.token());
        let positioned = desc.internal_flags.contains(InternalFlags::POSITIONED);
        (
            desc.scheme_ref.upgrade()?,
            desc.number,
            if positioned { desc.offset } else { u64::MAX },
            desc.flags,
            positioned,
        )
    };

    let bytes_written = scheme.kwriteoff(number, buf, offset, flags, flags, token)?;
    if positioned {
        let offset = &mut file.description.write(token.token()).offset;
        *offset = offset.saturating_add(bytes_written as u64);
    }
    Ok(bytes_written)
}

pub fn sys_write2(
    fd: FileHandle,
    buf: UserSliceRo,
    offset: u64,
    raw_flags: usize,
    token: &mut CleanLockToken,
) -> Result<usize> {
    let (scheme, number, desc_flags) = {
        let file = context::current_ref()
            .get_file(fd, &mut token.downgrade())
            .ok_or(Error::new(EBADF))?;
        let desc = file.description.read(token.token());
        (desc.scheme_ref.upgrade()?, desc.number, desc.flags)
    };

    let call_flags = parse_rw_flags(raw_flags, desc_flags)?;
    scheme.kwriteoff(number, buf, offset, call_flags, desc_flags, token)
}
