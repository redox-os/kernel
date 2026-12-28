//! Filesystem syscalls

use core::{mem::offset_of, num::NonZeroUsize};

use alloc::{string::String, sync::Arc, vec::Vec};

use crate::{
    context::{
        self,
        file::{FileDescription, FileDescriptor, InternalFlags, LockedFileDescription},
        memory::{
            handle_notify_files, AddrSpace, GenericFlusher, Grant, PageSpan, TlbShootdownActions,
            UnmapVec,
        },
    },
    memory::{Page, VirtualAddress, PAGE_SIZE},
    scheme::{CallerCtx, FdArg, FdCapCtx, FileHandle, KernelScheme, OpenResult, StrOrBytes},
    sync::{CleanLockToken, LockToken, RwLock, L4},
    syscall::{data::TypedCapRights, error::*, flag::*},
};

use super::usercopy::{UserSlice, UserSliceRo, UserSliceRw, UserSliceWo};

fn with_current_ctx<T>(
    token: &mut CleanLockToken,
    f: impl FnOnce(&crate::context::Context, &mut LockToken<L4>) -> Result<T>,
) -> Result<T> {
    let current_lock = context::current();
    let mut current = current_lock.read(token.token());
    let (context, mut split_token) = current.token_split();
    f(context, &mut split_token)
}

pub fn file_op_generic<T>(
    fd: FileHandle,
    required_caps: CapRights,
    token: &mut CleanLockToken,
    op: impl FnOnce(&dyn KernelScheme, usize, &mut CleanLockToken) -> Result<T>,
) -> Result<T> {
    file_op_generic_ext(
        fd,
        required_caps,
        token,
        |_, desc| desc.number,
        |s, desc_number, token| op(s, desc_number, token),
    )
}
pub fn file_op_generic_ext<T, U>(
    fd: FileHandle,
    required_caps: CapRights,
    token: &mut CleanLockToken,
    op_pre: impl FnOnce(&Arc<LockedFileDescription>, &FileDescription) -> U,
    op: impl FnOnce(&dyn KernelScheme, U, &mut CleanLockToken) -> Result<T>,
) -> Result<T> {
    let (desc, scheme) = with_current_ctx(token, |context, token| {
        let file = context.get_file(fd, token).ok_or(Error::new(EBADF))?;
        file.cap_rights.require(required_caps)?;
        let desc = file.description.read(token.token());
        let desc_pre = op_pre(&file.description, &desc);
        let scheme = desc.scheme_ref.upgrade()?;
        Ok((desc_pre, scheme))
    })?;

    op(&*scheme, desc, token)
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

    let (caller_ctx, scheme, fd_arg, parent_fd_type) =
        with_current_ctx(token, |context, token| {
            let caller_ctx = context.caller_ctx();
            let pipe = context.get_file(fh, token).ok_or(Error::new(EBADF))?;
            pipe.cap_rights.require(CapRights::CAP_LOOKUP)?;
            let desc = pipe.description.read(token.token());
            Ok((
                caller_ctx,
                desc.scheme_ref.upgrade()?,
                FdArg {
                    fd: desc.number,
                    cap_ctx: FdCapCtx {
                        rights: pipe.cap_rights,
                        max_upward_depth: pipe.max_upward_depth,
                    },
                },
                *desc.fd_type(),
            ))
        })?;

    let fd = {
        let res = scheme.kopenat(
            fd_arg,
            StrOrBytes::from_str(&path_buf),
            flags,
            fcntl_flags,
            caller_ctx,
            token,
        );

        match res? {
            OpenResult::SchemeLocal(number, internal_flags, cap_rights, fd_type) => {
                let cap_rights = if parent_fd_type == fd_type {
                    cap_rights.restrict(fd_arg.cap_ctx.rights)
                } else {
                    cap_rights
                };
                FileDescriptor {
                    description: Arc::new(RwLock::new(FileDescription::new(
                        0,
                        scheme.downgrade(),
                        number,
                        flags as u32,
                        internal_flags,
                        fd_type,
                    ))),
                    cap_rights,
                    max_upward_depth: fd_arg.cap_ctx.max_upward_depth,
                }
            }
            OpenResult::External(file) => file,
        }
    };

    with_current_ctx(token, |context, token| {
        context
            .insert_file(new_fd, fd, token)
            .ok_or(Error::new(EEXIST))
    })
}

/// Close syscall
pub fn close(fd: FileHandle, token: &mut CleanLockToken) -> Result<()> {
    let file = with_current_ctx(token, |context, token| {
        context.remove_file(fd, token).ok_or(Error::new(EBADF))
    })?;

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
            cap_rights: file.cap_rights,
            max_upward_depth: file.max_upward_depth,
        });
    }

    file.cap_rights.require(CapRights::CAP_FD_READ)?;
    let description = { file.description.read(token.token()) };
    let scheme = description.scheme_ref.upgrade()?;
    let (number, flags, parent_fd_type) = (
        description.number,
        description.flags,
        *description.fd_type(),
    );
    drop(description);

    match scheme.kdup(number, user_buf, caller_ctx, token)? {
        OpenResult::SchemeLocal(number, internal_flags, cap_rights, fd_type) => {
            let cap_rights = if parent_fd_type == fd_type {
                cap_rights.restrict(file.cap_rights)
            } else {
                cap_rights
            };

            Ok(FileDescriptor {
                description: Arc::new(RwLock::new(FileDescription::new(
                    0,
                    scheme.downgrade(),
                    number,
                    flags,
                    internal_flags,
                    fd_type,
                ))),
                cap_rights,
                max_upward_depth: None,
            })
        }
        OpenResult::External(file) => Ok(file),
    }
}

/// Duplicate file descriptor to specified index
pub fn dup_into(
    fd: FileHandle,
    new_fd: FileHandle,
    buf: UserSliceRo,
    token: &mut CleanLockToken,
) -> Result<FileHandle> {
    let (caller_ctx, file) = with_current_ctx(token, |context, token| {
        let file = context.get_file(fd, token).ok_or(Error::new(EBADF))?;
        Ok((context.caller_ctx(), file))
    })?;
    let new_file = duplicate_file(file, buf, caller_ctx, token)?;
    with_current_ctx(token, |context, token| {
        context
            .insert_file(new_fd, new_file, token)
            .ok_or(Error::new(EEXIST))
    })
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
    let mut required_caps = CapRights::empty();
    if !flags.contains(CallFlags::STD_FS) {
        if flags.contains(CallFlags::WRITE) {
            required_caps |= CapRights::CAP_WRITE;
        }
        if flags.contains(CallFlags::READ) {
            required_caps |= CapRights::CAP_READ;
        }
    }
    let mut fds = fds.iter();

    let fd = FileHandle::from(fds.next().copied().unwrap());
    let (target_file, scheme) = with_current_ctx(token, |context, token| {
        let file = if consume {
            context.remove_file(fd, token)
        } else {
            context.get_file(fd, token)
        }
        .ok_or(Error::new(EBADF))?;

        file.cap_rights.require(required_caps)?;

        let desc = file.description.read(token.token());
        let scheme = desc.scheme_ref.upgrade()?;
        nums.push(FdArg {
            fd: desc.number,
            cap_ctx: FdCapCtx {
                rights: file.cap_rights,
                max_upward_depth: file.max_upward_depth,
            },
        });
        drop(desc);
        Ok((file, scheme))
    })?;

    for &fd in fds {
        let fd = FileHandle::from(fd);
        with_current_ctx(token, |context, token| {
            let file = if consume {
                context.remove_file(fd, token)
            } else {
                context.get_file(fd, token)
            }
            .ok_or(Error::new(EBADF))?;

            file.cap_rights.require(required_caps)?;
            let desc = file.description.read(token.token());
            if !desc.scheme_ref.same_ref_as(&scheme) {
                return Err(Error::new(EXDEV));
            }
            nums.push(FdArg {
                fd: desc.number,
                cap_ctx: FdCapCtx {
                    rights: file.cap_rights,
                    max_upward_depth: file.max_upward_depth,
                },
            });
            Ok(())
        })?;
    }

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
    let payload_chunks = payload.in_exact_chunks(size_of::<usize>());
    let fds = payload_chunks
        .map(|chunk| {
            let fd = chunk.read_usize()?;
            Ok(FileHandle::from(fd))
        })
        .collect::<Result<Vec<_>>>()?;

    let len = fds.len();

    // TODO: Ensure deadlocks can't happen
    let (scheme, fd, fds_to_send) = {
        let (scheme, fd_arg) = with_current_ctx(token, |context, token| {
            let file_descriptor = context.get_file(fd, token).ok_or(Error::new(EBADF))?;
            file_descriptor
                .cap_rights
                .require(CapRights::CAP_FD_WRITE)?;
            let desc = file_descriptor.description.read(token.token());
            Ok((
                desc.scheme_ref.upgrade()?,
                FdArg {
                    fd: desc.number,
                    cap_ctx: FdCapCtx {
                        rights: file_descriptor.cap_rights,
                        max_upward_depth: file_descriptor.max_upward_depth,
                    },
                },
            ))
        })?;

        with_current_ctx(token, |context, token| {
            Ok((
                scheme,
                fd_arg,
                if flags.contains(CallFlags::FD_CLONE) {
                    context.bulk_get_files(&fds, token)
                } else {
                    context.bulk_remove_files(&fds, token)
                }?
                .into_iter()
                .collect::<Vec<FileDescriptor>>(),
            ))
        })?
    };

    //  Inform the scheme whether there are still references to the file description to be sent,
    //  either in the current file table or in other file tables, regardless of whether EXCLUSIVE is
    //  requested.
    let flags_to_scheme = if flags.contains(CallFlags::FD_EXCLUSIVE) {
        for fd in fds_to_send.iter() {
            if Arc::strong_count(&fd.description) > 1 {
                return Err(Error::new(EBUSY));
            }
        }

        CallFlags::FD_EXCLUSIVE
    } else {
        CallFlags::empty()
    };

    scheme.kfdwrite(fd, fds_to_send, flags_to_scheme, metadata, token)?;

    Ok(len)
}

fn call_fdread(
    fd: FileHandle,
    payload: UserSliceRw,
    flags: CallFlags,
    metadata: &[u64],
    token: &mut CleanLockToken,
) -> Result<usize> {
    let (scheme, fd) = with_current_ctx(token, |context, token| {
        let file_descriptor = context.get_file(fd, token).ok_or(Error::new(EBADF))?;
        file_descriptor.cap_rights.require(CapRights::CAP_FD_READ)?;
        let desc = file_descriptor.description.read(token.token());
        Ok((
            desc.scheme_ref.upgrade()?,
            FdArg {
                fd: desc.number,
                cap_ctx: FdCapCtx {
                    rights: file_descriptor.cap_rights,
                    max_upward_depth: file_descriptor.max_upward_depth,
                },
            },
        ))
    })?;

    scheme.kfdread(fd, payload, flags, metadata, token)
}

/// File descriptor controls
pub fn fcntl(fd: FileHandle, cmd: usize, arg: usize, token: &mut CleanLockToken) -> Result<usize> {
    let file = with_current_ctx(token, |context, token| {
        context.get_file(fd, token).ok_or(Error::new(EBADF))
    })?;

    let (scheme, number, flags) = {
        let desc = file.description.read(token.token());
        (desc.scheme_ref.upgrade()?, desc.number, desc.flags)
    };

    // Communicate fcntl with scheme
    if !matches!(cmd, F_GET_SCHEMEID | F_GETCAP | F_SETCAP) {
        file.cap_rights.require(CapRights::CAP_FCNTL)?;
    }

    if !matches!(cmd, F_GET_SCHEMEID | F_GETCAP | F_SETCAP) {
        scheme.fcntl(number, cmd, arg, token)?;
    }

    // Perform kernel operation if scheme agrees
    with_current_ctx(token, |context, token| {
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
                F_GETCAP => {
                    let cap = TypedCapRights {
                        fd_type: *file.description.read(token.token()).fd_type(),
                        rights: file.cap_rights,
                    };
                    let mut bytes = [0u8; size_of::<TypedCapRights>()];

                    let fd_type_bytes = (cap.fd_type.0).to_ne_bytes();
                    let rights_bytes = cap.rights.bits().to_ne_bytes();

                    let fd_type_offset = offset_of!(TypedCapRights, fd_type);
                    let rights_offset = offset_of!(TypedCapRights, rights);

                    bytes[fd_type_offset..fd_type_offset + fd_type_bytes.len()]
                        .copy_from_slice(&fd_type_bytes);

                    bytes[rights_offset..rights_offset + rights_bytes.len()]
                        .copy_from_slice(&rights_bytes);

                    UserSlice::wo(arg, bytes.len())?.copy_exactly(&bytes)?;

                    Ok(0)
                }
                F_SETCAP => {
                    let requested = unsafe {
                        UserSlice::ro(arg, size_of::<TypedCapRights>())?
                            .read_exact::<TypedCapRights>()?
                    };
                    if &requested.fd_type != file.description.read(token.token()).fd_type() {
                        return Err(Error::new(EINVAL));
                    }
                    if !requested.rights.is_subset_of(file.cap_rights) {
                        return Err(Error::new(EPERM));
                    }
                    file.cap_rights = requested.rights;
                    Ok(0)
                }
                F_SET_MAX_UPWARD_DEPTH => {
                    match file.max_upward_depth {
                        Some(current) => {
                            if arg > current {
                                return Err(Error::new(EPERM));
                            }
                            file.max_upward_depth = Some(arg);
                        }
                        None => {
                            file.max_upward_depth = Some(arg);
                        }
                    }
                    Ok(arg)
                }
                F_GET_MAX_UPWARD_DEPTH => Ok(file.max_upward_depth.unwrap_or(usize::MAX)),
                _ => Err(Error::new(EINVAL)),
            },
            None => Err(Error::new(EBADF)),
        }
    })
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
    let (fsize, desc) = file_op_generic_ext(
        fd,
        CapRights::CAP_SEEK,
        token,
        |desc_arc, desc| (desc_arc.clone(), desc.number),
        |scheme, (desc_arc, desc_num), token| {
            Ok(if whence == SEEK_END {
                (Some(scheme.fsize(desc_num, token)?), desc_arc)
            } else {
                (None, desc_arc)
            })
        },
    )?;

    let mut guard = desc.write(token.token());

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
    let (bytes_read, desc_arc, positioned) = file_op_generic_ext(
        fd,
        CapRights::CAP_READ,
        token,
        |desc_arc, desc| {
            (
                desc_arc.clone(),
                desc.number,
                desc.offset as u64,
                desc.flags,
                desc.internal_flags.contains(InternalFlags::POSITIONED),
            )
        },
        |scheme, (desc_arc, desc_number, desc_offset, desc_flags, positioned), token| {
            let offset = if positioned { desc_offset } else { u64::MAX };
            Ok((
                scheme.kreadoff(desc_number, buf, offset, desc_flags, desc_flags, token)?,
                desc_arc,
                positioned,
            ))
        },
    )?;
    if positioned {
        let offset = &mut desc_arc.write(token.token()).offset;
        *offset = offset.saturating_add(bytes_read as u64)
    }
    Ok(bytes_read)
}
pub fn sys_write(fd: FileHandle, buf: UserSliceRo, token: &mut CleanLockToken) -> Result<usize> {
    let (bytes_written, desc_arc, positioned) = file_op_generic_ext(
        fd,
        CapRights::CAP_WRITE,
        token,
        |desc_arc, desc| {
            (
                desc_arc.clone(),
                desc.number,
                desc.offset as u64,
                desc.flags,
                desc.internal_flags.contains(InternalFlags::POSITIONED),
            )
        },
        |scheme, (desc_arc, desc_number, desc_offset, desc_flags, positioned), token| {
            let offset = if positioned { desc_offset } else { u64::MAX };
            Ok((
                scheme.kwriteoff(desc_number, buf, offset, desc_flags, desc_flags, token)?,
                desc_arc,
                positioned,
            ))
        },
    )?;
    if positioned {
        let offset = &mut desc_arc.write(token.token()).offset;
        *offset = offset.saturating_add(bytes_written as u64)
    }
    Ok(bytes_written)
}
