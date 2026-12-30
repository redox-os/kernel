use alloc::{
    collections::VecDeque,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    mem::{self, size_of, ManuallyDrop},
    num::NonZeroUsize,
    ops::DerefMut,
};
use slab::Slab;
use syscall::{
    schemev2::{Opcode, SqeFlags},
    schemev3::{Cqe, CqeOpcode, Sqe},
    CallFlags, CapRights, FmoveFdFlags, FobtainFdFlags, MunmapFlags, RecvFdFlags, SchemeSocketCall,
    SendFdFlags, StdFsCallKind, EVENT_HUP, MAP_FIXED_NOREPLACE,
};

use crate::{
    context::{
        self,
        context::{bulk_insert_fds, HardBlockedReason},
        file::{FileDescription, FileDescriptor, InternalFlags, LockedFileDescription},
        memory::{
            handle_notify_files, AddrSpace, AddrSpaceWrapper, BorrowedFmapSource, Grant,
            GrantFileRef, MmapMode, PageSpan, UnmapVec, DANGLING,
        },
        unblock_context, wakeup_context, BorrowedHtBuf, ContextLock, PreemptGuardL1, Status,
    },
    event,
    memory::{Frame, Page, VirtualAddress, PAGE_SIZE},
    scheme::{FdArg, SchemeId},
    sync::{CleanLockToken, LockToken, Mutex, RwLock, WaitQueue, L1, L3},
    syscall::{
        data::{FdType, Map, StdFsCallMeta},
        error::*,
        flag::{EventFlags, MapFlags, EVENT_READ, O_NONBLOCK, PROT_READ},
        usercopy::{UserSlice, UserSliceRo, UserSliceRw, UserSliceWo},
    },
};

use super::{CallerCtx, FileHandle, KernelScheme, OpenResult};

struct States {
    sqes: VecDeque<Sqe>,
    states: Slab<State>,
    is_waiting: bool,
}

pub struct UserInner {
    root_id: SchemeId,
    pub scheme_id: SchemeId,
    context: Weak<ContextLock>,
    states: Mutex<L1, States>,
}

enum State {
    Waiting {
        context: Weak<ContextLock>,
        fds: Vec<FileDescriptor>,
        callee_responsible: PageSpan,
        canceling: bool,
    },
    Responded(Response),
    Fmap(Weak<ContextLock>),
    Placeholder,
}

#[derive(Debug)]
enum Response {
    Regular(Result<usize>, u8, bool, [u64; 2]),
    Fd(Arc<LockedFileDescription>, CapRights, [u64; 2]),
    MultipleFds(Option<Vec<FileDescriptor>>),
}

impl Response {
    fn into_regular(self) -> Result<usize> {
        match self {
            Response::Regular(res, _, _, _) => res,
            Response::Fd(_, _, _) | Response::MultipleFds(_) => Err(Error::new(EIO)),
        }
    }
}

const ONE: NonZeroUsize = match NonZeroUsize::new(1) {
    Some(one) => one,
    None => unreachable!(),
};

enum ParsedCqe {
    TriggerFevent {
        number: usize,
        flags: EventFlags,
    },
    RegularResponse {
        tag: u32,
        res: Result<usize>,
        extra0: u8,
        meta: [u64; 2],
    },
    ResponseWithFd {
        tag: u32,
        fd: usize,
        meta: [u64; 2],
    },
    ResponseWithMultipleFds {
        tag: u32,
        num_fds: usize,
    },
    ObtainFd {
        tag: u32,
        flags: FobtainFdFlags,
        dst_fd_or_ptr: usize,
    },
    ProvideMmap {
        tag: u32,
        offset: u64,
        base_addr: VirtualAddress,
        page_count: usize,
    },
    RespondAndNotifyOnDetach {
        tag: u32,
        res: Result<usize>,
        extra0: u8,
        meta: [u64; 2],
    },
}
impl ParsedCqe {
    fn parse_cqe(cqe: &Cqe) -> Result<Self> {
        Ok(
            match CqeOpcode::try_from_raw(cqe.flags & 0b111).ok_or(Error::new(EINVAL))? {
                CqeOpcode::RespondRegular => Self::RegularResponse {
                    tag: cqe.tag,
                    res: Error::demux(cqe.result as usize),
                    extra0: cqe.extra_raw[0],
                    meta: cqe.meta,
                },
                CqeOpcode::RespondAndNotifyOnDetach => Self::RespondAndNotifyOnDetach {
                    tag: cqe.tag,
                    res: Error::demux(cqe.result as usize),
                    extra0: cqe.extra_raw[0],
                    meta: cqe.meta,
                },
                CqeOpcode::RespondWithFd => Self::ResponseWithFd {
                    tag: cqe.tag,
                    fd: cqe.result as usize,
                    meta: cqe.meta,
                },
                CqeOpcode::RespondWithMultipleFds => Self::ResponseWithMultipleFds {
                    tag: cqe.tag,
                    num_fds: cqe.result as usize,
                },
                CqeOpcode::SendFevent => Self::TriggerFevent {
                    number: cqe.result as usize,
                    flags: EventFlags::from_bits(cqe.tag as usize).ok_or(Error::new(EINVAL))?,
                },
                CqeOpcode::ObtainFd => Self::ObtainFd {
                    tag: cqe.tag,
                    flags: FobtainFdFlags::from_bits(cqe.extra() as usize)
                        .ok_or(Error::new(EINVAL))?,
                    dst_fd_or_ptr: cqe.result as usize,
                },
            },
        )
    }
}

// Controls whether `UserScheme` calls should by default direct-switch to the scheme's context.
// Userspace has been tested to work quite well with this, and it does improve performance in
// macro-benchmarks (often ~5%), likely related to the avoidance of BTreeMap in the scheduler and
// some locking.
//
// The drawback is that it may interfere with the scheduler heuristics, such as the SYS_YIELD
// penalty. For example, if context A only has 10% of its timeslice remaining, and direct-switches
// to context B that happens to already be ready and in another hardware thread's run_queue, then
// context A would be scheduled for a shorter timeslice than necessary (although it would quickly
// re-push itself to the run_queue afterwards and likely be prioritized by EEVDF). On the other
// hand, direct switching doesn't modify scheduler state, and can only interfere with it either by
// locking or "being first" as described above.
//
// TODO: measure 2nd-order impacts such as e.g. cache usage, with perf counters
// TODO: Add kernel statistics measuring the percentage of UserScheme calls where direct switching
// was possible. The same should also be done for direct-switch-back.
const DEF_ALLOW_DIRECT_SWITCH: bool = true;

impl UserInner {
    pub fn new(root_id: SchemeId, scheme_id: SchemeId, context: Weak<ContextLock>) -> UserInner {
        UserInner {
            root_id,
            scheme_id,
            context,
            states: Mutex::new(States {
                sqes: VecDeque::with_capacity(32),
                states: Slab::with_capacity(32),
                is_waiting: false,
            }),
        }
    }

    fn call(
        &self,
        ctx: CallerCtx,
        fds: Vec<FileDescriptor>,
        opcode: Opcode,
        args: impl Args,
        caller_responsible: &mut PageSpan,
        token: &mut CleanLockToken,
        allow_direct_switch: bool,
    ) -> Result<Response> {
        self.call_inner(
            fds,
            Sqe {
                opcode: opcode as u8,
                sqe_flags: SqeFlags::empty(),
                tag: 0, // will be assigned
                caller: ctx.pid as u64,
                caller_ctx: uid_gid_hack_merge([ctx.uid, ctx.gid]),
                args: args.args(),
                ..Default::default()
            },
            caller_responsible,
            token,
            allow_direct_switch,
        )
    }

    fn send_sqe(&self, states: &mut States, sqe: Sqe, token: &mut LockToken<'_, L3>) -> Result<()> {
        states.sqes.push_back(sqe);
        if core::mem::replace(&mut states.is_waiting, false) {
            unblock_context(&self.context.upgrade().ok_or(Error::new(ESRCH))?, token);
        }
        Ok(())
    }

    fn call_inner(
        &self,
        fds: Vec<FileDescriptor>,
        mut sqe: Sqe,
        caller_responsible: &mut PageSpan,
        token: &mut CleanLockToken,
        allow_direct_switch: bool,
    ) -> Result<Response> {
        {
            let mut states_guard = self.states.lock(token.token());
            let (states, mut token) = states_guard.token_split();

            // Limit simultaneous requests to 2^32.
            sqe.tag = u32::try_from(states.states.vacant_key()).map_err(|_| Error::new(EAGAIN))?;

            let current_context = context::current();
            current_context
                .write(token.token())
                .block("UserInner::call");

            // guaranteed to be inserted at the index returned by vacant_key()
            states.states.insert(State::Waiting {
                context: Arc::downgrade(&current_context),
                fds,
                canceling: false,

                // This is the part that the scheme handler will deallocate when responding. It
                // starts as empty, so the caller can unmap it (optimal for TLB), but is populated
                // if the caller is interrupted by SIGKILL.
                callee_responsible: PageSpan::empty(),
            });
            self.send_sqe(&mut *states, sqe, &mut token.downgrade())?;
        }

        // TODO: faster way to wakeup schemes when it can be assumed that there will be at most
        // one listener
        event::trigger(self.root_id, self.scheme_id.get(), EVENT_READ, token);

        loop {
            if allow_direct_switch && let Some(handler_context) = self.context.upgrade() {
                // Direct switching can fail if e.g. the target context is blocked or currently
                // scheduled.
                context::switch::direct_switch_to(handler_context, token);
            } else {
                context::switch(token);
            }

            {
                let mut eintr_if_sigkill =
                    |callee_responsible: &mut PageSpan, token: &mut LockToken<L1>| {
                        // If SIGKILL was found without waiting for scheme, EINTR directly. In that
                        // case, data loss doesn't matter.
                        if context::current().read(token.token()).being_sigkilled {
                            // Callee must deallocate memory, rather than the caller. This is less optimal
                            // for TLB, but we don't really have any other choice. The scheme must be able
                            // to access the borrowed memory until it has responded to the request.
                            *callee_responsible =
                                mem::replace(caller_responsible, PageSpan::empty());

                            Err(Error::new(EINTR))
                        } else {
                            Ok(())
                        }
                    };

                let states = self.states.lock(token.token());
                let (mut states, mut token) = states.into_split();
                match states.states.get_mut(sqe.tag as usize) {
                    // invalid state
                    None => return Err(Error::new(EBADFD)),
                    Some(o) => match mem::replace(o, State::Placeholder) {
                        // signal wakeup while awaiting cancelation
                        State::Waiting {
                            canceling: true,
                            mut callee_responsible,
                            context,
                            fds,
                        } => {
                            let maybe_eintr =
                                eintr_if_sigkill(&mut callee_responsible, &mut token.token());
                            *o = State::Waiting {
                                canceling: true,
                                callee_responsible,
                                context,
                                fds,
                            };

                            maybe_eintr?;

                            context::current()
                                .write(token.token())
                                .block("UserInner::call (woken up after cancelation request)");

                            // We do not want to drop the lock before blocking
                            // as if we get preempted in between we might miss a
                            // wakeup.
                            drop(states);
                        }
                        // spurious wakeup
                        State::Waiting {
                            canceling: false,
                            fds,
                            context,
                            mut callee_responsible,
                        } => {
                            let maybe_eintr = eintr_if_sigkill(&mut callee_responsible, &mut token);
                            let current_context = context::current();

                            *o = State::Waiting {
                                // Currently we treat all spurious wakeups to have the same behavior
                                // as signals (i.e., we send a cancellation request). It is not something
                                // that should happen, but it certainly can happen, for example if a context
                                // is awoken through its thread handle without setting any sig bits, or if the
                                // caller clears its own sig bits. If it actually is a signal, then it is the
                                // intended behavior.
                                canceling: true,
                                fds,
                                context,
                                callee_responsible,
                            };

                            maybe_eintr?;

                            // We do not want to preempt between sending the
                            // cancellation and blocking again where we might
                            // miss a wakeup.
                            let mut preempt = PreemptGuardL1::new(&current_context, &mut token);
                            let token = preempt.token();

                            states.sqes.push_back(Sqe {
                                opcode: Opcode::Cancel as u8,
                                sqe_flags: SqeFlags::ONEWAY,
                                tag: sqe.tag,
                                ..Default::default()
                            });
                            if core::mem::replace(&mut states.is_waiting, false) {
                                unblock_context(
                                    &self.context.upgrade().ok_or(Error::new(ESRCH))?,
                                    &mut token.downgrade(),
                                );
                            }
                            event::trigger_locked(
                                self.root_id,
                                self.scheme_id.get(),
                                EVENT_READ,
                                token.token(),
                            );

                            // 1. If cancellation was requested and arrived
                            // before the scheme processed the request, an
                            // acknowledgement will be sent back after the
                            // cancellation is processed and we will be woken up
                            // again. State will be State::Responded then.
                            //
                            // 2. If cancellation was requested but the scheme
                            // already processed the request, we will receive
                            // the actual response next and woken up again.
                            // State will be State::Responded then.
                            context::current()
                                .write(token.token())
                                .block("UserInner::call (spurious wakeup)");
                            drop(states);
                        }

                        // invalid state
                        old_state @ (State::Placeholder | State::Fmap(_)) => {
                            *o = old_state;
                            return Err(Error::new(EBADFD));
                        }

                        State::Responded(response) => {
                            states.states.remove(sqe.tag as usize);
                            return Ok(response);
                        }
                    },
                }
            }
        }
    }

    /// Map a readable structure to the scheme's userspace and return the
    /// pointer
    #[must_use = "copying back to head/tail buffers can fail"]
    fn capture_user<const READ: bool, const WRITE: bool>(
        &self,
        buf: UserSlice<READ, WRITE>,
        token: &mut CleanLockToken,
    ) -> Result<CaptureGuard<READ, WRITE>> {
        UserInner::capture_inner(&self.context, buf, token)
    }
    fn copy_and_capture_tail(
        &self,
        buf: &[u8],
        token: &mut CleanLockToken,
    ) -> Result<CaptureGuard<false, false>> {
        let dst_addr_space = {
            Arc::clone(
                self.context
                    .upgrade()
                    .ok_or(Error::new(ENODEV))?
                    .read(token.token())
                    .addr_space()?,
            )
        };

        let mut tail = BorrowedHtBuf::tail_locked(token.downgrade())?;
        let tail_frame = tail.frame();
        if buf.len() > tail.buf().len() {
            return Err(Error::new(EINVAL));
        }
        tail.buf_mut()[..buf.len()].copy_from_slice(buf);

        let is_pinned = true;
        let dst_page = {
            let mut lock_token = token.token();

            dst_addr_space
                .acquire_write(lock_token.downgrade())
                .mmap_anywhere(
                    &dst_addr_space,
                    ONE,
                    PROT_READ,
                    |dst_page, flags, mapper, flusher| {
                        Grant::allocated_shared_one_page(
                            tail_frame, dst_page, flags, mapper, flusher, is_pinned,
                        )
                    },
                )?
        };

        let base = dst_page.start_address().data();
        let len = buf.len();

        Ok(CaptureGuard {
            base,
            len,
            destroyed: false,
            head: CopyInfo {
                src: Some(tail),
                dst: None,
            },
            tail: CopyInfo {
                src: None,
                dst: None,
            },
            span: {
                let (first_page, page_count, _offset) = page_range_containing(base, len);
                PageSpan::new(first_page, page_count)
            },
            addrsp: Some(dst_addr_space),
        })
    }

    // TODO: Use an address space Arc over a context Arc. While contexts which share address spaces
    // still can access borrowed scheme pages, it would both be cleaner and would handle the case
    // where the initial context is closed.
    /// Capture a buffer owned by userspace, mapping it contiguously onto scheme memory.
    // TODO: Hypothetical accept_head_leak, accept_tail_leak options might be useful for
    // libc-controlled buffer pools.
    fn capture_inner<const READ: bool, const WRITE: bool>(
        context_weak: &Weak<ContextLock>,
        user_buf: UserSlice<READ, WRITE>,
        token: &mut CleanLockToken,
    ) -> Result<CaptureGuard<READ, WRITE>> {
        let mut map_flags = MapFlags::empty();
        map_flags.set(MapFlags::PROT_READ, READ);
        map_flags.set(MapFlags::PROT_WRITE, WRITE);

        if user_buf.is_empty() {
            // NOTE: Rather than returning NULL, we return a dummy dangling address, which
            // happens to be non-canonical on x86. This relieves scheme handlers from having to
            // check the length before e.g. creating nonnull Rust references (when an empty length
            // still requires a nonnull but possibly dangling pointer, and this has in practice
            // made nulld erroneously confuse an empty Some("") with None (invalid UTF-8), due to
            // enum layout optimization, as the pointer was null and not dangling). A good choice
            // is thus to simply set the most-significant bit to be compatible with all alignments.
            return Ok(CaptureGuard {
                destroyed: false,
                base: DANGLING,
                len: 0,
                head: CopyInfo {
                    src: None,
                    dst: None,
                },
                tail: CopyInfo {
                    src: None,
                    dst: None,
                },
                span: PageSpan::empty(),
                addrsp: None,
            });
        }

        let cur_space_lock = AddrSpace::current()?;
        let dst_space_lock = {
            match context_weak.upgrade() {
                Some(ctx) => {
                    if context::is_current(&ctx) {
                        // Will bail below this code
                        Arc::clone(&cur_space_lock)
                    } else {
                        Arc::clone(ctx.read(token.token()).addr_space()?)
                    }
                }
                None => return Err(Error::new(ESRCH)),
            }
        };

        if Arc::ptr_eq(&dst_space_lock, &cur_space_lock) {
            // Same address space, no need to remap anything!
            return Ok(CaptureGuard {
                destroyed: false,
                base: user_buf.addr(),
                len: user_buf.len(),
                head: CopyInfo {
                    src: None,
                    dst: None,
                },
                tail: CopyInfo {
                    src: None,
                    dst: None,
                },
                span: PageSpan::empty(),
                addrsp: Some(dst_space_lock),
            });
        }

        let (src_page, page_count, offset) = page_range_containing(user_buf.addr(), user_buf.len());

        let align_offset = if offset == 0 { 0 } else { PAGE_SIZE - offset };
        let (head_part_of_buf, middle_tail_part_of_buf) = user_buf
            .split_at(core::cmp::min(align_offset, user_buf.len()))
            .expect("split must succeed");

        let middle_page_count = middle_tail_part_of_buf.len() / PAGE_SIZE;
        let tail_size = middle_tail_part_of_buf.len() % PAGE_SIZE;

        let (_middle_part_of_buf, tail_part_of_buf) = middle_tail_part_of_buf
            .split_at(middle_page_count * PAGE_SIZE)
            .expect("split must succeed");

        let head_len = core::cmp::min(PAGE_SIZE - offset, user_buf.len());

        let head_buf_opt = if !head_part_of_buf.is_empty() {
            // FIXME: Signal context can probably recursively use head/tail.
            let mut array = BorrowedHtBuf::head_locked(token.downgrade())?;
            if READ {
                array.buf_mut()[..offset].fill(0_u8);
                array.buf_mut()[offset + head_len..].fill(0_u8);
                let slice = &mut array.buf_mut()[offset..][..head_len];

                head_part_of_buf
                    .reinterpret_unchecked::<true, false>()
                    .copy_to_slice(slice)?;
            } else {
                array.buf_mut().fill(0_u8);
            }
            Some(array)
        } else {
            None
        };

        let tail_buf_opt = if !tail_part_of_buf.is_empty() {
            // FIXME: Signal context can probably recursively use head/tail.
            let mut array = BorrowedHtBuf::tail_locked(token.downgrade())?;

            if READ {
                let (to_copy, to_zero) = array.buf_mut().split_at_mut(tail_size);
                to_zero.fill(0_u8);

                // FIXME: remove reinterpret_unchecked
                tail_part_of_buf
                    .reinterpret_unchecked::<true, false>()
                    .copy_to_slice(to_copy)?;
            } else {
                array.buf_mut().fill(0_u8);
            }
            Some(array)
        } else {
            None
        };

        let (mut dst_space_guard, mut cur_space_guard_opt) = if middle_page_count > 0 {
            let (dst, cur) = dst_space_lock.acquire_two_write(&cur_space_lock, token.downgrade());
            (dst, Some(cur))
        } else {
            (dst_space_lock.acquire_write(token.downgrade()), None)
        };
        let dst_space = dst_space_guard.deref_mut();

        let free_span = dst_space
            .grants
            .find_free(dst_space.mmap_min, page_count)
            .ok_or(Error::new(ENOMEM))?;

        let head = if let Some(array) = head_buf_opt {
            let frame = array.frame();
            dst_space.mmap(
                &dst_space_lock,
                Some(free_span.base),
                ONE,
                map_flags | MAP_FIXED_NOREPLACE,
                None,
                move |dst_page, page_flags, mapper, flusher| {
                    let is_pinned = true;
                    Grant::allocated_shared_one_page(
                        frame, dst_page, page_flags, mapper, flusher, is_pinned,
                    )
                },
            )?;

            CopyInfo {
                src: Some(array),
                dst: WRITE.then_some(head_part_of_buf.reinterpret_unchecked()),
            }
        } else {
            CopyInfo {
                src: None,
                dst: None,
            }
        };
        let (first_middle_dst_page, first_middle_src_page) = if !head_part_of_buf.is_empty() {
            (free_span.base.next(), src_page.next())
        } else {
            (free_span.base, src_page)
        };

        if let Some(middle_page_count) = NonZeroUsize::new(middle_page_count) {
            dst_space.mmap(
                &dst_space_lock,
                Some(first_middle_dst_page),
                middle_page_count,
                map_flags | MAP_FIXED_NOREPLACE,
                None,
                |dst_page, _, mapper, flusher| {
                    let eager = true;

                    // It doesn't make sense to allow a context, that has borrowed non-RAM physical
                    // memory, to DIRECTLY do scheme calls onto that memory.
                    //
                    // (TODO: Maybe there are some niche use cases for that, possibly PCI transfer
                    // BARs, but it doesn't make sense yet.)
                    let allow_phys = false;

                    // Deny any attempts by the scheme, to unmap these temporary pages. The only way to
                    // unmap them is to respond to the scheme socket.
                    let is_pinned_userscheme_borrow = true;

                    Grant::borrow(
                        Arc::clone(&cur_space_lock),
                        cur_space_guard_opt.as_deref_mut().unwrap(),
                        first_middle_src_page,
                        dst_page,
                        middle_page_count.get(),
                        map_flags,
                        mapper,
                        flusher,
                        eager,
                        allow_phys,
                        is_pinned_userscheme_borrow,
                    )
                },
            )?;
        }

        let tail = if let Some(array) = tail_buf_opt {
            let tail_dst_page = first_middle_dst_page.next_by(middle_page_count);
            let frame = array.frame();

            dst_space.mmap(
                &dst_space_lock,
                Some(tail_dst_page),
                ONE,
                map_flags | MAP_FIXED_NOREPLACE,
                None,
                move |dst_page, page_flags, mapper, flusher| {
                    let is_pinned = true;
                    Grant::allocated_shared_one_page(
                        frame, dst_page, page_flags, mapper, flusher, is_pinned,
                    )
                },
            )?;

            CopyInfo {
                src: Some(array),
                dst: WRITE.then_some(tail_part_of_buf.reinterpret_unchecked()),
            }
        } else {
            CopyInfo {
                src: None,
                dst: None,
            }
        };

        drop(cur_space_guard_opt);
        drop(dst_space_guard);

        let base = free_span.base.start_address().data() + offset;
        Ok(CaptureGuard {
            destroyed: false,
            base,
            len: user_buf.len(),
            head,
            tail,
            span: {
                let (first_page, page_count, _offset) = page_range_containing(base, user_buf.len());
                PageSpan::new(first_page, page_count)
            },
            addrsp: Some(dst_space_lock),
        })
    }

    pub fn read(&self, buf: UserSliceWo, flags: u32, token: &mut CleanLockToken) -> Result<usize> {
        // If O_NONBLOCK is used, do not block
        let nonblock = flags & O_NONBLOCK as u32 != 0;

        loop {
            {
                let mut states = self.states.lock(token.token());
                let (states, mut inner_token) = states.token_split();

                if !states.sqes.is_empty() {
                    let (s1, s2) = states.sqes.as_slices();
                    // TODO: transmute
                    let s1_bytes = unsafe {
                        core::slice::from_raw_parts(
                            s1.as_ptr().cast::<u8>(),
                            s1.len() * size_of::<Sqe>(),
                        )
                    };
                    let s2_bytes = unsafe {
                        core::slice::from_raw_parts(
                            s2.as_ptr().cast::<u8>(),
                            s2.len() * size_of::<Sqe>(),
                        )
                    };

                    let mut copied = 0_usize;
                    copied += buf.copy_common_bytes_from_slice(s1_bytes)?;

                    if let Some(rest) = buf.advance(copied) {
                        copied += rest.copy_common_bytes_from_slice(s2_bytes)?;
                    }
                    states.sqes.drain(..copied / size_of::<Sqe>());

                    return Ok(copied);
                }

                if nonblock {
                    return Err(Error::new(EAGAIN));
                }
                let context_lock = context::current();
                let mut context = context_lock.write(inner_token.token());

                // TODO: not obvious whether signal interruption should be handled here, since it
                // does add some overhead and may not be that useful for schemes in practice?
                if let Some((tctl, pctl, _)) = context.sigcontrol()
                    && tctl.currently_pending_unblocked(pctl) != 0
                {
                    return Err(Error::new(EINTR));
                }

                states.is_waiting = true;

                context.block("UserInner::read");
            }

            context::switch(token);
        }
    }

    pub fn write(&self, buf: UserSliceRo, token: &mut CleanLockToken) -> Result<usize> {
        let mut bytes_read = 0;
        for chunk in buf.in_exact_chunks(size_of::<Cqe>()) {
            let cqe = &unsafe { chunk.read_exact::<Cqe>()? };
            match ParsedCqe::parse_cqe(cqe).and_then(|p| self.handle_parsed(&p, token)) {
                Ok(()) => bytes_read += size_of::<Cqe>(),
                Err(_) if bytes_read > 0 => break,
                Err(error) => return Err(error),
            }
        }
        Ok(bytes_read)
    }
    pub fn request_fmap(
        &self,
        id: usize,
        _offset: u64,
        required_page_count: usize,
        flags: MapFlags,
        token: &mut CleanLockToken,
    ) -> Result<()> {
        info!("REQUEST FMAP");

        {
            let uid_gid = current_uid_gid(token);
            let mut states = self.states.lock(token.token());
            let (states, mut token) = states.token_split();

            let tag = states
                .states
                .insert(State::Fmap(Arc::downgrade(&context::current())));

            self.send_sqe(
                states,
                Sqe {
                    opcode: Opcode::RequestMmap as u8,
                    sqe_flags: SqeFlags::empty(),
                    tag: tag as u32,
                    args: [id as u64, flags.bits() as u64, required_page_count as u64].args(),
                    caller: { context::current().read(token.token()).pid as u64 },
                    caller_ctx: uid_gid_hack_merge(uid_gid),
                    ..Default::default()
                },
                &mut token.downgrade(),
            )?;
        }

        event::trigger(self.root_id, self.scheme_id.get(), EVENT_READ, token);

        Ok(())
    }
    fn handle_parsed(&self, cqe: &ParsedCqe, token: &mut CleanLockToken) -> Result<()> {
        match *cqe {
            ParsedCqe::RegularResponse {
                tag,
                res,
                extra0,
                meta,
            } => {
                let response = Response::Regular(res, extra0, false, meta);
                self.respond(tag, response, token)?;
            }

            ParsedCqe::RespondAndNotifyOnDetach {
                tag,
                res,
                extra0,
                meta,
            } => {
                self.respond(tag, Response::Regular(res, extra0, true, meta), token)?;
            }

            ParsedCqe::ResponseWithFd { tag, fd, meta } => {
                let file = {
                    let current_lock = context::current();
                    let mut current = current_lock.read(token.token());
                    let (context, mut token) = current.token_split();
                    context
                        .remove_file(FileHandle::from(fd), &mut token)
                        .ok_or(Error::new(EINVAL))?
                };

                self.respond(
                    tag,
                    Response::Fd(file.description, file.cap_rights, meta),
                    token,
                )?;
            }

            ParsedCqe::ResponseWithMultipleFds { tag, num_fds: _ } => {
                self.respond(tag, Response::MultipleFds(None), token)?;
            }

            ParsedCqe::ObtainFd {
                tag,
                flags: _,
                dst_fd_or_ptr,
            } => {
                let fd = {
                    match self
                        .states
                        .lock(token.token())
                        .states
                        .get_mut(tag as usize)
                        .ok_or(Error::new(EINVAL))?
                    {
                        &mut State::Waiting { ref mut fds, .. } => {
                            if fds.is_empty() {
                                return Err(Error::new(ENOENT));
                            }
                            fds.remove(0)
                        }
                        _ => return Err(Error::new(ENOENT)),
                    }
                };

                // FIXME: Description can leak if there is no additional file table space.
                let current_lock = context::current();
                let mut current = current_lock.read(token.token());
                let (context, mut token) = current.token_split();
                context.insert_file(FileHandle::from(dst_fd_or_ptr), fd, &mut token);
            }
            ParsedCqe::ProvideMmap {
                tag,
                offset,
                base_addr,
                page_count,
            } => {
                info!(
                    "PROVIDE_MAP {:x} {:x} {:?} {:x}",
                    tag, offset, base_addr, page_count
                );

                if offset % PAGE_SIZE as u64 != 0 {
                    return Err(Error::new(EINVAL));
                }

                if base_addr.data() % PAGE_SIZE != 0 {
                    return Err(Error::new(EINVAL));
                }

                if page_count != 1 {
                    return Err(Error::new(EINVAL));
                }

                let context = {
                    let mut states = self.states.lock(token.token());
                    match states.states.get_mut(tag as usize) {
                        Some(o) => match mem::replace(o, State::Placeholder) {
                            // invalid state
                            State::Placeholder => {
                                return Err(Error::new(EBADFD));
                            }
                            // invalid kernel to scheme call
                            old_state @ (State::Waiting { .. } | State::Responded(_)) => {
                                *o = old_state;
                                return Err(Error::new(EINVAL));
                            }
                            State::Fmap(context) => {
                                states.states.remove(tag as usize);
                                context
                            }
                        },
                        None => return Err(Error::new(EINVAL)),
                    }
                };

                let context_lock = context.upgrade().ok_or(Error::new(ESRCH))?;

                let mut lock_token = token.token();
                let mut wake = (false, None);
                let (frame, _) = AddrSpace::current()?
                    .acquire_read(lock_token.downgrade())
                    .table
                    .utable
                    .translate(base_addr)
                    .ok_or(Error::new(EFAULT))?;

                {
                    let mut context = context_lock.write(token.token());
                    if let Status::HardBlocked {
                        reason: HardBlockedReason::AwaitingMmap { .. },
                    } = context.status
                    {
                        context.status = Status::Runnable;
                        wake = (true, context.cpu_id);
                    }
                    context.fmap_ret = Some(Frame::containing(frame));
                }
                if wake.0 {
                    wakeup_context(&context_lock, wake.1, &mut token.downgrade());
                }
            }
            ParsedCqe::TriggerFevent { number, flags } => {
                event::trigger(self.scheme_id, number, flags, token)
            }
        }
        Ok(())
    }
    fn respond(&self, tag: u32, mut response: Response, token: &mut CleanLockToken) -> Result<()> {
        let to_close: Vec<FileDescription>;

        {
            let mut states_lock = self.states.lock(token.token());
            let (states, mut lock_token) = states_lock.token_split();
            match states.states.get_mut(tag as usize) {
                Some(o) => match mem::replace(o, State::Placeholder) {
                    // invalid state
                    State::Placeholder => return Err(Error::new(EBADFD)),
                    // invalid scheme to kernel call
                    old_state @ (State::Responded(_) | State::Fmap(_)) => {
                        *o = old_state;
                        return Err(Error::new(EINVAL));
                    }

                    State::Waiting {
                        context,
                        fds,
                        canceling,
                        callee_responsible,
                    } => {
                        // Convert ECANCELED to EINTR if a request was being canceled (currently always
                        // due to signals).
                        if let Response::Regular(ref mut res, _, _, _) = response
                            && canceling
                            && *res == Err(Error::new(ECANCELED))
                        {
                            *res = Err(Error::new(EINTR));
                        }

                        // TODO: Require ECANCELED?
                        if let Response::Regular(ref mut res, _, _, _) = response
                            && !canceling
                            && *res == Err(Error::new(EINTR))
                        {
                            // EINTR is valid after cancelation has been requested, but not otherwise.
                            // This is because the userspace signal trampoline will be invoked after a
                            // syscall returns EINTR.
                            *res = Err(Error::new(EIO));
                        }

                        if let Response::MultipleFds(ref mut response_fds) = response {
                            *response_fds = Some(fds);
                            to_close = Vec::new();
                        } else {
                            to_close = fds
                                .into_iter()
                                .filter_map(|f| Arc::try_unwrap(f.description).ok())
                                .map(RwLock::into_inner)
                                .collect();
                        }

                        match context.upgrade() {
                            Some(context) => {
                                *o = State::Responded(response);
                                unblock_context(&context, &mut lock_token.token().downgrade());
                            }
                            _ => {
                                states.states.remove(tag as usize);
                            }
                        }

                        drop(states_lock);

                        if !callee_responsible.is_empty() {
                            let unpin = true;
                            let res =
                                AddrSpace::current()?.munmap(callee_responsible, unpin, token)?;
                            handle_notify_files(res, token);
                        }
                    }
                },
                // invalid state
                None => return Err(Error::new(EBADFD)),
            }
        }

        for fd in to_close {
            let _ = fd.try_close(token);
        }
        Ok(())
    }

    pub fn fevent(&self, flags: EventFlags, token: &mut CleanLockToken) -> Result<EventFlags> {
        // TODO: Should the root scheme also suppress events if `flags` does not contain
        // `EVENT_READ`?
        Ok(if self.states.lock(token.token()).sqes.is_empty() {
            EventFlags::empty()
        } else {
            EventFlags::EVENT_READ.intersection(flags)
        })
    }

    fn fmap_inner(
        &self,
        dst_addr_space: Arc<AddrSpaceWrapper>,
        file: usize,
        map: &Map,
        token: &mut CleanLockToken,
    ) -> Result<usize> {
        let unaligned_size = map.size;

        if unaligned_size == 0 {
            return Err(Error::new(EINVAL));
        }

        let page_count = unaligned_size.div_ceil(PAGE_SIZE);

        if !map.address.is_multiple_of(PAGE_SIZE) {
            return Err(Error::new(EINVAL));
        };

        let fixed = map.flags.contains(MapFlags::MAP_FIXED)
            || map.flags.contains(MapFlags::MAP_FIXED_NOREPLACE);
        let dst_base = (map.address != 0 || fixed)
            .then_some(Page::containing_address(VirtualAddress::new(map.address)));

        if !map.offset.is_multiple_of(PAGE_SIZE) {
            return Err(Error::new(EINVAL));
        }

        let src_address_space = {
            Arc::clone(
                self.context
                    .upgrade()
                    .ok_or(Error::new(ENODEV))?
                    .read(token.token())
                    .addr_space()?,
            )
        };
        if Arc::ptr_eq(&src_address_space, &dst_addr_space) {
            return Err(Error::new(EBUSY));
        }

        let (ctx, desc) = {
            let current_lock = context::current();
            let mut current = current_lock.read(token.token());
            let (context, mut token) = current.token_split();
            let mut files = context.files.read(token.token());
            let (files, mut token) = files.token_split();
            let desc = files.find_by_scheme(self.scheme_id, file, &mut token)?;
            (context.caller_ctx(), desc.description)
        };

        let response = self.call(
            ctx,
            Vec::new(),
            Opcode::MmapPrep,
            [
                file as u64,
                unaligned_size as u64,
                map.flags.bits() as u64,
                map.offset as u64,
            ],
            &mut PageSpan::empty(),
            token,
            DEF_ALLOW_DIRECT_SWITCH,
        )?;

        // TODO: I've previously tested that this works, but because the scheme trait all of
        // Redox's schemes currently rely on doesn't allow one-way messages, there's no current
        // code using it.

        //let mapping_is_lazy = map.flags.contains(MapFlags::MAP_LAZY);
        let mapping_is_lazy = false;

        let base_page_opt = (!mapping_is_lazy).then_some(response.into_regular()?);

        let file_ref = GrantFileRef {
            description: desc,
            base_offset: map.offset,
        };

        let (mut dst_guard, src) = match base_page_opt {
            Some(base_addr) => {
                if base_addr % PAGE_SIZE != 0 {
                    return Err(Error::new(EINVAL));
                }
                let src_base = Page::containing_address(VirtualAddress::new(base_addr));

                src_address_space.prefault_read(PageSpan::new(src_base, page_count), token)?;

                let (dst_guard, src_guard) =
                    dst_addr_space.acquire_two_write(&src_address_space, token.downgrade());
                let src = BorrowedFmapSource {
                    src_base,
                    addr_space_lock: &src_address_space,
                    addr_space_guard: src_guard,
                    mode: if map.flags.contains(MapFlags::MAP_SHARED) {
                        MmapMode::Shared
                    } else {
                        MmapMode::Cow
                    },
                };
                (dst_guard, Some(src))
            }
            None => (dst_addr_space.acquire_write(token.downgrade()), None),
        };

        let page_count_nz = NonZeroUsize::new(page_count).expect("already validated map.size != 0");
        let mut notify_files = UnmapVec::new();
        let dst_base = dst_guard.mmap(
            &dst_addr_space,
            dst_base,
            page_count_nz,
            map.flags,
            Some(&mut notify_files),
            |dst_base, flags, mapper, flusher| {
                Grant::borrow_fmap(
                    PageSpan::new(dst_base, page_count),
                    flags,
                    file_ref,
                    src,
                    &dst_addr_space,
                    mapper,
                    flusher,
                )
            },
        )?;
        drop(dst_guard);

        handle_notify_files(notify_files, token);

        Ok(dst_base.start_address().data())
    }

    pub fn call_fdwrite(
        &self,
        fds: Vec<FileDescriptor>,
        flags: CallFlags,
        metadata: &[u64],
        token: &mut CleanLockToken,
    ) -> Result<usize> {
        if metadata.is_empty() {
            return Err(Error::new(EINVAL));
        }
        let Some(verb) = SchemeSocketCall::try_from_raw(metadata[0] as usize) else {
            return Err(Error::new(EINVAL));
        };

        match verb {
            SchemeSocketCall::MoveFd => {
                if metadata.len() != 2 {
                    return Err(Error::new(EINVAL));
                }
                let mut movefd_flags = FmoveFdFlags::empty();
                if flags.contains(CallFlags::FD_EXCLUSIVE) {
                    movefd_flags |= FmoveFdFlags::EXCLUSIVE;
                }
                if flags.contains(CallFlags::FD_CLONE) {
                    movefd_flags |= FmoveFdFlags::CLONE;
                }
                self.handle_movefd(fds, metadata[1] as usize, movefd_flags, token)
            }
            _ => Err(Error::new(EINVAL)),
        }
    }

    fn handle_movefd(
        &self,
        target_fds: Vec<FileDescriptor>,
        request_id: usize,
        _flags: FmoveFdFlags,
        token: &mut CleanLockToken,
    ) -> Result<usize> {
        let num_fds = target_fds.len();
        match self
            .states
            .lock(token.token())
            .states
            .get_mut(request_id)
            .ok_or(Error::new(EINVAL))?
        {
            &mut State::Waiting { ref mut fds, .. } => *fds = target_fds,
            _ => return Err(Error::new(ENOENT)),
        };

        Ok(num_fds)
    }

    pub fn call_fdread(
        &self,
        payload: UserSliceRw,
        flags: CallFlags,
        metadata: &[u64],
        token: &mut CleanLockToken,
    ) -> Result<usize> {
        if metadata.is_empty() {
            return Err(Error::new(EINVAL));
        }
        debug!(
            "call_fdread: payload: {} metadata: {}",
            payload.len(),
            metadata.len()
        );

        let Some(verb) = SchemeSocketCall::try_from_raw(metadata[0] as usize) else {
            return Err(Error::new(EINVAL));
        };

        match verb {
            SchemeSocketCall::ObtainFd => {
                if metadata.len() != 2 {
                    return Err(Error::new(EINVAL));
                }
                let mut obtainfd_flags = FobtainFdFlags::empty();
                if flags.contains(CallFlags::FD_UPPER) {
                    obtainfd_flags |= FobtainFdFlags::UPPER_TBL;
                }
                if flags.contains(CallFlags::FD_EXCLUSIVE) {
                    obtainfd_flags |= FobtainFdFlags::EXCLUSIVE;
                }
                self.handle_obtainfd(payload, metadata[1] as usize, obtainfd_flags, token)
            }
            _ => Err(Error::new(EINVAL)),
        }
    }

    fn handle_obtainfd(
        &self,
        payload: UserSliceRw,
        request_id: usize,
        _flags: FobtainFdFlags,
        token: &mut CleanLockToken,
    ) -> Result<usize> {
        let descriptions = match self
            .states
            .lock(token.token())
            .states
            .get_mut(request_id)
            .ok_or(Error::new(EINVAL))?
        {
            &mut State::Waiting { ref mut fds, .. } => mem::take(fds),
            _ => return Err(Error::new(ENOENT)),
        };

        let mut token = token.downgrade();
        let num_fds = bulk_insert_fds(descriptions, payload, &mut token.token())?;

        Ok(num_fds)
    }

    pub fn into_drop(self, token: &mut CleanLockToken) {
        // TODO?
    }
}
pub struct CaptureGuard<const READ: bool, const WRITE: bool> {
    destroyed: bool,
    base: usize,
    len: usize,
    span: PageSpan,

    head: CopyInfo<READ, WRITE>,
    tail: CopyInfo<READ, WRITE>,
    addrsp: Option<Arc<AddrSpaceWrapper>>,
}
impl<const READ: bool, const WRITE: bool> CaptureGuard<READ, WRITE> {
    fn base(&self) -> usize {
        self.base
    }
    fn len(&self) -> usize {
        self.len
    }
    fn span(&mut self) -> &mut PageSpan {
        &mut self.span
    }
}
struct CopyInfo<const READ: bool, const WRITE: bool> {
    src: Option<BorrowedHtBuf>,

    // TODO
    dst: Option<UserSlice<true, true>>,
}
impl<const READ: bool, const WRITE: bool> CaptureGuard<READ, WRITE> {
    fn release_inner_drop(&mut self, token: &mut CleanLockToken) -> Result<()> {
        let mut res = Ok(());
        let unpin = true;
        if let Some(addrsp) = self.addrsp.take() {
            if !self.span.is_empty() {
                res = addrsp.munmap(self.span, unpin, token).map(|res| {
                    handle_notify_files(res, token);
                });
            }
            if let Some(addrsp) = Arc::into_inner(addrsp) {
                addrsp.into_drop(token);
            }
        }
        if let Some(src) = self.head.src.take() {
            src.into_drop(token);
        }
        if let Some(src) = self.tail.src.take() {
            src.into_drop(token);
        }
        res
    }
    fn release_inner(&mut self, token: &mut CleanLockToken) -> Result<()> {
        if self.destroyed {
            return self.release_inner_drop(token);
        }
        self.destroyed = true;

        if self.base == DANGLING {
            return self.release_inner_drop(token);
        }

        // TODO: Encode src and dst better using const generics.
        if let CopyInfo {
            src: Some(ref src),
            dst: Some(ref mut dst),
        } = self.head
        {
            dst.copy_from_slice(&src.buf()[self.base % PAGE_SIZE..][..dst.len()])?;
        }
        if let CopyInfo {
            src: Some(ref src),
            dst: Some(ref mut dst),
        } = self.tail
        {
            dst.copy_from_slice(&src.buf()[..dst.len()])?;
        }
        self.release_inner_drop(token)
    }
    pub fn release(mut self, token: &mut CleanLockToken) -> Result<()> {
        self.release_inner(token)?;

        // Safe to ignore as we're already dropped all that need drop
        let _ = ManuallyDrop::new(self);
        Ok(())
    }
}
impl<const READ: bool, const WRITE: bool> Drop for CaptureGuard<READ, WRITE> {
    fn drop(&mut self) {
        let mut token = unsafe { CleanLockToken::new() };
        let _ = self.release_inner(&mut token);
        #[cfg(feature = "drop_panic")]
        {
            panic!("CaptureGuard dropped");
        }
    }
}
/// base..base+size => page..page+page_count*PAGE_SIZE, offset
fn page_range_containing(base: usize, size: usize) -> (Page, usize, usize) {
    let first_page = Page::containing_address(VirtualAddress::new(base));
    let offset = base - first_page.start_address().data();

    (first_page, (size + offset).div_ceil(PAGE_SIZE), offset)
}

/// `UserInner` has to be wrapped
#[derive(Clone)]
pub struct UserScheme {
    pub(crate) inner: Arc<UserInner>,
}

impl UserScheme {
    pub fn new(inner: Arc<UserInner>) -> UserScheme {
        UserScheme { inner }
    }

    fn call_generic<const READ: bool, const WRITE: bool>(
        &self,
        opcode: Opcode,
        fds: &[FdArg],
        slice: UserSlice<READ, WRITE>,
        metadata: &[u64],
        mut on_response: impl FnMut(bool, &mut CleanLockToken),
        allow_direct_switch: bool,
        token: &mut CleanLockToken,
    ) -> Result<usize> {
        let mut address = self.inner.capture_user(slice, token)?;
        let ctx = { context::current().read(token.token()).caller_ctx() };

        let mut sqe_flags = SqeFlags::empty();
        let mut args = {
            let fd0 = fds[0];
            let mut args = [fd0.fd as u64, address.base() as u64, address.len() as u64].args();
            args[6] = fd0.cap_ctx.rights.bits();
            args
        };

        if fds.len() == 2 {
            let fd1 = fds[1];
            sqe_flags |= SqeFlags::MULTIPLE_IDS;
            args[7] = fd1.fd as u64;
            args[8] = fd1.cap_ctx.rights.bits();
        } else if fds.len() > 2 || fds.is_empty() {
            return Err(Error::new(EINVAL));
        }

        let mut sqe = Sqe {
            opcode: opcode as u8,
            sqe_flags,
            tag: 0, // will be assigned
            caller: ctx.pid as u64,
            caller_ctx: uid_gid_hack_merge([ctx.uid, ctx.gid]),
            args,
            ..Default::default()
        };

        let dst = &mut sqe.args[3..];
        let len = dst.len().min(metadata.len());
        dst[..len].copy_from_slice(&metadata[..len]);

        match self
            .inner
            .call_inner(Vec::new(), sqe, address.span(), token, allow_direct_switch)
        {
            Ok(Response::Regular(res, _, notify_on_detach, _)) => {
                address.release(token)?;
                on_response(notify_on_detach, token);
                res
            }
            Ok(_) => {
                let _ = address.release(token);
                Err(Error::new(EIO))
            }
            Err(e) => {
                let _ = address.release(token);
                Err(e)
            }
        }
    }
}

impl KernelScheme for UserScheme {
    fn kopenat(
        &self,
        file: FdArg,
        path: super::StrOrBytes,
        flags: usize,
        fcntl_flags: u32,
        ctx: CallerCtx,
        token: &mut CleanLockToken,
    ) -> Result<OpenResult> {
        let mut address = self.inner.copy_and_capture_tail(path.as_bytes(), token)?;
        let result = self.inner.call(
            ctx,
            Vec::new(),
            Opcode::OpenAt,
            [
                file.fd,
                address.base(),
                address.len(),
                flags,
                fcntl_flags as _,
                file.cap_ctx.rights.bits() as usize,
                file.cap_ctx.max_upward_depth.unwrap_or(usize::MAX),
            ],
            address.span(),
            token,
            DEF_ALLOW_DIRECT_SWITCH,
        );

        address.release(token)?;

        match result? {
            Response::Regular(res, fl, _, meta) => Ok({
                let fd = res?;
                let cap_rights = CapRights::from_bits_retain(meta[0]);
                let fd_type = FdType(meta[1] as u32);
                OpenResult::SchemeLocal(
                    fd,
                    InternalFlags::from_extra0(fl).ok_or(Error::new(EINVAL))?,
                    cap_rights,
                    fd_type,
                )
            }),
            Response::Fd(desc, orig_rights, meta) => {
                let requested_rights = CapRights::from_bits_retain(meta[0]);

                let requested_fd_type =
                    FdType(u32::try_from(meta[1]).map_err(|_| Error::new(EINVAL))?);

                let actual_fd_type = *desc.read(token.token()).fd_type();

                let cap_rights = if requested_fd_type == actual_fd_type {
                    orig_rights & requested_rights
                } else if requested_fd_type == FdType::ANY {
                    orig_rights & (requested_rights.kernel_bits() | CapRights::SCHEME_MASK)
                } else {
                    return Err(Error::new(EINVAL));
                };

                Ok(OpenResult::External(FileDescriptor {
                    description: desc,
                    cap_rights,
                    max_upward_depth: file.cap_ctx.max_upward_depth,
                }))
            }
            Response::MultipleFds(_) => Err(Error::new(EIO)),
        }
    }

    fn fsize(&self, file: usize, token: &mut CleanLockToken) -> Result<u64> {
        let ctx = { context::current().read(token.token()).caller_ctx() };
        self.inner
            .call(
                ctx,
                Vec::new(),
                Opcode::Fsize,
                [file],
                &mut PageSpan::empty(),
                token,
                DEF_ALLOW_DIRECT_SWITCH,
            )?
            .into_regular()
            .map(|o| o as u64)
    }

    fn fchown(&self, file: usize, uid: u32, gid: u32, token: &mut CleanLockToken) -> Result<()> {
        {
            let ctx = context::current();
            let cx = &ctx.read(token.token());
            if cx.euid != 0 && (uid != cx.euid || gid != cx.egid) {
                return Err(Error::new(EPERM));
            }
        }

        let ctx = { context::current().read(token.token()).caller_ctx() };
        self.inner
            .call(
                ctx,
                Vec::new(),
                Opcode::Fchown,
                [file, uid as usize, gid as usize],
                &mut PageSpan::empty(),
                token,
                DEF_ALLOW_DIRECT_SWITCH,
            )?
            .into_regular()?;
        Ok(())
    }

    fn fcntl(
        &self,
        file: usize,
        cmd: usize,
        arg: usize,
        token: &mut CleanLockToken,
    ) -> Result<usize> {
        let ctx = { context::current().read(token.token()).caller_ctx() };
        self.inner
            .call(
                ctx,
                Vec::new(),
                Opcode::Fcntl,
                [file, cmd, arg],
                &mut PageSpan::empty(),
                token,
                DEF_ALLOW_DIRECT_SWITCH,
            )?
            .into_regular()
    }

    fn fevent(
        &self,
        file: usize,
        flags: EventFlags,
        token: &mut CleanLockToken,
    ) -> Result<EventFlags> {
        let ctx = { context::current().read(token.token()).caller_ctx() };
        self.inner
            .call(
                ctx,
                Vec::new(),
                Opcode::Fevent,
                [file, flags.bits()],
                &mut PageSpan::empty(),
                token,
                DEF_ALLOW_DIRECT_SWITCH,
            )?
            .into_regular()
            .map(EventFlags::from_bits_truncate)
    }

    fn fsync(&self, file: usize, token: &mut CleanLockToken) -> Result<()> {
        let ctx = { context::current().read(token.token()).caller_ctx() };
        self.inner
            .call(
                ctx,
                Vec::new(),
                Opcode::Fsync,
                [file],
                &mut PageSpan::empty(),
                token,
                DEF_ALLOW_DIRECT_SWITCH,
            )?
            .into_regular()?;
        Ok(())
    }

    fn close(&self, id: usize, token: &mut CleanLockToken) -> Result<()> {
        {
            let mut states = self.inner.states.lock(token.token());
            let (states, mut token) = states.token_split();
            self.inner.send_sqe(
                states,
                Sqe {
                    opcode: Opcode::CloseMsg as u8,
                    sqe_flags: SqeFlags::empty(),
                    args: [id as u64].args(),
                    caller: 0,     // TODO?
                    caller_ctx: 0, // TODO?
                    ..Default::default()
                },
                &mut token.downgrade(),
            )?;
        }

        event::trigger(
            self.inner.root_id,
            self.inner.scheme_id.get(),
            EVENT_READ | EVENT_HUP,
            token,
        );

        Ok(())
    }

    fn detach(&self, id: usize, token: &mut CleanLockToken) -> Result<()> {
        let ctx = { context::current().read(token.token()).caller_ctx() };
        {
            let mut states = self.inner.states.lock(token.token());
            let (states, mut token) = states.token_split();

            self.inner.send_sqe(
                states,
                Sqe {
                    opcode: Opcode::Detach as u8,
                    sqe_flags: SqeFlags::empty(),
                    args: [id as u64].args(),
                    caller: ctx.pid as u64,
                    caller_ctx: uid_gid_hack_merge([ctx.uid, ctx.gid]),
                    ..Default::default()
                },
                &mut token.downgrade(),
            )?;
        }

        event::trigger(
            self.inner.root_id,
            self.inner.scheme_id.get(),
            EVENT_READ,
            token,
        );
        Ok(())
    }

    fn kdup(
        &self,
        file: usize,
        buf: UserSliceRo,
        ctx: CallerCtx,
        token: &mut CleanLockToken,
    ) -> Result<OpenResult> {
        let inner = self.inner.clone();
        let mut address = inner.capture_user(buf, token)?;
        let result = inner.call(
            ctx,
            Vec::new(),
            Opcode::Dup,
            [file, address.base(), address.len()],
            address.span(),
            token,
            DEF_ALLOW_DIRECT_SWITCH,
        );

        address.release(token)?;

        match result? {
            Response::Regular(res, fl, _, meta) => Ok({
                let fd = res?;
                let cap_rights = CapRights::from_bits_retain(meta[0]);
                let fd_type = FdType(meta[1] as u32);
                OpenResult::SchemeLocal(
                    fd,
                    InternalFlags::from_extra0(fl).ok_or(Error::new(EINVAL))?,
                    cap_rights,
                    fd_type,
                )
            }),
            Response::Fd(desc, orig_rights, meta) => {
                let cap_rights = CapRights::from_bits_retain(meta[0]);
                let generic_mask = cap_rights & !CapRights::SCHEME_MASK;
                let target_scheme_bits = orig_rights & CapRights::SCHEME_MASK;
                let new_rights =
                    (orig_rights & generic_mask) | target_scheme_bits | CapRights::SCHEME_MASK;
                Ok(OpenResult::External(FileDescriptor {
                    description: desc,
                    cap_rights: new_rights,
                    max_upward_depth: None,
                }))
            }
            Response::MultipleFds(_) => Err(Error::new(EIO)),
        }
    }
    fn kfpath(&self, file: usize, buf: UserSliceWo, token: &mut CleanLockToken) -> Result<usize> {
        let ctx = { context::current().read(token.token()).caller_ctx() };
        let mut address = self.inner.capture_user(buf, token)?;
        let result = self
            .inner
            .call(
                ctx,
                Vec::new(),
                Opcode::Fpath,
                [file, address.base(), address.len()],
                address.span(),
                token,
                DEF_ALLOW_DIRECT_SWITCH,
            )?
            .into_regular();
        address.release(token)?;
        result
    }

    fn kreadoff(
        &self,
        file: usize,
        buf: UserSliceWo,
        offset: u64,
        call_flags: u32,
        _stored_flags: u32,
        token: &mut CleanLockToken,
    ) -> Result<usize> {
        let ctx = { context::current().read(token.token()).caller_ctx() };

        let mut address = self.inner.capture_user(buf, token)?;
        let result = self
            .inner
            .call(
                ctx,
                Vec::new(),
                Opcode::Read,
                [
                    file as u64,
                    address.base() as u64,
                    address.len() as u64,
                    offset,
                    u64::from(call_flags),
                ],
                address.span(),
                token,
                DEF_ALLOW_DIRECT_SWITCH,
            )?
            .into_regular();
        address.release(token)?;

        result
    }

    fn kwriteoff(
        &self,
        file: usize,
        buf: UserSliceRo,
        offset: u64,
        call_flags: u32,
        _stored_flags: u32,
        token: &mut CleanLockToken,
    ) -> Result<usize> {
        let ctx = { context::current().read(token.token()).caller_ctx() };

        let mut address = self.inner.capture_user(buf, token)?;
        let result = self
            .inner
            .call(
                ctx,
                Vec::new(),
                Opcode::Write,
                [
                    file as u64,
                    address.base() as u64,
                    address.len() as u64,
                    offset,
                    u64::from(call_flags),
                ],
                address.span(),
                token,
                DEF_ALLOW_DIRECT_SWITCH,
            )?
            .into_regular();
        address.release(token)?;

        result
    }
    fn getdents(
        &self,
        _file: usize,
        _buf: UserSliceWo,
        _header_size: u16,
        _opaque_id_start: u64,
        _token: &mut CleanLockToken,
    ) -> Result<usize> {
        // SYS_FSTATVFS has been removed, so this should be unreachable for UserScheme which
        // overrides translate_stdfscall
        error!("getdents should be unreachable for UserScheme");
        Err(Error::new(EBADFD))
    }
    fn kfstat(&self, file: usize, stat: UserSliceWo, token: &mut CleanLockToken) -> Result<()> {
        let ctx = { context::current().read(token.token()).caller_ctx() };
        let mut address = self.inner.capture_user(stat, token)?;
        let result = self
            .inner
            .call(
                ctx,
                Vec::new(),
                Opcode::Fstat,
                [file, address.base(), address.len()],
                address.span(),
                token,
                DEF_ALLOW_DIRECT_SWITCH,
            )?
            .into_regular();
        address.release(token)?;
        result.map(|_| ())
    }
    fn kfstatvfs(
        &self,
        _file: usize,
        _stat: UserSliceWo,
        _token: &mut CleanLockToken,
    ) -> Result<()> {
        // SYS_FSTATVFS has been removed, so this should be unreachable for UserScheme which
        // overrides translate_stdfscall
        error!("kfstatvfs should be unreachable for UserScheme");
        Err(Error::new(EBADFD))
    }
    fn kfmap(
        &self,
        file: usize,
        addr_space: &Arc<AddrSpaceWrapper>,
        map: &Map,
        _consume: bool,
        token: &mut CleanLockToken,
    ) -> Result<usize> {
        self.inner
            .fmap_inner(Arc::clone(addr_space), file, map, token)
    }
    fn kfunmap(
        &self,
        number: usize,
        offset: usize,
        size: usize,
        flags: MunmapFlags,
        token: &mut CleanLockToken,
    ) -> Result<()> {
        let inner = self.inner.clone();

        let ctx = { context::current().read(token.token()).caller_ctx() };
        let res = inner.call(
            ctx,
            Vec::new(),
            Opcode::Munmap,
            [number, size, flags.bits(), offset],
            &mut PageSpan::empty(),
            token,
            DEF_ALLOW_DIRECT_SWITCH,
        )?;

        res.into_regular()?;
        Ok(())
    }
    fn kcall(
        &self,
        fds: &[FdArg],
        payload: UserSliceRw,
        flags: CallFlags,
        metadata: &[u64],
        token: &mut CleanLockToken,
    ) -> Result<usize> {
        let allow_direct_switch =
            flags.contains(CallFlags::ALLOW_DIRECT_SWITCH) || DEF_ALLOW_DIRECT_SWITCH;

        if flags.contains(CallFlags::READ) {
            self.call_generic(
                Opcode::Call,
                fds,
                payload,
                metadata,
                |_, _| {},
                allow_direct_switch,
                token,
            )
        } else {
            let ro_slice = payload.reinterpret_unchecked::<true, false>();
            self.call_generic(
                Opcode::Call,
                fds,
                ro_slice,
                metadata,
                |_, _| {},
                allow_direct_switch,
                token,
            )
        }
    }
    fn kstdfscall(
        &self,
        fds: &[FdArg],
        _kind: StdFsCallKind,
        desc: Arc<LockedFileDescription>,
        payload: UserSliceRw,
        flags: CallFlags,
        metadata: StdFsCallMeta,
        token: &mut CleanLockToken,
    ) -> Result<usize> {
        let allow_direct_switch =
            flags.contains(CallFlags::ALLOW_DIRECT_SWITCH) || DEF_ALLOW_DIRECT_SWITCH;

        let on_response = |notify_on_detach: bool, token: &mut CleanLockToken| {
            desc.write(token.token())
                .internal_flags
                .set(InternalFlags::NOTIFY_ON_NEXT_DETACH, notify_on_detach);
        };

        if flags.contains(CallFlags::READ) {
            self.call_generic(
                Opcode::StdFsCall,
                fds,
                payload,
                &metadata,
                on_response,
                allow_direct_switch,
                token,
            )
        } else {
            let ro_slice = payload.reinterpret_unchecked::<true, false>();
            self.call_generic(
                Opcode::StdFsCall,
                fds,
                ro_slice,
                &metadata,
                on_response,
                allow_direct_switch,
                token,
            )
        }
    }
    fn kfdwrite(
        &self,
        id: FdArg,
        fds: Vec<FileDescriptor>,
        flags: CallFlags,
        metadata: &[u64],
        token: &mut CleanLockToken,
    ) -> Result<usize> {
        let inner = self.inner.clone();

        let mut sendfd_flags = SendFdFlags::empty();
        if flags.contains(CallFlags::FD_EXCLUSIVE) {
            sendfd_flags |= SendFdFlags::EXCLUSIVE;
        }

        let ctx = { context::current().read(token.token()).caller_ctx() };
        let len = fds.len();
        let mut buf: [u64; 7] = [
            id.fd as u64,
            sendfd_flags.bits() as u64,
            len as u64,
            0,
            0,
            0,
            id.cap_ctx.rights.bits(),
        ];
        let dst = &mut buf[3..];
        let len = dst.len().min(metadata.len());
        dst[..len].copy_from_slice(&metadata[..len]);
        inner
            .call(
                ctx,
                fds,
                Opcode::Sendfd,
                buf,
                &mut PageSpan::empty(),
                token,
                DEF_ALLOW_DIRECT_SWITCH,
            )?
            .into_regular()
    }
    fn kfdread(
        &self,
        id: FdArg,
        payload: UserSliceRw,
        flags: CallFlags,
        metadata: &[u64],
        token: &mut CleanLockToken,
    ) -> Result<usize> {
        let inner = self.inner.clone();
        if !payload.len().is_multiple_of(size_of::<usize>()) {
            return Err(Error::new(EINVAL));
        }

        let mut recvfd_flags = RecvFdFlags::empty();
        if flags.contains(CallFlags::FD_UPPER) {
            recvfd_flags |= RecvFdFlags::UPPER_TBL;
        }
        let ctx = { context::current().read(token.token()).caller_ctx() };
        let len = payload.len() / size_of::<usize>();
        let mut buf: [u64; 7] = [
            id.fd as u64,
            recvfd_flags.bits() as u64,
            len as u64,
            0,
            0,
            0,
            id.cap_ctx.rights.bits(),
        ];
        let dst = &mut buf[3..];
        let len = dst.len().min(metadata.len());
        dst[..len].copy_from_slice(&metadata[..len]);
        let res = inner.call(
            ctx,
            Vec::new(),
            Opcode::Recvfd,
            buf,
            &mut PageSpan::empty(),
            token,
            DEF_ALLOW_DIRECT_SWITCH,
        )?;

        let descriptions_opt = match res {
            Response::Regular(res, ..) => {
                return match res {
                    Ok(_) => Err(Error::new(EIO)),
                    Err(e) => Err(e),
                }
            }
            Response::Fd(..) => return Err(Error::new(EIO)),
            Response::MultipleFds(fds) => fds,
        };

        let mut token = token.downgrade();
        let num_fds = if let Some(descriptions) = descriptions_opt {
            bulk_insert_fds(descriptions, payload, &mut token)?
        } else {
            0
        };

        Ok(num_fds)
    }

    fn translate_std_fs_call(
        &self,
        fds: &[FdArg],
        desc: Arc<LockedFileDescription>,
        payload: UserSliceRw,
        flags: CallFlags,
        metadata: &[u64],
        token: &mut CleanLockToken,
    ) -> Result<usize> {
        let &[kind, arg1, arg2, ..] = metadata else {
            return Err(Error::new(EINVAL));
        };
        let Some(kind) = StdFsCallKind::try_from_raw(kind as u8) else {
            return Err(Error::new(EOPNOTSUPP));
        };
        let metadata = StdFsCallMeta::new(kind, arg1, arg2);
        self.kstdfscall(fds, kind, desc, payload, flags, metadata, token)
    }
}

trait Args: Copy {
    fn args(self) -> [u64; 9];
}
impl<const N: usize> Args for [u64; N] {
    fn args(self) -> [u64; 9] {
        const { assert!(N <= 9) };
        core::array::from_fn(|i| self.get(i).copied().unwrap_or(0))
    }
}
impl<const N: usize> Args for [usize; N] {
    fn args(self) -> [u64; 9] {
        self.map(|s| s as u64).args()
    }
}

// TODO: Find a better way to do authentication. No scheme call currently uses arg 5 but this will
// likely change. Ideally this mechanism would also allow the scheme to query the supplementary
// group list.
fn uid_gid_hack_merge([uid, gid]: [u32; 2]) -> u64 {
    u64::from(uid) | (u64::from(gid) << 32)
}
fn current_uid_gid(token: &mut CleanLockToken) -> [u32; 2] {
    let ctx = context::current();
    let p = &ctx.read(token.token());
    [p.euid, p.egid]
}
