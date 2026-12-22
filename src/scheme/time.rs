use alloc::{sync::Arc, vec::Vec};
use core::{fmt, mem::size_of, num::NonZeroU128, str};
use syscall::{data::GlobalSchemes, TimeSpecPair, O_NONBLOCK};

use crate::{
    context::{file::InternalFlags, timeout},
    event,
    sync::{CleanLockToken, Mutex, RwLock, WaitCondition, L1},
    syscall::{
        data::TimeSpec,
        error::*,
        flag::{EventFlags, CLOCK_MONOTONIC, CLOCK_REALTIME},
        usercopy::{UserSliceRo, UserSliceRw, UserSliceWo},
    },
    time,
};

use super::{CallerCtx, HandleMap, KernelScheme, OpenResult, SchemeExt, StrOrBytes};

#[derive(Clone)]
enum Handle {
    SchemeRoot,
    Clock(TimeSchemeHandle),
    TimerFd(TimerFdHandle),
}

static HANDLES: RwLock<L1, HandleMap<Handle>> = RwLock::new(HandleMap::new());

pub struct TimeScheme;

#[derive(Copy, Clone)]
pub enum TimeSchemeKind {
    Default,
    ClockGettime,
    ClockGetres,
    Timer,
}

impl fmt::Display for TimeSchemeKind {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            TimeSchemeKind::Default => write!(f, ""),
            TimeSchemeKind::ClockGettime => write!(f, "gettime"),
            TimeSchemeKind::ClockGetres => write!(f, "getres"),
            TimeSchemeKind::Timer => write!(f, "timer"),
        }
    }
}

#[derive(Clone)]
pub struct TimeSchemeHandle {
    clock: usize,
    kind: TimeSchemeKind,
}

#[derive(Default)]
pub struct TimerFdInner {
    /// next absolute timeout, or disarmed
    next_expiry_ns: Option<NonZeroU128>,
    /// next relative interval, or one-shot
    interval_ns: Option<NonZeroU128>,
    /// times this timer expired after last read
    expirations: u64,
}

#[derive(Clone)]
pub struct TimerFdHandle {
    clock: usize,
    state: Arc<Mutex<L1, TimerFdInner>>,
    wait_condition: Arc<WaitCondition>,
}

impl TimeScheme {
    pub fn on_timeout(id: usize, token: &mut CleanLockToken) {
        let handle = HANDLES.read(token.token()).get(id).cloned();
        if let Ok(Handle::TimerFd(tfd)) = handle {
            if let Ok(now_ns) = clock_now_ns(tfd.clock, token) {
                tfd.expire(id, now_ns, token);
            }
            tfd.release(token);
            return;
        }

        event::trigger(
            GlobalSchemes::Time.scheme_id(),
            id,
            EventFlags::EVENT_READ,
            token,
        );
    }
}

impl KernelScheme for TimeScheme {
    fn scheme_root(&self, token: &mut CleanLockToken) -> Result<usize> {
        Ok(HANDLES.write(token.token()).insert(Handle::SchemeRoot))
    }

    fn kopenat(
        &self,
        id: usize,
        user_buf: StrOrBytes,
        _flags: usize,
        _fcntl_flags: u32,
        _ctx: CallerCtx,
        token: &mut CleanLockToken,
    ) -> Result<OpenResult> {
        if !matches!(HANDLES.read(token.token()).get(id)?, Handle::SchemeRoot) {
            return Err(Error::new(EACCES));
        }

        let path = user_buf.as_str().or(Err(Error::new(EINVAL)))?;
        let path_parts: Vec<&str> = path.split('/').collect();
        let clock = path_parts[0]
            .parse::<usize>()
            .map_err(|_| Error::new(ENOENT))?;

        match clock {
            CLOCK_REALTIME | CLOCK_MONOTONIC => (),
            _ => return Err(Error::new(ENOENT)),
        }

        let time = |kind| Handle::Clock(TimeSchemeHandle { clock, kind });
        let handle = match path_parts.get(1).copied() {
            None | Some("") => time(TimeSchemeKind::Default),
            Some("gettime") => time(TimeSchemeKind::ClockGettime),
            Some("getres") => time(TimeSchemeKind::ClockGetres),
            Some("timer") => time(TimeSchemeKind::Timer),
            Some("timerfd") => Handle::TimerFd(TimerFdHandle {
                clock,
                state: Arc::new(Mutex::new(TimerFdInner::default())),
                wait_condition: Arc::new(WaitCondition::new()),
            }),
            Some(_) => return Err(Error::new(ENOENT)),
        };

        let id = HANDLES.write(token.token()).insert(handle);
        Ok(OpenResult::SchemeLocal(id, InternalFlags::empty()))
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
        _flags: EventFlags,
        token: &mut CleanLockToken,
    ) -> Result<EventFlags> {
        let handle = HANDLES.read(token.token()).get(id)?.clone();
        match handle {
            Handle::TimerFd(tfd) => {
                let ready = tfd.state.lock(token.token()).expirations > 0;
                tfd.release(token);
                Ok(if ready {
                    EventFlags::EVENT_READ
                } else {
                    EventFlags::empty()
                })
            }
            _ => Ok(EventFlags::empty()),
        }
    }

    fn fsync(&self, id: usize, token: &mut CleanLockToken) -> Result<()> {
        HANDLES.read(token.token()).get(id)?;
        Ok(())
    }

    fn close(&self, id: usize, token: &mut CleanLockToken) -> Result<()> {
        let handle = HANDLES.write(token.token()).remove(id)?;
        if let Handle::TimerFd(tfd) = handle {
            tfd.state.lock(token.token()).next_expiry_ns = None;
            tfd.wait_condition.notify(token);
            tfd.release(token);
        }
        Ok(())
    }

    fn kcall(
        &self,
        fds: &[usize],
        payload: UserSliceRw,
        _flags: syscall::CallFlags,
        metadata: &[u64],
        token: &mut CleanLockToken,
    ) -> Result<usize> {
        let &[id] = fds else {
            return Err(Error::new(EINVAL));
        };
        let handle = HANDLES.read(token.token()).get(id)?.clone();
        let Handle::TimerFd(tfd) = handle else {
            return Err(Error::new(EINVAL));
        };
        let res = tfd.call(id, payload, metadata, token);
        tfd.release(token);
        res
    }

    fn kread(
        &self,
        id: usize,
        buf: UserSliceWo,
        flags: u32,
        stored_flags: u32,
        token: &mut CleanLockToken,
    ) -> Result<usize> {
        let handle = HANDLES.read(token.token()).get(id)?.clone();
        match handle {
            Handle::SchemeRoot => Err(Error::new(EBADF)),
            Handle::Clock(handle) => {
                let mut bytes_read = 0;

                for current_chunk in buf.in_exact_chunks(size_of::<TimeSpec>()) {
                    let arch_time = match (handle.clock, handle.kind) {
                        (clock, TimeSchemeKind::Default | TimeSchemeKind::ClockGettime) => {
                            clock_now_ns(clock, token)?
                        }
                        (CLOCK_REALTIME, TimeSchemeKind::ClockGetres) => {
                            time::realtime_resolution()
                        }
                        (CLOCK_MONOTONIC, TimeSchemeKind::ClockGetres) => {
                            time::monotonic_resolution()
                        }
                        _ => return Err(Error::new(EINVAL)),
                    };
                    let time = TimeSpec::from_nanos(arch_time);
                    current_chunk.copy_exactly(&time, &mut token.downgrade())?;

                    bytes_read += size_of::<TimeSpec>();
                }

                Ok(bytes_read)
            }
            Handle::TimerFd(tfd) => {
                let nonblock = ((flags | stored_flags) & O_NONBLOCK as u32) != 0;
                let res = tfd.read(buf, nonblock, token);
                tfd.release(token);
                res
            }
        }
    }

    fn kwrite(
        &self,
        id: usize,
        buf: UserSliceRo,
        _flags: u32,
        _stored_flags: u32,
        token: &mut CleanLockToken,
    ) -> Result<usize> {
        let handle = HANDLES.read(token.token()).get(id)?.clone();
        match handle {
            Handle::SchemeRoot => Err(Error::new(EBADF)),
            Handle::Clock(handle) => {
                let mut bytes_written = 0;

                for current_chunk in buf.in_exact_chunks(size_of::<TimeSpec>()) {
                    let time =
                        unsafe { current_chunk.read_exact::<TimeSpec>(&mut token.downgrade())? };

                    match (handle.clock, handle.kind) {
                        (_, TimeSchemeKind::Default | TimeSchemeKind::Timer) => {
                            timeout::register(
                                GlobalSchemes::Time.scheme_id(),
                                id,
                                handle.clock,
                                time.to_nanos_checked()?,
                                token,
                            );
                        }
                        _ => return Err(Error::new(EINVAL)),
                    };

                    bytes_written += size_of::<TimeSpec>();
                }

                Ok(bytes_written)
            }
            Handle::TimerFd(tfd) => {
                tfd.release(token);
                Err(Error::new(EINVAL))
            }
        }
    }

    fn kfpath(&self, id: usize, buf: UserSliceWo, token: &mut CleanLockToken) -> Result<usize> {
        let scheme_path = match HANDLES.read(token.token()).get(id)? {
            Handle::Clock(handle) => format!("/scheme/time/{}/{}", handle.clock, handle.kind),
            Handle::TimerFd(tfd) => format!("/scheme/time/{}/timerfd", tfd.clock),
            Handle::SchemeRoot => return Err(Error::new(EBADF)),
        }
        .into_bytes();

        buf.copy_common_bytes_from_slice(&scheme_path, &mut token.downgrade())
    }
}

impl TimerFdHandle {
    fn call(
        &self,
        id: usize,
        payload: UserSliceRw,
        metadata: &[u64],
        token: &mut CleanLockToken,
    ) -> Result<usize> {
        if payload.len() != size_of::<TimeSpecPair>() {
            return Err(Error::new(EINVAL));
        }

        let new_times = match metadata {
            // timerfd_gettime
            [] => None,
            // timerfd_settime
            [1] => Some(
                unsafe { payload.read_exact::<TimeSpecPair>(&mut token.downgrade()) }?
                    .to_nanos_checked()?,
            ),
            _ => return Err(Error::new(EINVAL)),
        };

        let now_ns = clock_now_ns(self.clock, token)?;
        let old_pair = {
            let mut state = self.state.lock(token.token());
            let old = if let Some(next_expiry_ns) = state.next_expiry_ns {
                TimeSpecPair::from_nanos([
                    state.interval_ns.map(|s| s.get()).unwrap_or(0),
                    next_expiry_ns.get().saturating_sub(now_ns),
                ])
            } else {
                TimeSpecPair::default()
            };
            if let Some([interval_ns, value_ns]) = new_times {
                state.expirations = 0;
                state.interval_ns = NonZeroU128::new(interval_ns).filter(|_| value_ns > 0);
                state.next_expiry_ns = NonZeroU128::new(value_ns);
            }
            old
        };

        if let Some([_, value_ns]) = new_times {
            if value_ns > now_ns {
                timeout::register(
                    GlobalSchemes::Time.scheme_id(),
                    id,
                    self.clock,
                    value_ns,
                    token,
                );
            } else if value_ns > 0 {
                self.expire(id, now_ns, token);
            }
        }

        payload.copy_common_bytes_from_slice(&old_pair, &mut token.downgrade())
    }

    fn read(&self, buf: UserSliceWo, nonblock: bool, token: &mut CleanLockToken) -> Result<usize> {
        if buf.len() < size_of::<u64>() {
            return Err(Error::new(EINVAL));
        }

        loop {
            let (mut state, mut wait_token) = self.state.lock(token.token()).into_split();
            if state.expirations > 0 {
                let count = core::mem::replace(&mut state.expirations, 0);
                drop(state);
                return buf
                    .copy_common_bytes_from_slice(&count.to_ne_bytes(), &mut token.downgrade());
            }
            if nonblock {
                return Err(Error::new(EAGAIN));
            }
            if !self
                .wait_condition
                .wait(state, "TimeScheme::kread", &mut wait_token)
            {
                return Err(Error::new(EINTR));
            }
        }
    }

    fn expire(&self, id: usize, now_ns: u128, token: &mut CleanLockToken) {
        let next_deadline = {
            let mut state = self.state.lock(token.token());
            let Some(next_expiry_ns) = state
                .next_expiry_ns
                .filter(|next_expiry_ns| now_ns >= next_expiry_ns.get())
            else {
                return;
            };
            let missed = if let Some(interval_ns) = state.interval_ns {
                ((now_ns - next_expiry_ns.get()) / interval_ns.get()) as u64
            } else {
                0
            };
            state.expirations = state.expirations.saturating_add(1 + missed);
            if let Some(interval_ns) = state.interval_ns {
                state.next_expiry_ns = Some(
                    next_expiry_ns.saturating_add((1 + u128::from(missed)) * interval_ns.get()),
                );
                state.next_expiry_ns
            } else {
                state.next_expiry_ns = None;
                state.next_expiry_ns
            }
        };

        if let Some(deadline) = next_deadline {
            timeout::register(
                GlobalSchemes::Time.scheme_id(),
                id,
                self.clock,
                deadline.get(),
                token,
            );
        }
        self.wait_condition.notify(token);
        event::trigger(
            GlobalSchemes::Time.scheme_id(),
            id,
            EventFlags::EVENT_READ,
            token,
        );
    }

    fn release(self, token: &mut CleanLockToken) {
        if let Some(wait) = Arc::into_inner(self.wait_condition) {
            wait.into_drop(token);
        }
    }
}

fn clock_now_ns(clock: usize, token: &mut CleanLockToken) -> Result<u128> {
    match clock {
        CLOCK_REALTIME => Ok(time::realtime(token)),
        CLOCK_MONOTONIC => Ok(time::monotonic(token)),
        _ => Err(Error::new(EINVAL)),
    }
}
