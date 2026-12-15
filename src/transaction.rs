//! Prepared changes and rollback journal for the current process.
use super::{HookEntry, HookManager};
use crate::error::{HookError, Result};
use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Diagnostics::Debug::*;
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::SystemInformation::*;
use windows_sys::Win32::System::Threading::*;

#[derive(Debug, PartialEq)]
pub(super) enum Fault {
    Rollback,
    ResumeBeforeCommit,
    ResumeAfterCommit,
}

#[derive(Clone, Copy, PartialEq)]
enum CodeState {
    Original,
    Applied,
    CacheUncertain,
}

struct Site<'a> {
    hook: &'a mut HookEntry,
    addr: usize,
    len: usize,
    enable: bool,
    before: [u8; 8],
    after: [u8; 8],
    code: CodeState,
    pages: std::ops::Range<usize>,
}

impl<'a> Site<'a> {
    fn prepare(hook: &'a mut HookEntry, enable: bool) -> Result<Self> {
        let addr = hook.target as usize - if hook.patch_above { 5 } else { 0 };
        let len = if hook.patch_above { 7 } else { 5 };
        let offset = i32::try_from(hook.detour as i64 - (addr + 5) as i64)
            .map_err(|_| HookError::UnsupportedFunction)?;
        let mut jump = [0u8; 8];
        jump[0] = 0xe9;
        jump[1..5].copy_from_slice(&offset.to_le_bytes());
        if hook.patch_above {
            jump[5..7].copy_from_slice(&[0xeb, 0xf9]);
        }
        let (before, after) = if enable {
            (hook.backup, jump)
        } else {
            (jump, hook.backup)
        };
        Ok(Self {
            hook,
            addr,
            len,
            enable,
            before,
            after,
            code: CodeState::Original,
            pages: 0..0,
        })
    }

    fn translate(&self, ip: usize) -> Result<Option<usize>> {
        let h = &self.hook;
        let target = h.target as usize;
        let trampoline = h.trampoline as usize;
        // Track both halves of a hot patch even when the entry IP stays
        // unchanged. Rollback may have to bypass the short jump as well.
        if !self.enable
            && (ip == h.detour as usize || (h.patch_above && (ip == self.addr || ip == target)))
        {
            return Ok(Some(target));
        }
        for (&old, &new) in h.old_ips.iter().zip(&h.new_ips).take(h.n_ip as usize) {
            let from = target + old as usize;
            let to = trampoline + new as usize;
            if self.enable && ip == from {
                return Ok(Some(to));
            }
            if !self.enable && ip == to {
                return Ok(Some(from));
            }
        }
        // A disabled hook will restore the original entry at target.
        if (self.addr..self.addr + self.len).contains(&ip) && (self.enable || ip != target) {
            return Err(HookError::Unknown);
        }
        Ok(None)
    }

    fn matches(&self) -> bool {
        // All affected pages are readable and writable here.
        (unsafe { std::slice::from_raw_parts(self.addr as *const u8, self.len) })
            == &self.before[..self.len]
    }

    fn write(&self, bytes: &[u8; 8]) -> bool {
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), self.addr as *mut u8, self.len);
            FlushInstructionCache(GetCurrentProcess(), self.addr as *const c_void, self.len) != 0
        }
    }
}

#[derive(Default)]
struct Page {
    addr: usize,
    original: Option<u32>,
    writable: bool,
    #[cfg(test)]
    fail_reopen: bool,
    #[cfg(test)]
    fail_restore_once: bool,
}

impl Page {
    fn protect(&self, mode: u32) -> Result<u32> {
        let mut previous = 0;
        // One byte at the page base affects exactly this page.
        if unsafe { VirtualProtect(self.addr as *const c_void, 1, mode, &mut previous) } == 0 {
            return Err(HookError::MemoryProtect);
        }
        Ok(previous)
    }

    fn open(&mut self) -> Result<()> {
        if !self.writable {
            #[cfg(test)]
            if self.original.is_some() && self.fail_reopen {
                return Err(HookError::MemoryProtect);
            }
            let previous = self.protect(PAGE_EXECUTE_READWRITE)?;
            self.original.get_or_insert(previous);
            self.writable = true;
        }
        Ok(())
    }

    fn restore(&mut self) -> Result<()> {
        if self.writable
            && let Some(mode) = self.original
        {
            #[cfg(test)]
            if std::mem::take(&mut self.fail_restore_once) {
                return Err(HookError::MemoryProtect);
            }
            self.protect(mode)?;
            self.writable = false;
        }
        Ok(())
    }
}

trait Thread {
    fn suspend(&mut self) -> bool;
    fn context(&self, ctx: &mut CONTEXT) -> bool;
    fn set(&mut self, ctx: &CONTEXT) -> bool;
    fn resume(&mut self) -> bool;
}

impl Thread for OwnedHandle {
    fn suspend(&mut self) -> bool {
        unsafe { SuspendThread(self.as_raw_handle()) != u32::MAX }
    }
    fn context(&self, ctx: &mut CONTEXT) -> bool {
        unsafe { GetThreadContext(self.as_raw_handle(), ctx) != 0 }
    }
    fn set(&mut self, ctx: &CONTEXT) -> bool {
        unsafe { SetThreadContext(self.as_raw_handle(), ctx) != 0 }
    }
    fn resume(&mut self) -> bool {
        // Undo only our increment, including on already suspended threads.
        matches!(
            unsafe { ResumeThread(self.as_raw_handle()) },
            1..=0xfffffffe
        )
    }
}

// Windows x64 requires 16-byte alignment for both context APIs, including
// copies on the stack and every element of the worker vector.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct AlignedContext(CONTEXT);

struct Worker<T> {
    handle: T,
    original: AlignedContext,
    suspended: bool,
    mapped_site: Option<usize>,
}

impl<T: Thread> Worker<T> {
    fn new(handle: T) -> Self {
        let mut original: CONTEXT = unsafe { std::mem::zeroed() };
        original.ContextFlags = CONTEXT_CONTROL_AMD64;
        Self {
            handle,
            original: AlignedContext(original),
            suspended: false,
            mapped_site: None,
        }
    }

    fn adjust(&mut self, sites: &[Site<'_>]) -> Result<()> {
        if !self.handle.context(&mut self.original.0) {
            return Err(HookError::Unknown);
        }
        for (index, site) in sites.iter().enumerate() {
            if let Some(ip) = site.translate(self.original.0.Rip as usize)? {
                let mut next = self.original;
                next.0.Rip = ip as u64;
                self.mapped_site = Some(index);
                if next.0.Rip != self.original.0.Rip && !self.handle.set(&next.0) {
                    return Err(HookError::Unknown);
                }
                break;
            }
        }
        Ok(())
    }
}

fn enumerate() -> Result<Vec<Worker<OwnedHandle>>> {
    let mut workers = Vec::new();
    unsafe {
        let raw = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if raw == INVALID_HANDLE_VALUE {
            return Err(HookError::Unknown);
        }
        let snapshot = OwnedHandle::from_raw_handle(raw);
        let mut entry: THREADENTRY32 = std::mem::zeroed();
        entry.dwSize = size_of::<THREADENTRY32>() as u32;
        if Thread32First(snapshot.as_raw_handle(), &mut entry) == 0 {
            return Err(HookError::Unknown);
        }
        let pid = GetCurrentProcessId();
        let current = GetCurrentThreadId();
        loop {
            if entry.dwSize < 16 {
                return Err(HookError::Unknown);
            }
            if entry.th32OwnerProcessID == pid && entry.th32ThreadID != current {
                let rights = THREAD_SUSPEND_RESUME
                    | THREAD_GET_CONTEXT
                    | THREAD_QUERY_INFORMATION
                    | THREAD_SET_CONTEXT;
                let raw = OpenThread(rights, 0, entry.th32ThreadID);
                if raw.is_null() {
                    return Err(HookError::Unknown);
                }
                let handle = OwnedHandle::from_raw_handle(raw);
                if GetProcessIdOfThread(raw) != pid {
                    return Err(HookError::Unknown);
                }
                workers.push(Worker::new(handle));
            }
            entry.dwSize = size_of::<THREADENTRY32>() as u32;
            if Thread32Next(snapshot.as_raw_handle(), &mut entry) == 0 {
                return if GetLastError() == ERROR_NO_MORE_FILES {
                    Ok(workers)
                } else {
                    Err(HookError::Unknown)
                };
            }
        }
    }
}

// The guard owns all resources before the first suspension. Drop runs before
// Vec storage is released and before any thread handle is closed.
struct Transaction<'a, T: Thread> {
    sites: Vec<Site<'a>>,
    pages: Vec<Page>,
    workers: Vec<Worker<T>>,
    fault: &'a mut Option<Fault>,
    committed: bool,
    finished: bool,
    #[cfg(test)]
    fail_after: Option<usize>,
    #[cfg(test)]
    fail_rollback_flush: bool,
}

impl<'a, T: Thread> Transaction<'a, T> {
    fn new(
        mut sites: Vec<Site<'a>>,
        workers: Vec<Worker<T>>,
        fault: &'a mut Option<Fault>,
    ) -> Result<Self> {
        sites.sort_unstable_by_key(|site| site.addr);
        if sites
            .windows(2)
            .any(|pair| pair[0].addr + pair[0].len > pair[1].addr)
        {
            return Err(HookError::UnsupportedFunction);
        }
        let mut info = unsafe { std::mem::zeroed::<SYSTEM_INFO>() };
        unsafe { GetSystemInfo(&mut info) };
        let mask = !(info.dwPageSize as usize - 1);
        let mut pages = Vec::<Page>::new();
        for site in &mut sites {
            let shared = pages
                .last()
                .is_some_and(|page| page.addr == (site.addr & mask));
            site.pages.start = pages.len() - usize::from(shared);
            for addr in [site.addr & mask, (site.addr + site.len - 1) & mask] {
                if pages.last().is_none_or(|page| page.addr != addr) {
                    pages.push(Page {
                        addr,
                        ..Page::default()
                    });
                }
            }
            site.pages.end = pages.len();
        }
        Ok(Self {
            sites,
            pages,
            workers,
            fault,
            committed: false,
            finished: false,
            #[cfg(test)]
            fail_after: None,
            #[cfg(test)]
            fail_rollback_flush: false,
        })
    }

    fn commit(&mut self) -> Result<()> {
        for worker in &mut self.workers {
            worker.suspended = worker.handle.suspend();
            if !worker.suspended {
                return Err(HookError::Unknown);
            }
        }
        for worker in &mut self.workers {
            worker.adjust(&self.sites)?;
        }
        for page in &mut self.pages {
            page.open()?;
        }
        if !self.sites.iter().all(Site::matches) {
            return Err(HookError::Unknown);
        }
        for site in &mut self.sites {
            site.code = CodeState::CacheUncertain;
            if !site.write(&site.after) {
                return Err(HookError::Unknown);
            }
            site.code = CodeState::Applied;
            #[cfg(test)]
            if let Some(left) = &mut self.fail_after {
                *left -= 1;
                if *left == 0 {
                    return Err(HookError::MemoryProtect);
                }
            }
        }
        for page in &mut self.pages {
            page.restore()?;
        }
        // No fallible calls between publication and the commit point.
        for site in &mut self.sites {
            site.hook.is_enabled = site.enable;
            site.hook.queue_enable = site.enable;
        }
        self.committed = true;
        Ok(())
    }

    fn rollback(&mut self) -> bool {
        let mut ok = true;
        for site in self.sites.iter_mut().rev() {
            if site.code == CodeState::Original {
                continue;
            }
            // A failed protection restore may have closed only some pages.
            let mut ready = true;
            for page in &mut self.pages[site.pages.clone()] {
                ready &= page.open().is_ok();
            }
            if !ready {
                // Nothing was copied. The previous mapping still applies.
                ok = false;
                continue;
            }
            site.code = CodeState::CacheUncertain;
            let flushed = site.write(&site.before);
            #[cfg(test)]
            let flushed = flushed && !self.fail_rollback_flush;
            if flushed {
                site.code = CodeState::Original;
            } else {
                ok = false;
            }
        }
        for page in self.pages.iter_mut().rev() {
            ok &= page.restore().is_ok();
        }
        for worker in self.workers.iter_mut().rev() {
            let Some(index) = worker.mapped_site else {
                continue;
            };
            let site = &self.sites[index];
            // If cache visibility is uncertain, prefer the trampoline/relay
            // side of the mapping, which is independent of the entry bytes.
            let restore = match site.code {
                CodeState::Original => true,
                CodeState::Applied => false,
                CodeState::CacheUncertain => !site.enable,
            };
            if restore {
                let mut context = worker.original;
                if site.code == CodeState::CacheUncertain
                    && site.hook.patch_above
                    && (context.0.Rip == site.addr as u64
                        || context.0.Rip == site.hook.target as u64)
                {
                    // The long jump may still look like padding. Its relay
                    // is unchanged and is the original jump destination.
                    context.0.Rip = site.hook.detour as u64;
                }
                ok &= worker.handle.set(&context.0);
            }
        }
        ok
    }

    fn finish(&mut self) {
        if self.finished {
            return;
        }
        let restored = self.committed || self.rollback();
        let mut resumed = true;
        for worker in self.workers.iter_mut().rev() {
            if worker.suspended {
                worker.suspended = false;
                resumed &= worker.handle.resume();
            }
        }
        self.finished = true;
        if !restored {
            *self.fault = Some(Fault::Rollback);
        } else if !resumed {
            *self.fault = Some(if self.committed {
                Fault::ResumeAfterCommit
            } else {
                Fault::ResumeBeforeCommit
            });
        }
    }

    fn run(&mut self) -> Result<()> {
        let result = self.commit();
        self.finish();
        if self.fault.is_some() {
            return Err(HookError::Unknown);
        }
        result
    }
}

impl<T: Thread> Drop for Transaction<'_, T> {
    fn drop(&mut self) {
        self.finish();
    }
}

impl HookManager {
    // None selects all hooks or, for the desired state, each entry's queue.
    pub(super) fn patch(&mut self, only: Option<usize>, desired: Option<bool>) -> Result<()> {
        let mut sites = Vec::new();
        for (index, hook) in self.hooks.items.iter_mut().enumerate() {
            let enable = desired.unwrap_or(hook.queue_enable);
            if only.is_none_or(|pos| pos == index) && hook.is_enabled != enable {
                sites.push(Site::prepare(hook, enable)?);
            }
        }
        if sites.is_empty() {
            return Ok(());
        }
        Transaction::new(sites, enumerate()?, &mut self.fault)?.run()
    }
}

#[cfg(test)]
#[path = "transaction_tests.rs"]
mod tests;
