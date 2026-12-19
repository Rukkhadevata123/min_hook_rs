use super::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct Counting;
thread_local! {
    static CALLS: Cell<Option<usize>> = const { Cell::new(None) };
}

fn count() {
    CALLS.with(|calls| {
        if let Some(n) = calls.get() {
            calls.set(Some(n + 1));
        }
    });
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count();
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        count();
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[derive(Default)]
struct Fake {
    ip: u64,
    fail_suspend: bool,
    fail_resume: bool,
    resumed: Option<u64>,
}

impl Thread for Fake {
    fn suspend(&mut self) -> bool {
        !self.fail_suspend
    }
    fn context(&self, ctx: &mut CONTEXT) -> bool {
        ctx.Rip = self.ip;
        true
    }
    fn set(&mut self, ctx: &CONTEXT) -> bool {
        self.ip = ctx.Rip;
        true
    }
    fn resume(&mut self) -> bool {
        assert!(self.resumed.replace(self.ip).is_none());
        !self.fail_resume
    }
}

fn worker(ip: u64) -> Worker<Fake> {
    Worker::new(Fake {
        ip,
        ..Fake::default()
    })
}

struct Region(usize);

impl Region {
    fn new() -> Self {
        let base = unsafe {
            VirtualAlloc(
                ptr::null(),
                8192,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_EXECUTE_READWRITE,
            )
        };
        assert!(!base.is_null());
        Self(base as usize)
    }

    fn hook(&self, offset: usize) -> HookEntry {
        let mut hook = HookEntry::new();
        hook.target = (self.0 + offset) as _;
        hook.detour = (self.0 + 200) as _;
        hook.trampoline = (self.0 + 300) as _;
        hook.n_ip = 2;
        hook.old_ips[1] = 2;
        hook.new_ips[1] = 2;
        hook
    }

    fn read(&self, offset: usize) -> u8 {
        unsafe { *((self.0 + offset) as *const u8) }
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        unsafe { VirtualFree(self.0 as *mut c_void, 0, MEM_RELEASE) };
    }
}

#[test]
fn rollback_matches_each_sites_code() {
    for enable in [true, false] {
        for partial in [false, true] {
            let region = Region::new();
            let mut first = region.hook(0);
            let mut second = region.hook(4096);
            second.trampoline = (region.0 + 500) as _;
            first.is_enabled = !enable;
            first.queue_enable = enable;
            second.is_enabled = !enable;
            let sites = vec![
                Site::prepare(&mut first, enable).unwrap(),
                Site::prepare(&mut second, enable).unwrap(),
            ];
            for site in &sites {
                assert!(site.write(&site.before));
            }
            let base = region.0 as u64;
            let (from, to, other) = if enable {
                (base + 2, base + 302, base + 4098)
            } else {
                (base + 302, base + 2, base + 502)
            };
            let mut fault = None;
            let workers = vec![worker(from), worker(other)];
            let mut tx = Transaction::new(sites, workers, &mut fault).unwrap();
            tx.pages[0].protect(PAGE_EXECUTE_READ).unwrap();
            tx.pages[0].fail_reopen = partial;
            tx.pages[1].fail_restore_once = true;
            CALLS.set(Some(0));
            let result = tx.run();
            assert_eq!(CALLS.replace(None), Some(0));
            let error = if partial {
                HookError::Unknown
            } else {
                HookError::MemoryProtect
            };
            assert_eq!(result, Err(error));
            let old = tx.pages[0].protect(PAGE_EXECUTE_READ).unwrap();
            assert_eq!(old, PAGE_EXECUTE_READ);
            assert_eq!(*tx.fault, partial.then_some(Fault::Rollback));
            let expected = if partial { to } else { from };
            assert_eq!(tx.workers[0].handle.resumed, Some(expected));
            assert_eq!(tx.workers[1].handle.resumed, Some(other));
            assert_eq!(region.read(0), if enable == partial { 0xe9 } else { 0 });
            assert_eq!(region.read(4096), if enable { 0 } else { 0xe9 });
            drop(tx);
            assert_eq!(first.is_enabled, !enable);
            assert_eq!(first.queue_enable, enable);
        }
    }
}

#[test]
fn failed_hot_patch_flush_resumes_at_relay_instead_of_padding() {
    let region = Region::new();
    let mut hook = region.hook(16);
    hook.patch_above = true;
    hook.is_enabled = true;
    hook.backup[..5].fill(0xcc);
    let relay = hook.detour as u64;
    let site = Site::prepare(&mut hook, false).unwrap();
    assert!(site.write(&site.before));
    let workers = vec![worker(site.addr as u64), worker(site.hook.target as u64)];
    let mut fault = None;
    let mut tx = Transaction::new(vec![site], workers, &mut fault).unwrap();
    tx.fail_after = Some(1);
    tx.fail_rollback_flush = true;
    assert_eq!(tx.run(), Err(HookError::Unknown));
    assert_eq!(*tx.fault, Some(Fault::Rollback));
    for worker in &tx.workers {
        assert_eq!(worker.handle.resumed, Some(relay));
    }
}

#[test]
fn suspend_and_resume_failures_preserve_the_commit_boundary() {
    for committed in [false, true] {
        let region = Region::new();
        let mut hook = region.hook(0);
        let mut fault = None;
        let site = Site::prepare(&mut hook, true).unwrap();
        let mut last = worker(0);
        last.handle.fail_suspend = !committed;
        last.handle.fail_resume = committed;
        let mut tx = Transaction::new(vec![site], vec![worker(0), last], &mut fault).unwrap();
        assert_eq!(tx.run(), Err(HookError::Unknown));
        assert_eq!(tx.workers[0].handle.resumed, Some(0));
        assert_eq!(tx.workers[1].handle.resumed, committed.then_some(0));
        drop(tx);
        assert_eq!(fault, committed.then_some(Fault::ResumeAfterCommit));
        assert_eq!(hook.is_enabled, committed);
        assert_eq!(hook.queue_enable, committed);
    }
}

#[test]
fn drop_rolls_back_a_split_patch_before_returning() {
    let region = Region::new();
    let mut hook = region.hook(4098);
    hook.patch_above = true;
    let site = Site::prepare(&mut hook, true).unwrap();
    let mut fault = None;
    let mut tx = Transaction::<Fake>::new(vec![site], vec![], &mut fault).unwrap();
    assert_eq!(tx.pages.len(), 2);
    tx.fail_after = Some(1);
    assert_eq!(tx.commit(), Err(HookError::MemoryProtect));
    assert_eq!(region.read(4093), 0xe9);
    drop(tx);
    assert_eq!(region.read(4093), 0);
    assert_eq!(region.read(4098), 0);
    assert_eq!(fault, None);
}

#[test]
#[ignore = "suspends other threads in this test process, run separately"]
fn isolated_manager_round_trip() {
    let region = Region::new();
    let mut manager = HookManager::new();
    manager.heap = true;
    let hook = region.hook(0);
    let target = hook.target;
    *manager.add_hook_entry().unwrap() = hook;
    *manager.add_hook_entry().unwrap() = region.hook(32);
    manager.enable_hook(target, true).unwrap();
    assert_eq!(region.read(0), 0xe9);
    manager.enable_hook(target, false).unwrap();
    assert_eq!(region.read(0), 0);
    manager.queue_hook(super::super::ALL_HOOKS, true).unwrap();
    manager.apply_queued().unwrap();
    assert_eq!(region.read(0), 0xe9);
    assert_eq!(region.read(32), 0xe9);
    manager.enable_hook(super::super::ALL_HOOKS, false).unwrap();
    assert_eq!(region.read(0), 0);
    assert_eq!(region.read(32), 0);
}
