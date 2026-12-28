use std::{ffi::c_void, mem::size_of};

use serde_json::{Value, json};
use windows_sys::Win32::{
    Foundation::FILETIME,
    System::Threading::{GetCurrentProcess, GetProcessTimes},
};

#[repr(C)]
#[derive(Default)]
struct Counters {
    size: u32,
    faults: u32,
    peak: usize,
    working: usize,
    peak_paged_pool: usize,
    paged_pool: usize,
    peak_nonpaged_pool: usize,
    nonpaged_pool: usize,
    commit_usage: usize,
    peak_commit_usage: usize,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn K32GetProcessMemoryInfo(handle: *mut c_void, counters: *mut Counters, size: u32) -> i32;
}

pub fn read() -> Value {
    let size = size_of::<Counters>() as u32;
    let mut memory = Counters {
        size,
        ..Counters::default()
    };
    let mut times = [FILETIME::default(); 4];
    // SAFETY: the process pseudo-handle and all output buffers match the Windows ABI.
    let (memory_ok, cpu_ok) = unsafe {
        let handle = GetCurrentProcess();
        let [created, exited, kernel, user] = &mut times;
        (
            K32GetProcessMemoryInfo(handle, &mut memory, size) != 0,
            GetProcessTimes(handle, created, exited, kernel, user) != 0,
        )
    };
    let ticks =
        |time: FILETIME| (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
    json!({
        "cpu_ms": cpu_ok.then(|| (ticks(times[2]) + ticks(times[3])) as f64 / 10_000.0),
        "peak_bytes": memory_ok.then_some(memory.peak)
    })
}
