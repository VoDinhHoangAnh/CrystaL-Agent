use super::{RECORD_LIMIT, Source, Update};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    io::{self, Read},
    os::windows::process::CommandExt,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::E_ACCESSDENIED,
        System::{
            Com::{
                CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
                CoSetProxyBlanket, CoUninitialize, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
                RPC_C_IMP_LEVEL_IMPERSONATE,
            },
            Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE},
            Variant::{VARIANT, VT_BSTR, VariantClear},
            Wmi::{
                IWbemClassObject, IWbemLocator, WBEM_E_ACCESS_DENIED, WBEM_E_INVALID_CLASS,
                WBEM_E_INVALID_NAMESPACE, WBEM_FLAG_CONNECT_USE_MAX_WAIT, WBEM_FLAG_FORWARD_ONLY,
                WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_S_FALSE, WBEM_S_TIMEDOUT, WbemLocator,
            },
        },
    },
    core::{BSTR, HRESULT, PCWSTR, w},
};
use windows_sys::Win32::{
    Foundation::FILETIME,
    System::{
        ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        Threading::{CREATE_NO_WINDOW, GetCurrentProcess, GetProcessTimes},
    },
};

const WORKER_LIMIT: Duration = Duration::from_secs(4);
const OUTPUT_LIMIT: u64 = 40 * 1024;

#[derive(Default, Deserialize, Serialize)]
pub struct QfeMetrics {
    pub cpu_ms: Option<f64>,
    pub peak_bytes: Option<usize>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum End {
    Complete,
    Unsupported,
    AccessDenied,
    QueryFailed,
    Timeout,
    RecordLimit,
    WorkerFailed,
}

#[derive(Deserialize, Serialize)]
struct Report {
    end: End,
    ids: BTreeSet<String>,
    invalid: u32,
    metrics: QfeMetrics,
}

impl Report {
    fn new(end: End) -> Self {
        Self {
            end,
            ids: BTreeSet::new(),
            invalid: 0,
            metrics: QfeMetrics::default(),
        }
    }

    fn record(&mut self, value: Option<&str>) {
        let id = value.and_then(|value| {
            let value = value.trim_ascii();
            let (prefix, number) = value.split_at_checked(2)?;
            (prefix.eq_ignore_ascii_case("KB")
                && (4..=10).contains(&number.len())
                && number.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| format!("KB{number}"))
        });
        if let Some(id) = id {
            self.ids.insert(id);
        } else {
            self.invalid += 1;
        }
    }

    fn evidence(self) -> (Source, Vec<Update>, QfeMetrics) {
        let mut source = Source::new("windows_qfe", None);
        if self.invalid > 0 {
            source.error("invalid_kb_record");
            source.errors.insert("invalid_kb_record", self.invalid);
        }
        let error = match self.end {
            End::Complete => None,
            End::Unsupported => {
                source.status = "unsupported";
                None
            }
            End::AccessDenied => Some("access_denied"),
            End::QueryFailed => Some("qfe_query_failed"),
            End::Timeout => Some("qfe_timeout"),
            End::RecordLimit => Some("record_limit"),
            End::WorkerFailed => Some("qfe_worker_failed"),
        };
        if let Some(error) = error {
            if self.ids.is_empty() && self.invalid == 0 && !matches!(self.end, End::RecordLimit) {
                source.failed(error);
            } else {
                source.error(error);
            }
        }
        let updates = self
            .ids
            .into_iter()
            .map(|kb| Update {
                source: source.id,
                kb,
                classification: "unknown",
            })
            .collect();
        (source, updates, self.metrics)
    }
}

fn reason(error: HRESULT) -> End {
    if [WBEM_E_INVALID_NAMESPACE.0, WBEM_E_INVALID_CLASS.0].contains(&error.0) {
        End::Unsupported
    } else if [E_ACCESSDENIED.0, WBEM_E_ACCESS_DENIED.0].contains(&error.0) {
        End::AccessDenied
    } else {
        End::QueryFailed
    }
}

struct Apartment;

impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: this guard exists only after a successful initialization on this thread.
        unsafe { CoUninitialize() };
    }
}

fn hotfix_id(row: &IWbemClassObject) -> Option<String> {
    let mut value = VARIANT::default();
    // SAFETY: the VARIANT starts empty, is cleared after reading, and only its active
    // BSTR member is borrowed. The provider's value is never exported directly.
    unsafe {
        let read = row.Get(w!("HotFixID"), 0, &mut value, None, None);
        let variant = &*value.Anonymous.Anonymous;
        let id = if read.is_ok() && variant.vt == VT_BSTR && variant.Anonymous.bstrVal.len() <= 32 {
            String::from_utf16(&variant.Anonymous.bstrVal).ok()
        } else {
            None
        };
        let _ = VariantClear(&mut value);
        id
    }
}

fn query() -> Result<Report, End> {
    // SAFETY: the worker owns this apartment and all interfaces are kept on its thread.
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED)
            .ok()
            .map_err(|e| reason(e.code()))?;
        let _apartment = Apartment;
        let locator: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| reason(e.code()))?;
        let empty = BSTR::new();
        let service = locator
            .ConnectServer(
                &BSTR::from(r"ROOT\CIMV2"),
                &empty,
                &empty,
                &empty,
                WBEM_FLAG_CONNECT_USE_MAX_WAIT.0,
                &empty,
                None,
            )
            .map_err(|e| reason(e.code()))?;
        CoSetProxyBlanket(
            &service,
            RPC_C_AUTHN_WINNT,
            RPC_C_AUTHZ_NONE,
            PCWSTR::null(),
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )
        .map_err(|e| reason(e.code()))?;
        let rows = service
            .ExecQuery(
                &BSTR::from("WQL"),
                &BSTR::from("SELECT HotFixID FROM Win32_QuickFixEngineering"),
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                None,
            )
            .map_err(|e| reason(e.code()))?;
        let mut report = Report::new(End::RecordLimit);
        for index in 0..=RECORD_LIMIT {
            let mut item = [None];
            let mut returned = 0;
            let result = rows.Next(2_000, &mut item, &mut returned);
            if result.0 == WBEM_S_FALSE.0 && returned == 0 {
                report.end = End::Complete;
                break;
            }
            if result.0 == WBEM_S_TIMEDOUT.0 {
                report.end = End::Timeout;
                break;
            }
            if result.is_err() || returned != 1 {
                report.end = match reason(result) {
                    End::Unsupported if index > 0 => End::QueryFailed,
                    reason => reason,
                };
                break;
            }
            if index == RECORD_LIMIT {
                break;
            }
            report.record(item[0].as_ref().and_then(hotfix_id).as_deref());
        }
        Ok(report)
    }
}

fn process_metrics() -> QfeMetrics {
    let size = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    let mut memory = PROCESS_MEMORY_COUNTERS {
        cb: size,
        ..Default::default()
    };
    let [mut created, mut exited, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: the pseudo handle and both output buffers match the requested process APIs.
    unsafe {
        let process = GetCurrentProcess();
        let ticks =
            |time: FILETIME| (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
        QfeMetrics {
            cpu_ms: (GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user)
                != 0)
                .then(|| (ticks(kernel) + ticks(user)) as f64 / 10_000.0),
            peak_bytes: (K32GetProcessMemoryInfo(process, &mut memory, size) != 0)
                .then_some(memory.PeakWorkingSetSize),
        }
    }
}

pub(super) fn worker() -> io::Result<()> {
    let mut report = query().unwrap_or_else(Report::new);
    report.metrics = process_metrics();
    Ok(serde_json::to_writer(io::stdout().lock(), &report)?)
}

fn run_worker(deadline: Instant) -> Result<Report, End> {
    let exe = std::env::current_exe().map_err(|_| End::WorkerFailed)?;
    let mut child = Command::new(exe)
        .args(["inventory", "qfe-worker"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| End::WorkerFailed)?;
    let pipe = child.stdout.take().expect("stdout was piped");
    let reader = std::thread::Builder::new().spawn(move || {
        let mut bytes = Vec::new();
        pipe.take(OUTPUT_LIMIT + 1).read_to_end(&mut bytes).ok()?;
        (bytes.len() as u64 <= OUTPUT_LIMIT)
            .then(|| serde_json::from_slice(&bytes).ok())
            .flatten()
    });
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                break if status.success() {
                    Ok(())
                } else {
                    Err(End::WorkerFailed)
                };
            }
            Ok(None) if reader.is_ok() && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10))
            }
            state => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(if matches!(state, Ok(None)) && reader.is_ok() {
                    End::Timeout
                } else {
                    End::WorkerFailed
                });
            }
        }
    };
    let report = reader.ok().and_then(|reader| reader.join().ok()).flatten();
    status?;
    report.ok_or(End::WorkerFailed)
}

pub(super) fn collect(deadline: Instant) -> (Source, Vec<Update>, QfeMetrics) {
    run_worker(deadline.min(Instant::now() + WORKER_LIMIT))
        .unwrap_or_else(Report::new)
        .evidence()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_qfe_normalizes_only_valid_kb_evidence() {
        let mut report = Report::new(End::Complete);
        for value in [
            Some(" kB1234567 "),
            Some("KB1234567"),
            Some("KB9999"),
            Some("KB-9999"),
            None,
        ] {
            report.record(value);
        }
        let (source, rows, _) = report.evidence();
        assert_eq!(source.status, "partial");
        assert_eq!(source.errors["invalid_kb_record"], 2);
        assert_eq!(
            rows.iter().map(|row| row.kb.as_str()).collect::<Vec<_>>(),
            ["KB1234567", "KB9999"]
        );
        assert!(
            rows.iter()
                .all(|row| row.source == "windows_qfe" && row.classification == "unknown")
        );
    }

    #[test]
    fn inventory_qfe_verified_empty_differs_from_timeout_and_denied() {
        let (source, rows, _) = Report::new(End::Complete).evidence();
        assert_eq!(source.status, "complete");
        assert!(rows.is_empty());
        for (end, error) in [
            (End::Timeout, "qfe_timeout"),
            (End::AccessDenied, "access_denied"),
        ] {
            let (source, rows, _) = Report::new(end).evidence();
            assert_eq!(source.status, "failed");
            assert_eq!(source.errors[error], 1);
            assert!(rows.is_empty());
        }
        let mut report = Report::new(End::Timeout);
        report.record(Some("KB12345"));
        let (source, rows, _) = report.evidence();
        assert_eq!(source.status, "partial");
        assert_eq!(rows.len(), 1);
        assert_eq!(
            Report::new(End::Unsupported).evidence().0.status,
            "unsupported"
        );
    }
}
