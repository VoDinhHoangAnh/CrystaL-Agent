use super::{RECORD_LIMIT, Source, Update};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    io::{self, Read},
    os::windows::io::AsRawHandle,
    os::windows::process::CommandExt,
    process::{Child, Command, Stdio},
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
    Foundation::{CloseHandle, FILETIME},
    System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    },
    System::{
        ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        Threading::{CREATE_NO_WINDOW, GetCurrentProcess, GetProcessTimes},
    },
};

const WORKER_LIMIT: Duration = Duration::from_secs(4);
const ENUMERATION_WAIT: Duration = Duration::from_millis(750);
const MAX_CONSECUTIVE_ENUMERATION_TIMEOUTS: u8 = 2;
const WORKER_CLEANUP_LIMIT: Duration = Duration::from_millis(500);
const OUTPUT_LIMIT: u64 = 40 * 1024;

#[derive(Default, Deserialize, Serialize)]
pub struct QfeMetrics {
    pub cpu_ms: Option<f64>,
    pub peak_bytes: Option<usize>,
    pub failure_stage: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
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

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Stage {
    ComInitialization,
    WmiLocatorCreate,
    WmiConnect,
    ProxySecurity,
    WmiQuery,
    WmiEnumeration,
    WmiEnumerationTimeout,
    RecordLimit,
    WorkerLaunch,
    WorkerJob,
    WorkerReader,
    WorkerDeadline,
    WorkerExit,
    WorkerOutput,
    WorkerCleanup,
}

impl Stage {
    fn as_str(self) -> &'static str {
        match self {
            Self::ComInitialization => "com_initialization",
            Self::WmiLocatorCreate => "wmi_locator_create",
            Self::WmiConnect => "wmi_connect",
            Self::ProxySecurity => "proxy_security",
            Self::WmiQuery => "wmi_query",
            Self::WmiEnumeration => "wmi_enumeration",
            Self::WmiEnumerationTimeout => "wmi_enumeration_timeout",
            Self::RecordLimit => "record_limit",
            Self::WorkerLaunch => "worker_launch",
            Self::WorkerJob => "worker_job",
            Self::WorkerReader => "worker_reader",
            Self::WorkerDeadline => "worker_deadline",
            Self::WorkerExit => "worker_exit",
            Self::WorkerOutput => "worker_output",
            Self::WorkerCleanup => "worker_cleanup",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Failure {
    end: End,
    stage: Stage,
}

impl Failure {
    fn new(end: End, stage: Stage) -> Self {
        Self { end, stage }
    }
}

#[derive(Deserialize, Serialize)]
struct Report {
    end: End,
    stage: Option<Stage>,
    ids: BTreeSet<String>,
    invalid: u32,
    metrics: QfeMetrics,
}

impl Report {
    fn new(end: End) -> Self {
        Self {
            end,
            stage: None,
            ids: BTreeSet::new(),
            invalid: 0,
            metrics: QfeMetrics::default(),
        }
    }

    fn failed(failure: Failure) -> Self {
        let mut report = Self::new(failure.end);
        report.stage = Some(failure.stage);
        report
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
        let mut metrics = self.metrics;
        metrics.failure_stage = self.stage.map(Stage::as_str).map(str::to_owned);
        (source, updates, metrics)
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NextAction {
    Complete,
    RetryTimeout,
    Record,
    Timeout,
    Invalid,
    Failed,
}

fn classify_next(result: i32, returned: u32, consecutive_timeouts: &mut u8) -> NextAction {
    if result == WBEM_S_FALSE.0 && returned == 0 {
        return NextAction::Complete;
    }
    if result == WBEM_S_TIMEDOUT.0 {
        if returned == 1 {
            *consecutive_timeouts = 0;
            return NextAction::Record;
        }
        if returned != 0 {
            return NextAction::Invalid;
        }
        *consecutive_timeouts = consecutive_timeouts.saturating_add(1);
        return if *consecutive_timeouts <= MAX_CONSECUTIVE_ENUMERATION_TIMEOUTS {
            NextAction::RetryTimeout
        } else {
            NextAction::Timeout
        };
    }
    if result < 0 {
        return NextAction::Failed;
    }
    if returned == 1 {
        *consecutive_timeouts = 0;
        NextAction::Record
    } else {
        NextAction::Invalid
    }
}

fn query() -> Result<Report, Failure> {
    // SAFETY: the worker owns this apartment and all interfaces are kept on its thread.
    unsafe {
        if let Err(error) = CoInitializeEx(None, COINIT_MULTITHREADED).ok() {
            return Err(Failure::new(reason(error.code()), Stage::ComInitialization));
        }
        let _apartment = Apartment;
        let locator: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)
            .map_err(|error| Failure::new(reason(error.code()), Stage::WmiLocatorCreate))?;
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
            .map_err(|error| Failure::new(reason(error.code()), Stage::WmiConnect))?;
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
        .map_err(|error| Failure::new(reason(error.code()), Stage::ProxySecurity))?;
        let rows = service
            .ExecQuery(
                &BSTR::from("WQL"),
                &BSTR::from("SELECT HotFixID FROM Win32_QuickFixEngineering"),
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                None,
            )
            .map_err(|error| Failure::new(reason(error.code()), Stage::WmiQuery))?;
        let mut report = Report::new(End::Complete);
        let mut consecutive_timeouts = 0;
        let mut rows_seen = 0;
        loop {
            let mut item = [None];
            let mut returned = 0u32;
            let result = rows.Next(
                ENUMERATION_WAIT.as_millis() as i32,
                &mut item,
                &mut returned,
            );
            match classify_next(result.0, returned, &mut consecutive_timeouts) {
                NextAction::Complete => break,
                NextAction::RetryTimeout => std::thread::sleep(Duration::from_millis(25)),
                NextAction::Timeout => {
                    report.end = End::Timeout;
                    report.stage = Some(Stage::WmiEnumerationTimeout);
                    break;
                }
                NextAction::Failed => {
                    report.end = match reason(result) {
                        End::Unsupported if rows_seen > 0 => End::QueryFailed,
                        end => end,
                    };
                    report.stage = Some(Stage::WmiEnumeration);
                    break;
                }
                NextAction::Invalid => {
                    report.end = End::QueryFailed;
                    report.stage = Some(Stage::WmiEnumeration);
                    break;
                }
                NextAction::Record => {
                    if rows_seen == RECORD_LIMIT {
                        report.end = End::RecordLimit;
                        report.stage = Some(Stage::RecordLimit);
                        break;
                    }
                    report.record(item[0].as_ref().and_then(hotfix_id).as_deref());
                    rows_seen += 1;
                }
            }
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
            failure_stage: None,
        }
    }
}

pub(super) fn worker() -> io::Result<()> {
    let mut report = query().unwrap_or_else(Report::failed);
    report.metrics = process_metrics();
    Ok(serde_json::to_writer(io::stdout().lock(), &report)?)
}

trait WorkerControl {
    fn poll(&mut self) -> io::Result<Option<bool>>;
    fn terminate(&mut self) -> io::Result<()>;
}

struct WorkerJob(windows_sys::Win32::Foundation::HANDLE);

impl WorkerJob {
    fn new() -> io::Result<Self> {
        // SAFETY: null attributes and name create a private unnamed Job Object.
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::other("job_object_create_failed"));
        }
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: the structure and size match JobObjectExtendedLimitInformation.
        let configured = unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if configured == 0 {
            // SAFETY: handle was returned by CreateJobObjectW and is owned here.
            unsafe { CloseHandle(handle) };
            return Err(io::Error::other("job_object_configure_failed"));
        }
        Ok(Self(handle))
    }

    fn assign(&self, child: &Child) -> io::Result<()> {
        // SAFETY: both handles are live; Job Object assignment does not transfer ownership.
        let assigned = unsafe { AssignProcessToJobObject(self.0, child.as_raw_handle() as _) };
        if assigned == 0 {
            return Err(io::Error::other("job_object_assign_failed"));
        }
        Ok(())
    }
}

impl Drop for WorkerJob {
    fn drop(&mut self) {
        // SAFETY: this private Job Object handle is closed exactly once. The configured
        // KILL_ON_JOB_CLOSE limit terminates any QFE worker still assigned to it.
        unsafe { CloseHandle(self.0) };
    }
}

impl WorkerControl for std::process::Child {
    fn poll(&mut self) -> io::Result<Option<bool>> {
        self.try_wait()
            .map(|status| status.map(|status| status.success()))
    }

    fn terminate(&mut self) -> io::Result<()> {
        self.kill()
    }
}

fn terminate_child(child: &mut impl WorkerControl) -> bool {
    let deadline = Instant::now() + WORKER_CLEANUP_LIMIT;
    loop {
        match child.poll() {
            Ok(Some(_)) => return true,
            Ok(None) | Err(_) => {
                let _ = child.terminate();
            }
        }
        if Instant::now() >= deadline {
            return matches!(child.poll(), Ok(Some(_)));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn wait_for_child(child: &mut impl WorkerControl, deadline: Instant) -> Result<(), Failure> {
    loop {
        match child.poll() {
            Ok(Some(true)) => return Ok(()),
            Ok(Some(false)) => return Err(Failure::new(End::WorkerFailed, Stage::WorkerExit)),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => {
                if !terminate_child(child) {
                    return Err(Failure::new(End::WorkerFailed, Stage::WorkerCleanup));
                }
                return Err(Failure::new(End::Timeout, Stage::WorkerDeadline));
            }
            Err(_) => {
                if !terminate_child(child) {
                    return Err(Failure::new(End::WorkerFailed, Stage::WorkerCleanup));
                }
                return Err(Failure::new(End::WorkerFailed, Stage::WorkerExit));
            }
        }
    }
}

fn run_worker(deadline: Instant) -> Result<Report, Failure> {
    let exe = std::env::current_exe()
        .map_err(|_| Failure::new(End::WorkerFailed, Stage::WorkerLaunch))?;
    let job = WorkerJob::new().map_err(|_| Failure::new(End::WorkerFailed, Stage::WorkerJob))?;
    let mut child = Command::new(exe)
        .args(["inventory", "qfe-worker"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Failure::new(End::WorkerFailed, Stage::WorkerLaunch))?;
    if job.assign(&child).is_err() {
        let stopped = terminate_child(&mut child);
        return Err(Failure::new(
            End::WorkerFailed,
            if stopped {
                Stage::WorkerJob
            } else {
                Stage::WorkerCleanup
            },
        ));
    }
    let Some(pipe) = child.stdout.take() else {
        let stopped = terminate_child(&mut child);
        return Err(Failure::new(
            End::WorkerFailed,
            if stopped {
                Stage::WorkerOutput
            } else {
                Stage::WorkerCleanup
            },
        ));
    };
    let reader = match std::thread::Builder::new().spawn(move || {
        let mut bytes = Vec::new();
        pipe.take(OUTPUT_LIMIT + 1).read_to_end(&mut bytes).ok()?;
        (bytes.len() as u64 <= OUTPUT_LIMIT)
            .then(|| serde_json::from_slice(&bytes).ok())
            .flatten()
    }) {
        Ok(reader) => reader,
        Err(_) => {
            let stopped = terminate_child(&mut child);
            return Err(Failure::new(
                End::WorkerFailed,
                if stopped {
                    Stage::WorkerReader
                } else {
                    Stage::WorkerCleanup
                },
            ));
        }
    };
    if let Err(failure) = wait_for_child(&mut child, deadline) {
        if failure.stage != Stage::WorkerCleanup {
            let _ = reader.join();
        }
        return Err(failure);
    }
    reader
        .join()
        .map_err(|_| Failure::new(End::WorkerFailed, Stage::WorkerOutput))?
        .ok_or_else(|| Failure::new(End::WorkerFailed, Stage::WorkerOutput))
}

pub(super) fn collect(deadline: Instant) -> (Source, Vec<Update>, QfeMetrics) {
    run_worker(deadline.min(Instant::now() + WORKER_LIMIT))
        .unwrap_or_else(Report::failed)
        .evidence()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MockWorker {
        running: bool,
        terminate_calls: u32,
        poll_calls: u32,
    }

    impl WorkerControl for MockWorker {
        fn poll(&mut self) -> io::Result<Option<bool>> {
            self.poll_calls += 1;
            Ok((!self.running).then_some(true))
        }

        fn terminate(&mut self) -> io::Result<()> {
            self.terminate_calls += 1;
            self.running = false;
            Ok(())
        }
    }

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

    #[test]
    fn inventory_qfe_enumeration_completes_after_a_valid_row() {
        let mut timeouts = 0;
        assert_eq!(classify_next(0, 1, &mut timeouts), NextAction::Record);
        assert_eq!(
            classify_next(WBEM_S_FALSE.0, 0, &mut timeouts),
            NextAction::Complete
        );
        assert_eq!(timeouts, 0);
    }

    #[test]
    fn inventory_qfe_continues_after_transient_enumeration_timeout() {
        let mut timeouts = 0;
        assert_eq!(
            classify_next(WBEM_S_TIMEDOUT.0, 0, &mut timeouts),
            NextAction::RetryTimeout
        );
        assert_eq!(
            classify_next(WBEM_S_TIMEDOUT.0, 0, &mut timeouts),
            NextAction::RetryTimeout
        );
        assert_eq!(classify_next(0, 1, &mut timeouts), NextAction::Record);
        assert_eq!(
            classify_next(WBEM_S_FALSE.0, 0, &mut timeouts),
            NextAction::Complete
        );
    }

    #[test]
    fn inventory_qfe_persistent_timeout_is_bounded_and_partial_rows_survive() {
        let mut timeouts = 0;
        let mut report = Report::new(End::Complete);
        report.record(Some("KB1234567"));
        assert_eq!(
            classify_next(WBEM_S_TIMEDOUT.0, 0, &mut timeouts),
            NextAction::RetryTimeout
        );
        assert_eq!(
            classify_next(WBEM_S_TIMEDOUT.0, 0, &mut timeouts),
            NextAction::RetryTimeout
        );
        assert_eq!(
            classify_next(WBEM_S_TIMEDOUT.0, 0, &mut timeouts),
            NextAction::Timeout
        );
        report.end = End::Timeout;
        report.stage = Some(Stage::WmiEnumerationTimeout);
        let (source, updates, metrics) = report.evidence();
        assert_eq!(source.status, "partial");
        assert_eq!(source.errors["qfe_timeout"], 1);
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].kb, "KB1234567");
        assert_eq!(
            metrics.failure_stage.as_deref(),
            Some("wmi_enumeration_timeout")
        );
    }

    #[test]
    fn inventory_qfe_partial_object_returned_with_timeout_is_not_discarded() {
        let mut timeouts = 0;
        assert_eq!(
            classify_next(WBEM_S_TIMEDOUT.0, 1, &mut timeouts),
            NextAction::Record
        );
        assert_eq!(timeouts, 0);
    }

    #[test]
    fn inventory_qfe_worker_deadline_kills_and_reaps_child() {
        let mut worker = MockWorker {
            running: true,
            ..Default::default()
        };
        let failure = wait_for_child(&mut worker, Instant::now()).unwrap_err();
        assert_eq!(failure, Failure::new(End::Timeout, Stage::WorkerDeadline));
        assert_eq!(worker.terminate_calls, 1);
        assert!(!worker.running);
        assert!(worker.poll_calls >= 2);
    }

    #[test]
    fn inventory_qfe_worker_uses_a_kill_on_close_job() {
        let job = WorkerJob::new().expect("Windows should create an unnamed worker Job Object");
        assert!(!job.0.is_null());
    }

    #[test]
    fn inventory_qfe_continuations_fit_inside_worker_and_global_budgets() {
        let maximum_enumeration = ENUMERATION_WAIT
            * u32::from(MAX_CONSECUTIVE_ENUMERATION_TIMEOUTS + 1)
            + Duration::from_millis(25 * u64::from(MAX_CONSECUTIVE_ENUMERATION_TIMEOUTS));
        assert!(maximum_enumeration < WORKER_LIMIT);
        assert!(WORKER_LIMIT + WORKER_CLEANUP_LIMIT < super::super::COLLECT_BUDGET);
    }

    #[test]
    fn inventory_qfe_stage_identifies_denied_and_unsupported_sources() {
        let denied = Report::failed(Failure::new(End::AccessDenied, Stage::WmiConnect));
        let (source, updates, metrics) = denied.evidence();
        assert_eq!(source.status, "failed");
        assert_eq!(source.errors["access_denied"], 1);
        assert!(updates.is_empty());
        assert_eq!(metrics.failure_stage.as_deref(), Some("wmi_connect"));

        let unsupported = Report::failed(Failure::new(End::Unsupported, Stage::WmiQuery));
        let (source, updates, metrics) = unsupported.evidence();
        assert_eq!(source.status, "unsupported");
        assert!(updates.is_empty());
        assert_eq!(metrics.failure_stage.as_deref(), Some("wmi_query"));
    }
}
