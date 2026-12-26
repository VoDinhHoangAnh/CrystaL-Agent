use super::{
    Os, RECORD_LIMIT, Software, Source, Unresolved, Update, safe_text, sha256, software, unresolved,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    mem::{size_of, size_of_val},
    ptr::{null, null_mut},
    time::Instant,
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA,
        ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, FILETIME, HANDLE,
    },
    Security::{GetLengthSid, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser},
    System::{
        LibraryLoader::{GetModuleHandleW, GetProcAddress},
        Registry::{
            HKEY, HKEY_LOCAL_MACHINE, KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE, KEY_WOW64_32KEY,
            KEY_WOW64_64KEY, REG_OPTION_OPEN_LINK, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegCloseKey,
            RegEnumKeyExW, RegGetValueW, RegOpenCurrentUser, RegOpenKeyExW, RegQueryInfoKeyW,
        },
        SystemInformation::{
            GetNativeSystemInfo, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64,
            IMAGE_FILE_MACHINE_I386, PROCESSOR_ARCHITECTURE_AMD64, PROCESSOR_ARCHITECTURE_ARM64,
            PROCESSOR_ARCHITECTURE_INTEL, SYSTEM_INFO,
        },
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

const UNINSTALL: &str = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: Key owns a handle returned by a successful registry open.
        unsafe { RegCloseKey(self.0) };
    }
}

fn error_code(status: u32) -> &'static str {
    match status {
        ERROR_ACCESS_DENIED => "access_denied",
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => "missing",
        ERROR_MORE_DATA => "value_limit",
        _ => "read_error",
    }
}

fn open(parent: HKEY, path: &str, access: u32) -> Result<Key, &'static str> {
    let path: Vec<_> = path.encode_utf16().chain([0]).collect();
    let mut result = null_mut();
    // SAFETY: path is terminated and result is writable. The caller provides a valid root handle.
    let status = unsafe {
        RegOpenKeyExW(
            parent,
            path.as_ptr(),
            REG_OPTION_OPEN_LINK,
            access,
            &mut result,
        )
    };
    (status == ERROR_SUCCESS)
        .then_some(())
        .ok_or_else(|| error_code(status))?;
    Ok(Key(result))
}

impl Key {
    fn stamp(&self) -> Result<(u32, u64), &'static str> {
        let mut time = FILETIME::default();
        let mut count = 0;
        // SAFETY: the key is open and the selected outputs are writable.
        let status = unsafe {
            RegQueryInfoKeyW(
                self.0,
                null_mut(),
                null_mut(),
                null(),
                &mut count,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut time,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(error_code(status));
        }
        Ok((
            count,
            (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime),
        ))
    }

    fn text(&self, name: &str) -> Result<Option<String>, &'static str> {
        let name: Vec<_> = name.encode_utf16().chain([0]).collect();
        let mut data = [0u16; 257];
        let mut size = size_of_val(&data) as u32;
        // SAFETY: name is terminated and size is the byte capacity of data.
        let status = unsafe {
            RegGetValueW(
                self.0,
                null(),
                name.as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                data.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(error_code(status));
        }
        if size < 2 || !size.is_multiple_of(2) || size as usize > size_of_val(&data) {
            return Err("invalid_metadata");
        }
        let units = &data[..size as usize / 2];
        let value = String::from_utf16(units.strip_suffix(&[0]).ok_or("invalid_metadata")?)
            .map_err(|_| "invalid_metadata")?;
        if value.trim().is_empty() {
            return Ok(None);
        }
        if !safe_text(&value) {
            return Err("invalid_metadata");
        }
        Ok(Some(value))
    }

    fn dword(&self, name: &str) -> Result<Option<u32>, &'static str> {
        let name: Vec<_> = name.encode_utf16().chain([0]).collect();
        let mut value = 0u32;
        let mut size = size_of::<u32>() as u32;
        // SAFETY: name is terminated and value has the declared byte capacity.
        let status = unsafe {
            RegGetValueW(
                self.0,
                null(),
                name.as_ptr(),
                RRF_RT_REG_DWORD,
                null_mut(),
                (&mut value as *mut u32).cast(),
                &mut size,
            )
        };
        match status {
            ERROR_SUCCESS if size == size_of::<u32>() as u32 => Ok(Some(value)),
            ERROR_SUCCESS => Err("invalid_metadata"),
            ERROR_FILE_NOT_FOUND => Ok(None),
            _ => Err(error_code(status)),
        }
    }
}

fn observed<T>(result: Result<Option<T>, &'static str>, source: &mut Source) -> Option<T> {
    match result {
        Ok(value) => value,
        Err(error) => {
            source.error(error);
            None
        }
    }
}

fn current_user(agent: &str) -> Result<String, &'static str> {
    let mut handle = null_mut();
    // SAFETY: current-process pseudo handle and writable output token handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) } == 0 {
        return Err("user_identity_unavailable");
    }
    let mut bytes = [0usize; 32];
    let mut size = 0;
    // SAFETY: buffer is aligned for TOKEN_USER and larger than TOKEN_USER plus a maximum SID.
    let success = unsafe {
        let result = GetTokenInformation(
            handle,
            TokenUser,
            bytes.as_mut_ptr().cast(),
            size_of_val(&bytes) as u32,
            &mut size,
        );
        CloseHandle(handle);
        result
    };
    if success == 0
        || (size as usize) < size_of::<TOKEN_USER>()
        || size as usize > size_of_val(&bytes)
    {
        return Err("user_identity_unavailable");
    }
    // SAFETY: GetTokenInformation initialized the TOKEN_USER header. The SID points within
    // the same buffer and Windows returned a valid TokenUser SID.
    let sid = unsafe {
        let sid = (*bytes.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize)
    };
    let mut scoped = format!("crystal-user-v1\0{agent}\0").into_bytes();
    scoped.extend_from_slice(sid);
    sha256(&scoped).map_err(|_| "user_identity_unavailable")
}

fn architecture() -> Option<&'static str> {
    // SAFETY: kernel32 is already loaded in this process. The names are terminated.
    let api = unsafe {
        let kernel = GetModuleHandleW(windows_sys::w!("kernel32.dll"));
        if kernel.is_null() {
            None
        } else {
            GetProcAddress(kernel, c"IsWow64Process2".as_ptr().cast())
        }
    };
    if let Some(api) = api {
        type IsWow64Process2 =
            unsafe extern "system" fn(HANDLE, *mut u16, *mut u16) -> windows_sys::core::BOOL;
        let mut process = 0;
        let mut native = 0;
        // SAFETY: the exact named export has this ABI and writes the two machine identifiers.
        let success = unsafe {
            let query: IsWow64Process2 = std::mem::transmute(api);
            query(GetCurrentProcess(), &mut process, &mut native)
        };
        return match native {
            IMAGE_FILE_MACHINE_AMD64 if success != 0 => Some("x64"),
            IMAGE_FILE_MACHINE_ARM64 if success != 0 => Some("arm64"),
            IMAGE_FILE_MACHINE_I386 if success != 0 => Some("x86"),
            _ => None,
        };
    }

    let mut info = SYSTEM_INFO::default();
    // SAFETY: Windows initializes the writable SYSTEM_INFO using its processor architecture field.
    let native = unsafe {
        GetNativeSystemInfo(&mut info);
        info.Anonymous.Anonymous.wProcessorArchitecture
    };
    match native {
        PROCESSOR_ARCHITECTURE_AMD64 => Some("x64"),
        PROCESSOR_ARCHITECTURE_ARM64 => Some("arm64"),
        PROCESSOR_ARCHITECTURE_INTEL => Some("x86"),
        _ => None,
    }
}

fn read_os() -> (Source, Os) {
    let mut source = Source::new("windows_os", None);
    let mut os = Os {
        architecture: architecture(),
        ..Os::default()
    };
    let key = match open(
        HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
        KEY_QUERY_VALUE | KEY_WOW64_64KEY,
    ) {
        Ok(key) => key,
        Err(error) => {
            source.failed(error);
            return (source, os);
        }
    };
    let before = key.stamp();
    os.edition = observed(key.text("EditionID"), &mut source);
    os.display_version = observed(key.text("DisplayVersion"), &mut source)
        .or_else(|| observed(key.text("ReleaseId"), &mut source));
    os.major = observed(key.dword("CurrentMajorVersionNumber"), &mut source);
    os.minor = observed(key.dword("CurrentMinorVersionNumber"), &mut source);
    os.build =
        observed(key.text("CurrentBuildNumber"), &mut source).and_then(|value| value.parse().ok());
    os.ubr = observed(key.dword("UBR"), &mut source);
    if before.is_err() || key.stamp() != before {
        source.error("source_changed");
    }
    if os.edition.is_none()
        || os.display_version.is_none()
        || os.major.is_none()
        || os.minor.is_none()
        || os.build.is_none()
        || os.ubr.is_none()
        || os.architecture.is_none()
    {
        source.error("os_fields_incomplete");
    }
    (source, os)
}

fn kb(value: &str) -> Option<String> {
    let value = value
        .strip_prefix("KB")
        .or_else(|| value.strip_prefix("kb"))?;
    if !(4..=10).contains(&value.len()) || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some(format!("KB{value}"))
}

fn update(
    source: &Source,
    locator: &str,
    name: &str,
    publisher: Option<&str>,
    release: Option<&str>,
) -> Option<Update> {
    if source.user_context.is_some() {
        return None;
    }
    let exact = kb(locator);
    let is_microsoft =
        publisher.is_some_and(|value| value.trim().eq_ignore_ascii_case("Microsoft Corporation"));
    let article = exact.or_else(|| {
        let (_, ending) = name.trim_end().rsplit_once(" (")?;
        kb(ending.strip_suffix(')')?)
    })?;
    let classification = match release.map(str::trim) {
        Some(value) if value.eq_ignore_ascii_case("Security Update") => "security",
        Some(value)
            if ["Update", "Hotfix", "Update Rollup", "Critical Update"]
                .iter()
                .any(|kind| value.eq_ignore_ascii_case(kind)) =>
        {
            "other"
        }
        _ if is_microsoft && kb(locator).is_some() => "unknown",
        _ => return None,
    };
    if !is_microsoft && kb(locator).is_none() {
        return None;
    }
    Some(Update {
        source: source.id,
        kb: article,
        classification,
    })
}

#[derive(Default)]
struct Records {
    software: BTreeMap<String, Software>,
    updates: BTreeSet<Update>,
    unresolved: BTreeMap<String, Unresolved>,
}

fn scan_view(
    root: Result<Key, &'static str>,
    view: u32,
    mut source: Source,
    agent: &str,
    deadline: Instant,
) -> io::Result<(Source, Records)> {
    let mut records = Records::default();
    let root = match root {
        Ok(root) => root,
        Err(error) => {
            source.failed(error);
            source.enumeration = Some("failed");
            return Ok((source, records));
        }
    };
    let before = root.stamp();
    let mut enumeration = "partial";
    let mut visited = BTreeSet::new();
    for index in 0..=RECORD_LIMIT {
        if Instant::now() >= deadline {
            source.error("time_limit");
            enumeration = "resource_limited";
            break;
        }
        let mut name = [0u16; 256];
        let mut size = name.len() as u32;
        // SAFETY: name is writable for size UTF-16 units and the root is open.
        let status = unsafe {
            RegEnumKeyExW(
                root.0,
                index,
                name.as_mut_ptr(),
                &mut size,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            if enumeration == "partial"
                && !source.errors.contains_key("invalid_locator")
                && !source.errors.contains_key("duplicate_slot")
            {
                enumeration = "complete";
            }
            break;
        }
        if index == RECORD_LIMIT {
            source.error("record_limit");
            enumeration = "resource_limited";
            break;
        }
        if status != ERROR_SUCCESS {
            source.error(error_code(status));
            break;
        }
        let Ok(locator) = String::from_utf16(&name[..size as usize]) else {
            source.error("invalid_locator");
            continue;
        };
        let placeholder = |reason| unresolved(agent, &source, &locator, reason);
        let observed_slot = placeholder("metadata_unreadable")?;
        if !visited.insert(observed_slot.slot_id.clone()) {
            let row = placeholder("duplicate_slot")?;
            source.error("duplicate_slot");
            records.software.remove(&row.slot_id);
            records.unresolved.insert(row.slot_id.clone(), row);
            continue;
        }
        let key = match open(root.0, &locator, KEY_QUERY_VALUE | view) {
            Ok(key) => key,
            Err(error) => {
                source.error(error);
                records
                    .unresolved
                    .insert(observed_slot.slot_id.clone(), observed_slot);
                continue;
            }
        };
        let child_before = key.stamp();
        let name_result = key.text("DisplayName");
        let publisher_result = key.text("Publisher");
        let version_result = key.text("DisplayVersion");
        let release_result = if source.user_context.is_none() {
            key.text("ReleaseType")
        } else {
            Ok(None)
        };
        let metadata_unreadable = [
            &name_result,
            &publisher_result,
            &version_result,
            &release_result,
        ]
        .iter()
        .any(|result| result.is_err());
        let name = observed(name_result, &mut source);
        let publisher = observed(publisher_result, &mut source);
        let raw_version = observed(version_result, &mut source);
        let release = observed(release_result, &mut source);
        if child_before.is_err() || key.stamp() != child_before {
            source.error("source_changed");
            let mut row = observed_slot;
            row.reason = "registration_changed";
            records.unresolved.insert(row.slot_id.clone(), row);
            continue;
        }
        if let Some(item) = update(
            &source,
            &locator,
            name.as_deref().unwrap_or_default(),
            publisher.as_deref(),
            release.as_deref(),
        ) {
            records.updates.insert(item);
        } else if metadata_unreadable {
            records
                .unresolved
                .insert(observed_slot.slot_id.clone(), observed_slot);
        } else if let Some(name) = name {
            let row = software(agent, &source, &locator, name, publisher, raw_version)?;
            records.software.insert(row.slot_id.clone(), row);
        } else {
            source.error("missing_display_name");
            let mut row = observed_slot;
            row.reason = "missing_display_name";
            records.unresolved.insert(row.slot_id.clone(), row);
        }
    }
    if before.is_err()
        || root.stamp() != before
        || (enumeration == "complete"
            && before.is_ok_and(|(count, _)| count as usize != visited.len()))
    {
        source.error("source_changed");
        if enumeration == "complete" {
            enumeration = "partial";
        }
    }
    if enumeration == "partial" && visited.is_empty() {
        source.status = "failed";
        enumeration = "failed";
    }
    source.enumeration = Some(enumeration);
    Ok((source, records))
}

pub(super) type Collection = (Os, Vec<Source>, Vec<Software>, Vec<Update>, Vec<Unresolved>);

pub(super) fn collect(agent: &str, deadline: Instant) -> io::Result<Collection> {
    let (os_source, os) = read_os();
    let mut sources = vec![os_source];
    let mut software = Vec::new();
    let mut updates = Vec::new();
    let mut unresolved = Vec::new();
    for (id, view) in [
        ("registry_machine_32", KEY_WOW64_32KEY),
        ("registry_machine_64", KEY_WOW64_64KEY),
    ] {
        let mut source = Source::new(id, None);
        if os.architecture == Some("x86") && view == KEY_WOW64_64KEY {
            source.status = "not_applicable";
            source.enumeration = Some("not_applicable");
            sources.push(source);
            continue;
        }
        let (status, records) = scan_view(
            open(
                HKEY_LOCAL_MACHINE,
                UNINSTALL,
                KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS | view,
            ),
            view,
            source,
            agent,
            deadline,
        )?;
        sources.push(status);
        software.extend(records.software.into_values());
        updates.extend(records.updates);
        unresolved.extend(records.unresolved.into_values());
    }
    match current_user(agent) {
        Ok(context) => {
            let source = Source::new("registry_user", Some(context));
            let mut current = null_mut();
            // SAFETY: RegOpenCurrentUser writes an owned key for the current token.
            let status = unsafe {
                RegOpenCurrentUser(KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS, &mut current)
            };
            let root = if status == ERROR_SUCCESS {
                Ok(Key(current))
            } else {
                Err(error_code(status))
            };
            let root = root
                .and_then(|root| open(root.0, UNINSTALL, KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS));
            let (status, records) = scan_view(root, 0, source, agent, deadline)?;
            sources.push(status);
            software.extend(records.software.into_values());
            unresolved.extend(records.unresolved.into_values());
        }
        Err(error) => {
            let mut source = Source::new("registry_user", None);
            source.failed(error);
            source.enumeration = Some("failed");
            sources.push(source);
        }
    }
    let mut appx = Source::new("appx_msix", None);
    appx.status = "unsupported";
    sources.push(appx);
    Ok((os, sources, software, updates, unresolved))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_windows_update_evidence_is_scoped() {
        let machine = Source::new("registry_machine_64", None);
        let user = Source::new("registry_user", Some("a".repeat(64)));
        let name = "Security Update for Windows (KB1234567)";
        let publisher = Some("Microsoft Corporation");
        assert_eq!(
            update(
                &machine,
                "Synthetic",
                name,
                publisher,
                Some("Security Update")
            )
            .unwrap()
            .classification,
            "security"
        );
        assert_eq!(
            update(&machine, "kb1234567", "", publisher, None)
                .unwrap()
                .kb,
            "KB1234567"
        );
        assert!(update(&user, "KB1234567", name, publisher, Some("Security Update")).is_none());
        assert!(
            update(
                &machine,
                "Synthetic",
                name,
                Some("Unknown vendor"),
                Some("Security Update")
            )
            .is_none()
        );
        assert_eq!(kb("KB1234567-extra"), None);
    }
}
