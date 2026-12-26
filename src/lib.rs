pub mod fileguard;
pub mod local;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};
const MAX_ENTRIES: usize = 200000;
const MAX_DEPTH: usize = 64;
const MAX_FILE: u64 = 64 * 1024 * 1024 * 1024;
const MAX_TOTAL: u64 = 512 * 1024 * 1024 * 1024;
const MAX_JSON: u64 = 128 * 1024 * 1024;
pub const CHECKLIST:[(&str,&str);7]=[
 ("Desktop and documents","Select folders holding documents, downloads and school/work files."),
 ("Photo and video","Check local and camera folders. Cloud-only placeholders are not independent backups."),
 ("Game saves","Locate local saves/settings manually; check game-specific cloud sync separately."),
 ("Browser","Export bookmarks using the browser; this tool excludes known credential/profile stores."),
 ("Accounts and recovery","Check access and recovery methods manually. Never put passwords or recovery codes into public reports."),
 ("Other applications","Use each app's supported export and verify exported files."),
 ("Independent copy","Use a separate physical drive, disconnect after checking and open restored samples. Checksum matching is not a restore rehearsal.")];
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub path: String,
    pub state: String,
    pub size: Option<u64>,
    pub sha256: Option<String>,
    pub detail: String,
    #[serde(skip)]
    identity: Option<(u64, u64)>,
}
pub type Records = BTreeMap<String, Record>;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: String,
    pub version: String,
    pub files: Vec<Record>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Row {
    pub path: String,
    pub status: String,
    pub detail: String,
    pub size: Option<u64>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub counts: BTreeMap<String, usize>,
    pub rows: Vec<Row>,
    pub all_source_files_verified: bool,
    pub same_volume: Option<bool>,
    pub warnings: Vec<String>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Audit {
    pub version: String,
    pub pairs: Vec<Report>,
}
struct Observed {
    path: PathBuf,
    relative: String,
    metadata: fs::Metadata,
    directory: bool,
}
struct Scan {
    records: Records,
    observed: Vec<Observed>,
    volume: Option<u64>,
}
fn check(c: &AtomicBool) -> Result<(), String> {
    if c.load(Ordering::Relaxed) {
        Err("Audit cancelled".into())
    } else {
        Ok(())
    }
}
fn safe_path(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 4096
        && !s.starts_with(['/', '\\'])
        && !s.contains('\\')
        && s.as_bytes().get(1) != Some(&b':')
        && local::clean(s) == s
        && (s == "." || s.split('/').all(|c| !matches!(c, "" | "." | "..")))
}
fn sensitive_path(s: &str) -> bool {
    s.split('/').any(local::sensitive)
}
fn entry(path: &str, state: &str, detail: &str, size: Option<u64>) -> Record {
    Record {
        path: path.into(),
        state: state.into(),
        size,
        sha256: None,
        detail: detail.into(),
        identity: None,
    }
}
fn put(records: &mut Records, path: &str, state: &str, detail: &str, size: Option<u64>) {
    records.insert(path.into(), entry(path, state, detail, size));
}
fn identity(f: &File) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = f.metadata().ok()?;
        return (m.ino() != 0).then_some((m.dev(), m.ino()));
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetFileInformationByHandle(h: *mut std::ffi::c_void, i: *mut u32) -> i32;
        }
        let mut i = [0u32; 13];
        if unsafe { GetFileInformationByHandle(f.as_raw_handle(), i.as_mut_ptr()) } == 0 {
            return None;
        }
        let idx = ((i[11] as u64) << 32) | i[12] as u64;
        return (idx != 0).then_some((i[7] as u64, idx));
    }
    #[allow(unreachable_code)]
    None
}
fn volume(path: &Path, m: &fs::Metadata) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = path;
        return Some(m.dev());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let _ = m;
        let f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(0x02000000 | 0x00200000)
            .open(path)
            .ok()?;
        return identity(&f).map(|x| x.0);
    }
    #[allow(unreachable_code)]
    None
}
fn recheck(scan: &mut Scan, c: &AtomicBool) -> Result<(), String> {
    for o in &scan.observed {
        check(c)?;
        let valid = fs::symlink_metadata(&o.path).is_ok_and(|m| {
            !fileguard::linked(&m)
                && !local::offline(&m)
                && (if o.directory { m.is_dir() } else { m.is_file() })
                && fileguard::same(&o.metadata, &m)
        });
        if !valid {
            put(
                &mut scan.records,
                &o.relative,
                "uncertain",
                if o.directory {
                    "Traversed directory changed or unavailable"
                } else {
                    "File changed after hashing"
                },
                None,
            )
        }
    }
    Ok(())
}
fn scan(
    root: &Path,
    wanted: Option<&BTreeSet<String>>,
    c: &AtomicBool,
    mut progress: impl FnMut(usize, u64),
) -> Result<Scan, String> {
    let root_meta = fs::symlink_metadata(root).map_err(|_| "Folder unavailable")?;
    let mut scan = Scan {
        records: BTreeMap::new(),
        observed: vec![],
        volume: volume(root, &root_meta),
    };
    let mut stack = vec![(root.to_owned(), ".".to_string(), 0usize)];
    let mut visited = 0;
    let mut total = 0;
    let mut budget = 0u64;
    let mut buf = vec![0u8; 1024 * 1024];
    'folders: while let Some((dir, prefix, depth)) = stack.pop() {
        check(c)?;
        let m = match fs::symlink_metadata(&dir) {
            Ok(m) => m,
            Err(_) => {
                put(
                    &mut scan.records,
                    &prefix,
                    "unreadable",
                    "Directory unavailable",
                    None,
                );
                continue;
            }
        };
        if depth > MAX_DEPTH
            || fileguard::linked(&m)
            || local::offline(&m)
            || !m.is_dir()
            || !local::same_volume(&m, &root_meta)
        {
            put(
                &mut scan.records,
                &prefix,
                "uncertain",
                "Directory changed, depth limit, placeholder or different filesystem",
                None,
            );
            continue;
        }
        scan.observed.push(Observed {
            path: dir.clone(),
            relative: prefix.clone(),
            metadata: m,
            directory: true,
        });
        let list = match fs::read_dir(&dir) {
            Ok(x) => x,
            Err(_) => {
                put(
                    &mut scan.records,
                    &prefix,
                    "unreadable",
                    "Directory could not be enumerated",
                    None,
                );
                continue;
            }
        };
        for item in list {
            check(c)?;
            if visited >= MAX_ENTRIES {
                put(
                    &mut scan.records,
                    ".",
                    "uncertain",
                    "Entry limit reached; inventory incomplete",
                    None,
                );
                break 'folders;
            }
            visited += 1;
            if visited % 32 == 1 {
                progress(visited, total)
            }
            let item = match item {
                Ok(x) => x,
                Err(_) => {
                    put(
                        &mut scan.records,
                        &prefix,
                        "unreadable",
                        "Entry unavailable",
                        None,
                    );
                    continue;
                }
            };
            let name = match item.file_name().into_string() {
                Ok(x) => x,
                Err(_) => {
                    put(
                        &mut scan.records,
                        &prefix,
                        "uncertain",
                        "Non-Unicode entry omitted",
                        None,
                    );
                    continue;
                }
            };
            let rel = if prefix == "." {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if !safe_path(&rel) {
                put(
                    &mut scan.records,
                    &prefix,
                    "uncertain",
                    "Unsafe or unrepresentable relative name omitted",
                    None,
                );
                continue;
            }
            if local::sensitive(&name) {
                put(
                    &mut scan.records,
                    &rel,
                    "excluded",
                    "Known sensitive name; contents not read",
                    None,
                );
                continue;
            }
            let path = item.path();
            let m = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => {
                    put(
                        &mut scan.records,
                        &rel,
                        "unreadable",
                        "Metadata unavailable",
                        None,
                    );
                    continue;
                }
            };
            if fileguard::linked(&m) || local::offline(&m) || !local::same_volume(&m, &root_meta) {
                put(
                    &mut scan.records,
                    &rel,
                    "uncertain",
                    "Link, offline placeholder or different filesystem; not read",
                    None,
                );
                continue;
            }
            if m.is_dir() {
                stack.push((path, rel, depth + 1));
                continue;
            }
            if !m.is_file() {
                put(
                    &mut scan.records,
                    &rel,
                    "uncertain",
                    "Not a regular file; not read",
                    None,
                );
                continue;
            }
            if wanted.is_some_and(|w| !w.contains(&rel)) {
                put(
                    &mut scan.records,
                    &rel,
                    "extra_unread",
                    "No corresponding source file requires reading contents",
                    Some(m.len()),
                );
                continue;
            }
            if m.len() > MAX_FILE || budget.saturating_add(m.len()) > MAX_TOTAL {
                put(
                    &mut scan.records,
                    &rel,
                    "uncertain",
                    "Hash byte limit reached",
                    Some(m.len()),
                );
                continue;
            }
            budget += m.len();
            let result = (|| -> Result<(u64, String, (u64, u64), fs::Metadata), String> {
                let (mut f, opened) = fileguard::open_regular(&path, MAX_FILE, false)?;
                if local::offline(&opened) || !fileguard::same(&m, &opened) {
                    return Err("File changed before hashing".into());
                }
                let id = identity(&f).ok_or("File identity unavailable")?;
                let mut h = Sha256::new();
                let mut n = 0;
                while n < opened.len() {
                    check(c)?;
                    let cap = (opened.len() - n).min(buf.len() as u64) as usize;
                    let read = f
                        .read(&mut buf[..cap])
                        .map_err(|_| "File could not be read")?;
                    if read == 0 {
                        return Err("File changed during hashing".into());
                    }
                    n += read as u64;
                    total += read as u64;
                    h.update(&buf[..read]);
                    progress(visited, total);
                }
                if !fileguard::unchanged(&path, &f, &opened, n) {
                    return Err("File changed during hashing".into());
                }
                Ok((n, format!("{:x}", h.finalize()), id, opened))
            })();
            check(c)?;
            match result {
                Ok((size, digest, id, opened)) => {
                    scan.records.insert(
                        rel.clone(),
                        Record {
                            path: rel.clone(),
                            state: "hashed".into(),
                            size: Some(size),
                            sha256: Some(digest),
                            detail: String::new(),
                            identity: Some(id),
                        },
                    );
                    scan.observed.push(Observed {
                        path,
                        relative: rel,
                        metadata: opened,
                        directory: false,
                    })
                }
                Err(e) => put(&mut scan.records, &rel, "uncertain", &e, None),
            }
        }
    }
    recheck(&mut scan, c)?;
    Ok(scan)
}
fn unknown_parent(path: &str, records: &Records) -> bool {
    if records.contains_key(".") {
        return true;
    }
    let parts = path.split('/').collect::<Vec<_>>();
    (1..parts.len()).any(|i| records.contains_key(&parts[..i].join("/")))
}
pub fn compare(source: &Records, backup: &Records, same_volume: Option<bool>) -> Report {
    let mut rows = vec![];
    for (path, src) in source {
        let dest = backup.get(path);
        let (state, detail) = if src.state != "hashed" {
            (src.state.clone(), format!("Source: {}", src.detail))
        } else if unknown_parent(path, backup) {
            (
                "uncertain".into(),
                "Backup parent not fully readable/traversed or changed".into(),
            )
        } else {
            match dest {
                None => ("missing".into(), "No corresponding backup file".into()),
                Some(d) if d.state != "hashed" => {
                    (d.state.clone(), format!("Backup: {}", d.detail))
                }
                Some(d) if src.identity.is_some() && src.identity == d.identity => (
                    "uncertain".into(),
                    "Source and backup refer to same file identity (e.g. hard link)".into(),
                ),
                Some(d) if (src.size, &src.sha256) != (d.size, &d.sha256) => {
                    ("mismatched".into(), "SHA-256 or file size differs".into())
                }
                Some(_) => ("verified".into(), "SHA-256 and size match".into()),
            }
        };
        rows.push(Row {
            path: local::display(path),
            status: state,
            detail,
            size: src.size,
        });
    }
    for (path, d) in backup {
        if !source.contains_key(path) {
            rows.push(Row {
                path: local::display(path),
                status: "extra".into(),
                detail: "Only in backup; content not required".into(),
                size: d.size,
            })
        }
    }
    let mut counts = BTreeMap::new();
    for r in &rows {
        *counts.entry(r.status.clone()).or_default() += 1
    }
    let all_source_files_verified = !source.is_empty()
        && rows
            .iter()
            .filter(|r| r.status != "extra")
            .all(|r| r.status == "verified");
    let mut warnings = vec![];
    if source.is_empty() {
        warnings.push("No source files to verify; no readiness conclusion".into())
    }
    match same_volume {
        Some(true) => warnings.push(
            "Source and backup are on the same filesystem/volume. Not an independent reset backup."
                .into(),
        ),
        None => {
            warnings.push("Source device independence and current source state are unknown.".into())
        }
        _ => {}
    }
    if counts.contains_key("excluded") {
        warnings.push("Known sensitive names intentionally not read. Export appropriate non-secret data separately.".into())
    }
    warnings.push("Physical drive independence and successful application restore are not established by checksum audit.".into());
    Report {
        counts,
        rows,
        all_source_files_verified,
        same_volume,
        warnings,
    }
}
pub fn manifest(records: &Records) -> Manifest {
    let mut used = records.keys().cloned().collect::<BTreeSet<_>>();
    let mut i = 0;
    let files = records
        .values()
        .map(|r| {
            let mut r = r.clone();
            r.identity = None;
            if sensitive_path(&r.path) {
                loop {
                    i += 1;
                    let p = format!("__excluded_name_{i:06}__");
                    if used.insert(p.clone()) {
                        r.path = p;
                        break;
                    }
                }
            }
            r
        })
        .collect();
    Manifest {
        format: "beforereset-manifest-1".into(),
        version: "0.2.0".into(),
        files,
    }
}
pub fn audit_pair(
    source: &Path,
    backup: &Path,
    c: &AtomicBool,
    mut progress: impl FnMut(&str, usize, u64),
) -> Result<(Report, Manifest), String> {
    let source = local::root(source)?;
    let backup = local::root(backup)?;
    if local::overlap(&source, &backup)? {
        return Err("Source and backup must be separate, non-overlapping folders".into());
    }
    let mut s = scan(&source, None, c, |n, b| progress("Source", n, b))?;
    let wanted = s
        .records
        .iter()
        .filter(|(_, r)| r.state == "hashed")
        .map(|(p, _)| p.clone())
        .collect();
    let d = scan(&backup, Some(&wanted), c, |n, b| progress("Backup", n, b))?;
    recheck(&mut s, c)?;
    let same = s.volume.zip(d.volume).map(|(a, b)| a == b);
    Ok((compare(&s.records, &d.records, same), manifest(&s.records)))
}
pub fn snapshot(
    root: &Path,
    c: &AtomicBool,
    progress: impl FnMut(usize, u64),
) -> Result<Manifest, String> {
    let root = local::root(root)?;
    Ok(manifest(&scan(&root, None, c, progress)?.records))
}
pub fn complete(m: &Manifest) -> bool {
    !m.files.is_empty() && m.files.iter().all(|r| r.state == "hashed")
}
pub fn load_manifest(path: &Path) -> Result<Records, String> {
    if fs::symlink_metadata(path).is_ok_and(|m| local::offline(&m)) {
        return Err("Offline manifest not read".into());
    }
    let (mut f, m) = fileguard::open_regular(path, MAX_JSON, false)?;
    if local::offline(&m) {
        return Err("Offline manifest not read".into());
    }
    let mut raw = vec![];
    (&mut f)
        .take(MAX_JSON + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "Unable to read manifest")?;
    if !fileguard::unchanged(path, &f, &m, raw.len() as u64) || raw.len() as u64 > MAX_JSON {
        return Err("Manifest too large or changed".into());
    }
    let m: Manifest =
        serde_json::from_slice(&raw).map_err(|_| "Malformed or duplicate manifest field")?;
    if m.format != "beforereset-manifest-1" || m.files.len() > MAX_ENTRIES + 1 {
        return Err("Invalid manifest format or limit".into());
    }
    let mut records = Records::new();
    for mut r in m.files {
        if !safe_path(&r.path)
            || records.contains_key(&r.path)
            || !matches!(
                r.state.as_str(),
                "hashed" | "excluded" | "unreadable" | "uncertain"
            )
        {
            return Err("Invalid or duplicate relative manifest entry".into());
        }
        if r.state == "hashed" {
            if r.size.is_none()
                || !r.sha256.as_deref().is_some_and(|x| {
                    x.len() == 64
                        && x.bytes()
                            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
                })
            {
                return Err("Invalid manifest hash or size".into());
            }
            if r.path == "." || sensitive_path(&r.path) {
                r.state = "excluded".into()
            }
        }
        if r.state != "hashed" {
            r.size = None;
            r.sha256 = None
        }
        r.detail = match r.state.as_str() {
            "hashed" => "",
            "excluded" => "Known sensitive or excluded manifest entry",
            "unreadable" => "Manifest entry not readable",
            _ => "Manifest entry uncertain",
        }
        .into();
        records.insert(r.path.clone(), r);
    }
    Ok(records)
}
pub fn verify(
    saved: &Path,
    backup: &Path,
    c: &AtomicBool,
    progress: impl FnMut(usize, u64),
) -> Result<Report, String> {
    let records = load_manifest(saved)?;
    let root = local::root(backup)?;
    let wanted = records
        .iter()
        .filter(|(_, r)| r.state == "hashed")
        .map(|(p, _)| p.clone())
        .collect();
    let d = scan(&root, Some(&wanted), c, progress)?;
    Ok(compare(&records, &d.records, None))
}
pub fn save<T: Serialize>(path: &Path, value: &T, roots: &[PathBuf]) -> Result<(), String> {
    for root in roots {
        local::root(root)?;
        local::outside(root, path)?
    }
    local::save(value, path, MAX_JSON)
}
