use beforereset::{audit_pair, Report};
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
};
fn temp() -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "reset-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::create_dir_all(&p);
    if cfg!(windows) {
        p
    } else {
        p.canonicalize().unwrap()
    }
}
fn dirs() -> (PathBuf, PathBuf, PathBuf) {
    let p = temp();
    let a = p.join("source");
    let b = p.join("backup");
    fs::create_dir(&a).unwrap();
    fs::create_dir(&b).unwrap();
    (p, a, b)
}
fn write(p: &std::path::Path, n: &str, data: &[u8]) {
    let f = p.join(n);
    if let Some(d) = f.parent() {
        fs::create_dir_all(d).unwrap()
    }
    fs::write(f, data).unwrap()
}
fn scan(a: &std::path::Path, b: &std::path::Path) -> Report {
    audit_pair(a, b, &AtomicBool::new(false), |_, _, _| {})
        .unwrap()
        .0
}
fn status(r: &Report, n: &str) -> String {
    r.rows.iter().find(|x| x.path == n).unwrap().status.clone()
}
fn cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_beforereset"))
        .args(args)
        .output()
        .unwrap()
}
#[test]
fn equal_same_volume() {
    let (p, a, b) = dirs();
    write(&a, "file", b"fixture");
    write(&b, "file", b"fixture");
    let r = scan(&a, &b);
    assert!(r.all_source_files_verified);
    #[cfg(unix)]
    assert_eq!(r.same_volume, Some(true));
    assert_eq!(status(&r, "file"), "verified");
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn missing_mismatch_extra() {
    let (p, a, b) = dirs();
    write(&a, "missing", b"x");
    write(&a, "difference", b"x");
    write(&b, "difference", b"y");
    write(&b, "extra", b"FIXTURE_SECRET_CONTENT");
    let r = scan(&a, &b);
    assert_eq!(status(&r, "missing"), "missing");
    assert_eq!(status(&r, "difference"), "mismatched");
    assert_eq!(status(&r, "extra"), "extra");
    assert!(!serde_json::to_string(&r)
        .unwrap()
        .contains("FIXTURE_SECRET_CONTENT"));
    assert!(!r.all_source_files_verified);
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn backup_extras_not_hashed() {
    let (p, a, b) = dirs();
    write(&a, "file", b"x");
    write(&b, "file", b"x");
    write(&b, "extra", b"x");
    let (mut bytes, mut last) = (0, 0);
    let r = audit_pair(&a, &b, &AtomicBool::new(false), |side, _, n| {
        if side == "Backup" {
            last = n;
            bytes = bytes.max(n)
        }
    })
    .unwrap()
    .0;
    assert_eq!(bytes, 1);
    assert_eq!(last, 1);
    assert_eq!(status(&r, "extra"), "extra");
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn excluded_redacted() {
    let (p, a, b) = dirs();
    write(&a, "ghp_FIXTURE_ONLY.txt", b"FIXTURE_SECRET_CONTENT");
    write(&b, "ghp_FIXTURE_ONLY.txt", b"FIXTURE_SECRET_CONTENT");
    write(&a, ".ssh/id_rsa", b"private");
    let (r, m) = audit_pair(&a, &b, &AtomicBool::new(false), |_, _, _| {}).unwrap();
    assert_eq!(r.counts.get("excluded"), Some(&2));
    for j in [
        serde_json::to_string(&r).unwrap(),
        serde_json::to_string(&m).unwrap(),
    ] {
        assert!(!j.contains("FIXTURE_ONLY"));
        assert!(!j.contains("FIXTURE_SECRET_CONTENT"));
        assert!(!j.contains("id_rsa"));
    }
    assert!(!r.all_source_files_verified);
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn sensitive_root() {
    let (p, a, _) = dirs();
    let root = a.join(".ssh");
    fs::create_dir(&root).unwrap();
    assert!(beforereset::snapshot(&root, &AtomicBool::new(false), |_, _| {}).is_err());
    fs::remove_dir_all(p).unwrap();
}
#[cfg(unix)]
#[test]
fn link_and_hardlink() {
    let (p, a, b) = dirs();
    write(&a, "file", b"x");
    fs::hard_link(a.join("file"), b.join("file")).unwrap();
    std::os::unix::fs::symlink(a.join("file"), a.join("link")).unwrap();
    let r = scan(&a, &b);
    assert_eq!(status(&r, "file"), "uncertain");
    assert_eq!(status(&r, "link"), "uncertain");
    fs::remove_dir_all(p).unwrap();
}
#[cfg(unix)]
#[test]
fn backup_parent_link_uncertain() {
    let (p, a, b) = dirs();
    write(&a, "dir/file", b"x");
    std::os::unix::fs::symlink(a.join("dir"), b.join("dir")).unwrap();
    let r = scan(&a, &b);
    assert_eq!(status(&r, "dir/file"), "uncertain");
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn overlap() {
    let (p, a, _) = dirs();
    let b = a.join("nested");
    fs::create_dir(&b).unwrap();
    assert!(audit_pair(&a, &b, &AtomicBool::new(false), |_, _, _| {}).is_err());
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn cancel_inside_hash() {
    let (p, a, b) = dirs();
    write(&a, "file", &vec![0; 2 * 1024 * 1024]);
    write(&b, "file", b"x");
    let c = AtomicBool::new(false);
    assert!(audit_pair(&a, &b, &c, |_, _, bytes| if bytes > 0 {
        c.store(true, Ordering::Relaxed)
    })
    .is_err());
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn snapshot_verify_cli() {
    let (p, a, b) = dirs();
    write(&a, "file", b"fixture");
    write(&b, "file", b"fixture");
    let m = p.join("manifest.json");
    let r = cli(&[
        "snapshot",
        "--source",
        a.to_str().unwrap(),
        "--output",
        m.to_str().unwrap(),
    ]);
    assert!(r.status.success(), "{:?}", r.stderr);
    let raw = fs::read_to_string(&m).unwrap();
    assert!(!raw.contains(p.to_str().unwrap()));
    let r = cli(&[
        "verify",
        "--manifest",
        m.to_str().unwrap(),
        "--backup",
        b.to_str().unwrap(),
    ]);
    assert!(r.status.success(), "{:?}", r.stderr);
    assert!(String::from_utf8_lossy(&r.stdout).contains("SHA-256 matches: YES"));
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn multiple_pairs_cli() {
    let (p, a, b) = dirs();
    write(&a, "file", b"x");
    write(&b, "file", b"x");
    let report = p.join("r.json");
    let r = cli(&[
        "audit",
        "--pair",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        "--pair",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        "--report",
        report.to_str().unwrap(),
    ]);
    assert!(r.status.success(), "{:?}", r.stderr);
    let j: serde_json::Value = serde_json::from_slice(&fs::read(report).unwrap()).unwrap();
    assert_eq!(j["pairs"].as_array().unwrap().len(), 2);
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn output_inside_or_existing() {
    let (p, a, _) = dirs();
    write(&a, "file", b"x");
    let out = a.join("manifest.json");
    let r = cli(&[
        "snapshot",
        "--source",
        a.to_str().unwrap(),
        "--output",
        out.to_str().unwrap(),
    ]);
    assert_eq!(r.status.code(), Some(2));
    assert!(!out.exists());
    let out = p.join("existing");
    fs::write(&out, b"original").unwrap();
    let r = cli(&[
        "snapshot",
        "--source",
        a.to_str().unwrap(),
        "--output",
        out.to_str().unwrap(),
    ]);
    assert_eq!(r.status.code(), Some(2));
    assert_eq!(fs::read(out).unwrap(), b"original");
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn malformed_manifest() {
    let (p, _, _) = dirs();
    let f = p.join("bad.json");
    let h = "0".repeat(64);
    fs::write(&f,format!(r#"{{"format":"beforereset-manifest-1","version":"0.1.0","files":[{{"path":"../escape","state":"hashed","size":1,"sha256":"{h}","detail":"x"}}]}}"#)).unwrap();
    assert!(beforereset::load_manifest(&f).is_err());
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn imported_secrets_excluded() {
    let (p, _, b) = dirs();
    write(&b, ".env", b"secret");
    let f = p.join("m.json");
    let h = "0".repeat(64);
    fs::write(&f,format!(r#"{{"format":"beforereset-manifest-1","version":"0.1.0","files":[{{"path":".env","state":"hashed","size":1,"sha256":"{h}","detail":"FIXTURE_SECRET_DETAIL"}}]}}"#)).unwrap();
    let r = beforereset::verify(&f, &b, &AtomicBool::new(false), |_, _| {}).unwrap();
    assert_eq!(r.counts.get("excluded"), Some(&1));
    assert!(!serde_json::to_string(&r)
        .unwrap()
        .contains("FIXTURE_SECRET_DETAIL"));
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn empty_not_verified() {
    let (p, a, b) = dirs();
    assert!(!scan(&a, &b).all_source_files_verified);
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn file_mutation() {
    let (p, a, b) = dirs();
    write(&a, "file", &vec![0; 2 * 1024 * 1024]);
    write(&b, "file", &vec![0; 2 * 1024 * 1024]);
    let mut changed = false;
    let r = audit_pair(&a, &b, &AtomicBool::new(false), |side, _, bytes| {
        if side == "Source" && bytes > 0 && !changed {
            changed = true;
            write(&a, "file", b"changed")
        }
    })
    .unwrap()
    .0;
    assert!(!r.all_source_files_verified);
    assert_eq!(status(&r, "file"), "uncertain");
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn source_changes_during_backup() {
    let (p, a, b) = dirs();
    write(&a, "file", b"fixture");
    write(&b, "file", b"fixture");
    let mut changed = false;
    let r = audit_pair(&a, &b, &AtomicBool::new(false), |side, _, bytes| {
        if side == "Backup" && bytes > 0 && !changed {
            changed = true;
            write(&a, "new", b"x")
        }
    })
    .unwrap()
    .0;
    assert!(!r.all_source_files_verified);
    assert!(r.rows.iter().any(|x| x.status == "uncertain"));
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn backup_changes_during_hash() {
    let (p, a, b) = dirs();
    write(&a, "file", b"fixture");
    write(&b, "file", b"fixture");
    let mut changed = false;
    let r = audit_pair(&a, &b, &AtomicBool::new(false), |side, _, bytes| {
        if side == "Backup" && bytes > 0 && !changed {
            changed = true;
            write(&b, "new", b"x")
        }
    })
    .unwrap()
    .0;
    assert!(!r.all_source_files_verified);
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn checklist_cli() {
    let r = cli(&["checklist"]);
    assert!(r.status.success());
    assert!(String::from_utf8_lossy(&r.stdout).contains("Game saves"));
}
#[test]
fn source_file_changes_during_backup() {
    let (p, a, b) = dirs();
    write(&a, "file", b"fixture");
    write(&b, "file", b"fixture");
    let mut changed = false;
    let r = audit_pair(&a, &b, &AtomicBool::new(false), |side, _, bytes| {
        if side == "Backup" && bytes > 0 && !changed {
            changed = true;
            write(&a, "file", b"changed-content")
        }
    })
    .unwrap()
    .0;
    assert_eq!(status(&r, "file"), "uncertain");
    assert!(!r.all_source_files_verified);
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn snapshot_sensitive_masked_reload() {
    let (p, a, b) = dirs();
    write(&a, ".env", b"secret");
    write(&a, "a", b"fixture");
    write(&b, ".env", b"secret");
    write(&b, "a", b"fixture");
    let m = beforereset::snapshot(&a, &AtomicBool::new(false), |_, _| {}).unwrap();
    let f = p.join("m.json");
    beforereset::save(&f, &m, &[a]).unwrap();
    let raw = fs::read_to_string(&f).unwrap();
    assert!(!raw.contains(".env"));
    let r = beforereset::verify(&f, &b, &AtomicBool::new(false), |_, _| {}).unwrap();
    assert_eq!(status(&r, "a"), "verified");
    assert!(!r.all_source_files_verified);
    fs::remove_dir_all(p).unwrap();
}
