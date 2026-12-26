use moveguard::{scan, Options, Report};
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
};
fn temp() -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "moveguard-{}-{:?}",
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
    let t = p.join("library with spaces");
    let s = p.join("project");
    fs::create_dir(&t).unwrap();
    fs::create_dir(&s).unwrap();
    fs::write(t.join("file.dat"), b"FIXTURE_CONTENT").unwrap();
    (p, t, s)
}
fn run(t: &std::path::Path, s: &std::path::Path) -> Report {
    scan(
        t,
        &[s.to_path_buf()],
        Options::default(),
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap()
}
#[test]
fn absolute_relative_json() {
    let (p, t, s) = dirs();
    fs::write(s.join("config.json"),serde_json::to_vec(&serde_json::json!({"a":t.join("file.dat").to_string_lossy(),"b":"../library with spaces"})).unwrap()).unwrap();
    let r = run(&t, &s);
    assert_eq!(r.findings.len(), 2, "{:#?}", r.findings);
    assert!(r.findings.iter().any(|x| x.target == "file.dat"));
    assert!(r.findings.iter().any(|x| x.target == "."));
    let j = serde_json::to_string(&r).unwrap();
    assert!(!j.contains(p.to_str().unwrap()));
    assert!(!j.contains("FIXTURE_CONTENT"));
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn boundary_self_excluded() {
    let (p, t, s) = dirs();
    let fake = p.join("library with spaces2");
    fs::create_dir(&fake).unwrap();
    fs::write(
        s.join("config.json"),
        serde_json::to_vec(&serde_json::json!({"path":fake.to_string_lossy()})).unwrap(),
    )
    .unwrap();
    fs::write(t.join("inside.txt"), t.to_string_lossy().as_bytes()).unwrap();
    let r = run(&t, &p);
    assert!(r.findings.is_empty());
    assert_eq!(fs::read(t.join("file.dat")).unwrap(), b"FIXTURE_CONTENT");
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn utf16_assignment() {
    let (p, t, s) = dirs();
    let mut b = vec![0xff, 0xfe];
    for c in format!("path={}", t.display()).encode_utf16() {
        b.extend(c.to_le_bytes())
    }
    fs::write(s.join("settings.ini"), b).unwrap();
    let r = run(&t, &s);
    assert_eq!(r.findings.len(), 1, "{:#?}", r.findings);
    assert_eq!(r.findings[0].line, Some(1));
    fs::remove_dir_all(p).unwrap();
}
#[cfg(unix)]
#[test]
fn symlink_evidence() {
    let (p, t, s) = dirs();
    std::os::unix::fs::symlink(&t, s.join("link")).unwrap();
    let r = run(&t, &s);
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.findings[0].kind, "symlink/reparse");
    assert_eq!(r.examined, 0);
    fs::remove_dir_all(p).unwrap();
}
fn shortcut(relative: &str) -> Vec<u8> {
    let mut b = vec![0u8; 76];
    b[0..4].copy_from_slice(&76u32.to_le_bytes());
    b[4..20].copy_from_slice(&[1, 20, 2, 0, 0, 0, 0, 0, 192, 0, 0, 0, 0, 0, 0, 70]);
    b[20..24].copy_from_slice(&((1u32 << 3) | (1u32 << 7)).to_le_bytes());
    b.extend((relative.encode_utf16().count() as u16).to_le_bytes());
    for x in relative.encode_utf16() {
        b.extend(x.to_le_bytes())
    }
    b
}
#[test]
fn shortcut_unicode() {
    let (p, t, s) = dirs();
    let data = shortcut("../library with spaces");
    assert_eq!(
        moveguard::shortcut_candidates(&data),
        vec![("shortcut-relative", "../library with spaces".into())]
    );
    fs::write(s.join("folder.lnk"), data).unwrap();
    let r = run(&t, &s);
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.findings[0].kind, "shortcut-relative");
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn malformed_shortcuts() {
    for i in 0..100 {
        assert!(moveguard::shortcut_candidates(&vec![b'X'; i]).is_empty());
    }
}
#[test]
fn bounds() {
    let (p, t, s) = dirs();
    fs::write(s.join("big.txt"), vec![b'a'; 100]).unwrap();
    let r = scan(
        &t,
        &[s.clone()],
        Options {
            max_bytes: 3,
            ..Default::default()
        },
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(r.skipped_large, 1);
    fs::write(s.join("next.txt"), b"x").unwrap();
    let r = scan(
        &t,
        &[s.clone()],
        Options {
            max_files: 1,
            ..Default::default()
        },
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert!(r.truncated);
    let r = scan(
        &t,
        &[s],
        Options {
            max_total: 1,
            ..Default::default()
        },
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert!(r.truncated);
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn secrets_and_overlap() {
    let (p, t, s) = dirs();
    for n in ["secrets.json", "ghp_FIXTURE_ONLY.txt", "config.json"] {
        fs::write(
            s.join(n),
            serde_json::to_vec(&serde_json::json!({"path":t.to_string_lossy()})).unwrap(),
        )
        .unwrap();
    }
    let r = scan(
        &t,
        &[p.clone(), s],
        Options::default(),
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.examined, 1);
    assert!(!serde_json::to_string(&r).unwrap().contains("FIXTURE_ONLY"));
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn cancel_progress() {
    let (p, t, s) = dirs();
    for i in 0..120 {
        fs::write(s.join(format!("item{i}.txt")), b"none").unwrap()
    }
    let c = AtomicBool::new(false);
    let mut n = 0;
    let r = scan(&t, &[s], Options::default(), &c, |x| {
        n = x;
        c.store(true, Ordering::Relaxed)
    })
    .unwrap();
    assert!(r.cancelled && n == 100);
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn scope_inside_target_refused() {
    let (p, t, _) = dirs();
    assert!(scan(
        &t,
        &[t.clone()],
        Options::default(),
        &AtomicBool::new(false),
        |_| {}
    )
    .is_err());
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn cli_json_explicit_local() {
    let (p, t, s) = dirs();
    fs::write(s.join("settings.ini"), format!("path={}", t.display())).unwrap();
    let r = Command::new(env!("CARGO_BIN_EXE_moveguard"))
        .args([
            t.to_str().unwrap(),
            "--scope",
            s.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(r.status.success(), "{:?}", r.stderr);
    let j: serde_json::Value = serde_json::from_slice(&r.stdout).unwrap();
    assert_eq!(j["findings"].as_array().unwrap().len(), 1);
    assert!(!j.to_string().contains(p.to_str().unwrap()));
    let r = scan(
        &t,
        &[s],
        Options {
            include_local_paths: true,
            ..Default::default()
        },
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_ne!(r.folder, ".");
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn local_path_candidates() {
    let (p, t, s) = dirs();
    assert!(moveguard::safe_candidate("https://example.invalid/path", &s).is_none());
    assert!(moveguard::safe_candidate("file://remote.invalid/path", &s).is_none());
    assert!(moveguard::safe_candidate("$HOME/path", &s).is_none());
    assert_eq!(
        moveguard::safe_candidate("../library with spaces", &s).unwrap(),
        t
    );
    #[cfg(unix)]
    {
        let u = format!("file://{}", t.to_string_lossy().replace(' ', "%20"));
        assert_eq!(moveguard::safe_candidate(&u, &s).unwrap(), t);
    }
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn new_only_report() {
    let (p, t, s) = dirs();
    let r = run(&t, &s);
    let out = p.join("report.json");
    moveguard::save(&out, &r).unwrap();
    assert!(moveguard::save(&out, &r).is_err());
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn raw_sensitive_target_redacted() {
    let (p, t, s) = dirs();
    fs::write(
        s.join("config.json"),
        serde_json::to_vec(
            &serde_json::json!({"path":t.join("ghp_FIXTURE_ONLY_123456789").to_string_lossy()}),
        )
        .unwrap(),
    )
    .unwrap();
    let r = run(&t, &s);
    assert_eq!(r.findings.len(), 1);
    assert!(!serde_json::to_string(&r).unwrap().contains("FIXTURE_ONLY"));
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn findings_cap() {
    let (p, t, s) = dirs();
    fs::write(s.join("config.json"),serde_json::to_vec(&serde_json::json!({"a":t.join("a").to_string_lossy(),"b":t.join("b").to_string_lossy()})).unwrap()).unwrap();
    let r = scan(
        &t,
        &[s],
        Options {
            max_findings: 1,
            ..Default::default()
        },
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(r.findings.len(), 1);
    assert!(r.findings_truncated);
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn shortcut_linkinfo_local() {
    let (p, t, s) = dirs();
    let local = t.to_string_lossy().to_string();
    let mut header = vec![0u8; 76];
    header[0..4].copy_from_slice(&76u32.to_le_bytes());
    header[4..20].copy_from_slice(&[1, 20, 2, 0, 0, 0, 0, 0, 192, 0, 0, 0, 0, 0, 0, 70]);
    header[20..24].copy_from_slice(&2u32.to_le_bytes());
    let mut info = vec![0u8; 36];
    info[4..8].copy_from_slice(&36u32.to_le_bytes());
    info[8..12].copy_from_slice(&1u32.to_le_bytes());
    info[28..32].copy_from_slice(&36u32.to_le_bytes());
    for x in local.encode_utf16() {
        info.extend(x.to_le_bytes())
    }
    info.extend([0, 0]);
    let n = info.len() as u32;
    info[0..4].copy_from_slice(&n.to_le_bytes());
    header.extend(info);
    fs::write(s.join("local.lnk"), header).unwrap();
    let r = run(&t, &s);
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.findings[0].kind, "shortcut-target");
    fs::remove_dir_all(p).unwrap();
}
