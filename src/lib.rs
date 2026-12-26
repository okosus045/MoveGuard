pub mod fileguard;
pub mod local;
use regex::Regex;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        OnceLock,
    },
};
use unicode_casefold::UnicodeCaseFold;
#[derive(Clone, Copy)]
pub struct Options {
    pub max_files: usize,
    pub max_bytes: u64,
    pub max_total: u64,
    pub max_findings: usize,
    pub include_local_paths: bool,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            max_files: 50000,
            max_bytes: 1024 * 1024,
            max_total: 128 * 1024 * 1024,
            max_findings: 20000,
            include_local_paths: false,
        }
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    pub source: String,
    pub kind: String,
    pub line: Option<usize>,
    pub target: String,
}
#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub folder: String,
    pub scopes: Vec<String>,
    pub findings: Vec<Finding>,
    pub examined: usize,
    pub scanned_bytes: u64,
    pub skipped_large: usize,
    pub skipped_unreadable: usize,
    pub skipped_excluded: usize,
    pub truncated: bool,
    pub cancelled: bool,
    pub findings_truncated: bool,
}
fn fold(s: &str) -> String {
    s.case_fold().collect()
}
fn contains(list: &str, s: &str) -> bool {
    list.split_whitespace().any(|x| x == s)
}
fn sensitive(s: &str) -> bool {
    let n = fold(s);
    if n == ".env.example" {
        return false;
    }
    n.starts_with(".env")||contains(".ssh .gnupg .aws .azure .kube .password-store .docker credentials secrets credentials.json secrets.json token.json tokens.json service-account.json auth.json .npmrc .netrc .pypirc kubeconfig .envrc",&n)||n.starts_with("id_")||n.contains("private_key")||n.contains("private-key")||n.contains("privatekey")||
 ["github_pat_","ghp_","gho_","ghu_","ghs_","ghr_","glpat-","xoxb-","sk-","api-key","api_key","apikey","access_token","access-token","password","secret","credential","token"].iter().any(|x|n.contains(x))||
 [".pem",".key",".pfx",".p12",".kdbx",".ppk"].iter().any(|x|n.ends_with(x))||
 n.contains('@')||n.as_bytes().windows(20).any(|w|(w.starts_with(b"akia")||w.starts_with(b"asia"))&&w.iter().all(u8::is_ascii_alphanumeric))||
 n.len()>=32&&n.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'))&&n.bytes().any(|b|b.is_ascii_digit())
}
fn skip_dir(n: &str) -> bool {
    contains(
        ".git .svn .hg node_modules .venv venv __pycache__ target .gradle",
        &fold(n),
    ) || sensitive(n)
}
fn eligible(n: &str) -> bool {
    let n = fold(n);
    !sensitive(&n)&&(contains("makefile dockerfile cmakelists.txt gradlew gemfile rakefile .env.example",&n)||contains("json jsonc xml yaml yml ini cfg conf toml properties sln slnx csproj vcxproj fsproj props targets gradle kts cmake iml code-workspace url desktop service ps1 bat cmd sh py js ts c h cpp hpp rs java go rb lua gd godot tscn tres md txt lnk",n.rsplit_once('.').map(|x|x.1).unwrap_or("")))
}
fn lexical(p: &Path) -> Option<PathBuf> {
    let absolute = std::path::absolute(p).ok()?;
    let mut result = PathBuf::new();
    for c in absolute.components() {
        match c {
            Component::Prefix(_) | Component::RootDir => result.push(c.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                result.pop();
            }
            Component::Normal(x) => result.push(x),
        }
    }
    Some(result)
}
fn path_id(p: &Path) -> String {
    let s = p.to_string_lossy().into_owned();
    if cfg!(windows) {
        s.to_lowercase()
    } else {
        s
    }
}
fn inside(p: &Path, target: &Path) -> bool {
    if p.starts_with(target) {
        return true;
    }
    if cfg!(windows) {
        let a = path_id(p);
        let b = path_id(target);
        let delimiter = if b.ends_with('\\') {
            String::new()
        } else {
            "\\".into()
        };
        return a == b || a.starts_with(&(b + &delimiter));
    }
    false
}
fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = vec![];
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hi = (*b.get(i + 1)? as char).to_digit(16)?;
            let lo = (*b.get(i + 2)? as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3
        } else {
            out.push(b[i]);
            i += 1
        }
    }
    String::from_utf8(out).ok()
}
pub fn safe_candidate(raw: &str, base: &Path) -> Option<PathBuf> {
    let mut s = raw.trim().trim_end_matches([')', ']', '}', ':']).to_owned();
    if s.len() > 32767 || s.is_empty() || s.chars().any(|c| c == '\0' || c == '\n' || c == '\r') {
        return None;
    }
    if s.get(..7)
        .is_some_and(|x| x.eq_ignore_ascii_case("file://"))
    {
        let rest = &s[7..];
        let slash = rest.find('/')?;
        let authority = &rest[..slash];
        if !authority.is_empty() && !authority.eq_ignore_ascii_case("localhost") {
            return None;
        }
        let path = rest[slash..].split(['?', '#']).next()?;
        s = percent_decode(path)?;
        if cfg!(windows) && s.starts_with('/') && s.as_bytes().get(2) == Some(&b':') {
            s = s[1..].into()
        }
    }
    if s.starts_with(['\\', '/']) && (s.starts_with("\\\\") || s.starts_with("//"))
        || s.contains("://")
        || s.contains(['%', '$', '\0', '\r', '\n'])
    {
        return None;
    }
    let has_drive = s.as_bytes().get(1) == Some(&b':') && s.as_bytes()[0].is_ascii_alphabetic();
    if (!cfg!(windows) && has_drive)
        || (cfg!(windows)
            && has_drive
            && !s
                .as_bytes()
                .get(2)
                .is_some_and(|&x| x == b'/' || x == b'\\'))
    {
        return None;
    }
    if cfg!(windows) {
        s = s.replace('/', "\\")
    } else {
        s = s.replace('\\', "/")
    }
    let p = Path::new(&s);
    if !p.is_absolute() && !s.contains(['/', '\\']) {
        return None;
    }
    if cfg!(windows) && !p.is_absolute() && p.has_root() {
        return None;
    }
    lexical(&base.join(p))
}
fn safe_parts(p: &Path) -> String {
    let original = p.to_string_lossy();
    let normalized = if cfg!(windows) {
        original.replace('\\', "/")
    } else {
        original.into_owned()
    };
    let mut masked = false;
    normalized
        .split('/')
        .map(|x| {
            if masked {
                "[private entry]".into()
            } else if sensitive(x) {
                masked = true;
                "[sensitive name]".into()
            } else {
                local::clean(x)
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}
fn relative(base: &Path, p: &Path) -> String {
    if let Ok(rel) = p.strip_prefix(base) {
        if rel.as_os_str().is_empty() {
            ".".into()
        } else {
            safe_parts(rel)
        }
    } else if cfg!(windows) && inside(p, base) {
        let n = base.components().count();
        let suffix = p.components().skip(n).collect::<PathBuf>();
        if suffix.as_os_str().is_empty() {
            ".".into()
        } else {
            safe_parts(&suffix)
        }
    } else {
        "[relative path unavailable]".into()
    }
}
fn patterns() -> &'static (Regex, Regex) {
    static P: OnceLock<(Regex, Regex)> = OnceLock::new();
    P.get_or_init(|| {
        (
            Regex::new(r#""([^"\r\n]+)"|'([^'\r\n]+)'"#).unwrap(),
            Regex::new(
                r#"(?:^|[^\w/\\])((?:file://|[A-Za-z]:[\\/]|\.{1,2}[\\/]|/|\\\\)[^\s"'<>|;,]+)"#,
            )
            .unwrap(),
        )
    })
}
fn json_strings(
    v: &serde_json::Value,
    depth: usize,
    c: &AtomicBool,
    f: &mut dyn FnMut(&str, Option<usize>),
) {
    if depth > 64 || c.load(Ordering::Relaxed) {
        return;
    }
    match v {
        serde_json::Value::String(s) => f(s, None),
        serde_json::Value::Array(a) => {
            for x in a {
                json_strings(x, depth + 1, c, f)
            }
        }
        serde_json::Value::Object(o) => {
            for x in o.values() {
                json_strings(x, depth + 1, c, f)
            }
        }
        _ => {}
    }
}
fn text_candidates(text: &str, json: bool, c: &AtomicBool, f: &mut dyn FnMut(&str, Option<usize>)) {
    if json {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
            json_strings(&v, 0, c, f)
        }
    }
    let (q, b) = patterns();
    for (i, line) in local::lines(text).enumerate() {
        if c.load(Ordering::Relaxed) {
            break;
        }
        for m in q.captures_iter(line) {
            if let Some(s) = m.get(1).or_else(|| m.get(2)) {
                f(s.as_str(), Some(i + 1))
            }
        }
        for m in b.captures_iter(line) {
            f(m.get(1).unwrap().as_str(), Some(i + 1))
        }
        if let Some((_, rhs)) = line.split_once('=') {
            let rhs = rhs.trim();
            if !rhs.is_empty() && !rhs.starts_with(['"', '\'']) {
                f(rhs, Some(i + 1))
            }
        }
    }
}
fn u16at(b: &[u8], p: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(p..p.checked_add(2)?)?.try_into().ok()?) as usize)
}
fn u32at(b: &[u8], p: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(p..p.checked_add(4)?)?.try_into().ok()?) as usize)
}
fn ansi(raw: &[u8]) -> String {
    let cp = "€�‚ƒ„…†‡ˆ‰Š‹Œ�Ž��‘’“”•–—˜™š›œ�žŸ"
        .chars()
        .collect::<Vec<_>>();
    raw.iter()
        .map(|&x| {
            if (128..160).contains(&x) {
                cp[x as usize - 128]
            } else {
                x as char
            }
        })
        .collect()
}
fn wide(raw: &[u8]) -> String {
    String::from_utf16_lossy(
        &raw.chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect::<Vec<_>>(),
    )
}
fn stringz(b: &[u8], start: usize, unicode: bool) -> String {
    if start == 0 || start >= b.len() {
        return String::new();
    }
    if unicode {
        let tail = &b[start..];
        let end = tail
            .chunks_exact(2)
            .position(|p| p == [0, 0])
            .map(|x| x * 2)
            .unwrap_or(tail.len());
        wide(&tail[..end])
    } else {
        let tail = &b[start..];
        let end = tail.iter().position(|&x| x == 0).unwrap_or(tail.len());
        ansi(&tail[..end])
    }
}
pub fn shortcut_candidates(data: &[u8]) -> Vec<(&'static str, String)> {
    const CLSID: [u8; 16] = [1, 20, 2, 0, 0, 0, 0, 0, 192, 0, 0, 0, 0, 0, 0, 70];
    let mut result = vec![];
    let parse = (|| -> Option<()> {
        if data.len() < 76 || u32at(data, 0)? != 76 || data[4..20] != CLSID {
            return None;
        }
        let flags = u32at(data, 20)?;
        let mut pos = 76usize;
        if flags & 1 != 0 {
            pos = pos.checked_add(2 + u16at(data, pos)?)?;
        }
        if flags & 2 != 0 {
            let size = u32at(data, pos)?;
            if size < 28 {
                return None;
            }
            let info = data.get(pos..pos.checked_add(size)?)?;
            let header = u32at(info, 4)?;
            if !(28..=info.len()).contains(&header) {
                return None;
            }
            if u32at(info, 8)? & 1 != 0 {
                let mut local = stringz(info, u32at(info, 16)?, false);
                let mut suffix = stringz(info, u32at(info, 24)?, false);
                if header >= 36 {
                    let l = stringz(info, u32at(info, 28)?, true);
                    let s = stringz(info, u32at(info, 32)?, true);
                    if !l.is_empty() {
                        local = l
                    }
                    if !s.is_empty() {
                        suffix = s
                    }
                }
                if !local.is_empty() {
                    result.push(("shortcut-target", local.clone()));
                    if !suffix.is_empty()
                        && !fold(local.trim_end_matches(['/', '\\']))
                            .ends_with(&fold(suffix.trim_start_matches(['/', '\\'])))
                    {
                        result.push((
                            "shortcut-target",
                            format!(
                                "{}\\{}",
                                local.trim_end_matches(['/', '\\']),
                                suffix.trim_start_matches(['/', '\\'])
                            ),
                        ))
                    }
                }
            }
            pos = pos.checked_add(size)?;
        }
        for (bit, kind) in [
            (2, None),
            (3, Some("shortcut-relative")),
            (4, Some("shortcut-working-dir")),
            (5, None),
            (6, Some("shortcut-icon")),
        ] {
            if flags & (1 << bit) != 0 {
                let count = u16at(data, pos)?;
                pos += 2;
                let unicode = flags & 128 != 0;
                let end = pos.checked_add(count.checked_mul(if unicode { 2 } else { 1 })?)?;
                let raw = data.get(pos..end)?;
                pos = end;
                if let Some(k) = kind {
                    let s = if unicode { wide(raw) } else { ansi(raw) };
                    if !s.is_empty() {
                        result.push((k, s))
                    }
                }
            }
        }
        Some(())
    })();
    let _ = parse;
    result
}
pub fn scan(
    target: &Path,
    scopes: &[PathBuf],
    o: Options,
    c: &AtomicBool,
    mut progress: impl FnMut(usize),
) -> Result<Report, String> {
    if scopes.is_empty()
        || scopes.len() > 32
        || !(1..=1_000_000).contains(&o.max_files)
        || !(1..=16 * 1024 * 1024).contains(&o.max_bytes)
        || !(1..=256 * 1024 * 1024).contains(&o.max_total)
        || !(1..=50000).contains(&o.max_findings)
    {
        return Err("Invalid scope or scan limits".into());
    }
    fileguard::ordinary_tree(target)?;
    let target = lexical(target).ok_or("Invalid target")?;
    if fs::symlink_metadata(&target).is_ok_and(|m| local::offline(&m)) {
        return Err("Offline target outside scope".into());
    }
    let scopes = scopes
        .iter()
        .map(|s| {
            fileguard::ordinary_tree(s)?;
            let p = lexical(s).ok_or("Invalid scope")?;
            if inside(&p, &target) {
                return Err("Scan root may not be inside target folder".into());
            }
            if p.ancestors().any(|x| {
                x.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(sensitive)
            }) {
                return Err("Sensitive scan root excluded".into());
            }
            Ok(p)
        })
        .collect::<Result<Vec<_>, String>>()?;
    let mut r = Report {
        folder: if o.include_local_paths {
            safe_parts(&target)
        } else {
            ".".into()
        },
        scopes: scopes
            .iter()
            .enumerate()
            .map(|(i, p)| {
                if o.include_local_paths {
                    safe_parts(p)
                } else {
                    format!("scope-{}", i + 1)
                }
            })
            .collect(),
        findings: vec![],
        examined: 0,
        scanned_bytes: 0,
        skipped_large: 0,
        skipped_unreadable: 0,
        skipped_excluded: 0,
        truncated: false,
        cancelled: false,
        findings_truncated: false,
    };
    let mut seen = BTreeSet::new();
    let mut findings: BTreeMap<(PathBuf, String, PathBuf), Finding> = BTreeMap::new();
    let mut visited = 0;
    let mut budget = o.max_total;
    'scopes: for (idx, scope) in scopes.iter().enumerate() {
        let mut stack = vec![(scope.clone(), 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            if c.load(Ordering::Relaxed) {
                r.cancelled = true;
                break 'scopes;
            }
            if depth > 64
                || fs::symlink_metadata(&dir)
                    .map(|m| fileguard::linked(&m) || !m.is_dir() || local::offline(&m))
                    .unwrap_or(true)
            {
                r.skipped_unreadable += 1;
                continue;
            }
            let list = match fs::read_dir(&dir) {
                Ok(x) => x,
                Err(_) => {
                    r.skipped_unreadable += 1;
                    continue;
                }
            };
            for e in list {
                if c.load(Ordering::Relaxed) {
                    r.cancelled = true;
                    break 'scopes;
                }
                let e = match e {
                    Ok(x) => x,
                    Err(_) => {
                        r.skipped_unreadable += 1;
                        continue;
                    }
                };
                let path = e.path();
                if !seen.insert(path_id(&path)) {
                    continue;
                }
                if visited >= o.max_files {
                    r.truncated = true;
                    break 'scopes;
                }
                visited += 1;
                if visited % 100 == 0 {
                    progress(visited)
                }
                let name = match e.file_name().into_string() {
                    Ok(x) => x,
                    Err(_) => {
                        r.skipped_excluded += 1;
                        continue;
                    }
                };
                if sensitive(&name) || inside(&path, &target) {
                    r.skipped_excluded += 1;
                    continue;
                }
                let m = match fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(_) => {
                        r.skipped_unreadable += 1;
                        continue;
                    }
                };
                let mut record = |kind: &str, candidate: PathBuf, line: Option<usize>| {
                    if !inside(&candidate, &target) {
                        return;
                    }
                    let key = (path.clone(), kind.to_owned(), candidate.clone());
                    if let Some(previous) = findings.get_mut(&key) {
                        if previous.line.is_none() && line.is_some() {
                            previous.line = line
                        }
                        return;
                    }
                    if findings.len() >= o.max_findings {
                        r.findings_truncated = true;
                        return;
                    }
                    let source = if o.include_local_paths {
                        safe_parts(&path)
                    } else {
                        format!("scope-{}/{}", idx + 1, relative(scope, &path))
                    };
                    let dest = if o.include_local_paths {
                        safe_parts(&candidate)
                    } else {
                        relative(&target, &candidate)
                    };
                    findings.insert(
                        key,
                        Finding {
                            source,
                            kind: kind.into(),
                            line,
                            target: dest,
                        },
                    );
                };
                if fileguard::linked(&m) {
                    if let Ok(link) = fs::read_link(&path) {
                        if let Some(s) = link.to_str() {
                            let v = if cfg!(windows)
                                && s.starts_with(r"\\?\")
                                && s.as_bytes().get(5) == Some(&b':')
                            {
                                &s[4..]
                            } else {
                                s
                            };
                            let value = if Path::new(v).is_absolute() {
                                v.to_owned()
                            } else {
                                format!("./{v}")
                            };
                            if let Some(t) = safe_candidate(&value, path.parent().unwrap_or(scope))
                            {
                                record("symlink/reparse", t, None)
                            }
                        } else {
                            r.skipped_unreadable += 1
                        }
                    } else {
                        r.skipped_unreadable += 1
                    }
                    continue;
                }
                if local::offline(&m) {
                    r.skipped_excluded += 1;
                    continue;
                }
                if m.is_dir() {
                    if skip_dir(&name) {
                        r.skipped_excluded += 1
                    } else {
                        stack.push((path, depth + 1))
                    }
                    continue;
                }
                if !m.is_file() || !eligible(&name) {
                    continue;
                }
                if m.len() > o.max_bytes {
                    r.skipped_large += 1;
                    continue;
                }
                if m.len() > budget {
                    r.truncated = true;
                    break 'scopes;
                }
                let raw = local::read_bounded(&path, &m, o.max_bytes, c, &mut budget);
                r.scanned_bytes = o.max_total - budget;
                let data = match raw {
                    Ok(x) => x,
                    Err(_) => {
                        if c.load(Ordering::Relaxed) {
                            r.cancelled = true;
                            break 'scopes;
                        }
                        r.skipped_unreadable += 1;
                        continue;
                    }
                };
                r.examined += 1;
                let base = path.parent().unwrap_or(scope);
                let suffix = path
                    .extension()
                    .and_then(|x| x.to_str())
                    .map(|x| x.to_lowercase())
                    .unwrap_or_default();
                if suffix == "lnk" {
                    for (kind, value) in shortcut_candidates(&data) {
                        let value =
                            if kind == "shortcut-relative" && !Path::new(&value).is_absolute() {
                                format!("./{value}")
                            } else {
                                value
                            };
                        if let Some(t) = safe_candidate(&value, base) {
                            record(kind, t, None)
                        }
                    }
                } else if let Some(text) = local::decode(&data) {
                    text_candidates(
                        &text,
                        matches!(suffix.as_str(), "json" | "code-workspace"),
                        c,
                        &mut |value, line| {
                            if let Some(t) = safe_candidate(value, base) {
                                record("text-path", t, line)
                            }
                        },
                    )
                } else {
                    r.skipped_unreadable += 1
                }
            }
        }
    }
    if c.load(Ordering::Relaxed) {
        r.cancelled = true
    }
    r.findings = findings.into_values().collect();
    r.findings.sort_by(|a, b| {
        a.source
            .to_lowercase()
            .cmp(&b.source.to_lowercase())
            .then(a.kind.cmp(&b.kind))
            .then(a.target.to_lowercase().cmp(&b.target.to_lowercase()))
    });
    Ok(r)
}
pub fn save(path: &Path, r: &Report) -> Result<(), String> {
    local::save(r, path)
}
