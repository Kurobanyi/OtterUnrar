// Planificar los destinos antes de escribir permite detectar colisiones en e y x.
use super::{run_entries, safe_join};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

#[derive(Default)]
pub struct Options {
    pub flat: bool,
    pub skip_links: bool,
    pub skip_encrypted: bool,
    pub keep_broken: bool,
    pub disk_limit: Option<u64>,
    pub memory_limit: Option<u64>,
    pub auto_rename: bool,
    pub uppercase: Option<bool>,
    pub prefix: Option<String>,
    pub less: Option<u64>,
    pub more: Option<u64>,
    pub before: Option<u64>,
    pub after: Option<u64>,
    pub newer: bool,
    pub freshen: bool,
    pub restore_time: bool,
    pub all_versions: bool,
    pub version: Option<u64>,
    pub inputs: HashSet<PathBuf>,
    pub skip_existing: bool,
    pub quiet: bool,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

fn matches(pattern: &str, path: &str) -> bool {
    let pattern = pattern.replace('\\', "/");
    let path = path.replace('\\', "/");
    let name = if pattern.contains('/') {
        &path
    } else {
        path.rsplit('/').next().unwrap_or("")
    };
    let pattern: Vec<_> = pattern.chars().collect();
    let name: Vec<_> = name.chars().collect();
    let (mut p, mut n, mut star, mut retry) = (0, 0, None, 0);
    while n < name.len() {
        match pattern.get(p) {
            Some('*') => {
                p += 1;
                star = Some(p);
                retry = n;
            }
            Some(c) if *c == '?' || *c == name[n] => {
                n += 1;
                p += 1;
            }
            _ => {
                if let Some(pos) = star {
                    retry += 1;
                    n = retry;
                    p = pos;
                } else {
                    return false;
                }
            }
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
}

impl Options {
    pub fn protect<T>(&mut self, entries: &[super::Entry<T>]) -> io::Result<()> {
        let paths: HashSet<_> = entries.iter().flat_map(|e| e.paths()).collect();
        for path in paths {
            self.inputs.insert(path.canonicalize()?);
        }
        Ok(())
    }
    pub fn output_name<'a>(&self, name: &'a str, versioned: bool) -> Option<&'a str> {
        match self.version {
            Some(n) if versioned => {
                let (file, number) = name.rsplit_once(';')?;
                (number.parse::<u64>().ok() == Some(n)).then_some(file)
            }
            Some(_) => None,
            None if self.all_versions
                || !versioned
                || self.include.iter().any(|mask| mask == name) =>
            {
                Some(name)
            }
            _ => None,
        }
    }
    pub fn filtered(&self) -> bool {
        !self.include.is_empty()
            || self.less.is_some()
            || self.more.is_some()
            || self.before.is_some()
            || self.after.is_some()
    }
    pub fn display_name(&self, name: &str) -> String {
        match self.uppercase {
            Some(true) => name.to_uppercase(),
            Some(false) => name.to_lowercase(),
            None => name.to_owned(),
        }
    }
    pub fn selected(&self, name: &str, size: u64, mtime: Option<u64>) -> bool {
        if self.less.is_some_and(|n| size >= n)
            || self.more.is_some_and(|n| size <= n)
            || self.after.is_some_and(|t| mtime.is_none_or(|m| m < t))
            || self.before.is_some_and(|t| mtime.is_none_or(|m| m >= t))
        {
            return false;
        }
        (self.include.is_empty() || self.include.iter().any(|p| matches(p, name)))
            && !self.exclude.iter().any(|p| matches(p, name))
    }
}

pub struct Item<'a> {
    pub name: &'a str,
    pub size: u64,
    pub mtime: Option<u64>,
    pub dir: bool,
    pub starts_group: bool,
    pub versioned: bool,
}

fn directory(base: &Path, dir: &Path) -> io::Result<()> {
    let mut path = base.to_owned();
    for part in dir.strip_prefix(base).map_err(io::Error::other)? {
        path.push(part);
        match fs::create_dir(&path) {
            Ok(()) => (),
            Err(e)
                if e.kind() == io::ErrorKind::AlreadyExists
                    && fs::symlink_metadata(&path)?.is_dir() =>
            {
                ()
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

struct Pending(PathBuf, bool);
impl Drop for Pending {
    fn drop(&mut self) {
        if self.1 {
            let _ = fs::remove_file(&self.0);
        }
    }
}

fn output(
    path: &Path,
    index: usize,
    options: &Options,
    item: &Item,
    decode: impl FnOnce(&mut dyn FnMut(&[u8])) -> Result<(), String>,
) -> Result<(), String> {
    crate::limits::check_time()?;
    let tmp = path.with_file_name(format!(".otter-{}-{index}.tmp", std::process::id()));
    if tmp == path {
        return Err("Conflicto de nombre temporal".into());
    }
    let file = File::create_new(&tmp).map_err(|e| e.to_string())?;
    let mut pending = Pending(tmp, true);
    let mut writer = io::BufWriter::with_capacity(256 * 1024, file);
    let mut write_result = Ok(());
    let mut remaining = item.size;
    let decoded = decode(&mut |data| {
        if data.len() as u64 > remaining {
            write_result = Err(io::Error::other("Exceso de datos descomprimidos"));
        } else if write_result.is_ok() {
            remaining -= data.len() as u64;
            write_result = writer.write_all(data);
        }
    });
    write_result
        .and_then(|_| writer.flush())
        .map_err(|e| e.to_string())?;
    if let Err(err) = decoded {
        drop(writer);
        if options.keep_broken && remaining < item.size {
            // Conservar una salida parcial no debe eliminar un archivo sano.
            match fs::hard_link(&pending.0, path) {
                Ok(()) => (),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
                Err(e) => return Err(format!("{err}: {e}")),
            }
        }
        return Err(err);
    }
    crate::limits::check_time()?;
    if let Some(t) = item
        .mtime
        .filter(|_| options.restore_time || options.newer || options.freshen)
    {
        let stamp = UNIX_EPOCH
            .checked_add(Duration::from_secs(t))
            .ok_or("Fecha fuera de rango")?;
        writer
            .get_ref()
            .set_modified(stamp)
            .map_err(|e| e.to_string())?;
    }
    drop(writer);
    if options.skip_existing || options.auto_rename {
        match fs::hard_link(&pending.0, path) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            r => r.map_err(|e| e.to_string()),
        }
    } else {
        fs::rename(&pending.0, path).map_err(|e| e.to_string())?;
        pending.1 = false;
        Ok(())
    }
}

pub fn extract<S: Default>(
    items: &[Item<'_>],
    dest: &Path,
    options: &Options,
    mut threads: usize,
    dependent: bool,
    decode: impl Fn(usize, &mut S, &mut [u8], &mut dyn FnMut(&[u8])) -> Result<(), String> + Sync,
) -> Result<(), String> {
    fs::create_dir_all(dest).map_err(|e| e.to_string())?;
    let base = dest.canonicalize().map_err(|e| e.to_string())?;
    let mut seen = HashSet::new();

    let mut jobs = Vec::new();
    let mut directories = std::collections::BTreeSet::new();
    for (i, item) in items.iter().enumerate() {
        crate::limits::check_time()?;
        let selected = options
            .output_name(item.name, item.versioned)
            .filter(|name| options.selected(name, item.size, item.mtime));
        let Some(name) = selected else {
            if dependent && !item.dir {
                jobs.push((i, None));
            }
            continue;
        };
        if item.dir && options.flat {
            continue;
        }
        let normalized = name.replace('\\', "/");
        let mut name = normalized.as_str();
        if let Some(prefix) = &options.prefix {
            if let Some(rest) = name.strip_prefix(prefix.as_str()) {
                if rest.is_empty() && item.dir {
                    continue;
                }
                if rest.starts_with('/') {
                    name = rest.trim_start_matches('/');
                }
            }
        }
        let mut path = safe_join(&base, &options.display_name(name))
            .filter(|p| p != &base)
            .ok_or_else(|| format!("Ruta insegura: {}", item.name))?;
        if options.flat {
            path = base.join(path.file_name().ok_or("Nombre inválido")?);
        }
        if item.dir {
            directories.insert(path);
            continue;
        }
        if options.newer || options.freshen {
            let existing = match fs::symlink_metadata(&path) {
                Ok(meta) => Some(meta),
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(e.to_string()),
            };
            let skip = if let Some(meta) = existing {
                let stamp = meta
                    .modified()
                    .map_err(|e| e.to_string())?
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                item.mtime.is_none_or(|t| t <= stamp)
            } else {
                options.freshen
            };
            if skip {
                if dependent {
                    jobs.push((i, None));
                }
                continue;
            }
        }
        if options.auto_rename {
            let original = path.clone();
            let stem = original
                .file_stem()
                .ok_or("Nombre inválido")?
                .to_string_lossy();
            let suffix = original
                .extension()
                .map(|e| format!(".{}", e.to_string_lossy()))
                .unwrap_or_default();
            let mut count = 0u32;
            while seen.contains(&path.to_string_lossy().to_lowercase())
                || path.try_exists().map_err(|e| e.to_string())?
            {
                count = count.checked_add(1).ok_or("Demasiadas colisiones")?;
                path = original.with_file_name(format!("{stem}({count}){suffix}"));
            }
        }
        directories.insert(path.parent().ok_or("Ruta inválida")?.to_owned());
        if !options.skip_existing
            && path.try_exists().map_err(|err| err.to_string())?
            && options
                .inputs
                .contains(&path.canonicalize().map_err(|err| err.to_string())?)
        {
            return Err(format!(
                "El destino coincide con un volumen de entrada: {}",
                item.name
            ));
        }
        if !seen.insert(path.to_string_lossy().to_lowercase()) {
            threads = 1;
        }
        if options.skip_existing && path.try_exists().map_err(|e| e.to_string())? {
            if dependent {
                jobs.push((i, None));
            }
        } else {
            jobs.push((i, Some(path)));
        }
    }
    if let Some(limit) = options.disk_limit {
        let mut budget = limit;
        for (i, target) in &jobs {
            if target.is_some() {
                budget = budget.checked_sub(items[*i].size).ok_or_else(|| {
                    crate::limits::exceeded("Se excede el límite de escritura -limd")
                })?;
            }
        }
    }
    for path in directories {
        directory(&base, &path).map_err(|e| e.to_string())?;
    }
    let results = run_entries(
        &jobs,
        threads,
        |(i, _)| !dependent || items[*i].starts_group,
        |(i, path), state, buf| {
            let process = |sink: &mut dyn FnMut(&[u8])| decode(*i, state, buf, sink);
            match path {
                Some(path) => output(path, *i, options, &items[*i], process),
                None => decode(*i, state, buf, &mut |_| {}),
            }
            .map_err(|e| format!("{} ({e})", items[*i].name))
        },
    );
    for result in results {
        result?;
    }
    Ok(())
}
