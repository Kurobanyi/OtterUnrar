// Planificar los destinos antes de escribir permite detectar colisiones en e y x.
use super::{run_entries, safe_join};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Default)]
pub struct Options {
    pub flat: bool,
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
    pub fn selected(&self, name: &str) -> bool {
        (self.include.is_empty() || self.include.iter().any(|p| matches(p, name)))
            && !self.exclude.iter().any(|p| matches(p, name))
    }
}

pub struct Item<'a> {
    pub name: &'a str,
    pub dir: bool,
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
    skip: bool,
    decode: impl FnOnce(&mut dyn FnMut(&[u8])) -> Result<(), String>,
) -> Result<(), String> {
    let tmp = path.with_file_name(format!(".otter-{}-{index}.tmp", std::process::id()));
    if tmp == path {
        return Err("Conflicto de nombre temporal".into());
    }
    let file = File::create_new(&tmp).map_err(|e| e.to_string())?;
    let mut pending = Pending(tmp, true);
    let mut writer = io::BufWriter::with_capacity(256 * 1024, file);
    let mut write_result = Ok(());
    decode(&mut |data| {
        if write_result.is_ok() {
            write_result = writer.write_all(data);
        }
    })?;
    write_result
        .and_then(|_| writer.flush())
        .map_err(|e| e.to_string())?;
    drop(writer);
    if skip {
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
    if dependent {
        threads = 1;
    }
    let mut jobs = Vec::new();
    for (i, item) in items.iter().enumerate() {
        if item.versioned || !options.selected(item.name) {
            if dependent && !item.dir {
                jobs.push((i, None));
            }
            continue;
        }
        if item.dir && options.flat {
            continue;
        }
        let mut path = safe_join(&base, item.name)
            .filter(|p| p != &base)
            .ok_or_else(|| format!("Ruta insegura: {}", item.name))?;
        if options.flat {
            path = base.join(path.file_name().ok_or("Nombre inválido")?);
        }
        if item.dir {
            directory(&base, &path).map_err(|e| e.to_string())?;
            continue;
        }
        directory(&base, path.parent().ok_or("Ruta inválida")?).map_err(|e| e.to_string())?;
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
    let results = run_entries(&jobs, threads, |(i, path), state, buf| {
        let process = |sink: &mut dyn FnMut(&[u8])| decode(*i, state, buf, sink);
        match path {
            Some(path) => output(path, *i, options.skip_existing, process),
            None => decode(*i, state, buf, &mut |_| {}),
        }
        .map_err(|e| format!("{} ({e})", items[*i].name))
    });
    for result in results {
        result?;
    }
    Ok(())
}
