// Planificar los destinos antes de escribir permite detectar colisiones en e y x.
use super::{run_entries, safe_join};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, UNIX_EPOCH};

#[derive(Default)]
pub struct Options {
    pub flat: bool,
    pub skip_links: bool,
    pub symlinks: bool,
    pub delete_archive: bool,
    pub restore_owner: bool,
    pub ignore_mode: bool,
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
    pub fn selected(&self, name: &str, size: Option<u64>, mtime: Option<u64>) -> bool {
        if self.less.is_some_and(|n| size.is_none_or(|size| size >= n))
            || self.more.is_some_and(|n| size.is_none_or(|size| size <= n))
            || self.after.is_some_and(|t| mtime.is_none_or(|m| m < t))
            || self.before.is_some_and(|t| mtime.is_none_or(|m| m >= t))
        {
            return false;
        }
        (self.include.is_empty() || self.include.iter().any(|p| matches(p, name)))
            && !self.exclude.iter().any(|p| matches(p, name))
    }
}

#[derive(Debug, Default, Clone)]
pub struct Owner {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub user: Option<String>,
    pub group: Option<String>,
}

pub struct Item<'a> {
    pub name: &'a str,
    pub size: Option<u64>,
    pub mtime: Option<u64>,
    pub is_link: bool,
    pub link_target: Option<&'a str>,
    pub unix_mode: Option<u32>,
    pub owner: Option<&'a Owner>,
    pub dir: bool,
    pub starts_group: bool,
    pub versioned: bool,
}

fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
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

impl Pending {
    // Comprobar la existencia y después usar fs::rename permitiría pisar
    // un archivo creado por otro proceso entre las dos operaciones.
    fn publish_new(&mut self, path: &Path) -> io::Result<bool> {
        #[cfg(windows)]
        let result = match (self.0.to_str(), path.to_str()) {
            // Ambos nombres están en el mismo directorio. MoveFile no reemplaza.
            (Some(from), Some(to)) => winsafe::MoveFile(from, to)
                .map(|()| self.1 = false)
                .map_err(|err| io::Error::from_raw_os_error(err.raw() as i32)),
            // No convertir con pérdida los nombres que no sean Unicode.
            _ => fs::hard_link(&self.0, path),
        };
        #[cfg(not(windows))]
        let result = fs::hard_link(&self.0, path);

        match result {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(err) => Err(err),
        }
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if self.1 {
            let _ = fs::remove_file(&self.0);
        }
    }
}

fn open_directory(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Windows requiere FILE_FLAG_BACKUP_SEMANTICS para abrir directorios.
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(0x0200_0000)
            .open(path)
    }
    #[cfg(not(windows))]
    File::open(path)
}

fn restore_metadata(file: &File, item: &Item, options: &Options) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{fchown, PermissionsExt};

        if let Some(owner) = item.owner.filter(|_| options.restore_owner) {
            fn local_id(
                database: &str,
                name: Option<&str>,
                numeric: Option<u32>,
            ) -> io::Result<Option<u32>> {
                let Some(name) = name else {
                    return Ok(numeric);
                };
                let id = fs::read_to_string(database).ok().and_then(|text| {
                    text.lines().find_map(|line| {
                        let mut fields = line.split(':');
                        if fields.next()? != name {
                            return None;
                        }
                        fields
                            .nth(1)?
                            .parse::<u32>()
                            .ok()
                            .filter(|&id| id != u32::MAX)
                    })
                });
                id.or(numeric)
                    .map(Some)
                    .ok_or_else(|| io::Error::other(format!("Cuenta local desconocida: {name}")))
            }
            let uid = local_id("/etc/passwd", owner.user.as_deref(), owner.uid)?;
            let gid = local_id("/etc/group", owner.group.as_deref(), owner.gid)?;
            if uid.is_some() || gid.is_some() {
                fchown(file, uid, gid)?;
            }
        }
        if let Some(mode) = item.unix_mode.filter(|_| !options.ignore_mode) {
            file.set_permissions(fs::Permissions::from_mode(mode & 0o777))?;
        }
    }
    #[cfg(not(unix))]
    let _ = (item.unix_mode, item.owner);
    if let Some(t) = item
        .mtime
        .filter(|_| options.restore_time || options.newer || options.freshen)
    {
        let stamp = UNIX_EPOCH
            .checked_add(Duration::from_secs(t))
            .ok_or_else(|| io::Error::other("Fecha fuera de rango"))?;
        file.set_modified(stamp)?;
    }
    Ok(())
}

#[cfg(unix)]
fn safe_link_target(base: &Path, path: &Path, target: &str) -> io::Result<()> {
    use std::path::Component;

    fn relative_target(target: &Path) -> bool {
        let Some(text) = target.to_str() else {
            return false;
        };
        !text.is_empty() && !text.contains(['\\', ':', '\0']) && target.is_relative()
    }

    let invalid = || io::Error::other("Destino de enlace simbólico inseguro");
    let target = Path::new(target);
    if !relative_target(target) {
        return Err(invalid());
    }
    let mut resolved = path.parent().ok_or_else(invalid)?.to_owned();
    let mut pending: Vec<_> = target
        .components()
        .rev()
        .map(|part| part.as_os_str().to_owned())
        .collect();
    let mut followed = 0;
    while let Some(part) = pending.pop() {
        match Path::new(&part).components().next() {
            Some(Component::Normal(name)) => {
                resolved.push(name);
                if resolved == path {
                    return Err(invalid());
                }
                match fs::symlink_metadata(&resolved) {
                    Ok(meta) if meta.is_symlink() => {
                        followed += 1;
                        if followed > 40 {
                            return Err(invalid());
                        }
                        let next = fs::read_link(&resolved)?;
                        if !relative_target(&next) {
                            return Err(invalid());
                        }
                        resolved.pop();
                        pending.extend(
                            next.components()
                                .rev()
                                .map(|part| part.as_os_str().to_owned()),
                        );
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => return Err(err),
                }
            }
            Some(Component::CurDir) => {}
            Some(Component::ParentDir) if resolved != base => {
                resolved.pop();
            }
            _ => return Err(invalid()),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn output_symlink(
    base: &Path,
    path: &Path,
    index: usize,
    options: &Options,
    item: &Item,
    decode: impl FnOnce(&mut dyn FnMut(&[u8])) -> Result<(), String>,
) -> Result<bool, String> {
    use std::os::unix::fs::symlink;
    let mut data = Vec::new();
    let target = match item.link_target {
        Some(target) => target,
        None => {
            if item.size.is_none_or(|size| size > 4096) {
                return Err("Destino de enlace demasiado largo".into());
            }
            decode(&mut |chunk| {
                if data.len() + chunk.len() <= 4096 {
                    data.extend_from_slice(chunk);
                }
            })?;
            std::str::from_utf8(&data).map_err(|err| err.to_string())?
        }
    };
    crate::limits::check_time()?;
    safe_link_target(base, path, target).map_err(|err| err.to_string())?;
    if options.skip_existing || options.auto_rename {
        return match symlink(target, path) {
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists && options.skip_existing => {
                Ok(false)
            }
            result => result.map(|()| true).map_err(|err| err.to_string()),
        };
    }
    let tmp = path.with_file_name(format!(".otter-link-{}-{index}.tmp", std::process::id()));
    if tmp == path {
        return Err("Conflicto de nombre temporal".into());
    }
    symlink(target, &tmp).map_err(|err| err.to_string())?;
    let mut pending = Pending(tmp, true);
    fs::rename(&pending.0, path).map_err(|err| err.to_string())?;
    pending.1 = false;
    Ok(true)
}

fn output(
    path: &Path,
    index: usize,
    options: &Options,
    item: &Item,
    unknown_budget: Option<&AtomicU64>,
    decode: impl FnOnce(&mut dyn FnMut(&[u8])) -> Result<(), String>,
) -> Result<bool, String> {
    crate::limits::check_time()?;
    let tmp = path.with_file_name(format!(".otter-{}-{index}.tmp", std::process::id()));
    if tmp == path {
        return Err("Conflicto de nombre temporal".into());
    }
    let file = File::create_new(&tmp).map_err(|e| e.to_string())?;
    let mut pending = Pending(tmp, true);
    let mut writer = io::BufWriter::with_capacity(256 * 1024, file);
    let mut write_result = Ok(());
    let mut remaining = item.size.unwrap_or(u64::MAX);
    let mut wrote_data = false;
    let decoded = decode(&mut |data| {
        if data.len() as u64 > remaining {
            write_result = Err(io::Error::other("Exceso de datos descomprimidos"));
        } else if write_result.is_ok() {
            if let Some(budget) = unknown_budget.filter(|_| item.size.is_none()) {
                if budget
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                        left.checked_sub(data.len() as u64)
                    })
                    .is_err()
                {
                    write_result = Err(io::Error::other(crate::limits::exceeded(
                        "Se excede el límite de escritura -limd",
                    )));
                    return;
                }
            }
            remaining -= data.len() as u64;
            wrote_data |= !data.is_empty();
            write_result = writer.write_all(data);
        }
    });
    write_result
        .and_then(|_| writer.flush())
        .map_err(|e| e.to_string())?;
    if let Err(err) = decoded {
        drop(writer);
        if options.keep_broken && wrote_data {
            // Conservar una salida parcial no debe eliminar un archivo sano.
            pending
                .publish_new(path)
                .map_err(|e| format!("{err}: {e}"))?;
        }
        return Err(err);
    }
    crate::limits::check_time()?;
    restore_metadata(writer.get_ref(), item, options).map_err(|err| err.to_string())?;
    drop(writer);
    if options.skip_existing || options.auto_rename {
        pending.publish_new(path).map_err(|e| e.to_string())
    } else {
        fs::rename(&pending.0, path).map_err(|e| e.to_string())?;
        pending.1 = false;
        Ok(true)
    }
}

pub fn extract<S: Default>(
    items: &[Item<'_>],
    dest: &Path,
    options: &Options,
    mut threads: usize,
    dependent: bool,
    decode: impl Fn(usize, &mut S, &mut [u8], &mut dyn FnMut(&[u8])) -> Result<(), String> + Sync,
) -> Result<bool, String> {
    fs::create_dir_all(dest).map_err(|e| e.to_string())?;
    let base = dest.canonicalize().map_err(|e| e.to_string())?;
    let mut seen = HashSet::new();

    let mut jobs = Vec::new();
    let mut directories = std::collections::BTreeSet::new();
    let mut directory_metadata = Vec::new();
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
            directory_metadata.push((i, path.clone()));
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
                || exists(&path).map_err(|e| e.to_string())?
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
        if options.skip_existing && exists(&path).map_err(|e| e.to_string())? {
            if dependent {
                jobs.push((i, None));
            }
        } else {
            jobs.push((i, Some(path)));
        }
    }
    if dependent {
        // Solo se necesita reconstruir el historial que precede a una
        // entrada que se escribirá. Un reinicio cierra el grupo anterior.
        let mut needed = false;
        let mut next = jobs.len();
        for current in (0..jobs.len()).rev() {
            let (index, path) = &jobs[current];
            needed |= path.is_some();
            let starts_group = items[*index].starts_group;
            if needed {
                next -= 1;
                jobs.swap(next, current);
            }
            if starts_group {
                needed = false;
            }
        }
        jobs.drain(..next);
    }
    let unknown_budget = if let Some(limit) = options.disk_limit {
        let mut budget = limit;
        for (i, target) in &jobs {
            if let (Some(_), Some(size)) = (target, items[*i].size) {
                budget = budget.checked_sub(size).ok_or_else(|| {
                    crate::limits::exceeded("Se excede el límite de escritura -limd")
                })?;
            }
        }
        Some(AtomicU64::new(budget))
    } else {
        None
    };
    for path in directories {
        directory(&base, &path).map_err(|e| e.to_string())?;
    }
    // Resolver cadenas de enlaces en orden de archivo.
    if options.symlinks && items.iter().any(|item| item.is_link) {
        threads = 1;
    }
    let results = run_entries(
        &jobs,
        threads,
        |(i, _)| !dependent || items[*i].starts_group,
        |(i, path), state, buf| {
            let process = |sink: &mut dyn FnMut(&[u8])| decode(*i, state, buf, sink);
            match path {
                #[cfg(unix)]
                Some(path) if options.symlinks && items[*i].is_link => {
                    output_symlink(&base, path, *i, options, &items[*i], process)
                }
                Some(_) if items[*i].link_target.is_some() => {
                    Err("Use -ol para crear el enlace o -ol- para omitirlo".into())
                }
                Some(path) => output(
                    path,
                    *i,
                    options,
                    &items[*i],
                    unknown_budget.as_ref(),
                    process,
                ),
                None => decode(*i, state, buf, &mut |_| {}).map(|()| false),
            }
            .map_err(|e| format!("{} ({e})", items[*i].name))
        },
    );
    let mut published = false;
    for result in results {
        published |= result?;
    }
    directory_metadata.sort_by_key(|(_, path)| std::cmp::Reverse(path.components().count()));
    for (i, path) in directory_metadata {
        let item = &items[i];
        if (!options.ignore_mode && item.unix_mode.is_some())
            || options.restore_owner
            || options.restore_time
            || options.newer
            || options.freshen
        {
            let dir = open_directory(&path).map_err(|err| err.to_string())?;
            restore_metadata(&dir, item, options).map_err(|err| err.to_string())?;
        }
    }
    Ok(published)
}
