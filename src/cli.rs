// Opciones de selección y presentación de la interfaz de consola.
use std::{
    io::{self, BufRead},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub fn masks(value: &str, lists: bool) -> Result<Vec<String>, String> {
    if !lists || !value.starts_with('@') {
        return Ok(vec![value.to_owned()]);
    }
    let path = &value[1..];
    let input: Box<dyn BufRead> = if path.is_empty() {
        Box::new(io::stdin().lock())
    } else {
        Box::new(io::BufReader::new(
            std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?,
        ))
    };
    let mut result = Vec::new();
    for line in input.lines() {
        let line = line.map_err(|e| e.to_string())?;
        let name = line.trim_start_matches('\u{feff}').trim().trim_matches('"');
        if !name.is_empty() && !name.starts_with("//") {
            result.push(name.to_owned());
        }
    }
    if result.is_empty() {
        return Err("Lista de archivos vacía".into());
    }
    Ok(result)
}

pub fn size(value: &str) -> Result<u64, String> {
    let end = value
        .bytes()
        .take_while(|b| b.is_ascii_digit() || *b == b'.')
        .count();
    let (whole, fraction) = value[..end].split_once('.').unwrap_or((&value[..end], ""));
    if whole.is_empty() || fraction.len() > 18 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Tamaño inválido".into());
    }
    let scale: u128 = match &value[end..] {
        "" | "b" | "B" => 1,
        "k" | "KiB" => 1024,
        "m" | "MiB" => 1 << 20,
        "g" | "GiB" => 1 << 30,
        "t" | "TiB" => 1 << 40,
        "K" | "KB" => 1000,
        "M" | "MB" => 1_000_000,
        "G" | "GB" => 1_000_000_000,
        "T" | "TB" => 1_000_000_000_000,
        _ => return Err("Unidad de tamaño inválida".into()),
    };
    let integer = whole.parse::<u64>().map_err(|_| "Tamaño inválido")? as u128;
    let decimals = fraction.parse::<u128>().unwrap_or(0);
    let bytes = integer * scale + decimals * scale / 10u128.pow(fraction.len() as u32);
    u64::try_from(bytes).map_err(|_| "Tamaño fuera de rango".into())
}

fn timestamp(year: u32, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> Option<u64> {
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = [
        31,
        28 + u32::from(leap),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let m = month as usize - 1;
    if day == 0 || day > days[m] {
        return None;
    }
    let leaps = |y: u32| y / 4 - y / 100 + y / 400;
    let n =
        (year - 1970) * 365 + leaps(year - 1) - leaps(1969) + days[..m].iter().sum::<u32>() + day
            - 1;
    Some(n as u64 * 86400 + (hour * 3600 + minute * 60 + second) as u64)
}

pub fn dos_time(t: u32) -> Option<u64> {
    timestamp(
        1980 + (t >> 25),
        t >> 21 & 15,
        t >> 16 & 31,
        t >> 11 & 31,
        t >> 5 & 63,
        (t & 31) * 2,
    )
}

pub fn date(value: &str) -> Result<u64, String> {
    let v = value.strip_prefix('m').unwrap_or(value);
    if !matches!(v.len(), 4 | 6 | 8 | 10 | 12 | 14) || !v.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Fecha inválida".into());
    }
    let pair = |i, default| {
        v.get(i..i + 2)
            .and_then(|s| s.parse().ok())
            .unwrap_or(default)
    };
    timestamp(
        v[..4].parse().unwrap(),
        pair(4, 1),
        pair(6, 1),
        pair(8, 0),
        pair(10, 0),
        pair(12, 0),
    )
    .ok_or_else(|| "Fecha fuera de rango".into())
}

pub fn relative(value: &str) -> Result<u64, String> {
    let mut total = 0u64;
    let mut v = value.strip_prefix('m').unwrap_or(value);
    if v.is_empty() {
        return Err("Falta duración".into());
    }
    while !v.is_empty() {
        let end = v.bytes().take_while(u8::is_ascii_digit).count();
        let n: u64 = v[..end].parse().map_err(|_| "Duración incorrecta")?;
        let factor = match v.as_bytes().get(end) {
            Some(b'w') => 604800,
            Some(b'd') => 86400,
            Some(b'h') => 3600,
            Some(b'm') => 60,
            Some(b's') => 1,
            _ => return Err("Use w/d/h/m/s".into()),
        };
        total = n
            .checked_mul(factor)
            .and_then(|t| total.checked_add(t))
            .ok_or("Duración fuera de rango")?;
        v = &v[end + 1..];
    }
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .saturating_sub(total))
}

pub fn destination(archive: &str, base: PathBuf, ad: &str) -> PathBuf {
    let path = Path::new(archive);
    let parent = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let stem = path.file_stem().unwrap_or_default();
    match ad {
        "-ad" => base.join(stem),
        "-ad1" => parent.join(stem),
        "-ad2" => parent.to_owned(),
        _ => base,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checked_dates_and_sizes() {
        assert_eq!(date("19700101").unwrap(), 0);
        assert_eq!(date("20000229").unwrap(), 951782400);
        assert!(date("20230229").is_err());
        assert!(date("202413").is_err());
        assert_eq!(dos_time(0x210000), Some(315532800));
        assert_eq!(size("2g").unwrap(), 2147483648);
        assert_eq!(size("2G").unwrap(), 2000000000);
        assert_eq!(size("1.5k").unwrap(), 1536);
        assert!(size("18446744073709551615g").is_err());
    }
}

pub struct Command {
    pub options: super::extract::Options,
    pub archive: String,
    pub dest: PathBuf,
    pub password: Option<String>,
    pub threads: usize,
    pub silent: bool,
    pub stderr: bool,
    pub stdin: bool,
}

impl Command {
    pub fn parse(cmd: &str, args: &[String]) -> Result<Self, String> {
        let mut opts = super::extract::Options {
            flat: cmd == "e",
            ..Default::default()
        };
        let mut password = None;
        let mut threads = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(4);
        let mut dest = None;
        let mut ad = "";
        let mut scan = true;
        let mut lists = true;
        let mut positional = Vec::new();
        let mut silent = false;
        let mut stderr = false;
        let mut stdin = None;
        if args
            .iter()
            .take_while(|a| a.as_str() != "--")
            .any(|a| a.to_ascii_lowercase().starts_with("-si"))
            && args
                .iter()
                .any(|a| matches!(a.to_ascii_lowercase().as_str(), "-n@" | "-x@" | "@"))
        {
            return Err("No se puede leer el RAR y una lista de stdin a la vez".into());
        }
        for a in args {
            let a = a.as_str();
            if !scan || !a.starts_with('-') {
                positional.push(a);
                continue;
            }
            // El nombre de la opción no distingue mayúsculas. Conservar los valores.
            let lower = a.to_ascii_lowercase();
            match lower.as_str() {
                "--" => scan = false,
                "-@" => lists = false,
                "-@+" => lists = true,
                "-o-" | "-o+" | "-or" => {
                    opts.skip_existing = lower == "-o-";
                    opts.auto_rename = lower == "-or";
                }
                "-ep" => opts.flat = true,
                "-ol-" => opts.skip_links = true,
                "-mes" => opts.skip_encrypted = true,
                "-kb" => opts.keep_broken = true,
                v if v.starts_with("-limd") => opts.disk_limit = Some(size(&a[5..])?),
                "-ad" => ad = "-ad",
                "-ad1" => ad = "-ad1",
                "-ad2" => ad = "-ad2",
                "-cl" | "-cu" => opts.uppercase = Some(lower == "-cu"),
                "-u" | "-f" => {
                    opts.freshen = lower == "-f";
                    opts.newer = lower == "-u";
                }
                "-ts" | "-tsm" | "-tsm+" => opts.restore_time = true,
                "-ts-" | "-tsm-" => opts.restore_time = false,
                "-ver" | "-ver0" => {
                    opts.all_versions = true;
                    opts.version = None;
                }
                v if v.starts_with("-ver") => {
                    opts.version = Some(
                        v[4..]
                            .parse::<u64>()
                            .map_err(|_| "Versión de archivo inválida")?,
                    );
                    opts.all_versions = false;
                }
                "-idq" | "-idc" | "-idn" => opts.quiet = true,
                "-inul" => {
                    opts.quiet = true;
                    silent = true;
                }
                "-ierr" => stderr = true,
                v if v.starts_with("-si") => {
                    let name = if a.len() == 3 { "stdin.rar" } else { &a[3..] };
                    if name.contains(['/', '\\', ':']) || matches!(name, "." | "..") {
                        return Err("Nombre de stdin inválido".into());
                    }
                    stdin = Some(name);
                }
                "-p-" => password = None,
                // El lector ya incluye subdirectorios y volúmenes, no lee rar.ini
                // ni restaura atributos o comentarios y funciona sin preguntas.
                "-r" | "-v" | "-y" | "-ai" | "-c-" | "-cfg-" | "-idp" | "-scu" | "-scul" => (),
                v if v.starts_with("-mt") => {
                    threads = a[3..]
                        .parse()
                        .ok()
                        .filter(|n| (1..=64).contains(n))
                        .ok_or("Use -mt1 a -mt64")?;
                }
                v if v.starts_with("-p") => password = Some(a[2..].to_owned()),
                v if v.starts_with("-op") && a.len() > 3 => dest = Some(PathBuf::from(&a[3..])),
                v if v.starts_with("-ep4") || v.starts_with("-ap") => {
                    let n = if v.starts_with("-ep4") { 4 } else { 3 };
                    let prefix = a[n..].replace('\\', "/");
                    let prefix = prefix.trim_matches('/');
                    if prefix.is_empty() || prefix.split('/').any(|p| matches!(p, "." | "..")) {
                        return Err("Prefijo inválido".into());
                    }
                    opts.prefix = Some(prefix.to_owned());
                }
                v if v.starts_with("-sl") => opts.less = Some(size(&a[3..])?),
                v if v.starts_with("-sm") => opts.more = Some(size(&a[3..])?),
                v if v.starts_with("-ta") => opts.after = Some(date(&v[3..])?),
                v if v.starts_with("-tb") => opts.before = Some(date(&v[3..])?),
                v if v.starts_with("-tn") => opts.after = Some(relative(&v[3..])?),
                v if v.starts_with("-to") => opts.before = Some(relative(&v[3..])?),
                v if v.starts_with("-x") && a.len() > 2 => {
                    opts.exclude.extend(masks(&a[2..], lists)?)
                }
                v if v.starts_with("-n") && a.len() > 2 => {
                    opts.include.extend(masks(&a[2..], lists)?)
                }
                _ => return Err(format!("Opción desconocida: {a}")),
            }
        }
        if matches!(ad, "-ad" | "-ad1") {
            let name = stdin
                .or_else(|| positional.first().copied())
                .unwrap_or_default();
            if Path::new(name)
                .file_stem()
                .is_some_and(|v| v == "." || v == "..")
            {
                return Err("Nombre de subdirectorio inválido".into());
            }
        }
        if let Some(name) = stdin {
            positional.insert(0, name);
        }
        let (&archive, mut patterns) = positional.split_first().ok_or("Falta el archivo RAR")?;
        if matches!(cmd, "x" | "e") && dest.is_none() {
            if let Some(last) = patterns
                .last()
                .filter(|p| !p.contains(['*', '?']) && !(lists && p.starts_with('@')))
            {
                dest = Some(PathBuf::from(last));
                patterns = &patterns[..patterns.len() - 1];
            }
        }
        for p in patterns {
            opts.include.extend(masks(p, lists)?);
        }
        Ok(Self {
            options: opts,
            archive: archive.into(),
            dest: destination(archive, dest.unwrap_or_else(|| PathBuf::from(".")), ad),
            password,
            threads,
            silent,
            stderr,
            stdin: stdin.is_some(),
        })
    }
}

// El lector de volúmenes necesita seek y reapertura por cada hilo.
pub struct Spool(pub PathBuf);
impl Spool {
    pub fn stdin() -> io::Result<Self> {
        let mut builder = std::fs::OpenOptions::new();
        builder.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            builder.mode(0o600);
        }
        let dir = std::env::temp_dir();
        for i in 0..100 {
            let path = dir.join(format!("otter-stdin-{}-{i}.rar", std::process::id()));
            match builder.open(&path) {
                Ok(mut file) => {
                    let tmp = Self(path);
                    let result = io::copy(&mut io::stdin().lock(), &mut file);
                    drop(file);
                    result?;
                    return Ok(tmp);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::other("No se pudo crear el temporal para stdin"))
    }
}
impl Drop for Spool {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

use super::{
    extract::{Item, Options},
    Entry, OldFileEntry, StreamEntry,
};

pub struct Info<'a> {
    pub item: Item<'a>,
    packed: u64,
    method: u8,
    dictionary: usize,
    version: Option<u8>,
    crc: Option<u32>,
    encrypted: bool,
    solid: bool,
    link: bool,
}

pub trait FileInfo {
    fn info(&self) -> Info<'_>;
}

impl FileInfo for OldFileEntry {
    fn info(&self) -> Info<'_> {
        Info {
            item: Item {
                name: &self.name,
                size: self.unpacked_size,
                dir: self.is_dir,
                versioned: self.versioned,
                mtime: self.mtime,
            },
            packed: self.packed_size,
            method: self.method,
            dictionary: self.win_size,
            version: Some(self.unp_ver),
            crc: Some(self.crc32),
            encrypted: self.is_encrypted,
            solid: self.is_solid,
            link: self.is_link,
        }
    }
}

impl FileInfo for StreamEntry {
    fn info(&self) -> Info<'_> {
        Info {
            item: Item {
                name: &self.name,
                size: self.unpacked_size,
                dir: self.is_dir,
                versioned: self.versioned,
                mtime: self.mtime,
            },
            packed: self.packed_size,
            method: self.method,
            dictionary: self.dict_size,
            version: None,
            crc: self.crc32,
            encrypted: self.is_encrypted,
            solid: self.is_solid,
            link: self.is_link,
        }
    }
}

pub fn prepare<T: FileInfo>(
    cmd: &str,
    archive: &mut Vec<Entry<T>>,
    opts: &Options,
    silent: bool,
    stderr: bool,
) -> Option<i32> {
    let list = matches!(cmd, "l" | "v" | "la" | "va" | "lb" | "vb" | "lt" | "vt");
    if opts.skip_links || opts.skip_encrypted {
        let skip = |e: &Entry<T>| {
            let info = e.info();
            (opts.skip_links && info.link) || (opts.skip_encrypted && info.encrypted)
        };
        if !list && archive.iter().any(|e| e.info().solid) && archive.iter().any(skip) {
            if !silent {
                eprintln!("No se puede omitir una dependencia sólida");
            }
            return Some(4);
        }
        archive.retain(|e| !skip(e));
        if archive.is_empty() {
            return Some(10);
        }
    }
    let selected = |e: &Entry<T>| {
        let f = e.info().item;
        if matches!(cmd, "x" | "e" | "p") {
            opts.output_name(f.name, f.versioned)
                .is_some_and(|name| opts.selected(name, f.size, f.mtime))
        } else {
            opts.selected(f.name, f.size, f.mtime)
        }
    };
    if (opts.filtered() || opts.version.is_some()) && !archive.iter().any(selected) {
        return Some(10);
    }
    if !list {
        return None;
    }
    if silent || opts.quiet {
        return Some(0);
    }
    let mut writer: Box<dyn io::Write> = if stderr {
        Box::new(io::stderr().lock())
    } else {
        Box::new(io::stdout().lock())
    };
    let result = (|| -> io::Result<()> {
        if !matches!(cmd, "lb" | "vb" | "lt" | "vt") {
            writeln!(
                writer,
                "{:<10} {:<10} {:<14} {:<10} Nombre",
                "Tamaño", "Comprim.", "Método", "CRC32"
            )?;
        }
        for e in archive.iter().filter(|e| selected(e)) {
            let info = e.info();
            let item = info.item;
            let name = opts.display_name(item.name);
            if matches!(cmd, "lb" | "vb") {
                writeln!(writer, "{name}")?;
                continue;
            }
            let kind = if item.dir {
                "DIR"
            } else if info.link {
                "LINK"
            } else {
                "FILE"
            };
            let method = match info.version {
                Some(v) => format!("m{}/v{v}/{kind}", info.method),
                None => format!("m{}/{kind}", info.method),
            };
            let crc = info
                .crc
                .map(|c| format!("{c:08X}"))
                .unwrap_or_else(|| "--------".into());
            if matches!(cmd, "lt" | "vt") {
                writeln!(
                    writer,
                    "Name: {name}\nType: {kind}\nSize: {}\nPacked size: {}\nCRC32: {crc}",
                    item.size, info.packed
                )?;
                writeln!(
                    writer,
                    "Compression: {method}\nDictionary: {}\nSolid: {}\nEncrypted: {}",
                    info.dictionary, info.solid, info.encrypted
                )?;
                if let Some(time) = item.mtime {
                    writeln!(writer, "Mtime (Unix): {time}")?;
                }
                writeln!(writer)?;
            } else {
                writeln!(
                    writer,
                    "{:<10} {:<10} {method:<14} {crc:<10} {name}",
                    item.size, info.packed
                )?;
            }
        }
        writer.flush()
    })();
    Some(if result.is_ok() { 0 } else { 4 })
}
