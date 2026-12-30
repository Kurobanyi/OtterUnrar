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
    let year: u32 = v[..4].parse().map_err(|_| String::from("Fecha inválida"))?;
    timestamp(
        year,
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

// Fechas UTC, igual que en -ta y -tb. El año máximo se comprueba
// antes de buscar el primer día de cada mes.
fn archive_stamp(mask: &str, now: u64, sequence: u64) -> Result<(String, bool), String> {
    let days = now / 86400;
    let mut year = 1970;
    while year < 9999 && timestamp(year + 1, 1, 1, 0, 0, 0).is_some_and(|t| t <= now) {
        year += 1;
    }
    let max_ts =
        timestamp(9999, 12, 31, 23, 59, 59).ok_or_else(|| String::from("Fecha fuera de rango"))?;
    if now > max_ts {
        return Err("Fecha fuera de rango".into());
    }
    let first = |y, m| timestamp(y, m, 1, 0, 0, 0).unwrap_or(0) / 86400;
    let month = (1..=12)
        .rev()
        .find(|&m| first(year, m) <= days)
        .ok_or_else(|| String::from("Fecha fuera de rango"))?;
    let day = days - first(year, month) + 1;
    let weekday = (days + 3) % 7;
    let ordinal = days - first(year, 1);
    let mut monday = ordinal as i64 - weekday as i64;
    if monday < -3 {
        monday += (first(year, 1) - first(year - 1, 1)) as i64;
    }
    let week = 1 + (monday + 3) / 7;
    let months = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let names = [
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
        "Sunday",
    ];
    let mut result = String::new();
    let mut numbered = false;
    let mut minutes = false;
    let mut quoted = false;
    let mut chars = mask.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '{' || ch == '}' {
            quoted = ch == '{';
            continue;
        }
        let key = ch.to_ascii_uppercase();
        if quoted || !"YMDHISWAENKO".contains(key) {
            result.push(if cfg!(windows) && ch == ':' { '_' } else { ch });
            continue;
        }
        let mut count = 1;
        while chars.next_if(|c| c.to_ascii_uppercase() == key).is_some() {
            count += 1;
        }
        if matches!(key, 'D' | 'Y') {
            minutes = false;
        }
        if key == 'H' {
            minutes = true;
        }
        let field = match key {
            'Y' => format!("{year:04}"),
            'M' if minutes => {
                minutes = false;
                format!("{:02}", now / 60 % 60)
            }
            'M' if count < 3 => format!("{month:02}"),
            'D' => format!("{day:02}"),
            'H' => format!("{:02}", now / 3600 % 24),
            'I' => format!("{:02}", now / 60 % 60),
            'S' => format!("{:02}", now % 60),
            'W' => format!("{week:02}"),
            'A' => (weekday + 1).to_string(),
            'E' => format!("{:03}", ordinal + 1),
            'N' => {
                numbered = true;
                result.push_str(&format!("{sequence:0count$}"));
                continue;
            }
            'M' | 'O' | 'K' => {
                let text = if key == 'K' {
                    names[weekday as usize]
                } else {
                    months[month as usize - 1]
                };
                result.push_str(&text[..text.len().min(count)]);
                continue;
            }
            _ => unreachable!(),
        };
        result.push_str(&field[field.len().saturating_sub(count)..]);
    }
    if quoted || result.contains(['/', '\\']) {
        return Err("Máscara -ag inválida".into());
    }
    Ok((result, numbered))
}

fn archive_name(name: &str, mask: Option<&str>) -> Result<String, String> {
    let path = Path::new(name);
    let Some(mask) = mask else {
        if path.extension().is_none() && !path.exists() && path.with_extension("rar").is_file() {
            return Ok(path.with_extension("rar").to_string_lossy().into_owned());
        }
        return Ok(name.to_owned());
    };
    let prefix = mask.starts_with('+');
    let mask = mask.strip_prefix('+').unwrap_or(mask);
    let mask = if mask.is_empty() {
        "yyyymmddhhmmss"
    } else {
        mask
    };
    let stem = path
        .file_stem()
        .ok_or("Falta el nombre de archivo para -ag")?
        .to_string_lossy();
    let ext = path
        .extension()
        .map_or("rar", |ext| ext.to_str().unwrap_or_default());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut last = None;
    for number in 1..=u64::MAX {
        let (stamp, numbered) = archive_stamp(mask, now, number)?;
        let file = if prefix {
            format!("{stamp}{stem}.{ext}")
        } else {
            format!("{stem}{stamp}.{ext}")
        };
        let candidate = path.with_file_name(file);
        if !numbered || !candidate.try_exists().map_err(|e| e.to_string())? {
            return Ok(last.unwrap_or(candidate).to_string_lossy().into_owned());
        }
        last = Some(candidate);
    }
    Err("Numeración -ag agotada".into())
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
    fn nombres_por_fecha() {
        let now = timestamp(2024, 2, 29, 15, 8, 2).unwrap();
        assert_eq!(
            archive_stamp("YYYYMMDD-HHMMSS", now, 1).unwrap(),
            ("20240229-150802".into(), false)
        );
        assert_eq!(
            archive_stamp("{mes}MMM-YY-KKK-A-EEE-WW-NNN", now, 7).unwrap(),
            ("mesFeb-24-Thu-4-060-09-007".into(), true)
        );
        assert_eq!(
            archive_stamp("{N}N", now, 12).unwrap(),
            ("N12".into(), true)
        );
        assert!(archive_stamp("YY/MM", now, 1).is_err());
    }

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
    pub seconds: u64,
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
        let mut seconds = 0;
        let mut password = None;
        let mut threads = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(4);
        let mut dest = None;
        let mut ad = "";
        let mut generate = None;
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
                "-ol-" => {
                    opts.skip_links = true;
                    opts.symlinks = false;
                }
                "-ol" if cfg!(unix) => {
                    opts.skip_links = false;
                    opts.symlinks = true;
                }
                "-da" if matches!(cmd, "x" | "e") => opts.delete_archive = true,
                "-ow" if cfg!(unix) && matches!(cmd, "x" | "e") => opts.restore_owner = true,
                "-ai" => opts.ignore_mode = true,
                "-mes" => opts.skip_encrypted = true,
                "-kb" => opts.keep_broken = true,
                v if v.starts_with("-limd") || v.starts_with("-limm") => {
                    let bytes = size(&a[5..])?;
                    let limit = (bytes != 0).then_some(bytes);
                    if v.starts_with("-limd") {
                        opts.disk_limit = limit;
                    } else {
                        opts.memory_limit = limit;
                    }
                }
                v if v.starts_with("-limt") => {
                    seconds = a[5..].parse().map_err(|_| "Use -limt<segundos>")?;
                }
                v if v.starts_with("-ag") => generate = Some(&a[3..]),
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
                "-r" | "-v" | "-y" | "-c-" | "-cfg-" | "-idp" | "-scu" | "-scul" => (),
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
        if let Some(name) = stdin {
            if opts.delete_archive {
                return Err("No se puede combinar -da con -si".into());
            }
            if generate.is_some() {
                return Err("No se puede combinar -si con -ag".into());
            }
            positional.insert(0, name);
        }
        let (&archive, mut patterns) = positional.split_first().ok_or("Falta el archivo RAR")?;
        let archive = if stdin.is_some() {
            archive.to_owned()
        } else {
            archive_name(archive, generate)?
        };
        if matches!(ad, "-ad" | "-ad1") {
            let name = &archive;
            if Path::new(name)
                .file_stem()
                .is_some_and(|v| v == "." || v == "..")
            {
                return Err("Nombre de subdirectorio inválido".into());
            }
        }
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
            dest: destination(&archive, dest.unwrap_or_else(|| PathBuf::from(".")), ad),
            archive,
            password,
            threads,
            seconds,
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
    window: usize,
    version: Option<u8>,
    crc: Option<u32>,
    encrypted: bool,
    solid: bool,
    link: bool,
    reference: Option<(&'static str, &'a str)>,
    service: bool,
}

pub trait FileInfo {
    fn info(&self) -> Info<'_>;
}

impl FileInfo for OldFileEntry {
    fn info(&self) -> Info<'_> {
        Info {
            item: Item {
                name: &self.name,
                size: Some(self.unpacked_size),
                dir: self.is_dir,
                starts_group: false,
                is_link: self.is_link,
                link_target: None,
                unix_mode: self.unix_mode,
                owner: Some(&self.owner),
                versioned: self.versioned,
                mtime: self.mtime,
            },
            packed: self.packed_size,
            method: self.method,
            dictionary: self.win_size,
            window: self.win_size,
            version: Some(self.unp_ver),
            crc: Some(self.crc32),
            encrypted: self.is_encrypted,
            solid: self.is_solid,
            link: self.is_link,
            service: self.service,
            reference: None,
        }
    }
}

impl FileInfo for StreamEntry {
    fn info(&self) -> Info<'_> {
        Info {
            item: Item {
                name: &self.name,
                size: self.output_size(),
                dir: self.is_dir,
                starts_group: self.starts_group(),
                is_link: self.is_link,
                link_target: self.link_target.as_deref(),
                unix_mode: self.unix_mode,
                owner: Some(&self.owner),
                versioned: self.versioned,
                mtime: self.mtime,
            },
            packed: self.packed_size,
            method: self.method,
            dictionary: self.dict_size,
            window: self.window_size,
            version: None,
            crc: self.crc32,
            encrypted: self.is_encrypted,
            solid: self.is_solid,
            link: self.is_link,
            service: self.service,
            reference: self
                .copy_of
                .as_deref()
                .map(|target| (if self.hard_link { "HARDLINK" } else { "COPY" }, target)),
        }
    }
}

pub fn prepare<T: FileInfo>(
    cmd: &str,
    archive: &mut Vec<Entry<T>>,
    opts: &Options,
    threads: &mut usize,
    silent: bool,
    stderr: bool,
) -> Option<i32> {
    let list = matches!(cmd, "l" | "v" | "la" | "va" | "lb" | "vb" | "lt" | "vt");
    if opts.skip_links || opts.skip_encrypted {
        let skip = |e: &Entry<T>| {
            let info = e.info();
            (opts.skip_links && info.link) || (opts.skip_encrypted && info.encrypted)
        };
        // Los enlaces RAR5 están en la cabecera y no aportan bytes al diccionario.
        let skips_history = archive.iter().any(|e| {
            let info = e.info();
            skip(e) && info.method != 0 && info.item.link_target.is_none()
        });
        if !list && skips_history && archive.iter().any(|e| e.info().solid) {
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
        if let Some(limit) = opts.memory_limit {
            // Un trabajador reutiliza un diccionario por familia. Las
            // referencias sólidas pueden necesitar otro para reproducir la fuente.
            let solid = archive.iter().any(|e| e.info().solid);
            let replay = archive.iter().any(|e| e.info().reference.is_some());
            let mut windows = [0usize; 4];
            for e in archive.iter().filter(|e| solid || replay || selected(e)) {
                let f = e.info();
                if f.method == 0 || f.item.dir {
                    continue;
                }
                let (index, size) = match f.version {
                    None => (0, f.window),
                    Some(29) => (1, super::Unpacker30::window_size(f.dictionary)),
                    Some(20 | 26) => (2, f.dictionary.max(0x10000).next_power_of_two()),
                    _ => (3, f.dictionary.max(0x10000).next_power_of_two()),
                };
                windows[index] = windows[index].max(size);
            }
            let mut needed = windows.iter().map(|&n| n as u64).sum::<u64>();
            if replay && solid && matches!(cmd, "x" | "e") {
                needed += windows[0] as u64;
            }
            if needed > limit {
                if !silent {
                    eprintln!("Límite -limm excedido. Diccionarios por trabajador: {needed} bytes");
                }
                return Some(15);
            }
            if needed > 0 {
                *threads = (*threads as u64).min(limit / needed) as usize;
            }
        }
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
            let kind = if info.service {
                "SERVICE"
            } else if item.dir {
                "DIR"
            } else if let Some((kind, _)) = info.reference {
                kind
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
            let size = item
                .size
                .map_or_else(|| "?".to_owned(), |size| size.to_string());
            if matches!(cmd, "lt" | "vt") {
                writeln!(
                    writer,
                    "Name: {name}\nType: {kind}\nSize: {}\nPacked size: {}\nCRC32: {crc}",
                    size, info.packed
                )?;
                writeln!(
                    writer,
                    "Compression: {method}\nDictionary: {}\nSolid: {}\nEncrypted: {}",
                    info.dictionary, info.solid, info.encrypted
                )?;
                if let Some(target) = info
                    .reference
                    .map(|(_, target)| target)
                    .or(item.link_target)
                {
                    writeln!(writer, "Target: {target}")?;
                }
                if let Some(mode) = item.unix_mode {
                    writeln!(writer, "Unix mode: {:04o}", mode & 0o7777)?;
                }
                if let Some(owner) = item.owner {
                    for (label, name, id) in [
                        ("Owner", owner.user.as_deref(), owner.uid),
                        ("Group", owner.group.as_deref(), owner.gid),
                    ] {
                        match (name, id) {
                            (Some(name), Some(id)) => writeln!(writer, "{label}: {name} ({id})")?,
                            (Some(name), None) => writeln!(writer, "{label}: {name}")?,
                            (None, Some(id)) => writeln!(writer, "{label}: {id}")?,
                            (None, None) => {}
                        }
                    }
                }
                if let Some(time) = item.mtime {
                    writeln!(writer, "Mtime (Unix): {time}")?;
                }
                writeln!(writer)?;
            } else {
                writeln!(
                    writer,
                    "{:<10} {:<10} {method:<14} {crc:<10} {name}",
                    size, info.packed
                )?;
            }
        }
        writer.flush()
    })();
    Some(if result.is_ok() { 0 } else { 4 })
}
