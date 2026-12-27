// UnRAR source code may be used in any software to handle RAR archives
// without limitations free of charge, but cannot be used to develop RAR
// (WinRAR) compatible archiver and to re-create RAR compression algorithm,
// which is proprietary.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::headers_old::{parse_rar_old_file, OldFileEntry};
use crate::stream::{parse_rar5_file, StreamEntry};

struct Segment {
    path: Arc<Path>,
    offset: u64,
    size: u64,
}

pub struct Entry<T> {
    header: T,
    segments: Vec<Segment>,
}

impl<T> Deref for Entry<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.header
    }
}

impl<T> Entry<T> {
    pub fn copy_packed(
        &self,
        buf: &mut [u8],
        mut sink: impl FnMut(&[u8]),
    ) -> io::Result<()> {
        for part in &self.segments {
            if part.size == 0 {
                continue;
            }
            let mut file = File::open(&part.path)?;
            file.seek(SeekFrom::Start(part.offset))?;
            let mut remaining = part.size;
            while remaining > 0 {
                let count = remaining.min(buf.len() as u64) as usize;
                file.read_exact(&mut buf[..count])?;
                sink(&buf[..count]);
                remaining -= count as u64;
            }
        }
        Ok(())
    }

    pub fn read_packed(&self) -> Result<Vec<u8>, String> {
        let size = self.segments.iter().try_fold(0usize, |total, part| {
            total.checked_add(usize::try_from(part.size).ok()?)
        }).ok_or("Tamaño comprimido fuera de rango")?;
        let mut data = Vec::new();
        data.try_reserve_exact(size).map_err(|err| err.to_string())?;
        data.resize(size, 0);
        let mut tail = data.as_mut_slice();
        for part in &self.segments {
            let (chunk, rest) = tail.split_at_mut(part.size as usize);
            tail = rest;
            if !chunk.is_empty() {
                let mut file = File::open(&part.path).map_err(|err| err.to_string())?;
                file.seek(SeekFrom::Start(part.offset)).map_err(|err| err.to_string())?;
                file.read_exact(chunk).map_err(|err| err.to_string())?;
            }
        }
        Ok(data)
    }
}

trait Header {
    fn segment(&self, path: Arc<Path>) -> Segment;
    fn split_before(&self) -> bool;
    fn split_after(&self) -> bool;
    fn append(&mut self, next: Self) -> Result<(), String>;
}

macro_rules! segment_fields {
    () => {
        fn segment(&self, path: Arc<Path>) -> Segment {
            Segment { path, offset: self.data_offset, size: self.packed_size }
        }
        fn split_before(&self) -> bool { self.split_before }
        fn split_after(&self) -> bool { self.split_after }
    };
}

impl Header for OldFileEntry {
    segment_fields!();

    fn append(&mut self, next: Self) -> Result<(), String> {
        if self.name != next.name || self.is_dir || next.is_dir
            || self.method != next.method || self.unp_ver != next.unp_ver
            || self.is_encrypted != next.is_encrypted
        {
            return Err(format!("Continuación RAR3/4 inválida para '{}'", self.name));
        }
        self.packed_size = joined_size(self.packed_size, next.packed_size)?;
        self.split_after = next.split_after;
        self.crc32 = next.crc32;
        Ok(())
    }
}

impl Header for StreamEntry {
    segment_fields!();

    fn append(&mut self, next: Self) -> Result<(), String> {
        if self.name != next.name || self.is_dir || next.is_dir
            || self.method != next.method || self.algo_version != next.algo_version
            || self.is_encrypted != next.is_encrypted
        {
            return Err(format!("Continuación RAR5 inválida para '{}'", self.name));
        }
        self.packed_size = joined_size(self.packed_size, next.packed_size)?;
        self.split_after = next.split_after;
        self.crc32 = next.crc32;
        self.blake2sp = next.blake2sp;
        // La primera parte aporta el IV para el flujo CBC. La última indica
        // si el hash de los datos descomprimidos está autenticado.
        if let (Some(first), Some(last)) = (&mut self.crypt, &next.crypt) {
            first.use_hash_mac = last.use_hash_mac;
        }
        Ok(())
    }
}

fn joined_size(first: u64, second: u64) -> Result<u64, String> {
    first.checked_add(second).ok_or_else(|| "Tamaño comprimido fuera de rango".to_string())
}

struct Volume<T> {
    entries: Vec<T>,
    is_volume: bool,
    numbered: bool,
    number: Option<u64>,
    encrypted: bool,
    more: Option<bool>,
}

pub fn read_old(path: &Path, first: File, password: Option<&str>) -> Result<Vec<Entry<OldFileEntry>>, String> {
    read_volumes(path, first, |file| {
        let archive = parse_rar_old_file(file, password)?;
        Ok(Volume {
            entries: archive.entries,
            is_volume: archive.is_volume,
            numbered: archive.new_numbering,
            number: None,
            encrypted: archive.has_encrypted_headers,
            more: archive.next_volume,
        })
    })
}

pub fn read_rar5(path: &Path, first: File, password: Option<&str>) -> Result<Vec<Entry<StreamEntry>>, String> {
    read_volumes(path, first, |file| {
        let archive = parse_rar5_file(file, password)?;
        Ok(Volume {
            entries: archive.entries,
            is_volume: archive.volume_number.is_some(),
            numbered: true,
            number: archive.volume_number,
            encrypted: archive.has_encrypted_headers,
            more: Some(archive.next_volume),
        })
    })
}

fn read_volumes<T: Header>(
    first_path: &Path,
    mut file: File,
    mut parse: impl FnMut(&mut File) -> Result<Volume<T>, String>,
) -> Result<Vec<Entry<T>>, String> {
    let mut path: Arc<Path> = Arc::from(first_path);
    let mut entries = Vec::new();
    let mut pending: Option<Entry<T>> = None;
    let mut first_encrypted = None;
    let mut index = 0u64;
    loop {
        let volume = parse(&mut file).map_err(|err| format!("{}: {err}", path.display()))?;
        if index > 0 && !volume.is_volume
            || volume.number.is_some_and(|number| number != index)
            || first_encrypted.is_some_and(|encrypted| encrypted != volume.encrypted)
        {
            return Err(format!("Volumen inesperado: {}", path.display()));
        }
        first_encrypted = Some(volume.encrypted);

        for header in volume.entries {
            let segment = header.segment(path.clone());
            let entry = match pending.take() {
                Some(mut entry) if header.split_before() => {
                    entry.header.append(header)?;
                    entry.segments.push(segment);
                    entry
                }
                None if !header.split_before() => Entry { header, segments: vec![segment] },
                _ => return Err(format!("Falta una parte del archivo en {}", path.display())),
            };
            if entry.header.split_after() {
                pending = Some(entry);
            } else {
                entries.push(entry);
            }
        }

        let required = pending.is_some() || volume.more == Some(true);
        if !required && (volume.more.is_some() || !volume.is_volume) {
            return Ok(entries);
        }
        let Some(next) = next_name(&path, volume.numbered) else {
            if !required {
                return Ok(entries);
            }
            return Err(format!("No se puede determinar el siguiente volumen de {}", path.display()));
        };
        file = match File::open(&next) {
            Ok(file) => file,
            Err(err) if !required && err.kind() == io::ErrorKind::NotFound => return Ok(entries),
            Err(err) => return Err(format!("No se pudo abrir el volumen {}: {err}", next.display())),
        };
        path = Arc::from(next);
        index += 1;
    }
}

fn next_name(path: &Path, numbered: bool) -> Option<PathBuf> {
    let name = path.file_name()?.to_str()?;
    let (stem, ext) = name.rsplit_once('.')?;
    if numbered {
        let first_digit = stem.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        let digits = &stem[first_digit..];
        if let Ok(number) = digits.parse::<u64>() {
            let next = number.checked_add(1)?;
            return Some(path.with_file_name(format!(
                "{}{:0width$}.{}", &stem[..first_digit], next, ext, width = digits.len()
            )));
        }
    }
    let lower = ext.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let next_ext = if lower == "rar" {
        "r00".to_string()
    } else if bytes.len() == 3 && (b'r'..=b'z').contains(&bytes[0]) {
        let number = lower.get(1..)?.parse::<u8>().ok()?;
        if number < 99 {
            format!("{}{:02}", char::from(bytes[0]), number + 1)
        } else if bytes[0] < b'z' {
            format!("{}00", char::from(bytes[0] + 1))
        } else {
            return None;
        }
    } else {
        return None;
    };
    let next_ext = if ext.as_bytes()[0].is_ascii_uppercase() {
        next_ext.to_ascii_uppercase()
    } else {
        next_ext
    };
    Some(path.with_extension(next_ext))
}
