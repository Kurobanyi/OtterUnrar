// UnRAR source code may be used in any software to handle RAR archives
// without limitations free of charge, but cannot be used to develop RAR
// (WinRAR) compatible archiver and to re-create RAR compression algorithm,
// which is proprietary.
//
// Port de `headers5.hpp` y lectura de cabeceras RAR 5.0/7.0 de `arcread.cpp`.

use crate::crc32::crc32;
use crate::vint::read_vint;

pub const RAR5_SIGNATURE: [u8; 8] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];
#[allow(dead_code)]
pub const RAR4_SIGNATURE: [u8; 7] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00];

// Tipos de bloque RAR 5.0
pub const HEAD5_MAIN: u64 = 1;
pub const HEAD5_FILE: u64 = 2;
pub const HEAD5_SERVICE: u64 = 3;
pub const HEAD5_CRYPT: u64 = 4;
pub const HEAD5_ENDARC: u64 = 5;

// Flags comunes de bloque
pub const HFL_EXTRA: u64 = 0x0001;
pub const HFL_DATA: u64 = 0x0002;
pub const HFL_SPLITBEFORE: u64 = 0x0008;
pub const HFL_SPLITAFTER: u64 = 0x0010;

// Flags de archivo (FHFL_*)
pub const FHFL_DIRECTORY: u64 = 0x0001;
pub const FHFL_UTIME: u64 = 0x0002;
pub const FHFL_CRC32: u64 = 0x0004;
pub const FHFL_UNPUNKNOWN: u64 = 0x0008;

// Extra records de archivo
pub const FHEXTRA_CRYPT: u64 = 0x01;
pub const FHEXTRA_HASH: u64 = 0x02;
pub const FHEXTRA_HASH_BLAKE2: u64 = 0x00;

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct FileEntry<'a> {
    pub name: String,
    pub is_dir: bool,
    pub is_solid: bool,
    pub is_encrypted: bool,
    pub split_before: bool,
    pub split_after: bool,
    pub algo_version: u8, // 0 = RAR5, 1 = RAR7
    pub method: u8,       // 0 = store, 1..5 = compressed
    pub dict_size: usize,
    pub extra_dist: bool,
    pub unpacked_size: u64,
    pub packed_size: u64,
    pub crc32: Option<u32>,
    pub blake2sp: Option<[u8; 32]>,
    pub mtime: Option<u32>,
    pub data: &'a [u8],
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct Archive<'a> {
    pub entries: Vec<FileEntry<'a>>,
    pub is_solid: bool,
    pub has_encrypted_headers: bool,
}

#[derive(Debug)]
pub enum ParseError {
    NotRar5,
    BadHeaderCrc { offset: usize, expected: u32, actual: u32 },
    Truncated { offset: usize },
    EncryptedHeaders,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotRar5 => write!(f, "El archivo no tiene firma RAR 5.0/7.0"),
            Self::BadHeaderCrc {
                offset,
                expected,
                actual,
            } => write!(
                f,
                "CRC32 de cabecera inválido en offset {offset:#x}: esperado {expected:#010x}, obtenido {actual:#010x}"
            ),
            Self::Truncated { offset } => write!(f, "Archivo truncado en offset {offset:#x}"),
            Self::EncryptedHeaders => write!(f, "Cabeceras cifradas (-hp) aún no soportadas en OtterUnrar"),
        }
    }
}

impl std::error::Error for ParseError {}

pub(crate) fn decode_dict_size(comp_info: u64) -> (usize, bool, u8, u8, bool) {
    let algo = (comp_info & 0x3F) as u8;
    let is_solid = (comp_info & 0x40) != 0;
    let method = ((comp_info >> 7) & 0x07) as u8;
    let dict_bits = (comp_info >> 10) & 0x1F;
    let dict_fract = (comp_info >> 15) & 0x1F;
    let rar5_compat = (comp_info & 0x0010_0000) != 0;

    let base = 0x20000u64 << dict_bits;
    let dict_size = if algo >= 1 && !rar5_compat {
        base + (base / 32) * dict_fract
    } else {
        base
    };
    let extra_dist = algo >= 1 && !rar5_compat;
    (usize::try_from(dict_size).unwrap_or(usize::MAX), is_solid, method, algo, extra_dist)
}

#[allow(dead_code)]
pub fn parse_rar5(buf: &[u8]) -> Result<Archive<'_>, ParseError> {
    if buf.len() < RAR5_SIGNATURE.len() || buf[..8] != RAR5_SIGNATURE {
        return Err(ParseError::NotRar5);
    }

    let mut pos = 8usize;
    let mut entries = Vec::new();
    let mut is_solid = false;
    let has_encrypted_headers = false;

    while pos + 7 <= buf.len() {
        let block_start = pos;
        let head_crc = u32::from_le_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
        pos += 4;
        let size_start = pos;
        let head_size = read_vint(buf, &mut pos).ok_or(ParseError::Truncated { offset: block_start })? as usize;
        let head_end = pos.checked_add(head_size).ok_or(ParseError::Truncated { offset: block_start })?;
        if head_end > buf.len() {
            return Err(ParseError::Truncated { offset: block_start });
        }

        // En RAR 5.0 el CRC32 cubre desde el inicio de header_size hasta el final de la cabecera.
        let actual_crc = crc32(&buf[size_start..head_end]);
        if actual_crc != head_crc {
            return Err(ParseError::BadHeaderCrc {
                offset: block_start,
                expected: head_crc,
                actual: actual_crc,
            });
        }

        let mut hpos = pos;
        let head_type = read_vint(buf, &mut hpos).ok_or(ParseError::Truncated { offset: block_start })?;
        let head_flags = read_vint(buf, &mut hpos).ok_or(ParseError::Truncated { offset: block_start })?;

        let extra_size = if (head_flags & HFL_EXTRA) != 0 {
            read_vint(buf, &mut hpos).ok_or(ParseError::Truncated { offset: block_start })? as usize
        } else {
            0
        };
        let data_size = if (head_flags & HFL_DATA) != 0 {
            read_vint(buf, &mut hpos).ok_or(ParseError::Truncated { offset: block_start })?
        } else {
            0
        };

        let data_start = head_end;
        let data_end = data_start
            .checked_add(data_size as usize)
            .ok_or(ParseError::Truncated { offset: data_start })?;
        if data_end > buf.len() {
            return Err(ParseError::Truncated { offset: data_start });
        }

        match head_type {
            HEAD5_MAIN => {
                let arc_flags = read_vint(buf, &mut hpos).ok_or(ParseError::Truncated { offset: block_start })?;
                if (arc_flags & 0x0004) != 0 {
                    is_solid = true;
                }
            }
            HEAD5_CRYPT => {
                return Err(ParseError::EncryptedHeaders);
            }
            HEAD5_FILE => {
                let file_flags = read_vint(buf, &mut hpos).ok_or(ParseError::Truncated { offset: block_start })?;
                let unpacked_size = read_vint(buf, &mut hpos).ok_or(ParseError::Truncated { offset: block_start })?;
                let _attrs = read_vint(buf, &mut hpos).ok_or(ParseError::Truncated { offset: block_start })?;
                let mtime = if (file_flags & FHFL_UTIME) != 0 {
                    if hpos + 4 > head_end {
                        return Err(ParseError::Truncated { offset: hpos });
                    }
                    let t = u32::from_le_bytes([buf[hpos], buf[hpos + 1], buf[hpos + 2], buf[hpos + 3]]);
                    hpos += 4;
                    Some(t)
                } else {
                    None
                };
                let file_crc = if (file_flags & FHFL_CRC32) != 0 {
                    if hpos + 4 > head_end {
                        return Err(ParseError::Truncated { offset: hpos });
                    }
                    let c = u32::from_le_bytes([buf[hpos], buf[hpos + 1], buf[hpos + 2], buf[hpos + 3]]);
                    hpos += 4;
                    Some(c)
                } else {
                    None
                };
                let comp_info = read_vint(buf, &mut hpos).ok_or(ParseError::Truncated { offset: block_start })?;
                let _host_os = read_vint(buf, &mut hpos).ok_or(ParseError::Truncated { offset: block_start })?;
                let name_len = read_vint(buf, &mut hpos).ok_or(ParseError::Truncated { offset: block_start })? as usize;
                if hpos + name_len > head_end {
                    return Err(ParseError::Truncated { offset: hpos });
                }
                let name = String::from_utf8_lossy(&buf[hpos..hpos + name_len]).into_owned();
                hpos += name_len;

                let (dict_size, entry_solid, method, algo_version, extra_dist) =
                    decode_dict_size(comp_info);

                let mut is_encrypted = false;
                let mut blake2sp_hash = None;
                let extra_end = (hpos + extra_size).min(head_end);
                while hpos < extra_end {
                    let rec_size = match read_vint(buf, &mut hpos) {
                        Some(v) => v as usize,
                        None => break,
                    };
                    let rec_end = (hpos + rec_size).min(extra_end);
                    let rec_type = match read_vint(buf, &mut hpos) {
                        Some(v) => v,
                        None => break,
                    };
                    match rec_type {
                        FHEXTRA_CRYPT => is_encrypted = true,
                        FHEXTRA_HASH => {
                            if let Some(hash_type) = read_vint(buf, &mut hpos) {
                                if hash_type == FHEXTRA_HASH_BLAKE2 && hpos + 32 <= rec_end {
                                    let mut h = [0u8; 32];
                                    h.copy_from_slice(&buf[hpos..hpos + 32]);
                                    blake2sp_hash = Some(h);
                                }
                            }
                        }
                        _ => {}
                    }
                    hpos = rec_end;
                }

                let _ = (file_flags & FHFL_UNPUNKNOWN) != 0;
                entries.push(FileEntry {
                    name,
                    is_dir: (file_flags & FHFL_DIRECTORY) != 0,
                    is_solid: entry_solid,
                    is_encrypted,
                    split_before: (head_flags & HFL_SPLITBEFORE) != 0,
                    split_after: (head_flags & HFL_SPLITAFTER) != 0,
                    algo_version,
                    method,
                    dict_size,
                    extra_dist,
                    unpacked_size,
                    packed_size: data_size,
                    crc32: file_crc,
                    blake2sp: blake2sp_hash,
                    mtime,
                    data: &buf[data_start..data_end],
                });
            }
            HEAD5_SERVICE => {}
            HEAD5_ENDARC => break,
            _ => {}
        }

        pos = data_end;
    }

    Ok(Archive {
        entries,
        is_solid,
        has_encrypted_headers,
    })
}

#[cfg(all(test, target_pointer_width = "64"))]
#[test]
fn fractional_rar7_dictionary_is_not_truncated() {
    let (size, _, _, _, extra) = decode_dict_size(1 | (15 << 10) | (16 << 15));
    assert!(extra);
    assert_eq!(size, 6usize << 30);
}
