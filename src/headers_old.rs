// UnRAR source code may be used in any software to handle RAR archives
// without limitations free of charge, but cannot be used to develop RAR
// (WinRAR) compatible archiver and to re-create RAR compression algorithm,
// which is proprietary.
//
// Port del lector de cabeceras RAR 1.5 - 4.x (`arcread.cpp`, `headers.hpp`).

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};

use crate::aes::Aes128;
use crate::crc32::crc32;
use crate::crypt_old::rar3_derive_key_iv;
use crate::headers5::RAR4_SIGNATURE;

pub const HEAD3_MAIN: u8 = 0x73;
pub const HEAD3_FILE: u8 = 0x74;
pub const HEAD3_SERVICE: u8 = 0x7A;
pub const HEAD3_ENDARC: u8 = 0x7B;

pub const MHD_SOLID: u16 = 0x0008;
pub const MHD_PASSWORD: u16 = 0x0080;

pub const LHD_SPLIT_BEFORE: u16 = 0x0001;
pub const LHD_SPLIT_AFTER: u16 = 0x0002;
pub const LHD_PASSWORD: u16 = 0x0004;
pub const LHD_SOLID: u16 = 0x0010;
pub const LHD_WINDOWMASK: u16 = 0x00E0;
pub const LHD_DIRECTORY: u16 = 0x00E0;
pub const LHD_LARGE: u16 = 0x0100;
pub const LHD_SALT: u16 = 0x0400;
pub const LONG_BLOCK: u16 = 0x8000;

#[derive(Debug, Clone)]
pub struct OldFileEntry {
    pub name: String,
    pub is_dir: bool,
    #[allow(dead_code)]
    pub is_solid: bool,
    pub is_encrypted: bool,
    pub split_before: bool,
    pub split_after: bool,
    pub unp_ver: u8,
    pub method: u8, // 0 = store, 1..5 = compressed
    #[allow(dead_code)]
    pub win_size: usize,
    pub unpacked_size: u64,
    pub packed_size: u64,
    pub crc32: u32,
    pub data_offset: u64,
    /// Salt de 8 bytes (presente si `LHD_SALT`), necesario junto con la
    /// contraseña para derivar la clave AES-128 de archivos cifrados.
    pub salt: Option<[u8; 8]>,
}

#[derive(Debug)]
pub struct OldArchive {
    pub entries: Vec<OldFileEntry>,
    pub is_volume: bool,
    pub new_numbering: bool,
    pub next_volume: Option<bool>,
    #[allow(dead_code)]
    pub is_solid: bool,
    #[allow(dead_code)]
    pub has_encrypted_headers: bool,
}

fn read_exact_or_eof(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

/// Parsea las cabeceras de un archivo RAR 1.5 - 4.x en modo streaming.
pub fn parse_rar_old_file(file: &mut File, password: Option<&str>) -> Result<OldArchive, String> {
    let file_len = file.metadata().map_err(|e| e.to_string())?.len();
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;

    let mut sig = [0u8; 7];
    if read_exact_or_eof(file, &mut sig).map_err(|e| e.to_string())? < 7 || sig != RAR4_SIGNATURE {
        return Err("El archivo no tiene firma RAR 1.5-4.x".to_string());
    }

    let mut pos = 7u64;
    let mut entries = Vec::new();
    let mut is_solid = false;
    let mut has_encrypted_headers = false;
    let mut is_volume = false;
    let mut new_numbering = false;
    let mut next_volume = None;

    while pos + 7 <= file_len {
        file.seek(SeekFrom::Start(pos)).map_err(|e| e.to_string())?;
        let encrypted = has_encrypted_headers && pos > 7;
        let (hdr, head_end) = if encrypted {
            let Some(pwd) = password else {
                return Err("Cabeceras cifradas RAR3/4 (-hp): pase -p<contraseña>".to_string());
            };
            let mut salt = [0u8; 8];
            if read_exact_or_eof(file, &mut salt).map_err(|e| e.to_string())? < salt.len() {
                return Err(format!("Salt de cabecera RAR3/4 truncado en offset {pos:#x}"));
            }
            let mut first_block = [0u8; 16];
            if read_exact_or_eof(file, &mut first_block).map_err(|e| e.to_string())? < first_block.len() {
                return Err(format!("Cabecera cifrada RAR3/4 truncada en offset {pos:#x}"));
            }
            let (key, iv) = rar3_derive_key_iv(pwd, &salt);
            let aes = Aes128::new(&key);
            let mut first_plain = first_block;
            aes.decrypt_cbc(&iv, &mut first_plain);
            let head_size = u16::from_le_bytes([first_plain[5], first_plain[6]]) as usize;
            if head_size < 7 {
                return Err(format!("Cabecera cifrada RAR3/4 inválida en offset {pos:#x} (password incorrecta o size={head_size})"));
            }
            let encrypted_size = head_size.checked_add(15).ok_or_else(|| "Cabecera RAR3/4 demasiado grande".to_string())? & !15;
            let physical_end = pos.checked_add(8 + encrypted_size as u64)
                .ok_or_else(|| format!("Cabecera RAR3/4 inválida en offset {pos:#x}"))?;
            if physical_end > file_len {
                return Err(format!("Cabecera cifrada RAR3/4 truncada en offset {pos:#x}"));
            }
            let mut encrypted_bytes = vec![0u8; encrypted_size];
            encrypted_bytes[..16].copy_from_slice(&first_block);
            if encrypted_size > 16 {
                file.read_exact(&mut encrypted_bytes[16..]).map_err(|e| e.to_string())?;
            }
            aes.decrypt_cbc(&iv, &mut encrypted_bytes);
            (encrypted_bytes[..head_size].to_vec(), physical_end)
        } else {
            let mut short_hdr = [0u8; 7];
            if read_exact_or_eof(file, &mut short_hdr).map_err(|e| e.to_string())? < 7 {
                break;
            }
            let head_size = u16::from_le_bytes([short_hdr[5], short_hdr[6]]) as usize;
            if head_size < 7 {
                return Err(format!("Cabecera RAR3/4 inválida en offset {pos:#x} (size={head_size})"));
            }
            let physical_end = pos.checked_add(head_size as u64)
                .ok_or_else(|| format!("Cabecera RAR3/4 inválida en offset {pos:#x}"))?;
            if physical_end > file_len {
                return Err(format!("Cabecera RAR3/4 truncada en offset {pos:#x}"));
            }
            let mut hdr = vec![0u8; head_size];
            hdr[..7].copy_from_slice(&short_hdr);
            if head_size > 7 {
                file.read_exact(&mut hdr[7..]).map_err(|e| e.to_string())?;
            }
            (hdr, physical_end)
        };
        let short_hdr = &hdr[..7];
        let head_crc = u16::from_le_bytes([short_hdr[0], short_hdr[1]]);
        let head_type = short_hdr[2];
        let head_flags = u16::from_le_bytes([short_hdr[3], short_hdr[4]]);
        // En RAR 1.5-4.x el CRC de cabecera son los 16 bits bajos de CRC32(&hdr[2..]).
        let calc_crc = (crc32(&hdr[2..]) & 0xFFFF) as u16;
        if calc_crc != head_crc && head_type != HEAD3_ENDARC {
            return Err(format!(
                "CRC16 de cabecera RAR3/4 inválido en offset {pos:#x}: esperado {head_crc:#06x}, obtenido {calc_crc:#06x}"
            ));
        }

        let add_size = if (head_flags & LONG_BLOCK) != 0 && hdr.len() >= 11 {
            u32::from_le_bytes([hdr[7], hdr[8], hdr[9], hdr[10]]) as u64
        } else {
            0
        };

        let mut data_size = add_size;

        match head_type {
            HEAD3_MAIN => {
                is_volume = (head_flags & 0x0001) != 0;
                new_numbering = (head_flags & 0x0010) != 0;
                is_solid = (head_flags & MHD_SOLID) != 0;
                has_encrypted_headers = (head_flags & MHD_PASSWORD) != 0;
            }
            HEAD3_FILE | HEAD3_SERVICE => {
                if hdr.len() < 32 {
                    return Err(format!("Cabecera FILE RAR3/4 demasiado corta en {pos:#x}"));
                }
                let pack_low = u32::from_le_bytes([hdr[7], hdr[8], hdr[9], hdr[10]]) as u64;
                let unp_low = u32::from_le_bytes([hdr[11], hdr[12], hdr[13], hdr[14]]) as u64;
                let file_crc = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
                let unp_ver = hdr[24];
                let method = hdr[25].saturating_sub(0x30);
                let name_size = u16::from_le_bytes([hdr[26], hdr[27]]) as usize;
                let file_attr = u32::from_le_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]);

                let mut off = 32usize;
                let (pack_high, unp_high) = if (head_flags & LHD_LARGE) != 0 && off + 8 <= hdr.len() {
                    let ph = u32::from_le_bytes([hdr[off], hdr[off + 1], hdr[off + 2], hdr[off + 3]]) as u64;
                    let uh = u32::from_le_bytes([hdr[off + 4], hdr[off + 5], hdr[off + 6], hdr[off + 7]]) as u64;
                    off += 8;
                    (ph, uh)
                } else {
                    (0, 0)
                };

                let packed_size = (pack_high << 32) | pack_low;
                let unpacked_size = (unp_high << 32) | unp_low;
                data_size = packed_size;

                let name_end = (off + name_size).min(hdr.len());
                let raw_name = &hdr[off..name_end];
                let name_bytes = raw_name.split(|&b| b == 0).next().unwrap_or(raw_name);
                let name = String::from_utf8_lossy(name_bytes).into_owned();
                off = name_end;

                let salt = if (head_flags & LHD_SALT) != 0 && off + 8 <= hdr.len() {
                    let s: [u8; 8] = hdr[off..off + 8].try_into().unwrap();
                    Some(s)
                } else {
                    None
                };

                let mut is_dir = (head_flags & LHD_WINDOWMASK) == LHD_DIRECTORY;
                if unp_ver < 20 && (file_attr & 0x10) != 0 {
                    is_dir = true;
                }
                let win_size = if is_dir {
                    0
                } else {
                    0x10000usize << ((head_flags & LHD_WINDOWMASK) >> 5)
                };

                if head_type == HEAD3_FILE {
                    entries.push(OldFileEntry {
                        name,
                        is_dir,
                        is_solid: (head_flags & LHD_SOLID) != 0,
                        is_encrypted: (head_flags & LHD_PASSWORD) != 0,
                        split_before: (head_flags & LHD_SPLIT_BEFORE) != 0,
                        split_after: (head_flags & LHD_SPLIT_AFTER) != 0,
                        unp_ver,
                        method,
                        win_size,
                        unpacked_size,
                        packed_size,
                        crc32: file_crc,
                        data_offset: head_end,
                        salt,
                    });
                }
            }
            HEAD3_ENDARC => {
                next_volume = Some((head_flags & 0x0001) != 0);
                break;
            }
            _ => {}
        }

        let next_pos = head_end.checked_add(data_size).filter(|end| *end <= file_len)
            .ok_or_else(|| format!("Datos RAR3/4 truncados en offset {head_end:#x}"))?;
        if next_pos <= pos {
            break;
        }
        pos = next_pos;
    }

    Ok(OldArchive {
        entries,
        is_volume,
        new_numbering,
        next_volume,
        is_solid,
        has_encrypted_headers,
    })
}
