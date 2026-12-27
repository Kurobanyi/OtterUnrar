// UnRAR source code may be used in any software to handle RAR archives
// without limitations free of charge, but cannot be used to develop RAR
// (WinRAR) compatible archiver and to re-create RAR compression algorithm,
// which is proprietary.

mod aes;
mod bit_input;
mod blake2s;
mod crc32;
mod crypt_old;
mod headers5;
mod headers_old;
mod ppmd;
mod sha1;
mod sha256;
mod stream;
mod unpack15;
mod unpack20;
mod unpack30;
mod unpack50;
mod vint;

use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use aes::{Aes128, Aes256};
use blake2s::Blake2sp;
use crc32::crc32_update;
use headers5::{RAR4_SIGNATURE, RAR5_SIGNATURE};
use headers_old::{parse_rar_old_file, OldFileEntry};
use sha256::{hmac_sha256, pbkdf2_rar5};
use stream::{parse_rar5_file, StreamEntry};
use unpack15::Unpacker15;
use unpack20::Unpacker20;
use unpack30::Unpacker30;
use unpack50::Unpacker50;

const STREAM_BUF_SIZE: usize = 4 * 1024 * 1024;

fn safe_join(base: &Path, entry_name: &str) -> Option<PathBuf> {
    let mut out = base.to_path_buf();
    let normalized = entry_name.replace('\\', "/");
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

fn stream_copy_range(
    file: &mut File,
    offset: u64,
    mut remaining: u64,
    buf: &mut [u8],
    out_cb: &mut impl FnMut(&[u8]),
) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let n = file.read(&mut buf[..to_read])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "archivo truncado durante lectura streaming",
            ));
        }
        out_cb(&buf[..n]);
        remaining -= n as u64;
    }
    Ok(())
}

fn convert_crc_to_mac(crc: u32, hash_key: &[u8; 32]) -> u32 {
    let digest = hmac_sha256(hash_key, &crc.to_le_bytes());
    let mut out = 0u32;
    for (i, &b) in digest.iter().enumerate() {
        out ^= (b as u32) << ((i & 3) * 8);
    }
    out
}

fn process_rar5_entry(
    file: &mut File,
    entry: &StreamEntry,
    password: Option<&str>,
    unpacker: &mut Option<Unpacker50>,
    stream_buf: &mut [u8],
    mut out_cb: impl FnMut(&[u8]),
) -> Result<(u64, u32, Option<[u8; 32]>), String> {
    if entry.split_before || entry.split_after {
        return Err("archivos divididos en múltiples volúmenes aún no soportados".to_string());
    }

    let mut crc = 0xFFFF_FFFFu32;
    let mut blake = entry.blake2sp.map(|_| Blake2sp::new());
    let mut written = 0u64;

    let mut sink = |chunk: &[u8]| {
        crc = crc32_update(crc, chunk);
        if let Some(ref mut b) = blake {
            b.update(chunk);
        }
        written += chunk.len() as u64;
        out_cb(chunk);
    };

    let mut hash_key_for_mac: Option<[u8; 32]> = None;

    if entry.is_encrypted {
        let Some(pwd) = password else {
            return Err("archivo cifrado RAR5: pase -p<contraseña>".to_string());
        };
        let Some(ref crypt) = entry.crypt else {
            return Err("parámetros FHEXTRA_CRYPT incompletos".to_string());
        };
        let (key, hash_key, psw_check_val) =
            pbkdf2_rar5(pwd.as_bytes(), &crypt.salt, crypt.lg2_count);
        if let Some(expected_chk) = crypt.psw_check {
            let mut actual_chk = [0u8; 8];
            for (i, &b) in psw_check_val.iter().enumerate() {
                actual_chk[i % 8] ^= b;
            }
            if actual_chk != expected_chk {
                return Err("contraseña incorrecta (psw_check no coincide)".to_string());
            }
        }
        if crypt.use_hash_mac {
            hash_key_for_mac = Some(hash_key);
        }
        let mut data = vec![0u8; entry.packed_size as usize];
        file.seek(SeekFrom::Start(entry.data_offset))
            .map_err(|e| e.to_string())?;
        file.read_exact(&mut data).map_err(|e| e.to_string())?;
        Aes256::new(&key).decrypt_cbc(&crypt.iv, &mut data);
        if entry.method == 0 {
            let n = (entry.unpacked_size as usize).min(data.len());
            sink(&data[..n]);
        } else {
            if unpacker.is_none() {
                *unpacker = Some(Unpacker50::new(entry.dict_size));
            }
            let u = unpacker.as_mut().unwrap();
            u.unpack_entry(
                &data,
                entry.unpacked_size,
                entry.is_solid,
                entry.extra_dist,
                &mut sink,
            )
            .map_err(|e| e.to_string())?;
        }
    } else if entry.method == 0 {
        stream_copy_range(file, entry.data_offset, entry.packed_size, stream_buf, &mut sink)
            .map_err(|e| e.to_string())?;
    } else {
        let mut packed = vec![0u8; entry.packed_size as usize];
        file.seek(SeekFrom::Start(entry.data_offset))
            .map_err(|e| e.to_string())?;
        file.read_exact(&mut packed).map_err(|e| e.to_string())?;
        if unpacker.is_none() {
            *unpacker = Some(Unpacker50::new(entry.dict_size));
        }
        let u = unpacker.as_mut().unwrap();
        u.unpack_entry(
            &packed,
            entry.unpacked_size,
            entry.is_solid,
            entry.extra_dist,
            &mut sink,
        )
        .map_err(|e| e.to_string())?;
    }

    let mut final_crc = crc ^ 0xFFFF_FFFF;
    let mut final_blake = blake.map(Blake2sp::finalize);
    if let Some(ref hk) = hash_key_for_mac {
        final_crc = convert_crc_to_mac(final_crc, hk);
        if let Some(b) = final_blake {
            final_blake = Some(hmac_sha256(hk, &b));
        }
    }
    Ok((written, final_crc, final_blake))
}

fn process_old_entry(
    file: &mut File,
    entry: &OldFileEntry,
    password: Option<&str>,
    unpacker15: &mut Option<Unpacker15>,
    unpacker20: &mut Option<Unpacker20>,
    unpacker30: &mut Option<Unpacker30>,
    stream_buf: &mut [u8],
    mut out_cb: impl FnMut(&[u8]),
) -> Result<(u64, u32), String> {
    if entry.split_before || entry.split_after {
        return Err("archivos RAR3/4 divididos aún no soportados".to_string());
    }

    let mut crc = 0xFFFF_FFFFu32;
    let mut written = 0u64;
    let mut sink = |chunk: &[u8]| {
        crc = crc32_update(crc, chunk);
        written += chunk.len() as u64;
        out_cb(chunk);
    };

    // Archivos cifrados RAR3/4: siempre hay que leer todo el bloque cifrado
    // a memoria, descifrarlo con AES-128-CBC (clave derivada de la
    // contraseña + salt de 8 bytes) y recién entonces entregarlo, igual
    // cifrado o no, al descompresor que corresponda según `unp_ver`.
    let plain: Option<Vec<u8>> = if entry.is_encrypted {
        let Some(pwd) = password else {
            return Err("archivo cifrado: pase -p<contraseña>".to_string());
        };
        let mut data = vec![0u8; entry.packed_size as usize];
        file.seek(SeekFrom::Start(entry.data_offset)).map_err(|e| e.to_string())?;
        file.read_exact(&mut data).map_err(|e| e.to_string())?;
        match entry.unp_ver {
            13 => crypt_old::rar13_decrypt(&mut data, pwd),
            15 => crypt_old::rar15_decrypt(&mut data, pwd),
            20 | 26 => crypt_old::rar20_decrypt(&mut data, pwd)?,
            29..=u8::MAX => {
                let Some(salt) = entry.salt else {
                    return Err("archivo RAR3/4 cifrado sin salt en cabecera".to_string());
                };
                if entry.packed_size % 16 != 0 {
                    return Err("tamaño comprimido cifrado no es múltiplo de 16 bytes".to_string());
                }
                let (key, iv) = crypt_old::rar3_derive_key_iv(pwd, &salt);
                Aes128::new(&key).decrypt_cbc(&iv, &mut data);
            }
            version => return Err(format!("cifrado RAR v{version} aún no soportado")),
        }
        Some(data)
    } else { None };

    if entry.method == 0 {
        if let Some(data) = &plain {
            let n = (entry.unpacked_size as usize).min(data.len());
            sink(&data[..n]);
        } else {
            stream_copy_range(file, entry.data_offset, entry.packed_size, stream_buf, &mut sink)
                .map_err(|e| e.to_string())?;
        }
    } else if entry.unp_ver == 29 {
        let packed = match &plain {
            Some(data) => data.clone(),
            None => {
                let mut packed = vec![0u8; entry.packed_size as usize];
                file.seek(SeekFrom::Start(entry.data_offset))
                    .map_err(|e| e.to_string())?;
                file.read_exact(&mut packed).map_err(|e| e.to_string())?;
                packed
            }
        };
        if unpacker30.is_none() {
            *unpacker30 = Some(Unpacker30::new(entry.win_size));
        }
        let u = unpacker30.as_mut().unwrap();
        u.unpack_entry(&packed, entry.unpacked_size, entry.is_solid, &mut sink)
            .map_err(|e| e.to_string())?;
    } else if entry.unp_ver == 20 || entry.unp_ver == 26 {
        let packed = match &plain {
            Some(data) => data.clone(),
            None => {
                let mut packed = vec![0u8; entry.packed_size as usize];
                file.seek(SeekFrom::Start(entry.data_offset))
                    .map_err(|e| e.to_string())?;
                file.read_exact(&mut packed).map_err(|e| e.to_string())?;
                packed
            }
        };
        if unpacker20.is_none() {
            *unpacker20 = Some(Unpacker20::new(entry.win_size));
        }
        let u = unpacker20.as_mut().unwrap();
        u.unpack_entry(&packed, entry.unpacked_size, entry.is_solid, &mut sink)
            .map_err(|e| e.to_string())?;
    } else if entry.unp_ver == 15 {
        let packed = match &plain {
            Some(data) => data.clone(),
            None => {
                let mut packed = vec![0u8; entry.packed_size as usize];
                file.seek(SeekFrom::Start(entry.data_offset))
                    .map_err(|e| e.to_string())?;
                file.read_exact(&mut packed).map_err(|e| e.to_string())?;
                packed
            }
        };
        if unpacker15.is_none() {
            *unpacker15 = Some(Unpacker15::new(entry.win_size));
        }
        let u = unpacker15.as_mut().unwrap();
        u.unpack_entry(&packed, entry.unpacked_size, entry.is_solid, &mut sink)
            .map_err(|e| e.to_string())?;
    } else {
        return Err(format!(
            "compresión RAR v{} método m{} aún pendiente",
            entry.unp_ver, entry.method
        ));
    }

    Ok((written, crc ^ 0xFFFF_FFFF))
}

fn detect_format(file: &mut File) -> Result<u8, String> {
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut sig = [0u8; 8];
    let n = file.read(&mut sig).map_err(|e| e.to_string())?;
    if n >= 8 && sig == RAR5_SIGNATURE {
        Ok(5)
    } else if n >= 7 && sig[..7] == RAR4_SIGNATURE {
        Ok(4)
    } else {
        Err("El archivo no tiene firma RAR 5.0/7.0 ni RAR 1.5-4.x".to_string())
    }
}

fn print_usage() {
    eprintln!("unrar-rs 0.5.0 — Port progresivo a Rust puro de UnRAR 7.2.4");
    eprintln!("Uso:");
    eprintln!("  unrar-rs l <archivo.rar>                     Listar contenido (RAR 1.5-7.x)");
    eprintln!("  unrar-rs t [-p<pass>] <archivo.rar>          Verificar CRC32/BLAKE2sp y descompresión");
    eprintln!("  unrar-rs x [-p<pass>] <archivo.rar> [dir/]   Extraer conservando rutas");
    eprintln!("  unrar-rs e [-p<pass>] <archivo.rar> [dir/]   Extraer sin rutas");
    eprintln!("  unrar-rs p [-p<pass>] <archivo.rar>          Volcar archivos a stdout");
    eprintln!("  unrar-rs bench [MB]                          Benchmark CRC32 y BLAKE2sp (1 vs 4 hilos)");
}

fn run_bench(mb: usize) {
    let size = mb.max(1) * 1024 * 1024;
    let mut data = vec![0u8; size];
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    for b in &mut data {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *b = (state >> 32) as u8;
    }

    let t0 = Instant::now();
    let c = crc32::crc32(&data);
    let crc_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let crc_mbs = (size as f64 / (1024.0 * 1024.0)) / t0.elapsed().as_secs_f64();

    let t1 = Instant::now();
    let h = blake2s::blake2sp(&data);
    let b2_ms = t1.elapsed().as_secs_f64() * 1000.0;
    let b2_mbs = (size as f64 / (1024.0 * 1024.0)) / t1.elapsed().as_secs_f64();

    let t2 = Instant::now();
    let hp = blake2s::blake2sp_parallel(&data);
    let b2p_ms = t2.elapsed().as_secs_f64() * 1000.0;
    let b2p_mbs = (size as f64 / (1024.0 * 1024.0)) / t2.elapsed().as_secs_f64();
    assert_eq!(h, hp, "BLAKE2sp paralelo no coincide con serial");

    println!("CRC32 ({mb} MB):          {crc_ms:7.2} ms  ({crc_mbs:6.1} MB/s)  hash={c:#010x}");
    println!(
        "BLAKE2sp 1T ({mb} MB):    {b2_ms:7.2} ms  ({b2_mbs:6.1} MB/s)  hash={:02x}{:02x}{:02x}{:02x}...",
        h[0], h[1], h[2], h[3]
    );
    println!(
        "BLAKE2sp 4T ({mb} MB):    {b2p_ms:7.2} ms  ({b2p_mbs:6.1} MB/s)  hash={:02x}{:02x}{:02x}{:02x}...",
        hp[0], hp[1], hp[2], hp[3]
    );
}

fn main() {
    let raw_args: Vec<String> = env::args().collect();
    if raw_args.len() < 2 {
        print_usage();
        std::process::exit(1);
    }

    let cmd = raw_args[1].as_str();
    if cmd == "bench" {
        let mb = raw_args
            .get(2)
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(256);
        run_bench(mb);
        return;
    }

    let mut password: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();
    for a in &raw_args[2..] {
        if let Some(p) = a.strip_prefix("-p") {
            password = Some(p.to_string());
        } else {
            positional.push(a.clone());
        }
    }

    if positional.is_empty() {
        print_usage();
        std::process::exit(1);
    }

    let archive_path = &positional[0];
    let dest_arg = positional.get(1).map(String::as_str);
    let pwd_ref = password.as_deref();
    let mut file = match File::open(archive_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Error abriendo '{archive_path}': {e}");
            std::process::exit(2);
        }
    };

    let fmt = match detect_format(&mut file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Error analizando '{archive_path}': {e}");
            std::process::exit(3);
        }
    };

    let mut stream_buf = vec![0u8; STREAM_BUF_SIZE];

    if fmt == 4 {
        let archive = match parse_rar_old_file(&mut file, pwd_ref) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("Error analizando '{archive_path}': {e}");
                std::process::exit(3);
            }
        };
        match cmd {
            "l" => {
                println!(
                    "{:<10} {:<10} {:<9} {:<10} Nombre",
                    "Tamaño", "Comprim.", "Método", "CRC32"
                );
                for e in &archive.entries {
                    let kind = if e.is_dir { "DIR" } else { "FILE" };
                    let method = format!("m{}/v{}/{}", e.method, e.unp_ver, kind);
                    println!(
                        "{:<10} {:<10} {:<9} {:08X}   {}",
                        e.unpacked_size, e.packed_size, method, e.crc32, e.name
                    );
                }
            }
            "t" => {
                let mut unpacker15 = None;
                let mut unpacker20 = None;
                let mut unpacker30 = None;
                let mut failed = 0usize;
                for e in &archive.entries {
                    if e.is_dir {
                        continue;
                    }
                    match process_old_entry(
                        &mut file,
                        e,
                        pwd_ref,
                        &mut unpacker15,
                        &mut unpacker20,
                        &mut unpacker30,
                        &mut stream_buf,
                        |_| {},
                    ) {
                        Ok((written, actual_crc)) => {
                            if actual_crc == e.crc32 && written == e.unpacked_size {
                                println!("OK      {}", e.name);
                            } else {
                                failed += 1;
                                println!("ERROR   {} (crc/size mismatch)", e.name);
                            }
                        }
                        Err(err) => {
                            failed += 1;
                            println!("ERROR   {} ({err})", e.name);
                        }
                    }
                }
                if failed > 0 {
                    std::process::exit(4);
                }
                println!("All OK");
            }
            "x" | "e" => {
                let dest = PathBuf::from(dest_arg.unwrap_or("."));
                let _ = fs::create_dir_all(&dest);
                let mut unpacker15 = None;
                let mut unpacker20 = None;
                let mut unpacker30 = None;
                let mut failed = 0usize;
                for e in &archive.entries {
                    let target = if cmd == "x" {
                        safe_join(&dest, &e.name)
                    } else {
                        let normalized = e.name.replace('\\', "/");
                        Path::new(&normalized)
                            .file_name()
                            .map(|n| dest.join(n))
                    };
                    let Some(target_path) = target else {
                        failed += 1;
                        continue;
                    };
                    if e.is_dir {
                        let _ = fs::create_dir_all(&target_path);
                        continue;
                    }
                    if let Some(parent) = target_path.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let mut out = match File::create(&target_path) {
                        Ok(f) => io::BufWriter::with_capacity(1024 * 1024, f),
                        Err(err) => {
                            eprintln!("ERROR   {} ({err})", e.name);
                            failed += 1;
                            continue;
                        }
                    };
                    let mut werr = None;
                    let res = process_old_entry(
                        &mut file,
                        e,
                        pwd_ref,
                        &mut unpacker15,
                        &mut unpacker20,
                        &mut unpacker30,
                        &mut stream_buf,
                        |chunk| {
                            if werr.is_none() {
                                if let Err(err) = out.write_all(chunk) {
                                    werr = Some(err);
                                }
                            }
                        },
                    );
                    let _ = out.flush();
                    match (res, werr) {
                        (Ok((written, actual_crc)), None)
                            if actual_crc == e.crc32 && written == e.unpacked_size => {}
                        (Err(err), _) => {
                            failed += 1;
                            eprintln!("ERROR   {} ({err})", e.name);
                        }
                        _ => {
                            failed += 1;
                            eprintln!("ERROR   {} (crc/write mismatch)", e.name);
                        }
                    }
                }
                if failed > 0 {
                    std::process::exit(4);
                }
                println!("All OK");
            }
            "p" => {
                let stdout = io::stdout();
                let mut handle = io::BufWriter::new(stdout.lock());
                let mut unpacker15 = None;
                let mut unpacker20 = None;
                let mut unpacker30 = None;
                for e in &archive.entries {
                    if e.is_dir {
                        continue;
                    }
                    let _ = process_old_entry(
                        &mut file,
                        e,
                        pwd_ref,
                        &mut unpacker15,
                        &mut unpacker20,
                        &mut unpacker30,
                        &mut stream_buf,
                        |chunk| {
                            let _ = handle.write_all(chunk);
                        },
                    );
                }
                let _ = handle.flush();
            }
            _ => {
                print_usage();
                std::process::exit(1);
            }
        }
        return;
    }

    let archive = match parse_rar5_file(&mut file, pwd_ref) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Error analizando '{archive_path}': {e}");
            std::process::exit(3);
        }
    };

    match cmd {
        "l" => {
            println!(
                "{:<10} {:<10} {:<8} {:<10} Nombre",
                "Tamaño", "Comprim.", "Método", "CRC32"
            );
            for e in &archive.entries {
                let crc_s = e
                    .crc32
                    .map(|c| format!("{c:08X}"))
                    .unwrap_or_else(|| "--------".to_string());
                let kind = if e.is_dir { "DIR" } else { "FILE" };
                let method = format!("m{}/{kind}", e.method);
                println!(
                    "{:<10} {:<10} {:<8} {:<10} {}",
                    e.unpacked_size, e.packed_size, method, crc_s, e.name
                );
            }
        }
        "t" => {
            let mut unpacker = None;
            let mut failed = 0usize;
            for e in &archive.entries {
                if e.is_dir {
                    continue;
                }
                match process_rar5_entry(
                    &mut file,
                    e,
                    pwd_ref,
                    &mut unpacker,
                    &mut stream_buf,
                    |_| {},
                ) {
                    Ok((written, actual_crc, actual_blake)) => {
                        let crc_ok = e.crc32.map(|c| c == actual_crc).unwrap_or(true);
                        let blake_ok = match (e.blake2sp, actual_blake) {
                            (Some(exp), Some(act)) => exp == act,
                            _ => true,
                        };
                        if crc_ok && blake_ok && written == e.unpacked_size {
                            println!("OK      {}", e.name);
                        } else {
                            failed += 1;
                            println!(
                                "ERROR   {} (crc_ok={crc_ok}, blake_ok={blake_ok}, size={written}/{})",
                                e.name, e.unpacked_size
                            );
                        }
                    }
                    Err(err) => {
                        failed += 1;
                        println!("ERROR   {} ({err})", e.name);
                    }
                }
            }
            if failed > 0 {
                std::process::exit(4);
            }
            println!("All OK");
        }
        "x" | "e" => {
            let dest = PathBuf::from(dest_arg.unwrap_or("."));
            if let Err(err) = fs::create_dir_all(&dest) {
                eprintln!("No se pudo crear '{}': {err}", dest.display());
                std::process::exit(2);
            }
            let mut unpacker = None;
            let mut failed = 0usize;
            for e in &archive.entries {
                let target = if cmd == "x" {
                    safe_join(&dest, &e.name)
                } else {
                    let normalized = e.name.replace('\\', "/");
                    Path::new(&normalized)
                        .file_name()
                        .map(|n| dest.join(n))
                };
                let Some(target_path) = target else {
                    eprintln!("OMITIDO (ruta insegura): {}", e.name);
                    failed += 1;
                    continue;
                };
                if e.is_dir {
                    let _ = fs::create_dir_all(&target_path);
                    continue;
                }
                if let Some(parent) = target_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let mut out = match File::create(&target_path) {
                    Ok(f) => io::BufWriter::with_capacity(1024 * 1024, f),
                    Err(err) => {
                        eprintln!("ERROR   {} ({err})", e.name);
                        failed += 1;
                        continue;
                    }
                };
                let mut write_err = None;
                let res = process_rar5_entry(
                    &mut file,
                    e,
                    pwd_ref,
                    &mut unpacker,
                    &mut stream_buf,
                    |chunk| {
                        if write_err.is_none() {
                            if let Err(err) = out.write_all(chunk) {
                                write_err = Some(err);
                            }
                        }
                    },
                );
                let _ = out.flush();
                match (res, write_err) {
                    (Ok((written, actual_crc, actual_blake)), None) => {
                        let crc_ok = e.crc32.map(|c| c == actual_crc).unwrap_or(true);
                        let blake_ok = match (e.blake2sp, actual_blake) {
                            (Some(exp), Some(act)) => exp == act,
                            _ => true,
                        };
                        if !(crc_ok && blake_ok && written == e.unpacked_size) {
                            failed += 1;
                            eprintln!("ERROR CRC/HASH: {}", e.name);
                        }
                    }
                    (Err(err), _) => {
                        failed += 1;
                        eprintln!("ERROR   {} ({err})", e.name);
                    }
                    (_, Some(err)) => {
                        failed += 1;
                        eprintln!("ERROR   {} ({err})", e.name);
                    }
                }
            }
            if failed > 0 {
                std::process::exit(4);
            }
            println!("All OK");
        }
        "p" => {
            let stdout = io::stdout();
            let mut handle = io::BufWriter::new(stdout.lock());
            let mut unpacker = None;
            for e in &archive.entries {
                if e.is_dir {
                    continue;
                }
                let _ = process_rar5_entry(
                    &mut file,
                    e,
                    pwd_ref,
                    &mut unpacker,
                    &mut stream_buf,
                    |chunk| {
                        let _ = handle.write_all(chunk);
                    },
                );
            }
            let _ = handle.flush();
        }
        _ => {
            print_usage();
            std::process::exit(1);
        }
    }
}
