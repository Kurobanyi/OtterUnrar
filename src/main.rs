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
mod volumes;

use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use aes::{Aes128, Aes256};
use blake2s::Blake2sp;
use crc32::crc32_update;
use headers5::{RAR4_SIGNATURE, RAR5_SIGNATURE};
use headers_old::{OldFileEntry, RAR14_SIGNATURE};
use sha256::{hmac_sha256, pbkdf2_rar5};
use stream::StreamEntry;
use unpack15::Unpacker15;
use unpack20::Unpacker20;
use unpack30::Unpacker30;
use unpack50::Unpacker50;
use volumes::Entry;

const STREAM_BUF_SIZE: usize = 256 * 1024;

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

fn convert_crc_to_mac(crc: u32, hash_key: &[u8; 32]) -> u32 {
    let digest = hmac_sha256(hash_key, &crc.to_le_bytes());
    let mut out = 0u32;
    for (i, &b) in digest.iter().enumerate() {
        out ^= (b as u32) << ((i & 3) * 8);
    }
    out
}

fn copy_stored(
    reader: &mut dyn Read,
    buf: &mut [u8],
    mut remaining: u64,
    mut sink: impl FnMut(&[u8]),
) -> Result<(), String> {
    loop {
        let n = reader.read(buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        let count = remaining.min(n as u64) as usize;
        sink(&buf[..count]);
        remaining -= count as u64;
    }
    if remaining != 0 {
        return Err("Datos almacenados truncados".into());
    }
    Ok(())
}

fn process_rar5_entry(
    entry: &Entry<StreamEntry>,
    password: Option<&str>,
    unpacker: &mut Option<Unpacker50>,
    stream_buf: &mut [u8],
    mut out_cb: impl FnMut(&[u8]),
) -> Result<(u64, u32, Option<[u8; 32]>), String> {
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

    let mut reader = entry.reader();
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
        if entry.packed_size % 16 != 0 {
            return Err("Tamaño cifrado RAR5 inválido".to_string());
        }
        let aes = Aes256::new(&key);
        reader.cbc(crypt.iv, move |iv, data| aes.decrypt_cbc(iv, data));
    }
    if entry.method == 0 {
        copy_stored(&mut reader, stream_buf, entry.unpacked_size, &mut sink)?;
    } else {
        if !entry.is_solid
            && unpacker
                .as_ref()
                .is_some_and(|u| u.win_size < entry.dict_size)
        {
            *unpacker = None;
        }
        let decoder = unpacker.get_or_insert_with(|| Unpacker50::new(entry.dict_size));
        let mut input = bit_input::BitInput::stream(&mut reader);
        let result = decoder.unpack_entry(
            &mut input,
            entry.unpacked_size,
            entry.is_solid,
            entry.extra_dist,
            &mut sink,
        );
        input.finish()?;
        result?;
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

// Las referencias apuntan hacia atrás en el archivo. Se reproduce el grupo
// sólido en un diccionario independiente, sin abrir rutas de destino.
fn copy_source<'a>(
    previous: &'a [Entry<StreamEntry>],
    target: &str,
    size: u64,
    password: Option<&str>,
    buf: &mut [u8],
    unpacker: &mut Option<Unpacker50>,
) -> Result<&'a Entry<StreamEntry>, String> {
    let mut end = previous.len();
    let mut name = target;
    let index = loop {
        let index = previous[..end]
            .iter()
            .rposition(|e| e.name == name && !e.versioned)
            .ok_or_else(|| format!("Referencia no encontrada: {name}"))?;
        let source = &previous[index];
        if source.is_dir || source.unpacked_size != size {
            return Err("Referencia de archivo incompatible".into());
        }
        if let Some(next) = &source.copy_of {
            end = index;
            name = next;
        } else {
            break index;
        }
    };
    let mut start = index;
    while start > 0 && previous[start].is_solid {
        start -= 1;
    }
    for item in &previous[start..index] {
        if !item.is_dir && item.copy_of.is_none() {
            process_rar5_entry(item, password, unpacker, buf, |_| {})?;
        }
    }
    Ok(&previous[index])
}

fn process_old_entry(
    entry: &Entry<OldFileEntry>,
    password: Option<&str>,
    unpacker15: &mut Option<Unpacker15>,
    unpacker20: &mut Option<Unpacker20>,
    unpacker30: &mut Option<Unpacker30>,
    stream_buf: &mut [u8],
    mut out_cb: impl FnMut(&[u8]),
) -> Result<(u64, u32), String> {
    let mut crc = 0xFFFF_FFFFu32;
    let mut checksum = 0u16;
    let mut written = 0u64;
    let mut sink = |chunk: &[u8]| {
        if entry.old_checksum {
            for &byte in chunk {
                checksum = checksum.wrapping_add(u16::from(byte)).rotate_left(1);
            }
        } else {
            crc = crc32_update(crc, chunk);
        }
        written += chunk.len() as u64;
        out_cb(chunk);
    };

    let mut reader = entry.reader();
    if entry.is_encrypted {
        let pwd = password.ok_or("Archivo cifrado: pase -p<contraseña>")?;
        match entry.unp_ver {
            10 | 13 => reader.decrypt(1, crypt_old::rar13_decrypt(pwd)),
            15 => reader.decrypt(1, crypt_old::rar15_decrypt(pwd)),
            20 | 26 => reader.decrypt(16, crypt_old::rar20_decrypt(pwd)),
            29 => {
                let salt = entry.salt.ok_or("Falta salt de archivo RAR3/4")?;
                let (key, iv) = crypt_old::rar3_derive_key_iv(pwd, &salt);
                let aes = Aes128::new(&key);
                reader.cbc(iv, move |iv, data| aes.decrypt_cbc(iv, data));
            }
            version => return Err(format!("Cifrado RAR v{version} desconocido")),
        }
    }

    if entry.method == 0 {
        copy_stored(&mut reader, stream_buf, entry.unpacked_size, &mut sink)?;
    } else {
        let mut input = bit_input::BitInput::stream(&mut reader);
        if !entry.is_solid {
            if unpacker15
                .as_ref()
                .is_some_and(|u| u.win_size < entry.win_size)
            {
                *unpacker15 = None;
            }
            if unpacker20
                .as_ref()
                .is_some_and(|u| u.win_size < entry.win_size)
            {
                *unpacker20 = None;
            }
            if unpacker30
                .as_ref()
                .is_some_and(|u| u.win_size < entry.win_size)
            {
                *unpacker30 = None;
            }
        }
        let result = match entry.unp_ver {
            10 | 13 | 15 => unpacker15
                .get_or_insert_with(|| Unpacker15::new(entry.win_size))
                .unpack_entry(&mut input, entry.unpacked_size, entry.is_solid, &mut sink),
            20 | 26 => unpacker20
                .get_or_insert_with(|| Unpacker20::new(entry.win_size))
                .unpack_entry(&mut input, entry.unpacked_size, entry.is_solid, &mut sink),
            29 => unpacker30
                .get_or_insert_with(|| Unpacker30::new(entry.win_size))
                .unpack_entry(&mut input, entry.unpacked_size, entry.is_solid, &mut sink),
            version => return Err(format!("Compresión RAR v{version} desconocida")),
        };
        input.finish()?;
        result?;
    }

    Ok((
        written,
        if entry.old_checksum {
            checksum.into()
        } else {
            !crc
        },
    ))
}

fn detect_format(file: &mut File) -> Result<u8, String> {
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut sig = [0u8; 8];
    let n = file.read(&mut sig).map_err(|e| e.to_string())?;
    if n >= 8 && sig == RAR5_SIGNATURE {
        Ok(5)
    } else if n >= 7 && (sig[..7] == RAR4_SIGNATURE || sig[..4] == RAR14_SIGNATURE) {
        Ok(4)
    } else {
        Err("El archivo no tiene firma RAR 5.0/7.0 ni RAR 1.5-4.x".to_string())
    }
}

fn print_usage() {
    eprintln!("unrar-rs {} — UnRAR 7.2.4", env!("CARGO_PKG_VERSION"));
    eprintln!("  lb lista nombres, v lista detalles, -mtN usa de 1 a 16 hilos en t, -- termina las opciones");
    eprintln!("Uso:");
    eprintln!("  unrar-rs l <archivo.rar>                     Listar contenido (RAR 1.5-7.x)");
    eprintln!(
        "  unrar-rs t [-p<pass>] <archivo.rar>          Verificar CRC32/BLAKE2sp y descompresión"
    );
    eprintln!("  unrar-rs x [-p<pass>] <archivo.rar> [dir/]   Extraer conservando rutas");
    eprintln!("  unrar-rs e [-p<pass>] <archivo.rar> [dir/]   Extraer sin rutas");
    eprintln!("  unrar-rs p [-p<pass>] <archivo.rar>          Volcar archivos a stdout");
    eprintln!(
        "  unrar-rs bench [MB]                          Benchmark CRC32, BLAKE2sp y AES-256-CBC"
    );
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

    let aes = Aes256::new(&[0; 32]);
    let start = Instant::now();
    aes.decrypt_cbc(&[0; 16], &mut data);
    std::hint::black_box(&data);
    println!(
        "AES-256-CBC ({mb} MiB, {}): {:.1} MiB/s",
        env::consts::ARCH,
        mb as f64 / start.elapsed().as_secs_f64()
    );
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

// Los resultados se publican en orden de archivo. Cada hilo mantiene su
// propio diccionario y búfer. Los grupos sólidos se asignan a un solo hilo.
fn verify_entries<T: Sync, S: Default, R: Send>(
    entries: &[T],
    threads: usize,
    verify: impl Fn(&T, &mut S, &mut [u8]) -> R + Sync,
) -> Vec<R> {
    let workers = threads.min(entries.len()).max(1);
    let run = |worker| {
        let mut state = S::default();
        let mut buf = vec![0; STREAM_BUF_SIZE];
        entries
            .iter()
            .skip(worker)
            .step_by(workers)
            .map(|e| verify(e, &mut state, &mut buf))
            .collect::<Vec<_>>()
    };
    if workers == 1 {
        return run(0);
    }
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers).map(|i| scope.spawn(move || run(i))).collect();
        let mut results: Vec<_> = handles
            .into_iter()
            .map(|h| h.join().unwrap().into_iter())
            .collect();
        (0..entries.len())
            .map(|i| results[i % workers].next().unwrap())
            .collect()
    })
}

fn main() {
    let raw_args: Vec<String> = env::args().collect();
    if raw_args.len() < 2 {
        print_usage();
        std::process::exit(1);
    }

    let command = raw_args[1].to_ascii_lowercase();
    let cmd = command.as_str();
    if matches!(cmd, "-?" | "--help" | "-h") {
        print_usage();
        return;
    }
    if cmd == "--version" {
        println!("unrar-rs {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if cmd == "bench" {
        let mb = raw_args
            .get(2)
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(256);
        if !(1..=1024).contains(&mb) {
            eprintln!("Use entre 1 y 1024 MiB");
            std::process::exit(1);
        }
        run_bench(mb);
        return;
    }

    let mut password: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut threads = 1usize;
    let mut options = true;
    for a in &raw_args[2..] {
        if !options {
            positional.push(a.clone());
        } else if a == "--" {
            options = false;
        } else if let Some(n) = a.strip_prefix("-mt") {
            threads = n
                .parse()
                .ok()
                .filter(|v| (1..=16).contains(v))
                .unwrap_or_else(|| {
                    eprintln!("Use -mt1 a -mt16");
                    std::process::exit(1)
                });
        } else if let Some(p) = a.strip_prefix("-p") {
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

    let mut stream_buf = if cmd == "t" {
        Vec::new()
    } else {
        vec![0u8; STREAM_BUF_SIZE]
    };

    if fmt == 4 {
        let archive = match volumes::read_old(Path::new(archive_path), file, pwd_ref) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("Error analizando '{archive_path}': {e}");
                std::process::exit(3);
            }
        };
        match cmd {
            "lb" => {
                for e in &archive {
                    println!("{}", e.name);
                }
            }
            "l" | "v" => {
                println!(
                    "{:<10} {:<10} {:<9} {:<10} Nombre",
                    "Tamaño", "Comprim.", "Método", "CRC32"
                );
                for e in &archive {
                    let kind = if e.is_dir { "DIR" } else { "FILE" };
                    let method = format!("m{}/v{}/{}", e.method, e.unp_ver, kind);
                    println!(
                        "{:<10} {:<10} {:<9} {:08X}   {}",
                        e.unpacked_size, e.packed_size, method, e.crc32, e.name
                    );
                }
            }
            "t" => {
                if archive.iter().any(|e| e.is_solid) {
                    threads = 1;
                }
                let results = verify_entries(&archive, threads, |e, (u15, u20, u30), buf| {
                    if e.is_dir {
                        return Ok((0, 0));
                    }
                    process_old_entry(e, pwd_ref, u15, u20, u30, buf, |_| {})
                });
                let mut failed = 0usize;
                for (e, result) in archive.iter().zip(results) {
                    if e.is_dir {
                        continue;
                    }
                    match result {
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
                for e in &archive {
                    if e.versioned {
                        if let Err(err) = process_old_entry(
                            e,
                            pwd_ref,
                            &mut unpacker15,
                            &mut unpacker20,
                            &mut unpacker30,
                            &mut stream_buf,
                            |_| {},
                        ) {
                            eprintln!("ERROR   {} ({err})", e.name);
                            failed += 1;
                        }
                        continue;
                    }
                    let target = if cmd == "x" {
                        safe_join(&dest, &e.name)
                    } else {
                        let normalized = e.name.replace('\\', "/");
                        Path::new(&normalized).file_name().map(|n| dest.join(n))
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
                    if let Err(err) = out.flush() {
                        werr = Some(err);
                    }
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
                for e in &archive {
                    if e.is_dir {
                        continue;
                    }
                    let mut write_error = None;
                    let result = process_old_entry(
                        e,
                        pwd_ref,
                        &mut unpacker15,
                        &mut unpacker20,
                        &mut unpacker30,
                        &mut stream_buf,
                        |chunk| {
                            if !e.versioned && write_error.is_none() {
                                write_error = handle.write_all(chunk).err();
                            }
                        },
                    );
                    let valid = matches!(result, Ok((size, actual)) if size == e.unpacked_size && actual == e.crc32);
                    if !valid || write_error.is_some() {
                        eprintln!(
                            "ERROR   {} ({})",
                            e.name,
                            result
                                .err()
                                .or_else(|| write_error.map(|err| err.to_string()))
                                .unwrap_or_else(|| "CRC o tamaño incorrecto".into())
                        );
                        std::process::exit(4);
                    }
                }
                if let Err(err) = handle.flush() {
                    eprintln!("Error de escritura: {err}");
                    std::process::exit(4);
                }
            }
            _ => {
                print_usage();
                std::process::exit(1);
            }
        }
        return;
    }

    let archive = match volumes::read_rar5(Path::new(archive_path), file, pwd_ref) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Error analizando '{archive_path}': {e}");
            std::process::exit(3);
        }
    };

    match cmd {
        "lb" => {
            for e in &archive {
                println!("{}", e.name);
            }
        }
        "l" | "v" => {
            println!(
                "{:<10} {:<10} {:<8} {:<10} Nombre",
                "Tamaño", "Comprim.", "Método", "CRC32"
            );
            for e in &archive {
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
            if archive.iter().any(|e| e.is_solid || e.copy_of.is_some()) {
                threads = 1;
            }
            let results = verify_entries(&archive, threads, |e, decoder, buf| {
                if e.is_dir || e.copy_of.is_some() {
                    return Ok((0, 0, None));
                }
                process_rar5_entry(e, pwd_ref, decoder, buf, |_| {})
            });
            let mut failed = 0usize;
            let mut verified = std::collections::HashMap::new();
            for (e, result) in archive.iter().zip(results) {
                if e.is_dir {
                    continue;
                }
                if let Some(name) = &e.copy_of {
                    if verified.get(name) != Some(&e.unpacked_size) {
                        failed += 1;
                        println!("ERROR   {} (referencia inválida)", e.name);
                    } else {
                        verified.insert(e.name.clone(), e.unpacked_size);
                    }
                    continue;
                }
                match result {
                    Ok((written, actual_crc, actual_blake)) => {
                        let crc_ok = e.crc32.map(|c| c == actual_crc).unwrap_or(true);
                        let blake_ok = match (e.blake2sp, actual_blake) {
                            (Some(exp), Some(act)) => exp == act,
                            _ => true,
                        };
                        if crc_ok && blake_ok && written == e.unpacked_size {
                            verified.insert(e.name.clone(), written);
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
            for (index, e) in archive.iter().enumerate() {
                if e.versioned {
                    if let Err(err) =
                        process_rar5_entry(e, pwd_ref, &mut unpacker, &mut stream_buf, |_| {})
                    {
                        eprintln!("ERROR   {} ({err})", e.name);
                        failed += 1;
                    }
                    continue;
                }
                let target = if cmd == "x" {
                    safe_join(&dest, &e.name)
                } else {
                    let normalized = e.name.replace('\\', "/");
                    Path::new(&normalized).file_name().map(|n| dest.join(n))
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
                let mut replay = None;
                let (source, decoder) = if let Some(name) = &e.copy_of {
                    match copy_source(
                        &archive[..index],
                        name,
                        e.unpacked_size,
                        pwd_ref,
                        &mut stream_buf,
                        &mut replay,
                    ) {
                        Ok(source) => (source, &mut replay),
                        Err(err) => {
                            eprintln!("ERROR   {} ({err})", e.name);
                            failed += 1;
                            continue;
                        }
                    }
                } else {
                    (e, &mut unpacker)
                };
                let mut out = match File::create(&target_path) {
                    Ok(f) => io::BufWriter::with_capacity(1024 * 1024, f),
                    Err(err) => {
                        eprintln!("ERROR   {} ({err})", e.name);
                        failed += 1;
                        continue;
                    }
                };
                let mut write_err = None;
                let res = process_rar5_entry(source, pwd_ref, decoder, &mut stream_buf, |chunk| {
                    if write_err.is_none() {
                        if let Err(err) = out.write_all(chunk) {
                            write_err = Some(err);
                        }
                    }
                });
                if let Err(err) = out.flush() {
                    write_err = Some(err);
                }
                match (res, write_err) {
                    (Ok((written, actual_crc, actual_blake)), None) => {
                        let crc_ok = source.crc32.map(|c| c == actual_crc).unwrap_or(true);
                        let blake_ok = match (source.blake2sp, actual_blake) {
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
            for e in &archive {
                if e.is_dir {
                    continue;
                }
                if e.copy_of.is_some() {
                    continue;
                }
                let mut write_error = None;
                let result =
                    process_rar5_entry(e, pwd_ref, &mut unpacker, &mut stream_buf, |chunk| {
                        if !e.versioned && write_error.is_none() {
                            write_error = handle.write_all(chunk).err();
                        }
                    });
                let valid = matches!(result, Ok((size, actual, hash)) if size == e.unpacked_size && !(e.crc32.is_some_and(|expected| expected != actual) || e.blake2sp.is_some_and(|expected| Some(expected) != hash)));
                if !valid || write_error.is_some() {
                    eprintln!(
                        "ERROR   {} ({})",
                        e.name,
                        result
                            .err()
                            .or_else(|| write_error.map(|err| err.to_string()))
                            .unwrap_or_else(|| "CRC o tamaño incorrecto".into())
                    );
                    std::process::exit(4);
                }
            }
            if let Err(err) = handle.flush() {
                eprintln!("Error de escritura: {err}");
                std::process::exit(4);
            }
        }
        _ => {
            print_usage();
            std::process::exit(1);
        }
    }
}
