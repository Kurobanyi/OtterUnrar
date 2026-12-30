// UnRAR source code may be used in any software to handle RAR archives
// without limitations free of charge, but cannot be used to develop RAR
// (WinRAR) compatible archiver and to re-create RAR compression algorithm,
// which is proprietary.

mod aes;
mod bit_input;
mod blake2s;
mod cli;
mod crc32;
mod crypt_old;
mod extract;
mod headers5;
mod headers_old;
mod limits;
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
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use aes::{Aes128, Aes256};
use blake2s::Blake2sp;
use cli::FileInfo;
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

const DEFAULT_WINDOW_BUDGET: u64 = 1 << 30;
const MAX_RAR_WINDOW: u64 = 64 << 30;
const STREAM_BUF_SIZE: usize = 256 * 1024;

fn safe_join(base: &Path, entry_name: &str) -> Option<PathBuf> {
    let mut out = base.to_path_buf();
    let normalized = entry_name.replace('\\', "/");
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(part) => {
                #[cfg(windows)]
                if part.to_string_lossy().contains(':') {
                    return None;
                }
                out.push(part);
            }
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

// En datos muy repetitivos, un segundo recorrido de los códigos cuesta
// menos que escribir decenas de MiB de historial que no se vuelven a leer.
// El presupuesto por trabajador se calcula antes de repartir las entradas.
fn plan_windows(entries: &mut [Entry<StreamEntry>], limit: Option<u64>) {
    let solid = entries.iter().any(|e| e.is_solid);
    let budget = usize::try_from(limit.unwrap_or(DEFAULT_WINDOW_BUDGET).min(MAX_RAR_WINDOW))
        .unwrap_or(isize::MAX as usize);
    // El anillo usa una potencia de dos. Reservar una ventana que realmente
    // quepa en el presupuesto aunque -limm no sea una potencia de dos.
    let budget = 1usize << budget.ilog2();
    for e in entries {
        if e.method == 0 {
            continue;
        }
        let size = e
            .dict_size
            .checked_next_power_of_two()
            .unwrap_or(usize::MAX);
        let probe = !solid
            && size >= 16 << 20
            && e.packed_size <= 4 << 20
            && e.unpacked_size >= e.packed_size * 64;
        e.header.probe = probe;
        e.header.window_budget = budget.max(0x20000);
        e.header.window_size = if probe {
            size.min(budget).max(0x20000)
        } else {
            size
        };
    }
}

fn process_rar5_entry(
    entry: &Entry<StreamEntry>,
    password: Option<&str>,
    unpacker: &mut Option<Unpacker50>,
    stream_buf: &mut [u8],
    mut out_cb: impl FnMut(&[u8]),
) -> Result<(u64, u32, Option<[u8; 32]>), String> {
    limits::check_time()?;
    let mut crc = 0xFFFF_FFFFu32;
    let mut blake = entry.blake2sp.map(|_| Blake2sp::new());
    let mut written = 0u64;

    let mut sink = |chunk: &[u8]| {
        if entry.crc32.is_some() {
            crc = crc32_update(crc, chunk);
        }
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
    let size = entry.output_size();
    if entry.method == 0 {
        copy_stored(&mut reader, stream_buf, size.unwrap_or(u64::MAX), &mut sink)?;
    } else {
        // Conservar exactamente los mismos bytes para ambos recorridos,
        // incluso si el origen está cifrado o repartido en varios volúmenes.
        let mut packed = Vec::new();
        let (window, mut input) = if entry.probe {
            let n = entry.packed_size as usize;
            let bytes = if n <= stream_buf.len() {
                &mut stream_buf[..n]
            } else {
                packed.resize(n, 0);
                packed.as_mut_slice()
            };
            reader.read_exact(bytes).map_err(|e| e.to_string())?;
            let measured = Unpacker50::measure_window(
                &mut bit_input::BitInput::new(bytes),
                size.unwrap_or(u64::MAX),
                entry.extra_dist,
            )
            .unwrap_or(entry.dict_size);
            limits::check_time()?;
            let needed = measured.checked_next_power_of_two().unwrap_or(usize::MAX);
            (needed, bit_input::BitInput::new(bytes))
        } else {
            (
                entry.window_size,
                bit_input::BitInput::packed(&mut reader, entry.packed_size, stream_buf)?,
            )
        };
        if window > entry.window_budget {
            return Err(
                limits::exceeded("El diccionario necesario supera el límite de memoria").into(),
            );
        }
        if !entry.is_solid && unpacker.as_ref().is_some_and(|u| u.win_size < window) {
            *unpacker = None;
        }
        let decoder = match unpacker.as_mut() {
            Some(u) => u,
            None => unpacker.insert(Unpacker50::try_new(window).map_err(|err| err.to_string())?),
        };
        let result = decoder.unpack_entry(
            &mut input,
            size.unwrap_or(u64::MAX),
            entry.is_solid,
            entry.extra_dist,
            &mut sink,
        );
        input.finish()?;
        result?;
    }

    limits::check_time()?;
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
    limits::check_time()?;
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
        let mut input = bit_input::BitInput::packed(&mut reader, entry.packed_size, stream_buf)?;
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

    limits::check_time()?;
    Ok((
        written,
        if entry.old_checksum {
            checksum.into()
        } else {
            !crc
        },
    ))
}

// Deja el cursor en la firma. Los desplazamientos de datos posteriores
// siguen siendo absolutos, también cuando hay un prefijo autoextraíble.
fn detect_format(file: &mut File) -> Result<u8, String> {
    fn signature(bytes: &[u8]) -> Option<u8> {
        if bytes.starts_with(&RAR5_SIGNATURE) {
            Some(5)
        } else if bytes.starts_with(&RAR4_SIGNATURE) {
            Some(4)
        } else {
            None
        }
    }
    let mut sig = [0u8; 8];
    let n = file.read(&mut sig).map_err(|e| e.to_string())?;
    file.rewind().map_err(|e| e.to_string())?;
    if n >= 7 && sig.starts_with(&RAR14_SIGNATURE) {
        return Ok(4);
    }
    if let Some(fmt) = signature(&sig[..n]) {
        return Ok(fmt);
    }
    // Igual que MAXSFXSIZE en UnRAR. Solo se leen bytes, sin ejecutar
    // el prefijo, y se conservan siete para las firmas entre dos bloques.
    const MAX_SFX: usize = 4 * 1024 * 1024;
    let mut buf = vec![0; 64 * 1024 + 7];
    let (mut offset, mut keep) = (0, 0);
    while offset <= MAX_SFX {
        limits::check_time()?;
        let n = file.read(&mut buf[keep..]).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        let len = n + keep;
        for (i, bytes) in buf[..len].windows(8).take(MAX_SFX + 1 - offset).enumerate() {
            if let Some(fmt) = signature(bytes) {
                file.seek(SeekFrom::Start((offset + i) as u64))
                    .map_err(|e| e.to_string())?;
                return Ok(fmt);
            }
        }
        keep = len.min(7);
        buf.copy_within(len - keep..len, 0);
        offset += len - keep;
    }
    Err("El archivo no tiene firma RAR 5.0/7.0 ni RAR 1.5-4.x".into())
}

fn print_usage() {
    eprintln!("OtterUnrar {} — UnRAR 7.2.4", env!("CARGO_PKG_VERSION"));
    eprintln!("  lb lista nombres, v lista detalles, -- termina las opciones");
    eprintln!("  -mt1 a -mt64 para t/x/e, -o- omitir existentes, -o+ sobrescribir, -ep sin rutas, -ad subdirectorio");
    eprintln!("  -n<patrón> incluir, -x<patrón> excluir, -idq ocultar confirmaciones");
    eprintln!("  lb/vb nombres, lt/vt detalles, la/va incluye cabeceras de servicio");
    eprintln!("  -op<destino> -or -cl -cu -ad1 -ad2 -ap<ruta> -ep4<ruta> -u -f -tsm");
    eprintln!("  -sl<tamaño> -sm<tamaño> -ta<fecha> -tb<fecha> -tn<edad> -to<edad>");
    eprintln!("  @lista -n@lista -x@lista -@ -@+ -ierr -inul -ver[n]");
    eprintln!("  -da eliminar volúmenes tras extraer, -ol enlaces relativos, -ow propietario, -ai ignorar permisos");
    eprintln!("  -ag[+][formato] nombre por fecha UTC y número de archivo");
    eprintln!("  -si[nombre] leer RAR de stdin usando almacenamiento temporal");
    eprintln!("  -limm<tamaño> limitar diccionarios, -limt<segundos> limitar duración");
    eprintln!("  -limd<tamaño> limitar escritura, -mes omitir cifrados, -ol- omitir enlaces, -kb conservar parciales");
    eprintln!("Uso:");
    eprintln!("  OtterUnrar l <archivo.rar>                     Listar contenido (RAR 1.5-7.x)");
    eprintln!(
        "  OtterUnrar t [-p<pass>] <archivo.rar>          Verificar CRC32/BLAKE2sp y descompresión"
    );
    eprintln!("  OtterUnrar x [-p<pass>] <archivo.rar> [dir/]   Extraer conservando rutas");
    eprintln!("  OtterUnrar e [-p<pass>] <archivo.rar> [dir/]   Extraer sin rutas");
    eprintln!("  OtterUnrar p [-p<pass>] <archivo.rar>          Volcar archivos a stdout");
    eprintln!(
        "  OtterUnrar bench [MB]                          Benchmark CRC32, BLAKE2sp y AES-256-CBC"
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
    println!("CRC32 ({mb} MiB):          {crc_ms:7.2} ms  ({crc_mbs:6.1} MiB/s)  hash={c:#010x}");
    let digest: String = h.iter().map(|b| format!("{b:02x}")).collect();
    println!("BLAKE2sp 1T ({mb} MiB):    {b2_ms:7.2} ms  ({b2_mbs:6.1} MiB/s)  hash={digest}");
    println!("BLAKE2sp 4T ({mb} MiB):    {b2p_ms:7.2} ms  ({b2p_mbs:6.1} MiB/s)  hash={digest}");
}

// Los resultados se publican en orden de archivo. Cada hilo mantiene su
// propio diccionario y búfer. Los grupos sólidos se asignan a un solo hilo.
fn run_entries<T: Sync, S: Default, V: Send>(
    entries: &[T],
    threads: usize,
    starts_group: impl Fn(&T) -> bool,
    verify: impl Fn(&T, &mut S, &mut [u8]) -> Result<V, String> + Sync,
) -> Vec<Result<V, String>> {
    // Cada intervalo empieza con un reinicio de diccionario. Las entradas
    // almacenadas y los directorios no rompen una cadena sólida.
    let mut groups = Vec::new();
    if threads > 1 {
        for (i, entry) in entries.iter().enumerate() {
            if i == 0 || starts_group(entry) {
                groups.push(i);
            }
        }
    }
    let workers = threads.min(groups.len()).max(1);
    if workers == 1 {
        let mut state = S::default();
        let mut buf = vec![0; STREAM_BUF_SIZE];
        return entries
            .iter()
            .map(|e| verify(e, &mut state, &mut buf))
            .collect();
    }
    // Un índice por trabajo evita que una entrada grande bloquee a las demás.
    use std::sync::atomic::{AtomicUsize, Ordering};
    let next = AtomicUsize::new(0);
    let run = || {
        let mut state = S::default();
        let mut buf = vec![0; STREAM_BUF_SIZE];
        let mut completed = Vec::new();
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(&start) = groups.get(i) else { break };
            let end = groups.get(i + 1).copied().unwrap_or(entries.len());
            for j in start..end {
                completed.push((j, verify(&entries[j], &mut state, &mut buf)));
            }
        }
        completed
    };
    std::thread::scope(|scope| {
        let handles: Vec<_> = (1..workers)
            .filter_map(|_| std::thread::Builder::new().spawn_scoped(scope, run).ok())
            .collect();
        let mut results: Vec<Option<Result<V, String>>> =
            (0..entries.len()).map(|_| None).collect();
        for (i, value) in run()
            .into_iter()
            .chain(handles.into_iter().filter_map(|h| h.join().ok()).flatten())
        {
            if let Some(slot) = results.get_mut(i) {
                *slot = Some(value);
            }
        }
        results
            .into_iter()
            .map(|slot| {
                slot.unwrap_or_else(|| Err("Fallo en hilo trabajador de verificación".into()))
            })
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
        println!("OtterUnrar {}", env!("CARGO_PKG_VERSION"));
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

    let parsed = cli::Command::parse(cmd, &raw_args[2..]).unwrap_or_else(|err| {
        if !raw_args[2..]
            .iter()
            .any(|v| v.eq_ignore_ascii_case("-inul"))
        {
            eprintln!("{err}");
        }
        std::process::exit(1)
    });
    if let Err(err) = limits::start(parsed.seconds) {
        if !parsed.silent {
            eprintln!("{err}");
        }
        std::process::exit(1);
    }
    std::process::exit(limits::exit_code(run(cmd, parsed)));
}

fn delete_volumes(paths: &[std::sync::Arc<Path>]) -> io::Result<()> {
    for path in paths.iter().rev() {
        std::fs::remove_file(path)?;
    }
    Ok(())
}

fn run(cmd: &str, parsed: cli::Command) -> i32 {
    let cli::Command {
        options: mut opts,
        seconds: _,
        archive,
        dest,
        password,
        mut threads,
        silent,
        stderr,
        stdin,
    } = parsed;
    macro_rules! println {
        ($($args:tt)*) => {
            if !silent {
                if stderr {std::eprintln!($($args)*);} else {std::println!($($args)*);}
            }
        };
    }
    macro_rules! eprintln {
        ($($args:tt)*) => {if !silent {std::eprintln!($($args)*);}};
    }
    let spool = if stdin {
        match cli::Spool::stdin() {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("Error leyendo stdin: {e}");
                return 2;
            }
        }
    } else {
        None
    };
    let archive_path = spool
        .as_ref()
        .map_or_else(|| Path::new(&archive), |s| s.0.as_path());
    let pwd_ref = password.as_deref();
    let list_service = matches!(cmd, "la" | "va" | "lt" | "vt");
    let mut file = match File::open(archive_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Error abriendo '{archive}': {e}");
            return 2;
        }
    };

    let fmt = match detect_format(&mut file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Error analizando '{archive}': {e}");
            return 3;
        }
    };

    let mut stream_buf = if cmd != "p" {
        Vec::new()
    } else {
        vec![0u8; STREAM_BUF_SIZE]
    };

    if fmt == 4 {
        let volumes::Archive {
            entries: mut archive,
            paths,
        } = match volumes::read_old(archive_path, file, pwd_ref, list_service) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("Error analizando '{archive}': {e}");
                return 3;
            }
        };
        if let Some(code) = cli::prepare(cmd, &mut archive, &opts, &mut threads, silent, stderr) {
            return code;
        }
        match cmd {
            "t" => {
                let dependent = archive.iter().any(|e| e.is_solid);
                if dependent {
                    threads = 1;
                }
                let results = run_entries(
                    &archive,
                    threads,
                    |_| true,
                    |e, (u15, u20, u30), buf| {
                        if e.is_dir
                            || (!dependent
                                && !opts.selected(&e.name, Some(e.unpacked_size), e.mtime))
                        {
                            return Ok((0, 0));
                        }
                        process_old_entry(e, pwd_ref, u15, u20, u30, buf, |_| {})
                    },
                );
                let mut failed = 0usize;
                for (e, result) in archive.iter().zip(results) {
                    if !dependent && !opts.selected(&e.name, Some(e.unpacked_size), e.mtime) {
                        continue;
                    }
                    if e.is_dir {
                        continue;
                    }
                    match result {
                        Ok((written, actual_crc)) => {
                            if actual_crc == e.crc32 && written == e.unpacked_size {
                                if !opts.quiet
                                    && opts.selected(&e.name, Some(e.unpacked_size), e.mtime)
                                {
                                    println!("OK      {}", e.name);
                                }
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
                    return 4;
                }
                if !opts.quiet {
                    println!("All OK");
                }
            }
            "x" | "e" => {
                if let Err(err) = opts.protect(&archive) {
                    eprintln!("Error de volumen: {err}");
                    return 2;
                }
                let items: Vec<_> = archive.iter().map(|e| e.info().item).collect();
                let published = match extract::extract(
                    &items,
                    &dest,
                    &opts,
                    threads,
                    archive.iter().any(|e| e.is_solid),
                    |i, (u15, u20, u30), buf, sink| {
                        let e = &archive[i];
                        let (size, crc) = process_old_entry(e, pwd_ref, u15, u20, u30, buf, sink)?;
                        if size != e.unpacked_size || crc != e.crc32 {
                            return Err("CRC o tamaño incorrecto".into());
                        }
                        Ok(())
                    },
                ) {
                    Ok(published) => published,
                    Err(err) => {
                        eprintln!("ERROR   {err}");
                        return 4;
                    }
                };
                if opts.delete_archive && !published {
                    return 10;
                }
                if opts.delete_archive {
                    if let Err(err) = delete_volumes(&paths) {
                        eprintln!("No se pudo eliminar el volumen: {err}");
                        return 2;
                    }
                }
                if !opts.quiet {
                    println!("All OK");
                }
            }
            "p" => {
                let stdout = io::stdout();
                let mut handle = io::BufWriter::new(stdout.lock());
                let mut unpacker15 = None;
                let mut unpacker20 = None;
                let mut unpacker30 = None;
                let dependent = archive.iter().any(|e| e.is_solid);
                for e in &archive {
                    if e.is_dir {
                        continue;
                    }
                    let selected = opts
                        .output_name(&e.name, e.versioned)
                        .is_some_and(|name| opts.selected(name, Some(e.unpacked_size), e.mtime));
                    if !dependent && !selected {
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
                            if selected && write_error.is_none() {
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
                        return 4;
                    }
                }
                if let Err(err) = handle.flush() {
                    eprintln!("Error de escritura: {err}");
                    return 4;
                }
            }
            _ => {
                print_usage();
                return 1;
            }
        }
        return 0;
    }

    let volumes::Archive {
        entries: mut archive,
        paths,
    } = match volumes::read_rar5(archive_path, file, pwd_ref, list_service) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Error analizando '{archive}': {e}");
            return 3;
        }
    };

    plan_windows(&mut archive, opts.memory_limit);
    if let Some(code) = cli::prepare(cmd, &mut archive, &opts, &mut threads, silent, stderr) {
        return code;
    }
    let max_window = archive
        .iter()
        .filter(|e| e.method != 0)
        .map(|e| e.window_size)
        .max()
        .unwrap_or(1);
    // -limm ya calcula el presupuesto por trabajador, incluido el
    // diccionario auxiliar para referencias en archivos sólidos.
    if opts.memory_limit.is_none() {
        let replay = matches!(cmd, "x" | "e")
            && archive.iter().any(|e| e.is_solid)
            && archive.iter().any(|e| e.copy_of.is_some());
        let per_worker = max_window.saturating_mul(if replay { 2 } else { 1 });
        threads = threads.min((DEFAULT_WINDOW_BUDGET as usize / per_worker).max(1));
    }
    match cmd {
        "t" => {
            // Las referencias se comprueban en orden después de verificar
            // los datos. Solo el diccionario sólido exige decodificar en serie.
            let solid = archive.iter().any(|e| e.is_solid);
            let dependent = solid || archive.iter().any(|e| e.copy_of.is_some());
            let results = run_entries(
                &archive,
                threads,
                |e| !solid || e.starts_group(),
                |e, decoder, buf| {
                    if e.is_dir
                        || e.is_link
                        || e.copy_of.is_some()
                        || (!dependent && !opts.selected(&e.name, e.output_size(), e.mtime))
                    {
                        return Ok((0, 0, None));
                    }
                    process_rar5_entry(e, pwd_ref, decoder, buf, |_| {})
                },
            );
            let mut failed = 0usize;
            let mut verified = std::collections::HashMap::new();
            for (e, result) in archive.iter().zip(results) {
                if !dependent && !opts.selected(&e.name, e.output_size(), e.mtime) {
                    continue;
                }
                if e.is_dir || e.is_link {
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
                        let size_ok = e.unknown_unp_size || written == e.unpacked_size;
                        if crc_ok && blake_ok && size_ok {
                            verified.insert(e.name.clone(), written);
                            if !opts.quiet && opts.selected(&e.name, e.output_size(), e.mtime) {
                                println!("OK      {}", e.name);
                            }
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
                return 4;
            }
            if !opts.quiet {
                println!("All OK");
            }
        }
        "x" | "e" => {
            if let Err(err) = opts.protect(&archive) {
                eprintln!("Error de volumen: {err}");
                return 2;
            }
            let solid = archive.iter().any(|e| e.is_solid);
            let items: Vec<_> = archive.iter().map(|e| e.info().item).collect();
            let published = match extract::extract(
                &items,
                &dest,
                &opts,
                threads,
                solid,
                |i, unpacker, buf, sink| {
                    let e = &archive[i];
                    if e.is_link {
                        return Ok(());
                    }
                    let mut replay = None;
                    let (source, decoder) = if let Some(name) = &e.copy_of {
                        let state = if solid { &mut replay } else { &mut *unpacker };
                        (
                            copy_source(&archive[..i], name, e.unpacked_size, pwd_ref, buf, state)?,
                            state,
                        )
                    } else {
                        (e, unpacker)
                    };
                    let (size, crc, hash) =
                        process_rar5_entry(source, pwd_ref, decoder, buf, sink)?;
                    let size_ok = e.unknown_unp_size || size == e.unpacked_size;
                    if !size_ok
                        || source.crc32.is_some_and(|v| v != crc)
                        || source.blake2sp.is_some_and(|v| Some(v) != hash)
                    {
                        return Err("CRC, hash o tamaño incorrecto".into());
                    }
                    Ok(())
                },
            ) {
                Ok(published) => published,
                Err(err) => {
                    eprintln!("ERROR   {err}");
                    return 4;
                }
            };
            if opts.delete_archive && !published {
                return 10;
            }
            if opts.delete_archive {
                if let Err(err) = delete_volumes(&paths) {
                    eprintln!("No se pudo eliminar el volumen: {err}");
                    return 2;
                }
            }
            if !opts.quiet {
                println!("All OK");
            }
        }
        "p" => {
            let stdout = io::stdout();
            let mut handle = io::BufWriter::new(stdout.lock());
            let mut unpacker = None;
            let dependent = archive.iter().any(|e| e.is_solid);
            for e in &archive {
                if e.is_dir || e.is_link {
                    continue;
                }
                if e.copy_of.is_some() {
                    continue;
                }
                let selected = opts
                    .output_name(&e.name, e.versioned)
                    .is_some_and(|name| opts.selected(name, e.output_size(), e.mtime));
                if !dependent && !selected {
                    continue;
                }
                let mut write_error = None;
                let result =
                    process_rar5_entry(e, pwd_ref, &mut unpacker, &mut stream_buf, |chunk| {
                        if selected && write_error.is_none() {
                            write_error = handle.write_all(chunk).err();
                        }
                    });
                let valid = matches!(result, Ok((size, actual, hash)) if (e.unknown_unp_size || size == e.unpacked_size) && !(e.crc32.is_some_and(|expected| expected != actual) || e.blake2sp.is_some_and(|expected| Some(expected) != hash)));
                if !valid || write_error.is_some() {
                    eprintln!(
                        "ERROR   {} ({})",
                        e.name,
                        result
                            .err()
                            .or_else(|| write_error.map(|err| err.to_string()))
                            .unwrap_or_else(|| "CRC o tamaño incorrecto".into())
                    );
                    return 4;
                }
            }
            if let Err(err) = handle.flush() {
                eprintln!("Error de escritura: {err}");
                return 4;
            }
        }
        _ => {
            print_usage();
            return 1;
        }
    }
    0
}
