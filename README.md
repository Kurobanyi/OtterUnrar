# unrar-rs

Port progresivo en **Rust puro** (0 dependencias externas, 0 bloques `unsafe`) del descompresor **UnRAR 7.2.4**.

> **Aviso de licencia (UnRAR `license.txt`, párrafo 2):**
> UnRAR source code may be used in any software to handle RAR archives without limitations free of charge, but cannot be used to develop RAR (WinRAR) compatible archiver and to re-create RAR compression algorithm, which is proprietary.
> Este repositorio implementa **únicamente lectura, verificación y descompresión** (no incluye ni recrea compresión RAR).

## Estado actual (`v0.6.0`, `7,050` líneas de Rust)

- **RAR 5.0 / 7.0 (`src/headers5.rs`, `src/stream.rs`, `src/unpack50/`):** parser en streaming y en memoria, cabeceras cifradas (`-hp` / `HEAD5_CRYPT`), Huffman canónico, LZ, archivos sólidos y filtros `E8`, `E8E9`, `ARM` y `DELTA`.
- **RAR 1.5–4.x (`src/headers_old.rs`, `src/unpack15.rs`, `src/unpack20.rs`, `src/unpack30.rs`, `src/ppmd.rs`):** parser en streaming con CRC16 y `LHD_LARGE`, descompresor **RAR 1.5 (`v15`)**, descompresor **RAR 2.x (`v20`/`v26`)** con predictor de audio multicanal, descompresor LZ **RAR 3.0 (`v29`)** y **PPMd completo en Rust seguro** (`coder`, `suballoc`, `model` con heap `Vec<u8>` y `UNIT_SIZE = 12`).
- **Hashing (`src/crc32.rs`, `src/blake2s.rs`):** `CRC-32` Slicing-by-16 y `BLAKE2s`/`BLAKE2sp` (serial y paralelo en 4 hilos con `std::thread::scope`).
- **Criptografía RAR 5.0 (`src/sha256.rs`, `src/aes.rs`, `src/stream.rs`):** `SHA-256`, `HMAC-SHA-256`, `PBKDF2`, `AES-256-CBC` (FIPS 197/180-4) y soporte CLI `-p<contraseña>` tanto para entradas como para cabeceras `-hp` (`psw_check` + `ConvertHashToMAC`).
- **Criptografía RAR 1.3–4.x (`src/sha1.rs`, `src/crypt_old.rs`, `src/aes.rs`):** cifrados `CRYPT_RAR13`, `CRYPT_RAR15` y `CRYPT_RAR20`, `SHA-1` y AES-128-CBC (2^18 rondas, salt de 8 bytes) para archivos cifrados; soporte CLI `-p<contraseña>` para datos y cabeceras RAR3/4 (`-hp`).
- **CLI (`src/main.rs`):** `l`, `t`, `x`, `e`, `p` y `bench`, con protección contra *path traversal* (`safe_join`).

## Pendiente

- Descompresión RAR 1.3 comprimida (la rutina de descifrado del flujo existe, pero el dispatcher todavía no tiene un unpacker v13).
- Volúmenes múltiples (RAR3/4 y RAR5), incluidos archivos que continúan entre volúmenes.
- Filtros RarVM personalizados de RAR 3.0 (`unpack30.rs`); los bloques LZ y PPMd RAR3 se decodifican, pero los filtros VM todavía devuelven un error explícito.

El descifrado de cabeceras RAR3/4 (`-hp`) y los cifrados de datos RAR 1.3, 1.5, 2.x y 3.x/4.x ya están implementados en la rama `codex/finish-rust-port`.

## Uso

```bash
cargo test
cargo build --release

./target/release/unrar-rs l archivo.rar
./target/release/unrar-rs t archivo.rar
./target/release/unrar-rs x archivo.rar destino/
./target/release/unrar-rs x -pclave archivo.rar destino/
./target/release/unrar-rs bench 256
```

## Benchmarks medidos vs UnRAR 7.2.4 C++

**256 MB en memoria (hashes idénticos):**
| Prueba | C++ `-O3` (escalar) | Rust `release` LTO | Relación |
| --- | ---: | ---: | --- |
| CRC-32 (`0xde01d3c0`) | `114.88 ms` (`2228.4 MB/s`) | `154.14 ms` (`1660.8 MB/s`) | `0.75×` |
| BLAKE2sp 1T (`e702f029...`) | `1389.07 ms` (`184.3 MB/s`) | `1300.44 ms` (`196.9 MB/s`) | `1.07×` |
| BLAKE2sp 4T (`e702f029...`) | `458.72 ms` (`558.1 MB/s`) | **`420.74 ms` (`608.5 MB/s`)** | **`1.09×` (Rust +9.0 %)** |

**CLI streaming (`store_128mb.rar`, 128 MB, mediana de 5 corridas):**
- `t`: C++ `66.60 ms` (`1922.0 MB/s`) vs Rust `109.65 ms` (`1167.4 MB/s`)
- `x`: C++ `103.46 ms` (`1237.2 MB/s`) vs Rust `150.00 ms` (`853.3 MB/s`)
