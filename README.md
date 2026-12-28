# unrar-rs

Port en Rust del descompresor **UnRAR 7.2.4**. El código del proyecto usa Rust seguro. Por defecto, la opción `accelerated` usa RustCrypto (`aes`, `cbc`, `sha2`) y `crc32fast`. En Linux y macOS ARM64, la configuración de Cargo activa la detección en tiempo de ejecución de las instrucciones AES de ARMv8. Para compilar las implementaciones portables sin dependencias externas, usa `cargo build --release --no-default-features`.

> **Aviso de licencia (UnRAR `license.txt`, párrafo 2):**
> UnRAR source code may be used in any software to handle RAR archives without limitations free of charge, but cannot be used to develop RAR (WinRAR) compatible archiver and to re-create RAR compression algorithm, which is proprietary.
> Este repositorio implementa **únicamente lectura, verificación y descompresión** (no incluye ni recrea compresión RAR).

## Estado actual

- **RAR 5.0 / 7.0 (`src/headers5.rs`, `src/stream.rs`, `src/unpack50/`):** parser en streaming y en memoria, cabeceras cifradas (`-hp` / `HEAD5_CRYPT`), Huffman canónico, LZ, archivos sólidos y filtros `E8`, `E8E9`, `ARM` y `DELTA`.
- **RAR 1.5–4.x (`src/headers_old.rs`, `src/unpack15.rs`, `src/unpack20.rs`, `src/unpack30.rs`, `src/ppmd.rs`):** parser en streaming con CRC16 y `LHD_LARGE`, descompresor **RAR 1.5 (`v15`)**, descompresor **RAR 2.x (`v20`/`v26`)** con predictor de audio multicanal, descompresor **RAR 3.0 (`v29`)** con LZ, PPMd y filtros estándar `E8`, `E8E9`, `Itanium`, `Delta`, `RGB` y `Audio`. Implementación de PPMd (`coder`, `suballoc`, `model` con heap `Vec<u8>` y `UNIT_SIZE = 12`).
- **Hashing (`src/crc32.rs`, `src/blake2s.rs`):** `CRC-32` Slicing-by-16 y `BLAKE2s`/`BLAKE2sp` (serial y paralelo en 4 hilos con `std::thread::scope`).
- **Criptografía RAR 5.0 (`src/sha256.rs`, `src/aes.rs`, `src/stream.rs`):** `SHA-256`, `HMAC-SHA-256`, `PBKDF2`, `AES-256-CBC` (FIPS 197/180-4) y soporte CLI `-p<contraseña>` tanto para entradas como para cabeceras `-hp` (`psw_check` + `ConvertHashToMAC`).
- **Criptografía RAR 1.3–4.x (`src/sha1.rs`, `src/crypt_old.rs`, `src/aes.rs`):** cifrados `CRYPT_RAR13`, `CRYPT_RAR15` y `CRYPT_RAR20`, `SHA-1` y AES-128-CBC (2^18 rondas, salt de 8 bytes) para archivos cifrados; soporte CLI `-p<contraseña>` para datos y cabeceras RAR3/4 (`-hp`).
- **CLI (`src/main.rs`):** `l`, `t`, `x`, `e`, `p` y `bench`, con protección contra *path traversal* (`safe_join`).

## Compatibilidad

- Los volúmenes RAR3/4 y RAR5 se abren en orden a partir de la primera parte. Mantén todas las partes en el mismo directorio y ejecuta el comando sobre la primera, por ejemplo `unrar-rs x ejemplo.part01.rar`.
- El lector de cabeceras antiguas reconoce la firma RAR 1.4, comprueba la suma rotativa de 16 bits y utiliza el descompresor RAR 1.5 para v13. Los nombres OEM se interpretan como UTF-8 con sustitución.
- RAR3 incluye seis filtros estándar y un intérprete experimental de bytecode histórico. Cada entrada tiene un límite de 25 millones de instrucciones. Se rechazan programas truncados o con checksum incorrecto.
- Los datos comprimidos y almacenados se leen en bloques de 256 KiB. El lector conserva el estado del cifrado entre bloques y valida las partes intermedias antes de descifrarlas. El consumo total de RAM incluye también diccionarios, modelos PPMd y filtros. Se rechazan diccionarios RAR5 de más de 1 GiB y cabeceras mayores de 2 MiB menos un byte.
- En `t`, usa `-mt1` a `-mt16` para verificar entradas independientes en paralelo. El valor predeterminado es un hilo. Cada hilo puede requerir un diccionario propio. Si hay entradas sólidas o referencias de copia, la verificación es secuencial. Los resultados siempre se imprimen en orden.
- `lb` muestra solo los nombres y `v` equivale a `l`. Usa `--` para cerrar la lista de opciones, `--help` para consultar el uso y `--version` para ver la versión de Cargo.

## Uso

```bash
cargo test
cargo build --release

./target/release/unrar-rs l archivo.rar
./target/release/unrar-rs t -mt2 archivo.rar
./target/release/unrar-rs x archivo.rar destino/
./target/release/unrar-rs x -pclave archivo.rar destino/
./target/release/unrar-rs bench 256
```

## Binarios

[GitHub Actions](https://github.com/Kurobanyi/unrar-rs/actions/workflows/ci.yml) ejecuta las pruebas con ambas configuraciones y genera binarios optimizados para Linux y macOS (x86-64 y ARM64) y Windows (x86-64). Cada paquete incluye la licencia. Los paquetes de Linux incluyen también la salida de `bench 32`.

## Comparación de archivos reales

`bench/compare.py` requiere Linux y Python 3.11 o posterior. Compara el SHA-256 de la salida de `p` con el de UnRAR. Mide por separado la mediana de cinco ejecuciones de `t` y el pico de memoria residente mediante `VmHWM` en otra ejecución. Para archivos cifrados, lee `RAR_BENCH_PASSWORD` y la pasa a ambas CLI mediante `-p`. Usa solo contraseñas de prueba. Repite `--binary` para comparar varias compilaciones.

```bash
python3 bench/compare.py --reference unrar --binary target/release/unrar-rs testdata/rar5_multiblock.rar
```

Mediciones en Linux x86-64 con AES, SHA y PCLMUL, compilación `release` predeterminada y UnRAR 7.30. Cada caso produce 128 MiB. La columna anterior corresponde a `f6f3a0d`. Los casos almacenados contienen datos pseudoaleatorios y los comprimidos repiten bloques de 2 KiB. El caso mixto repite bloques pseudoaleatorios de 512 KiB y usa un diccionario de 4 MiB. Los volúmenes son de 32 MiB, salvo los de 16 MiB del caso mixto. Los tiempos corresponden a la verificación sin escribir archivos. El SHA-256 de la salida coincidió en los seis casos.

| RAR5 | Rust | Rust anterior | UnRAR | RSS Rust | RSS anterior | RSS UnRAR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Almacenado | 12,00 ms | 11,93 ms | 36,56 ms | 1,9 MiB | 1,8 MiB | 6,7 MiB |
| Comprimido | 23,02 ms | 27,85 ms | 78,17 ms | 33,9 MiB | 37,8 MiB | 39,2 MiB |
| Almacenado en volúmenes | 14,96 ms | 15,42 ms | 71,17 ms | 1,9 MiB | 1,8 MiB | 6,8 MiB |
| Comprimido con cabeceras cifradas | 32,91 ms | 38,87 ms | 135,56 ms | 33,9 MiB | 37,9 MiB | 39,2 MiB |
| Almacenado con cifrado en volúmenes | 47,12 ms | 46,19 ms | 143,25 ms | 1,9 MiB | 1,8 MiB | 6,8 MiB |
| Mixto comprimido y cifrado en cinco partes | 293,98 ms | 610,68 ms | 359,24 ms | 5,9 MiB | 73,8 MiB | 11,1 MiB |

## Benchmarks históricos medidos vs UnRAR 7.2.4 C++

**256 MB en memoria (hashes idénticos):**
| Prueba | C++ `-O3` (escalar) | Rust `release` LTO | Relación |
| --- | ---: | ---: | --- |
| CRC-32 (`0xde01d3c0`) | `114.88 ms` (`2228.4 MB/s`) | `154.14 ms` (`1660.8 MB/s`) | `0.75×` |
| BLAKE2sp 1T (`e702f029...`) | `1389.07 ms` (`184.3 MB/s`) | `1300.44 ms` (`196.9 MB/s`) | `1.07×` |
| BLAKE2sp 4T (`e702f029...`) | `458.72 ms` (`558.1 MB/s`) | **`420.74 ms` (`608.5 MB/s`)** | **`1.09×` (Rust +9.0 %)** |

**CLI streaming (`store_128mb.rar`, 128 MB, mediana de 5 corridas):**
- `t`: C++ `66.60 ms` (`1922.0 MB/s`) vs Rust `109.65 ms` (`1167.4 MB/s`)
- `x`: C++ `103.46 ms` (`1237.2 MB/s`) vs Rust `150.00 ms` (`853.3 MB/s`)
