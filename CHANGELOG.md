# Changelog — OtterUnrar

Todos los cambios notables de **OtterUnrar** se documentan en este archivo.

El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y las versiones siguen [Versionado Semántico](https://semver.org/lang/es/).

## [Sin publicar]

## [1.1.1] - 2026-12-30

### Corregido
- **Eliminación de `unwrap`/`expect` en rutas de ejecución y paralelismo (`src/main.rs`, `src/blake2s.rs`, `src/aes.rs`, `src/cli.rs`, `src/unpack30.rs`, `src/volumes.rs`):** sustituidos `scope.spawn` y `join().unwrap()` en `blake2sp_parallel` y `run_entries` por `Builder::spawn_scoped` falible con respaldo en línea o propagación limpia de `Err`, y reemplazados los `unwrap`/`expect` de estado en `PackedReader`, `Unpacker30`, `Unpacker50`, descifrado AES-CBC y parser de fechas CLI por manejo seguro de `Option`/`Result`.

## [1.1.0] - 2026-12-29

### Agregado
- **Atribución legal de `rars-crypto` (`THIRD-PARTY-NOTICES.txt`):** añadida la atribución explícita al crate `rars-crypto` (módulo `rar30` adaptado en `src/crypt_old.rs`) junto con el texto completo de la licencia **Apache-2.0**.
- **Logo oficial y documentación (`assets/logo.png`, `README.md`, `CHANGELOG.md`, `releases/v1.1.0.md`):** incorporado el logo oficial en el README, este historial de cambios unificado y enlaces actualizados al repositorio **`Kurobanyi/OtterUnrar`**.

### Modificado
- **Versión del paquete (`Cargo.toml`, `Cargo.lock`):** actualizada de `1.0.0` a `1.1.0`.

## [1.0.0] - 2026-12-28

### Agregado
- Extracción segura sin sobrescritura en Windows (`-o-`, `-or`, `-kb`) incluso cuando los enlaces físicos están bloqueados.
- Soporte para entradas RAR5 con tamaño desconocido en `t`, `p`, `x` y `e` respetando el límite `-limd`.
- Decodificación de nombres UTF-16 en RAR3 (`unicode_name` en `src/headers_old.rs`).
- Gestión de enlaces simbólicos relativos en grupos sólidos RAR5 (`-ol` / `-ol-`), restauración de propietario/grupo (`-ow`) y opción `-da` (conserva el RAR y devuelve código `10` si se omitieron todos los archivos).
- Pruebas de integración en `tests/extract.rs` y muestras en `testdata/`.

### Corregido
- `src/bit_input.rs`: umbral `refill_at` para evitar recargas innecesarias en el camino rápido.
- `src/unpack30/vm.rs`: reutilización de `vm::Machine`.
- `src/unpack50/mod.rs`: reserva falible `Unpacker50::try_new`.
- `src/volumes.rs`: estructura `Archive<T>` con rutas de volúmenes para `-da`.

## [0.2.0] - 2026-12-27

### Agregado
- Aceleración opcional `accelerated` (activa por defecto) con `aes`, `cbc`, `crc32fast`, `sha2` (`compress`) y `blake2s_simd`, más detección ARMv8 (`aes_armv8`) en `.cargo/config.toml`.
- Implementación portable de AES por columnas verificada frente a RustCrypto.
- Lectura de SFX, enlaces RAR5, ventana adaptativa y paralelización de grupos sólidos independientes.
