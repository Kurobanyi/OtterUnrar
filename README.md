<p align="center">
  <img src="assets/logo.png" alt="Logo de OtterUnrar" width="260">
</p>

# OtterUnrar v1.1.0

Port en Rust del descompresor **UnRAR 7.2.4**. El código del proyecto usa Rust seguro. Por defecto, la opción `accelerated` usa RustCrypto (`aes`, `cbc`, `sha2`) junto con `crc32fast` y `blake2s_simd`. En Linux y macOS ARM64, la configuración de Cargo activa la detección en tiempo de ejecución de las instrucciones AES de ARMv8. Para compilar las implementaciones portables, usa `cargo build --release --no-default-features`. En Windows, ambas configuraciones usan `winsafe` para guardar archivos sin sobrescribir destinos existentes.

> **Documentación:** [Changelog](CHANGELOG.md) · [Notas de v1.1.0](releases/v1.1.0.md) · [Avisos de terceros y atribución `rars-crypto` (Apache-2.0)](THIRD-PARTY-NOTICES.txt)

> **Aviso de licencia (UnRAR `license.txt`, párrafo 2):**
> UnRAR source code may be used in any software to handle RAR archives without limitations free of charge, but cannot be used to develop RAR (WinRAR) compatible archiver and to re-create RAR compression algorithm, which is proprietary.
> Este repositorio implementa **únicamente lectura, verificación y descompresión** (no incluye ni recrea compresión RAR).

## Estado actual

- **RAR 5.0 / 7.0 (`src/headers5.rs`, `src/stream.rs`, `src/unpack50/`):** parser en streaming y en memoria, cabeceras cifradas (`-hp` / `HEAD5_CRYPT`), Huffman canónico, LZ, archivos sólidos y filtros `E8`, `E8E9`, `ARM` y `DELTA`.
- **RAR 1.5–4.x (`src/headers_old.rs`, `src/unpack15.rs`, `src/unpack20.rs`, `src/unpack30.rs`, `src/ppmd.rs`):** parser en streaming con CRC16 y `LHD_LARGE`, descompresor **RAR 1.5 (`v15`)**, descompresor **RAR 2.x (`v20`/`v26`)** con predictor de audio multicanal, descompresor **RAR 3.0 (`v29`)** con LZ, PPMd y filtros estándar `E8`, `E8E9`, `Itanium`, `Delta`, `RGB` y `Audio`. Implementación de PPMd (`coder`, `suballoc`, `model` con heap `Vec<u8>` y `UNIT_SIZE = 12`).
- **Hashing (`src/crc32.rs`, `src/blake2s.rs`):** `CRC-32` Slicing-by-16 y `BLAKE2s`/`BLAKE2sp` (serial y paralelo en 4 hilos con `std::thread::scope`).
- **Criptografía RAR 5.0 (`src/sha256.rs`, `src/aes.rs`, `src/stream.rs`):** `SHA-256`, `HMAC-SHA-256`, `PBKDF2`, `AES-256-CBC` (FIPS 197/180-4) y soporte CLI `-p<contraseña>` tanto para entradas como para cabeceras `-hp` (`psw_check` + `ConvertHashToMAC`).
- **Criptografía RAR 1.3–4.x (`src/sha1.rs`, `src/crypt_old.rs`, `src/aes.rs`):** cifrados `CRYPT_RAR13`, `CRYPT_RAR15` y `CRYPT_RAR20`, `SHA-1` y AES-128-CBC (2^18 rondas, salt de 8 bytes) para archivos cifrados; soporte CLI `-p<contraseña>` para datos y cabeceras RAR3/4 (`-hp`).
- **CLI (`src/main.rs`, `src/cli.rs`, `src/extract.rs`):** `lb`, `v`, `l`, `t`, `x`, `e`, `p` y `bench`, con protección contra *path traversal* (`safe_join`).

## Compatibilidad

- Para los autoextraíbles se busca una firma RAR 1.5–4.x o RAR5 en los primeros 4 MiB del primer archivo abierto. El prefijo nunca se ejecuta.
- Los volúmenes RAR3/4 y RAR5 se abren en orden a partir de la primera parte. Mantén todas las partes en el mismo directorio y ejecuta el comando sobre la primera, por ejemplo `OtterUnrar x ejemplo.part01.rar`.
- El lector de cabeceras antiguas reconoce la firma RAR 1.4, comprueba la suma rotativa de 16 bits y utiliza el descompresor RAR 1.5 para v13. Los nombres Unicode de RAR3 se decodifican desde su representación UTF-16. Los nombres exclusivamente OEM se interpretan como UTF-8 con sustitución.
- RAR3 incluye seis filtros estándar y un intérprete experimental de bytecode histórico. Cada entrada tiene un límite de 25 millones de instrucciones. Se rechazan programas truncados o con checksum incorrecto.
- Los datos comprimidos y almacenados se leen en bloques de 256 KiB. El lector conserva el estado del cifrado entre bloques y valida las partes intermedias antes de descifrarlas. El consumo total de RAM incluye también diccionarios, modelos PPMd y filtros. Se aceptan diccionarios declarados de hasta 64 GiB en equipos de 64 bits. El presupuesto predeterminado de diccionarios es de 1 GiB. En equipos de 64 bits, un valor explícito como `-limm2g` permite usar ventanas mayores, hasta 64 GiB según la memoria disponible. Las cabeceras se limitan a 2 MiB menos un byte.
- `t`, `x` y `e` distribuyen entradas independientes entre los hilos disponibles, con un máximo predeterminado de cuatro. `-mt1` a `-mt64` permiten fijar el máximo. El presupuesto de diccionarios simultáneos reduce el número de trabajadores cuando cada ventana ocupa más memoria. Los filtros, el modelo PPMd y los búferes consumen memoria adicional.
- Cada grupo sólido conserva el orden. En RAR5 y RAR7, los grupos independientes se reparten entre trabajadores cuando una entrada comprimida reinicia el diccionario. RAR3 sólido sigue en serie. Las referencias de copia y los enlaces físicos RAR5 a archivos previos se extraen como copias independientes, incluso si el original queda fuera de la selección. Se leen los datos del RAR sin abrir el destino indicado por el enlace. En archivos no sólidos se pueden procesar en paralelo. En extracción, los nombres de destino repetidos también se procesan en serie. Los hilos no dividen una entrada individual. `p` escribe secuencialmente.
- `x` y `e` escriben cada archivo en un temporal del directorio de destino y lo publican después de comprobar el tamaño y los hashes disponibles. Por defecto se reemplazan los archivos existentes. `-o-` conserva los existentes. Para guardar un archivo nuevo sin reemplazar otro (`-o-`, `-or` y `-kb`), Windows usa `MoveFileW` en el mismo directorio. En Unix y para rutas de Windows no representables en Unicode se requieren enlaces físicos. `-o+` permite reemplazarlos. El cambio se aplica por archivo, no al directorio completo.
- `-n<patrón>` incluye nombres y `-x<patrón>` los excluye. Se admiten `*` y `?`, distinguiendo mayúsculas. Un patrón sin separador se aplica al nombre final. Usa comillas para evitar que el intérprete de comandos expanda los patrones. En `x` y `e` se interpreta el último argumento sin comodines como destino. Usa `-n` para elegir un archivo concreto.
- `-ad` añade un subdirectorio con el nombre del RAR. `-ep` elimina las rutas. `-idq` y `-inul` silencian confirmaciones. `-p-` desactiva la contraseña. `-y` se acepta para scripts sin interacción.
- La verificación y los bytes de salida de `p` coincidieron con UnRAR 7.30 en 115 de 116 muestras seleccionadas que UnRAR pudo procesar. Incluyen dos autoextraíbles y dos archivos con enlaces físicos. La selección excluye 15 casos en que la referencia devolvió error. El port rechaza `as-vm-1-trigger.rar` por un filtro RAR3 truncado. En esta muestra UnRAR 7.30 anuncia 8 bytes y devuelve cero bytes con estado de éxito. Se mantiene la comprobación del bytecode, el tamaño y el CRC.
- `lb` muestra solo los nombres y `v` equivale a `l`. Usa `--` para cerrar la lista de opciones, `--help` para consultar el uso y `--version` para ver la versión de Cargo.

## Uso

```bash
cargo test
cargo build --release

./target/release/OtterUnrar l archivo.rar
./target/release/OtterUnrar t -mt2 archivo.rar
./target/release/OtterUnrar x -mt4 archivo.rar destino/
./target/release/OtterUnrar x -o- -ad '-n*.txt' '-xprivado/*' archivo.rar destino/
./target/release/OtterUnrar x -pclave archivo.rar destino/
./target/release/OtterUnrar bench 256
```

### Opciones de la CLI en main

| Uso | Opciones |
| --- | --- |
| Listados | `lb` y `vb` muestran nombres. `lt` y `vt` incluyen tamaño, CRC, diccionario, cifrado, modo sólido y fecha disponible. `lt`, `vt`, `la` y `va` muestran también las cabeceras de servicio, por ejemplo los registros de recuperación. |
| Nombre del RAR | Si no se encuentra un nombre sin extensión se prueba con `.rar`. `-agYYYYMMDD` añade la fecha UTC antes de la extensión. `-ag+` pone la marca antes del nombre. `-agNN` elige el último número consecutivo desde 01. Se admiten literales entre llaves, nombres de mes y día en inglés y fechas sin separadores de ruta. |
| Destino | `-opRUTA` indica el destino. `-ad` crea un subdirectorio dentro del destino, `-ad1` junto al RAR y `-ad2` usa directamente el directorio del RAR. `-apRUTA` y `-ep4RUTA` quitan el prefijo indicado del nombre extraído. |
| Colisiones | `-or` conserva el original y añade un sufijo como `(1)` antes de la extensión. `-cl` y `-cu` convierten los nombres a minúsculas y mayúsculas. |
| Listas | `@lista`, `-n@lista` y `-x@lista` leen patrones UTF-8, uno por línea. `-n@` y `-x@` leen desde stdin. `-@` desactiva las listas y `-@+` vuelve a activarlas. |
| Tamaño | `-sl4k` selecciona menos de 4096 bytes. `-sm2M` selecciona más de 2 000 000 bytes. Las unidades k, m, g y t son binarias, las mayúsculas son decimales. `-limd` limita la suma de bytes que se escribirán, sin contar temporales de stdin ni metadatos. Las entradas comprimidas de tamaño desconocido se contabilizan a medida que se descomprimen y se omiten con `-sl` o `-sm`. |
| Límites | `-limm64m` limita los diccionarios simultáneos a 64 MiB. Reduce los trabajadores según el peor caso previsto o rechaza la operación si no cabe uno. El proceso consume RAM adicional para datos, PPMd, filtros y metadatos. `-limt30` fija un plazo de 30 segundos comprobado al leer cabeceras y datos y al vaciar ventanas. No interrumpe una llamada bloqueada. Los tres límites admiten 0 para desactivarlos y devuelven el código 15 si se exceden. |
| Fechas | `-ta20250101` y `-tb20260101` seleccionan modificaciones desde el primer instante, incluido, hasta el segundo, excluido. Admite hasta YYYYMMDDHHMMSS. `-tn2d` y `-to4h` comparan antigüedad en semanas, días, horas, minutos o segundos. Se usa UTC, incluso para marcas DOS sin zona horaria. |
| Actualización | `-tsm` restaura la fecha de modificación y `-tsm-` la desactiva. `-u` escribe archivos nuevos o más recientes. `-f` solo actualiza los existentes si la copia archivada es más reciente. Ambos conservan la fecha al escribir. Si falta la fecha se conserva el destino existente. |
| Versiones | `-ver` extrae todas las versiones con los sufijos históricos. `-ver2` selecciona la segunda versión y elimina el sufijo al extraer. |
| Entrada y mensajes | `-si[nombre]` guarda el RAR recibido por stdin en un temporal que se elimina al salir. Requiere espacio para el RAR completo. `-ierr` dirige mensajes y listados a stderr. `-inul` silencia mensajes, sin alterar los bytes del comando `p`. |
| Entradas especiales | `-mes` omite entradas cifradas si las cabeceras son legibles. `-ol-` omite enlaces simbólicos. Los enlaces simbólicos definidos en la cabecera RAR5 se pueden omitir sin perder el diccionario sólido. `-kb` conserva datos parciales en un destino nuevo y devuelve error, sin reemplazar un archivo existente. |

Ejemplos para seleccionar versiones y limitar la salida:

```bash
OtterUnrar lt archivo.rar
OtterUnrar x -or -tsm -limd2g -limm256m -limt120 -opsalida archivo.rar @seleccion.txt
OtterUnrar x -ver2 archivo.rar versiones/
OtterUnrar t -si < archivo.rar
```

`-da` elimina los volúmenes abiertos al terminar una extracción exitosa con `x` o `e`, si se publicó al menos un archivo o enlace nuevo. Si se omitieron todos, devuelve 10 y conserva el RAR. No se combina con `-si`.

En Unix se restauran los permisos ordinarios de archivos y directorios de origen Unix. `-ai` conserva los permisos que aplica el sistema al crearlos. `-ow` restaura propietario y grupo en archivos y directorios RAR5, si el usuario tiene permiso. Resuelve nombres de cuentas locales con `/etc/passwd` y `/etc/group` y usa los IDs archivados si no encuentra el nombre. En RAR3 se leen los nombres de propietario y grupo de los registros UOW, cuando están presentes.

`-ol` permite crear enlaces simbólicos en Unix con destinos relativos dentro del directorio de extracción. Las cadenas de enlaces relativos se permiten si permanecen dentro del destino. Se rechazan los ciclos y los destinos absolutos o que salen del directorio. `-ol-` omite los enlaces. La compatibilidad de opciones sigue siendo parcial.

## Binarios

[GitHub Actions](https://github.com/Kurobanyi/OtterUnrar/actions/workflows/ci.yml) ejecuta las pruebas con ambas configuraciones y genera binarios optimizados para Linux y macOS (x86-64 y ARM64) y Windows (x86-64). Cada paquete incluye la licencia y los avisos de terceros. Los paquetes de Linux incluyen también la salida de `bench 32`.

## AES y memoria durante la lectura

La compilación por defecto usa la detección de AES-NI de RustCrypto en x86-64 y conserva su alternativa de software para procesadores sin esas instrucciones. La implementación portable de AES procesa las cuatro filas de una columna en una palabra de 32 bits. Conserva la caja de sustitución indexada y no ofrece garantías de tiempo constante. Para datos sensibles se recomienda la configuración predeterminada.

En Linux x86-64 con AES-NI, `bench 16` dio estas medianas de AES-256-CBC en MiB/s tras una ronda de calentamiento y cinco mediciones alternadas.

| Configuración | Mediana | Mediciones |
| --- | ---: | --- |
| Portable en `8a813c4` | 26,4 | 26,2 / 24,2 / 27,0 / 26,4 / 26,5 |
| Portable por columnas | 58,4 | 58,4 / 57,3 / 62,1 / 61,6 / 54,4 |
| RustCrypto con AES-NI | 4164,4 | 3229,0 / 4394,1 / 4169,9 / 2559,7 / 4164,4 |

Se mantuvieron los bloques de 256 KiB para lectura en flujo. Al verificar 128 MiB almacenados y cifrados en cinco volúmenes con `bench/compare.py`, la mediana de nueve rondas pasó de 63,47 ms con 256 KiB a 69,84 ms al probar 64 KiB. El pico de RAM muestreado pasó de 2,0 a 1,8 MiB. UnRAR 7.30 empleó 179,44 ms y 6,8 MiB. Las tres salidas coincidieron por SHA-256. Los valores de RAM corresponden a ese archivo concreto y se midieron por separado con `VmHWM`.

## Ventana adaptativa y grupos sólidos

Para archivos RAR5 y RAR7 sin dependencias sólidas, el lector evalúa las entradas con ventana de al menos 16 MiB, hasta 4 MiB comprimidos y expansión de al menos 64 veces. Guarda los bytes comprimidos, descifrados cuando corresponde, y recorre los códigos para calcular la distancia máxima de copia antes de descomprimir. Si hay filtros o el cálculo falla, usa el tamaño declarado. La salida se valida como en el recorrido normal. `-limm` cuenta los diccionarios, no el búfer de entrada ni el resto del proceso.

En la muestra `rar7-md6g.rar` de Junrar, con diccionario declarado de 6 GiB, `t -limm128k` validó el CRC y `p -limm128k` devolvió 4 563 402 752 bytes. Se comprobó que todos eran cero. También se probó una referencia real a 1 GiB más 8 MiB con RAR 7.30 (`-m1 -md2g`). La entrada contenía 1 MiB de datos pseudoaleatorios al inicio y la misma secuencia en esa posición, con ceros entre ambas. `-limm2g` verificó el CRC y devolvió los 1 083 179 008 bytes originales. `-limm1g` devolvió 15.

Medianas en Linux x86-64 con cuota de dos CPU frente a `8809232`. Los dos RAR de 128 MiB repiten un bloque de 2 KiB y declaran 32 MiB de diccionario. El pico de RAM se midió por separado con `VmHWM`. [Mediciones y hashes](bench/adaptive-results.txt).

| Carga | Operación | Anterior | Actual | RAM anterior / actual |
| --- | --- | ---: | ---: | ---: |
| 128 MiB | Verificar | 29,08 ms | 9,79 ms | 34,0 / 2,2 MiB |
| 128 MiB cifrados | Verificar | 39,37 ms | 21,78 ms | 34,0 / 2,1 MiB |
| Registros JSON | Verificar | 113,48 ms | 116,90 ms | 6,1 / 5,9 MiB |
| Palabras repetidas | Verificar | 111,32 ms | 96,99 ms | 6,0 / 6,1 MiB |
| 128 MiB | Extraer | 55,61 ms | 42,46 ms | — |
| Cuatro grupos sólidos | Extraer | 63,61 ms | 37,72 ms | — |

Se usaron 11 rondas de `bench/compare.py` para la verificación. La extracción se midió con `bench/scaling.py`, nueve rondas con un hilo para la entrada individual y siete con cuatro hilos para los grupos sólidos. La carga sólida contiene ocho archivos de 32 MiB con el mismo patrón de 2 KiB, archivados con RAR 7.30 y `-s2 -ds -md4m -m1`. Los hashes SHA-256 coincidieron con UnRAR 7.30. El tiempo de JSON aumentó un 3 % en esa medición. En una repetición de 25 rondas con un hilo, el lector con umbral de recarga pasó de 126,00 a 116,20 ms. La referencia `8809232` obtuvo 116,84 ms en las mismas rondas. En palabras repetidas pasó de 117,21 a 109,56 ms. Los hashes de cada carga coincidieron. Al extraer solo un archivo de 32 MiB del tercer grupo sólido, la mediana de 11 rondas bajó de 27,87 a 14,94 ms al omitir los grupos que no aportan datos a la selección. [Muestras de la repetición](bench/bit-reader-results.txt).

## RAR5 con texto y archivos pequeños

Se comparó el binario de `583e4bc` con el nuevo lector de bits y UnRAR 7.30. La tabla muestra **medianas en milisegundos** de nueve rondas, tras una de calentamiento, con rotación del orden. Se usó Linux x86-64, AMD EPYC 9V74 con cuota de dos CPU, Rust 1.101.0 en modo `release` y un trabajador para ambos binarios Rust. UnRAR usó su configuración predeterminada. Cada extracción se hizo en un directorio vacío y se comprobaron nombres y SHA-256 fuera del cronómetro. [Tiempos de todas las rondas](bench/short-match-results.txt).

| Carga | Operación | UnRAR 7.30 | Rust `583e4bc` | Rust actualizado |
| --- | --- | ---: | ---: | ---: |
| 420 000 registros JSON | Verificar | 118,29 | 157,53 | 90,34 |
| 420 000 registros JSON | Extraer | 133,05 | 193,41 | 130,09 |
| Palabras repetidas | Verificar | 120,40 | 194,55 | 95,04 |
| Palabras repetidas | Extraer | 134,39 | 204,03 | 152,94 |
| 3 000 archivos de 4 KiB | Verificar | 78,02 | 93,84 | 58,65 |
| 3 000 archivos de 4 KiB | Extraer | 706,18 | 729,51 | 628,59 |
| 128 MiB con bloques repetidos de 2 KiB | Verificar | 88,17 | 25,31 | 25,53 |
| 128 MiB con bloques repetidos de 2 KiB | Extraer | 115,60 | 44,75 | 47,63 |

Se repitió la carga de 128 MiB con 25 rondas. La extracción pasó de 48,48 a 47,66 ms, invirtiendo el resultado de las nueve rondas. La verificación pasó de 26,18 a 28,13 ms. No se observó una mejora consistente en esta carga.

La verificación mide lectura, descompresión e integridad. La extracción añade escritura, validación del destino y publicación de cada archivo. Los tiempos de escritura fluctuaron entre rondas. Estas muestras no establecen una ventaja universal.

Para recrear las tres cargas de texto usa [text_inputs.py](bench/text_inputs.py) en un directorio nuevo y los comandos de RAR 7.30 de su cabecera. Después, desde el repositorio, indica el binario anterior y la ruta del RAR.

```bash
python3 bench/scaling.py /ruta/logs04.rar --baseline /ruta/583e4bc --threads 1 --runs 9
```

## Hilos y rendimiento en 2 GiB

`bench/scaling.py` compara `t` y `x` con UnRAR 7.30. La prueba usa 16 entradas RAR5 independientes de 128 MiB con bloques repetidos de 2 KiB, método 1 y diccionario de 4 MiB. El RAR ocupa unos 4,4 MiB. La salida es muy compresible y no representa todas las cargas. Equipo Linux x86-64 con cuota de dos CPU. Se alterna el orden y se descarta una ronda de calentamiento. Cada extracción se hace en un directorio nuevo. Se compara cada archivo por nombre y SHA-256 fuera del tiempo medido, sin forzar `fsync`.

Medianas de cinco rondas, en milisegundos.

| Programa | Verificar | Extraer |
| --- | ---: | ---: |
| UnRAR 7.30 (automático) | 1.085,30 | 1.410,27 |
| Rust, 1 hilo | 105,20 | 548,93 |
| Rust, 2 hilos | 57,83 | 481,34 |
| Rust, 4 hilos | 53,45 | 372,01 |
| Rust, 8 hilos | 74,90 | 378,44 |

Con cuatro hilos, la extracción tardó un 32 % menos que con uno. La diferencia entre cuatro y ocho hilos es pequeña frente a la variación de las rondas. Los 16 archivos coincidieron con los de UnRAR en cada extracción.

[Mediciones individuales](bench/scaling-results.txt). Para repetirlas usa un archivo de confianza con nombres únicos, Python 3.11 o posterior y suficiente espacio para una extracción completa.

```bash
python3 bench/scaling.py multi.rar --reference unrar --runs 5 --threads 1 2 4 8
```

### Segunda prueba con 32 entradas independientes

Se usaron 32 entradas de 64 MiB, 2 GiB de salida total, en el mismo entorno con cuota de dos CPU. Se ejecutó la versión 0.2.0, con cinco rondas medidas y comparación SHA-256 de los 32 archivos en cada extracción. [Muestras de las rondas](bench/scaling-32-results.txt).

| Hilos solicitados | Verificación (ms) | Extracción (ms) |
| ---: | ---: | ---: |
| 1 | 112,05 | 535,61 |
| 2 | 71,05 | 412,30 |
| 4 | 51,05 | 422,66 |
| 8 | 80,99 | 399,46 |
| 16 | 94,08 | 409,66 |
| 32 | 99,77 | 426,61 |

La variación entre rondas supera la diferencia entre las medianas de extracción de 8 y 16 hilos. No se puede extrapolar este resultado a procesadores de 8, 16 o 32 núcleos. En Linux con cgroup v2, `--physical-cores` verifica la cuota visible y fija afinidad a una CPU lógica por núcleo visible. Una máquina virtual puede exponer una topología distinta de la del equipo anfitrión.

```bash
python3 bench/scaling.py multi32.rar --runs 5 --threads 1 2 4 8 16 32
# En una máquina con suficiente capacidad, para limitar la prueba a 8 núcleos
python3 bench/scaling.py multi32.rar --physical-cores 8 --runs 5 --threads 1 2 4 8
```

## Comparación anterior de archivos reales (0.1.0)

`bench/compare.py` requiere Linux y Python 3.11 o posterior. Compara el SHA-256 de la salida de `p` con el de UnRAR. Mide por separado la mediana de cinco ejecuciones de `t` y el pico de memoria residente mediante `VmHWM` en otra ejecución. Para archivos cifrados, lee `RAR_BENCH_PASSWORD` y la pasa a ambas CLI mediante `-p`. Usa solo contraseñas de prueba. Repite `--binary` para comparar varias compilaciones.

```bash
python3 bench/compare.py --reference unrar --binary target/release/OtterUnrar testdata/rar5_multiblock.rar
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

## Comparación con UnRAR C++ 7.2.4

Medianas de cinco ejecuciones después de una de calentamiento, alternando el orden de los programas. Linux x86-64, AMD EPYC 9V74, cuota de dos CPU, GCC 14.2 y Rust 1.101.0. Los cuatro hilos comparten esa cuota. La referencia es la [revisión 7.2.4 del código fuente](https://github.com/pmachapman/unrar/commit/b61dea989ca8b5575152703c64355e6d3b12fb39), cuyo ejecutable muestra UnRAR 7.20. Las razones son tiempo C++ dividido por tiempo Rust. [Muestras individuales y hashes completos](bench/historical-results.txt).

### Memoria, 256 MiB

Se usa la misma secuencia determinista que en la tabla histórica. Se desactiva la ruta SSE de BLAKE2sp en la prueba C++ para conservar la referencia escalar. Rust usa las opciones predeterminadas, incluida la aceleración de CRC32 y BLAKE2sp SIMD en un hilo. La prueba de cuatro hilos usa la implementación portable. Son algoritmos de ejecución distintos, por lo que estas filas no aíslan el efecto del número de hilos. Los resultados miden esas configuraciones concretas. El CRC32 y los 32 bytes de BLAKE2sp coinciden entre C++ y Rust, tanto con uno como con cuatro hilos.

| Prueba | C++ `-O3` | Rust `release` LTO | C++ / Rust |
| --- | ---: | ---: | ---: |
| CRC-32 (`0xde01d3c0`) | 89,16 ms (2.871,2 MiB/s) | 9,80 ms (26.122,4 MiB/s) | 9,10× |
| BLAKE2sp 1T (`e702f029…`) | 1.136,88 ms (225,2 MiB/s) | 93,37 ms (2.741,8 MiB/s) | 12,18× |
| BLAKE2sp 4T (`e702f029…`) | 595,60 ms (429,8 MiB/s) | 340,80 ms (751,2 MiB/s) | 1,75× |

### CLI, 128 MiB almacenados sin compresión

Se usó `store.rar` con un archivo de 128 MiB, método 0, CRC32 `bdc5a683`. El archivo histórico `store_128mb.rar` no estaba disponible. Las dos CLI usan sus opciones predeterminadas. Se incluye el inicio del proceso y se conserva la caché del sistema. Cada extracción usa un directorio vacío y se verifica por SHA-256 fuera del intervalo medido. El tiempo de extracción no incluye un `fsync` adicional.

| Operación | C++ `-O3` | Rust `release` LTO | C++ / Rust |
| --- | ---: | ---: | ---: |
| `t` verificar | 33,58 ms (3.812,3 MiB/s) | 11,65 ms (10.990,8 MiB/s) | 2,88× |
| `x` extraer | 48,66 ms (2.630,3 MiB/s) | 28,59 ms (4.477,6 MiB/s) | 1,70× |

Para repetirlo con Python 3.11 o posterior, usa un directorio limpio con la revisión C++ indicada y un RAR sin compresión con un único archivo de 128 MiB.

```bash
ref=/ruta/al/codigo/unrar
make -C "$ref" -j2 CXXFLAGS="-O3 -std=c++11 -Wno-switch -Wno-dangling-else"
objects=()
for obj in "$ref"/*.o; do
    if [[ "${obj##*/}" != rar.o ]]; then objects+=("$obj"); fi
done
g++ -std=c++11 -O3 -pthread -DUNRAR -DRAR_SMP -D_FILE_OFFSET_BITS=64 \
    -D_LARGEFILE_SOURCE -I"$ref" bench/cpp_hash_bench.cpp "${objects[@]}" -o bench/cpp_hash_bench
cargo build --release --locked
python3 bench/historical.py "$ref/unrar" /ruta/a/store.rar
```

<details>
<summary>Mediciones anteriores</summary>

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

</details>
