// UnRAR source code may be used in any software to handle RAR archives
// without limitations free of charge, but cannot be used to develop RAR
// (WinRAR) compatible archiver and to re-create RAR compression algorithm,
// which is proprietary.
//
// Derivación de clave AES-128 + IV para cifrado RAR 3.x/4.x (equivalente a
// `CryptData::SetKey33` de `crypt.cpp`): SHA-1 iterado 2^18 veces sobre la
// contraseña en UTF-16LE concatenada con un salt de 8 bytes.
//
// La implementación está adaptada del módulo `rar30` del crate `rars-crypto`
// (licencia Apache-2.0, https://docs.rs/crate/rars-crypto), incluidos sus
// vectores de prueba.

use crate::sha1::Sha1;

const HASH_ROUNDS: u32 = 0x40000;

/// Construye la clave AES-128 y el IV de arranque de CBC a partir de la
/// contraseña (texto) y el salt de 8 bytes leído de la cabecera del archivo.
pub fn rar3_derive_key_iv(password: &str, salt: &[u8; 8]) -> ([u8; 16], [u8; 16]) {
    let mut raw: Vec<u8> = password.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    raw.extend_from_slice(salt);

    if raw.len() < 64 {
        derive_fast(&raw)
    } else {
        derive_slow(&mut raw)
    }
}

fn finish(sha: Sha1) -> [u8; 16] {
    let digest = sha.finalize();
    let mut key = [0u8; 16];
    for (word_index, chunk) in digest[..16].chunks_exact(4).enumerate() {
        key[word_index * 4..word_index * 4 + 4]
            .copy_from_slice(&[chunk[3], chunk[2], chunk[1], chunk[0]]);
    }
    key
}

fn derive_fast(raw: &[u8]) -> ([u8; 16], [u8; 16]) {
    let mut sha = Sha1::new();
    let mut iv = [0u8; 16];
    for i in 0..HASH_ROUNDS {
        sha.update(raw);
        sha.update(&[(i & 0xff) as u8, ((i >> 8) & 0xff) as u8, ((i >> 16) & 0xff) as u8]);
        if i % (HASH_ROUNDS / 16) == 0 {
            let digest = sha.clone().finalize();
            iv[(i / (HASH_ROUNDS / 16)) as usize] = digest[19];
        }
    }
    let key = finish(sha);
    (key, iv)
}

/// Variante para entradas largas (contraseña UTF-16 + salt >= 64 bytes): el
/// propio `crypt.cpp` reescribe en el buffer los bloques SHA-1 completos ya
/// consumidos en rondas previas, por lo que hay que reproducir esa mutación.
fn derive_slow(raw: &mut Vec<u8>) -> ([u8; 16], [u8; 16]) {
    let raw_size = raw.len();
    raw.resize(raw_size + 64, 0);
    let mut sha = Sha1::new();
    let mut iv = [0u8; 16];
    let mut pos = 0u32;
    for i in 0..HASH_ROUNDS {
        sha.update(&raw[..raw_size]);
        let end_pos = (pos + raw_size as u32) & !63;
        if end_pos > pos + 64 {
            let mut cur_pos = (pos & !63) + 64;
            while cur_pos != end_pos {
                let off = (cur_pos - pos) as usize;
                rewrite_block(&mut raw[off..off + 64]);
                cur_pos += 64;
            }
        }
        pos = pos.wrapping_add(raw_size as u32);

        sha.update(&[(i & 0xff) as u8, ((i >> 8) & 0xff) as u8, ((i >> 16) & 0xff) as u8]);
        pos = pos.wrapping_add(3);
        if i % (HASH_ROUNDS / 16) == 0 {
            let digest = sha.clone().finalize();
            iv[(i / (HASH_ROUNDS / 16)) as usize] = digest[19];
        }
    }
    let key = finish(sha);
    (key, iv)
}

/// Reescribe un bloque de 64 bytes ya hasheado con el "message schedule"
/// de SHA-1 (W[64..80]), exactamente como hace `crypt.cpp` para los bloques
/// que la propia contraseña ya atravesó, antes de reusarlos en rondas futuras.
fn rewrite_block(data: &mut [u8]) {
    let mut w = [0u32; 80];
    for (i, chunk) in data.chunks_exact(4).take(16).enumerate() {
        w[i] = u32::from_be_bytes(chunk.try_into().unwrap());
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }
    for (i, word) in w[64..80].iter().enumerate() {
        data[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aes::Aes128;

    #[test]
    fn rar3_key_derivation_known_vector() {
        // Vector de referencia (crate `rars-crypto`, password="password",
        // salt=[1,2,3,4,5,6,7,8]), verificado contra UnRAR/7-Zip.
        let salt = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let (key, iv) = rar3_derive_key_iv("password", &salt);

        let mut data = [
            0x5e, 0x59, 0xce, 0xa1, 0x16, 0xca, 0xa2, 0x1d, 0x4d, 0xc5, 0x05, 0xeb, 0xa9, 0x3f,
            0x7b, 0xcd, 0x0d, 0x04, 0xff, 0xea, 0x60, 0x67, 0x3d, 0xaf, 0x6a, 0x8f, 0x02, 0xb2,
            0x03, 0xc8, 0x7d, 0xde,
        ];
        let plain = *b"0123456789abcdefRAR AES CBC data";

        Aes128::new(&key).decrypt_cbc(&iv, &mut data);
        assert_eq!(&data[..], &plain[..]);
    }

    #[test]
    fn rar3_key_derivation_long_password_slow_path() {
        let password = "this-password-is-deliberately-long-enough-to-exceed-64-bytes-utf16";
        let salt = *b"longsalt";
        let (key, iv) = rar3_derive_key_iv(password, &salt);

        let mut data = [
            0xb9, 0xa7, 0xac, 0x4b, 0x81, 0x0a, 0x5c, 0xf1, 0x6e, 0xd4, 0x5a, 0x4c, 0xbc, 0x1e,
            0x2e, 0xef, 0x53, 0x7b, 0x89, 0x63, 0x7a, 0xc5, 0x7a, 0x1e, 0xfc, 0x43, 0x3c, 0x18,
            0xea, 0xfd, 0x54, 0xed,
        ];
        let plain = *b"0123456789abcdefRAR AES CBC data";

        Aes128::new(&key).decrypt_cbc(&iv, &mut data);
        assert_eq!(&data[..], &plain[..]);
    }
}
