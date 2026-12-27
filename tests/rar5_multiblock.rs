// Regresión: archivos RAR5 comprimidos con más de un bloque Huffman.
use std::process::Command;

#[test]
fn rar5_con_varios_bloques() {
    let out = Command::new(env!("CARGO_BIN_EXE_unrar-rs"))
        .args(["t", "testdata/rar5_multiblock.rar"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("All OK"), "{text}");
}
