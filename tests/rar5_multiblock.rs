// Regresión: archivos RAR5 comprimidos con más de un bloque Huffman.
use std::process::Command;

#[test]
fn rar5_con_varios_bloques() {
    let out = Command::new(env!("CARGO_BIN_EXE_OtterUnrar"))
        .args(["t", "testdata/rar5_multiblock.rar"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("All OK"), "{text}");
}

#[test]
fn parallel_verification_preserves_order_and_solid_groups() {
    for file in [
        "store_small.rar",
        "testfile.rar3.solid.rar",
        "testfile.rar5.solid.rar",
        "rar5_groups.rar",
        "testfile.rar5.rar",
    ] {
        let run = |threads: &str| {
            Command::new(env!("CARGO_BIN_EXE_OtterUnrar"))
                .args(["t", threads, &format!("testdata/{file}")])
                .output()
                .unwrap()
        };
        let single = run("-mt1");
        let multi = run("-mt4");
        assert!(single.status.success() && multi.status.success(), "{file}");
        assert_eq!(single.stdout, multi.stdout);
    }
}

#[test]
fn compact_window_validates_crc_with_small_budget() {
    let verify = |budget: &str| {
        Command::new(env!("CARGO_BIN_EXE_OtterUnrar"))
            .args(["t", budget, "testdata/rar5_compact.rar"])
            .output()
            .unwrap()
            .status
            .code()
    };
    assert_eq!(verify("-limm128k"), Some(0));
    assert_eq!(verify("-limm127k"), Some(15));
}
