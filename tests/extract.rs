use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "otter-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_OtterUnrar"))
            .args(args)
            .arg(&self.0)
            .output()
            .unwrap()
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const STORE: &str = "testdata/store_small.rar";

#[test]
fn parallel_outputs_match_serial() {
    let serial = Temp::new();
    let multi = Temp::new();
    assert!(serial.run(&["x", "-mt1", STORE]).status.success());
    let result = multi.run(&["x", "-mt8", "-idq", STORE]);
    assert!(
        result.status.success() && result.stdout.is_empty(),
        "{result:?}"
    );
    for name in ["hola.txt", "sub/datos.bin"] {
        assert_eq!(
            fs::read(serial.0.join(name)).unwrap(),
            fs::read(multi.0.join(name)).unwrap()
        );
    }
}

#[test]
fn masks_flat_and_overwrite_policy() {
    let out = Temp::new();
    let file = out.0.join("datos.bin");
    fs::write(&file, b"previo").unwrap();
    assert!(out.run(&["e", "-o-", "-x*.txt", STORE]).status.success());
    assert_eq!(fs::read(&file).unwrap(), b"previo");
    assert!(out
        .run(&["x", "-ep", "-o+", "-nsub/d?tos.*", STORE])
        .status
        .success());
    assert_eq!(fs::metadata(file).unwrap().len(), 16384);
    assert!(!out.0.join("hola.txt").exists());
}

#[test]
fn corrupt_payload_never_replaces_original() {
    let out = Temp::new();
    let path = out.0.join("bad.rar");
    let mut data = fs::read(STORE).unwrap();
    let mid = data.len() / 2;
    data[mid] ^= 0x80;
    fs::write(&path, data).unwrap();
    fs::create_dir(out.0.join("sub")).unwrap();
    let file = out.0.join("sub/datos.bin");
    fs::write(&file, b"original").unwrap();
    let result = out.run(&["x", "-mt4", path.to_str().unwrap()]);
    assert_eq!(result.status.code(), Some(4));
    assert_eq!(fs::read(&file).unwrap(), b"original");
    assert_eq!(fs::read_dir(out.0.join("sub")).unwrap().count(), 1);
}

#[test]
fn truncated_data_is_not_success() {
    let out = Temp::new();
    let bad = out.0.join("truncated.rar");
    for file in [STORE, "testdata/rar5_multiblock.rar"] {
        let data = fs::read(file).unwrap();
        for n in [0, 1, 6, 8, data.len() / 2] {
            fs::write(&bad, &data[..n]).unwrap();
            let result = Command::new(env!("CARGO_BIN_EXE_OtterUnrar"))
                .arg("t")
                .arg(&bad)
                .output()
                .unwrap();
            assert!(
                matches!(result.status.code(), Some(3 | 4)),
                "{file} {n} {result:?}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn rejects_linked_parent() {
    let out = Temp::new();
    let outside = Temp::new();
    std::os::unix::fs::symlink(&outside.0, out.0.join("sub")).unwrap();
    assert!(!out.run(&["x", STORE]).status.success());
    assert!(!outside.0.join("datos.bin").exists());
}

#[test]
fn rejects_unsupported_switch_and_invalid_thread_counts() {
    for option in ["-mt0", "-mt65", "-mtx", "-unknown"] {
        let out = Command::new(env!("CARGO_BIN_EXE_OtterUnrar"))
            .args(["t", option, STORE])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
    }
}

#[test]
fn compressed_entries_in_solid_and_independent_archives() {
    for archive in ["testdata/solid4.rar", "testdata/independent4.rar"] {
        let out = Temp::new();
        assert!(out.run(&["x", "-mt4", archive]).status.success());
        for i in 0..4 {
            let file = out.0.join(format!("data{i}.txt"));
            assert_eq!(
                fs::read_to_string(&file).unwrap(),
                format!("Rust simple extraction test {i}\n").repeat(4096)
            );
        }
        let selected = Temp::new();
        assert!(selected
            .run(&["x", "-mt4", "-ndata3.txt", archive])
            .status
            .success());
        assert_eq!(fs::read_dir(&selected.0).unwrap().count(), 1);
        assert_eq!(
            fs::read(selected.0.join("data3.txt")).unwrap(),
            fs::read(out.0.join("data3.txt")).unwrap()
        );
    }
}

#[test]
fn preserve_input_archive() {
    let out = Temp::new();
    let input = out.0.join("hola.txt");
    fs::copy(STORE, &input).unwrap();
    assert!(!out.run(&["x", input.to_str().unwrap()]).status.success());
    assert_eq!(fs::read(input).unwrap(), fs::read(STORE).unwrap());
}
