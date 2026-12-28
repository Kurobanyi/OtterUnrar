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
fn skip_existing_publishes_only_new_files() {
    let out = Temp::new();
    let dest = out.0.join("extracción 新");
    fs::create_dir(&dest).unwrap();
    let original = dest.join("hola.txt");
    fs::write(&original, b"original").unwrap();
    let result = invoke(&["x", "-o-", STORE, dest.to_str().unwrap()]);
    assert!(result.status.success(), "{result:?}");
    assert_eq!(fs::read(original).unwrap(), b"original");
    let sub = dest.join("sub");
    let expected = invoke(&["p", STORE, "sub/datos.bin"]);
    assert!(expected.status.success(), "{expected:?}");
    assert_eq!(fs::read(sub.join("datos.bin")).unwrap(), expected.stdout);
    assert_eq!(fs::read_dir(sub).unwrap().count(), 1);
    assert_eq!(fs::read_dir(dest).unwrap().count(), 2);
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

fn invoke(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_OtterUnrar"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn lists_and_sizes() {
    let temp = Temp::new();
    let list = temp.0.join("selection.txt");
    fs::write(&list, "\u{feff}// nombres\r\n\"sub/datos.bin\"\r\n").unwrap();
    let path = list.to_str().unwrap();
    let selected = invoke(&["vb", STORE, &format!("@{path}")]);
    assert!(selected.status.success());
    assert_eq!(selected.stdout, b"sub/datos.bin\n");
    assert_eq!(invoke(&["lb", "-cu", "-sl4k", STORE]).stdout, b"HOLA.TXT\n");
    assert_eq!(
        invoke(&["lb", &format!("-x@{path}"), STORE]).stdout,
        b"hola.txt\n"
    );
    assert_eq!(invoke(&["lb", "-sm2700", STORE]).stdout, b"sub/datos.bin\n");
    assert_eq!(invoke(&["lb", "-sl2700", STORE]).status.code(), Some(10));
    assert_eq!(
        invoke(&["lb", "-sl18446744073709551615g", STORE])
            .status
            .code(),
        Some(1)
    );
}

#[test]
fn technical_output_and_message_channels() {
    let out = invoke(&["vt", "-ierr", STORE]);
    assert!(out.status.success() && out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("CRC32: 65887D27"));
    let out = invoke(&["lb", "-inul", "does-not-exist"]);
    assert!(!out.status.success() && out.stdout.is_empty() && out.stderr.is_empty());
    assert_eq!(invoke(&["p", "-inul", "-n*.txt", STORE]).stdout.len(), 2700);
}

#[test]
fn output_directory_prefix_and_auto_rename() {
    let out = Temp::new();
    let op = format!("-op{}", out.0.display());
    let args = ["x", "-cu", "-or", "-ep4sub", &op, STORE, "sub/datos.bin"];
    for _ in 0..2 {
        assert!(invoke(&args).status.success());
    }
    assert_eq!(
        fs::read(out.0.join("DATOS.BIN")).unwrap(),
        fs::read(out.0.join("DATOS(1).BIN")).unwrap()
    );
    assert_eq!(fs::read_dir(&out.0).unwrap().count(), 2);
}

#[test]
fn stdin_spool_is_removed_on_success_and_failure() {
    let temp = Temp::new();
    for (path, ok) in [(STORE, true), ("Cargo.toml", false)] {
        let out = Command::new(env!("CARGO_BIN_EXE_OtterUnrar"))
            .args(["t", "-si"])
            .env("TMPDIR", &temp.0)
            .env("TEMP", &temp.0)
            .env("TMP", &temp.0)
            .stdin(fs::File::open(path).unwrap())
            .output()
            .unwrap();
        assert_eq!(out.status.success(), ok, "{out:?}");
        assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 0);
    }
}

#[test]
fn modification_time_and_freshen() {
    let temp = Temp::new();
    let archive = "testdata/independent4.rar";
    assert!(temp.run(&["x", "-f", archive]).status.success());
    assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 0);
    assert!(temp.run(&["x", "-u", "-ta1970", archive]).status.success());
    let file = temp.0.join("data0.txt");
    let stamp = fs::metadata(&file).unwrap().modified().unwrap();
    fs::write(&file, b"local").unwrap();
    fs::File::options()
        .write(true)
        .open(&file)
        .unwrap()
        .set_modified(stamp)
        .unwrap();
    assert!(temp.run(&["x", "-u", archive]).status.success());
    assert_eq!(fs::read(&file).unwrap(), b"local");
    assert_eq!(invoke(&["lb", "-tb1980", archive]).status.code(), Some(10));
}

#[test]
fn disk_budget_applies_to_selected_files_before_writes() {
    let temp = Temp::new();
    assert_eq!(temp.run(&["x", "-limd16k", STORE]).status.code(), Some(15));
    assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 0);
    assert!(temp
        .run(&["x", "-limd16k", "-n*.bin", STORE])
        .status
        .success());
    assert_eq!(
        fs::metadata(temp.0.join("sub/datos.bin")).unwrap().len(),
        16384
    );
}

#[test]
fn keep_broken_reports_error_and_preserves_prior_files() {
    let temp = Temp::new();
    let bad = temp.0.join("bad.rar");
    let mut bytes = fs::read(STORE).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 1;
    fs::write(&bad, bytes).unwrap();
    let args = ["x", "-kb", bad.to_str().unwrap()];
    let file = temp.0.join("sub/datos.bin");
    assert_eq!(temp.run(&args).status.code(), Some(4));
    assert!(file.exists());
    fs::write(&file, b"original").unwrap();
    assert_eq!(temp.run(&args).status.code(), Some(4));
    assert_eq!(fs::read(file).unwrap(), b"original");
}

#[test]
fn generated_archive_names_and_extension() {
    let src = Temp::new();
    let dest = Temp::new();
    let archive = src.0.join("copia");
    for seq in ["01", "02", "04"] {
        fs::copy(STORE, src.0.join(format!("copia{seq}.rar"))).unwrap();
    }
    let result = dest.run(&["x", "-agNN", "-ad", archive.to_str().unwrap()]);
    assert!(result.status.success(), "{result:?}");
    assert!(dest.0.join("copia02/hola.txt").exists());
    assert!(!dest.0.join("copia04").exists());
    let result = dest.run(&["x", "-ag+{copia}", src.0.join("01.rar").to_str().unwrap()]);
    assert!(result.status.success(), "{result:?}");
    assert!(dest.0.join("hola.txt").exists());
    assert!(dest.run(&["x", "testdata/store_small"]).status.success());
}

#[test]
fn hard_link_materializes_archived_bytes_even_if_source_is_filtered() {
    const ARCHIVE: &str = "testdata/rar5_hardlinks.rar";
    let out = Temp::new();
    let original = out.0.join("data.txt");
    fs::write(&original, "local").unwrap();
    let result = out.run(&["x", "-nalias.txt", ARCHIVE]);
    assert!(result.status.success(), "{result:?}");
    assert_eq!(fs::read(&original).unwrap(), b"local");
    assert_eq!(
        fs::read(out.0.join("alias.txt")).unwrap(),
        b"OtterUnrar test\n"
    );
    assert!(!out.0.join("copy.txt").exists());
    let test = Command::new(env!("CARGO_BIN_EXE_OtterUnrar"))
        .args(["t", "-mt4", ARCHIVE])
        .output()
        .unwrap();
    assert!(test.status.success(), "{test:?}");
}

#[test]
fn limits_only_charge_allocated_dictionaries() {
    let temp = Temp::new();
    let archive = "testdata/independent4.rar";
    assert_eq!(temp.run(&["x", "-limm1", archive]).status.code(), Some(15));
    assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 0);
    assert!(invoke(&["lb", "-limm1", archive]).status.success());
    assert!(invoke(&["t", "-limm1", STORE]).status.success());
    assert!(invoke(&["t", "-limt60", "-limm0", archive])
        .status
        .success());
    assert_eq!(invoke(&["t", "-limt1m", archive]).status.code(), Some(1));
}

#[test]
fn reads_sfx_prefix_across_buffer_boundary() {
    let tmp = Temp::new();
    let file = tmp.0.join("setup.sfx");
    for archive in [STORE, "testdata/testfile.rar3.rar"] {
        let mut bytes = vec![0x55; 65536 - 3];
        bytes.extend(fs::read(archive).unwrap());
        fs::write(&file, bytes).unwrap();
        let expected = invoke(&["p", archive]);
        let actual = invoke(&["p", file.to_str().unwrap()]);
        assert!(expected.status.success() && !expected.stdout.is_empty());
        assert!(actual.status.success(), "{actual:?}");
        assert_eq!(actual.stdout, expected.stdout);
    }
}

#[test]
fn solid_groups_replay_only_archived_data_for_filtered_files() {
    let serial = Temp::new();
    let parallel = Temp::new();
    let archive = "testdata/rar5_groups.rar";
    assert!(serial.run(&["x", "-mt1", archive]).status.success());
    assert!(parallel
        .run(&["x", "-mt4", "-n1.txt", "-n3.txt", "-n5.txt", archive])
        .status
        .success());
    assert_eq!(fs::read_dir(&parallel.0).unwrap().count(), 3);
    for name in ["1.txt", "3.txt", "5.txt"] {
        assert_eq!(
            fs::read(serial.0.join(name)).unwrap(),
            fs::read(parallel.0.join(name)).unwrap()
        );
    }
}

#[test]
fn delete_archive_requires_successful_extraction() {
    let out = Temp::new();
    let archive = out.0.join("input.rar");
    fs::copy(STORE, &archive).unwrap();
    let archive_path = archive.to_str().unwrap();
    assert_eq!(
        out.run(&["x", "-da", "-limd1", archive_path]).status.code(),
        Some(15)
    );
    assert!(archive.is_file());
    assert!(invoke(&["t", "-da", archive_path]).status.code() == Some(1));
    assert!(out.run(&["x", "-da", archive_path]).status.success());
    assert!(!archive.exists());
    assert!(out.0.join("sub/datos.bin").is_file());
}

#[test]
fn technical_lists_include_recovery_records() {
    for archive in [
        "testdata/testfile.rar3.rr.rar",
        "testdata/testfile.rar5.rr.rar",
    ] {
        let ordinary = invoke(&["lb", archive]);
        let technical = invoke(&["lt", archive]);
        assert!(
            ordinary.status.success() && technical.status.success(),
            "{archive}"
        );
        assert_eq!(
            String::from_utf8(ordinary.stdout).unwrap().trim(),
            "testfile.txt"
        );
        assert!(String::from_utf8(technical.stdout)
            .unwrap()
            .contains("Name: RR\nType: SERVICE"));
    }
}

#[cfg(unix)]
#[test]
fn unix_links_are_opt_in_and_must_stay_within_the_destination() {
    use std::os::unix::fs::PermissionsExt;
    let out = Temp::new();
    let archive = "testdata/rar5_metadata.rar";
    assert!(out.run(&["x", "-ol", archive]).status.success());
    let file = out.0.join("plain.txt");
    let link = out.0.join("nested/link");
    assert_eq!(fs::read_link(&link).unwrap(), PathBuf::from("../plain.txt"));
    assert_eq!(fs::read(file.clone()).unwrap(), fs::read(link).unwrap());
    assert_eq!(
        fs::metadata(file).unwrap().permissions().mode() & 0o777,
        0o751
    );
    let escaped = out.run(&["x", "-ol", "testdata/rar5_link_outside.rar"]);
    assert_eq!(escaped.status.code(), Some(4));
    assert!(!out.0.join("outside-link").is_symlink());
    let without_link = Temp::new();
    assert!(without_link
        .run(&["x", "-ol-", "-ai", archive])
        .status
        .success());
    assert!(!without_link.0.join("nested/link").is_symlink());
}

#[test]
fn extracts_rar5_entries_with_unknown_size() {
    let compressed = b"registro de prueba\n".repeat(5000);
    for (archive, name, expected) in [
        (
            "testdata/rar5_unknown_stored_False.rar",
            "b.txt",
            b"hola".as_slice(),
        ),
        (
            "testdata/rar5_unknown_stored_True.rar",
            "b.txt",
            b"hola".as_slice(),
        ),
        (
            "testdata/rar5_unknown_compressed.rar",
            "a.txt",
            compressed.as_slice(),
        ),
    ] {
        assert!(invoke(&["t", archive]).status.success(), "{archive}");
        let print = invoke(&["p", archive]);
        assert!(print.status.success(), "{archive}");
        assert_eq!(print.stdout, expected, "{archive}");
        for command in ["x", "e"] {
            let out = Temp::new();
            let result = out.run(&[command, archive]);
            assert!(result.status.success(), "{archive}: {result:?}");
            assert_eq!(fs::read(out.0.join(name)).unwrap(), expected, "{archive}");
        }
        let out = Temp::new();
        let result = out.run(&["x", "-limd1", archive]);
        assert_eq!(result.status.code(), Some(15), "{archive}: {result:?}");
        assert!(!out.0.join(name).exists());
    }
}

#[test]
fn delete_archive_keeps_input_when_every_file_is_skipped() {
    let out = Temp::new();
    let archive = out.0.join("input.rar");
    fs::copy(STORE, &archive).unwrap();
    let path = archive.to_str().unwrap();
    assert!(out.run(&["x", path]).status.success());
    let skipped = out.run(&["x", "-o-", "-da", path]);
    assert_eq!(skipped.status.code(), Some(10), "{skipped:?}");
    assert_eq!(fs::read(archive).unwrap(), fs::read(STORE).unwrap());
}

#[test]
fn skips_rar5_header_link_without_losing_the_solid_dictionary() {
    let out = Temp::new();
    let result = out.run(&["x", "-ol-", "testdata/rar5_solid_with_link.rar"]);
    assert!(result.status.success(), "{result:?}");
    assert!(!out.0.join("solid-link").exists());
    for name in ["a.txt", "b.txt"] {
        assert_eq!(
            fs::read(out.0.join(name)).unwrap(),
            b"registro de prueba\n".repeat(5000)
        );
    }
}

#[cfg(unix)]
#[test]
fn extracts_internal_symlink_chains() {
    let out = Temp::new();
    let result = out.run(&["x", "-ol", "testdata/rar5_link_chain.rar"]);
    assert!(result.status.success(), "{result:?}");
    assert_eq!(
        fs::read_link(out.0.join("link-b")).unwrap(),
        PathBuf::from("link-a")
    );
    assert_eq!(fs::read(out.0.join("link-b")).unwrap(), b"contenido\n");
}
