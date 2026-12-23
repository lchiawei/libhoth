// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Verifies that release-compiled object files of `openprot_imgdesc` and its
//! monomorphized streaming probe contain zero references to Rust panic symbols.

use std::path::Path;

const FORBIDDEN_SYMBOL_SUBSTRINGS: &[&str] = &[
    "panicking",
    "panic_bounds_check",
    "panic_const",
    "slice_end_index",
    "slice_start_index",
    "slice_index_order",
    "rust_begin_unwind",
];

/// Parses a Unix `ar` archive (`.rlib`) and returns `(member_name, member_bytes)` for every
/// object file (`.o`) inside it.
fn extract_rlib_objects(archive: &[u8]) -> Vec<(String, &[u8])> {
    assert!(
        archive.starts_with(b"!<arch>\n"),
        "expected Unix ar archive header"
    );
    let mut objects = Vec::new();
    let mut gnu_strtab: Option<&[u8]> = None;
    let mut pos = 8usize;

    while pos + 60 <= archive.len() {
        let hdr = &archive[pos..pos + 60];
        assert_eq!(&hdr[58..60], b"`\n", "corrupt ar member header at {pos}");
        let raw_name = std::str::from_utf8(&hdr[0..16])
            .expect("UTF-8 ar name")
            .trim();
        let size: usize = std::str::from_utf8(&hdr[48..58])
            .expect("UTF-8 ar size")
            .trim()
            .parse()
            .expect("decimal ar member size");
        let data_start = pos + 60;
        let data_end = data_start + size;
        assert!(data_end <= archive.len(), "truncated ar member");
        let mut payload = &archive[data_start..data_end];

        let name = if raw_name == "//" {
            gnu_strtab = Some(payload);
            String::new()
        } else if let Some(rest) = raw_name.strip_prefix("#1/") {
            let name_len: usize = rest.parse().expect("BSD extended ar name length");
            let n = std::str::from_utf8(&payload[..name_len])
                .expect("BSD extended name UTF-8")
                .trim_end_matches('\0')
                .to_string();
            payload = &payload[name_len..];
            n
        } else if let Some(off_str) = raw_name.strip_prefix('/') {
            if off_str.is_empty() || off_str == "SYM64/" {
                String::new()
            } else if let Some(tab) = gnu_strtab {
                let off: usize = off_str
                    .trim_end_matches('/')
                    .parse()
                    .expect("GNU strtab offset");
                let tail = &tab[off..];
                let end = tail
                    .iter()
                    .position(|&b| b == b'/' || b == b'\n' || b == 0)
                    .unwrap_or(tail.len());
                String::from_utf8_lossy(&tail[..end]).into_owned()
            } else {
                raw_name.to_string()
            }
        } else {
            raw_name.trim_end_matches('/').to_string()
        };

        if name.ends_with(".o") {
            objects.push((name, payload));
        }

        pos = data_end + (data_end & 1);
    }
    objects
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(buf[off..off + 2].try_into().unwrap())
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

/// Extracts all symbol names from an ELF64 little-endian relocatable object file.
fn elf64_symbol_names(obj: &[u8]) -> Option<Vec<String>> {
    if obj.len() < 64 || &obj[0..4] != b"\x7fELF" || obj[4] != 2 || obj[5] != 1 {
        return None;
    }
    let e_shoff = read_u64_le(obj, 40) as usize;
    let e_shentsize = read_u16_le(obj, 58) as usize;
    let e_shnum = read_u16_le(obj, 60) as usize;
    assert!(e_shentsize >= 64);

    let mut symbols = Vec::new();
    for i in 0..e_shnum {
        let sh = e_shoff + i * e_shentsize;
        let sh_type = read_u32_le(obj, sh + 4);
        // SHT_SYMTAB == 2
        if sh_type != 2 {
            continue;
        }
        let sh_offset = read_u64_le(obj, sh + 24) as usize;
        let sh_size = read_u64_le(obj, sh + 32) as usize;
        let sh_link = read_u32_le(obj, sh + 40) as usize;
        let sh_entsize = read_u64_le(obj, sh + 56) as usize;
        assert!(sh_entsize >= 24);

        let str_sh = e_shoff + sh_link * e_shentsize;
        let str_off = read_u64_le(obj, str_sh + 24) as usize;
        let str_size = read_u64_le(obj, str_sh + 32) as usize;
        let strtab = &obj[str_off..str_off + str_size];

        let mut sym_pos = sh_offset;
        while sym_pos + sh_entsize <= sh_offset + sh_size {
            let st_name = read_u32_le(obj, sym_pos) as usize;
            if st_name > 0 && st_name < strtab.len() {
                let tail = &strtab[st_name..];
                let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
                symbols.push(String::from_utf8_lossy(&tail[..end]).into_owned());
            }
            sym_pos += sh_entsize;
        }
    }
    Some(symbols)
}

fn inspect_rlib(path: &Path, required_symbol: Option<&str>) {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let objects = extract_rlib_objects(&bytes);
    assert!(
        !objects.is_empty(),
        "no .o members found in {}",
        path.display()
    );

    let mut all_symbols = Vec::new();
    for (name, obj) in &objects {
        if let Some(syms) = elf64_symbol_names(obj) {
            all_symbols.extend(syms);
        } else {
            // Fallback for non-ELF hosts (e.g. macOS Mach-O): use `nm`.
            let tmp = std::env::temp_dir().join(format!(
                "imgdesc_nopanic_{}_{}",
                std::process::id(),
                name.replace('/', "_")
            ));
            std::fs::write(&tmp, obj).expect("write temp object");
            let out = std::process::Command::new("nm")
                .arg(&tmp)
                .output()
                .expect("run nm on object file");
            let _ = std::fs::remove_file(&tmp);
            assert!(out.status.success(), "nm failed on {name}");
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if let Some(sym) = line.split_whitespace().last() {
                    all_symbols.push(sym.to_string());
                }
            }
        }
    }

    assert!(
        !all_symbols.is_empty(),
        "extracted zero symbols from {}",
        path.display()
    );
    if let Some(req) = required_symbol {
        assert!(
            all_symbols.iter().any(|s| s.contains(req)),
            "expected symbol containing '{req}' in {} (guard against vacuous pass)",
            path.display()
        );
    }

    let bad: Vec<&String> = all_symbols
        .iter()
        .filter(|sym| {
            FORBIDDEN_SYMBOL_SUBSTRINGS
                .iter()
                .any(|needle| sym.contains(needle))
        })
        .collect();
    assert!(
        bad.is_empty(),
        "panic symbol references found in {}:\n{}",
        path.display(),
        bad.into_iter().cloned().collect::<Vec<_>>().join("\n")
    );
}

#[test]
fn test_imgdesc_core_has_zero_panic_symbols() {
    let opt_rlib = std::env::var("IMGDESC_OPT_RLIB").expect("IMGDESC_OPT_RLIB env var");
    let probe_rlib = std::env::var("IMGDESC_PROBE_RLIB").expect("IMGDESC_PROBE_RLIB env var");
    inspect_rlib(Path::new(&opt_rlib), Some("validate_imgd_structure"));
    inspect_rlib(Path::new(&probe_rlib), Some("imgdesc_no_panic_probe"));
}
