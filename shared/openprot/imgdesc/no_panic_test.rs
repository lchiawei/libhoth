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

//! Verifies that release-compiled object files of `openprot_imgdesc`, its
//! monomorphized streaming probe, and its transitive workspace dependencies
//! contain zero reachable references to Rust panic or unwind symbols.

use std::path::Path;

const FORBIDDEN_SYMBOL_SUBSTRINGS: &[&str] = &[
    "panicking",
    "panic_bounds_check",
    "panic_const",
    "panic_nounwind",
    "begin_panic",
    "rust_begin_unwind",
    "_Unwind_Resume",
    "len_mismatch_fail",
    "slice_index",
    "slice_end_index",
    "slice_start_index",
    "slice_error_fail",
    "unwrap_failed",
    "expect_failed",
];

// Builder-only `bitfield_struct` setters emitted in `openprot_tlv` that
// `openprot_imgdesc` never calls (verified below).
const ALLOWED_TLV_PANIC_SECTIONS: &[&str] = &["set_padding_bytes", "with_padding_bytes"];

// Sole panic symbol emitted by the unused `ALLOWED_TLV_PANIC_SECTIONS` setters, used to bound
// non-ELF (`nm`) symbol checks on hosts where per-section ELF64 relocation parsing is unavailable.
const ALLOWED_TLV_NON_ELF_PANIC_SYMBOLS: &[&str] = &["panic_fmt"];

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

fn cstr_at(table: &[u8], off: usize) -> String {
    if off >= table.len() {
        return String::new();
    }
    let tail = &table[off..];
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    String::from_utf8_lossy(&tail[..end]).into_owned()
}

struct Elf64Inspection {
    symbols: Vec<String>,
    /// `(target_section_name, referenced_symbol_name)` for every `.rela.*` relocation.
    section_relocs: Vec<(String, String)>,
}

/// Extracts symbol names and per-section relocations from an ELF64 little-endian object file.
fn inspect_elf64(obj: &[u8]) -> Option<Elf64Inspection> {
    if obj.len() < 64 || &obj[0..4] != b"\x7fELF" || obj[4] != 2 || obj[5] != 1 {
        return None;
    }
    let e_shoff = read_u64_le(obj, 40) as usize;
    let e_shentsize = read_u16_le(obj, 58) as usize;
    let e_shnum = read_u16_le(obj, 60) as usize;
    let e_shstrndx = read_u16_le(obj, 62) as usize;
    assert!(e_shentsize >= 64);

    let shstr_sh = e_shoff + e_shstrndx * e_shentsize;
    let shstr_off = read_u64_le(obj, shstr_sh + 24) as usize;
    let shstr_size = read_u64_le(obj, shstr_sh + 32) as usize;
    let shstrtab = &obj[shstr_off..shstr_off + shstr_size];

    let mut sec_names = Vec::with_capacity(e_shnum);
    for i in 0..e_shnum {
        let sh = e_shoff + i * e_shentsize;
        let sh_name = read_u32_le(obj, sh) as usize;
        sec_names.push(cstr_at(shstrtab, sh_name));
    }

    let mut sym_tables: Vec<(usize, Vec<String>)> = Vec::new();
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

        let mut table_syms = Vec::new();
        let mut sym_pos = sh_offset;
        while sym_pos + sh_entsize <= sh_offset + sh_size {
            let st_name = read_u32_le(obj, sym_pos) as usize;
            let name = if st_name > 0 {
                cstr_at(strtab, st_name)
            } else {
                String::new()
            };
            if !name.is_empty() {
                symbols.push(name.clone());
            }
            table_syms.push(name);
            sym_pos += sh_entsize;
        }
        sym_tables.push((i, table_syms));
    }

    let mut section_relocs = Vec::new();
    for i in 0..e_shnum {
        let sh = e_shoff + i * e_shentsize;
        let sh_type = read_u32_le(obj, sh + 4);
        // SHT_RELA == 4
        if sh_type != 4 {
            continue;
        }
        let sh_offset = read_u64_le(obj, sh + 24) as usize;
        let sh_size = read_u64_le(obj, sh + 32) as usize;
        let sh_link = read_u32_le(obj, sh + 40) as usize;
        let sh_info = read_u32_le(obj, sh + 44) as usize;
        let sh_entsize = read_u64_le(obj, sh + 56) as usize;
        assert!(sh_entsize >= 24);

        let target_sec = sec_names.get(sh_info).cloned().unwrap_or_default();
        let Some((_, syms)) = sym_tables.iter().find(|(idx, _)| *idx == sh_link) else {
            continue;
        };
        let mut rpos = sh_offset;
        while rpos + sh_entsize <= sh_offset + sh_size {
            let r_info = read_u64_le(obj, rpos + 8);
            let sym_idx = (r_info >> 32) as usize;
            if let Some(sym_name) = syms.get(sym_idx)
                && !sym_name.is_empty()
            {
                section_relocs.push((target_sec.clone(), sym_name.clone()));
            }
            rpos += sh_entsize;
        }
    }

    Some(Elf64Inspection {
        symbols,
        section_relocs,
    })
}

fn is_forbidden(sym: &str) -> bool {
    FORBIDDEN_SYMBOL_SUBSTRINGS
        .iter()
        .any(|needle| sym.contains(needle))
}

fn collect_rlib_symbols(path: &Path) -> (Vec<String>, Vec<(String, String)>, bool) {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let objects = extract_rlib_objects(&bytes);
    assert!(
        !objects.is_empty(),
        "no .o members found in {}",
        path.display()
    );

    let mut all_symbols = Vec::new();
    let mut all_relocs = Vec::new();
    let mut all_elf = true;
    for (name, obj) in &objects {
        if let Some(elf) = inspect_elf64(obj) {
            all_symbols.extend(elf.symbols);
            all_relocs.extend(elf.section_relocs);
        } else {
            all_elf = false;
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
    (all_symbols, all_relocs, all_elf)
}

fn inspect_rlib(path: &Path, required_symbols: &[&str]) -> Vec<String> {
    let (all_symbols, _, _) = collect_rlib_symbols(path);
    for req in required_symbols {
        assert!(
            all_symbols.iter().any(|s| s.contains(req)),
            "expected symbol containing '{req}' in {} (guard against vacuous pass)",
            path.display()
        );
    }

    let bad: Vec<&String> = all_symbols.iter().filter(|sym| is_forbidden(sym)).collect();
    assert!(
        bad.is_empty(),
        "panic symbol references found in {}:\n{}",
        path.display(),
        bad.into_iter().cloned().collect::<Vec<_>>().join("\n")
    );
    all_symbols
}

fn inspect_tlv_rlib(path: &Path, caller_symbols: &[&[String]]) {
    // Verify callers never reference the builder-only `TlvFlags` bitfield setters.
    for syms in caller_symbols {
        for forbidden_setter in ALLOWED_TLV_PANIC_SECTIONS {
            assert!(
                !syms.iter().any(|s| s.contains(forbidden_setter)),
                "openprot_imgdesc must not reference panicking openprot_tlv setter '{forbidden_setter}'"
            );
        }
    }

    let (all_symbols, relocs, is_elf) = collect_rlib_symbols(path);
    assert!(
        all_symbols.iter().any(|s| s.contains("openprot_tlv")),
        "expected openprot_tlv symbols in {}",
        path.display()
    );
    if is_elf {
        let mut allowed_panic_syms = Vec::new();
        let mut bad_relocs = Vec::new();
        for (sec, sym) in relocs {
            if !is_forbidden(&sym) {
                continue;
            }
            if ALLOWED_TLV_PANIC_SECTIONS
                .iter()
                .any(|allowed| sec.contains(allowed))
            {
                allowed_panic_syms.push(sym);
            } else {
                bad_relocs.push(format!("{sec} -> {sym}"));
            }
        }
        assert!(
            bad_relocs.is_empty(),
            "unexpected panic relocations in {}:\n{}",
            path.display(),
            bad_relocs.join("\n")
        );
        let unattributed: Vec<&String> = all_symbols
            .iter()
            .filter(|sym| is_forbidden(sym) && !allowed_panic_syms.iter().any(|seen| seen == *sym))
            .collect();
        assert!(
            unattributed.is_empty(),
            "unattributed panic symbols in {}:\n{}",
            path.display(),
            unattributed
                .into_iter()
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        );
    } else {
        // On non-ELF hosts (such as macOS Mach-O), ELF64 per-section relocations are unavailable,
        // so fail on any forbidden symbol outside the single `panic_fmt` helper emitted by the
        // unused `ALLOWED_TLV_PANIC_SECTIONS` bitfield setters (and require those setters to exist
        // if `panic_fmt` appears). Linux ELF64 CI enforces full per-section relocation attribution.
        let unexpected: Vec<&String> = all_symbols
            .iter()
            .filter(|sym| {
                is_forbidden(sym)
                    && !ALLOWED_TLV_NON_ELF_PANIC_SYMBOLS
                        .iter()
                        .any(|allowed| sym.contains(allowed))
            })
            .collect();
        assert!(
            unexpected.is_empty(),
            "unexpected panic symbols in non-ELF {}:\n{}",
            path.display(),
            unexpected
                .into_iter()
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        );
        if all_symbols.iter().any(|sym| is_forbidden(sym)) {
            assert!(
                all_symbols.iter().any(|sym| {
                    ALLOWED_TLV_PANIC_SECTIONS
                        .iter()
                        .any(|allowed| sym.contains(allowed))
                }),
                "panic symbol present in non-ELF {} without expected allowed setter sections",
                path.display()
            );
        }
    }
}

#[test]
fn test_imgdesc_core_has_zero_panic_symbols() {
    let opt_rlib = std::env::var("IMGDESC_OPT_RLIB").expect("IMGDESC_OPT_RLIB env var");
    let probe_rlib = std::env::var("IMGDESC_PROBE_RLIB").expect("IMGDESC_PROBE_RLIB env var");
    let sha256_rlib = std::env::var("SHA256_SW_OPT_RLIB").expect("SHA256_SW_OPT_RLIB env var");
    let fp_rlib = std::env::var("FINGERPRINTS_OPT_RLIB").expect("FINGERPRINTS_OPT_RLIB env var");
    let tlv_rlib = std::env::var("TLV_OPT_RLIB").expect("TLV_OPT_RLIB env var");
    let crypto_tlv_rlib =
        std::env::var("CRYPTO_TLV_OPT_RLIB").expect("CRYPTO_TLV_OPT_RLIB env var");
    let imgdesc_tlv_rlib =
        std::env::var("IMGDESC_TLV_OPT_RLIB").expect("IMGDESC_TLV_OPT_RLIB env var");
    let krr_tlv_rlib =
        std::env::var("KEY_ROTATION_TLV_OPT_RLIB").expect("KEY_ROTATION_TLV_OPT_RLIB env var");

    let opt_syms = inspect_rlib(
        Path::new(&opt_rlib),
        &["validate_imgd_structure", "validate_krot_structure"],
    );
    // Guard against constant-folding away `ProbeCrypto` calls inside `verify_sigc_with_crypto`
    // and `match_krot_spans`.
    let probe_syms = inspect_rlib(
        Path::new(&probe_rlib),
        &[
            "imgdesc_no_panic_probe",
            "ecdsa_p384_verify",
            "mldsa44_verify",
            "sha384",
        ],
    );
    inspect_rlib(Path::new(&sha256_rlib), &["sha256"]);
    inspect_rlib(Path::new(&fp_rlib), &["constant_time_eq_32"]);
    inspect_rlib(Path::new(&crypto_tlv_rlib), &["PublicKey"]);
    inspect_rlib(Path::new(&imgdesc_tlv_rlib), &["ImageDescriptor"]);
    inspect_rlib(Path::new(&krr_tlv_rlib), &["Descriptor"]);
    inspect_tlv_rlib(Path::new(&tlv_rlib), &[&opt_syms, &probe_syms]);
}
