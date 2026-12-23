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

//! Integration tests for the `tlvtool` command line interface.

use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

/// Returns a [`Command`] for the built `tlvtool` binary.
fn tlvtool() -> Command {
    let r = runfiles::Runfiles::create().expect("failed to locate runfiles");
    Command::new(
        runfiles::rlocation!(r, "_main/tools/tlvtool/tlvtool").expect("tlvtool is not in the runfiles"),
    )
}

/// Runs `tlvtool` with `args` and returns stdout, or panics and shows stderr.
fn run(args: &[&str]) -> String {
    let out = tlvtool()
        .args(args)
        .output()
        .expect("failed to run tlvtool");
    assert!(
        out.status.success(),
        "`tlvtool {}` exited with {}:\n{}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("tlvtool wrote non-UTF-8 to stdout")
}

const TEST_TEMPDIR: &str = "TEST_TMPDIR";

/// Runs `tlvtool` with `args`, requires it to fail, and returns stderr.
fn run_failing(args: &[&str]) -> String {
    let out = tlvtool()
        .args(args)
        .output()
        .expect("failed to run tlvtool");
    assert!(
        !out.status.success(),
        "`tlvtool {}` unexpectedly exited zero:\n{}",
        args.join(" "),
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Writes `words` to a scratch file as little-endian TLV and returns its path.
fn write_words(name: &str, words: &[u32]) -> PathBuf {
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for word in words {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    let path =
        PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set")).join(name);
    std::fs::write(&path, &bytes).expect("failed to write the record file");
    path
}

#[test]
fn test_inspect_reads_a_record_file() {
    let path = write_words(
        "inspect_input.bin",
        &[u32::from_le_bytes(*b"TEST"), 2, 0x1234_5678, 0x9abc_def0],
    );

    let report = run(&["inspect", path.to_str().unwrap()]);
    assert!(report.contains("Tag: 'TEST'"), "{report}");
    assert!(report.contains("TLV Structure Tree:"), "{report}");
}

#[test]
fn test_inspect_rejects_a_missing_file() {
    let stderr = run_failing(&["inspect", "/nonexistent/record.bin"]);
    assert!(stderr.contains("Failed to read"), "{stderr}");
}

const CONFIG_JSON: &str = r#"{
    "version": 1,
    "image_vendor": "VNDR",
    "image_family": "FAM",
    "fingerprints": [
        {
            "key_domain": "prod",
            "algorithm": "p256",
            "fingerprint": "0102030400000000000000000000000000000000000000000000000000000000"
        }
    ]
}"#;

/// Writes [`CONFIG_JSON`] to a scratch file and returns its path.
fn write_config(name: &str) -> PathBuf {
    let path =
        PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set")).join(name);
    std::fs::write(&path, CONFIG_JSON).expect("failed to write the build config");
    path
}

#[test]
fn test_build_writes_the_output_file() {
    let config = write_config("build_emit.json");
    let out = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set"))
        .join("build_emit.bin");

    let msg = run(&[
        "krr",
        "build",
        config.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
    ]);
    assert!(msg.contains("successfully written"), "{msg}");
    assert!(
        !std::fs::read(&out).unwrap().is_empty(),
        "wrote an empty record"
    );
}

#[test]
fn test_build_prints_the_record_without_an_output_path() {
    let config = write_config("build_dump.json");

    let report = run(&["krr", "build", config.to_str().unwrap()]);
    assert!(report.contains("Tag: 'KROT'"), "{report}");
    assert!(report.contains("TLV Structure Tree:"), "{report}");
}

#[test]
fn test_build_rejects_a_bad_config() {
    let config = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set"))
        .join("build_bad.json");
    std::fs::write(&config, "{ not json }").unwrap();

    let stderr = run_failing(&["krr", "build", config.to_str().unwrap()]);
    assert!(stderr.contains("Failed to parse JSON config"), "{stderr}");
}

/// Test P-256 public key (SPKI PEM).
const P256_SPKI_PEM: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEBYAk4OZX3K0yh4j6950NlUpCQlwZ
M97unt4Q7HG36ecljO7J3mFVWaraKzXTjM7oGqPNkKpVQg7CIcHZ6MRsaA==
-----END PUBLIC KEY-----
";

/// Test SLH-DSA-SHA2-128s public key (raw PEM).
const SLHDSA_RAW_PEM: &str = "-----BEGIN RAW:SPHINCS+_SHA2_128s_simple PUBLIC KEY-----
szRCBKbhiZP2Hu/mtVAvQTdyraaLL9+cqDB6gKhS88M=
-----END RAW:SPHINCS+_SHA2_128s_simple PUBLIC KEY-----
";

/// Writes the two real public keys to scratch and returns `(ec, pq)` paths.
fn write_public_keys(prefix: &str) -> (PathBuf, PathBuf) {
    let ec = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TEMPDIR is not set"))
        .join(format!("{prefix}.ec.pem"));
    let pq = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TEMPDIR is not set"))
        .join(format!("{prefix}.slhdsa.pem"));
    std::fs::write(&ec, P256_SPKI_PEM).unwrap();
    std::fs::write(&pq, SLHDSA_RAW_PEM).unwrap();
    (ec, pq)
}

#[test]
fn test_build_fingerprints_key_files_from_json() {
    let (ec, pq) = write_public_keys("build_keys");
    let config = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TEMPDIR is not set"))
        .join("build_keys.json");
    std::fs::write(
        &config,
        format!(
            r#"{{ "fingerprints": [
                {{ "algorithm": "p256",   "key_file": "{ec}" }},
                {{ "algorithm": "slhdsa", "key_file": "{pq}" }},
                {{ "algorithm": "hybrid_p256_slhdsa", "key_domain": "rotr",
                   "key_files": {{ "ec": "{ec}", "pq": "{pq}" }} }}
            ] }}"#,
            ec = ec.display(),
            pq = pq.display()
        ),
    )
    .unwrap();

    let report = run(&["krr", "build", config.to_str().unwrap()]);
    assert!(report.contains("Tag: 'KROT'"), "{report}");
}

#[test]
fn test_build_rejects_key_file_arity_mismatch() {
    let (ec, pq) = write_public_keys("build_arity");
    let config = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TEMPDIR is not set"))
        .join("build_arity.json");
    std::fs::write(
        &config,
        format!(
            r#"{{ "fingerprints": [ {{ "algorithm": "p256",
                "key_files": {{ "ec": "{}", "pq": "{}" }} }} ] }}"#,
            ec.display(),
            pq.display()
        ),
    )
    .unwrap();

    let stderr = run_failing(&["krr", "build", config.to_str().unwrap()]);
    assert!(stderr.contains("takes a single key"), "{stderr}");
}

/// Writes a one-fingerprint config with `entry` and returns its path.
fn write_key_config(name: &str, entry: &str) -> PathBuf {
    let path =
        PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TEMPDIR is not set")).join(name);
    std::fs::write(&path, format!(r#"{{ "fingerprints": [ {entry} ] }}"#)).unwrap();
    path
}

#[test]
fn test_build_requires_allow_test_keys_for_a_test_domain() {
    let (ec, _) = write_public_keys("build_testkey");
    let entry = format!(
        r#"{{ "algorithm": "p256", "key_domain": "test", "key_file": "{}" }}"#,
        ec.display()
    );
    let config = write_key_config("build_testkey.json", &entry);

    let stderr = run_failing(&["krr", "build", config.to_str().unwrap()]);
    assert!(stderr.contains("--allow-test-keys"), "{stderr}");

    let report = run(&[
        "krr",
        "build",
        config.to_str().unwrap(),
        "--allow-test-keys",
    ]);
    assert!(report.contains("Tag: 'KROT'"), "{report}");
}

/// The fingerprint of [`P256_SPKI_PEM`], as the firmware computes it:
/// `SHA2-256(x || y)` over the little-endian coordinates `crypto.proto` stores.
///
/// Pinned from an independent SHA2-256 rather than from `tlvtool`'s own output,
/// so that a tool which fingerprinted the key differently from the device would
/// fail this test:
///
/// ```text
/// python3 -c "import base64,hashlib,sys; der=base64.b64decode(...);
///     pt=der[-65:]; print(hashlib.sha256(pt[1:33][::-1] + pt[33:][::-1]).hexdigest())"
/// ```
const P256_SPKI_PEM_FP: &str = "605c317e50b00ec81716fd23f56651302a1d890676b7e0161026d5543ccbb24e";

#[test]
fn test_build_checks_an_expected_fingerprint() {
    let (ec, _) = write_public_keys("build_pinned");
    let config = |name: &str, expected: &str| {
        write_key_config(
            name,
            &format!(
                r#"{{ "algorithm": "p256", "key_file": "{}", "expected_fingerprint": "{expected}" }}"#,
                ec.display()
            ),
        )
    };

    let good = config("build_pinned_good.json", P256_SPKI_PEM_FP);
    let report = run(&["krr", "build", good.to_str().unwrap()]);
    assert!(report.contains("Tag: 'KROT'"), "{report}");

    let bad = config("build_pinned_bad.json", &"11".repeat(32));
    let stderr = run_failing(&["krr", "build", bad.to_str().unwrap()]);
    assert!(stderr.contains("Fingerprint mismatch"), "{stderr}");
    // The error names the fingerprint the key really has, so the operator can
    // fix the config without reaching for a second tool.
    assert!(stderr.contains(P256_SPKI_PEM_FP), "{stderr}");
}

/// Filler hybrid signing inputs, written to scratch as `krr sign` expects them.
///
/// Returns the four paths in the order the command line takes them: EC public
/// key, ML-DSA public key, EC signature, ML-DSA signature.
fn write_key_material(prefix: &str) -> [PathBuf; 4] {
    // Valid on-curve P-256 public key: NIST P-256 generator point G (big-endian).
    let ec_public_key = vec![
        0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
        0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98,
        0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c,
        0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68,
        0x37, 0xbf, 0x51, 0xf5,
    ];

    [
        ("ec.pub", ec_public_key),
        ("mldsa.pub", vec![3u8; 1312]),
        ("ec.sig", vec![1u8; 64]),
        ("mldsa.sig", vec![2u8; 2420]),
    ]
    .map(|(name, bytes)| {
        let path = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set"))
            .join(format!("{}_{}", prefix, name));
        std::fs::write(&path, bytes).expect("failed to write key material");
        path
    })
}

/// Builds an unsigned record with `krr build` and returns its path.
fn build_unsigned(prefix: &str) -> PathBuf {
    let config = write_config(&format!("{}_config.json", prefix));
    let record = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set"))
        .join(format!("{}.unsigned", prefix));
    run(&[
        "krr",
        "build",
        config.to_str().unwrap(),
        "-o",
        record.to_str().unwrap(),
    ]);
    record
}

/// Returns `krr sign` arguments for `record`, writing to `out` if given.
fn sign_args(record: &Path, keys: &[PathBuf; 4], out: Option<&Path>) -> Vec<String> {
    let mut args = vec![
        "krr".to_string(),
        "sign".to_string(),
        record.display().to_string(),
        "--ec-public-key".to_string(),
        keys[0].display().to_string(),
        "--mldsa-public-key".to_string(),
        keys[1].display().to_string(),
        "--ec-signature".to_string(),
        keys[2].display().to_string(),
        "--mldsa-signature".to_string(),
        keys[3].display().to_string(),
    ];
    if let Some(out) = out {
        args.push("-o".to_string());
        args.push(out.display().to_string());
    }
    args
}

#[test]
fn test_sign_writes_the_output_file() {
    let record = build_unsigned("sign_emit");
    let keys = write_key_material("sign_emit");
    let signed = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set"))
        .join("sign_emit.signed");

    let args = sign_args(&record, &keys, Some(&signed));
    let msg = run(&args.iter().map(String::as_str).collect::<Vec<_>>());

    assert!(msg.contains("successfully written"), "{msg}");
    assert!(msg.contains("Total Signed Size"), "{msg}");
    assert!(!std::fs::read(&signed).unwrap().is_empty());

    // The signed record must still inspect as a KRSD wrapping the original.
    let report = run(&["inspect", signed.to_str().unwrap()]);
    for tag in ["KRSD", "KROT", "SIGC"] {
        assert!(report.contains(&format!("Tag: '{tag}'")), "{report}");
    }
}

#[test]
fn test_sign_prints_the_record_without_an_output_path() {
    let record = build_unsigned("sign_dump");
    let keys = write_key_material("sign_dump");

    let args = sign_args(&record, &keys, None);
    let report = run(&args.iter().map(String::as_str).collect::<Vec<_>>());

    assert!(report.contains("Tag: 'KRSD'"), "{report}");
    assert!(report.contains("Target RoT OTP FP"), "{report}");
}

/// Runs `krr sign` for `record` and returns stderr, requiring it to fail.
fn sign_failing(record: &Path, keys: &[PathBuf; 4], extra: &[&str]) -> String {
    let mut args = sign_args(record, keys, None);
    args.extend(extra.iter().map(|s| s.to_string()));
    run_failing(&args.iter().map(String::as_str).collect::<Vec<_>>())
}

#[test]
fn test_sign_rejects_a_bad_key_file() {
    let record = build_unsigned("sign_bad");
    let mut keys = write_key_material("sign_bad");
    keys[0] = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set"))
        .join("sign_bad_short.pub");
    std::fs::write(&keys[0], [0u8; 8]).unwrap();

    let stderr = sign_failing(&record, &keys, &[]);
    assert!(
        stderr.contains("Failed to attach hybrid signature"),
        "{stderr}"
    );
}

#[test]
fn test_sign_rejects_an_unexpected_signing_authority() {
    let record = build_unsigned("sign_otp");
    let keys = write_key_material("sign_otp");

    let stderr = sign_failing(
        &record,
        &keys,
        &["--expected-otp-fingerprint", &"11".repeat(32)],
    );
    assert!(stderr.contains("OTP fingerprint mismatch"), "{stderr}");
}

const IMGDESC_LAYOUT_JSON: &str = r#"{
    "identifier": "ImageDescriptor",
    "descriptor_offset": "0x00010000",
    "flash_size": "0x00030000",
    "version": {
        "security_version": 5,
        "image_vendor": "GOOGLE",
        "image_family": "TESTFAM",
        "image_domain": "PROD",
        "image_timestamp": 1760000000,
        "image_version": "testimg-1.2.3"
    },
    "regions": [
        {
            "name": "RO_BOOT",
            "offset": "0x00000000",
            "size": "0x00010000",
            "measurement_group": 1,
            "version": 1,
            "flags": { "measure": true, "write_protect": true }
        },
        {
            "name": "IMGDESC",
            "offset": "0x00010000",
            "size": "0x00010000",
            "measurement_group": 0,
            "version": 1,
            "flags": { "write_protect": true }
        },
        {
            "name": "APP_TXT",
            "offset": "0x00020000",
            "size": "0x00010000",
            "measurement_group": 2,
            "version": 1,
            "flags": { "measure": true, "measure_deferred": true, "write_protect": true }
        }
    ]
}"#;

#[test]
fn test_imgdesc_prepare_sign_attach_verify_and_inspect_roundtrip() {
    let tmp = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set"));
    let layout_path = tmp.join("imgdesc_layout.json");
    let base_img_path = tmp.join("base_flash.bin");
    let prep_img_path = tmp.join("prep_flash.bin");
    let unsigned_path = tmp.join("imgd.unsigned");
    let digest_path = tmp.join("imgd.sha256");
    let ec_priv_path = tmp.join("ec_priv.bin");
    let mldsa_seed_path = tmp.join("mldsa_seed.bin");
    let sigc_path = tmp.join("detached.sigc");
    let signed_path = tmp.join("imgc.signed");
    let stamped_img_path = tmp.join("stamped_flash.bin");
    let exported_json_path = tmp.join("exported_layout.json");
    let rebuilt_signed_path = tmp.join("rebuilt_imgc.signed");

    std::fs::write(&layout_path, IMGDESC_LAYOUT_JSON).unwrap();
    let mut flash = vec![0xFFu8; 0x3_0000];
    flash[0x0000..0x1_0000].fill(0x41);
    flash[0x2_0000..0x3_0000].fill(0x42);
    std::fs::write(&base_img_path, &flash).unwrap();

    let mut ec_priv = [0u8; 32];
    ec_priv[31] = 7;
    std::fs::write(&ec_priv_path, ec_priv).unwrap();
    std::fs::write(&mldsa_seed_path, [0x55u8; 32]).unwrap();

    // 1. Prepare unsigned IMGD, composed image, and 32-byte SHA-256(IMGD) digest
    let prep_msg = run(&[
        "imgdesc",
        "prepare",
        layout_path.to_str().unwrap(),
        "--image",
        base_img_path.to_str().unwrap(),
        "--out-image",
        prep_img_path.to_str().unwrap(),
        "--out-digest",
        digest_path.to_str().unwrap(),
        "-o",
        unsigned_path.to_str().unwrap(),
    ]);
    assert!(
        prep_msg.contains("Unsigned ImageDescriptor (IMGD) written"),
        "{prep_msg}"
    );
    assert_eq!(std::fs::read(&digest_path).unwrap().len(), 32);

    // 2. Sign to produce a detached SIGC
    let sign_msg = run(&[
        "imgdesc",
        "sign",
        unsigned_path.to_str().unwrap(),
        "--ec-private-key",
        ec_priv_path.to_str().unwrap(),
        "--mldsa-private-key",
        mldsa_seed_path.to_str().unwrap(),
        "--out-sigc",
        sigc_path.to_str().unwrap(),
    ]);
    assert!(
        sign_msg.contains("Detached SignatureContainer (SIGC) written"),
        "{sign_msg}"
    );

    // 3. Attach the detached SIGC and stamp into the prepared flash image
    let attach_msg = run(&[
        "imgdesc",
        "attach",
        unsigned_path.to_str().unwrap(),
        "--sigc",
        sigc_path.to_str().unwrap(),
        "--image",
        prep_img_path.to_str().unwrap(),
        "--out-image",
        stamped_img_path.to_str().unwrap(),
        "-o",
        signed_path.to_str().unwrap(),
    ]);
    assert!(
        attach_msg.contains("Signed ImageDescriptorContainer (IMGC) written"),
        "{attach_msg}"
    );

    // 4. Verify the stamped flash image directly (auto-scans for IMGC and hashes all regions)
    let verify_msg = run(&["imgdesc", "verify", stamped_img_path.to_str().unwrap()]);
    assert!(
        verify_msg.contains("ImageDescriptor verification PASSED"),
        "{verify_msg}"
    );
    assert!(
        verify_msg.contains("2 group(s) hashed and verified (All)"),
        "{verify_msg}"
    );

    // 5. Verify with --boot-only
    let boot_verify_msg = run(&[
        "imgdesc",
        "verify",
        stamped_img_path.to_str().unwrap(),
        "--boot-only",
    ]);
    assert!(
        boot_verify_msg.contains("BootImmediateOnly"),
        "{boot_verify_msg}"
    );

    // 6. Inspect the stamped flash image with --scan-flash and --format json, then rebuild key-free
    let exported_json = run(&[
        "inspect",
        stamped_img_path.to_str().unwrap(),
        "--scan-flash",
        "--format",
        "json",
    ]);
    std::fs::write(&exported_json_path, &exported_json).unwrap();

    run(&[
        "imgdesc",
        "build",
        exported_json_path.to_str().unwrap(),
        "-o",
        rebuilt_signed_path.to_str().unwrap(),
    ]);
    assert_eq!(
        std::fs::read(&rebuilt_signed_path).unwrap(),
        std::fs::read(&signed_path).unwrap()
    );
}

#[test]
fn test_imgdesc_verify_rejects_corrupted_flash() {
    let tmp = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set"));
    let layout_path = tmp.join("corrupt_layout.json");
    let base_img_path = tmp.join("corrupt_base.bin");
    let stamped_img_path = tmp.join("corrupt_stamped.bin");
    let ec_priv_path = tmp.join("corrupt_ec_priv.bin");

    std::fs::write(&layout_path, IMGDESC_LAYOUT_JSON).unwrap();
    let mut flash = vec![0xFFu8; 0x3_0000];
    flash[0x0000..0x1_0000].fill(0x41);
    flash[0x2_0000..0x3_0000].fill(0x42);
    std::fs::write(&base_img_path, &flash).unwrap();

    let mut ec_priv = [0u8; 32];
    ec_priv[31] = 9;
    std::fs::write(&ec_priv_path, ec_priv).unwrap();

    run(&[
        "imgdesc",
        "build",
        layout_path.to_str().unwrap(),
        "--image",
        base_img_path.to_str().unwrap(),
        "--out-image",
        stamped_img_path.to_str().unwrap(),
        "--ec-private-key",
        ec_priv_path.to_str().unwrap(),
    ]);

    // Corrupt a byte in APP_TXT (group 2, non-immediate):
    let mut img = std::fs::read(&stamped_img_path).unwrap();
    img[0x2_0000] ^= 0xFF;
    std::fs::write(&stamped_img_path, &img).unwrap();

    // --boot-only should STILL pass because group 1 (IMMED) is intact!
    let boot_msg = run(&[
        "imgdesc",
        "verify",
        stamped_img_path.to_str().unwrap(),
        "--boot-only",
    ]);
    assert!(
        boot_msg.contains("ImageDescriptor verification PASSED"),
        "{boot_msg}"
    );

    // Full verify must fail with RegionHashMismatch:
    let stderr = run_failing(&["imgdesc", "verify", stamped_img_path.to_str().unwrap()]);
    assert!(stderr.contains("RegionHashMismatch"), "{stderr}");
}

#[test]
fn test_imgdesc_cli_adjustable_alignment_non_ascii_and_large_imgd() {
    let tmp = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set"));
    let layout_path = tmp.join("relaxed_layout.json");
    let unsigned_path = tmp.join("relaxed.unsigned");
    let signed_path = tmp.join("relaxed.signed");
    let ec_priv_path = tmp.join("relaxed_ec_priv.bin");

    let mldsa_hex = "55".repeat(1312);
    let relaxed_json = format!(
        r#"{{
            "identifier": "ImageDescriptor",
            "descriptor_offset": "0x00002000",
            "flash_size": "0x00006000",
            "version": {{
                "security_version": 1,
                "image_vendor": "hex:80ff010203040506",
                "image_family": "日本",
                "image_domain": "PROD",
                "image_timestamp": 1760000000
            }},
            "regions": [
                {{
                    "name": "IMGDESC",
                    "offset": "0x00002000",
                    "size": "0x00004000",
                    "measurement_group": 0,
                    "version": 1,
                    "flags": {{ "write_protect": true }}
                }}
            ],
            "public_keys": [
                {{ "key_domain": "prod", "algorithm": "ML44", "mldsa": "{mldsa_hex}" }},
                {{ "key_domain": "prod", "algorithm": "ML44", "mldsa": "{mldsa_hex}" }}
            ]
        }}"#
    );
    std::fs::write(&layout_path, relaxed_json).unwrap();

    let mut ec_priv = [0u8; 32];
    ec_priv[31] = 13;
    std::fs::write(&ec_priv_path, ec_priv).unwrap();

    // Default prepare must reject non-64K alignment and non-ASCII names:
    let _ = run_failing(&[
        "imgdesc",
        "prepare",
        layout_path.to_str().unwrap(),
        "-o",
        unsigned_path.to_str().unwrap(),
    ]);

    // Prepare with relaxed alignment and non-ASCII names succeeds even though IMGD > 2 KiB:
    run(&[
        "imgdesc",
        "prepare",
        layout_path.to_str().unwrap(),
        "--descriptor-alignment",
        "0x1000",
        "--write-protect-alignment",
        "0x1000",
        "--allow-non-ascii-names",
        "-o",
        unsigned_path.to_str().unwrap(),
    ]);
    assert!(std::fs::read(&unsigned_path).unwrap().len() > 2048);

    // Passing --max-imgd-size 2048 must reject the > 2 KiB IMGD:
    let _ = run_failing(&[
        "imgdesc",
        "prepare",
        layout_path.to_str().unwrap(),
        "--descriptor-alignment",
        "0x1000",
        "--write-protect-alignment",
        "0x1000",
        "--allow-non-ascii-names",
        "--max-imgd-size",
        "2048",
    ]);

    // Sign requires matching alignment/ASCII flags when policy is non-default:
    let _ = run_failing(&[
        "imgdesc",
        "sign",
        unsigned_path.to_str().unwrap(),
        "--ec-private-key",
        ec_priv_path.to_str().unwrap(),
        "-o",
        signed_path.to_str().unwrap(),
    ]);

    // Sign with matching alignment/ASCII flags and verify with matching flags:
    run(&[
        "imgdesc",
        "sign",
        unsigned_path.to_str().unwrap(),
        "--ec-private-key",
        ec_priv_path.to_str().unwrap(),
        "--descriptor-alignment",
        "0x1000",
        "--write-protect-alignment",
        "0x1000",
        "--allow-non-ascii-names",
        "-o",
        signed_path.to_str().unwrap(),
    ]);

    // Default verify rejects relaxed alignment / non-ASCII names:
    let _ = run_failing(&["imgdesc", "verify", signed_path.to_str().unwrap()]);

    // Verify with matching flags passes:
    let ver_msg = run(&[
        "imgdesc",
        "verify",
        signed_path.to_str().unwrap(),
        "--descriptor-alignment",
        "0x1000",
        "--write-protect-alignment",
        "0x1000",
        "--allow-non-ascii-names",
    ]);
    assert!(
        ver_msg.contains("ImageDescriptor verification PASSED"),
        "{ver_msg}"
    );

    // Non-power-of-two or < 4 byte alignments are rejected across prepare, build, verify, and JSON:
    for (flag, bad_val) in [
        ("--descriptor-alignment", "12"),
        ("--region-alignment", "0x3000"),
        ("--write-protect-alignment", "0"),
        ("--write-protect-alignment", "2"),
    ] {
        for subcmd in ["prepare", "build"] {
            let _ = run_failing(&[
                "imgdesc",
                subcmd,
                layout_path.to_str().unwrap(),
                flag,
                bad_val,
            ]);
        }
        let _ = run_failing(&[
            "imgdesc",
            "verify",
            signed_path.to_str().unwrap(),
            flag,
            bad_val,
        ]);
    }

    let bad_json_path = layout_path.parent().unwrap().join("bad_align.json");
    std::fs::write(
        &bad_json_path,
        r#"{
            "identifier": "ImageDescriptor",
            "descriptor_offset": "0x00003000",
            "descriptor_alignment": "0x00003000",
            "region_alignment": "0x00003000",
            "write_protect_alignment": "0x00003000",
            "version": { "image_vendor": "GOOGLE", "image_family": "TESTFAM", "image_domain": "PROD" },
            "regions": [
                { "name": "IMGDESC", "offset": "0x00003000", "size": "0x00003000", "flags": {} }
            ]
        }"#,
    )
    .unwrap();
    let _ = run_failing(&["imgdesc", "prepare", bad_json_path.to_str().unwrap()]);
}

#[test]
fn test_inspect_rejects_offset_and_scan_flash_together() {
    let path = write_words(
        "inspect_both.bin",
        &[u32::from_le_bytes(*b"TEST"), 2, 0x1234_5678, 0x9abc_def0],
    );
    let stderr = run_failing(&[
        "inspect",
        path.to_str().unwrap(),
        "--offset",
        "0",
        "--scan-flash",
    ]);
    assert!(
        stderr.contains("--offset and --scan-flash cannot be used together"),
        "{stderr}"
    );
}

#[test]
fn test_imgdesc_cli_refuses_implicit_in_place_overwrite() {
    let tmp = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set"));
    let layout_path = tmp.join("inplace_layout.json");
    let base_img_path = tmp.join("inplace_base.bin");
    let prep_img_path = tmp.join("inplace_prep.bin");
    let unsigned_path = tmp.join("inplace.unsigned");
    let ec_priv_path = tmp.join("inplace_ec.priv");
    let sigc_path = tmp.join("inplace.sigc");

    std::fs::write(&layout_path, IMGDESC_LAYOUT_JSON).unwrap();
    let mut flash = vec![0xFFu8; 0x3_0000];
    flash[0x0000..0x1_0000].fill(0x41);
    flash[0x2_0000..0x3_0000].fill(0x42);
    std::fs::write(&base_img_path, &flash).unwrap();
    let mut ec_priv = [0u8; 32];
    ec_priv[31] = 19;
    std::fs::write(&ec_priv_path, ec_priv).unwrap();

    run(&[
        "imgdesc",
        "prepare",
        layout_path.to_str().unwrap(),
        "--image",
        base_img_path.to_str().unwrap(),
        "--out-image",
        prep_img_path.to_str().unwrap(),
        "-o",
        unsigned_path.to_str().unwrap(),
    ]);
    let orig_prep = std::fs::read(&prep_img_path).unwrap();

    // `sign --image` without `--out-image` or `--in-place` fails and leaves image untouched.
    let sign_err = run_failing(&[
        "imgdesc",
        "sign",
        unsigned_path.to_str().unwrap(),
        "--ec-private-key",
        ec_priv_path.to_str().unwrap(),
        "--image",
        prep_img_path.to_str().unwrap(),
    ]);
    assert!(sign_err.contains("--in-place"), "{sign_err}");
    assert_eq!(std::fs::read(&prep_img_path).unwrap(), orig_prep);

    run(&[
        "imgdesc",
        "sign",
        unsigned_path.to_str().unwrap(),
        "--ec-private-key",
        ec_priv_path.to_str().unwrap(),
        "--out-sigc",
        sigc_path.to_str().unwrap(),
    ]);

    // `attach --image` without `--out-image` or `--in-place` fails and leaves image untouched.
    let attach_err = run_failing(&[
        "imgdesc",
        "attach",
        unsigned_path.to_str().unwrap(),
        "--sigc",
        sigc_path.to_str().unwrap(),
        "--image",
        prep_img_path.to_str().unwrap(),
    ]);
    assert!(attach_err.contains("--in-place"), "{attach_err}");
    assert_eq!(std::fs::read(&prep_img_path).unwrap(), orig_prep);

    // Passing `--in-place` explicitly updates the image and passes verify.
    run(&[
        "imgdesc",
        "attach",
        unsigned_path.to_str().unwrap(),
        "--sigc",
        sigc_path.to_str().unwrap(),
        "--image",
        prep_img_path.to_str().unwrap(),
        "--in-place",
    ]);
    let verify_msg = run(&["imgdesc", "verify", prep_img_path.to_str().unwrap()]);
    assert!(verify_msg.contains("PASSED"), "{verify_msg}");
}
