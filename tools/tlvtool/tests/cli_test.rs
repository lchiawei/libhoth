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
        runfiles::rlocation!(r, "_main/tools/tlvtool/tlvtool")
            .expect("tlvtool is not in the runfiles"),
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

/// Generated test public keys, shared with the `tlvtool` unit tests.
const P256_SPKI_PEM: &str = include_str!("../testdata/keys/p256.pem");
const SLHDSA_RAW_PEM: &str = include_str!("../testdata/keys/slhdsa128s.raw.pem");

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
const P256_SPKI_PEM_FP: &str = "346a799be214c6e02ab65d86f2249b8ab249f1e68d8b4f789cda01fe797d9cb8";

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

const P384_SPKI_PEM: &str = include_str!("../testdata/keys/p384.pem");
const MLDSA44_SPKI_PEM: &str = include_str!("../testdata/keys/mldsa44.pem");

/// Writes the P-384, ML-DSA-44 and SLH-DSA public keys to scratch and returns
/// their paths in that order.
fn write_p384_public_keys(prefix: &str) -> [PathBuf; 3] {
    [
        ("p384.pem", P384_SPKI_PEM),
        ("mldsa44.pem", MLDSA44_SPKI_PEM),
        ("slhdsa.pem", SLHDSA_RAW_PEM),
    ]
    .map(|(name, pem)| {
        let path = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TEMPDIR is not set"))
            .join(format!("{prefix}.{name}"));
        std::fs::write(&path, pem).unwrap();
        path
    })
}

#[test]
fn test_build_fingerprints_key_files_from_json_p384() {
    let [ec, mldsa, slhdsa] = write_p384_public_keys("build_keys_p384");
    let config = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TEMPDIR is not set"))
        .join("build_keys_p384.json");
    std::fs::write(
        &config,
        format!(
            r#"{{ "fingerprints": [
                {{ "algorithm": "p384", "key_file": "{ec}" }},
                {{ "algorithm": "hybrid_p384_slhdsa",
                   "key_files": {{ "ec": "{ec}", "pq": "{slhdsa}" }} }},
                {{ "algorithm": "hybrid_p384_mldsa", "key_domain": "rotr",
                   "key_files": {{ "ec": "{ec}", "pq": "{mldsa}" }} }}
            ] }}"#,
            ec = ec.display(),
            slhdsa = slhdsa.display(),
            mldsa = mldsa.display()
        ),
    )
    .unwrap();

    let out = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TEMPDIR is not set"))
        .join("build_keys_p384.bin");
    let msg = run(&[
        "krr",
        "build",
        config.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
    ]);
    assert!(msg.contains("successfully written"), "{msg}");

    let bytes = std::fs::read(&out).unwrap();
    for tag in [b"KROT", b"P384", b"H+S3", b"M4P3"] {
        assert!(
            bytes.chunks_exact(4).any(|w| w == tag),
            "missing {:?} tag in built record",
            std::str::from_utf8(tag).unwrap()
        );
    }
}

/// The fingerprint of [`P384_SPKI_PEM`]: `SHA2-256(x || y)` over the
/// little-endian coordinates, computed independently of `tlvtool`:
///
/// ```text
/// python3 -c "import base64,hashlib,sys; der=base64.b64decode(...);
///     pt=der[-97:]; print(hashlib.sha256(pt[1:49][::-1] + pt[49:][::-1]).hexdigest())"
/// ```
const P384_SPKI_PEM_FP: &str = "3edcc20f3fd178a47c33309250a8fb8c6385c2d1da004c521f6b768489860178";

#[test]
fn test_build_checks_an_expected_fingerprint_p384() {
    let [ec, _, _] = write_p384_public_keys("build_pinned_p384");
    let config = |name: &str, expected: &str| {
        write_key_config(
            name,
            &format!(
                r#"{{ "algorithm": "p384", "key_file": "{}", "expected_fingerprint": "{expected}" }}"#,
                ec.display()
            ),
        )
    };

    let good = config("build_pinned_p384_good.json", P384_SPKI_PEM_FP);
    let report = run(&["krr", "build", good.to_str().unwrap()]);
    assert!(report.contains("Tag: 'KROT'"), "{report}");

    let bad = config("build_pinned_p384_bad.json", &"11".repeat(32));
    let stderr = run_failing(&["krr", "build", bad.to_str().unwrap()]);
    assert!(stderr.contains("Fingerprint mismatch"), "{stderr}");
    assert!(stderr.contains(P384_SPKI_PEM_FP), "{stderr}");
}

/// Filler hybrid signing inputs, written to scratch as `krr sign` expects them.
///
/// Returns the four paths in the order the command line takes them: EC public
/// key, ML-DSA public key, EC signature, ML-DSA signature.
fn write_key_material(prefix: &str) -> [PathBuf; 4] {
    let mut ec_public_key = vec![1u8; 32];
    ec_public_key.extend_from_slice(&[2u8; 32]);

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
    ],
    "target_watchdog": {
        "initial_delay_seconds": 10,
        "watchdog_timeout_seconds": 30,
        "hold_in_reset_microseconds": 5000,
        "disarm_after_seconds": 120
    }
}"#;

#[test]
fn test_imgdesc_m4p3_twch_prepare_sign_attach_verify_and_inspect_roundtrip() {
    let tmp = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set"));
    let layout_path = tmp.join("imgdesc_layout.json");
    let base_img_path = tmp.join("base_flash.bin");
    let prep_img_path = tmp.join("prep_flash.bin");
    let unsigned_path = tmp.join("imgd.unsigned");
    let digest_path = tmp.join("imgd.sha256");
    let sha384_path = tmp.join("imgd.sha384");
    let ec_priv_path = tmp.join("ec_p384_priv.bin");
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

    let mut ec_priv = [0u8; 48];
    ec_priv[47] = 7;
    std::fs::write(&ec_priv_path, ec_priv).unwrap();
    std::fs::write(&mldsa_seed_path, [0x55u8; 32]).unwrap();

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
        "--out-sha384-digest",
        sha384_path.to_str().unwrap(),
        "-o",
        unsigned_path.to_str().unwrap(),
    ]);
    assert!(
        prep_msg.contains("Unsigned ImageDescriptor (IMGD) written"),
        "{prep_msg}"
    );
    assert_eq!(std::fs::read(&digest_path).unwrap().len(), 32);
    assert_eq!(std::fs::read(&sha384_path).unwrap().len(), 48);

    let sign_msg = run(&[
        "imgdesc",
        "sign",
        unsigned_path.to_str().unwrap(),
        "--alg",
        "m4p3",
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

    let verify_msg = run(&["imgdesc", "verify", stamped_img_path.to_str().unwrap()]);
    assert!(
        verify_msg.contains("ImageDescriptor verification PASSED"),
        "{verify_msg}"
    );
    assert!(
        verify_msg.contains("2 group(s) hashed and verified (All)"),
        "{verify_msg}"
    );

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

    let exported_json = run(&[
        "inspect",
        stamped_img_path.to_str().unwrap(),
        "--scan-flash",
        "--format",
        "json",
    ]);
    assert!(exported_json.contains("\"target_watchdog\""));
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
fn test_imgdesc_ml44_verify_rejects_corrupted_flash_and_standalone_ec() {
    let tmp = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set"));
    let layout_path = tmp.join("corrupt_layout.json");
    let base_img_path = tmp.join("corrupt_base.bin");
    let stamped_img_path = tmp.join("corrupt_stamped.bin");
    let ec_priv_path = tmp.join("corrupt_ec_p384_priv.bin");
    let mldsa_seed_path = tmp.join("corrupt_mldsa_seed.bin");

    std::fs::write(&layout_path, IMGDESC_LAYOUT_JSON).unwrap();
    let mut flash = vec![0xFFu8; 0x3_0000];
    flash[0x0000..0x1_0000].fill(0x41);
    flash[0x2_0000..0x3_0000].fill(0x42);
    std::fs::write(&base_img_path, &flash).unwrap();

    let mut ec_priv = [0u8; 48];
    ec_priv[47] = 9;
    std::fs::write(&ec_priv_path, ec_priv).unwrap();
    std::fs::write(&mldsa_seed_path, [0x66u8; 32]).unwrap();

    // Standalone EC P-384 build must fail:
    let ec_only_err = run_failing(&[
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
    assert!(
        ec_only_err.contains("Standalone EC P-384 signing is not supported"),
        "{ec_only_err}"
    );

    // Pure ML44 build succeeds:
    run(&[
        "imgdesc",
        "build",
        layout_path.to_str().unwrap(),
        "--alg",
        "ml44",
        "--image",
        base_img_path.to_str().unwrap(),
        "--out-image",
        stamped_img_path.to_str().unwrap(),
        "--mldsa-private-key",
        mldsa_seed_path.to_str().unwrap(),
    ]);

    // Corrupt a byte in APP_TXT (group 2, deferred):
    let mut img = std::fs::read(&stamped_img_path).unwrap();
    img[0x2_0000] ^= 0xFF;
    std::fs::write(&stamped_img_path, &img).unwrap();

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

    let stderr = run_failing(&["imgdesc", "verify", stamped_img_path.to_str().unwrap()]);
    assert!(stderr.contains("RegionHashMismatch"), "{stderr}");
}

#[test]
fn test_imgdesc_cli_adjustable_alignment_non_ascii_and_large_imgd() {
    let tmp = PathBuf::from(std::env::var(TEST_TEMPDIR).expect("TEST_TMPDIR is not set"));
    let layout_path = tmp.join("relaxed_layout.json");
    let unsigned_path = tmp.join("relaxed.unsigned");
    let signed_path = tmp.join("relaxed.signed");
    let mldsa_seed_path = tmp.join("relaxed_mldsa_seed.bin");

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
    std::fs::write(&mldsa_seed_path, [0x77u8; 32]).unwrap();

    let _ = run_failing(&[
        "imgdesc",
        "prepare",
        layout_path.to_str().unwrap(),
        "-o",
        unsigned_path.to_str().unwrap(),
    ]);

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

    run(&[
        "imgdesc",
        "sign",
        unsigned_path.to_str().unwrap(),
        "--mldsa-private-key",
        mldsa_seed_path.to_str().unwrap(),
        "--descriptor-alignment",
        "0x1000",
        "--write-protect-alignment",
        "0x1000",
        "--allow-non-ascii-names",
        "-o",
        signed_path.to_str().unwrap(),
    ]);

    let _ = run_failing(&["imgdesc", "verify", signed_path.to_str().unwrap()]);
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
}

#[cfg(target_os = "linux")]
#[test]
fn test_tlvtool_binary_does_not_dynamically_link_openssl() {
    let r = runfiles::Runfiles::create().expect("failed to locate runfiles");
    let bin_path =
        runfiles::rlocation!(r, "_main/tools/tlvtool/tlvtool").expect("tlvtool not in runfiles");
    let bytes = std::fs::read(&bin_path).expect("failed to read tlvtool binary");

    assert!(
        bytes.len() >= 64 && &bytes[0..4] == b"\x7fELF",
        "tlvtool is not an ELF binary"
    );
    assert_eq!(bytes[4], 2, "expected ELF64");
    assert_eq!(bytes[5], 1, "expected little-endian ELF64");

    let read_u16 = |off: usize| -> u16 {
        let end = off.checked_add(2).expect("u16 offset overflow");
        let slice = bytes.get(off..end).expect("truncated ELF64 u16");
        u16::from_le_bytes(slice.try_into().unwrap())
    };
    let read_u32 = |off: usize| -> u32 {
        let end = off.checked_add(4).expect("u32 offset overflow");
        let slice = bytes.get(off..end).expect("truncated ELF64 u32");
        u32::from_le_bytes(slice.try_into().unwrap())
    };
    let read_u64 = |off: usize| -> u64 {
        let end = off.checked_add(8).expect("u64 offset overflow");
        let slice = bytes.get(off..end).expect("truncated ELF64 u64");
        u64::from_le_bytes(slice.try_into().unwrap())
    };
    let read_i64 = |off: usize| -> i64 {
        let end = off.checked_add(8).expect("i64 offset overflow");
        let slice = bytes.get(off..end).expect("truncated ELF64 i64");
        i64::from_le_bytes(slice.try_into().unwrap())
    };

    let e_phoff = usize::try_from(read_u64(32)).unwrap();
    let e_phentsize = usize::from(read_u16(54));
    let e_phnum = usize::from(read_u16(56));
    assert!(
        e_phentsize >= 56,
        "unexpected Elf64_Phdr size {e_phentsize}"
    );

    const PT_LOAD: u32 = 1;
    const PT_DYNAMIC: u32 = 2;
    let mut load_segments: Vec<(u64, u64, u64)> = Vec::new();
    let mut dynamic_seg: Option<(usize, usize)> = None;

    for i in 0..e_phnum {
        let ph = i
            .checked_mul(e_phentsize)
            .and_then(|d| e_phoff.checked_add(d))
            .expect("Elf64_Phdr offset overflow");
        let p_type = read_u32(ph);
        let p_offset = read_u64(ph.checked_add(8).expect("p_offset overflow"));
        let p_vaddr = read_u64(ph.checked_add(16).expect("p_vaddr overflow"));
        let p_filesz = read_u64(ph.checked_add(32).expect("p_filesz overflow"));
        if p_type == PT_LOAD {
            load_segments.push((p_vaddr, p_offset, p_filesz));
        } else if p_type == PT_DYNAMIC {
            dynamic_seg = Some((
                usize::try_from(p_offset).unwrap(),
                usize::try_from(p_filesz).unwrap(),
            ));
        }
    }

    let (dyn_off, dyn_size) = dynamic_seg.expect("expected PT_DYNAMIC segment in tlvtool ELF64");
    let dyn_end = dyn_off
        .checked_add(dyn_size)
        .expect("PT_DYNAMIC range overflow");
    const DT_NULL: i64 = 0;
    const DT_NEEDED: i64 = 1;
    const DT_STRTAB: i64 = 5;
    const DT_STRSZ: i64 = 10;

    let mut needed_offsets: Vec<usize> = Vec::new();
    let mut strtab_vaddr: Option<u64> = None;
    let mut strtab_size: Option<usize> = None;

    let mut cursor = dyn_off;
    while let Some(next) = cursor.checked_add(16)
        && next <= dyn_end
    {
        let d_tag = read_i64(cursor);
        let d_val = read_u64(cursor.checked_add(8).expect("d_val overflow"));
        cursor = next;
        match d_tag {
            DT_NULL => break,
            DT_NEEDED => needed_offsets.push(usize::try_from(d_val).unwrap()),
            DT_STRTAB => strtab_vaddr = Some(d_val),
            DT_STRSZ => strtab_size = Some(usize::try_from(d_val).unwrap()),
            _ => {}
        }
    }

    let vaddr = strtab_vaddr.expect("PT_DYNAMIC missing DT_STRTAB");
    let sz = strtab_size.expect("PT_DYNAMIC missing DT_STRSZ");
    let strtab_file_off = load_segments
        .iter()
        .find_map(|&(seg_vaddr, seg_off, seg_filesz)| {
            let delta = vaddr.checked_sub(seg_vaddr)?;
            if delta < seg_filesz {
                let file_off = seg_off.checked_add(delta)?;
                usize::try_from(file_off).ok()
            } else {
                None
            }
        })
        .expect("DT_STRTAB vaddr does not map into any PT_LOAD segment");

    let strtab_end = strtab_file_off
        .checked_add(sz)
        .expect("DT_STRTAB range overflow");
    let strtab = bytes
        .get(strtab_file_off..strtab_end)
        .expect("DT_STRTAB exceeds ELF64 file size");
    let needed: Vec<&str> = needed_offsets
        .into_iter()
        .map(|off| {
            let tail = strtab
                .get(off..)
                .expect("DT_NEEDED offset exceeds DT_STRTAB");
            let end = tail
                .iter()
                .position(|&b| b == 0)
                .expect("unterminated DT_NEEDED string");
            std::str::from_utf8(tail.get(..end).expect("DT_NEEDED slice bounds"))
                .expect("non-UTF-8 DT_NEEDED string")
        })
        .collect();

    assert!(
        !needed.is_empty(),
        "expected non-empty DT_NEEDED entries in dynamically linked Linux binary"
    );
    for lib in &needed {
        let lower = lib.to_ascii_lowercase();
        assert!(
            !lower.contains("libcrypto") && !lower.contains("libssl"),
            "tlvtool must link BoringSSL statically, found DT_NEEDED={needed:?}"
        );
    }
}
