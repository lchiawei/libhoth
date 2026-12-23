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

//! End-to-end host workflow, crypto, and KRR tests for `tlvtool imgdesc`.

use super::*;
use crate::builder::RecordBuilder;
use crate::cli::*;
use crate::crypto::Algorithm;
use crate::crypto::MLDSA44_PUBLIC_KEY_LEN;
use crate::crypto::MLDSA44_SIGNATURE_LEN;
use crate::crypto::mldsa44_pub_from_seed;
use crate::crypto::mldsa44_sign_mu;
use crate::crypto::p256_public_from_private;
use crate::crypto::p256_sign;
use crate::crypto::sha256;
use crate::signature::SignedRecordBuilder;
use base64::Engine as _;
use openprot_imgdesc::ValidationOptions;
use openprot_tlv::TlvBuilder;
use openprot_tlv::TlvData;
use std::path::PathBuf;

fn hybrid_m4p2_fingerprint_le(
    x_le: &[u8; 32],
    y_le: &[u8; 32],
    mldsa_pk: &[u8; MLDSA44_PUBLIC_KEY_LEN],
) -> [u8; 32] {
    let mut material = Vec::with_capacity(64 + MLDSA44_PUBLIC_KEY_LEN);
    material.extend_from_slice(x_le);
    material.extend_from_slice(y_le);
    material.extend_from_slice(mldsa_pk);
    sha256(&material)
}

const STANDARD_LAYOUT_JSON: &str = r#"{
    "identifier": "ImageDescriptor",
    "descriptor_offset": "0x00010000",
    "flash_size": "0x00030000",
    "version": {
        "security_version": 5,
        "image_vendor": "GOOGLE",
        "image_family": "TESTFAM",
        "image_domain": "PROD",
        "image_timestamp": 1760000000,
        "image_version": "testimg-2.0.0"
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

fn scratch_dir(label: &str) -> PathBuf {
    let root = std::env::var_os("TEST_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = root.join(format!("tlvtool_e2e_{}_{}", std::process::id(), label));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn encode_der_integer_from_le(le: &[u8; 32]) -> Vec<u8> {
    let mut be = *le;
    be.reverse();
    let first_nz = be.iter().position(|&b| b != 0).unwrap_or(31);
    let trimmed = &be[first_nz..];
    let mut body = Vec::new();
    if trimmed[0] & 0x80 != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(trimmed);
    let mut out = vec![0x02, body.len() as u8];
    out.extend_from_slice(&body);
    out
}

fn encode_der_ecdsa_sig_from_le(r_le: &[u8; 32], s_le: &[u8; 32]) -> Vec<u8> {
    let mut seq = encode_der_integer_from_le(r_le);
    seq.extend_from_slice(&encode_der_integer_from_le(s_le));
    let mut der = vec![0x30, seq.len() as u8];
    der.extend_from_slice(&seq);
    der
}

fn encode_spki_pem_p256_from_le(x_le: &[u8; 32], y_le: &[u8; 32]) -> String {
    let mut x_be = *x_le;
    let mut y_be = *y_le;
    x_be.reverse();
    y_be.reverse();
    // Standard SubjectPublicKeyInfo header for P-256 uncompressed point (26 bytes) + 0x04 || X || Y:
    let mut spki = vec![
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
    ];
    spki.extend_from_slice(&x_be);
    spki.extend_from_slice(&y_be);
    format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(&spki)
    )
}

#[test]
fn test_one_step_build_matches_three_phase_imgd_and_detached_attach() {
    let tmp = scratch_dir("one_vs_three");
    let layout = tmp.join("layout.json");
    let base_img = tmp.join("base.bin");
    let ec_priv_path = tmp.join("ec.priv");
    let mldsa_priv_path = tmp.join("mldsa.seed");

    let one_step_img = tmp.join("one_step.bin");
    let one_step_desc = tmp.join("one_step.imgc");
    let one_step_detached_img = tmp.join("one_step_detached.bin");
    let one_step_detached_desc = tmp.join("one_step_detached.imgc");

    let prep_img = tmp.join("prep.bin");
    let unsigned_desc = tmp.join("prep.imgd");
    let detached_sigc = tmp.join("detached.sigc");
    let three_phase_img = tmp.join("three_phase.bin");
    let three_phase_desc = tmp.join("three_phase.imgc");

    std::fs::write(&layout, STANDARD_LAYOUT_JSON).unwrap();
    let mut flash = vec![0xFFu8; 0x3_0000];
    flash[0x0000..0x1_0000].fill(0x31);
    flash[0x2_0000..0x3_0000].fill(0x32);
    std::fs::write(&base_img, &flash).unwrap();

    let mut ec_priv = [0u8; 32];
    ec_priv[31] = 41;
    std::fs::write(&ec_priv_path, ec_priv).unwrap();
    std::fs::write(&mldsa_priv_path, [0x44u8; 32]).unwrap();

    // 1-step build (randomized BoringSSL signing):
    handle_imgdesc_build(ImgDescBuildArgs {
        config: layout.to_str().unwrap().to_string(),
        out: None,
        image: Some(base_img.to_str().unwrap().to_string()),
        out_image: Some(one_step_img.to_str().unwrap().to_string()),
        out_descriptor: Some(one_step_desc.to_str().unwrap().to_string()),
        overwrite_descriptor: false,
        skip_verify: false,
        ec_private_key: Some(ec_priv_path.to_str().unwrap().to_string()),
        mldsa_private_key: Some(mldsa_priv_path.to_str().unwrap().to_string()),
        ec_public_key: None,
        ec_signature: None,
        mldsa_public_key: None,
        mldsa_signature: None,
        sigc: vec![],
        key_domain: None,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
    })
    .unwrap();

    // 3-phase prepare -> sign -> attach:
    handle_imgdesc_prepare(ImgDescPrepareArgs {
        config: layout.to_str().unwrap().to_string(),
        out: Some(unsigned_desc.to_str().unwrap().to_string()),
        image: Some(base_img.to_str().unwrap().to_string()),
        out_image: Some(prep_img.to_str().unwrap().to_string()),
        out_digest: None,
        mldsa_public_key: None,
        out_mldsa_mu: None,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
    })
    .unwrap();

    handle_imgdesc_sign(ImgDescSignArgs {
        record: unsigned_desc.to_str().unwrap().to_string(),
        out: None,
        out_sigc: Some(detached_sigc.to_str().unwrap().to_string()),
        ec_private_key: Some(ec_priv_path.to_str().unwrap().to_string()),
        mldsa_private_key: Some(mldsa_priv_path.to_str().unwrap().to_string()),
        key_domain: None,
        image: None,
        out_image: None,
        in_place: false,
        overwrite_descriptor: false,
        skip_verify: false,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
        allow_sub_image_descriptor: false,
    })
    .unwrap();

    handle_imgdesc_attach(ImgDescAttachArgs {
        record: unsigned_desc.to_str().unwrap().to_string(),
        out: Some(three_phase_desc.to_str().unwrap().to_string()),
        ec_public_key: None,
        ec_signature: None,
        mldsa_public_key: None,
        mldsa_signature: None,
        sigc: vec![detached_sigc.to_str().unwrap().to_string()],
        key_domain: None,
        image: Some(prep_img.to_str().unwrap().to_string()),
        out_image: Some(three_phase_img.to_str().unwrap().to_string()),
        in_place: false,
        overwrite_descriptor: false,
        skip_verify: false,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
        allow_sub_image_descriptor: false,
    })
    .unwrap();

    // 1-step build attaching the exact same detached SIGC must be byte-for-byte identical to 3-phase:
    handle_imgdesc_build(ImgDescBuildArgs {
        config: layout.to_str().unwrap().to_string(),
        out: None,
        image: Some(base_img.to_str().unwrap().to_string()),
        out_image: Some(one_step_detached_img.to_str().unwrap().to_string()),
        out_descriptor: Some(one_step_detached_desc.to_str().unwrap().to_string()),
        overwrite_descriptor: false,
        skip_verify: false,
        ec_private_key: None,
        mldsa_private_key: None,
        ec_public_key: None,
        ec_signature: None,
        mldsa_public_key: None,
        mldsa_signature: None,
        sigc: vec![detached_sigc.to_str().unwrap().to_string()],
        key_domain: None,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
    })
    .unwrap();

    let one_step_desc_bytes = std::fs::read(&one_step_desc).unwrap();
    let three_phase_desc_bytes = std::fs::read(&three_phase_desc).unwrap();
    let unsigned_desc_bytes = std::fs::read(&unsigned_desc).unwrap();

    // Embedded IMGD bytes are identical across 1-step and 3-phase builds:
    assert_eq!(
        UnsignedImgDesc::from_bytes(&one_step_desc_bytes)
            .unwrap()
            .as_bytes(),
        unsigned_desc_bytes.as_slice(),
        "1-step IMGD must be byte-for-byte identical to prepared IMGD"
    );
    assert_eq!(
        UnsignedImgDesc::from_bytes(&three_phase_desc_bytes)
            .unwrap()
            .as_bytes(),
        unsigned_desc_bytes.as_slice(),
        "3-phase IMGD must be byte-for-byte identical to prepared IMGD"
    );
    assert_eq!(one_step_desc_bytes.len(), three_phase_desc_bytes.len());

    // Both stamped flash images pass full cryptographic and region verification:
    for (label, path) in [("1-step", &one_step_img), ("3-phase", &three_phase_img)] {
        let img = std::fs::read(path).unwrap();
        let report = verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: &img,
            image_bytes: None,
            krr_bytes: None,
            expected_rotr_fingerprint: None,
            offset: None,
            flash_size: None,
            boot_only: false,
            validation: ValidationOptions::default(),
        })
        .unwrap();
        assert!(
            report
                .to_string()
                .contains("ImageDescriptor verification PASSED"),
            "{label}: {report}"
        );
    }

    // Reusing the same detached SIGC yields byte-for-byte identical IMGC and flash images:
    assert_eq!(
        std::fs::read(&one_step_detached_desc).unwrap(),
        three_phase_desc_bytes,
        "1-step build with detached SIGC must be byte-for-byte identical to 3-phase attach"
    );
    assert_eq!(
        std::fs::read(&one_step_detached_img).unwrap(),
        std::fs::read(&three_phase_img).unwrap(),
        "1-step flash image with detached SIGC must be byte-for-byte identical to 3-phase flash image"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn test_regions_file_compose_from_scratch() {
    let tmp = scratch_dir("regions_file");
    let boot_file = tmp.join("ro_boot.bin");
    let app_file = tmp.join("app_txt.bin");
    let layout_path = tmp.join("compose_layout.json");
    let ec_priv_path = tmp.join("ec.priv");
    let out_img_path = tmp.join("composed.bin");

    // Deliberately shorter than region sizes so 0xFF padding inside each region is exercised:
    let boot_payload = vec![0xA5u8; 0x1234];
    let app_payload = vec![0x5Au8; 0x2345];
    std::fs::write(&boot_file, &boot_payload).unwrap();
    std::fs::write(&app_file, &app_payload).unwrap();

    let mut ec_priv = [0u8; 32];
    ec_priv[31] = 43;
    std::fs::write(&ec_priv_path, ec_priv).unwrap();

    let json = r#"{
        "identifier": "ImageDescriptor",
        "descriptor_offset": "0x00010000",
        "version": {
            "security_version": 1,
            "image_vendor": "GOOGLE",
            "image_family": "TESTFAM",
            "image_domain": "PROD",
            "image_timestamp": 1760000000
        },
        "regions": [
            {
                "name": "RO_BOOT",
                "offset": "0x00000000",
                "size": "0x00010000",
                "measurement_group": 1,
                "version": 1,
                "flags": { "measure": true, "write_protect": true },
                "file": "ro_boot.bin"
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
                "flags": { "measure": true, "write_protect": true },
                "file": "app_txt.bin"
            }
        ]
    }"#;
    std::fs::write(&layout_path, json).unwrap();

    // Compose from scratch with NO --image:
    handle_imgdesc_build(ImgDescBuildArgs {
        config: layout_path.to_str().unwrap().to_string(),
        out: None,
        image: None,
        out_image: Some(out_img_path.to_str().unwrap().to_string()),
        out_descriptor: None,
        overwrite_descriptor: false,
        skip_verify: false,
        ec_private_key: Some(ec_priv_path.to_str().unwrap().to_string()),
        mldsa_private_key: None,
        ec_public_key: None,
        ec_signature: None,
        mldsa_public_key: None,
        mldsa_signature: None,
        sigc: vec![],
        key_domain: None,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
    })
    .unwrap();

    let composed = std::fs::read(&out_img_path).unwrap();
    assert_eq!(composed.len(), 0x3_0000);
    assert_eq!(&composed[..boot_payload.len()], boot_payload.as_slice());
    assert!(
        composed[boot_payload.len()..0x1_0000]
            .iter()
            .all(|&b| b == 0xFF)
    );
    assert_eq!(
        &composed[0x2_0000..0x2_0000 + app_payload.len()],
        app_payload.as_slice()
    );

    let report = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: &composed,
        image_bytes: None,
        krr_bytes: None,
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap();
    assert_eq!(report.measurement_groups_verified, 2);
    assert!(
        report
            .to_string()
            .contains("ImageDescriptor verification PASSED"),
        "{report}"
    );
    assert!(
        report
            .to_string()
            .contains("2 group(s) hashed and verified"),
        "{report}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn test_standalone_ml44_prepare_mu_attach_roundtrip_and_kfip_krr() {
    let tmp = scratch_dir("ml44_standalone");
    let layout = tmp.join("layout.json");
    let base_img = tmp.join("base.bin");
    let unsigned_path = tmp.join("desc.unsigned");
    let mldsa_pk_path = tmp.join("mldsa.pub");
    let mldsa_mu_path = tmp.join("desc.mu");
    let mldsa_sig_path = tmp.join("mldsa.sig");
    let attached_path = tmp.join("ml44.signed");

    std::fs::write(&layout, STANDARD_LAYOUT_JSON).unwrap();
    let mut flash = vec![0xFFu8; 0x3_0000];
    flash[0x0000..0x1_0000].fill(0x71);
    flash[0x2_0000..0x3_0000].fill(0x72);
    std::fs::write(&base_img, &flash).unwrap();

    let mldsa_seed = [0x67u8; 32];
    let mut mldsa_pk = [0u8; MLDSA44_PUBLIC_KEY_LEN];
    mldsa44_pub_from_seed(&mldsa_seed, &mut mldsa_pk).unwrap();
    std::fs::write(&mldsa_pk_path, mldsa_pk).unwrap();

    // 1. CLI prepare with --mldsa-public-key and --out-mldsa-mu:
    handle_imgdesc_prepare(ImgDescPrepareArgs {
        config: layout.to_str().unwrap().to_string(),
        out: Some(unsigned_path.to_str().unwrap().to_string()),
        image: Some(base_img.to_str().unwrap().to_string()),
        out_image: None,
        out_digest: None,
        mldsa_public_key: Some(mldsa_pk_path.to_str().unwrap().to_string()),
        out_mldsa_mu: Some(mldsa_mu_path.to_str().unwrap().to_string()),
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
    })
    .unwrap();

    let mu_bytes = std::fs::read(&mldsa_mu_path).unwrap();
    let mu: [u8; 64] = mu_bytes.try_into().unwrap();
    let mut mldsa_sig = [0u8; MLDSA44_SIGNATURE_LEN];
    mldsa44_sign_mu(&mldsa_seed, &mu, &mut mldsa_sig).unwrap();
    std::fs::write(&mldsa_sig_path, mldsa_sig).unwrap();

    // 2. CLI attach with detached --mldsa-public-key and --mldsa-signature:
    handle_imgdesc_attach(ImgDescAttachArgs {
        record: unsigned_path.to_str().unwrap().to_string(),
        out: Some(attached_path.to_str().unwrap().to_string()),
        ec_public_key: None,
        ec_signature: None,
        mldsa_public_key: Some(mldsa_pk_path.to_str().unwrap().to_string()),
        mldsa_signature: Some(mldsa_sig_path.to_str().unwrap().to_string()),
        sigc: vec![],
        key_domain: None,
        image: None,
        out_image: None,
        in_place: false,
        overwrite_descriptor: false,
        skip_verify: false,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
        allow_sub_image_descriptor: false,
    })
    .unwrap();

    let attached_bytes = std::fs::read(&attached_path).unwrap();

    // Must embed identical IMGD bytes and match container size as LocalSoftwareSigner ML44-only:
    let unsigned = UnsignedImgDesc::from_file(&unsigned_path).unwrap();
    let signer = LocalSoftwareSigner::from_key_bytes(
        crypto_rust_proto::KeyDomain::PayloadProd,
        None,
        Some(&mldsa_seed),
    )
    .unwrap();
    let signed_direct = SignedImgDescBuilder::new(unsigned)
        .add_signature_with_signer(&signer)
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(attached_bytes.len(), signed_direct.as_bytes().len());
    assert_eq!(
        UnsignedImgDesc::from_bytes(&attached_bytes)
            .unwrap()
            .as_bytes(),
        UnsignedImgDesc::from_bytes(signed_direct.as_bytes())
            .unwrap()
            .as_bytes()
    );

    // 3. JSON export + key-free rebuild round-trip:
    let exported = export_imgdesc_json_config(&attached_bytes).unwrap();
    assert_eq!(exported.signatures.len(), 1);
    assert_eq!(exported.signatures[0].public_key.algorithm, "ML44");
    assert_eq!(exported.signatures[0].signature.algorithm, "ML44");
    let exported_json = serde_json::to_string_pretty(&exported).unwrap();
    let rebuilt = ImgDescBuilder::from_json_str(&exported_json, None)
        .unwrap()
        .prepare(None, false)
        .unwrap();
    assert_eq!(
        rebuilt.prebuilt_signed.unwrap().as_bytes(),
        attached_bytes.as_slice()
    );

    // 4. Verify with true ML44 KFIP-only KRR (NO IDDG):
    let krot_ml44 = RecordBuilder::new()
        .version(2)
        .image_vendor("GOOGLE")
        .image_family("TESTFAM")
        .add_fingerprint(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Algorithm::Mldsa,
            sha256(&mldsa_pk),
        )
        .build_unsigned()
        .unwrap();

    for (label, candidate) in [
        ("attached", attached_bytes.as_slice()),
        ("direct", signed_direct.as_bytes()),
    ] {
        let report = verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: candidate,
            image_bytes: Some(&flash),
            krr_bytes: Some(krot_ml44.as_bytes()),
            expected_rotr_fingerprint: None,
            offset: None,
            flash_size: None,
            boot_only: false,
            validation: ValidationOptions::default(),
        })
        .unwrap();
        assert!(report.krr_authorized, "{label}: {report}");
        assert!(
            report.to_string().contains("(KRR authorized)"),
            "{label}: {report}"
        );
    }

    // Wrong ML44 KFIP must be rejected:
    let krot_wrong = RecordBuilder::new()
        .version(2)
        .image_vendor("GOOGLE")
        .image_family("TESTFAM")
        .add_fingerprint(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Algorithm::Mldsa,
            [0xEEu8; 32],
        )
        .build_unsigned()
        .unwrap();
    let wrong_krr_err = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: &attached_bytes,
        image_bytes: Some(&flash),
        krr_bytes: Some(krot_wrong.as_bytes()),
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap_err();
    assert!(
        format!("{wrong_krr_err:#}").contains("UntrustedOrRevokedKey"),
        "{wrong_krr_err:#}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn test_cr51_coexistence_clobber_guard_and_overwrite() {
    let mut flash = vec![0xFFu8; 0x3_0000];
    // Simulate a legacy CR51 `_IMGDSC_` descriptor at offset 0x0000 inside RO_BOOT:
    flash[0x0000..0x0008].copy_from_slice(b"_IMGDSC_");
    flash[0x0008..0x1000].fill(0x55);
    flash[0x2_0000..0x3_0000].fill(0x66);

    let prepared = ImgDescBuilder::from_json_str(STANDARD_LAYOUT_JSON, None)
        .unwrap()
        .prepare(Some(&flash), true)
        .unwrap();

    let mut ec_priv = [0u8; 32];
    ec_priv[31] = 47;
    let signer = LocalSoftwareSigner::from_key_bytes(
        crypto_rust_proto::KeyDomain::PayloadProd,
        Some(&ec_priv),
        None,
    )
    .unwrap();
    let signed = prepared.sign_with(&signer).unwrap();

    let mut stamped = prepared.composed_image.unwrap();
    // Stamping at 0x10000 succeeds while preserving the entire CR51 region at 0x0000..0x1000:
    let cr51_snapshot = stamped[0x0000..0x1000].to_vec();
    composer::stamp_descriptor_into_image(
        &mut stamped,
        signed.descriptor_offset(),
        signed.as_bytes(),
        false,
    )
    .unwrap();
    assert_eq!(&stamped[0x0000..0x1000], cr51_snapshot.as_slice());

    let report = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: &stamped,
        image_bytes: None,
        krr_bytes: None,
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap();
    assert_eq!(report.descriptor_offset, 0x0001_0000);
    assert!(
        report.to_string().contains("Descriptor Offset: 0x00010000"),
        "{report}"
    );

    // 0xFF clobber guard must reject re-stamping when overwrite = false:
    let err = composer::stamp_descriptor_into_image(
        &mut stamped,
        signed.descriptor_offset(),
        signed.as_bytes(),
        false,
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("not erased (0xFF)"), "{err:#}");

    // overwrite = true succeeds and preserves entire CR51 region:
    composer::stamp_descriptor_into_image(
        &mut stamped,
        signed.descriptor_offset(),
        signed.as_bytes(),
        true,
    )
    .unwrap();
    assert_eq!(&stamped[0x0000..0x1000], cr51_snapshot.as_slice());

    // Negative check: stamping a valid descriptor at 0x0000 over a legacy CR51 `_IMGDSC_`
    // header is REFUSED even with overwrite = true:
    let overlap_json = r#"{
        "identifier": "ImageDescriptor",
        "descriptor_offset": "0x00000000",
        "flash_size": "0x00030000",
        "version": {
            "security_version": 1,
            "image_vendor": "GOOGLE",
            "image_family": "TESTFAM",
            "image_domain": "PROD",
            "image_timestamp": 1760000000
        },
        "regions": [
            {
                "name": "IMGDESC",
                "offset": "0x00000000",
                "size": "0x00010000",
                "measurement_group": 0,
                "version": 1,
                "flags": {}
            }
        ]
    }"#;
    let overlap_desc = ImgDescBuilder::from_json_str(overlap_json, None)
        .unwrap()
        .prepare(None, false)
        .unwrap()
        .unsigned;
    let overlap_err =
        composer::stamp_descriptor_into_image(&mut stamped, 0x0000, overlap_desc.as_bytes(), true)
            .unwrap_err();
    assert!(
        format!("{overlap_err:#}").contains("_IMGDSC_"),
        "{overlap_err:#}"
    );
    assert_eq!(&stamped[0x0000..0x1000], cr51_snapshot.as_slice());

    // Malformed non-TLV bytes fail closed (never bypass region containment):
    let malformed_err =
        composer::stamp_descriptor_into_image(&mut stamped, 0x0000, b"DEADBEEF", true).unwrap_err();
    assert!(
        format!("{malformed_err:#}").contains("Invalid TLV container"),
        "{malformed_err:#}"
    );
}

#[test]
fn test_ecdsa_der_sig_and_spki_pem_attach_end_to_end() {
    let tmp = scratch_dir("ecdsa_der_spki");
    let unsigned_path = tmp.join("desc.unsigned");
    let spki_pem_path = tmp.join("ec_pub.pem");
    let der_sig_path = tmp.join("ec_sig.der");
    let attached_path = tmp.join("attached.imgc");

    let mut flash = vec![0xFFu8; 0x3_0000];
    flash[0x0000..0x1_0000].fill(0x19);
    flash[0x2_0000..0x3_0000].fill(0x29);

    let prepared = ImgDescBuilder::from_json_str(STANDARD_LAYOUT_JSON, None)
        .unwrap()
        .prepare(Some(&flash), false)
        .unwrap();
    std::fs::write(&unsigned_path, prepared.unsigned.as_bytes()).unwrap();

    let mut ec_priv = [0u8; 32];
    ec_priv[31] = 53;
    let ((r_le, s_le), (x_le, y_le)) =
        p256_sign(&ec_priv, prepared.unsigned.imgd_digest()).unwrap();

    let spki_pem = encode_spki_pem_p256_from_le(&x_le, &y_le);
    let der_sig = encode_der_ecdsa_sig_from_le(&r_le, &s_le);
    std::fs::write(&spki_pem_path, spki_pem).unwrap();
    std::fs::write(&der_sig_path, der_sig).unwrap();

    handle_imgdesc_attach(ImgDescAttachArgs {
        record: unsigned_path.to_str().unwrap().to_string(),
        out: Some(attached_path.to_str().unwrap().to_string()),
        ec_public_key: Some(spki_pem_path.to_str().unwrap().to_string()),
        ec_signature: Some(der_sig_path.to_str().unwrap().to_string()),
        mldsa_public_key: None,
        mldsa_signature: None,
        sigc: vec![],
        key_domain: None,
        image: None,
        out_image: None,
        in_place: false,
        overwrite_descriptor: false,
        skip_verify: false,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
        allow_sub_image_descriptor: false,
    })
    .unwrap();

    let attached = std::fs::read(&attached_path).unwrap();
    let report = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: &attached,
        image_bytes: Some(&flash),
        krr_bytes: None,
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap();
    assert!(
        report
            .to_string()
            .contains("ImageDescriptor verification PASSED"),
        "{report}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn test_ecdsa_raw_64byte_big_endian_attach_and_verify() {
    use crate::crypto::le_bytes;
    use proto::crypto::PublicKeyExt;
    use proto::crypto::SignatureContainerExt;
    use proto::crypto::SignatureExt;
    use proto::imgdesc::ImageDescriptorContainerExt;
    use zerocopy::IntoBytes;

    let tmp = scratch_dir("ecdsa_raw64_be");
    let unsigned_path = tmp.join("desc.unsigned");
    let raw_pub_be_path = tmp.join("ec_be.pub");
    let raw_sig_be_path = tmp.join("ec_be.sig");
    let raw_pub_le_path = tmp.join("ec_le.pub");
    let raw_sig_le_path = tmp.join("ec_le.sig");
    let attached_path = tmp.join("attached.imgc");
    let wrong_endian_path = tmp.join("wrong_endian.imgc");

    let mut flash = vec![0xFFu8; 0x3_0000];
    flash[0x0000..0x1_0000].fill(0x27);
    flash[0x2_0000..0x3_0000].fill(0x37);

    let prepared = ImgDescBuilder::from_json_str(STANDARD_LAYOUT_JSON, None)
        .unwrap()
        .prepare(Some(&flash), false)
        .unwrap();
    std::fs::write(&unsigned_path, prepared.unsigned.as_bytes()).unwrap();

    let mut ec_priv = [0u8; 32];
    ec_priv[31] = 53;
    let ((r_le, s_le), (x_le, y_le)) =
        p256_sign(&ec_priv, prepared.unsigned.imgd_digest()).unwrap();

    // Encode raw 64-byte external files in standard big-endian (`X || Y` and `r || s`).
    let x_be = le_bytes(&x_le);
    let y_be = le_bytes(&y_le);
    let r_be = le_bytes(&r_le);
    let s_be = le_bytes(&s_le);
    let mut raw_pub_be = Vec::with_capacity(64);
    raw_pub_be.extend_from_slice(&x_be);
    raw_pub_be.extend_from_slice(&y_be);
    let mut raw_sig_be = Vec::with_capacity(64);
    raw_sig_be.extend_from_slice(&r_be);
    raw_sig_be.extend_from_slice(&s_be);
    std::fs::write(&raw_pub_be_path, &raw_pub_be).unwrap();
    std::fs::write(&raw_sig_be_path, &raw_sig_be).unwrap();

    handle_imgdesc_attach(ImgDescAttachArgs {
        record: unsigned_path.to_str().unwrap().to_string(),
        out: Some(attached_path.to_str().unwrap().to_string()),
        ec_public_key: Some(raw_pub_be_path.to_str().unwrap().to_string()),
        ec_signature: Some(raw_sig_be_path.to_str().unwrap().to_string()),
        mldsa_public_key: None,
        mldsa_signature: None,
        sigc: vec![],
        key_domain: None,
        image: None,
        out_image: None,
        in_place: false,
        overwrite_descriptor: false,
        skip_verify: false,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
        allow_sub_image_descriptor: false,
    })
    .unwrap();

    // Verify TLV wire fields stored little-endian `(x_le, y_le)` and `(r_le, s_le)`.
    let attached = std::fs::read(&attached_path).unwrap();
    let tlv = TlvData::overlay_bytes(&attached).unwrap();
    let imgc = tlv
        .iter::<proto::imgdesc::ImageDescriptorContainer>()
        .next()
        .unwrap();
    let sigc = imgc.signature().next().unwrap();
    let pkey_item = sigc.public_key().unwrap();
    let p256_pk = pkey_item.p256().unwrap();
    assert_eq!(p256_pk.data.x.as_bytes(), x_le.as_slice());
    assert_eq!(p256_pk.data.y.as_bytes(), y_le.as_slice());
    let sign_item = sigc.signature().unwrap();
    let p256_sig = sign_item.p256().unwrap();
    assert_eq!(p256_sig.data.r.as_bytes(), r_le.as_slice());
    assert_eq!(p256_sig.data.s.as_bytes(), s_le.as_slice());

    // End-to-end verification must pass on the attached IMGC.
    let report = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: &attached,
        image_bytes: Some(&flash),
        krr_bytes: None,
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap();
    assert!(
        report
            .to_string()
            .contains("ImageDescriptor verification PASSED"),
        "{report}"
    );

    // Negative check: feeding pre-reversed little-endian bytes as raw 64-byte input must fail attach.
    let mut raw_pub_le = Vec::with_capacity(64);
    raw_pub_le.extend_from_slice(&x_le);
    raw_pub_le.extend_from_slice(&y_le);
    let mut raw_sig_le = Vec::with_capacity(64);
    raw_sig_le.extend_from_slice(&r_le);
    raw_sig_le.extend_from_slice(&s_le);
    std::fs::write(&raw_pub_le_path, &raw_pub_le).unwrap();
    std::fs::write(&raw_sig_le_path, &raw_sig_le).unwrap();
    let le_pub_err = handle_imgdesc_attach(ImgDescAttachArgs {
        record: unsigned_path.to_str().unwrap().to_string(),
        out: Some(wrong_endian_path.to_str().unwrap().to_string()),
        ec_public_key: Some(raw_pub_le_path.to_str().unwrap().to_string()),
        ec_signature: Some(raw_sig_le_path.to_str().unwrap().to_string()),
        mldsa_public_key: None,
        mldsa_signature: None,
        sigc: vec![],
        key_domain: None,
        image: None,
        out_image: None,
        in_place: false,
        overwrite_descriptor: false,
        skip_verify: false,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
        allow_sub_image_descriptor: false,
    })
    .unwrap_err();
    assert!(
        format!("{le_pub_err:#}").contains("Invalid EC public key"),
        "{le_pub_err:#}"
    );
    // Feeding valid BE pubkey with wrong-endian LE sig also fails attach by default,
    // and fails verify if forced via `--skip-verify`.
    let le_sig_err = handle_imgdesc_attach(ImgDescAttachArgs {
        record: unsigned_path.to_str().unwrap().to_string(),
        out: Some(wrong_endian_path.to_str().unwrap().to_string()),
        ec_public_key: Some(raw_pub_be_path.to_str().unwrap().to_string()),
        ec_signature: Some(raw_sig_le_path.to_str().unwrap().to_string()),
        mldsa_public_key: None,
        mldsa_signature: None,
        sigc: vec![],
        key_domain: None,
        image: None,
        out_image: None,
        in_place: false,
        overwrite_descriptor: false,
        skip_verify: false,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
        allow_sub_image_descriptor: false,
    })
    .unwrap_err();
    assert!(
        format!("{le_sig_err:#}").contains("InvalidEcdsaSignature")
            || format!("{le_sig_err:#}").contains("Invalid EC signature"),
        "{le_sig_err:#}"
    );
    if handle_imgdesc_attach(ImgDescAttachArgs {
        record: unsigned_path.to_str().unwrap().to_string(),
        out: Some(wrong_endian_path.to_str().unwrap().to_string()),
        ec_public_key: Some(raw_pub_be_path.to_str().unwrap().to_string()),
        ec_signature: Some(raw_sig_le_path.to_str().unwrap().to_string()),
        mldsa_public_key: None,
        mldsa_signature: None,
        sigc: vec![],
        key_domain: None,
        image: None,
        out_image: None,
        in_place: false,
        overwrite_descriptor: false,
        skip_verify: true,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
        allow_sub_image_descriptor: false,
    })
    .is_ok()
    {
        let wrong_attached = std::fs::read(&wrong_endian_path).unwrap();
        let wrong_ver_err = verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: &wrong_attached,
            image_bytes: Some(&flash),
            krr_bytes: None,
            expected_rotr_fingerprint: None,
            offset: None,
            flash_size: None,
            boot_only: false,
            validation: ValidationOptions::default(),
        })
        .unwrap_err();
        assert!(
            format!("{wrong_ver_err:#}").contains("InvalidEcdsaSignature"),
            "{wrong_ver_err:#}"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn test_multi_sigc_append_repeatable_sigc_krr_types_and_imgd_bit_flip() {
    let tmp = scratch_dir("multi_sigc_krr");
    let unsigned_path = tmp.join("desc.unsigned");
    let flash_path = tmp.join("flash.bin");
    let sigc1_path = tmp.join("sig1.sigc");
    let sigc2_path = tmp.join("sig2.sigc");
    let imgc_step1_path = tmp.join("imgc_step1.signed");
    let imgc_appended_path = tmp.join("imgc_appended.signed");
    let imgc_repeatable_path = tmp.join("imgc_repeatable.signed");
    let krot_path = tmp.join("krr.krot");
    let krsd_path = tmp.join("krr.krsd");
    let krsl_path = tmp.join("krr.krsl");

    let mut flash = vec![0xFFu8; 0x3_0000];
    flash[0x0000..0x1_0000].fill(0x81);
    flash[0x2_0000..0x3_0000].fill(0x82);
    std::fs::write(&flash_path, &flash).unwrap();

    let prepared = ImgDescBuilder::from_json_str(STANDARD_LAYOUT_JSON, None)
        .unwrap()
        .prepare(Some(&flash), false)
        .unwrap();
    std::fs::write(&unsigned_path, prepared.unsigned.as_bytes()).unwrap();

    // Key 1 (rotated out P256 key) and Key 2 (authorized M4P2 key):
    let mut ec_priv1 = [0u8; 32];
    ec_priv1[31] = 59;
    let mut ec_priv2 = [0u8; 32];
    ec_priv2[31] = 61;
    let mldsa_seed2 = [0x91u8; 32];

    let signer1 = LocalSoftwareSigner::from_key_bytes(
        crypto_rust_proto::KeyDomain::PayloadProd,
        Some(&ec_priv1),
        None,
    )
    .unwrap();
    let signer2 = LocalSoftwareSigner::from_key_bytes(
        crypto_rust_proto::KeyDomain::PayloadProd,
        Some(&ec_priv2),
        Some(&mldsa_seed2),
    )
    .unwrap();

    let sigc1 = signer1
        .sign_to_sigc_bytes(prepared.unsigned.as_bytes())
        .unwrap();
    let sigc2 = signer2
        .sign_to_sigc_bytes(prepared.unsigned.as_bytes())
        .unwrap();
    std::fs::write(&sigc1_path, &sigc1).unwrap();
    std::fs::write(&sigc2_path, &sigc2).unwrap();

    // Path A: attach sigc1 -> imgc_step1, then append sigc2 to existing signed IMGC:
    handle_imgdesc_attach(ImgDescAttachArgs {
        record: unsigned_path.to_str().unwrap().to_string(),
        out: Some(imgc_step1_path.to_str().unwrap().to_string()),
        ec_public_key: None,
        ec_signature: None,
        mldsa_public_key: None,
        mldsa_signature: None,
        sigc: vec![sigc1_path.to_str().unwrap().to_string()],
        key_domain: None,
        image: None,
        out_image: None,
        in_place: false,
        overwrite_descriptor: false,
        skip_verify: false,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
        allow_sub_image_descriptor: false,
    })
    .unwrap();
    handle_imgdesc_attach(ImgDescAttachArgs {
        record: imgc_step1_path.to_str().unwrap().to_string(),
        out: Some(imgc_appended_path.to_str().unwrap().to_string()),
        ec_public_key: None,
        ec_signature: None,
        mldsa_public_key: None,
        mldsa_signature: None,
        sigc: vec![sigc2_path.to_str().unwrap().to_string()],
        key_domain: None,
        image: None,
        out_image: None,
        in_place: false,
        overwrite_descriptor: false,
        skip_verify: false,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
        allow_sub_image_descriptor: false,
    })
    .unwrap();

    // Path B: repeatable --sigc sig1 --sigc sig2 in one attach call:
    handle_imgdesc_attach(ImgDescAttachArgs {
        record: unsigned_path.to_str().unwrap().to_string(),
        out: Some(imgc_repeatable_path.to_str().unwrap().to_string()),
        ec_public_key: None,
        ec_signature: None,
        mldsa_public_key: None,
        mldsa_signature: None,
        sigc: vec![
            sigc1_path.to_str().unwrap().to_string(),
            sigc2_path.to_str().unwrap().to_string(),
        ],
        key_domain: None,
        image: None,
        out_image: None,
        in_place: false,
        overwrite_descriptor: false,
        skip_verify: false,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
        allow_sub_image_descriptor: false,
    })
    .unwrap();

    let multi_imgc_bytes = std::fs::read(&imgc_appended_path).unwrap();
    assert_eq!(
        multi_imgc_bytes,
        std::fs::read(&imgc_repeatable_path).unwrap()
    );

    // Build true M4P2 KFIP-only KROT (NO IDDG!) authorizing ONLY Key 2 (1-of-N fallback):
    let (x2, y2) = p256_public_from_private(&ec_priv2).unwrap();
    let mut mldsa_pk2 = [0u8; MLDSA44_PUBLIC_KEY_LEN];
    mldsa44_pub_from_seed(&mldsa_seed2, &mut mldsa_pk2).unwrap();
    let m4p2_fp2 = hybrid_m4p2_fingerprint_le(&x2, &y2, &mldsa_pk2);

    let krot = RecordBuilder::new()
        .version(2)
        .image_vendor("GOOGLE")
        .image_family("TESTFAM")
        .add_fingerprint(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Algorithm::HybridP256Mldsa,
            m4p2_fp2,
        )
        .build_unsigned()
        .unwrap();
    std::fs::write(&krot_path, krot.as_bytes()).unwrap();

    // Build signed KRSD over KROT with a real ROTR software signer:
    let mut rotr_ec = [0u8; 32];
    rotr_ec[31] = 67;
    let rotr_mldsa = [0x92u8; 32];
    let rotr_signer = LocalSoftwareSigner::from_key_bytes(
        crypto_rust_proto::KeyDomain::Rotr,
        Some(&rotr_ec),
        Some(&rotr_mldsa),
    )
    .unwrap();
    let krsd_sigc = rotr_signer.sign_to_proto(krot.as_bytes()).unwrap();
    let krsd = SignedRecordBuilder::new(krot.clone())
        .add_signature_container(krsd_sigc)
        .build()
        .unwrap();
    std::fs::write(&krsd_path, krsd.as_bytes()).unwrap();

    // Build sealed KRSL wrapping KROT + SEAL(KMSL):
    let mut krsl_buf = vec![0u32; 256];
    let krot_data = TlvData::overlay_bytes(krot.as_bytes()).unwrap();
    let krot_item = krot_data
        .iter::<proto::key_rotation::Descriptor>()
        .next()
        .unwrap();
    let (_, mut kb) =
        TlvBuilder::new::<proto::key_rotation::SealedDescriptor>(&mut krsl_buf).unwrap();
    kb.add_copy(&krot_item).unwrap();
    kb.add_in::<proto::crypto::KRSeal, _>(|_, sb| {
        let kmsl = sb.add::<proto::crypto::Kmac256Seal>()?;
        kmsl.data = [0xA5A5_5A5A; 8];
        Ok(())
    })
    .unwrap();
    let krsl_bytes = kb.finish().into_bytes(&krsl_buf).unwrap().to_vec();
    std::fs::write(&krsl_path, &krsl_bytes).unwrap();

    // Verify via CLI handle_imgdesc_verify --krr with KROT, KRSD, and KRSL:
    for (label, krr_file) in [
        ("KROT", &krot_path),
        ("KRSD", &krsd_path),
        ("KRSL", &krsl_path),
    ] {
        let msg = handle_imgdesc_verify(ImgDescVerifyArgs {
            file: imgc_appended_path.to_str().unwrap().to_string(),
            image: Some(flash_path.to_str().unwrap().to_string()),
            offset: None,
            krr: Some(krr_file.to_str().unwrap().to_string()),
            expected_rotr_fingerprint: None,
            flash_size: None,
            boot_only: false,
            descriptor_alignment: None,
            region_alignment: None,
            write_protect_alignment: None,
            max_imgd_size: None,
            allow_non_ascii_names: false,
            allow_sub_image_descriptor: false,
        })
        .unwrap_or_else(|e| panic!("verify --krr ({label}) failed: {e:#}"));
        assert!(msg.contains("(KRR authorized)"), "{label}: {msg}");
        assert!(
            msg.contains("1 of 2 verified (SIGC[1], KFIP[0]) (KRR authorized)"),
            "{label}: {msg}"
        );
    }

    // Tampered KRSD signature must be rejected:
    let mut bad_krsd = krsd.as_bytes().to_vec();
    let last_idx = bad_krsd.len() - 1;
    bad_krsd[last_idx] ^= 0x01;
    let bad_krsd_err = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: &multi_imgc_bytes,
        image_bytes: Some(&flash),
        krr_bytes: Some(&bad_krsd),
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap_err();
    assert!(
        format!("{bad_krsd_err:#}").contains("KRSD signature verification failed"),
        "{bad_krsd_err:#}"
    );

    // Single-bit flip in IMGD inside signed IMGC must fail signature verification:
    let mut flipped_imgc = multi_imgc_bytes.clone();
    // IMGC hdr (8B) + IMGD hdr (8B) + IMGD fixed (20B) + VERS hdr (8B) = byte 44 (security_version):
    flipped_imgc[44] ^= 0x01;
    let flip_err = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: &flipped_imgc,
        image_bytes: Some(&flash),
        krr_bytes: None,
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap_err();
    assert!(
        format!("{flip_err:?}").contains("InvalidEcdsaSignature"),
        "{flip_err:?}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn test_streaming_large_imgd_dual_m4p2_and_oversized_spx_krr_e2e() {
    use crate::DescriptorSource;
    use crate::SliceSource;
    use openprot_imgdesc::MAX_FIRMWARE_IMGD_SIZE_BYTES;
    use openprot_imgdesc::VALIDATION_SCRATCH_WORDS;

    // 1. Exercise root DescriptorSource / SliceSource re-exports:
    let probe = SliceSource(&[1u8, 2, 3, 4]);
    assert_eq!(probe.total_len(), 4);
    let mut out = [0u8; 2];
    probe.read_at(1, &mut out).unwrap();
    assert_eq!(out, [2, 3]);

    // 2. Host streaming verifies IMGD > 2 KiB (two embedded ML44 public keys) at non-zero flash offset:
    let mldsa_hex = "42".repeat(MLDSA44_PUBLIC_KEY_LEN);
    let large_json = format!(
        r#"{{
            "identifier": "ImageDescriptor",
            "descriptor_offset": "0x00010000",
            "flash_size": "0x00030000",
            "version": {{
                "security_version": 7,
                "image_vendor": "GOOGLE",
                "image_family": "TESTFAM",
                "image_domain": "PROD",
                "image_timestamp": 1760000000
            }},
            "regions": [
                {{
                    "name": "RO_BOOT",
                    "offset": "0x00000000",
                    "size": "0x00010000",
                    "measurement_group": 1,
                    "version": 1,
                    "flags": {{ "measure": true, "write_protect": true }}
                }},
                {{
                    "name": "IMGDESC",
                    "offset": "0x00010000",
                    "size": "0x00010000",
                    "measurement_group": 0,
                    "version": 1,
                    "flags": {{ "write_protect": true }}
                }},
                {{
                    "name": "APP_TXT",
                    "offset": "0x00020000",
                    "size": "0x00010000",
                    "measurement_group": 2,
                    "version": 1,
                    "flags": {{ "measure": true, "write_protect": true }}
                }}
            ],
            "public_keys": [
                {{ "key_domain": "prod", "algorithm": "ML44", "mldsa": "{mldsa_hex}" }},
                {{ "key_domain": "prod", "algorithm": "ML44", "mldsa": "{mldsa_hex}" }}
            ]
        }}"#
    );

    let mut flash = vec![0xFFu8; 0x3_0000];
    flash[0x0000..0x1_0000].fill(0x21);
    flash[0x2_0000..0x3_0000].fill(0x22);

    let prepared = ImgDescBuilder::from_json_str(&large_json, None)
        .unwrap()
        .prepare(Some(&flash), true)
        .unwrap();
    assert!(prepared.unsigned.as_bytes().len() > MAX_FIRMWARE_IMGD_SIZE_BYTES);

    // Sign with TWO M4P2 keys so total IMGC > 6 KiB (exceeds firmware scratch budget):
    let mut ec_priv1 = [0u8; 32];
    ec_priv1[31] = 71;
    let mut ec_priv2 = [0u8; 32];
    ec_priv2[31] = 73;
    let seed1 = [0xA1u8; 32];
    let seed2 = [0xA2u8; 32];
    let signer1 = LocalSoftwareSigner::from_key_bytes(
        crypto_rust_proto::KeyDomain::PayloadProd,
        Some(&ec_priv1),
        Some(&seed1),
    )
    .unwrap();
    let signer2 = LocalSoftwareSigner::from_key_bytes(
        crypto_rust_proto::KeyDomain::PayloadProd,
        Some(&ec_priv2),
        Some(&seed2),
    )
    .unwrap();

    let dual_m4p2 = SignedImgDescBuilder::new(prepared.unsigned.clone())
        .add_signature_with_signer(&signer1)
        .unwrap()
        .add_signature_with_signer(&signer2)
        .unwrap()
        .build()
        .unwrap();
    assert!(dual_m4p2.as_bytes().len() > VALIDATION_SCRATCH_WORDS * 4);

    let mut stamped = prepared.composed_image.clone().unwrap();
    composer::stamp_descriptor_into_image(
        &mut stamped,
        dual_m4p2.descriptor_offset(),
        dual_m4p2.as_bytes(),
        false,
    )
    .unwrap();

    let report = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: &stamped,
        image_bytes: None,
        krr_bytes: None,
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap();
    assert_eq!(report.sigc_count, 2);
    assert!(report.to_string().contains("2 verified"), "{report}");

    // Earl Grey validation options (max_imgd_bytes = 2048) must reject the > 2 KiB IMGD:
    let eg_err = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: &stamped,
        image_bytes: None,
        krr_bytes: None,
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::earlgrey(),
    })
    .unwrap_err();
    assert!(
        format!("{eg_err:?}").contains("DescriptorTooLarge"),
        "{eg_err:?}"
    );

    // 3. Oversized > 12 KiB IMGC containing an SPX+ SIGC (> 4 KiB) + authorized M4P2 SIGC:
    let spx_sigc = protobuf::proto!(crypto_rust_proto::SignatureContainer {
        public_key: crypto_rust_proto::PublicKey {
            key_domain: crypto_rust_proto::KeyDomain::PayloadProd,
            slhdsa: crypto_rust_proto::SlhDsaPublicMaterial {
                slhdsa: vec![0x5Au8; 32],
            }
        },
        signature: crypto_rust_proto::Signature {
            slhdsa: crypto_rust_proto::SlhDsaSignature {
                slhdsa: vec![0xA5u8; 7856],
            }
        }
    });
    let m4p2_sigc = signer2.sign_to_proto(prepared.unsigned.as_bytes()).unwrap();
    let oversized_spx_m4p2 = SignedImgDescBuilder::new(prepared.unsigned.clone())
        .skip_signature_verification(true)
        .add_signature_container(spx_sigc)
        .add_signature_container(m4p2_sigc)
        .build()
        .unwrap();
    assert!(oversized_spx_m4p2.as_bytes().len() > 12 * 1024);

    // Export lossless JSON config preserves both SPX+ and M4P2 signatures:
    let exported = export_imgdesc_json_config(oversized_spx_m4p2.as_bytes()).unwrap();
    assert_eq!(exported.signatures.len(), 2);
    assert_eq!(exported.signatures[0].public_key.algorithm, "SPX+");
    assert_eq!(exported.signatures[1].public_key.algorithm, "M4P2");

    // KRR authorizing M4P2 key succeeds via 1-of-N streaming fallback skipping oversized SPX+:
    let (x2, y2) = p256_public_from_private(&ec_priv2).unwrap();
    let mut mldsa_pk2 = [0u8; MLDSA44_PUBLIC_KEY_LEN];
    mldsa44_pub_from_seed(&seed2, &mut mldsa_pk2).unwrap();
    let m4p2_fp2 = hybrid_m4p2_fingerprint_le(&x2, &y2, &mldsa_pk2);
    let krot = RecordBuilder::new()
        .version(2)
        .image_vendor("GOOGLE")
        .image_family("TESTFAM")
        .add_fingerprint(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Algorithm::HybridP256Mldsa,
            m4p2_fp2,
        )
        .build_unsigned()
        .unwrap();

    let mut spx_flash = prepared.composed_image.unwrap();
    composer::stamp_descriptor_into_image(
        &mut spx_flash,
        oversized_spx_m4p2.descriptor_offset(),
        oversized_spx_m4p2.as_bytes(),
        false,
    )
    .unwrap();
    let spx_report = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: &spx_flash,
        image_bytes: None,
        krr_bytes: Some(krot.as_bytes()),
        expected_rotr_fingerprint: None,
        offset: Some(0x1_0000),
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap();
    assert!(
        spx_report
            .to_string()
            .contains("1 of 2 verified (SIGC[1], KFIP[0]) (KRR authorized)"),
        "{spx_report}"
    );
}

#[test]
fn test_host_dynamic_sigc_count_and_oversized_work_buf() {
    use openprot_imgdesc::SIGC_WORK_WORDS;
    use zerocopy::FromBytes;
    use zerocopy::IntoBytes;

    let mut flash = vec![0xFFu8; 0x3_0000];
    flash[0x0000..0x1_0000].fill(0x61);
    flash[0x2_0000..0x3_0000].fill(0x62);

    let prepared = ImgDescBuilder::from_json_str(STANDARD_LAYOUT_JSON, None)
        .unwrap()
        .prepare(Some(&flash), true)
        .unwrap();

    // 1. Build IMGC with 17 distinct P-256 SIGCs (> MAX_STREAMED_SIGCS = 16):
    let mut sb = SignedImgDescBuilder::new(prepared.unsigned.clone());
    let mut last_ec_priv = [0u8; 32];
    for idx in 1u8..=17 {
        let mut ec_priv = [0u8; 32];
        ec_priv[31] = 80 + idx;
        last_ec_priv = ec_priv;
        let signer = LocalSoftwareSigner::from_key_bytes(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Some(&ec_priv),
            None,
        )
        .unwrap();
        sb = sb.add_signature_with_signer(&signer).unwrap();
    }
    let seventeen_sigcs = sb.build().unwrap();

    // Self-consistent verification passes with all 17 SIGCs:
    let self_report = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: seventeen_sigcs.as_bytes(),
        image_bytes: Some(&flash),
        krr_bytes: None,
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap();
    assert_eq!(self_report.sigc_count, 17);
    assert!(
        self_report.to_string().contains("all 17 verified"),
        "{self_report}"
    );

    // KRR authorizing ONLY the 17th key (index 16) passes via dynamic authorized Vec:
    let (x17, y17) = p256_public_from_private(&last_ec_priv).unwrap();
    let mut p256_fp_in = Vec::from(x17);
    p256_fp_in.extend_from_slice(&y17);
    let krot_17 = RecordBuilder::new()
        .version(2)
        .image_vendor("GOOGLE")
        .image_family("TESTFAM")
        .add_fingerprint(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Algorithm::P256,
            sha256(&p256_fp_in),
        )
        .build_unsigned()
        .unwrap();
    let krr_report = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: seventeen_sigcs.as_bytes(),
        image_bytes: Some(&flash),
        krr_bytes: Some(krot_17.as_bytes()),
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap();
    assert!(
        krr_report
            .to_string()
            .contains("1 of 17 verified (SIGC[16], KFIP[0]) (KRR authorized)"),
        "{krr_report}"
    );

    // 2. Forward-compatible extension-padded M4P2 SIGC exceeding 4 KiB (SIGC_WORK_WORDS):
    let mut ec_priv = [0u8; 32];
    ec_priv[31] = 109;
    let mldsa_seed = [0xB7u8; 32];
    let m4p2_signer = LocalSoftwareSigner::from_key_bytes(
        crypto_rust_proto::KeyDomain::PayloadProd,
        Some(&ec_priv),
        Some(&mldsa_seed),
    )
    .unwrap();
    let m4p2_signed = SignedImgDescBuilder::new(prepared.unsigned.clone())
        .add_signature_with_signer(&m4p2_signer)
        .unwrap()
        .build()
        .unwrap();

    // Append a 128-word unknown extension child TLV ("EXTN") inside the M4P2 SIGC so the
    // single SIGC exceeds 4 KiB (SIGC_WORK_WORDS * 4 = 4096 bytes):
    let mut imgc_words: Vec<u32> = <[u32]>::ref_from_bytes(m4p2_signed.as_bytes())
        .unwrap()
        .to_vec();
    let imgd_words_len = prepared.unsigned.as_bytes().len() / 4;
    let sigc_hdr_idx = 2 + imgd_words_len;
    let ext_payload_words: u16 = 128;
    let ext_total_words: u32 = 2 + u32::from(ext_payload_words);
    imgc_words.push(u32::from_le_bytes(*b"EXTN"));
    imgc_words.push(u32::from(ext_payload_words));
    imgc_words.extend(std::iter::repeat_n(
        0xA5A5_5A5Au32,
        usize::from(ext_payload_words),
    ));
    imgc_words[sigc_hdr_idx + 1] += ext_total_words;
    imgc_words[1] += ext_total_words;
    let sigc_total_words = 2 + (imgc_words[sigc_hdr_idx + 1] as usize);
    assert!(sigc_total_words > SIGC_WORK_WORDS);

    // Self-consistent host verification succeeds on the > 4 KiB M4P2 SIGC:
    let ext_self = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: imgc_words.as_bytes(),
        image_bytes: Some(&flash),
        krr_bytes: None,
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap();
    assert!(
        ext_self.to_string().contains("all 1 verified"),
        "{ext_self}"
    );

    // KRR host verification also succeeds on the > 4 KiB M4P2 SIGC:
    let (mx, my) = p256_public_from_private(&ec_priv).unwrap();
    let mut mldsa_pk = [0u8; MLDSA44_PUBLIC_KEY_LEN];
    mldsa44_pub_from_seed(&mldsa_seed, &mut mldsa_pk).unwrap();
    let m4p2_fp = hybrid_m4p2_fingerprint_le(&mx, &my, &mldsa_pk);
    let krot_m4p2 = RecordBuilder::new()
        .version(2)
        .image_vendor("GOOGLE")
        .image_family("TESTFAM")
        .add_fingerprint(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Algorithm::HybridP256Mldsa,
            m4p2_fp,
        )
        .build_unsigned()
        .unwrap();
    let ext_krr = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: imgc_words.as_bytes(),
        image_bytes: Some(&flash),
        krr_bytes: Some(krot_m4p2.as_bytes()),
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap();
    assert!(
        ext_krr
            .to_string()
            .contains("1 of 1 verified (SIGC[0], KFIP[0]) (KRR authorized)"),
        "{ext_krr}"
    );
}

#[test]
fn test_seventeen_m4p2_sigcs_exceed_64kib_and_verify() {
    let mut flash = vec![0xFFu8; 0x4_0000];
    flash[0x0000..0x1_0000].fill(0x33);
    flash[0x3_0000..0x4_0000].fill(0x44);

    let json = r#"{
        "identifier": "ImageDescriptor",
        "descriptor_offset": "0x00010000",
        "flash_size": "0x00040000",
        "version": {
            "security_version": 1,
            "image_vendor": "GOOGLE",
            "image_family": "TESTFAM",
            "image_domain": "PROD",
            "image_timestamp": 1760000000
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
                "size": "0x00020000",
                "measurement_group": 0,
                "version": 1,
                "flags": { "write_protect": true }
            },
            {
                "name": "APP_TXT",
                "offset": "0x00030000",
                "size": "0x00010000",
                "measurement_group": 1,
                "version": 1,
                "flags": { "measure": true, "write_protect": true }
            }
        ]
    }"#;

    let prepared = ImgDescBuilder::from_json_str(json, None)
        .unwrap()
        .prepare(Some(&flash), true)
        .unwrap();

    let mut sb = SignedImgDescBuilder::new(prepared.unsigned.clone());
    for idx in 1u8..=17 {
        let mut ec_priv = [0u8; 32];
        ec_priv[31] = 100 + idx;
        let mldsa_seed = [idx; 32];
        let signer = LocalSoftwareSigner::from_key_bytes(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Some(&ec_priv),
            Some(&mldsa_seed),
        )
        .unwrap();
        sb = sb.add_signature_with_signer(&signer).unwrap();
    }
    let signed = sb.build().unwrap();
    assert!(
        signed.as_bytes().len() > 65_536,
        "expected 17 M4P2 SIGCs > 64 KiB, got {} bytes",
        signed.as_bytes().len()
    );

    let report = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: signed.as_bytes(),
        image_bytes: Some(&flash),
        krr_bytes: None,
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap();
    assert_eq!(report.sigc_count, 17);
    assert!(report.to_string().contains("all 17 verified"), "{report}");
}

#[test]
fn test_decoy_shadowing_skipped_and_sub_image_descriptor_verify_flag() {
    let mut flash = vec![0xFFu8; 0x3_0000];
    flash[0x2_0000..0x3_0000].fill(0x77);

    let prepared = ImgDescBuilder::from_json_str(STANDARD_LAYOUT_JSON, None)
        .unwrap()
        .prepare(Some(&flash), true)
        .unwrap();
    let mut ec_priv = [0u8; 32];
    ec_priv[31] = 51;
    let signer = LocalSoftwareSigner::from_key_bytes(
        crypto_rust_proto::KeyDomain::PayloadProd,
        Some(&ec_priv),
        None,
    )
    .unwrap();
    let signed = prepared.sign_with(&signer).unwrap();

    // Place a malformed decoy IMGC+IMGD+SIGC header at offset 0x0000 (inside unmeasured-here? No,
    // RO_BOOT IS measured, so recompute IMGD with the decoy bytes in RO_BOOT!).
    let mut base_with_decoy = vec![0xFFu8; 0x3_0000];
    base_with_decoy[0x2_0000..0x3_0000].fill(0x77);
    let mut decoy = vec![0u8; 64];
    decoy[0..4].copy_from_slice(b"IMGC");
    decoy[4..8].copy_from_slice(&14u32.to_le_bytes()); // 14 words = 56 bytes payload
    decoy[8..12].copy_from_slice(b"IMGD");
    decoy[12..16].copy_from_slice(&6u32.to_le_bytes()); // truncated/bogus IMGD payload
    decoy[16..32].copy_from_slice(openprot_imgdesc::IMG_DESCRIPTOR_MAGIC);
    decoy[40..44].copy_from_slice(b"SIGC");
    decoy[44..48].copy_from_slice(&2u32.to_le_bytes());
    base_with_decoy[..decoy.len()].copy_from_slice(&decoy);

    let decoy_prepared = ImgDescBuilder::from_json_str(STANDARD_LAYOUT_JSON, None)
        .unwrap()
        .prepare(Some(&base_with_decoy), true)
        .unwrap();
    let decoy_signed = decoy_prepared.sign_with(&signer).unwrap();
    let mut decoy_stamped = decoy_prepared.composed_image.unwrap();
    composer::stamp_descriptor_into_image(
        &mut decoy_stamped,
        decoy_signed.descriptor_offset(),
        decoy_signed.as_bytes(),
        false,
    )
    .unwrap();
    let decoy_report = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: &decoy_stamped,
        image_bytes: None,
        krr_bytes: None,
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap();
    assert_eq!(decoy_report.descriptor_offset, 0x0001_0000);
    assert!(
        decoy_report
            .to_string()
            .contains("Descriptor Offset: 0x00010000"),
        "{decoy_report}"
    );

    // SubImgDescriptor verification: rejected by default, accepted with allow_sub_image_descriptor = true.
    let sub_json = r#"{
        "identifier": "SubImgDescriptor",
        "descriptor_offset": "0x00000200",
        "flash_size": "0x00010000",
        "descriptor_alignment": "0x200",
        "version": {
            "security_version": 1,
            "image_vendor": "GOOGLE",
            "image_family": "TESTFAM",
            "image_domain": "PROD",
            "image_timestamp": 1760000000
        },
        "regions": [
            {
                "name": "SUBDESC",
                "offset": "0x00000000",
                "size": "0x00010000",
                "measurement_group": 0,
                "version": 1,
                "flags": {}
            }
        ]
    }"#;
    let sub_prep = ImgDescBuilder::from_json_str(sub_json, None)
        .unwrap()
        .prepare(None, true)
        .unwrap();
    let sub_signed = sub_prep.sign_with(&signer).unwrap();
    let mut sub_img = sub_prep.composed_image.unwrap();
    composer::stamp_descriptor_into_image(
        &mut sub_img,
        sub_signed.descriptor_offset(),
        sub_signed.as_bytes(),
        false,
    )
    .unwrap();

    // Default options reject SubImgDescriptor:
    let strict_no_sub = ValidationOptions {
        descriptor_alignment: 0x200,
        ..Default::default()
    };
    let no_sub_err = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: &sub_img,
        image_bytes: None,
        krr_bytes: None,
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: strict_no_sub,
    })
    .unwrap_err();
    assert!(
        format!("{no_sub_err:#}").contains("No valid ImageDescriptor"),
        "{no_sub_err:#}"
    );

    // Auto-scan with descriptor_alignment = 0x200 (and default 4 KiB region_alignment) finds 0x200:
    let sub_opts = ValidationOptions {
        descriptor_alignment: 0x200,
        allow_sub_image_descriptor: true,
        ..Default::default()
    };
    let sub_report = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: &sub_img,
        image_bytes: None,
        krr_bytes: None,
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: sub_opts,
    })
    .unwrap();
    assert_eq!(sub_report.descriptor_offset, 0x0000_0200);
    assert!(
        sub_report
            .to_string()
            .contains("Descriptor Offset: 0x00000200"),
        "{sub_report}"
    );
    let _ = signed;
}

#[test]
fn test_attach_rejects_corrupted_cross_descriptor_and_wrong_domain_sigc() {
    let mut flash = vec![0xFFu8; 0x3_0000];
    flash[0x0000..0x1_0000].fill(0x11);
    flash[0x2_0000..0x3_0000].fill(0x22);

    let prep_a = ImgDescBuilder::from_json_str(STANDARD_LAYOUT_JSON, None)
        .unwrap()
        .prepare(Some(&flash), false)
        .unwrap();
    let other_json =
        STANDARD_LAYOUT_JSON.replace("\"security_version\": 5", "\"security_version\": 6");
    let prep_b = ImgDescBuilder::from_json_str(&other_json, None)
        .unwrap()
        .prepare(Some(&flash), false)
        .unwrap();

    let mut ec_priv = [0u8; 32];
    ec_priv[31] = 89;
    let prod_signer = LocalSoftwareSigner::from_key_bytes(
        crypto_rust_proto::KeyDomain::PayloadProd,
        Some(&ec_priv),
        None,
    )
    .unwrap();
    let dev_signer = LocalSoftwareSigner::from_key_bytes(
        crypto_rust_proto::KeyDomain::PayloadDev,
        Some(&ec_priv),
        None,
    )
    .unwrap();

    // 1. Corrupted SIGC rejected by default, accepted with skip_signature_verification(true):
    let mut bad_sigc = prod_signer
        .sign_to_sigc_bytes(prep_a.unsigned.as_bytes())
        .unwrap();
    let last = bad_sigc.len() - 1;
    bad_sigc[last] ^= 0xFF;
    let corrupt_err = SignedImgDescBuilder::new(prep_a.unsigned.clone())
        .add_raw_sigc_bytes(&bad_sigc)
        .unwrap()
        .build()
        .unwrap_err();
    assert!(
        format!("{corrupt_err:#}").contains("InvalidEcdsaSignature"),
        "{corrupt_err:#}"
    );
    assert!(
        SignedImgDescBuilder::new(prep_a.unsigned.clone())
            .skip_signature_verification(true)
            .add_raw_sigc_bytes(&bad_sigc)
            .unwrap()
            .build()
            .is_ok()
    );

    // 2. Cross-descriptor SIGC (signed for IMGD B, attached to IMGD A) rejected by default:
    let sigc_b = prod_signer
        .sign_to_sigc_bytes(prep_b.unsigned.as_bytes())
        .unwrap();
    let cross_err = SignedImgDescBuilder::new(prep_a.unsigned.clone())
        .add_raw_sigc_bytes(&sigc_b)
        .unwrap()
        .build()
        .unwrap_err();
    assert!(
        format!("{cross_err:#}").contains("InvalidEcdsaSignature"),
        "{cross_err:#}"
    );

    // 3. Wrong-domain SIGC (DEV key on PROD IMGD) rejected by default:
    let sigc_dev = dev_signer
        .sign_to_sigc_bytes(prep_a.unsigned.as_bytes())
        .unwrap();
    let domain_err = SignedImgDescBuilder::new(prep_a.unsigned.clone())
        .add_raw_sigc_bytes(&sigc_dev)
        .unwrap()
        .build()
        .unwrap_err();
    assert!(
        format!("{domain_err:#}").contains("KeyDomainMismatch"),
        "{domain_err:#}"
    );
}

#[test]
fn test_build_skip_verify_prepare_exported_json_and_unused_mu_flag() {
    let tmp = scratch_dir("build_skip_verify");
    let exported_json_path = tmp.join("exported.json");
    let edited_json_path = tmp.join("edited.json");
    let built_path = tmp.join("built.imgc");
    let prepared_path = tmp.join("prepared.unsigned");
    let pk_path = tmp.join("dummy.pub");
    std::fs::write(&pk_path, [0x42u8; MLDSA44_PUBLIC_KEY_LEN]).unwrap();

    // 1. prepare fails fast if --mldsa-public-key is given without --out-mldsa-mu:
    std::fs::write(&exported_json_path, STANDARD_LAYOUT_JSON).unwrap();
    let unused_pk_err = handle_imgdesc_prepare(ImgDescPrepareArgs {
        config: exported_json_path.to_str().unwrap().to_string(),
        out: Some(prepared_path.to_str().unwrap().to_string()),
        image: None,
        out_image: None,
        out_digest: None,
        mldsa_public_key: Some(pk_path.to_str().unwrap().to_string()),
        out_mldsa_mu: None,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
    })
    .unwrap_err();
    assert!(
        format!("{unused_pk_err:#}").contains("--mldsa-public-key requires --out-mldsa-mu"),
        "{unused_pk_err:#}"
    );

    // 2. Build a signed IMGC, export to JSON, edit security_version (invalidating pre-existing
    //    `signatures`), then verify:
    //    - `imgdesc build` without `--skip-verify` fails on the stale signature.
    //    - `imgdesc build --skip-verify` succeeds.
    //    - `imgdesc prepare` ignores stale `config.signatures` and emits a fresh unsigned IMGD.
    let mut flash = vec![0xFFu8; 0x3_0000];
    flash[0x0000..0x1_0000].fill(0x21);
    flash[0x2_0000..0x3_0000].fill(0x22);
    let mut ec_priv = [0u8; 32];
    ec_priv[31] = 61;
    let signer = LocalSoftwareSigner::from_key_bytes(
        crypto_rust_proto::KeyDomain::PayloadProd,
        Some(&ec_priv),
        None,
    )
    .unwrap();
    let signed = ImgDescBuilder::from_json_str(STANDARD_LAYOUT_JSON, None)
        .unwrap()
        .prepare(Some(&flash), false)
        .unwrap()
        .sign_with(&signer)
        .unwrap();

    let mut cfg = export_imgdesc_json_config(signed.as_bytes()).unwrap();
    assert_eq!(cfg.signatures.len(), 1);
    cfg.version.security_version = 6;
    std::fs::write(
        &edited_json_path,
        serde_json::to_string_pretty(&cfg).unwrap(),
    )
    .unwrap();

    let build_err = handle_imgdesc_build(ImgDescBuildArgs {
        config: edited_json_path.to_str().unwrap().to_string(),
        out: Some(built_path.to_str().unwrap().to_string()),
        image: None,
        out_image: None,
        out_descriptor: None,
        overwrite_descriptor: false,
        skip_verify: false,
        ec_private_key: None,
        mldsa_private_key: None,
        ec_public_key: None,
        ec_signature: None,
        mldsa_public_key: None,
        mldsa_signature: None,
        sigc: vec![],
        key_domain: None,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
    })
    .unwrap_err();
    assert!(
        format!("{build_err:#}").contains("InvalidEcdsaSignature"),
        "{build_err:#}"
    );

    handle_imgdesc_build(ImgDescBuildArgs {
        config: edited_json_path.to_str().unwrap().to_string(),
        out: Some(built_path.to_str().unwrap().to_string()),
        image: None,
        out_image: None,
        out_descriptor: None,
        overwrite_descriptor: false,
        skip_verify: true,
        ec_private_key: None,
        mldsa_private_key: None,
        ec_public_key: None,
        ec_signature: None,
        mldsa_public_key: None,
        mldsa_signature: None,
        sigc: vec![],
        key_domain: None,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
    })
    .unwrap();
    assert!(!std::fs::read(&built_path).unwrap().is_empty());

    handle_imgdesc_prepare(ImgDescPrepareArgs {
        config: edited_json_path.to_str().unwrap().to_string(),
        out: Some(prepared_path.to_str().unwrap().to_string()),
        image: None,
        out_image: None,
        out_digest: None,
        mldsa_public_key: None,
        out_mldsa_mu: None,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
    })
    .unwrap();
    let prep_bytes = std::fs::read(&prepared_path).unwrap();
    assert_eq!(&prep_bytes[0..4], b"IMGD");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn test_krsd_rotr_domain_enforcement_and_fingerprint_pinning() {
    let mut flash = vec![0xFFu8; 0x3_0000];
    flash[0x0000..0x1_0000].fill(0x31);
    flash[0x2_0000..0x3_0000].fill(0x32);

    let mut payload_priv = [0u8; 32];
    payload_priv[31] = 63;
    let payload_signer = LocalSoftwareSigner::from_key_bytes(
        crypto_rust_proto::KeyDomain::PayloadProd,
        Some(&payload_priv),
        None,
    )
    .unwrap();
    let signed = ImgDescBuilder::from_json_str(STANDARD_LAYOUT_JSON, None)
        .unwrap()
        .prepare(Some(&flash), false)
        .unwrap()
        .sign_with(&payload_signer)
        .unwrap();

    let (px, py) = p256_public_from_private(&payload_priv).unwrap();
    let mut fp_in = Vec::from(px);
    fp_in.extend_from_slice(&py);
    let payload_fp = sha256(&fp_in);

    let krot = RecordBuilder::new()
        .version(2)
        .image_vendor("GOOGLE")
        .image_family("TESTFAM")
        .add_fingerprint(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Algorithm::P256,
            payload_fp,
        )
        .build_unsigned()
        .unwrap();

    // 1. KRSD signed by a non-ROTR (PayloadProd) key MUST be rejected:
    let non_rotr_sigc = payload_signer.sign_to_proto(krot.as_bytes()).unwrap();
    let non_rotr_krsd = SignedRecordBuilder::new(krot.clone())
        .add_signature_container(non_rotr_sigc)
        .build()
        .unwrap();
    let non_rotr_err = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: signed.as_bytes(),
        image_bytes: Some(&flash),
        krr_bytes: Some(non_rotr_krsd.as_bytes()),
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap_err();
    assert!(
        format!("{non_rotr_err:#}").contains("KeyDomain::ROTR"),
        "{non_rotr_err:#}"
    );

    // 2. KRSD signed by a ROTR key passes with matching fingerprint pin and fails with wrong pin:
    let mut rotr_priv = [0u8; 32];
    rotr_priv[31] = 67;
    let rotr_signer = LocalSoftwareSigner::from_key_bytes(
        crypto_rust_proto::KeyDomain::Rotr,
        Some(&rotr_priv),
        None,
    )
    .unwrap();
    let (rx, ry) = p256_public_from_private(&rotr_priv).unwrap();
    let mut rotr_fp_in = Vec::from(rx);
    rotr_fp_in.extend_from_slice(&ry);
    let rotr_fp = sha256(&rotr_fp_in);

    let rotr_sigc = rotr_signer.sign_to_proto(krot.as_bytes()).unwrap();
    let rotr_krsd = SignedRecordBuilder::new(krot.clone())
        .add_signature_container(rotr_sigc)
        .build()
        .unwrap();

    let ok_report = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: signed.as_bytes(),
        image_bytes: Some(&flash),
        krr_bytes: Some(rotr_krsd.as_bytes()),
        expected_rotr_fingerprint: Some(rotr_fp),
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap();
    assert!(ok_report.krr_authorized);

    let mut wrong_fp = rotr_fp;
    wrong_fp[0] ^= 0xFF;
    let bad_pin_err = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: signed.as_bytes(),
        image_bytes: Some(&flash),
        krr_bytes: Some(rotr_krsd.as_bytes()),
        expected_rotr_fingerprint: Some(wrong_fp),
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap_err();
    assert!(
        format!("{bad_pin_err:#}").contains("matched expected fingerprint"),
        "{bad_pin_err:#}"
    );

    // 3. Pinning ROTR fingerprint against bare KROT is rejected:
    let krot_pin_err = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: signed.as_bytes(),
        image_bytes: Some(&flash),
        krr_bytes: Some(krot.as_bytes()),
        expected_rotr_fingerprint: Some(rotr_fp),
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap_err();
    assert!(
        format!("{krot_pin_err:#}").contains("requires a signed KRSD"),
        "{krot_pin_err:#}"
    );
}

#[test]
fn test_stamp_rejects_persistent_mismatched_offset_and_large_cr51_area() {
    use zerocopy::IntoBytes;

    let mut flash = vec![0xFFu8; 0x3_0000];
    flash[0x0000..0x1_0000].fill(0x41);
    flash[0x2_0000..0x3_0000].fill(0x42);

    let prepared = ImgDescBuilder::from_json_str(STANDARD_LAYOUT_JSON, None)
        .unwrap()
        .prepare(Some(&flash), true)
        .unwrap();
    let mut ec_priv = [0u8; 32];
    ec_priv[31] = 71;
    let signer = LocalSoftwareSigner::from_key_bytes(
        crypto_rust_proto::KeyDomain::PayloadProd,
        Some(&ec_priv),
        None,
    )
    .unwrap();
    let signed = prepared.sign_with(&signer).unwrap();

    // 1. Mismatched stamp offset vs IMGD.descriptor_offset is rejected:
    let mut img = vec![0xFFu8; 0x3_0000];
    let mismatch_err =
        composer::stamp_descriptor_into_image(&mut img, 0x0000, signed.as_bytes(), true)
            .unwrap_err();
    assert!(
        format!("{mismatch_err:#}").contains("does not match IMGD.descriptor_offset"),
        "{mismatch_err:#}"
    );

    // 2. Multi-sector CR51 header at 0x0 with descriptor_area_size = 0x20000 (128 KiB)
    //    blocks stamping at 0x10000 even with overwrite = true:
    let mut cr51_img = vec![0xFFu8; 0x3_0000];
    cr51_img[0..8].copy_from_slice(b"_IMGDSC_");
    cr51_img[16..20].copy_from_slice(&0x0002_0000u32.to_le_bytes());
    let cr51_err = composer::stamp_descriptor_into_image(
        &mut cr51_img,
        signed.descriptor_offset(),
        signed.as_bytes(),
        true,
    )
    .unwrap_err();
    assert!(format!("{cr51_err:#}").contains("_IMGDSC_"), "{cr51_err:#}");

    // 3. Stamping a descriptor whose only covering REGN has `persistent = true` is rejected:
    let mut persist_words: Vec<u32> = signed
        .as_bytes()
        .as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(u32::from_le_bytes)
        .collect();
    // Flip `persistent` bit (bit 3) on the IMGDESC REGN inside `persist_words`:
    let mut patched_persistent = false;
    for i in 0..persist_words.len().saturating_sub(9) {
        if persist_words[i] == u32::from_le_bytes(*b"REGN") && persist_words[i + 4] == 0x0001_0000 {
            // REGN payload: name(2w), offset(1w), size(1w), meas_group(1w), version(1w), flags(1w)
            persist_words[i + 8] |= 1 << 3;
            patched_persistent = true;
            break;
        }
    }
    assert!(patched_persistent);
    let mut clean_img = vec![0xFFu8; 0x3_0000];
    let persist_err = composer::stamp_descriptor_into_image(
        &mut clean_img,
        0x0001_0000,
        persist_words.as_bytes(),
        false,
    )
    .unwrap_err();
    assert!(
        format!("{persist_err:#}").contains("unmeasured non-persistent REGN"),
        "{persist_err:#}"
    );
}

#[test]
fn test_autoscan_decoy_unaligned_standalone_offset0_boot_only_and_subimg_4b() {
    let mut ec_priv = [0u8; 32];
    ec_priv[31] = 73;
    let signer = LocalSoftwareSigner::from_key_bytes(
        crypto_rust_proto::KeyDomain::PayloadProd,
        Some(&ec_priv),
        None,
    )
    .unwrap();

    // Build a structurally valid decoy IMGC at offset 0x0000 with `descriptor_offset = 0x0`
    // and a corrupted (invalid) signature:
    let decoy_json = r#"{
        "identifier": "ImageDescriptor",
        "descriptor_offset": "0x00000000",
        "flash_size": "0x00030000",
        "version": {
            "security_version": 1,
            "image_vendor": "GOOGLE",
            "image_family": "DECOYFAM",
            "image_domain": "PROD",
            "image_timestamp": 1760000000
        },
        "regions": [
            {
                "name": "DECOY",
                "offset": "0x00000000",
                "size": "0x00010000",
                "measurement_group": 0,
                "version": 1,
                "flags": {}
            }
        ]
    }"#;
    let decoy_prep = ImgDescBuilder::from_json_str(decoy_json, None)
        .unwrap()
        .prepare(None, false)
        .unwrap();
    let mut decoy_sigc = signer
        .sign_to_sigc_bytes(decoy_prep.unsigned.as_bytes())
        .unwrap();
    let last = decoy_sigc.len() - 1;
    decoy_sigc[last] ^= 0xFF;
    let bogus_decoy_imgc = SignedImgDescBuilder::new(decoy_prep.unsigned)
        .skip_signature_verification(true)
        .add_raw_sigc_bytes(&decoy_sigc)
        .unwrap()
        .build()
        .unwrap();

    // Place the structurally valid decoy IMGC at offset 0x0000, build real IMGC at 0x10000:
    let mut flash = vec![0xFFu8; 0x3_0000];
    flash[..bogus_decoy_imgc.as_bytes().len()].copy_from_slice(bogus_decoy_imgc.as_bytes());
    flash[0x2_0000..0x3_0000].fill(0x5A);

    let real_prep = ImgDescBuilder::from_json_str(STANDARD_LAYOUT_JSON, None)
        .unwrap()
        .prepare(Some(&flash), true)
        .unwrap();
    let real_signed = real_prep.sign_with(&signer).unwrap();
    let mut stamped = real_prep.composed_image.unwrap();
    composer::stamp_descriptor_into_image(
        &mut stamped,
        real_signed.descriptor_offset(),
        real_signed.as_bytes(),
        false,
    )
    .unwrap();

    // 1. Auto-scan must skip the valid-looking decoy at 0x0 and verify the real IMGC at 0x10000:
    let report = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: &stamped,
        image_bytes: None,
        krr_bytes: None,
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap();
    assert_eq!(report.descriptor_offset, 0x0001_0000);
    assert_eq!(report.family, "TESTFAM");

    // 2. Unaligned `&buf[1..]` slice must work safely in extractor, scanner, and verifier:
    let mut unaligned = vec![0xAAu8; 1 + stamped.len()];
    unaligned[1..].copy_from_slice(&stamped);
    let unaligned_slice = &unaligned[1..];
    assert!(try_extract_imgc_or_imgd_at(&unaligned_slice[0x1_0000..]).is_some());
    let (scanned_off, _) = scan_flash_for_imgdesc(unaligned_slice).unwrap();
    assert!(scanned_off == 0 || scanned_off == 0x1_0000);
    let unaligned_report = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: unaligned_slice,
        image_bytes: None,
        krr_bytes: None,
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap();
    assert_eq!(unaligned_report.descriptor_offset, 0x0001_0000);

    // 3. Standalone IMGC with explicit `offset: Some(0)` and `image_bytes: None` succeeds
    //    without misclassifying the standalone file as a flash image:
    let standalone_off0 = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: real_signed.as_bytes(),
        image_bytes: None,
        krr_bytes: None,
        expected_rotr_fingerprint: None,
        offset: Some(0),
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap();
    assert_eq!(standalone_off0.descriptor_offset, 0x0001_0000);
    assert!(!standalone_off0.measurements_hashed);

    // 4. `--boot-only` on a descriptor with ONLY deferred groups fails; on mixed groups
    //    reports only the boot-immediate group count (1 of 2):
    let boot_only_mixed = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: &stamped,
        image_bytes: None,
        krr_bytes: None,
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: true,
        validation: ValidationOptions::default(),
    })
    .unwrap();
    assert_eq!(boot_only_mixed.measurement_groups_verified, 1);
    assert_eq!(boot_only_mixed.total_measurement_groups, 2);

    let deferred_only_json = r#"{
        "identifier": "ImageDescriptor",
        "descriptor_offset": "0x00010000",
        "flash_size": "0x00020000",
        "version": {
            "security_version": 1,
            "image_vendor": "GOOGLE",
            "image_family": "DEFFAM",
            "image_domain": "PROD",
            "image_timestamp": 1760000000
        },
        "regions": [
            {
                "name": "APP_DEF",
                "offset": "0x00000000",
                "size": "0x00010000",
                "measurement_group": 1,
                "version": 1,
                "flags": { "measure": true, "measure_deferred": true }
            },
            {
                "name": "IMGDESC",
                "offset": "0x00010000",
                "size": "0x00010000",
                "measurement_group": 0,
                "version": 1,
                "flags": {}
            }
        ]
    }"#;
    let def_flash = vec![0x33u8; 0x2_0000];
    let def_signed = ImgDescBuilder::from_json_str(deferred_only_json, None)
        .unwrap()
        .prepare(Some(&def_flash), false)
        .unwrap()
        .sign_with(&signer)
        .unwrap();
    let boot_only_err = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: def_signed.as_bytes(),
        image_bytes: Some(&def_flash),
        krr_bytes: None,
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: true,
        validation: ValidationOptions::default(),
    })
    .unwrap_err();
    assert!(
        format!("{boot_only_err:#}").contains("No boot-immediate"),
        "{boot_only_err:#}"
    );

    // 5. 4-byte-aligned SubImgDescriptor at offset 0x00000004 is discovered via auto-scan
    //    when allow_sub_image_descriptor = true:
    let sub4_json = r#"{
        "identifier": "SubImgDescriptor",
        "descriptor_offset": "0x00000004",
        "flash_size": "0x00010000",
        "version": {
            "security_version": 1,
            "image_vendor": "GOOGLE",
            "image_family": "SUB4FAM",
            "image_domain": "PROD",
            "image_timestamp": 1760000000
        },
        "regions": [
            {
                "name": "SUBDESC",
                "offset": "0x00000000",
                "size": "0x00010000",
                "measurement_group": 0,
                "version": 1,
                "flags": {}
            }
        ]
    }"#;
    let sub4_prep = ImgDescBuilder::from_json_str(sub4_json, None)
        .unwrap()
        .prepare(None, true)
        .unwrap();
    let sub4_signed = sub4_prep.sign_with(&signer).unwrap();
    let mut sub4_img = sub4_prep.composed_image.unwrap();
    composer::stamp_descriptor_into_image(
        &mut sub4_img,
        0x0000_0004,
        sub4_signed.as_bytes(),
        false,
    )
    .unwrap();
    let sub4_opts = ValidationOptions {
        allow_sub_image_descriptor: true,
        ..Default::default()
    };
    let sub4_report = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: &sub4_img,
        image_bytes: None,
        krr_bytes: None,
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: sub4_opts,
    })
    .unwrap();
    assert_eq!(sub4_report.descriptor_offset, 0x0000_0004);
}

#[test]
fn test_sign_attach_meas_check_atomic_outputs_unknown_child_prepop_digest_and_pb_ambiguity() {
    use protobuf::Serialize as _;
    use zerocopy::IntoBytes;

    let tmp = scratch_dir("cli_builder_hardening");
    let unsigned_path = tmp.join("desc.unsigned");
    let ec_priv_path = tmp.join("ec.priv");
    let bad_img_path = tmp.join("tampered.bin");
    let non_erased_img_path = tmp.join("non_erased.bin");
    let out_sigc_path = tmp.join("should_not_exist.sigc");
    let out_img_path = tmp.join("stamped.bin");

    let mut flash = vec![0xFFu8; 0x3_0000];
    flash[0x0000..0x1_0000].fill(0x12);
    flash[0x2_0000..0x3_0000].fill(0x34);

    let prepared = ImgDescBuilder::from_json_str(STANDARD_LAYOUT_JSON, None)
        .unwrap()
        .prepare(Some(&flash), true)
        .unwrap();
    std::fs::write(&unsigned_path, prepared.unsigned.as_bytes()).unwrap();

    let mut ec_priv = [0u8; 32];
    ec_priv[31] = 79;
    std::fs::write(&ec_priv_path, ec_priv).unwrap();

    // 1. `--in-place` and `--out-image` are mutually exclusive in both sign and attach:
    let conflict_err = handle_imgdesc_sign(ImgDescSignArgs {
        record: unsigned_path.to_str().unwrap().to_string(),
        out: None,
        out_sigc: None,
        ec_private_key: Some(ec_priv_path.to_str().unwrap().to_string()),
        mldsa_private_key: None,
        key_domain: None,
        image: Some(bad_img_path.to_str().unwrap().to_string()),
        out_image: Some(out_img_path.to_str().unwrap().to_string()),
        in_place: true,
        overwrite_descriptor: false,
        skip_verify: false,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
        allow_sub_image_descriptor: false,
    })
    .unwrap_err();
    assert!(
        format!("{conflict_err:#}").contains("--in-place and --out-image cannot be used together"),
        "{conflict_err:#}"
    );

    // 2. sign --image with tampered flash fails MEAS check and does NOT create --out-sigc:
    let mut bad_flash = flash.clone();
    bad_flash[0x0000] ^= 0xFF;
    std::fs::write(&bad_img_path, &bad_flash).unwrap();
    let meas_err = handle_imgdesc_sign(ImgDescSignArgs {
        record: unsigned_path.to_str().unwrap().to_string(),
        out: None,
        out_sigc: Some(out_sigc_path.to_str().unwrap().to_string()),
        ec_private_key: Some(ec_priv_path.to_str().unwrap().to_string()),
        mldsa_private_key: None,
        key_domain: None,
        image: Some(bad_img_path.to_str().unwrap().to_string()),
        out_image: Some(out_img_path.to_str().unwrap().to_string()),
        in_place: false,
        overwrite_descriptor: false,
        skip_verify: false,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
        allow_sub_image_descriptor: false,
    })
    .unwrap_err();
    assert!(
        format!("{meas_err:#}").contains("does not match IMGD measurements"),
        "{meas_err:#}"
    );
    assert!(!out_sigc_path.exists());

    // 3. sign --out-sigc with non-0xFF descriptor region fails with --overwrite-descriptor hint
    //    and leaves ZERO partial --out-sigc file on disk:
    let mut non_erased = flash.clone();
    non_erased[0x1_0000..0x1_0010].fill(0x00);
    std::fs::write(&non_erased_img_path, &non_erased).unwrap();
    let clobber_err = handle_imgdesc_sign(ImgDescSignArgs {
        record: unsigned_path.to_str().unwrap().to_string(),
        out: None,
        out_sigc: Some(out_sigc_path.to_str().unwrap().to_string()),
        ec_private_key: Some(ec_priv_path.to_str().unwrap().to_string()),
        mldsa_private_key: None,
        key_domain: None,
        image: Some(non_erased_img_path.to_str().unwrap().to_string()),
        out_image: Some(out_img_path.to_str().unwrap().to_string()),
        in_place: false,
        overwrite_descriptor: false,
        skip_verify: false,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
        allow_sub_image_descriptor: false,
    })
    .unwrap_err();
    assert!(
        format!("{clobber_err:#}").contains("--overwrite-descriptor"),
        "{clobber_err:#}"
    );
    assert!(!out_sigc_path.exists());

    // 4. SignedImgDescBuilder::from_bytes preserves unknown forward-compatible IMGC child TLVs:
    let signer = LocalSoftwareSigner::from_key_bytes(
        crypto_rust_proto::KeyDomain::PayloadProd,
        Some(&ec_priv),
        None,
    )
    .unwrap();
    let signed = prepared.sign_with(&signer).unwrap();
    let mut words: Vec<u32> = signed
        .as_bytes()
        .as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(u32::from_le_bytes)
        .collect();
    // Append an unknown `EXT1` child TLV (tag + word_len=1 + payload) to IMGC:
    words.push(u32::from_le_bytes(*b"EXT1"));
    words.push(1);
    words.push(0xCAFE_BABE);
    words[1] += 3;

    let appended = SignedImgDescBuilder::from_bytes(words.as_bytes())
        .unwrap()
        .add_signature_with_signer(&signer)
        .unwrap()
        .build()
        .unwrap();
    assert!(
        appended.as_bytes().windows(4).any(|w| w == b"EXT1"),
        "unknown IMGC child TLV must be preserved on signature append"
    );

    // 5. ImgDescBuilder::prepare cross-verifies pre-populated measurement digests against --image:
    let mut exported_cfg = export_imgdesc_json_config(signed.as_bytes()).unwrap();
    exported_cfg.measurements[0].digest = Some("00".repeat(32));
    let stale_digest_err = ImgDescBuilder::from_config(exported_cfg, None)
        .skip_prebuilt_signatures(true)
        .prepare(Some(&flash), false)
        .err()
        .expect("stale pre-populated digest must be rejected when --image is provided");
    assert!(
        format!("{stale_digest_err:#}").contains("does not match image/region bytes"),
        "{stale_digest_err:#}"
    );

    // 6. Protobuf dual-parse rejects ambiguous payload carrying both ImageDescriptor body
    //    and ImageDescriptorContainer.descriptor (even with 0 signatures):
    //    Use an ASCII-only inner descriptor so field 1 bytes are valid UTF-8 and both
    //    `ImageDescriptor::parse` and `ImageDescriptorContainer::parse` succeed.
    let desc_msg = protobuf::proto!(imgdesc_rust_proto::ImageDescriptor {
        identifier: "ImageDescriptor",
    });
    let container_msg = protobuf::proto!(imgdesc_rust_proto::ImageDescriptorContainer {
        descriptor: desc_msg,
    });
    let mut ambiguous_pb = container_msg.serialize().unwrap();
    let body_msg = protobuf::proto!(imgdesc_rust_proto::ImageDescriptor {
        version: imgdesc_rust_proto::PayloadVersion {
            security_version: 2,
            image_vendor: identity_rust_proto::ImageVendor { name: "GOOGLE" },
            image_family: identity_rust_proto::ImageFamily { name: "OTHER" },
            image_domain: imgdesc_rust_proto::ImageDomain::Prod,
            image_timestamp: imgdesc_rust_proto::Timestamp { lo: 2, hi: 0 },
        },
    });
    ambiguous_pb.extend_from_slice(&body_msg.serialize().unwrap());
    let ambig_err = imgdesc_config_from_protobuf_bytes(&ambiguous_pb).unwrap_err();
    assert!(
        format!("{ambig_err:#}").contains("Ambiguous protobuf payload"),
        "{ambig_err:#}"
    );

    // 7. P-384 protobuf PublicKey reports "not yet supported" instead of "missing":
    let p384_desc = protobuf::proto!(imgdesc_rust_proto::ImageDescriptor {
        identifier: "ImageDescriptor",
        descriptor_offset: 0x0001_0000,
        version: imgdesc_rust_proto::PayloadVersion {
            security_version: 1,
            image_vendor: identity_rust_proto::ImageVendor { name: "GOOGLE" },
            image_family: identity_rust_proto::ImageFamily { name: "TESTFAM" },
            image_domain: imgdesc_rust_proto::ImageDomain::Prod,
            image_timestamp: imgdesc_rust_proto::Timestamp { lo: 1, hi: 0 },
        },
        public_key: [protobuf::proto!(crypto_rust_proto::PublicKey {
            key_domain: crypto_rust_proto::KeyDomain::PayloadProd,
            p384: crypto_rust_proto::P384PublicMaterial {
                x: vec![0x11; 48],
                y: vec![0x22; 48],
            },
        })],
    });
    let p384_err = imgdesc_config_from_protobuf_bytes(&p384_desc.serialize().unwrap()).unwrap_err();
    assert!(
        format!("{p384_err:#}").contains("not yet supported"),
        "{p384_err:#}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
