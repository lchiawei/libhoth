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

//! End-to-end host workflow, crypto, TWCH, and KRR tests for `tlvtool imgdesc`.

use super::*;
use crate::builder::RecordBuilder;
use crate::cli::*;
use crate::crypto::Algorithm;
use crate::crypto::MLDSA44_PUBLIC_KEY_LEN;
use crate::crypto::MLDSA44_SIGNATURE_LEN;
use crate::crypto::P384_SCALAR_BYTES;
use crate::crypto::le_bytes;
use crate::crypto::mldsa44_pub_from_seed;
use crate::crypto::mldsa44_sign_imgd;
use crate::crypto::mldsa44_sign_mu;
use crate::crypto::p384_public_from_private;
use crate::crypto::p384_sign;
use crate::crypto::sha256;
use crate::crypto::sha384;
use base64::Engine as _;
use openprot_imgdesc::ValidationOptions;
use openprot_tlv::TlvBuilder;
use openprot_tlv::TlvData;
use proto::crypto::PublicKeyExt;
use proto::crypto::PublicKeyKeyMaterial;
use proto::crypto::SignatureContainerExt;
use proto::crypto::SignatureExt;
use proto::crypto::SignatureSignature;
use proto::imgdesc::ImageDescriptorContainerExt;
use proto::key_rotation::SignedDescriptorExt;
use std::path::PathBuf;
use zerocopy::IntoBytes;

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

fn p384_scalar(last_byte: u8) -> [u8; P384_SCALAR_BYTES] {
    let mut priv_be = [0u8; P384_SCALAR_BYTES];
    priv_be[P384_SCALAR_BYTES - 1] = last_byte;
    priv_be
}

fn hybrid_m4p3_material_le(
    x_le: &[u8; P384_SCALAR_BYTES],
    y_le: &[u8; P384_SCALAR_BYTES],
    mldsa_pk: &[u8; MLDSA44_PUBLIC_KEY_LEN],
) -> Vec<u8> {
    let mut material = Vec::with_capacity(2 * P384_SCALAR_BYTES + MLDSA44_PUBLIC_KEY_LEN);
    material.extend_from_slice(x_le);
    material.extend_from_slice(y_le);
    material.extend_from_slice(mldsa_pk);
    material
}

fn encode_der_integer_from_le_48(le: &[u8; P384_SCALAR_BYTES]) -> Vec<u8> {
    let be = le_bytes(le);
    let first_nz = be
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(P384_SCALAR_BYTES - 1);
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

fn encode_der_p384_sig_from_le(
    r_le: &[u8; P384_SCALAR_BYTES],
    s_le: &[u8; P384_SCALAR_BYTES],
) -> Vec<u8> {
    let mut seq = encode_der_integer_from_le_48(r_le);
    seq.extend_from_slice(&encode_der_integer_from_le_48(s_le));
    let mut der = vec![0x30, seq.len() as u8];
    der.extend_from_slice(&seq);
    der
}

fn encode_spki_pem_p384_from_le(
    x_le: &[u8; P384_SCALAR_BYTES],
    y_le: &[u8; P384_SCALAR_BYTES],
) -> String {
    let x_be = le_bytes(x_le);
    let y_be = le_bytes(y_le);
    // Standard SubjectPublicKeyInfo header for secp384r1 uncompressed point (24 bytes) + 0x04 || X || Y:
    let mut spki = vec![
        0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05,
        0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00, 0x04,
    ];
    spki.extend_from_slice(&x_be);
    spki.extend_from_slice(&y_be);
    format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(&spki)
    )
}

fn default_flash() -> Vec<u8> {
    let mut flash = vec![0xFFu8; 0x3_0000];
    flash[0x0000..0x1_0000].fill(0x31);
    flash[0x2_0000..0x3_0000].fill(0x32);
    flash
}

fn build_krsd_m4p3(
    krot_bytes: &[u8],
    rotr_ec_priv: &[u8; P384_SCALAR_BYTES],
    rotr_mldsa_seed: &[u8; 32],
    key_domain: crypto_rust_proto::KeyDomain,
) -> (Vec<u8>, [u8; 32]) {
    let krot_sha384 = sha384(krot_bytes).unwrap();
    let ((r_le, s_le), (x_le, y_le)) = p384_sign(rotr_ec_priv, &krot_sha384).unwrap();
    let (mldsa_pk, mldsa_sig) = mldsa44_sign_imgd(rotr_mldsa_seed, krot_bytes).unwrap();
    let sigc_proto = protobuf::proto!(crypto_rust_proto::SignatureContainer {
        public_key: crypto_rust_proto::PublicKey {
            key_domain: key_domain,
            hybrid_p384_mldsa: crypto_rust_proto::HybridP384MlDsa44PublicMaterial {
                x: x_le.to_vec(),
                y: y_le.to_vec(),
                mldsa: mldsa_pk.to_vec(),
            },
        },
        signature: crypto_rust_proto::Signature {
            hybrid_p384_mldsa: crypto_rust_proto::HybridP384MlDsa44Signature {
                r: r_le.to_vec(),
                s: s_le.to_vec(),
                mldsa: mldsa_sig.to_vec(),
            },
        },
    });
    let sigc_words = openprot_tlv_proto_conv::message_to_tlv(
        key_rotation_descriptor::descriptor_set(),
        &sigc_proto,
    )
    .unwrap();
    let krot_tlv = TlvData::overlay_bytes(krot_bytes).unwrap();
    let krot_item = krot_tlv
        .iter::<proto::key_rotation::Descriptor>()
        .next()
        .unwrap();
    let sigc_tlv = TlvData::overlay(&sigc_words);
    let sigc_item = sigc_tlv
        .iter::<proto::crypto::SignatureContainer>()
        .next()
        .unwrap();
    let mut buf = vec![0u32; 2048];
    let (_, mut krsd) = TlvBuilder::new::<proto::key_rotation::SignedDescriptor>(&mut buf).unwrap();
    krsd.add_copy(&krot_item).unwrap();
    krsd.add_copy(&sigc_item).unwrap();
    let krsd_bytes = krsd.finish().into_bytes(&buf).unwrap().to_vec();
    let fp = sha256(&hybrid_m4p3_material_le(&x_le, &y_le, &mldsa_pk));
    (krsd_bytes, fp)
}

#[test]
fn test_one_step_build_matches_three_phase_m4p3_and_detached_attach() {
    let tmp = scratch_dir("one_vs_three_m4p3");
    let layout = tmp.join("layout.json");
    let base_img = tmp.join("base.bin");
    let ec_priv_path = tmp.join("ec_p384.priv");
    let mldsa_priv_path = tmp.join("mldsa.seed");

    let one_step_img = tmp.join("one_step.bin");
    let one_step_desc = tmp.join("one_step.imgc");
    let one_step_detached_img = tmp.join("one_step_detached.bin");
    let one_step_detached_desc = tmp.join("one_step_detached.imgc");

    let prep_img = tmp.join("prep.bin");
    let unsigned_desc = tmp.join("prep.imgd");
    let sha256_path = tmp.join("prep.sha256");
    let sha384_path = tmp.join("prep.sha384");
    let detached_sigc = tmp.join("detached.sigc");
    let three_phase_img = tmp.join("three_phase.bin");
    let three_phase_desc = tmp.join("three_phase.imgc");

    std::fs::write(&layout, STANDARD_LAYOUT_JSON).unwrap();
    std::fs::write(&base_img, default_flash()).unwrap();
    std::fs::write(&ec_priv_path, p384_scalar(41)).unwrap();
    std::fs::write(&mldsa_priv_path, [0x44u8; 32]).unwrap();

    // 1-step build with explicit --alg m4p3:
    handle_imgdesc_build(ImgDescBuildArgs {
        config: layout.to_str().unwrap().to_string(),
        out: None,
        image: Some(base_img.to_str().unwrap().to_string()),
        out_image: Some(one_step_img.to_str().unwrap().to_string()),
        out_descriptor: Some(one_step_desc.to_str().unwrap().to_string()),
        overwrite_descriptor: false,
        skip_verify: false,
        alg: Some("m4p3".to_string()),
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
        out_digest: Some(sha256_path.to_str().unwrap().to_string()),
        out_sha384_digest: Some(sha384_path.to_str().unwrap().to_string()),
        mldsa_public_key: None,
        out_mldsa_mu: None,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
    })
    .unwrap();
    let raw_imgd = std::fs::read(&unsigned_desc).unwrap();
    assert_eq!(std::fs::read(&sha256_path).unwrap(), sha256(&raw_imgd));
    assert_eq!(
        std::fs::read(&sha384_path).unwrap(),
        sha384(&raw_imgd).unwrap()
    );

    handle_imgdesc_sign(ImgDescSignArgs {
        record: unsigned_desc.to_str().unwrap().to_string(),
        out: None,
        out_sigc: Some(detached_sigc.to_str().unwrap().to_string()),
        alg: Some("m4p3".to_string()),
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
        alg: None,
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
        alg: None,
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

    assert_eq!(
        std::fs::read(&one_step_detached_desc).unwrap(),
        std::fs::read(&three_phase_desc).unwrap()
    );
    assert_eq!(
        std::fs::read(&one_step_detached_img).unwrap(),
        std::fs::read(&three_phase_img).unwrap()
    );
    assert_eq!(
        UnsignedImgDesc::from_file(&one_step_desc)
            .unwrap()
            .as_bytes(),
        raw_imgd.as_slice()
    );

    for img_path in [&one_step_img, &three_phase_img] {
        let rep = handle_imgdesc_verify(ImgDescVerifyArgs {
            file: img_path.to_str().unwrap().to_string(),
            image: None,
            offset: None,
            krr: None,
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
        .unwrap();
        assert!(rep.contains("PASSED"), "{rep}");
    }
}

#[test]
fn test_raw_96byte_be_p384_and_mldsa44_attach_and_verify() {
    let tmp = scratch_dir("raw_96be_p384");
    let layout = tmp.join("layout.json");
    let base_img = tmp.join("base.bin");
    let unsigned_desc = tmp.join("imgd.unsigned");
    let ec_pub_path = tmp.join("p384.pub");
    let ec_sig_path = tmp.join("p384.sig");
    let ec_sig_le_path = tmp.join("p384_wrong_le.sig");
    let mldsa_pub_path = tmp.join("mldsa.pub");
    let mldsa_sig_path = tmp.join("mldsa.sig");
    let signed_desc = tmp.join("imgc.signed");

    std::fs::write(&layout, STANDARD_LAYOUT_JSON).unwrap();
    std::fs::write(&base_img, default_flash()).unwrap();

    handle_imgdesc_prepare(ImgDescPrepareArgs {
        config: layout.to_str().unwrap().to_string(),
        out: Some(unsigned_desc.to_str().unwrap().to_string()),
        image: Some(base_img.to_str().unwrap().to_string()),
        out_image: None,
        out_digest: None,
        out_sha384_digest: None,
        mldsa_public_key: None,
        out_mldsa_mu: None,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
    })
    .unwrap();

    let unsigned = UnsignedImgDesc::from_file(&unsigned_desc).unwrap();
    let ec_priv = p384_scalar(53);
    let mldsa_seed = [0x61u8; 32];
    let ((r_le, s_le), (x_le, y_le)) = p384_sign(&ec_priv, unsigned.imgd_sha384()).unwrap();
    let (mldsa_pk, mldsa_sig) = mldsa44_sign_imgd(&mldsa_seed, unsigned.as_bytes()).unwrap();

    let mut pub_be = Vec::with_capacity(96);
    pub_be.extend_from_slice(&le_bytes(&x_le));
    pub_be.extend_from_slice(&le_bytes(&y_le));
    let mut sig_be = Vec::with_capacity(96);
    sig_be.extend_from_slice(&le_bytes(&r_le));
    sig_be.extend_from_slice(&le_bytes(&s_le));
    let mut sig_le_wrong = Vec::with_capacity(96);
    sig_le_wrong.extend_from_slice(&r_le);
    sig_le_wrong.extend_from_slice(&s_le);

    std::fs::write(&ec_pub_path, &pub_be).unwrap();
    std::fs::write(&ec_sig_path, &sig_be).unwrap();
    std::fs::write(&ec_sig_le_path, &sig_le_wrong).unwrap();
    std::fs::write(&mldsa_pub_path, mldsa_pk).unwrap();
    std::fs::write(&mldsa_sig_path, mldsa_sig).unwrap();

    // Attaching wrong-endian LE signature must fail verification!
    assert!(
        handle_imgdesc_attach(ImgDescAttachArgs {
            record: unsigned_desc.to_str().unwrap().to_string(),
            out: Some(signed_desc.to_str().unwrap().to_string()),
            alg: Some("m4p3".to_string()),
            ec_public_key: Some(ec_pub_path.to_str().unwrap().to_string()),
            ec_signature: Some(ec_sig_le_path.to_str().unwrap().to_string()),
            mldsa_public_key: Some(mldsa_pub_path.to_str().unwrap().to_string()),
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
        .is_err()
    );

    // Attaching big-endian 96B P-384 pub/sig + ML-DSA-44 succeeds and stores LE on wire:
    handle_imgdesc_attach(ImgDescAttachArgs {
        record: unsigned_desc.to_str().unwrap().to_string(),
        out: Some(signed_desc.to_str().unwrap().to_string()),
        alg: Some("m4p3".to_string()),
        ec_public_key: Some(ec_pub_path.to_str().unwrap().to_string()),
        ec_signature: Some(ec_sig_path.to_str().unwrap().to_string()),
        mldsa_public_key: Some(mldsa_pub_path.to_str().unwrap().to_string()),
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

    let imgc_bytes = std::fs::read(&signed_desc).unwrap();
    let tlv = TlvData::overlay_bytes(&imgc_bytes).unwrap();
    let imgc = tlv
        .iter::<proto::imgdesc::ImageDescriptorContainer>()
        .next()
        .unwrap();
    let sigc = imgc.signature().next().unwrap();
    match (
        sigc.public_key().unwrap().key_material().unwrap(),
        sigc.signature().unwrap().signature().unwrap(),
    ) {
        (PublicKeyKeyMaterial::HybridP384Mldsa(pk), SignatureSignature::HybridP384Mldsa(sig)) => {
            assert_eq!(pk.data.x.as_bytes(), &x_le);
            assert_eq!(pk.data.y.as_bytes(), &y_le);
            assert_eq!(sig.data.r.as_bytes(), &r_le);
            assert_eq!(sig.data.s.as_bytes(), &s_le);
        }
        _ => panic!("expected HybridP384Mldsa SIGC on wire"),
    }

    let rep = handle_imgdesc_verify(ImgDescVerifyArgs {
        file: signed_desc.to_str().unwrap().to_string(),
        image: Some(base_img.to_str().unwrap().to_string()),
        offset: None,
        krr: None,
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
    .unwrap();
    assert!(rep.contains("PASSED"), "{rep}");
}

#[test]
fn test_der_p384_sig_and_spki_pem_with_mldsa44_attach_end_to_end() {
    let tmp = scratch_dir("der_spki_p384");
    let layout = tmp.join("layout.json");
    let base_img = tmp.join("base.bin");
    let unsigned_desc = tmp.join("imgd.unsigned");
    let spki_pem_path = tmp.join("p384_spki.pem");
    let der_sig_path = tmp.join("p384.der");
    let mldsa_pub_path = tmp.join("mldsa.pub");
    let mldsa_sig_path = tmp.join("mldsa.sig");
    let signed_desc = tmp.join("imgc.signed");

    std::fs::write(&layout, STANDARD_LAYOUT_JSON).unwrap();
    std::fs::write(&base_img, default_flash()).unwrap();

    handle_imgdesc_prepare(ImgDescPrepareArgs {
        config: layout.to_str().unwrap().to_string(),
        out: Some(unsigned_desc.to_str().unwrap().to_string()),
        image: Some(base_img.to_str().unwrap().to_string()),
        out_image: None,
        out_digest: None,
        out_sha384_digest: None,
        mldsa_public_key: None,
        out_mldsa_mu: None,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
    })
    .unwrap();

    let unsigned = UnsignedImgDesc::from_file(&unsigned_desc).unwrap();
    let ec_priv = p384_scalar(77);
    let mldsa_seed = [0x82u8; 32];
    let ((r_le, s_le), (x_le, y_le)) = p384_sign(&ec_priv, unsigned.imgd_sha384()).unwrap();
    let (mldsa_pk, mldsa_sig) = mldsa44_sign_imgd(&mldsa_seed, unsigned.as_bytes()).unwrap();

    std::fs::write(&spki_pem_path, encode_spki_pem_p384_from_le(&x_le, &y_le)).unwrap();
    std::fs::write(&der_sig_path, encode_der_p384_sig_from_le(&r_le, &s_le)).unwrap();
    std::fs::write(&mldsa_pub_path, mldsa_pk).unwrap();
    std::fs::write(&mldsa_sig_path, mldsa_sig).unwrap();

    handle_imgdesc_attach(ImgDescAttachArgs {
        record: unsigned_desc.to_str().unwrap().to_string(),
        out: Some(signed_desc.to_str().unwrap().to_string()),
        alg: Some("m4p3".to_string()),
        ec_public_key: Some(spki_pem_path.to_str().unwrap().to_string()),
        ec_signature: Some(der_sig_path.to_str().unwrap().to_string()),
        mldsa_public_key: Some(mldsa_pub_path.to_str().unwrap().to_string()),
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

    let rep = handle_imgdesc_verify(ImgDescVerifyArgs {
        file: signed_desc.to_str().unwrap().to_string(),
        image: Some(base_img.to_str().unwrap().to_string()),
        offset: None,
        krr: None,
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
    .unwrap();
    assert!(rep.contains("PASSED"), "{rep}");
}

#[test]
fn test_standalone_ml44_prepare_mu_attach_roundtrip_and_kfip_krr() {
    let tmp = scratch_dir("ml44_mu");
    let layout = tmp.join("layout.json");
    let base_img = tmp.join("base.bin");
    let unsigned_desc = tmp.join("imgd.unsigned");
    let mu_path = tmp.join("imgd.mu");
    let mldsa_pub_path = tmp.join("mldsa.pub");
    let mldsa_sig_path = tmp.join("mldsa.sig");
    let signed_desc = tmp.join("imgc.signed");
    let krr_path = tmp.join("krr.krot");

    std::fs::write(&layout, STANDARD_LAYOUT_JSON).unwrap();
    std::fs::write(&base_img, default_flash()).unwrap();

    let seed = [0xA7u8; 32];
    let mut mldsa_pk = [0u8; MLDSA44_PUBLIC_KEY_LEN];
    mldsa44_pub_from_seed(&seed, &mut mldsa_pk).unwrap();
    std::fs::write(&mldsa_pub_path, mldsa_pk).unwrap();

    handle_imgdesc_prepare(ImgDescPrepareArgs {
        config: layout.to_str().unwrap().to_string(),
        out: Some(unsigned_desc.to_str().unwrap().to_string()),
        image: Some(base_img.to_str().unwrap().to_string()),
        out_image: None,
        out_digest: None,
        out_sha384_digest: None,
        mldsa_public_key: Some(mldsa_pub_path.to_str().unwrap().to_string()),
        out_mldsa_mu: Some(mu_path.to_str().unwrap().to_string()),
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
    })
    .unwrap();

    let mu: [u8; 64] = std::fs::read(&mu_path).unwrap().try_into().unwrap();
    let mut sig = [0u8; MLDSA44_SIGNATURE_LEN];
    mldsa44_sign_mu(&seed, &mu, &mut sig).unwrap();
    std::fs::write(&mldsa_sig_path, sig).unwrap();

    handle_imgdesc_attach(ImgDescAttachArgs {
        record: unsigned_desc.to_str().unwrap().to_string(),
        out: Some(signed_desc.to_str().unwrap().to_string()),
        alg: Some("ml44".to_string()),
        ec_public_key: None,
        ec_signature: None,
        mldsa_public_key: Some(mldsa_pub_path.to_str().unwrap().to_string()),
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

    let krot = RecordBuilder::new()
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
    std::fs::write(&krr_path, krot.as_bytes()).unwrap();

    let rep = handle_imgdesc_verify(ImgDescVerifyArgs {
        file: signed_desc.to_str().unwrap().to_string(),
        image: Some(base_img.to_str().unwrap().to_string()),
        offset: None,
        krr: Some(krr_path.to_str().unwrap().to_string()),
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
    .unwrap();
    assert!(rep.contains("PASSED") && rep.contains("KFIP[0]"), "{rep}");
}

#[test]
fn test_krr_sha2_256_and_sha2_384_kfip_and_iddg() {
    let tmp = scratch_dir("krr_sha256_sha384");
    let layout = tmp.join("layout.json");
    let base_img = tmp.join("base.bin");
    let signed_desc = tmp.join("imgc.signed");

    let flash = default_flash();
    std::fs::write(&layout, STANDARD_LAYOUT_JSON).unwrap();
    std::fs::write(&base_img, &flash).unwrap();

    let prepared = ImgDescBuilder::from_file(&layout)
        .unwrap()
        .prepare(Some(&flash), false)
        .unwrap();
    let ec_priv = p384_scalar(83);
    let mldsa_seed = [0x91u8; 32];
    let signer = LocalSoftwareSigner::from_key_bytes(
        crypto_rust_proto::KeyDomain::PayloadProd,
        Some(&ec_priv),
        Some(&mldsa_seed),
    )
    .unwrap();
    let signed = prepared.sign_with(&signer).unwrap();
    std::fs::write(&signed_desc, signed.as_bytes()).unwrap();

    let (x_le, y_le) = p384_public_from_private(&ec_priv).unwrap();
    let mut mldsa_pk = [0u8; MLDSA44_PUBLIC_KEY_LEN];
    mldsa44_pub_from_seed(&mldsa_seed, &mut mldsa_pk).unwrap();
    let mat = hybrid_m4p3_material_le(&x_le, &y_le, &mldsa_pk);
    let fp256 = sha256(&mat);
    let fp384 = sha384(&mat).unwrap();

    let cases = [
        (
            "kfip_256",
            protobuf::proto!(key_rotation_rust_proto::Descriptor {
                version: 2,
                image_vendor: identity_rust_proto::ImageVendor { name: "GOOGLE" },
                image_family: identity_rust_proto::ImageFamily { name: "TESTFAM" },
                fingerprint: [crypto_rust_proto::KeyFingerprint {
                    key_domain: crypto_rust_proto::KeyDomain::PayloadProd,
                    hybrid_p384_mldsa: crypto_rust_proto::HybridP384MlDsa44Fingerprint {
                        sha2_256: crypto_rust_proto::Sha2_256Digest {
                            data: fp256.to_vec(),
                        },
                    },
                }],
            }),
            "KFIP[0]",
        ),
        (
            "kfip_384",
            protobuf::proto!(key_rotation_rust_proto::Descriptor {
                version: 2,
                image_vendor: identity_rust_proto::ImageVendor { name: "GOOGLE" },
                image_family: identity_rust_proto::ImageFamily { name: "TESTFAM" },
                fingerprint: [crypto_rust_proto::KeyFingerprint {
                    key_domain: crypto_rust_proto::KeyDomain::PayloadProd,
                    hybrid_p384_mldsa: crypto_rust_proto::HybridP384MlDsa44Fingerprint {
                        sha2_384: crypto_rust_proto::Sha2_384Digest {
                            data: fp384.to_vec(),
                        },
                    },
                }],
            }),
            "KFIP[0]",
        ),
        (
            "iddg_256",
            protobuf::proto!(key_rotation_rust_proto::Descriptor {
                version: 2,
                image_vendor: identity_rust_proto::ImageVendor { name: "GOOGLE" },
                image_family: identity_rust_proto::ImageFamily { name: "TESTFAM" },
                img_descriptor_digest: [key_rotation_rust_proto::ImgDescriptorDigest {
                    sha2_256: crypto_rust_proto::Sha2_256Digest {
                        data: signed.imgd_digest().to_vec(),
                    },
                }],
            }),
            "IDDG",
        ),
        (
            "iddg_384",
            protobuf::proto!(key_rotation_rust_proto::Descriptor {
                version: 2,
                image_vendor: identity_rust_proto::ImageVendor { name: "GOOGLE" },
                image_family: identity_rust_proto::ImageFamily { name: "TESTFAM" },
                img_descriptor_digest: [key_rotation_rust_proto::ImgDescriptorDigest {
                    sha2_384: crypto_rust_proto::Sha2_384Digest {
                        data: signed.imgd_sha384().to_vec(),
                    },
                }],
            }),
            "IDDG",
        ),
    ];

    for (name, krot_proto, expected_label) in cases {
        let krot_words = openprot_tlv_proto_conv::message_to_tlv(
            key_rotation_descriptor::descriptor_set(),
            &krot_proto,
        )
        .unwrap();
        let krr_path = tmp.join(format!("{name}.krot"));
        std::fs::write(&krr_path, krot_words.as_bytes()).unwrap();
        let rep = handle_imgdesc_verify(ImgDescVerifyArgs {
            file: signed_desc.to_str().unwrap().to_string(),
            image: Some(base_img.to_str().unwrap().to_string()),
            offset: None,
            krr: Some(krr_path.to_str().unwrap().to_string()),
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
        .unwrap();
        assert!(
            rep.contains("PASSED") && rep.contains(expected_label),
            "{name}: {rep}"
        );
    }
}

#[test]
fn test_twch_json_prepare_sign_m4p3_verify_inspect_and_byte_identical_rebuild() {
    let tmp = scratch_dir("twch_roundtrip");
    let layout = tmp.join("twch_layout.json");
    let base_img = tmp.join("base.bin");
    let ec_priv_path = tmp.join("ec_p384.priv");
    let mldsa_priv_path = tmp.join("mldsa.seed");
    let unsigned_desc = tmp.join("imgd.unsigned");
    let signed_desc = tmp.join("imgc.signed");
    let exported_json_path = tmp.join("exported.json");
    let rebuilt_unsigned = tmp.join("rebuilt.unsigned");
    let rebuilt_signed = tmp.join("rebuilt.signed");

    let twch_json = r#"{
        "identifier": "ImageDescriptor",
        "descriptor_offset": "0x00010000",
        "flash_size": "0x00030000",
        "version": {
            "security_version": 9,
            "image_vendor": "GOOGLE",
            "image_family": "TESTFAM",
            "image_domain": "PROD",
            "image_timestamp": 1760000000,
            "image_version": "twch-1.0.0"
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
            }
        ],
        "target_watchdog": {
            "initial_delay_seconds": 12,
            "watchdog_timeout_seconds": 60,
            "hold_in_reset_microseconds": 10000,
            "disarm_after_seconds": 300
        }
    }"#;

    std::fs::write(&layout, twch_json).unwrap();
    std::fs::write(&base_img, default_flash()).unwrap();
    std::fs::write(&ec_priv_path, p384_scalar(67)).unwrap();
    std::fs::write(&mldsa_priv_path, [0x5Cu8; 32]).unwrap();

    handle_imgdesc_prepare(ImgDescPrepareArgs {
        config: layout.to_str().unwrap().to_string(),
        out: Some(unsigned_desc.to_str().unwrap().to_string()),
        image: Some(base_img.to_str().unwrap().to_string()),
        out_image: None,
        out_digest: None,
        out_sha384_digest: None,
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
        out: Some(signed_desc.to_str().unwrap().to_string()),
        out_sigc: None,
        alg: Some("m4p3".to_string()),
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

    let rep = handle_imgdesc_verify(ImgDescVerifyArgs {
        file: signed_desc.to_str().unwrap().to_string(),
        image: Some(base_img.to_str().unwrap().to_string()),
        offset: None,
        krr: None,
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
    .unwrap();
    assert!(rep.contains("PASSED"), "{rep}");

    let exported_json = handle_inspect(InspectArgs {
        file: signed_desc.to_str().unwrap().to_string(),
        offset: None,
        scan_flash: false,
        format: Some("json".to_string()),
    })
    .unwrap();
    assert!(exported_json.contains("\"target_watchdog\""));
    assert!(exported_json.contains("\"disarm_after_seconds\": 300"));
    std::fs::write(&exported_json_path, &exported_json).unwrap();

    // Rebuild unsigned IMGD via prepare (skip_prebuilt_signatures) and signed IMGC via build:
    handle_imgdesc_prepare(ImgDescPrepareArgs {
        config: exported_json_path.to_str().unwrap().to_string(),
        out: Some(rebuilt_unsigned.to_str().unwrap().to_string()),
        image: None,
        out_image: None,
        out_digest: None,
        out_sha384_digest: None,
        mldsa_public_key: None,
        out_mldsa_mu: None,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
    })
    .unwrap();
    assert_eq!(
        std::fs::read(&rebuilt_unsigned).unwrap(),
        std::fs::read(&unsigned_desc).unwrap()
    );

    handle_imgdesc_build(ImgDescBuildArgs {
        config: exported_json_path.to_str().unwrap().to_string(),
        out: Some(rebuilt_signed.to_str().unwrap().to_string()),
        image: None,
        out_image: None,
        out_descriptor: None,
        overwrite_descriptor: false,
        skip_verify: false,
        alg: None,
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
    assert_eq!(
        std::fs::read(&rebuilt_signed).unwrap(),
        std::fs::read(&signed_desc).unwrap()
    );
}

#[test]
fn test_reject_standalone_p384_p256_and_m4p2_in_verify_and_cli() {
    let tmp = scratch_dir("reject_legacy_algs");
    let layout = tmp.join("layout.json");
    let base_img = tmp.join("base.bin");
    let ec_priv_path = tmp.join("ec_p384.priv");
    let mldsa_priv_path = tmp.join("mldsa.seed");
    let unsigned_desc = tmp.join("imgd.unsigned");

    let flash = default_flash();
    std::fs::write(&layout, STANDARD_LAYOUT_JSON).unwrap();
    std::fs::write(&base_img, &flash).unwrap();
    let ec_priv = p384_scalar(91);
    let mldsa_seed = [0x3Au8; 32];
    std::fs::write(&ec_priv_path, ec_priv).unwrap();
    std::fs::write(&mldsa_priv_path, mldsa_seed).unwrap();

    let prepared = ImgDescBuilder::from_file(&layout)
        .unwrap()
        .prepare(Some(&flash), false)
        .unwrap();
    std::fs::write(&unsigned_desc, prepared.unsigned.as_bytes()).unwrap();

    let ((r_le, s_le), (x_le, y_le)) =
        p384_sign(&ec_priv, prepared.unsigned.imgd_sha384()).unwrap();
    let (mldsa_pk, mldsa_sig) =
        mldsa44_sign_imgd(&mldsa_seed, prepared.unsigned.as_bytes()).unwrap();

    // Build IMGC containers with standalone P384, P256, and M4P2 SIGCs (bypassing builder check)
    // and verify that `verify_imgdesc_bytes` rejects every one with UnsupportedCryptoAlgorithm.
    let legacy_sigcs = [
        (
            "P384",
            protobuf::proto!(crypto_rust_proto::SignatureContainer {
                public_key: crypto_rust_proto::PublicKey {
                    key_domain: crypto_rust_proto::KeyDomain::PayloadProd,
                    p384: crypto_rust_proto::P384PublicMaterial {
                        x: x_le.to_vec(),
                        y: y_le.to_vec(),
                    },
                },
                signature: crypto_rust_proto::Signature {
                    p384: crypto_rust_proto::P384Signature {
                        r: r_le.to_vec(),
                        s: s_le.to_vec(),
                    },
                },
            }),
        ),
        (
            "P256",
            protobuf::proto!(crypto_rust_proto::SignatureContainer {
                public_key: crypto_rust_proto::PublicKey {
                    key_domain: crypto_rust_proto::KeyDomain::PayloadProd,
                    p256: crypto_rust_proto::P256PublicMaterial {
                        x: vec![0x11u8; 32],
                        y: vec![0x22u8; 32],
                    },
                },
                signature: crypto_rust_proto::Signature {
                    p256: crypto_rust_proto::P256Signature {
                        r: vec![0x33u8; 32],
                        s: vec![0x44u8; 32],
                    },
                },
            }),
        ),
        (
            "M4P2",
            protobuf::proto!(crypto_rust_proto::SignatureContainer {
                public_key: crypto_rust_proto::PublicKey {
                    key_domain: crypto_rust_proto::KeyDomain::PayloadProd,
                    hybrid_p256_mldsa: crypto_rust_proto::HybridP256MlDsa44PublicMaterial {
                        x: vec![0x11u8; 32],
                        y: vec![0x22u8; 32],
                        mldsa: mldsa_pk.to_vec(),
                    },
                },
                signature: crypto_rust_proto::Signature {
                    hybrid_p256_mldsa: crypto_rust_proto::HybridP256MlDsa44Signature {
                        r: vec![0x33u8; 32],
                        s: vec![0x44u8; 32],
                        mldsa: mldsa_sig.to_vec(),
                    },
                },
            }),
        ),
    ];

    for (label, sigc_proto) in legacy_sigcs {
        let imgc = SignedImgDescBuilder::new(prepared.unsigned.clone())
            .skip_signature_verification(true)
            .add_signature_container(sigc_proto)
            .build()
            .unwrap();
        let err = verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: imgc.as_bytes(),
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
            matches!(
                err,
                ImgDescError::Validation(
                    openprot_imgdesc::ValidationError::UnsupportedCryptoAlgorithm
                )
            ),
            "{label} should fail with UnsupportedCryptoAlgorithm, got: {err:?}"
        );
    }

    // CLI sign/build must reject standalone EC P-384 and legacy --alg values:
    for bad_alg in ["p256", "p384", "m4p2"] {
        assert!(
            handle_imgdesc_sign(ImgDescSignArgs {
                record: unsigned_desc.to_str().unwrap().to_string(),
                out: None,
                out_sigc: None,
                alg: Some(bad_alg.to_string()),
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
            .is_err()
        );
    }
    assert!(
        handle_imgdesc_sign(ImgDescSignArgs {
            record: unsigned_desc.to_str().unwrap().to_string(),
            out: None,
            out_sigc: None,
            alg: None,
            ec_private_key: Some(ec_priv_path.to_str().unwrap().to_string()),
            mldsa_private_key: None,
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
        .is_err()
    );
}

#[test]
fn test_seventeen_m4p3_sigcs_exceed_64kib_and_verify() {
    let flash = default_flash();
    let prepared = ImgDescBuilder::from_json_str(STANDARD_LAYOUT_JSON, None)
        .unwrap()
        .prepare(Some(&flash), false)
        .unwrap();

    // 17 M4P3 SIGCs (3,968 B each) exceed both 64 KiB and MAX_STREAMED_SIGCS (16).
    // Relax descriptor_offset/region size so the > 64 KiB IMGC fits inside IMGDESC.
    let big_layout = r#"{
        "identifier": "ImageDescriptor",
        "descriptor_offset": "0x00010000",
        "flash_size": "0x00030000",
        "version": {
            "security_version": 5,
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
            }
        ]
    }"#;
    let big_prepared = ImgDescBuilder::from_json_str(big_layout, None)
        .unwrap()
        .prepare(Some(&flash), true)
        .unwrap();
    let _ = prepared;

    let mut sb = SignedImgDescBuilder::new(big_prepared.unsigned.clone());
    for i in 1u8..=17 {
        let ec_priv = p384_scalar(i);
        let mldsa_seed = [i.wrapping_mul(11); 32];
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
        "17 M4P3 SIGCs should exceed 64 KiB, got {} bytes",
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
}

#[test]
fn test_streaming_oversized_spx_krr_fallback_and_krsd_rotr_pinning() {
    let flash = default_flash();
    let prepared = ImgDescBuilder::from_json_str(STANDARD_LAYOUT_JSON, None)
        .unwrap()
        .prepare(Some(&flash), false)
        .unwrap();

    // SIGC[0]: oversized > 7.9 KiB SPX+ SIGC; SIGC[1]: valid M4P3 SIGC authorized via KRSD.
    let spx_sigc = protobuf::proto!(crypto_rust_proto::SignatureContainer {
        public_key: crypto_rust_proto::PublicKey {
            key_domain: crypto_rust_proto::KeyDomain::PayloadProd,
            slhdsa: crypto_rust_proto::SlhDsaPublicMaterial {
                slhdsa: vec![0x5Au8; 32],
            },
        },
        signature: crypto_rust_proto::Signature {
            slhdsa: crypto_rust_proto::SlhDsaSignature {
                slhdsa: vec![0xA5u8; 7856],
            },
        },
    });
    let payload_ec = p384_scalar(29);
    let payload_mldsa = [0x6Bu8; 32];
    let payload_signer = LocalSoftwareSigner::from_key_bytes(
        crypto_rust_proto::KeyDomain::PayloadProd,
        Some(&payload_ec),
        Some(&payload_mldsa),
    )
    .unwrap();
    let payload_sigc_proto = payload_signer
        .sign_to_proto(prepared.unsigned.as_bytes())
        .unwrap();
    let signed = SignedImgDescBuilder::new(prepared.unsigned.clone())
        .skip_signature_verification(true)
        .add_signature_container(spx_sigc)
        .add_signature_container(payload_sigc_proto)
        .build()
        .unwrap();

    let (x_le, y_le) = p384_public_from_private(&payload_ec).unwrap();
    let mut mldsa_pk = [0u8; MLDSA44_PUBLIC_KEY_LEN];
    mldsa44_pub_from_seed(&payload_mldsa, &mut mldsa_pk).unwrap();
    let payload_fp = sha256(&hybrid_m4p3_material_le(&x_le, &y_le, &mldsa_pk));

    let krot = RecordBuilder::new()
        .version(2)
        .image_vendor("GOOGLE")
        .image_family("TESTFAM")
        .add_fingerprint(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Algorithm::HybridP384Mldsa,
            payload_fp,
        )
        .build_unsigned()
        .unwrap();

    let rotr_ec = p384_scalar(99);
    let rotr_mldsa = [0xC3u8; 32];
    let (krsd_rotr, rotr_fp) = build_krsd_m4p3(
        krot.as_bytes(),
        &rotr_ec,
        &rotr_mldsa,
        crypto_rust_proto::KeyDomain::Rotr,
    );
    let (krsd_non_rotr, _) = build_krsd_m4p3(
        krot.as_bytes(),
        &rotr_ec,
        &rotr_mldsa,
        crypto_rust_proto::KeyDomain::PayloadProd,
    );

    // Non-ROTR KRSD must be rejected:
    assert!(
        verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: signed.as_bytes(),
            image_bytes: Some(&flash),
            krr_bytes: Some(&krsd_non_rotr),
            expected_rotr_fingerprint: None,
            offset: None,
            flash_size: None,
            boot_only: false,
            validation: ValidationOptions::default(),
        })
        .is_err()
    );

    // ROTR KRSD with matching pin succeeds via 1-of-N fallback skipping oversized SPX+ SIGC[0]:
    let rep = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: signed.as_bytes(),
        image_bytes: Some(&flash),
        krr_bytes: Some(&krsd_rotr),
        expected_rotr_fingerprint: Some(rotr_fp),
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap();
    assert_eq!(rep.krr_trust_mode, Some(KrrTrustMode::KrsdRotrPinned));
    assert!(rep.to_string().contains("fingerprint pinned"), "{rep}");
    assert_eq!(rep.verified_sigc_index, 1);
    assert_eq!(rep.verified_key_index, 0);

    // Dual-signed transitional [M4P2, M4P3] KRSD must pass 1-of-N ROTR verification!
    let m4p2_rotr_sigc = protobuf::proto!(crypto_rust_proto::SignatureContainer {
        public_key: crypto_rust_proto::PublicKey {
            key_domain: crypto_rust_proto::KeyDomain::Rotr,
            hybrid_p256_mldsa: crypto_rust_proto::HybridP256MlDsa44PublicMaterial {
                x: vec![0x11u8; 32],
                y: vec![0x22u8; 32],
                mldsa: vec![0x33u8; MLDSA44_PUBLIC_KEY_LEN],
            },
        },
        signature: crypto_rust_proto::Signature {
            hybrid_p256_mldsa: crypto_rust_proto::HybridP256MlDsa44Signature {
                r: vec![0x44u8; 32],
                s: vec![0x55u8; 32],
                mldsa: vec![0x66u8; MLDSA44_SIGNATURE_LEN],
            },
        },
    });
    let m4p2_words = openprot_tlv_proto_conv::message_to_tlv(
        key_rotation_descriptor::descriptor_set(),
        &m4p2_rotr_sigc,
    )
    .unwrap();
    let krsd_tlv = TlvData::overlay_bytes(&krsd_rotr).unwrap();
    let krsd_item = krsd_tlv
        .iter::<proto::key_rotation::SignedDescriptor>()
        .next()
        .unwrap();
    let krot_item = krsd_item.descriptor().unwrap();
    let m4p3_sigc_item = krsd_item.signature().next().unwrap();
    let m4p2_tlv = TlvData::overlay(&m4p2_words);
    let m4p2_sigc_item = m4p2_tlv
        .iter::<proto::crypto::SignatureContainer>()
        .next()
        .unwrap();
    let mut dual_krsd_buf = vec![0u32; 4096];
    let (_, mut dual_krsd) =
        TlvBuilder::new::<proto::key_rotation::SignedDescriptor>(&mut dual_krsd_buf).unwrap();
    dual_krsd.add_copy(&krot_item).unwrap();
    dual_krsd.add_copy(&m4p2_sigc_item).unwrap();
    dual_krsd.add_copy(&m4p3_sigc_item).unwrap();
    let dual_krsd_bytes = dual_krsd
        .finish()
        .into_bytes(&dual_krsd_buf)
        .unwrap()
        .to_vec();

    let dual_pinned = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: signed.as_bytes(),
        image_bytes: Some(&flash),
        krr_bytes: Some(&dual_krsd_bytes),
        expected_rotr_fingerprint: Some(rotr_fp),
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap();
    assert_eq!(
        dual_pinned.krr_trust_mode,
        Some(KrrTrustMode::KrsdRotrPinned)
    );
    let dual_unpinned = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: signed.as_bytes(),
        image_bytes: Some(&flash),
        krr_bytes: Some(&dual_krsd_bytes),
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: ValidationOptions::default(),
    })
    .unwrap();
    assert_eq!(
        dual_unpinned.krr_trust_mode,
        Some(KrrTrustMode::KrsdRotrUnpinned)
    );
    assert!(
        dual_unpinned.to_string().contains("UNPINNED"),
        "{dual_unpinned}"
    );

    // Wrong ROTR fingerprint pin fails:
    let mut wrong_pin = rotr_fp;
    wrong_pin[0] ^= 0xFF;
    assert!(
        verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: signed.as_bytes(),
            image_bytes: Some(&flash),
            krr_bytes: Some(&krsd_rotr),
            expected_rotr_fingerprint: Some(wrong_pin),
            offset: None,
            flash_size: None,
            boot_only: false,
            validation: ValidationOptions::default(),
        })
        .is_err()
    );
}

#[test]
fn test_cr51_guard_subimg_4b_decoy_skip_and_atomic_outputs() {
    let tmp = scratch_dir("cr51_subimg_atomic");
    let sub_layout = r#"{
        "identifier": "SubImgDescriptor",
        "descriptor_offset": "0x00001004",
        "flash_size": "0x00003000",
        "version": {
            "security_version": 1,
            "image_vendor": "GOOGLE",
            "image_family": "SUBFAM",
            "image_domain": "PROD",
            "image_timestamp": 1760000000
        },
        "regions": [
            {
                "name": "SUB_CODE",
                "offset": "0x00000000",
                "size": "0x00001000",
                "measurement_group": 1,
                "version": 1,
                "flags": { "measure": true }
            },
            {
                "name": "SUB_DESC",
                "offset": "0x00001000",
                "size": "0x00002000",
                "measurement_group": 0,
                "version": 1,
                "flags": {}
            }
        ]
    }"#;
    let mut sub_flash = vec![0xFFu8; 0x3000];
    sub_flash[..0x1000].fill(0x7E);

    let sub_prep = ImgDescBuilder::from_json_str(sub_layout, None)
        .unwrap()
        .prepare(Some(&sub_flash), true)
        .unwrap();
    let signer = LocalSoftwareSigner::from_key_bytes(
        crypto_rust_proto::KeyDomain::PayloadProd,
        None,
        Some(&[0x4Cu8; 32]),
    )
    .unwrap();
    let sub_signed = sub_prep.sign_with(&signer).unwrap();
    let mut stamped = sub_prep.composed_image.unwrap();
    stamp_descriptor_into_image(
        &mut stamped,
        sub_signed.descriptor_offset(),
        sub_signed.as_bytes(),
        false,
    )
    .unwrap();

    // Without allow_sub_image_descriptor, verify rejects SubImgDescriptor:
    assert!(
        verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: &stamped,
            image_bytes: None,
            krr_bytes: None,
            expected_rotr_fingerprint: None,
            offset: None,
            flash_size: None,
            boot_only: false,
            validation: ValidationOptions::default(),
        })
        .is_err()
    );

    // With allow_sub_image_descriptor = true, 4-byte-aligned scan finds and verifies SubImgDescriptor:
    let sub_opts = ValidationOptions {
        allow_sub_image_descriptor: true,
        ..ValidationOptions::default()
    };
    let rep = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: &stamped,
        image_bytes: None,
        krr_bytes: None,
        expected_rotr_fingerprint: None,
        offset: None,
        flash_size: None,
        boot_only: false,
        validation: sub_opts,
    })
    .unwrap();
    assert_eq!(rep.descriptor_offset, 0x1004);

    // Atomic output guard: sign with mismatched --image leaves no output files on disk!
    let unsigned_path = tmp.join("sub.unsigned");
    let bad_img_path = tmp.join("bad_sub.bin");
    let mldsa_seed_path = tmp.join("seed.bin");
    let out_signed = tmp.join("should_not_exist.signed");
    let out_sigc = tmp.join("should_not_exist.sigc");
    let out_img = tmp.join("should_not_exist.bin");

    std::fs::write(&unsigned_path, sub_prep.unsigned.as_bytes()).unwrap();
    let mut bad_flash = sub_flash.clone();
    bad_flash[0] ^= 0xFF;
    std::fs::write(&bad_img_path, &bad_flash).unwrap();
    std::fs::write(&mldsa_seed_path, [0x4Cu8; 32]).unwrap();

    assert!(
        handle_imgdesc_sign(ImgDescSignArgs {
            record: unsigned_path.to_str().unwrap().to_string(),
            out: Some(out_signed.to_str().unwrap().to_string()),
            out_sigc: Some(out_sigc.to_str().unwrap().to_string()),
            alg: Some("ml44".to_string()),
            ec_private_key: None,
            mldsa_private_key: Some(mldsa_seed_path.to_str().unwrap().to_string()),
            key_domain: None,
            image: Some(bad_img_path.to_str().unwrap().to_string()),
            out_image: Some(out_img.to_str().unwrap().to_string()),
            in_place: false,
            overwrite_descriptor: false,
            skip_verify: false,
            descriptor_alignment: None,
            region_alignment: None,
            write_protect_alignment: None,
            max_imgd_size: None,
            allow_non_ascii_names: false,
            allow_sub_image_descriptor: true,
        })
        .is_err()
    );
    assert!(!out_signed.exists());
    assert!(!out_sigc.exists());
    assert!(!out_img.exists());

    // Even with --skip-verify, mismatched --image measurements must still fail before stamping!
    assert!(
        handle_imgdesc_sign(ImgDescSignArgs {
            record: unsigned_path.to_str().unwrap().to_string(),
            out: Some(out_signed.to_str().unwrap().to_string()),
            out_sigc: Some(out_sigc.to_str().unwrap().to_string()),
            alg: Some("ml44".to_string()),
            ec_private_key: None,
            mldsa_private_key: Some(mldsa_seed_path.to_str().unwrap().to_string()),
            key_domain: None,
            image: Some(bad_img_path.to_str().unwrap().to_string()),
            out_image: Some(out_img.to_str().unwrap().to_string()),
            in_place: false,
            overwrite_descriptor: false,
            skip_verify: true,
            descriptor_alignment: None,
            region_alignment: None,
            write_protect_alignment: None,
            max_imgd_size: None,
            allow_non_ascii_names: false,
            allow_sub_image_descriptor: true,
        })
        .is_err()
    );
    assert!(!out_signed.exists());
    assert!(!out_sigc.exists());
    assert!(!out_img.exists());

    // CR51 coexistence at offset 0x0000 (matching descriptor_offset == 0, 4 KiB area)
    // allows stamping IMGD at 0x1004, while CR51 at 0x1000 blocks stamping even with overwrite.
    let mut cr51_coexist = sub_flash.clone();
    cr51_coexist[..8].copy_from_slice(b"_IMGDSC_");
    cr51_coexist[12..16].copy_from_slice(&0u32.to_le_bytes());
    cr51_coexist[16..20].copy_from_slice(&0x1000u32.to_le_bytes());
    stamp_descriptor_into_image(
        &mut cr51_coexist,
        sub_signed.descriptor_offset(),
        sub_signed.as_bytes(),
        false,
    )
    .unwrap();
    assert_eq!(&cr51_coexist[..8], b"_IMGDSC_");

    let mut cr51_overlap = sub_flash;
    cr51_overlap[0x1000..0x1008].copy_from_slice(b"_IMGDSC_");
    assert!(
        stamp_descriptor_into_image(
            &mut cr51_overlap,
            sub_signed.descriptor_offset(),
            sub_signed.as_bytes(),
            true,
        )
        .is_err()
    );
}

#[test]
fn test_krr_sign_m4p2_krsd_authorizes_imgdesc_unpinned_and_pinned() {
    use crate::cli::ImgDescVerifyArgs;
    use crate::cli::SignArgs;
    use crate::cli::handle_imgdesc_verify;
    use crate::cli::handle_sign;
    use crate::crypto::from_hex;
    use crate::crypto::mldsa44_pub_from_seed;
    use crate::crypto::to_hex;

    let tmp = scratch_dir("krr_sign_m4p2_e2e");
    let layout_json = r#"{
        "identifier": "ImageDescriptor",
        "descriptor_offset": "0x00010000",
        "flash_size": "0x00020000",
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
                "offset": "0x00010000",
                "size": "0x00010000",
                "measurement_group": 0,
                "version": 1,
                "flags": { "write_protect": true }
            }
        ]
    }"#;

    let payload_seed = [0x88u8; 32];
    let mut payload_pk = [0u8; MLDSA44_PUBLIC_KEY_LEN];
    mldsa44_pub_from_seed(&payload_seed, &mut payload_pk).unwrap();
    let payload_fp = sha256(&payload_pk);
    assert_eq!(
        to_hex(&payload_fp),
        "0b9e79b95322340c10f92ff533a5767c09441aa276de403237506e9abad48330"
    );

    let prepared = ImgDescBuilder::from_json_str(layout_json, None)
        .unwrap()
        .prepare(None, false)
        .unwrap();
    let payload_signer = LocalSoftwareSigner::from_key_bytes(
        crypto_rust_proto::KeyDomain::PayloadProd,
        None,
        Some(&payload_seed),
    )
    .unwrap();
    let signed_imgc = prepared.sign_with(&payload_signer).unwrap();
    let imgc_path = tmp.join("payload.imgc");
    std::fs::write(&imgc_path, signed_imgc.as_bytes()).unwrap();

    // Build unsigned KROT v2 authorizing the payload ML-DSA-44 key.
    let krot = RecordBuilder::new()
        .version(2)
        .image_vendor("GOOGLE")
        .image_family("TESTFAM")
        .add_fingerprint(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Algorithm::Mldsa,
            payload_fp,
        )
        .build_unsigned()
        .unwrap();
    assert_eq!(
        to_hex(&sha256(krot.as_bytes())),
        "fea2cd6f363ab1af1fccd32932a4c8042d64b2014a57709489d256ed1b69d2a1"
    );
    let krot_path = tmp.join("krr.unsigned");
    std::fs::write(&krot_path, krot.as_bytes()).unwrap();

    // Real NIST P-256 public key and ECDSA-SHA256 signature (big-endian X||Y, r||s)
    // over the deterministic KROT bytes above, paired with a real ML-DSA-44 signature.
    let p256_pub_be = from_hex(
        "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6\
         7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
    )
    .unwrap();
    let p256_sig_be = from_hex(
        "e0b291fe230796d0c7b1d9aff8a06b495fbf34b74384a978150eefc94ccf5865\
         361f8f7c0521bbb4726b8c5eca93fbefa9c7d04df419b6cde3257649554782ba",
    )
    .unwrap();
    let (rotr_mldsa_pk, rotr_mldsa_sig) =
        mldsa44_sign_imgd(&[0x77u8; 32], krot.as_bytes()).unwrap();

    let ec_pub_path = tmp.join("rotr_p256.pub");
    let ec_sig_path = tmp.join("rotr_p256.sig");
    let mldsa_pub_path = tmp.join("rotr_mldsa.pub");
    let mldsa_sig_path = tmp.join("rotr_mldsa.sig");
    let krsd_path = tmp.join("krr_m4p2.signed");
    std::fs::write(&ec_pub_path, &p256_pub_be).unwrap();
    std::fs::write(&ec_sig_path, &p256_sig_be).unwrap();
    std::fs::write(&mldsa_pub_path, rotr_mldsa_pk).unwrap();
    std::fs::write(&mldsa_sig_path, rotr_mldsa_sig).unwrap();

    // Sign via upstream `tlvtool krr sign` CLI handler (`handle_sign` -> `SignedRecordBuilder`).
    let sign_out = handle_sign(SignArgs {
        record: krot_path.to_str().unwrap().to_string(),
        out: Some(krsd_path.to_str().unwrap().to_string()),
        ec_public_key: ec_pub_path.to_str().unwrap().to_string(),
        mldsa_public_key: mldsa_pub_path.to_str().unwrap().to_string(),
        ec_signature: ec_sig_path.to_str().unwrap().to_string(),
        mldsa_signature: mldsa_sig_path.to_str().unwrap().to_string(),
        expected_otp_fingerprint: None,
    })
    .unwrap();
    let rotr_fp_hex = sign_out
        .lines()
        .find_map(|line| line.split("Target RoT OTP FP  : ").nth(1))
        .expect("krr sign output must include Target RoT OTP FP")
        .trim()
        .to_string();
    assert_eq!(rotr_fp_hex.len(), 64, "{rotr_fp_hex}");

    // Verify via `tlvtool imgdesc verify --krr` (unpinned).
    let unpinned_out = handle_imgdesc_verify(ImgDescVerifyArgs {
        file: imgc_path.to_str().unwrap().to_string(),
        image: None,
        offset: None,
        krr: Some(krsd_path.to_str().unwrap().to_string()),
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
    .unwrap();
    assert!(
        unpinned_out.contains("ImageDescriptor verification PASSED"),
        "{unpinned_out}"
    );
    assert!(unpinned_out.contains("UNPINNED"), "{unpinned_out}");

    // Verify via `tlvtool imgdesc verify --krr --expected-rotr-fingerprint` (pinned).
    let pinned_out = handle_imgdesc_verify(ImgDescVerifyArgs {
        file: imgc_path.to_str().unwrap().to_string(),
        image: None,
        offset: None,
        krr: Some(krsd_path.to_str().unwrap().to_string()),
        expected_rotr_fingerprint: Some(rotr_fp_hex.clone()),
        flash_size: None,
        boot_only: false,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
        allow_sub_image_descriptor: false,
    })
    .unwrap();
    assert!(
        pinned_out.contains("ImageDescriptor verification PASSED"),
        "{pinned_out}"
    );
    assert!(pinned_out.contains("fingerprint pinned"), "{pinned_out}");

    // Wrong ROTR fingerprint pin must fail closed.
    let wrong_pin = "ff".repeat(32);
    assert_ne!(wrong_pin, rotr_fp_hex);
    assert!(
        handle_imgdesc_verify(ImgDescVerifyArgs {
            file: imgc_path.to_str().unwrap().to_string(),
            image: None,
            offset: None,
            krr: Some(krsd_path.to_str().unwrap().to_string()),
            expected_rotr_fingerprint: Some(wrong_pin),
            flash_size: None,
            boot_only: false,
            descriptor_alignment: None,
            region_alignment: None,
            write_protect_alignment: None,
            max_imgd_size: None,
            allow_non_ascii_names: false,
            allow_sub_image_descriptor: false,
        })
        .is_err()
    );
}
