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

//! Golden tests for the `inspect` report.
//!
//! Each test builds a record through the public builder API, renders it, and
//! compares the whole report to a committed `.golden` file. Comparing the full
//! text (rather than searching it for tag names) also covers byte offsets, word
//! counts, padding and the shape of the tree.
//!
//! To update the golden files after an intended change:
//!
//! ```text
//! UPDATE_GOLDEN=1 bazel run //tools/tlvtool/tests:inspect_test
//! ```

use openprot_golden::assert_eq_golden;
use tlvtool::Algorithm;
use tlvtool::HybridMaterial;
use tlvtool::RecordBuilder;
use tlvtool::SignedRecordBuilder;
use tlvtool::inspect_file;

/// Valid on-curve P-256 public key: NIST P-256 generator point G (big-endian).
fn ec_public_key() -> Vec<u8> {
    vec![
        0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
        0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98,
        0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c,
        0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68,
        0x37, 0xbf, 0x51, 0xf5,
    ]
}

/// An unsigned v1 record with both a P-256 and an ML-DSA-44 fingerprint.
fn v1_unsigned() -> Vec<u8> {
    let mut p256_fp = [0u8; 32];
    let mut mldsa_fp = [0u8; 32];
    for i in 0..32 {
        p256_fp[i] = i as u8 + 1;
        mldsa_fp[i] = i as u8 + 0x21;
    }

    RecordBuilder::new()
        .version(1)
        .image_vendor("GOOGLE")
        .image_family("FAMILYV1")
        .legacy_image_family(1)
        .add_fingerprint(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Algorithm::P256,
            p256_fp,
        )
        .add_fingerprint(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Algorithm::Mldsa,
            mldsa_fp,
        )
        .add_image_digest([0xaa; 32])
        .build_unsigned()
        .expect("failed to build the v1 record")
        .to_bytes()
}

/// An unsigned v2 record carrying a single fingerprint and an image digest.
fn v2_unsigned() -> tlvtool::UnsignedRecord {
    RecordBuilder::new()
        .version(2)
        .image_vendor("GOOGLE")
        .image_family("FAMILYV1")
        .add_fingerprint(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Algorithm::P256,
            [0x50; 32],
        )
        .add_image_digest([0x77; 32])
        .build_unsigned()
        .expect("failed to build the v2 record")
}

#[test]
fn test_inspect_krr_v1_unsigned() {
    let report = inspect_file(&v1_unsigned()).unwrap();
    assert_eq_golden!(&report, "testdata/inspect_test/krr_v1_unsigned.golden");
}

#[test]
fn test_inspect_krr_v2_unsigned() {
    let report = inspect_file(v2_unsigned().as_bytes()).unwrap();
    assert_eq_golden!(&report, "testdata/inspect_test/krr_v2_unsigned.golden");
}

#[test]
fn test_inspect_krr_v2_signed_hybrid() {
    let ec = ec_public_key();
    let signed = SignedRecordBuilder::new(v2_unsigned())
        .add_hybrid_signature(
            crypto_rust_proto::KeyDomain::Rotr,
            &HybridMaterial {
                ec_public_key: ec.as_slice(),
                mldsa_public_key: &[0xbb; 1312],
                ec_signature: &[0x88; 64],
                mldsa_signature: &[0xaa; 2420],
            },
        )
        .expect("failed to attach the hybrid signature")
        .build()
        .expect("failed to build the signed record");

    let report = inspect_file(signed.as_bytes()).unwrap();
    assert_eq_golden!(&report, "testdata/inspect_test/krr_v2_signed_hybrid.golden");
}

#[test]
fn test_inspect_imgdesc_signed_p256() {
    let json = r#"{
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
                "measurement_group": 1,
                "version": 1,
                "flags": { "measure": true, "write_protect": true }
            }
        ],
        "measurements": [
            {
                "measurement_group": 1,
                "algorithm": "SHA2_256",
                "digest": "1111111111111111111111111111111111111111111111111111111111111111"
            }
        ],
        "signatures": [
            {
                "public_key": {
                    "key_domain": "prod",
                    "algorithm": "p256",
                    "x": "2222222222222222222222222222222222222222222222222222222222222222",
                    "y": "3333333333333333333333333333333333333333333333333333333333333333"
                },
                "signature": {
                    "algorithm": "p256",
                    "r": "4444444444444444444444444444444444444444444444444444444444444444",
                    "s": "5555555555555555555555555555555555555555555555555555555555555555"
                }
            }
        ]
    }"#;
    let prepared = tlvtool::ImgDescBuilder::from_json_str(json, None)
        .unwrap()
        .skip_signature_verification(true)
        .prepare(None, false)
        .unwrap();
    let signed = prepared.prebuilt_signed.unwrap();
    let report = inspect_file(signed.as_bytes()).unwrap();
    assert_eq_golden!(&report, "testdata/inspect_test/imgdesc_signed_p256.golden");
}
