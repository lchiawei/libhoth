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

//! `ImageDescriptor` 2.0 (`IMGD` / `IMGC`) host tooling modules.

pub(crate) mod builder;
pub(crate) mod composer;
pub(crate) mod config;
pub(crate) mod verifier;

pub use builder::ImgDescBuilder;
pub use builder::LocalSoftwareSigner;
pub use builder::PreparedImgDesc;
pub use builder::SignedImgDesc;
pub use builder::SignedImgDescBuilder;
pub use builder::SignerError;
pub use builder::UnsignedImgDesc;
pub use builder::build_detached_sigc_proto;
pub use composer::compose_flash_image;
pub use composer::stamp_descriptor_into_image;
pub use config::ImgDescConfig;
pub use config::export_imgdesc_json_config;
pub use config::imgdesc_config_from_protobuf_bytes;
pub use verifier::HostCrypto;
pub use verifier::HostDescriptorVerifier;
pub use verifier::HostStructureValidator;
pub use verifier::SliceRegionHasher;
pub use verifier::VerificationReport;
pub use verifier::VerifyOptions;
pub use verifier::parse_and_verify_krr;
pub use verifier::parse_and_verify_krr_with_pin;
pub use verifier::scan_flash_for_imgdesc;
pub use verifier::try_extract_imgc_or_imgd_at;
pub use verifier::verify_imgdesc_bytes;

#[cfg(test)]
mod e2e_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MLDSA44_PUBLIC_KEY_LEN;
    use crate::crypto::sha256;
    use openprot_imgdesc::MAX_FIRMWARE_IMGD_SIZE_BYTES;
    use openprot_imgdesc::ValidationOptions;

    #[test]
    fn test_imgdesc_prepare_and_json_roundtrip() {
        let mut flash = vec![0xFFu8; 0x3_0000];
        flash[0x0000..0x1_0000].fill(0x41);
        flash[0x2_0000..0x3_0000].fill(0x42);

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
            ]
        }"#;

        let prepared = ImgDescBuilder::from_json_str(json, None)
            .unwrap()
            .prepare(Some(&flash), true)
            .unwrap();

        let imgd_bytes = prepared.unsigned.as_bytes();
        assert_eq!(prepared.unsigned.imgd_digest(), &sha256(imgd_bytes));

        // Check FIPS 204 Pure ML-DSA-44 mu over raw IMGD bytes:
        let dummy_pk = [0x55u8; MLDSA44_PUBLIC_KEY_LEN];
        let mu = prepared.unsigned.mldsa44_mu(&dummy_pk).unwrap();
        let mut expected_mu = [0u8; 64];
        crate::crypto::compute_mldsa44_mu(&dummy_pk, imgd_bytes, &mut expected_mu).unwrap();
        assert_eq!(mu, expected_mu);
        assert_ne!(mu, [0u8; 64]);

        // Export to JSON config and rebuild without flash image (digests are preserved in JSON!):
        let exported_cfg = export_imgdesc_json_config(imgd_bytes).unwrap();
        assert!(exported_cfg.descriptor_alignment.is_none());
        assert!(exported_cfg.write_protect_alignment.is_none());
        assert!(!exported_cfg.allow_non_ascii_names);
        assert_eq!(exported_cfg.measurements.len(), 1);
        // Pinned independent SHA-256([0x41; 0x10000] || [0x42; 0x10000]):
        assert_eq!(
            exported_cfg.measurements[0].digest.as_deref(),
            Some("1566ccd537d00b47da815ef976d5fcefaa69cc45ec562c2ef99f9b3404d05e43")
        );

        let exported_json = serde_json::to_string_pretty(&exported_cfg).unwrap();
        let rebuilt = ImgDescBuilder::from_json_str(&exported_json, None)
            .unwrap()
            .prepare(None, false)
            .unwrap();

        assert_eq!(rebuilt.unsigned.as_bytes(), imgd_bytes);
    }

    #[test]
    fn test_imgdesc_sign_and_attach_p256_ml44_m4p2_and_json_roundtrip() {
        let mut flash = vec![0xFFu8; 0x3_0000];
        flash[0x0000..0x1_0000].fill(0x41);
        flash[0x2_0000..0x3_0000].fill(0x42);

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
            ]
        }"#;

        let prepared = ImgDescBuilder::from_json_str(json, None)
            .unwrap()
            .prepare(Some(&flash), true)
            .unwrap();

        let mut ec_priv = [0u8; 32];
        ec_priv[31] = 11;
        let mldsa_seed = [0x99u8; 32];

        // Sign with Hybrid M4P2 via LocalSoftwareSigner:
        let signer = LocalSoftwareSigner::from_key_bytes(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Some(&ec_priv),
            Some(&mldsa_seed),
        )
        .unwrap();

        let sigc_bytes = signer
            .sign_to_sigc_bytes(prepared.unsigned.as_bytes())
            .unwrap();
        let attached = SignedImgDescBuilder::new(prepared.unsigned.clone())
            .add_raw_sigc_bytes(&sigc_bytes)
            .unwrap()
            .build()
            .unwrap();
        let attached_again = SignedImgDescBuilder::new(prepared.unsigned.clone())
            .add_raw_sigc_bytes(&sigc_bytes)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(attached.as_bytes(), attached_again.as_bytes());

        let direct = SignedImgDescBuilder::new(prepared.unsigned.clone())
            .add_signature_container(signer.sign_to_proto(prepared.unsigned.as_bytes()).unwrap())
            .build()
            .unwrap();

        // Randomized BoringSSL signatures differ per call, while the embedded IMGD and
        // container length match identically and both IMGC containers verify cleanly:
        assert_eq!(attached.as_bytes().len(), direct.as_bytes().len());
        assert_eq!(
            UnsignedImgDesc::from_bytes(attached.as_bytes())
                .unwrap()
                .as_bytes(),
            UnsignedImgDesc::from_bytes(direct.as_bytes())
                .unwrap()
                .as_bytes()
        );
        let attached_report = verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: attached.as_bytes(),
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
            attached_report
                .to_string()
                .contains("ImageDescriptor verification PASSED"),
            "{attached_report}"
        );

        // Export signed IMGC to JSON and rebuild key-free: must be byte-for-byte identical!
        let exported_cfg = export_imgdesc_json_config(direct.as_bytes()).unwrap();
        let exported_json = serde_json::to_string_pretty(&exported_cfg).unwrap();
        let rebuilt = ImgDescBuilder::from_json_str(&exported_json, None)
            .unwrap()
            .prepare(None, false)
            .unwrap();
        assert_eq!(
            rebuilt.prebuilt_signed.unwrap().as_bytes(),
            direct.as_bytes()
        );

        // Stamp signed IMGC into composed image and run verify_imgdesc_bytes:
        let mut stamped_flash = prepared.composed_image.unwrap();
        composer::stamp_descriptor_into_image(
            &mut stamped_flash,
            direct.descriptor_offset(),
            direct.as_bytes(),
            false,
        )
        .unwrap();

        let report = verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: &stamped_flash,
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
            "{report}"
        );

        // Build a matching KRR (v2) with M4P2 KFIP fingerprint and IDDG digest and verify KRR authorization:
        let (px, py) = crate::crypto::p256_public_from_private(&ec_priv).unwrap();
        let mut mldsa_pk = [0u8; 1312];
        crate::crypto::mldsa44_pub_from_seed(&mldsa_seed, &mut mldsa_pk).unwrap();
        let mut fp_input = Vec::from(px);
        fp_input.extend_from_slice(&py);
        fp_input.extend_from_slice(&mldsa_pk);
        let m4p2_fp = sha256(&fp_input);

        let krr_unsigned = crate::RecordBuilder::new()
            .version(2)
            .image_vendor("GOOGLE")
            .image_family("TESTFAM")
            .add_fingerprint(
                crypto_rust_proto::KeyDomain::PayloadProd,
                crate::crypto::Algorithm::HybridP256Mldsa,
                m4p2_fp,
            )
            .add_image_digest(*direct.imgd_digest())
            .build_unsigned()
            .unwrap();

        let krr_report = verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: &stamped_flash,
            image_bytes: None,
            krr_bytes: Some(krr_unsigned.as_bytes()),
            expected_rotr_fingerprint: None,
            offset: None,
            flash_size: None,
            boot_only: false,
            validation: ValidationOptions::default(),
        })
        .unwrap();
        assert!(krr_report.krr_authorized, "{krr_report}");
        assert!(
            krr_report.to_string().contains("(KRR authorized)"),
            "{krr_report}"
        );

        // Tamper with a measured flash byte and confirm verification fails:
        let mut tampered_flash = stamped_flash.clone();
        tampered_flash[0x0010] ^= 0xFF;
        let err = verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: &tampered_flash,
            image_bytes: None,
            krr_bytes: None,
            expected_rotr_fingerprint: None,
            offset: None,
            flash_size: None,
            boot_only: false,
            validation: ValidationOptions::default(),
        })
        .unwrap_err();
        assert!(format!("{err:?}").contains("RegionHashMismatch"), "{err:?}");
    }

    #[test]
    fn test_adjustable_alignment_non_ascii_names_and_large_imgd_roundtrip() {
        let mldsa_hex = "42".repeat(MLDSA44_PUBLIC_KEY_LEN);
        let json = format!(
            r#"{{
                "identifier": "ImageDescriptor",
                "descriptor_offset": "0x00002000",
                "flash_size": "0x00006000",
                "version": {{
                    "security_version": 2,
                    "image_vendor": "hex:80ff010203040506",
                    "image_family": "日本",
                    "image_domain": "PROD",
                    "image_timestamp": 1760000000
                }},
                "regions": [
                    {{
                        "name": "hex:deadbeef00000001",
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

        // 1. Default validation rejects non-ASCII names:
        assert!(
            ImgDescBuilder::from_json_str(&json, None)
                .unwrap()
                .prepare(None, false)
                .is_err()
        );

        // 2. Allowing non-ASCII names while keeping default 64 KiB alignment rejects 0x2000:
        assert!(
            ImgDescBuilder::from_json_str(&json, None)
                .unwrap()
                .allow_non_ascii_names(true)
                .prepare(None, false)
                .is_err()
        );

        // 3. Relaxing alignment to 4 KiB and allowing non-ASCII names succeeds even with IMGD > 2 KiB:
        let prepared = ImgDescBuilder::from_json_str(&json, None)
            .unwrap()
            .descriptor_alignment(0x1000)
            .write_protect_alignment(0x1000)
            .allow_non_ascii_names(true)
            .prepare(None, false)
            .unwrap();
        assert!(prepared.unsigned.as_bytes().len() > MAX_FIRMWARE_IMGD_SIZE_BYTES);

        // 4. Setting max_imgd_size = 2048 rejects the > 2 KiB IMGD:
        assert!(
            ImgDescBuilder::from_json_str(&json, None)
                .unwrap()
                .descriptor_alignment(0x1000)
                .write_protect_alignment(0x1000)
                .allow_non_ascii_names(true)
                .max_imgd_size(MAX_FIRMWARE_IMGD_SIZE_BYTES as u32)
                .prepare(None, false)
                .is_err()
        );

        // 5. Export to JSON and rebuild without CLI overrides: round-trips byte-for-byte!
        let exported = export_imgdesc_json_config(prepared.unsigned.as_bytes()).unwrap();
        assert!(exported.allow_non_ascii_names);
        assert_eq!(exported.descriptor_alignment.map(|n| n.0), Some(0x1000));
        assert_eq!(exported.write_protect_alignment.map(|n| n.0), Some(0x1000));
        let exported_json = serde_json::to_string_pretty(&exported).unwrap();
        let rebuilt = ImgDescBuilder::from_json_str(&exported_json, None)
            .unwrap()
            .prepare(None, false)
            .unwrap();
        assert_eq!(rebuilt.unsigned.as_bytes(), prepared.unsigned.as_bytes());
    }

    #[test]
    fn test_textproto_to_pb_end_to_end_prepare_sign_and_verify() {
        let pb_path = std::env::var("SAMPLE_IMGDESC_PB").unwrap();
        let pb_bytes = std::fs::read(&pb_path).unwrap();

        let mut flash = vec![0xFFu8; 0x3_0000];
        flash[0x0000..0x1_0000].fill(0x41);
        flash[0x2_0000..0x3_0000].fill(0x42);

        let prepared_from_file = ImgDescBuilder::from_file(&pb_path)
            .unwrap()
            .prepare(Some(&flash), true)
            .unwrap();
        let prepared = ImgDescBuilder::from_protobuf_bytes(&pb_bytes, None)
            .unwrap()
            .prepare(Some(&flash), true)
            .unwrap();
        assert_eq!(
            prepared_from_file.unsigned.as_bytes(),
            prepared.unsigned.as_bytes()
        );

        assert!(prepared.config.descriptor_alignment.is_none());
        assert!(prepared.config.region_alignment.is_none());
        assert!(prepared.config.write_protect_alignment.is_none());
        assert!(!prepared.config.allow_non_ascii_names);

        // Verify MEAS digests were auto-computed for both measured groups (pinned independent SHA-256):
        let exported = export_imgdesc_json_config(prepared.unsigned.as_bytes()).unwrap();
        assert_eq!(exported.measurements.len(), 2);
        // SHA-256([0x41; 0x10000]):
        assert_eq!(
            exported.measurements[0].digest.as_deref(),
            Some("156c38442089c1323d3e3ba549a6ac24341c47e8b6367bec4740c9b8c865826e")
        );
        // SHA-256([0x42; 0x10000]):
        assert_eq!(
            exported.measurements[1].digest.as_deref(),
            Some("fee47b1f0d7685a226fd5f2b9dd8f525038bbb05fe9d89a5d75c249edac868e3")
        );

        let mut ec_priv = [0u8; 32];
        ec_priv[31] = 17;
        let mldsa_seed = [0x33u8; 32];
        let signer = LocalSoftwareSigner::from_key_bytes(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Some(&ec_priv),
            Some(&mldsa_seed),
        )
        .unwrap();
        let signed = SignedImgDescBuilder::new(prepared.unsigned.clone())
            .add_signature_container(signer.sign_to_proto(prepared.unsigned.as_bytes()).unwrap())
            .build()
            .unwrap();

        let mut stamped = prepared.composed_image.unwrap();
        composer::stamp_descriptor_into_image(
            &mut stamped,
            signed.descriptor_offset(),
            signed.as_bytes(),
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
        assert!(
            report
                .to_string()
                .contains("ImageDescriptor verification PASSED"),
            "{report}"
        );
    }

    #[test]
    fn test_pb_strict_validation_rejects_misaligned_and_non_ascii() {
        let bad_pb_path = std::env::var("BAD_ALIGN_IMGDESC_PB").unwrap();
        let bad_pb = std::fs::read(&bad_pb_path).unwrap();

        // Strict defaults must reject non-ASCII family name and 0x2000 alignment:
        assert!(
            ImgDescBuilder::from_protobuf_bytes(&bad_pb, None)
                .unwrap()
                .prepare(None, false)
                .is_err()
        );

        // Relaxing only ASCII names must STILL fail default 64 KiB alignment:
        assert!(
            ImgDescBuilder::from_protobuf_bytes(&bad_pb, None)
                .unwrap()
                .allow_non_ascii_names(true)
                .prepare(None, false)
                .is_err()
        );

        // Explicitly relaxing alignment and ASCII names succeeds:
        let prepared = ImgDescBuilder::from_protobuf_bytes(&bad_pb, None)
            .unwrap()
            .descriptor_alignment(0x1000)
            .write_protect_alignment(0x1000)
            .allow_non_ascii_names(true)
            .prepare(None, false)
            .unwrap();
        assert_eq!(prepared.unsigned.descriptor_offset(), 0x2000);
    }

    #[test]
    fn test_pb_unsigned_container_and_empty_measurement_algorithm() {
        use protobuf::Serialize;

        let mut flash = vec![0xFFu8; 0x2_0000];
        flash[0x0000..0x1_0000].fill(0x5A);

        // Unsigned ImageDescriptorContainer (0 SIGCs) with SHA3_256 algorithm and empty digest:
        let unsigned_container = protobuf::proto!(imgdesc_rust_proto::ImageDescriptorContainer {
            descriptor: imgdesc_rust_proto::ImageDescriptor {
                identifier: "ImageDescriptor",
                descriptor_offset: 0x0001_0000,
                version: imgdesc_rust_proto::PayloadVersion {
                    security_version: 3,
                    image_vendor: identity_rust_proto::ImageVendor { name: "GOOGLE" },
                    image_family: identity_rust_proto::ImageFamily { name: "TESTFAM" },
                    image_domain: imgdesc_rust_proto::ImageDomain::Prod,
                    image_timestamp: imgdesc_rust_proto::Timestamp {
                        lo: 1_760_000_000,
                        hi: 0,
                    },
                },
                region: [
                    imgdesc_rust_proto::Region {
                        name: "RO_BOOT",
                        offset: 0x0000_0000,
                        size: 0x0001_0000,
                        measurement_group: 1,
                        version: 1,
                        flags: imgdesc_rust_proto::RegionFlags {
                            measure: true,
                            write_protect: true,
                        },
                    },
                    imgdesc_rust_proto::Region {
                        name: "IMGDESC",
                        offset: 0x0001_0000,
                        size: 0x0001_0000,
                        measurement_group: 0,
                        version: 1,
                        flags: imgdesc_rust_proto::RegionFlags {
                            write_protect: true,
                        },
                    },
                ],
                measurement: [imgdesc_rust_proto::Measurement {
                    measurement_group: 1,
                    sha3_256: crypto_rust_proto::Sha3_256Digest { data: vec![] },
                }],
            },
        });
        let container_pb = unsigned_container.serialize().unwrap();

        let prepared = ImgDescBuilder::from_protobuf_bytes(&container_pb, None)
            .unwrap()
            .prepare(Some(&flash), true)
            .unwrap();
        assert!(prepared.prebuilt_signed.is_none());

        let exported = export_imgdesc_json_config(prepared.unsigned.as_bytes()).unwrap();
        assert_eq!(exported.measurements.len(), 1);
        assert_eq!(exported.measurements[0].algorithm, "SHA3_256");
        // Pinned independent SHA3-256([0x5A; 0x10000]):
        let expected_sha3_hex = "fcc30f84ccfaf9477635269b87d1de8939b648f9f01a844c1881ed4cb98f873a";
        let expected_sha3 = crate::crypto::from_hex(expected_sha3_hex).unwrap();
        assert_eq!(
            exported.measurements[0].digest.as_deref(),
            Some(expected_sha3_hex)
        );

        // Signed ImageDescriptorContainer .pb with precomputed digest & signature:
        let mut ec_priv = [0u8; 32];
        ec_priv[31] = 23;
        let signer = LocalSoftwareSigner::from_key_bytes(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Some(&ec_priv),
            None,
        )
        .unwrap();
        let sigc_proto = signer.sign_to_proto(prepared.unsigned.as_bytes()).unwrap();
        let mut signed_container = unsigned_container;
        signed_container
            .descriptor_mut()
            .measurement_mut()
            .get_mut(0)
            .unwrap()
            .set_sha3_256(protobuf::proto!(crypto_rust_proto::Sha3_256Digest {
                data: expected_sha3.clone(),
            }));
        signed_container.signature_mut().push(sigc_proto);
        let signed_pb = signed_container.serialize().unwrap();

        let rebuilt = ImgDescBuilder::from_protobuf_bytes(&signed_pb, None)
            .unwrap()
            .prepare(Some(&flash), true)
            .unwrap();
        let prebuilt_signed = rebuilt.prebuilt_signed.unwrap();
        let report = verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: prebuilt_signed.as_bytes(),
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

        // Empty and garbage .pb payloads must be rejected:
        assert!(ImgDescBuilder::from_protobuf_bytes(&[], None).is_err());
        assert!(ImgDescBuilder::from_protobuf_bytes(&[0xFF, 0xFF, 0xFF], None).is_err());

        // .pb with reserved RegionFlags bit set or unspecified ImageDomain must be rejected:
        let bad_reserved_pb = protobuf::proto!(imgdesc_rust_proto::ImageDescriptor {
            identifier: "ImageDescriptor",
            descriptor_offset: 0x0001_0000,
            version: imgdesc_rust_proto::PayloadVersion {
                security_version: 1,
                image_vendor: identity_rust_proto::ImageVendor { name: "GOOGLE" },
                image_family: identity_rust_proto::ImageFamily { name: "TESTFAM" },
                image_domain: imgdesc_rust_proto::ImageDomain::Prod,
                image_timestamp: imgdesc_rust_proto::Timestamp { lo: 100, hi: 0 },
            },
            region: [imgdesc_rust_proto::Region {
                name: "IMGDESC",
                offset: 0x0001_0000,
                size: 0x0001_0000,
                measurement_group: 0,
                version: 1,
                flags: imgdesc_rust_proto::RegionFlags { _reserved: 1 },
            }],
        })
        .serialize()
        .unwrap();
        assert!(ImgDescBuilder::from_protobuf_bytes(&bad_reserved_pb, None).is_err());

        let bad_domain_pb = protobuf::proto!(imgdesc_rust_proto::ImageDescriptor {
            identifier: "ImageDescriptor",
            descriptor_offset: 0x0001_0000,
            version: imgdesc_rust_proto::PayloadVersion {
                security_version: 1,
                image_vendor: identity_rust_proto::ImageVendor { name: "GOOGLE" },
                image_family: identity_rust_proto::ImageFamily { name: "TESTFAM" },
                image_domain: imgdesc_rust_proto::ImageDomain::Unspecified,
                image_timestamp: imgdesc_rust_proto::Timestamp { lo: 100, hi: 0 },
            },
            region: [imgdesc_rust_proto::Region {
                name: "IMGDESC",
                offset: 0x0001_0000,
                size: 0x0001_0000,
                measurement_group: 0,
                version: 1,
                flags: imgdesc_rust_proto::RegionFlags {},
            }],
        })
        .serialize()
        .unwrap();
        assert!(ImgDescBuilder::from_protobuf_bytes(&bad_domain_pb, None).is_err());
    }

    #[test]
    fn test_descriptor_signer_trait_and_prepared_sign_with() {
        use crate::DescriptorSigner;
        use core::sync::atomic::AtomicUsize;
        use core::sync::atomic::Ordering;

        let mut flash = vec![0xFFu8; 0x2_0000];
        flash[0x0000..0x1_0000].fill(0x2A);

        let json = r#"{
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
            ]
        }"#;

        let prepared: crate::PreparedImgDesc = ImgDescBuilder::from_json_str(json, None)
            .unwrap()
            .prepare(Some(&flash), true)
            .unwrap();

        let mut ec_priv = [0u8; 32];
        ec_priv[31] = 29;
        let inner = crate::LocalSoftwareSigner::from_key_bytes(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Some(&ec_priv),
            None,
        )
        .unwrap();

        // Direct DescriptorSigner::sign_descriptor works and returns structured OutputBufferTooSmall:
        let mut tiny_buf = [0u8; 8];
        let small_err = inner
            .sign_descriptor(prepared.unsigned.as_bytes(), &mut tiny_buf)
            .unwrap_err();
        assert!(
            matches!(small_err, builder::SignerError::OutputBufferTooSmall { .. }),
            "unexpected error: {small_err:?}"
        );
        let mut sigc_buf = vec![0u8; builder::MAX_IMGC_SIZE_BYTES];
        let sigc_len = inner
            .sign_descriptor(prepared.unsigned.as_bytes(), &mut sigc_buf)
            .unwrap();
        assert!(sigc_len > 0);

        // Custom DescriptorSigner mock verifies single-call wiring in add_signature_with_signer and sign_with:
        struct CountingSigner<'a> {
            calls: AtomicUsize,
            inner: &'a crate::LocalSoftwareSigner,
        }
        impl DescriptorSigner for CountingSigner<'_> {
            type Error = builder::SignerError;

            fn sign_descriptor(
                &self,
                imgd_bytes: &[u8],
                out_buf: &mut [u8],
            ) -> core::result::Result<usize, Self::Error> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.inner.sign_descriptor(imgd_bytes, out_buf)
            }
        }

        let mock = CountingSigner {
            calls: AtomicUsize::new(0),
            inner: &inner,
        };
        let signed_via_builder = SignedImgDescBuilder::new(prepared.unsigned.clone())
            .add_signature_with_signer(&mock)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(mock.calls.load(Ordering::SeqCst), 1);

        let signed_via_prepared = prepared.sign_with(&mock).unwrap();
        assert_eq!(mock.calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            signed_via_builder.as_bytes().len(),
            signed_via_prepared.as_bytes().len()
        );
        assert_eq!(
            UnsignedImgDesc::from_bytes(signed_via_builder.as_bytes())
                .unwrap()
                .as_bytes(),
            UnsignedImgDesc::from_bytes(signed_via_prepared.as_bytes())
                .unwrap()
                .as_bytes()
        );
        let builder_report = verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: signed_via_builder.as_bytes(),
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
            builder_report
                .to_string()
                .contains("ImageDescriptor verification PASSED"),
            "{builder_report}"
        );

        // Exercise root re-exports HostStructureValidator, HostDescriptorVerifier, HostCrypto, SliceRegionHasher:
        let _crypto = crate::HostCrypto;
        let _validator = crate::HostStructureValidator {
            options: ValidationOptions::default(),
        };
        let _verifier = crate::HostDescriptorVerifier { krot_item: None };
        let _hasher = crate::SliceRegionHasher(&flash);

        let report = verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: signed_via_prepared.as_bytes(),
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
    }

    #[test]
    fn test_composer_u32_overflow_zero_size_and_base_image_sizing() {
        let overflow_json = r#"{
            "identifier": "ImageDescriptor",
            "descriptor_offset": "0x00010000",
            "version": {
                "image_vendor": "GOOGLE",
                "image_family": "TESTFAM",
                "image_domain": "PROD"
            },
            "regions": [
                {
                    "name": "OVERFLOW",
                    "offset": "0xfffff000",
                    "size": "0x00002000",
                    "flags": {}
                }
            ]
        }"#;
        let cfg: ImgDescConfig = serde_json::from_str(overflow_json).unwrap();
        // Must fail immediately on u32 checked_add without allocating ~4 GiB:
        let err = composer::compute_target_image_len(&cfg, None).unwrap_err();
        assert!(format!("{err:#}").contains("overflows u32"), "{err:#}");
        assert!(composer::read_region_bytes(&cfg.regions[0], None, Some(&[0xFF; 0x1000])).is_err());
        assert!(
            ImgDescBuilder::from_config(cfg, None)
                .prepare(Some(&[0xFF; 0x2_0000]), true)
                .is_err()
        );

        // Zero-size region rejected early:
        let zero_json = r#"{
            "identifier": "ImageDescriptor",
            "descriptor_offset": "0x00010000",
            "version": {
                "image_vendor": "GOOGLE",
                "image_family": "TESTFAM",
                "image_domain": "PROD"
            },
            "regions": [
                { "name": "ZERO", "offset": "0x00010000", "size": "0x0", "flags": {} }
            ]
        }"#;
        let zero_cfg: ImgDescConfig = serde_json::from_str(zero_json).unwrap();
        assert!(composer::compute_target_image_len(&zero_cfg, None).is_err());
        assert!(composer::read_region_bytes(&zero_cfg.regions[0], None, None).is_err());

        // base_image larger than configured flash_size must be rejected:
        let sized_json = r#"{
            "identifier": "ImageDescriptor",
            "descriptor_offset": "0x00010000",
            "flash_size": "0x00020000",
            "version": {
                "image_vendor": "GOOGLE",
                "image_family": "TESTFAM",
                "image_domain": "PROD"
            },
            "regions": [
                { "name": "IMGDESC", "offset": "0x00010000", "size": "0x00010000", "flags": {} }
            ]
        }"#;
        let sized_cfg: ImgDescConfig = serde_json::from_str(sized_json).unwrap();
        assert!(composer::compute_target_image_len(&sized_cfg, Some(&[0xFF; 0x3_0000])).is_err());
        assert_eq!(
            composer::compute_target_image_len(&sized_cfg, Some(&[0xFF; 0x2_0000])).unwrap(),
            0x2_0000
        );

        // flash_size = None with base_image smaller than region end must NOT silently pad:
        let unsized_json = r#"{
            "identifier": "ImageDescriptor",
            "descriptor_offset": "0x00010000",
            "version": {
                "image_vendor": "GOOGLE",
                "image_family": "TESTFAM",
                "image_domain": "PROD"
            },
            "regions": [
                { "name": "IMGDESC", "offset": "0x00010000", "size": "0x00020000", "flags": {} }
            ]
        }"#;
        let unsized_cfg: ImgDescConfig = serde_json::from_str(unsized_json).unwrap();
        assert!(composer::compute_target_image_len(&unsized_cfg, Some(&[0xFF; 0x2_0000])).is_err());
        assert_eq!(
            composer::compute_target_image_len(&unsized_cfg, Some(&[0xFF; 0x3_0000])).unwrap(),
            0x3_0000
        );
        assert_eq!(
            composer::compute_target_image_len(&unsized_cfg, None).unwrap(),
            0x3_0000
        );
    }

    #[test]
    fn test_cli_edge_cases_sign_attach_build_and_autoscan() {
        use crate::cli::*;

        let base = std::env::var_os("TEST_TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let tmp = base.join(format!("tlvtool_cli_edge_cases_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();

        let layout_path = tmp.join("layout.json");
        let base_path = tmp.join("base.bin");
        let unsigned_path = tmp.join("desc.unsigned");
        let ec_priv_path = tmp.join("ec.priv");
        let sigc_path = tmp.join("detached.sigc");
        let stamped_path = tmp.join("stamped.bin");
        let rebuilt_desc_path = tmp.join("rebuilt_desc.bin");

        let json = r#"{
            "identifier": "ImageDescriptor",
            "descriptor_offset": "0x00010000",
            "flash_size": "0x00020000",
            "version": {
                "security_version": 2,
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
                    "size": "0x00010000",
                    "measurement_group": 0,
                    "version": 1,
                    "flags": { "write_protect": true }
                }
            ]
        }"#;
        std::fs::write(&layout_path, json).unwrap();

        let mut flash = vec![0xFFu8; 0x2_0000];
        flash[0x0000..0x1_0000].fill(0x55);
        std::fs::write(&base_path, &flash).unwrap();

        let mut ec_priv = [0u8; 32];
        ec_priv[31] = 31;
        std::fs::write(&ec_priv_path, ec_priv).unwrap();

        handle_imgdesc_prepare(ImgDescPrepareArgs {
            config: layout_path.to_str().unwrap().to_string(),
            out: Some(unsigned_path.to_str().unwrap().to_string()),
            image: Some(base_path.to_str().unwrap().to_string()),
            out_image: Some(stamped_path.to_str().unwrap().to_string()),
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

        // 1. sign with --out-image and NO --image must fail:
        let err = handle_imgdesc_sign(ImgDescSignArgs {
            record: unsigned_path.to_str().unwrap().to_string(),
            out: None,
            out_sigc: None,
            ec_private_key: Some(ec_priv_path.to_str().unwrap().to_string()),
            mldsa_private_key: None,
            key_domain: None,
            image: None,
            out_image: Some(stamped_path.to_str().unwrap().to_string()),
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
        assert!(format!("{err:#}").contains("--out-image requires --image"));

        // 2. sign with --out-sigc AND --image (with --in-place) must BOTH write SIGC AND stamp --image:
        handle_imgdesc_sign(ImgDescSignArgs {
            record: unsigned_path.to_str().unwrap().to_string(),
            out: None,
            out_sigc: Some(sigc_path.to_str().unwrap().to_string()),
            ec_private_key: Some(ec_priv_path.to_str().unwrap().to_string()),
            mldsa_private_key: None,
            key_domain: None,
            image: Some(stamped_path.to_str().unwrap().to_string()),
            out_image: None,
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
        .unwrap();
        assert!(!std::fs::read(&sigc_path).unwrap().is_empty());
        let stamped_bytes = std::fs::read(&stamped_path).unwrap();
        assert!(
            verify_imgdesc_bytes(&VerifyOptions {
                file_bytes: &stamped_bytes,
                image_bytes: None,
                krr_bytes: None,
                expected_rotr_fingerprint: None,
                offset: None,
                flash_size: None,
                boot_only: false,
                validation: ValidationOptions::default(),
            })
            .is_ok()
        );

        // 3. attach with --out-image and NO --image must fail:
        let attach_err = handle_imgdesc_attach(ImgDescAttachArgs {
            record: unsigned_path.to_str().unwrap().to_string(),
            out: None,
            ec_public_key: None,
            ec_signature: None,
            mldsa_public_key: None,
            mldsa_signature: None,
            sigc: vec![sigc_path.to_str().unwrap().to_string()],
            key_domain: None,
            image: None,
            out_image: Some(stamped_path.to_str().unwrap().to_string()),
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
        assert!(format!("{attach_err:#}").contains("--out-image requires --image"));

        // 4. build with --image already_stamped.bin -o new_desc.bin must NOT fail with clobber error:
        handle_imgdesc_build(ImgDescBuildArgs {
            config: layout_path.to_str().unwrap().to_string(),
            out: Some(rebuilt_desc_path.to_str().unwrap().to_string()),
            image: Some(stamped_path.to_str().unwrap().to_string()),
            out_image: None,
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
        let rebuilt_desc = std::fs::read(&rebuilt_desc_path).unwrap();
        assert!(
            verify_imgdesc_bytes(&VerifyOptions {
                file_bytes: &rebuilt_desc,
                image_bytes: Some(&stamped_bytes),
                krr_bytes: None,
                expected_rotr_fingerprint: None,
                offset: None,
                flash_size: None,
                boot_only: false,
                validation: ValidationOptions::default(),
            })
            .is_ok()
        );

        // 5. Auto-scan skips an earlier unsigned IMGD at 0x0000 and finds the signed IMGC at 0x10000:
        let unsigned_bytes = std::fs::read(&unsigned_path).unwrap();
        let mut scan_flash = vec![0xFFu8; 0x2_0000];
        scan_flash[..unsigned_bytes.len()].copy_from_slice(&unsigned_bytes);
        // Rebuild descriptor matching `scan_flash` (since offset 0..0x10000 is measured RO_BOOT!):
        let scan_prepared = ImgDescBuilder::from_json_str(json, None)
            .unwrap()
            .prepare(Some(&scan_flash), true)
            .unwrap();
        let signer = LocalSoftwareSigner::from_key_bytes(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Some(&ec_priv),
            None,
        )
        .unwrap();
        let scan_signed = scan_prepared.sign_with(&signer).unwrap();
        let mut scan_stamped = scan_prepared.composed_image.unwrap();
        composer::stamp_descriptor_into_image(
            &mut scan_stamped,
            scan_signed.descriptor_offset(),
            scan_signed.as_bytes(),
            false,
        )
        .unwrap();
        let scan_report = verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: &scan_stamped,
            image_bytes: None,
            krr_bytes: None,
            expected_rotr_fingerprint: None,
            offset: None,
            flash_size: None,
            boot_only: false,
            validation: ValidationOptions::default(),
        })
        .unwrap();
        assert_eq!(scan_report.descriptor_offset, 0x0001_0000);
        assert!(
            scan_report
                .to_string()
                .contains("Descriptor Offset: 0x00010000"),
            "{scan_report}"
        );

        // 6. Auto-scan prefers a signed primary IMGC at 0x10000 over an earlier signed SubImgDescriptor IMGC at 0x0000:
        let sub_json = r#"{
            "identifier": "SubImgDescriptor",
            "descriptor_offset": "0x00000000",
            "flash_size": "0x00010000",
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
        let sub_prepared = ImgDescBuilder::from_json_str(sub_json, None)
            .unwrap()
            .prepare(None, false)
            .unwrap();
        let sub_signed = sub_prepared.sign_with(&signer).unwrap();

        let mut prio_flash = vec![0xFFu8; 0x2_0000];
        prio_flash[..sub_signed.as_bytes().len()].copy_from_slice(sub_signed.as_bytes());
        let prio_prepared = ImgDescBuilder::from_json_str(json, None)
            .unwrap()
            .prepare(Some(&prio_flash), true)
            .unwrap();
        let prio_signed = prio_prepared.sign_with(&signer).unwrap();
        let mut prio_stamped = prio_prepared.composed_image.unwrap();
        composer::stamp_descriptor_into_image(
            &mut prio_stamped,
            prio_signed.descriptor_offset(),
            prio_signed.as_bytes(),
            false,
        )
        .unwrap();
        let prio_report = verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: &prio_stamped,
            image_bytes: None,
            krr_bytes: None,
            expected_rotr_fingerprint: None,
            offset: None,
            flash_size: None,
            boot_only: false,
            validation: ValidationOptions::default(),
        })
        .unwrap();
        assert_eq!(prio_report.descriptor_offset, 0x0001_0000);
        assert!(
            prio_report
                .to_string()
                .contains("Descriptor Offset: 0x00010000"),
            "{prio_report}"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_config_rejects_unknown_fields_and_override_behaviors() {
        // Unknown field typo (e.g. `max_imgd_bytes` instead of `max_imgd_size`) must be rejected.
        let typo_json = r#"{
            "identifier": "ImageDescriptor",
            "descriptor_offset": "0x00010000",
            "max_imgd_bytes": 2048,
            "version": {
                "image_vendor": "GOOGLE",
                "image_family": "TESTFAM",
                "image_domain": "PROD"
            },
            "regions": []
        }"#;
        assert!(ImgDescBuilder::from_json_str(typo_json, None).is_err());

        // `allow_non_ascii_names(false)` must override JSON `"allow_non_ascii_names": true`.
        let non_ascii_json = r#"{
            "identifier": "ImageDescriptor",
            "descriptor_offset": "0x00010000",
            "allow_non_ascii_names": true,
            "version": {
                "image_vendor": "hex:80ff010203040506",
                "image_family": "TESTFAM",
                "image_domain": "PROD"
            },
            "regions": [
                {
                    "name": "IMGDESC",
                    "offset": "0x00010000",
                    "size": "0x00010000",
                    "flags": {}
                }
            ]
        }"#;
        assert!(
            ImgDescBuilder::from_json_str(non_ascii_json, None)
                .unwrap()
                .allow_non_ascii_names(false)
                .prepare(None, false)
                .is_err()
        );

        // Empty string name must be rejected even when `allow_non_ascii_names` is true.
        let empty_name_json = r#"{
            "identifier": "ImageDescriptor",
            "descriptor_offset": "0x00010000",
            "allow_non_ascii_names": true,
            "version": {
                "image_vendor": "",
                "image_family": "TESTFAM",
                "image_domain": "PROD"
            },
            "regions": [
                {
                    "name": "IMGDESC",
                    "offset": "0x00010000",
                    "size": "0x00010000",
                    "flags": {}
                }
            ]
        }"#;
        assert!(
            ImgDescBuilder::from_json_str(empty_name_json, None)
                .unwrap()
                .prepare(None, false)
                .is_err()
        );
    }

    #[test]
    fn test_protobuf_dual_parse_rejects_ambiguous_and_reports_errors() {
        use protobuf::Serialize;

        // Invalid garbage bytes report real parse errors from both parsers.
        let err = config::imgdesc_config_from_protobuf_bytes(&[0xFF, 0xFF, 0xFF]).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("ImageDescriptor ("), "{msg}");
        assert!(msg.contains("ImageDescriptorContainer ("), "{msg}");

        // Merged/ambiguous payload containing both ImageDescriptor body fields (field 3 version)
        // and ImageDescriptorContainer.signature (field 2), with field 1 and field 2 varint omitted.
        let desc = protobuf::proto!(imgdesc_rust_proto::ImageDescriptor {
            version: imgdesc_rust_proto::PayloadVersion {
                security_version: 1,
                image_vendor: identity_rust_proto::ImageVendor { name: "GOOGLE" },
                image_family: identity_rust_proto::ImageFamily { name: "TESTFAM" },
                image_domain: imgdesc_rust_proto::ImageDomain::Prod,
                image_timestamp: imgdesc_rust_proto::Timestamp { lo: 1, hi: 0 },
            },
        })
        .serialize()
        .unwrap();
        let mut container_with_sig =
            protobuf::proto!(imgdesc_rust_proto::ImageDescriptorContainer {
                signature: [crypto_rust_proto::SignatureContainer {
                    public_key: crypto_rust_proto::PublicKey {
                        key_domain: crypto_rust_proto::KeyDomain::PayloadProd,
                        slhdsa: crypto_rust_proto::SlhDsaPublicMaterial {
                            slhdsa: vec![0x11u8; 32],
                        },
                    },
                }],
            })
            .serialize()
            .unwrap();
        container_with_sig.extend_from_slice(&desc);
        let ambig_err =
            config::imgdesc_config_from_protobuf_bytes(&container_with_sig).unwrap_err();
        assert!(
            format!("{ambig_err:#}").contains("Ambiguous protobuf payload"),
            "{ambig_err:#}"
        );
    }

    #[test]
    fn test_read_region_bytes_prefers_composed_image_and_resolve_path_no_cwd_fallback() {
        let base_dir = std::path::Path::new("/nonexistent_dir_for_tlvtool_test");
        let resolved = composer::resolve_region_path(Some(base_dir), "missing_rel.bin");
        assert_eq!(resolved, base_dir.join("missing_rel.bin"));

        // When base_dir is None, relative path stays as-is.
        assert_eq!(
            composer::resolve_region_path(None, "rel.bin"),
            std::path::PathBuf::from("rel.bin")
        );

        // `read_region_bytes` must slice from `composed_image` without re-reading `reg.file`
        // (verified by pointing `reg.file` at a nonexistent path).
        let reg = config::RegionConfig {
            name: "RO_BOOT".to_string(),
            offset: config::NumberOrHex(0),
            size: config::NumberOrHex(0x1000),
            measurement_group: 1,
            version: 1,
            flags: config::RegionFlagsConfig {
                measure: true,
                ..Default::default()
            },
            file: Some("definitely_does_not_exist.bin".to_string()),
        };
        let composed = vec![0xABu8; 0x1000];
        let got = composer::read_region_bytes(&reg, Some(base_dir), Some(&composed)).unwrap();
        assert_eq!(got, composed);
    }
}
