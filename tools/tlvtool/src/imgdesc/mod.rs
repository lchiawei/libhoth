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
pub use builder::ImgDescSignAlg;
pub use builder::LocalSoftwareSigner;
pub use builder::PreparedImgDesc;
pub use builder::SignedImgDesc;
pub use builder::SignedImgDescBuilder;
pub use builder::SignerError;
pub use builder::UnsignedImgDesc;
pub use builder::build_detached_sigc_proto;
pub use builder::build_detached_sigc_proto_for_alg;
pub use builder::build_measurement_protos;
pub use builder::build_public_key_proto;
pub use builder::build_sigc_proto;
pub use builder::build_signature_proto;
pub use builder::digest_byte_len;
pub use builder::parse_hash_algorithm;
pub use composer::compose_flash_image;
pub use composer::stamp_descriptor_into_image;

pub use config::ImgDescConfig;
pub use config::MeasurementConfig;
pub use config::NumberOrHex;
pub use config::PayloadVersionConfig;
pub use config::PublicKeyConfig;
pub use config::RegionConfig;
pub use config::RegionFlagsConfig;
pub use config::SignatureContainerConfig;
pub use config::SignatureDataConfig;
pub use config::TargetWatchdogConfig;
pub use config::export_imgdesc_json_config;
pub use config::parse_image_domain;
pub use config::parse_key_domain;
pub use verifier::HostCrypto;
pub use verifier::HostDescriptorVerifier;
pub use verifier::HostStructureValidator;
pub use verifier::KrrTrustMode;
pub use verifier::SliceRegionHasher;
pub use verifier::VerificationReport;
pub use verifier::VerifiedKrr;
pub use verifier::VerifyOptions;
pub use verifier::parse_and_verify_krr;
pub use verifier::parse_and_verify_krr_with_pin;
pub use verifier::scan_flash_for_imgdesc;
pub use verifier::try_extract_imgc_or_imgd_at;
pub use verifier::verify_imgdesc_bytes;

use crate::bssl::BsslBackendError;
use alloc::format;
use alloc::string::String;
use openprot_imgdesc::ValidationError;

/// Structured error returned by public `tlvtool::imgdesc` APIs.
#[derive(Debug, thiserror::Error)]
pub enum ImgDescError {
    #[error("descriptor validation failed: {0:?}")]
    Validation(ValidationError),
    #[error("signature verification failed: {0:?}")]
    SignatureVerificationFailed(ValidationError),
    #[error(transparent)]
    Signer(#[from] SignerError),
    #[error(transparent)]
    Crypto(#[from] BsslBackendError),
    #[error(
        "target descriptor region at 0x{start:08x}..0x{end:08x} is not erased (0xFF) and overwrite is disabled"
    )]
    RegionNotErased { start: usize, end: usize },
    #[error("{0}")]
    InvalidConfig(String),
    #[error("{0}")]
    Composer(String),
    #[error("{0}")]
    Krr(String),
    #[error("{0}")]
    Protobuf(String),
    #[error("{0}")]
    Tlv(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Convenience result alias for public `tlvtool::imgdesc` APIs.
pub type ImgDescResult<T> = std::result::Result<T, ImgDescError>;

/// Runs `f` on a 4-byte-aligned view of `bytes`, borrowing directly when already
/// 4-byte aligned and copying into an aligned `Vec<u32>` otherwise.
pub(crate) fn with_aligned_tlv_bytes<T>(
    bytes: &[u8],
    f: impl FnOnce(&[u8]) -> ImgDescResult<T>,
) -> ImgDescResult<T> {
    if !bytes.len().is_multiple_of(4) {
        return Err(ImgDescError::Tlv(format!(
            "Malformed TLV container: length ({} bytes) is not 4-byte aligned",
            bytes.len()
        )));
    }
    if (bytes.as_ptr() as usize).is_multiple_of(4) {
        return f(bytes);
    }
    let words: alloc::vec::Vec<u32> = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(u32::from_le_bytes)
        .collect();
    f(zerocopy::IntoBytes::as_bytes(words.as_slice()))
}

#[cfg(test)]
mod e2e_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_imgdesc_json_config_schema_and_target_watchdog() {
        let json = r#"{
            "descriptor_offset": "0x0001_0000",
            "flash_size": 196608,
            "version": {
                "security_version": 2,
                "image_vendor": "GOOGLE",
                "image_family": "TESTFAM",
                "image_domain": "PROD"
            },
            "regions": [
                {
                    "name": "IMGDESC",
                    "offset": "0x00010000",
                    "size": "0x00010000",
                    "flags": { "write_protect": true }
                }
            ],
            "target_watchdog": {
                "initial_delay_seconds": 10,
                "watchdog_timeout_seconds": 30,
                "hold_in_reset_microseconds": 5000,
                "disarm_after_seconds": 120
            }
        }"#;
        let cfg: ImgDescConfig = serde_json::from_str(json).unwrap();
        assert_eq!(cfg.identifier, "ImageDescriptor");
        assert_eq!(cfg.descriptor_offset.0, 0x0001_0000);
        assert_eq!(cfg.flash_size.map(|n| n.0), Some(0x0003_0000));
        assert_eq!(
            cfg.target_watchdog,
            Some(TargetWatchdogConfig {
                initial_delay_seconds: 10,
                watchdog_timeout_seconds: 30,
                hold_in_reset_microseconds: 5000,
                disarm_after_seconds: 120,
            })
        );
        let serialized = serde_json::to_string(&cfg).unwrap();
        assert!(serialized.contains("\"target_watchdog\""));
        assert_eq!(
            serde_json::from_str::<ImgDescConfig>(&serialized).unwrap(),
            cfg
        );

        // Unknown field inside target_watchdog must be rejected by deny_unknown_fields.
        let bad_twch = json.replace("\"disarm_after_seconds\": 120", "\"unknown_field\": 1");
        assert!(serde_json::from_str::<ImgDescConfig>(&bad_twch).is_err());

        // Without target_watchdog, serialization omits the field cleanly.
        let mut without_twch = cfg;
        without_twch.target_watchdog = None;
        assert!(
            !serde_json::to_string(&without_twch)
                .unwrap()
                .contains("target_watchdog")
        );
    }

    #[test]
    fn test_imgdesc_prepare_twch_and_json_roundtrip() {
        use crate::crypto::MLDSA44_PUBLIC_KEY_LEN;
        use crate::crypto::sha256;
        use crate::crypto::sha384;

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
            ],
            "target_watchdog": {
                "initial_delay_seconds": 10,
                "watchdog_timeout_seconds": 30,
                "hold_in_reset_microseconds": 5000,
                "disarm_after_seconds": 120
            }
        }"#;

        let prepared = ImgDescBuilder::from_json_str(json, None)
            .unwrap()
            .prepare(Some(&flash), true)
            .unwrap();

        let imgd_bytes = prepared.unsigned.as_bytes();
        assert_eq!(prepared.unsigned.imgd_digest(), &sha256(imgd_bytes));
        assert_eq!(
            prepared.unsigned.imgd_sha384(),
            &sha384(imgd_bytes).unwrap()
        );

        let dummy_pk = [0x55u8; MLDSA44_PUBLIC_KEY_LEN];
        let mu = prepared.unsigned.mldsa44_mu(&dummy_pk).unwrap();
        let mut expected_mu = [0u8; 64];
        crate::crypto::compute_mldsa44_mu(&dummy_pk, imgd_bytes, &mut expected_mu).unwrap();
        assert_eq!(mu, expected_mu);

        // Export to JSON config (including TWCH) and rebuild without flash image: byte-identical!
        let exported_cfg = export_imgdesc_json_config(imgd_bytes).unwrap();
        assert_eq!(
            exported_cfg.target_watchdog,
            Some(TargetWatchdogConfig {
                initial_delay_seconds: 10,
                watchdog_timeout_seconds: 30,
                hold_in_reset_microseconds: 5000,
                disarm_after_seconds: 120,
            })
        );
        assert_eq!(exported_cfg.measurements.len(), 1);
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
    fn test_imgdesc_sign_and_attach_m4p3_ml44_and_json_roundtrip() {
        use crate::crypto::P384_SCALAR_BYTES;
        use crate::crypto::sha256;
        use core::sync::atomic::AtomicUsize;
        use core::sync::atomic::Ordering;
        use openprot_imgdesc::DescriptorSigner;
        use openprot_imgdesc::ValidationOptions;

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

        let mut ec_priv = [0u8; P384_SCALAR_BYTES];
        ec_priv[P384_SCALAR_BYTES - 1] = 11;
        let mldsa_seed = [0x99u8; 32];

        let signer = LocalSoftwareSigner::from_key_bytes(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Some(&ec_priv),
            Some(&mldsa_seed),
        )
        .unwrap();

        struct CountingSigner<'a> {
            calls: AtomicUsize,
            inner: &'a LocalSoftwareSigner,
        }
        impl DescriptorSigner for CountingSigner<'_> {
            type Error = SignerError;
            fn sign_descriptor(
                &self,
                imgd_bytes: &[u8],
                out_buf: &mut [u8],
            ) -> core::result::Result<usize, Self::Error> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.inner.sign_descriptor(imgd_bytes, out_buf)
            }
        }

        let counting = CountingSigner {
            calls: AtomicUsize::new(0),
            inner: &signer,
        };
        let signed = prepared.sign_with(&counting).unwrap();
        assert_eq!(counting.calls.load(Ordering::SeqCst), 1);

        // Export signed M4P3 IMGC to JSON and rebuild key-free: byte-for-byte identical!
        let exported_cfg = export_imgdesc_json_config(signed.as_bytes()).unwrap();
        let exported_json = serde_json::to_string_pretty(&exported_cfg).unwrap();
        let rebuilt = ImgDescBuilder::from_json_str(&exported_json, None)
            .unwrap()
            .prepare(None, false)
            .unwrap();
        assert_eq!(
            rebuilt.prebuilt_signed.unwrap().as_bytes(),
            signed.as_bytes()
        );

        let mut stamped_flash = prepared.composed_image.unwrap();
        stamp_descriptor_into_image(
            &mut stamped_flash,
            signed.descriptor_offset(),
            signed.as_bytes(),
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
        assert!(report.to_string().contains("PASSED"), "{report}");

        // Build a matching KRR (v2) with M4P3 KFIP (SHA-256) and IDDG and verify authorization:
        let (px, py) = crate::crypto::p384_public_from_private(&ec_priv).unwrap();
        let mut mldsa_pk = [0u8; 1312];
        crate::crypto::mldsa44_pub_from_seed(&mldsa_seed, &mut mldsa_pk).unwrap();
        let mut fp_input = Vec::from(px);
        fp_input.extend_from_slice(&py);
        fp_input.extend_from_slice(&mldsa_pk);
        let m4p3_fp = sha256(&fp_input);

        let krr_unsigned = crate::RecordBuilder::new()
            .version(2)
            .image_vendor("GOOGLE")
            .image_family("TESTFAM")
            .add_fingerprint(
                crypto_rust_proto::KeyDomain::PayloadProd,
                crate::crypto::Algorithm::HybridP384Mldsa,
                m4p3_fp,
            )
            .add_image_digest(*signed.imgd_digest())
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
        assert_eq!(
            krr_report.krr_trust_mode,
            Some(KrrTrustMode::KrotUnsigned),
            "{krr_report}"
        );

        // Tamper with a measured flash byte and confirm verification fails:
        let mut tampered_flash = stamped_flash;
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
        use crate::crypto::MLDSA44_PUBLIC_KEY_LEN;
        use openprot_imgdesc::MAX_FIRMWARE_IMGD_SIZE_BYTES;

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

        assert!(
            ImgDescBuilder::from_json_str(&json, None)
                .unwrap()
                .prepare(None, false)
                .is_err()
        );
        assert!(
            ImgDescBuilder::from_json_str(&json, None)
                .unwrap()
                .allow_non_ascii_names(true)
                .prepare(None, false)
                .is_err()
        );
        let prepared = ImgDescBuilder::from_json_str(&json, None)
            .unwrap()
            .descriptor_alignment(0x1000)
            .write_protect_alignment(0x1000)
            .allow_non_ascii_names(true)
            .prepare(None, false)
            .unwrap();
        assert!(prepared.unsigned.as_bytes().len() > MAX_FIRMWARE_IMGD_SIZE_BYTES);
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
}
