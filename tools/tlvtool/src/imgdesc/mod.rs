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

pub mod builder;
pub mod composer;
pub mod config;
pub mod verifier;

pub use builder::LocalSoftwareSigner;
pub use builder::SignedImgDesc;
pub use builder::SignedImgDescBuilder;
pub use builder::SignerError;
pub use builder::UnsignedImgDesc;
pub use builder::build_detached_sigc_proto;
pub use composer::compose_flash_image;
pub use composer::stamp_descriptor_into_image;
pub use config::ImgDescConfig;
pub use config::export_imgdesc_json_config;
pub use verifier::HostCrypto;
pub use verifier::HostDescriptorVerifier;
pub use verifier::HostStructureValidator;
pub use verifier::SliceRegionHasher;
pub use verifier::VerificationReport;
pub use verifier::VerifyOptions;
pub use verifier::scan_flash_for_imgdesc;
pub use verifier::try_extract_imgc_or_imgd_at;
pub use verifier::verify_imgdesc_bytes;

#[cfg(test)]
mod tests {
    use super::*;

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
}
