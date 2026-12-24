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

//! JSON configuration schema and TLV-to-JSON exporter for `tlvtool imgdesc` (`layout.json`).

use crate::imgdesc::ImgDescError;
use crate::imgdesc::ImgDescResult;
use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec::Vec;
use openprot_imgdesc::ValidationOptions;
use serde::Deserialize;
use serde::Deserializer;
use serde::Serialize;
use serde::Serializer;
use serde::de;

/// A `u32` value that can be written in JSON as either an integer (`65536`) or a hex/decimal
/// string (`"0x00010000"`, `"65536"`), and serializes back to `"0x{:08x}"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NumberOrHex(pub u32);

impl NumberOrHex {
    pub fn parse_str(s: &str) -> ImgDescResult<u32> {
        let trimmed = s.trim();
        let val = if let Some(hex_part) = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
        {
            u32::from_str_radix(&hex_part.replace('_', ""), 16)
                .map_err(|e| ImgDescError::InvalidConfig(format!("invalid hex u32 '{s}': {e}")))?
        } else {
            trimmed
                .replace('_', "")
                .parse::<u32>()
                .map_err(|e| ImgDescError::InvalidConfig(format!("invalid u32 '{s}': {e}")))?
        };
        Ok(val)
    }
}

impl From<u32> for NumberOrHex {
    fn from(v: u32) -> Self {
        Self(v)
    }
}

impl Serialize for NumberOrHex {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("0x{:08x}", self.0))
    }
}

impl<'de> Deserialize<'de> for NumberOrHex {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = NumberOrHex;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a u32 integer or hex/decimal string (e.g. \"0x00010000\" or 65536)")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> core::result::Result<Self::Value, E> {
                u32::try_from(v)
                    .map(NumberOrHex)
                    .map_err(|_| E::custom(format!("u32 out of range: {v}")))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> core::result::Result<Self::Value, E> {
                u32::try_from(v)
                    .map(NumberOrHex)
                    .map_err(|_| E::custom(format!("u32 out of range: {v}")))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> core::result::Result<Self::Value, E> {
                NumberOrHex::parse_str(v)
                    .map(NumberOrHex)
                    .map_err(|e| E::custom(format!("invalid u32 '{v}': {e}")))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

fn default_identifier() -> String {
    "ImageDescriptor".to_string()
}

fn default_region_version() -> u32 {
    1
}

fn default_hash_alg() -> String {
    "SHA2_256".to_string()
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Top-level JSON configuration for building or exporting an `ImageDescriptor` (`IMGD`) /
/// `ImageDescriptorContainer` (`IMGC`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImgDescConfig {
    #[serde(default = "default_identifier")]
    pub identifier: String,

    pub descriptor_offset: NumberOrHex,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flash_size: Option<NumberOrHex>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor_alignment: Option<NumberOrHex>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_alignment: Option<NumberOrHex>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_protect_alignment: Option<NumberOrHex>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_imgd_size: Option<NumberOrHex>,

    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_non_ascii_names: bool,

    pub version: PayloadVersionConfig,

    #[serde(default)]
    pub regions: Vec<RegionConfig>,

    #[serde(default)]
    pub measurements: Vec<MeasurementConfig>,

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_keys: Vec<PublicKeyConfig>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_watchdog: Option<TargetWatchdogConfig>,

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<SignatureContainerConfig>,
}

impl ImgDescConfig {
    /// Derives [`ValidationOptions`] from this configuration.
    ///
    /// When the declarative config explicitly sets `identifier == "SubImgDescriptor"`,
    /// `allow_sub_image_descriptor` is enabled automatically because the layout author
    /// explicitly authored a subordinate descriptor. By contrast, binary verification and
    /// signing commands (`verify`, `sign`, `attach`) operate on opaque binary inputs and
    /// require an explicit `--allow-sub-image-descriptor` opt-in so a subordinate
    /// descriptor cannot be mistaken for a primary boot descriptor.
    pub fn validation_options(&self) -> ValidationOptions {
        let mut opts = ValidationOptions::default()
            .with_offsets(Some(self.descriptor_offset.0), self.flash_size.map(|n| n.0));
        if let Some(a) = self.descriptor_alignment {
            opts.descriptor_alignment = a.0;
        }
        if let Some(a) = self.region_alignment {
            opts.region_alignment = a.0;
        }
        if let Some(a) = self.write_protect_alignment {
            opts.write_protect_alignment = a.0;
        }
        if let Some(m) = self.max_imgd_size {
            opts.max_imgd_bytes = Some(m.0 as usize);
        }
        if self.allow_non_ascii_names {
            opts.require_ascii_names = false;
        }
        if self.identifier == "SubImgDescriptor" {
            opts.allow_sub_image_descriptor = true;
        }
        opts
    }

    /// Derives [`ValidationOptions`] and fills `flash_size` from `image.len()` when
    /// `self.flash_size` is not configured.
    pub fn validation_options_for_image(
        &self,
        image: Option<&[u8]>,
    ) -> ImgDescResult<ValidationOptions> {
        let mut opts = self.validation_options();
        if opts.flash_size.is_none()
            && let Some(img) = image
        {
            opts.flash_size = Some(u32::try_from(img.len()).map_err(|_| {
                ImgDescError::InvalidConfig("Flash image size exceeds u32::MAX (4 GiB)".to_string())
            })?);
        }
        Ok(opts)
    }
}

/// Configuration for optional `TargetWatchdog` (`TWCH`) embedded inside `IMGD`.
///
/// `watchdog_timeout_seconds` must be non-zero when `target_watchdog` is present (an
/// all-zero watchdog config would misconfigure a 0-second timeout). `initial_delay_seconds`
/// defaults to `0` (no delay) and `disarm_after_seconds` defaults to `0` (never disarms).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetWatchdogConfig {
    #[serde(default)]
    pub initial_delay_seconds: u32,
    pub watchdog_timeout_seconds: u32,
    pub hold_in_reset_microseconds: u32,
    #[serde(default)]
    pub disarm_after_seconds: u32,
}

impl TargetWatchdogConfig {
    /// Rejects misconfigured watchdog timeouts (`watchdog_timeout_seconds == 0`).
    pub fn validate(&self) -> ImgDescResult<()> {
        if self.watchdog_timeout_seconds == 0 {
            return Err(ImgDescError::InvalidConfig(
                "target_watchdog.watchdog_timeout_seconds must be greater than 0".to_string(),
            ));
        }
        Ok(())
    }
}

/// Configuration for `PayloadVersion` (`VERS`) and its optional `ImageVersion` (`IVER`).
///
/// Both `security_version` and `image_domain` (`"PROD"`, `"DEV"`, or `"TEST"`) are mandatory
/// so layout files cannot silently default to `PROD` with anti-rollback version `0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayloadVersionConfig {
    pub security_version: u32,

    pub image_vendor: String,

    pub image_family: String,

    pub image_domain: String,

    #[serde(default)]
    pub image_timestamp: u64,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_version: Option<String>,
}

/// Configuration for a single flash `Region` (`REGN`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegionConfig {
    pub name: String,

    pub offset: NumberOrHex,

    pub size: NumberOrHex,

    #[serde(default)]
    pub measurement_group: u32,

    #[serde(default = "default_region_version")]
    pub version: u32,

    #[serde(default)]
    pub flags: RegionFlagsConfig,

    /// Optional path to a binary file to splice into this region during `prepare` / `build`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
}

/// Boolean flags for `RegionFlags` (`REGN.flags`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RegionFlagsConfig {
    pub measure: bool,
    pub measure_deferred: bool,
    pub write_protect: bool,
    pub persistent: bool,
    pub mailbox: bool,
    pub rot_private: bool,
    pub subregion: bool,
}

/// Configuration for a `Measurement` (`MEAS`) group digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasurementConfig {
    pub measurement_group: u32,

    #[serde(default = "default_hash_alg")]
    pub algorithm: String,

    /// Hex-encoded digest. If omitted during `prepare` / `build`, computed automatically
    /// over all measured regions in `measurement_group`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

/// Configuration for a `PublicKey` (`PKEY`) entry inside `IMGD` or `SIGC`.
///
/// # Byte Order
/// EC coordinate hex fields (`x_le`, `y_le`) use **OpenPRoT wire little-endian** byte order
/// (matching `crypto.proto` / `crypto_tlv` wire words for lossless `inspect --format json`
/// round-trips). By contrast, CLI key files (`--ec-public-key`, `--ec-private-key`) use
/// standard **big-endian** encodings and are converted to wire little-endian automatically.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKeyConfig {
    pub key_domain: String,
    pub algorithm: String,

    /// Wire little-endian EC coordinate `x` in hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x_le: Option<String>,

    /// Wire little-endian EC coordinate `y` in hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y_le: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slhdsa: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modulus: Option<String>,
}

/// Configuration for a `Signature` (`SIGN`) entry inside `SIGC`.
///
/// # Byte Order
/// EC scalar hex fields (`r_le`, `s_le`) use **OpenPRoT wire little-endian** byte order
/// (matching `crypto.proto` / `crypto_tlv` wire words for lossless `inspect --format json`
/// round-trips). By contrast, CLI detached signature files (`--ec-signature`) use
/// standard **big-endian** DER or raw P1363 encodings and are converted automatically.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureDataConfig {
    pub algorithm: String,

    /// Wire little-endian EC signature scalar `r` in hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r_le: Option<String>,

    /// Wire little-endian EC signature scalar `s` in hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s_le: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slhdsa: Option<String>,
}

/// Configuration for a `SignatureContainer` (`SIGC`) entry inside `IMGC`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureContainerConfig {
    pub public_key: PublicKeyConfig,
    pub signature: SignatureDataConfig,
}

/// Parses an `ImageDomain` string (`"PROD"`, `"DEV"`, `"TEST"`, case-insensitive).
pub fn parse_image_domain(s: &str) -> ImgDescResult<imgdesc_rust_proto::ImageDomain> {
    match s.trim().to_ascii_uppercase().as_str() {
        "PROD" | "IMAGE_DOMAIN_PROD" => Ok(imgdesc_rust_proto::ImageDomain::Prod),
        "DEV" | "DEV_" | "IMAGE_DOMAIN_DEV" => Ok(imgdesc_rust_proto::ImageDomain::Dev),
        "TEST" | "IMAGE_DOMAIN_TEST" => Ok(imgdesc_rust_proto::ImageDomain::Test),
        _ => Err(ImgDescError::InvalidConfig(format!(
            "Unknown image_domain '{s}'. Valid values: PROD, DEV, TEST"
        ))),
    }
}

/// Parses a `KeyDomain` string for `imgdesc` (`prod`, `dev`, `test`, `bios_prod`, `bios_dev`,
/// `rotr`, `authz_cmd` / `acmd`, case-insensitive).
pub fn parse_key_domain(s: &str) -> ImgDescResult<crypto_rust_proto::KeyDomain> {
    match s.trim().to_ascii_lowercase().as_str() {
        "prod" | "payload_prod" => Ok(crypto_rust_proto::KeyDomain::PayloadProd),
        "dev" | "payload_dev" => Ok(crypto_rust_proto::KeyDomain::PayloadDev),
        "test" | "payload_test" => Ok(crypto_rust_proto::KeyDomain::PayloadTest),
        "bios_prod" => Ok(crypto_rust_proto::KeyDomain::BiosProd),
        "bios_dev" => Ok(crypto_rust_proto::KeyDomain::BiosDev),
        "rotr" => Ok(crypto_rust_proto::KeyDomain::Rotr),
        "authz_cmd" | "acmd" => Ok(crypto_rust_proto::KeyDomain::AuthzCmd),
        _ => Err(ImgDescError::InvalidConfig(format!(
            "Unknown key domain '{s}'. Valid domains: prod, dev, test, bios_prod, bios_dev, rotr, authz_cmd"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_number_or_hex_parsing() {
        assert_eq!(NumberOrHex::parse_str("0x00010000").unwrap(), 0x10000);
        assert_eq!(NumberOrHex::parse_str("0X1000").unwrap(), 0x1000);
        assert_eq!(NumberOrHex::parse_str("65536").unwrap(), 65536);
        assert_eq!(NumberOrHex::parse_str("0x0001_0000").unwrap(), 0x10000);
        assert!(NumberOrHex::parse_str("not_a_num").is_err());

        let parsed: NumberOrHex = serde_json::from_str("\"0x00010000\"").unwrap();
        assert_eq!(parsed.0, 0x10000);
        assert_eq!(serde_json::to_string(&parsed).unwrap(), "\"0x00010000\"");
        let parsed_int: NumberOrHex = serde_json::from_str("65536").unwrap();
        assert_eq!(parsed_int.0, 0x10000);
    }

    #[test]
    fn test_parse_domains() {
        assert_eq!(
            parse_image_domain("PROD").unwrap(),
            imgdesc_rust_proto::ImageDomain::Prod
        );
        assert_eq!(
            parse_image_domain("DEV").unwrap(),
            imgdesc_rust_proto::ImageDomain::Dev
        );
        assert!(parse_image_domain("UNKNOWN").is_err());

        assert_eq!(
            parse_key_domain("authz_cmd").unwrap(),
            crypto_rust_proto::KeyDomain::AuthzCmd
        );
        assert_eq!(
            parse_key_domain("AUTHZ_CMD").unwrap(),
            crypto_rust_proto::KeyDomain::AuthzCmd
        );
        assert_eq!(
            parse_key_domain("ACMD").unwrap(),
            crypto_rust_proto::KeyDomain::AuthzCmd
        );
        assert!(parse_key_domain("unknown").is_err());
    }

    #[test]
    fn test_imgdesc_config_requires_explicit_domain_sv_and_valid_watchdog() {
        // Missing image_domain must fail deserialization (no silent PROD default).
        let missing_domain = r#"{
            "descriptor_offset": "0x00010000",
            "version": {
                "security_version": 1,
                "image_vendor": "GOOGLE",
                "image_family": "TESTFAM"
            },
            "regions": []
        }"#;
        assert!(serde_json::from_str::<ImgDescConfig>(missing_domain).is_err());

        // Missing security_version must fail deserialization (no silent 0 default).
        let missing_sv = r#"{
            "descriptor_offset": "0x00010000",
            "version": {
                "image_vendor": "GOOGLE",
                "image_family": "TESTFAM",
                "image_domain": "PROD"
            },
            "regions": []
        }"#;
        assert!(serde_json::from_str::<ImgDescConfig>(missing_sv).is_err());

        // Empty target_watchdog object must fail deserialization.
        let empty_twch = r#"{
            "descriptor_offset": "0x00010000",
            "version": {
                "security_version": 1,
                "image_vendor": "GOOGLE",
                "image_family": "TESTFAM",
                "image_domain": "PROD"
            },
            "regions": [],
            "target_watchdog": {}
        }"#;
        assert!(serde_json::from_str::<ImgDescConfig>(empty_twch).is_err());

        // watchdog_timeout_seconds == 0 must fail validation.
        let zero_timeout = TargetWatchdogConfig {
            initial_delay_seconds: 0,
            watchdog_timeout_seconds: 0,
            hold_in_reset_microseconds: 1000,
            disarm_after_seconds: 0,
        };
        assert!(zero_timeout.validate().is_err());
        let ok_watchdog = TargetWatchdogConfig {
            watchdog_timeout_seconds: 30,
            ..zero_timeout
        };
        assert!(ok_watchdog.validate().is_ok());

        // Wire little-endian EC JSON fields require explicit _le names; bare x/y/r/s fail.
        let bare_pk = r#"{"key_domain":"prod","algorithm":"P384","x":"11","y":"22"}"#;
        assert!(serde_json::from_str::<PublicKeyConfig>(bare_pk).is_err());
        let bare_sig = r#"{"algorithm":"M4P3","r":"33","s":"44"}"#;
        assert!(serde_json::from_str::<SignatureDataConfig>(bare_sig).is_err());
        let valid_pk = r#"{"key_domain":"prod","algorithm":"P384","x_le":"11","y_le":"22"}"#;
        let parsed_pk: PublicKeyConfig = serde_json::from_str(valid_pk).unwrap();
        assert_eq!(parsed_pk.x_le.as_deref(), Some("11"));
        assert_eq!(parsed_pk.y_le.as_deref(), Some("22"));
        let valid_sig = r#"{"algorithm":"M4P3","r_le":"33","s_le":"44"}"#;
        let parsed_sig: SignatureDataConfig = serde_json::from_str(valid_sig).unwrap();
        assert_eq!(parsed_sig.r_le.as_deref(), Some("33"));
        assert_eq!(parsed_sig.s_le.as_deref(), Some("44"));
    }
}
