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

use crate::crypto::to_hex;
use crate::imgdesc::ImgDescError;
use crate::imgdesc::ImgDescResult;
use crate::imgdesc::verifier::stream_validate_standalone_imgc;
use crate::imgdesc::with_aligned_tlv_bytes;
use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec::Vec;
use openprot_imgdesc::DEFAULT_LOCKDOWN_ALIGNMENT;
use openprot_imgdesc::IMG_DESCRIPTOR_MAGIC;
use openprot_imgdesc::REGION_ALIGNMENT;
use openprot_imgdesc::ValidationOptions;
use openprot_imgdesc::extract_ascii_name;
use openprot_imgdesc::parse_single_root;
use openprot_imgdesc::validate_imgd_structure_with_options;
use openprot_tlv::TlvItem;
use openprot_tlv::TlvQuery;
use proto::crypto::PublicKeyExt;
use proto::crypto::PublicKeyKeyMaterial;
use proto::crypto::SignatureContainerExt;
use proto::crypto::SignatureExt;
use proto::crypto::SignatureSignature;
use proto::imgdesc::ImageDescriptorContainerExt;
use proto::imgdesc::ImageDescriptorExt;
use proto::imgdesc::ImageVersionExt;
use proto::imgdesc::MeasurementDigest;
use proto::imgdesc::MeasurementExt;
use proto::imgdesc::PayloadVersionExt;
use serde::Deserialize;
use serde::Deserializer;
use serde::Serialize;
use serde::Serializer;
use serde::de;
use zerocopy::IntoBytes;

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

/// Formats an `imgdesc_tlv::ImageDomain` back to its canonical JSON string.
pub fn format_image_domain(domain: proto::imgdesc::ImageDomain) -> ImgDescResult<String> {
    match domain {
        proto::imgdesc::ImageDomain::PROD => Ok("PROD".to_string()),
        proto::imgdesc::ImageDomain::DEV => Ok("DEV".to_string()),
        proto::imgdesc::ImageDomain::TEST => Ok("TEST".to_string()),
        _ => Err(ImgDescError::InvalidConfig(format!(
            "Unsupported ImageDomain raw value: 0x{:08x}",
            domain.0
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

/// Formats a `crypto_tlv::KeyDomain` to its canonical `tlvtool` string (`prod`, `dev`, `test`,
/// `bios_prod`, `bios_dev`, `rotr`, `authz_cmd`).
pub fn format_key_domain(domain: proto::crypto::KeyDomain) -> ImgDescResult<String> {
    match domain {
        proto::crypto::KeyDomain::PAYLOAD_PROD => Ok("prod".to_string()),
        proto::crypto::KeyDomain::PAYLOAD_DEV => Ok("dev".to_string()),
        proto::crypto::KeyDomain::PAYLOAD_TEST => Ok("test".to_string()),
        proto::crypto::KeyDomain::BIOS_PROD => Ok("bios_prod".to_string()),
        proto::crypto::KeyDomain::BIOS_DEV => Ok("bios_dev".to_string()),
        proto::crypto::KeyDomain::ROTR => Ok("rotr".to_string()),
        proto::crypto::KeyDomain::AUTHZ_CMD => Ok("authz_cmd".to_string()),
        _ => Err(ImgDescError::InvalidConfig(format!(
            "Unsupported KeyDomain raw value: 0x{:08x}",
            domain.0
        ))),
    }
}

/// Formats an 8-byte fixed identifier (`image_vendor`, `image_family`, `REGN.name`) losslessly,
/// returning `(formatted_string, required_non_ascii)`.
pub fn format_fixed_name_lossless(bytes: &[u8; 8]) -> (String, bool) {
    if let Ok(ascii) = extract_ascii_name(bytes)
        && !ascii.starts_with("hex:")
    {
        return (ascii.to_string(), false);
    }
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    if len > 0
        && bytes[len..].iter().all(|&b| b == 0)
        && let Ok(utf8) = core::str::from_utf8(&bytes[..len])
        && !utf8.starts_with("hex:")
    {
        return (utf8.to_string(), true);
    }
    (format!("hex:{}", to_hex(bytes)), true)
}

fn export_pkey_config(
    pkey: &TlvItem<'_, proto::crypto::PublicKey>,
) -> ImgDescResult<PublicKeyConfig> {
    let key_domain = format_key_domain(pkey.data.key_domain)?;
    match pkey
        .key_material()
        .ok_or_else(|| ImgDescError::Tlv("PublicKey is missing key material".to_string()))?
    {
        PublicKeyKeyMaterial::P256(k) => Ok(PublicKeyConfig {
            key_domain,
            algorithm: "P256".to_string(),
            x_le: Some(to_hex(k.data.x.as_bytes())),
            y_le: Some(to_hex(k.data.y.as_bytes())),
            ..Default::default()
        }),
        PublicKeyKeyMaterial::P384(k) => Ok(PublicKeyConfig {
            key_domain,
            algorithm: "P384".to_string(),
            x_le: Some(to_hex(k.data.x.as_bytes())),
            y_le: Some(to_hex(k.data.y.as_bytes())),
            ..Default::default()
        }),
        PublicKeyKeyMaterial::Mldsa(k) => Ok(PublicKeyConfig {
            key_domain,
            algorithm: "ML44".to_string(),
            mldsa: Some(to_hex(&k.data.mldsa)),
            ..Default::default()
        }),
        PublicKeyKeyMaterial::HybridP256Mldsa(k) => Ok(PublicKeyConfig {
            key_domain,
            algorithm: "M4P2".to_string(),
            x_le: Some(to_hex(k.data.x.as_bytes())),
            y_le: Some(to_hex(k.data.y.as_bytes())),
            mldsa: Some(to_hex(&k.data.mldsa)),
            ..Default::default()
        }),
        PublicKeyKeyMaterial::HybridP384Mldsa(k) => Ok(PublicKeyConfig {
            key_domain,
            algorithm: "M4P3".to_string(),
            x_le: Some(to_hex(k.data.x.as_bytes())),
            y_le: Some(to_hex(k.data.y.as_bytes())),
            mldsa: Some(to_hex(&k.data.mldsa)),
            ..Default::default()
        }),
        PublicKeyKeyMaterial::Slhdsa(k) => Ok(PublicKeyConfig {
            key_domain,
            algorithm: "SPX+".to_string(),
            slhdsa: Some(to_hex(k.data.slhdsa.as_bytes())),
            ..Default::default()
        }),
        PublicKeyKeyMaterial::HybridP256Slhdsa(k) => Ok(PublicKeyConfig {
            key_domain,
            algorithm: "H+S2".to_string(),
            x_le: Some(to_hex(k.data.x.as_bytes())),
            y_le: Some(to_hex(k.data.y.as_bytes())),
            slhdsa: Some(to_hex(k.data.slhdsa.as_bytes())),
            ..Default::default()
        }),
        PublicKeyKeyMaterial::HybridP384Slhdsa(k) => Ok(PublicKeyConfig {
            key_domain,
            algorithm: "H+S3".to_string(),
            x_le: Some(to_hex(k.data.x.as_bytes())),
            y_le: Some(to_hex(k.data.y.as_bytes())),
            slhdsa: Some(to_hex(k.data.slhdsa.as_bytes())),
            ..Default::default()
        }),
        PublicKeyKeyMaterial::Rsa2048(k) => Ok(PublicKeyConfig {
            key_domain,
            algorithm: "RSA2".to_string(),
            modulus: Some(to_hex(&k.data.modulus)),
            ..Default::default()
        }),
        PublicKeyKeyMaterial::Rsa3072(k) => Ok(PublicKeyConfig {
            key_domain,
            algorithm: "RSA3".to_string(),
            modulus: Some(to_hex(&k.data.modulus)),
            ..Default::default()
        }),
        PublicKeyKeyMaterial::Rsa4096(k) => Ok(PublicKeyConfig {
            key_domain,
            algorithm: "RSA4".to_string(),
            modulus: Some(to_hex(&k.data.modulus)),
            ..Default::default()
        }),
    }
}

fn export_signature_config(
    sign: &TlvItem<'_, proto::crypto::Signature>,
) -> ImgDescResult<SignatureDataConfig> {
    match sign
        .signature()
        .ok_or_else(|| ImgDescError::Tlv("Signature is missing signature material".to_string()))?
    {
        SignatureSignature::P256(s) => Ok(SignatureDataConfig {
            algorithm: "P256".to_string(),
            r_le: Some(to_hex(s.data.r.as_bytes())),
            s_le: Some(to_hex(s.data.s.as_bytes())),
            ..Default::default()
        }),
        SignatureSignature::P384(s) => Ok(SignatureDataConfig {
            algorithm: "P384".to_string(),
            r_le: Some(to_hex(s.data.r.as_bytes())),
            s_le: Some(to_hex(s.data.s.as_bytes())),
            ..Default::default()
        }),
        SignatureSignature::Mldsa(s) => Ok(SignatureDataConfig {
            algorithm: "ML44".to_string(),
            mldsa: Some(to_hex(&s.data.mldsa)),
            ..Default::default()
        }),
        SignatureSignature::HybridP256Mldsa(s) => Ok(SignatureDataConfig {
            algorithm: "M4P2".to_string(),
            r_le: Some(to_hex(s.data.r.as_bytes())),
            s_le: Some(to_hex(s.data.s.as_bytes())),
            mldsa: Some(to_hex(&s.data.mldsa)),
            ..Default::default()
        }),
        SignatureSignature::HybridP384Mldsa(s) => Ok(SignatureDataConfig {
            algorithm: "M4P3".to_string(),
            r_le: Some(to_hex(s.data.r.as_bytes())),
            s_le: Some(to_hex(s.data.s.as_bytes())),
            mldsa: Some(to_hex(&s.data.mldsa)),
            ..Default::default()
        }),
        SignatureSignature::Slhdsa(s) => Ok(SignatureDataConfig {
            algorithm: "SPX+".to_string(),
            slhdsa: Some(to_hex(s.data.slhdsa.as_bytes())),
            ..Default::default()
        }),
        SignatureSignature::HybridP256Slhdsa(s) => Ok(SignatureDataConfig {
            algorithm: "H+S2".to_string(),
            r_le: Some(to_hex(s.data.r.as_bytes())),
            s_le: Some(to_hex(s.data.s.as_bytes())),
            slhdsa: Some(to_hex(s.data.slhdsa.as_bytes())),
            ..Default::default()
        }),
        SignatureSignature::HybridP384Slhdsa(s) => Ok(SignatureDataConfig {
            algorithm: "H+S3".to_string(),
            r_le: Some(to_hex(s.data.r.as_bytes())),
            s_le: Some(to_hex(s.data.s.as_bytes())),
            slhdsa: Some(to_hex(s.data.slhdsa.as_bytes())),
            ..Default::default()
        }),
    }
}

type ImgdAndSigcs<'a> = (
    TlvItem<'a, proto::imgdesc::ImageDescriptor>,
    Vec<TlvItem<'a, proto::crypto::SignatureContainer>>,
);

fn extract_imgd_and_sigcs(aligned_bytes: &[u8]) -> ImgDescResult<ImgdAndSigcs<'_>> {
    let first = parse_single_root(aligned_bytes).map_err(ImgDescError::Validation)?;
    let permissive = ValidationOptions::permissive();
    if let Some(imgc) = first.cast::<proto::imgdesc::ImageDescriptorContainer>() {
        stream_validate_standalone_imgc(aligned_bytes, &permissive)
            .map_err(ImgDescError::Validation)?;
        let imgd = imgc.descriptor().ok_or_else(|| {
            ImgDescError::Tlv("IMGC is missing ImageDescriptor (IMGD)".to_string())
        })?;
        Ok((imgd, imgc.signature().collect()))
    } else if let Some(imgd) = first.cast::<proto::imgdesc::ImageDescriptor>() {
        validate_imgd_structure_with_options(&imgd, &permissive, None)
            .map_err(ImgDescError::Validation)?;
        Ok((imgd, Vec::new()))
    } else {
        Err(ImgDescError::Tlv(
            "Expected 'IMGC' or 'IMGD' root container".to_string(),
        ))
    }
}

struct ExportedRegions {
    regions: Vec<RegionConfig>,
    descriptor_alignment: Option<NumberOrHex>,
    region_alignment: Option<NumberOrHex>,
    write_protect_alignment: Option<NumberOrHex>,
    non_ascii_names: bool,
}

fn export_regions_and_alignments(
    imgd_item: &TlvItem<'_, proto::imgdesc::ImageDescriptor>,
) -> ExportedRegions {
    let ident_bytes = &imgd_item.data.identifier;
    let descriptor_alignment = if ident_bytes == IMG_DESCRIPTOR_MAGIC
        && !imgd_item
            .data
            .descriptor_offset
            .is_multiple_of(DEFAULT_LOCKDOWN_ALIGNMENT)
    {
        if imgd_item
            .data
            .descriptor_offset
            .is_multiple_of(REGION_ALIGNMENT)
        {
            Some(NumberOrHex(REGION_ALIGNMENT))
        } else {
            Some(NumberOrHex(4))
        }
    } else {
        None
    };

    let mut min_region_align = REGION_ALIGNMENT;
    let mut min_wp_align = DEFAULT_LOCKDOWN_ALIGNMENT;
    let mut non_ascii_names = false;
    let mut regions = Vec::new();
    for reg in imgd_item.region() {
        let (name, reg_non_ascii) = format_fixed_name_lossless(&reg.data.name);
        non_ascii_names |= reg_non_ascii;
        if !reg.data.offset.is_multiple_of(REGION_ALIGNMENT)
            || !reg.data.size.is_multiple_of(REGION_ALIGNMENT)
        {
            min_region_align = 4;
        }
        let f = reg.data.flags;
        if f.write_protect()
            && (!reg.data.offset.is_multiple_of(DEFAULT_LOCKDOWN_ALIGNMENT)
                || !reg.data.size.is_multiple_of(DEFAULT_LOCKDOWN_ALIGNMENT))
        {
            if reg.data.offset.is_multiple_of(REGION_ALIGNMENT)
                && reg.data.size.is_multiple_of(REGION_ALIGNMENT)
            {
                min_wp_align = min_wp_align.min(REGION_ALIGNMENT);
            } else {
                min_wp_align = 4;
            }
        }
        regions.push(RegionConfig {
            name,
            offset: NumberOrHex(reg.data.offset),
            size: NumberOrHex(reg.data.size),
            measurement_group: reg.data.measurement_group,
            version: reg.data.version,
            flags: RegionFlagsConfig {
                measure: f.measure(),
                measure_deferred: f.measure_deferred(),
                write_protect: f.write_protect(),
                persistent: f.persistent(),
                mailbox: f.mailbox(),
                rot_private: f.rot_private(),
                subregion: f.subregion(),
            },
            file: None,
        });
    }

    ExportedRegions {
        regions,
        descriptor_alignment,
        region_alignment: (min_region_align != REGION_ALIGNMENT)
            .then_some(NumberOrHex(min_region_align)),
        write_protect_alignment: (min_wp_align != DEFAULT_LOCKDOWN_ALIGNMENT)
            .then_some(NumberOrHex(min_wp_align)),
        non_ascii_names,
    }
}

fn export_measurements(
    imgd_item: &TlvItem<'_, proto::imgdesc::ImageDescriptor>,
) -> ImgDescResult<Vec<MeasurementConfig>> {
    let mut measurements = Vec::new();
    for meas in imgd_item.measurement() {
        let (alg_str, digest_hex) = match meas
            .digest()
            .ok_or_else(|| ImgDescError::Tlv("MEAS is missing digest child".to_string()))?
        {
            MeasurementDigest::Sha2256(d) => ("SHA2_256", to_hex(d.data.data.as_bytes())),
            MeasurementDigest::Sha2384(d) => ("SHA2_384", to_hex(d.data.data.as_bytes())),
            MeasurementDigest::Sha2512(d) => ("SHA2_512", to_hex(d.data.data.as_bytes())),
            MeasurementDigest::Sha3256(d) => ("SHA3_256", to_hex(d.data.data.as_bytes())),
            MeasurementDigest::Sha3384(d) => ("SHA3_384", to_hex(d.data.data.as_bytes())),
            MeasurementDigest::Sha3512(d) => ("SHA3_512", to_hex(d.data.data.as_bytes())),
        };
        measurements.push(MeasurementConfig {
            measurement_group: meas.data.measurement_group,
            algorithm: alg_str.to_string(),
            digest: Some(digest_hex),
        });
    }
    Ok(measurements)
}

/// Decodes a binary `IMGC` or `IMGD` TLV buffer into a lossless [`ImgDescConfig`] structure
/// suitable for JSON serialization (`tlvtool inspect --format json`) and key-free round-trip
/// reconstruction (`tlvtool imgdesc build`).
pub fn export_imgdesc_json_config(bytes: &[u8]) -> ImgDescResult<ImgDescConfig> {
    with_aligned_tlv_bytes(bytes, |aligned| {
        let (imgd_item, sigc_items) = extract_imgd_and_sigcs(aligned)?;

        let ident_bytes = &imgd_item.data.identifier;
        let ident_len = ident_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(ident_bytes.len());
        let identifier = core::str::from_utf8(&ident_bytes[..ident_len])
            .map_err(|e| ImgDescError::Tlv(format!("Invalid UTF-8 in IMGD.identifier: {e}")))?
            .to_string();

        let vers = imgd_item.version().ok_or_else(|| {
            ImgDescError::Tlv("IMGD is missing PayloadVersion (VERS)".to_string())
        })?;
        let (image_vendor, vendor_non_ascii) =
            format_fixed_name_lossless(&vers.data.image_vendor.name);
        let (image_family, family_non_ascii) =
            format_fixed_name_lossless(&vers.data.image_family.name);
        let image_domain = format_image_domain(vers.data.image_domain)?;
        let image_timestamp = (u64::from(vers.data.image_timestamp.hi) << 32)
            | u64::from(vers.data.image_timestamp.lo);
        let image_version = match vers.image_version() {
            Some(iver) => Some(
                core::str::from_utf8(iver.version())
                    .map_err(|e| ImgDescError::Tlv(format!("Invalid UTF-8 in IVER: {e}")))?
                    .to_string(),
            ),
            None => None,
        };

        let exported_regions = export_regions_and_alignments(&imgd_item);
        let allow_non_ascii_names =
            vendor_non_ascii || family_non_ascii || exported_regions.non_ascii_names;
        let measurements = export_measurements(&imgd_item)?;

        let mut public_keys = Vec::new();
        for pk in imgd_item.public_key() {
            public_keys.push(export_pkey_config(&pk)?);
        }

        let target_watchdog = imgd_item.target_watchdog().map(|tw| TargetWatchdogConfig {
            initial_delay_seconds: tw.data.initial_delay_seconds,
            watchdog_timeout_seconds: tw.data.watchdog_timeout_seconds,
            hold_in_reset_microseconds: tw.data.hold_in_reset_microseconds,
            disarm_after_seconds: tw.data.disarm_after_seconds,
        });

        let mut signatures = Vec::new();
        for sigc in sigc_items {
            let pkey = sigc
                .public_key()
                .ok_or_else(|| ImgDescError::Tlv("SIGC is missing PublicKey".to_string()))?;
            let sign = sigc
                .signature()
                .ok_or_else(|| ImgDescError::Tlv("SIGC is missing Signature".to_string()))?;
            signatures.push(SignatureContainerConfig {
                public_key: export_pkey_config(&pkey)?,
                signature: export_signature_config(&sign)?,
            });
        }

        Ok(ImgDescConfig {
            identifier,
            descriptor_offset: NumberOrHex(imgd_item.data.descriptor_offset),
            flash_size: None,
            descriptor_alignment: exported_regions.descriptor_alignment,
            region_alignment: exported_regions.region_alignment,
            write_protect_alignment: exported_regions.write_protect_alignment,
            max_imgd_size: None,
            allow_non_ascii_names,
            version: PayloadVersionConfig {
                security_version: vers.data.security_version,
                image_vendor,
                image_family,
                image_domain,
                image_timestamp,
                image_version,
            },
            regions: exported_regions.regions,
            measurements,
            public_keys,
            target_watchdog,
            signatures,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use openprot_tlv::TlvBuilder;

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
        assert_eq!(
            format_key_domain(proto::crypto::KeyDomain::AUTHZ_CMD).unwrap(),
            "authz_cmd"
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

    #[test]
    fn test_export_imgdesc_json_config_with_twch_authz_cmd_and_unaligned_input() {
        let mut buf = vec![0u32; 2048];
        let (_, mut imgc) =
            TlvBuilder::new::<proto::imgdesc::ImageDescriptorContainer>(&mut buf).unwrap();
        imgc.add_in::<proto::imgdesc::ImageDescriptor, _>(|imgd_data, imgd| {
            imgd_data.identifier = *IMG_DESCRIPTOR_MAGIC;
            imgd_data.descriptor_offset = 0x0001_0000;
            let vers = imgd.add::<proto::imgdesc::PayloadVersion>()?;
            vers.security_version = 4;
            vers.image_vendor.name = *b"GOOGLE\0\0";
            vers.image_family.name = *b"TESTFAM\0";
            vers.image_domain = proto::imgdesc::ImageDomain::PROD;
            vers.image_timestamp.lo = 1_760_000_000;
            vers.image_timestamp.hi = 0;

            let reg = imgd.add::<proto::imgdesc::Region>()?;
            reg.name = *b"IMGDESC\0";
            reg.offset = 0x0001_0000;
            reg.size = 0x0001_0000;
            reg.measurement_group = 0;
            reg.version = 1;
            reg.flags = proto::imgdesc::RegionFlags::new().with_write_protect(true);

            imgd.add_in::<proto::crypto::PublicKey, _>(|pk_data, pkey| {
                pk_data.key_domain = proto::crypto::KeyDomain::AUTHZ_CMD;
                let mat = pkey.add::<proto::crypto::MlDsa44PublicMaterial>()?;
                mat.mldsa = [0x42; 1312];
                Ok(())
            })?;

            let twch = imgd.add::<proto::imgdesc::TargetWatchdog>()?;
            twch.initial_delay_seconds = 15;
            twch.watchdog_timeout_seconds = 45;
            twch.hold_in_reset_microseconds = 2500;
            twch.disarm_after_seconds = 0;
            Ok(())
        })
        .unwrap();
        imgc.add_in::<proto::crypto::SignatureContainer, _>(|_, sigc| {
            sigc.add_in::<proto::crypto::PublicKey, _>(|pk_data, pkey| {
                pk_data.key_domain = proto::crypto::KeyDomain::PAYLOAD_PROD;
                let mat = pkey.add::<proto::crypto::HybridP384MlDsa44PublicMaterial>()?;
                mat.x = [0x1111_1111; 12];
                mat.y = [0x2222_2222; 12];
                mat.mldsa = [0x33; 1312];
                Ok(())
            })?;
            sigc.add_in::<proto::crypto::Signature, _>(|_, sign| {
                let sig = sign.add::<proto::crypto::HybridP384MlDsa44Signature>()?;
                sig.r = [0x4444_4444; 12];
                sig.s = [0x5555_5555; 12];
                sig.mldsa = [0x66; 2420];
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let imgc_bytes = imgc.finish().into_bytes(&buf).unwrap().to_vec();

        // Feed a 1-byte-unaligned slice (&unaligned[1..]) to exercise with_aligned_tlv_bytes.
        let mut unaligned = vec![0xA5u8];
        unaligned.extend_from_slice(&imgc_bytes);
        let exported = export_imgdesc_json_config(&unaligned[1..]).unwrap();
        assert_eq!(exported.version.image_vendor, "GOOGLE");
        assert_eq!(exported.version.image_family, "TESTFAM");
        assert_eq!(exported.public_keys.len(), 1);
        assert_eq!(exported.public_keys[0].key_domain, "authz_cmd");
        assert_eq!(
            exported.target_watchdog,
            Some(TargetWatchdogConfig {
                initial_delay_seconds: 15,
                watchdog_timeout_seconds: 45,
                hold_in_reset_microseconds: 2500,
                disarm_after_seconds: 0,
            })
        );
        assert_eq!(exported.signatures.len(), 1);
        assert_eq!(exported.signatures[0].public_key.algorithm, "M4P3");
        assert_eq!(exported.signatures[0].signature.algorithm, "M4P3");
        assert_eq!(
            exported.signatures[0].public_key.x_le.as_deref(),
            Some("11".repeat(48).as_str())
        );
        assert_eq!(
            exported.signatures[0].signature.r_le.as_deref(),
            Some("44".repeat(48).as_str())
        );
    }
}
