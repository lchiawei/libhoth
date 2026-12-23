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

//! JSON and Protobuf configuration schemas for `tlvtool imgdesc` (`layout.json` / `.pb`).

use crate::crypto::to_hex;
use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec::Vec;
use anyhow::Result;
use anyhow::bail;
use openprot_imgdesc::ValidationOptions;
use openprot_imgdesc::extract_ascii_name;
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
    pub fn parse_str(s: &str) -> Result<u32> {
        let trimmed = s.trim();
        let val = if let Some(hex_part) = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
        {
            u32::from_str_radix(&hex_part.replace('_', ""), 16)?
        } else {
            trimmed.replace('_', "").parse::<u32>()?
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

fn default_domain() -> String {
    "PROD".to_string()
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
}

/// Configuration for `PayloadVersion` (`VERS`) and its optional `ImageVersion` (`IVER`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayloadVersionConfig {
    #[serde(default)]
    pub security_version: u32,

    pub image_vendor: String,

    pub image_family: String,

    #[serde(default = "default_domain")]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKeyConfig {
    pub key_domain: String,
    pub algorithm: String,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slhdsa: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modulus: Option<String>,
}

/// Configuration for a `Signature` (`SIGN`) entry inside `SIGC`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureDataConfig {
    pub algorithm: String,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s: Option<String>,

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
pub fn parse_image_domain(s: &str) -> Result<imgdesc_rust_proto::ImageDomain> {
    match s.trim().to_ascii_uppercase().as_str() {
        "PROD" | "IMAGE_DOMAIN_PROD" => Ok(imgdesc_rust_proto::ImageDomain::Prod),
        "DEV" | "DEV_" | "IMAGE_DOMAIN_DEV" => Ok(imgdesc_rust_proto::ImageDomain::Dev),
        "TEST" | "IMAGE_DOMAIN_TEST" => Ok(imgdesc_rust_proto::ImageDomain::Test),
        _ => bail!("Unknown image_domain '{s}'. Valid values: PROD, DEV, TEST"),
    }
}

/// Formats an `imgdesc_tlv::ImageDomain` back to its canonical JSON string.
pub fn format_image_domain(domain: proto::imgdesc::ImageDomain) -> Result<String> {
    match domain {
        proto::imgdesc::ImageDomain::PROD => Ok("PROD".to_string()),
        proto::imgdesc::ImageDomain::DEV => Ok("DEV".to_string()),
        proto::imgdesc::ImageDomain::TEST => Ok("TEST".to_string()),
        _ => bail!("Unsupported ImageDomain raw value: 0x{:08x}", domain.0),
    }
}

/// Formats a `crypto_tlv::KeyDomain` to its canonical `tlvtool` string (`prod`, `dev`, `test`, `bios_prod`, `bios_dev`, `rotr`).
pub fn format_key_domain(domain: proto::crypto::KeyDomain) -> Result<String> {
    match domain {
        proto::crypto::KeyDomain::PAYLOAD_PROD => Ok("prod".to_string()),
        proto::crypto::KeyDomain::PAYLOAD_DEV => Ok("dev".to_string()),
        proto::crypto::KeyDomain::PAYLOAD_TEST => Ok("test".to_string()),
        proto::crypto::KeyDomain::BIOS_PROD => Ok("bios_prod".to_string()),
        proto::crypto::KeyDomain::BIOS_DEV => Ok("bios_dev".to_string()),
        proto::crypto::KeyDomain::ROTR => Ok("rotr".to_string()),
        _ => bail!("Unsupported KeyDomain raw value: 0x{:08x}", domain.0),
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
