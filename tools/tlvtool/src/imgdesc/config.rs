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
use crate::imgdesc::verifier::stream_validate_standalone_imgc;
use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec::Vec;
use anyhow::Context;
use anyhow::Result;
use anyhow::anyhow;
use anyhow::bail;
use anyhow::ensure;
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
use protobuf::Parse;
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

/// Decodes a binary `IMGC` or `IMGD` TLV buffer into a lossless [`ImgDescConfig`] structure
/// suitable for JSON serialization (`tlvtool inspect --format json`) and key-free round-trip
/// reconstruction (`tlvtool imgdesc build`).
pub fn export_imgdesc_json_config(bytes: &[u8]) -> Result<ImgDescConfig> {
    let first = parse_single_root(bytes)
        .map_err(|e| anyhow!("Malformed TLV container in ImageDescriptor: {e:?}"))?;
    let permissive = ValidationOptions::permissive();

    let (imgd_item, mut sigc_items): (
        TlvItem<'_, proto::imgdesc::ImageDescriptor>,
        Vec<TlvItem<'_, proto::crypto::SignatureContainer>>,
    ) = if let Some(imgc) = first.cast::<proto::imgdesc::ImageDescriptorContainer>() {
        stream_validate_standalone_imgc(bytes, &permissive)
            .map_err(|e| anyhow!("Invalid IMGC structure: {e:?}"))?;
        let imgd = imgc
            .descriptor()
            .context("IMGC is missing ImageDescriptor (IMGD)")?;
        let sigs = imgc.signature().collect();
        (imgd, sigs)
    } else if let Some(imgd) = first.cast::<proto::imgdesc::ImageDescriptor>() {
        validate_imgd_structure_with_options(&imgd, &permissive, None)
            .map_err(|e| anyhow!("Invalid IMGD structure: {e:?}"))?;
        (imgd, Vec::new())
    } else {
        bail!("Expected 'IMGC' or 'IMGD' root container");
    };

    let ident_bytes = &imgd_item.data.identifier;
    let ident_len = ident_bytes
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(ident_bytes.len());
    let identifier = core::str::from_utf8(&ident_bytes[..ident_len])
        .context("Invalid UTF-8 in IMGD.identifier")?
        .to_string();

    let vers = imgd_item
        .version()
        .context("IMGD is missing PayloadVersion (VERS)")?;
    let (image_vendor, vendor_non_ascii) = format_fixed_name_lossless(&vers.data.image_vendor.name);
    let (image_family, family_non_ascii) = format_fixed_name_lossless(&vers.data.image_family.name);
    let mut allow_non_ascii_names = vendor_non_ascii || family_non_ascii;
    let image_domain = format_image_domain(vers.data.image_domain)?;
    let image_timestamp =
        (u64::from(vers.data.image_timestamp.hi) << 32) | u64::from(vers.data.image_timestamp.lo);
    let image_version = match vers.image_version() {
        Some(iver) => Some(
            core::str::from_utf8(iver.version())
                .context("Invalid UTF-8 in IVER")?
                .to_string(),
        ),
        None => None,
    };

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

    let mut regions = Vec::new();
    for reg in imgd_item.region() {
        let (name, reg_non_ascii) = format_fixed_name_lossless(&reg.data.name);
        allow_non_ascii_names |= reg_non_ascii;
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

    let region_alignment =
        (min_region_align != REGION_ALIGNMENT).then_some(NumberOrHex(min_region_align));
    let write_protect_alignment =
        (min_wp_align != DEFAULT_LOCKDOWN_ALIGNMENT).then_some(NumberOrHex(min_wp_align));

    let mut measurements = Vec::new();
    for meas in imgd_item.measurement() {
        let (alg_str, digest_hex) = match meas.digest().context("MEAS is missing digest child")? {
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

    let export_pkey = |pkey: &TlvItem<'_, proto::crypto::PublicKey>| -> Result<PublicKeyConfig> {
        let key_domain = format_key_domain(pkey.data.key_domain)?;
        match pkey
            .key_material()
            .context("PublicKey is missing key material")?
        {
            PublicKeyKeyMaterial::P256(k) => Ok(PublicKeyConfig {
                key_domain,
                algorithm: "P256".to_string(),
                x: Some(to_hex(k.data.x.as_bytes())),
                y: Some(to_hex(k.data.y.as_bytes())),
                mldsa: None,
                slhdsa: None,
                modulus: None,
            }),
            PublicKeyKeyMaterial::Mldsa(k) => Ok(PublicKeyConfig {
                key_domain,
                algorithm: "ML44".to_string(),
                x: None,
                y: None,
                mldsa: Some(to_hex(&k.data.mldsa)),
                slhdsa: None,
                modulus: None,
            }),
            PublicKeyKeyMaterial::HybridP256Mldsa(k) => Ok(PublicKeyConfig {
                key_domain,
                algorithm: "M4P2".to_string(),
                x: Some(to_hex(k.data.x.as_bytes())),
                y: Some(to_hex(k.data.y.as_bytes())),
                mldsa: Some(to_hex(&k.data.mldsa)),
                slhdsa: None,
                modulus: None,
            }),
            PublicKeyKeyMaterial::Slhdsa(k) => Ok(PublicKeyConfig {
                key_domain,
                algorithm: "SPX+".to_string(),
                x: None,
                y: None,
                mldsa: None,
                slhdsa: Some(to_hex(k.data.slhdsa.as_bytes())),
                modulus: None,
            }),
            PublicKeyKeyMaterial::HybridP256Slhdsa(k) => Ok(PublicKeyConfig {
                key_domain,
                algorithm: "H+S2".to_string(),
                x: Some(to_hex(k.data.x.as_bytes())),
                y: Some(to_hex(k.data.y.as_bytes())),
                mldsa: None,
                slhdsa: Some(to_hex(k.data.slhdsa.as_bytes())),
                modulus: None,
            }),
            PublicKeyKeyMaterial::Rsa2048(k) => Ok(PublicKeyConfig {
                key_domain,
                algorithm: "RSA2".to_string(),
                x: None,
                y: None,
                mldsa: None,
                slhdsa: None,
                modulus: Some(to_hex(&k.data.modulus)),
            }),
            PublicKeyKeyMaterial::Rsa3072(k) => Ok(PublicKeyConfig {
                key_domain,
                algorithm: "RSA3".to_string(),
                x: None,
                y: None,
                mldsa: None,
                slhdsa: None,
                modulus: Some(to_hex(&k.data.modulus)),
            }),
            PublicKeyKeyMaterial::Rsa4096(k) => Ok(PublicKeyConfig {
                key_domain,
                algorithm: "RSA4".to_string(),
                x: None,
                y: None,
                mldsa: None,
                slhdsa: None,
                modulus: Some(to_hex(&k.data.modulus)),
            }),
            PublicKeyKeyMaterial::P384(_)
            | PublicKeyKeyMaterial::HybridP384Slhdsa(_)
            | PublicKeyKeyMaterial::HybridP384Mldsa(_) => {
                bail!("P-384 public key export is not supported yet")
            }
        }
    };

    let mut public_keys = Vec::new();
    for pk in imgd_item.public_key() {
        public_keys.push(export_pkey(&pk)?);
    }

    let mut signatures = Vec::new();
    for sigc in sigc_items.drain(..) {
        let pkey = sigc.public_key().context("SIGC is missing PublicKey")?;
        let sign = sigc.signature().context("SIGC is missing Signature")?;
        let pk_cfg = export_pkey(&pkey)?;
        let sig_cfg = match sign
            .signature()
            .context("Signature is missing signature material")?
        {
            SignatureSignature::P256(s) => SignatureDataConfig {
                algorithm: "P256".to_string(),
                r: Some(to_hex(s.data.r.as_bytes())),
                s: Some(to_hex(s.data.s.as_bytes())),
                mldsa: None,
                slhdsa: None,
            },
            SignatureSignature::Mldsa(s) => SignatureDataConfig {
                algorithm: "ML44".to_string(),
                r: None,
                s: None,
                mldsa: Some(to_hex(&s.data.mldsa)),
                slhdsa: None,
            },
            SignatureSignature::HybridP256Mldsa(s) => SignatureDataConfig {
                algorithm: "M4P2".to_string(),
                r: Some(to_hex(s.data.r.as_bytes())),
                s: Some(to_hex(s.data.s.as_bytes())),
                mldsa: Some(to_hex(&s.data.mldsa)),
                slhdsa: None,
            },
            SignatureSignature::Slhdsa(s) => SignatureDataConfig {
                algorithm: "SPX+".to_string(),
                r: None,
                s: None,
                mldsa: None,
                slhdsa: Some(to_hex(s.data.slhdsa.as_bytes())),
            },
            SignatureSignature::HybridP256Slhdsa(s) => SignatureDataConfig {
                algorithm: "H+S2".to_string(),
                r: Some(to_hex(s.data.r.as_bytes())),
                s: Some(to_hex(s.data.s.as_bytes())),
                mldsa: None,
                slhdsa: Some(to_hex(s.data.slhdsa.as_bytes())),
            },
            SignatureSignature::P384(_)
            | SignatureSignature::HybridP384Slhdsa(_)
            | SignatureSignature::HybridP384Mldsa(_) => {
                bail!("P-384 signature export is not supported yet")
            }
        };
        signatures.push(SignatureContainerConfig {
            public_key: pk_cfg,
            signature: sig_cfg,
        });
    }

    Ok(ImgDescConfig {
        identifier,
        descriptor_offset: NumberOrHex(imgd_item.data.descriptor_offset),
        flash_size: None,
        descriptor_alignment,
        region_alignment,
        write_protect_alignment,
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
        regions,
        measurements,
        public_keys,
        signatures,
    })
}

fn normalize_proto_fixed_name_8(s: &str) -> String {
    if s.len() <= 8 {
        s.trim_end_matches('\0').to_string()
    } else {
        s.to_string()
    }
}

fn format_proto_image_domain(domain: imgdesc_rust_proto::ImageDomain) -> Result<String> {
    if domain == imgdesc_rust_proto::ImageDomain::Prod {
        Ok("PROD".to_string())
    } else if domain == imgdesc_rust_proto::ImageDomain::Dev {
        Ok("DEV".to_string())
    } else if domain == imgdesc_rust_proto::ImageDomain::Test {
        Ok("TEST".to_string())
    } else {
        bail!("Unsupported or unspecified ImageDomain in protobuf: {domain:?}");
    }
}

fn format_proto_key_domain(domain: crypto_rust_proto::KeyDomain) -> Result<String> {
    if domain == crypto_rust_proto::KeyDomain::PayloadProd {
        Ok("prod".to_string())
    } else if domain == crypto_rust_proto::KeyDomain::PayloadDev {
        Ok("dev".to_string())
    } else if domain == crypto_rust_proto::KeyDomain::PayloadTest {
        Ok("test".to_string())
    } else if domain == crypto_rust_proto::KeyDomain::BiosProd {
        Ok("bios_prod".to_string())
    } else if domain == crypto_rust_proto::KeyDomain::BiosDev {
        Ok("bios_dev".to_string())
    } else if domain == crypto_rust_proto::KeyDomain::Rotr {
        Ok("rotr".to_string())
    } else {
        bail!("Unsupported or unspecified KeyDomain in protobuf: {domain:?}");
    }
}

fn export_proto_public_key(pkey: crypto_rust_proto::PublicKeyView<'_>) -> Result<PublicKeyConfig> {
    let key_domain = format_proto_key_domain(pkey.key_domain())?;
    match pkey.key_material() {
        crypto_rust_proto::public_key::KeyMaterialOneof::P256(k) => Ok(PublicKeyConfig {
            key_domain,
            algorithm: "P256".to_string(),
            x: Some(to_hex(k.x())),
            y: Some(to_hex(k.y())),
            mldsa: None,
            slhdsa: None,
            modulus: None,
        }),
        crypto_rust_proto::public_key::KeyMaterialOneof::Mldsa(k) => Ok(PublicKeyConfig {
            key_domain,
            algorithm: "ML44".to_string(),
            x: None,
            y: None,
            mldsa: Some(to_hex(k.mldsa())),
            slhdsa: None,
            modulus: None,
        }),
        crypto_rust_proto::public_key::KeyMaterialOneof::HybridP256Mldsa(k) => {
            Ok(PublicKeyConfig {
                key_domain,
                algorithm: "M4P2".to_string(),
                x: Some(to_hex(k.x())),
                y: Some(to_hex(k.y())),
                mldsa: Some(to_hex(k.mldsa())),
                slhdsa: None,
                modulus: None,
            })
        }
        crypto_rust_proto::public_key::KeyMaterialOneof::Slhdsa(k) => Ok(PublicKeyConfig {
            key_domain,
            algorithm: "SPX+".to_string(),
            x: None,
            y: None,
            mldsa: None,
            slhdsa: Some(to_hex(k.slhdsa())),
            modulus: None,
        }),
        crypto_rust_proto::public_key::KeyMaterialOneof::HybridP256Slhdsa(k) => {
            Ok(PublicKeyConfig {
                key_domain,
                algorithm: "H+S2".to_string(),
                x: Some(to_hex(k.x())),
                y: Some(to_hex(k.y())),
                mldsa: None,
                slhdsa: Some(to_hex(k.slhdsa())),
                modulus: None,
            })
        }
        crypto_rust_proto::public_key::KeyMaterialOneof::Rsa2048(k) => Ok(PublicKeyConfig {
            key_domain,
            algorithm: "RSA2".to_string(),
            x: None,
            y: None,
            mldsa: None,
            slhdsa: None,
            modulus: Some(to_hex(k.modulus())),
        }),
        crypto_rust_proto::public_key::KeyMaterialOneof::Rsa3072(k) => Ok(PublicKeyConfig {
            key_domain,
            algorithm: "RSA3".to_string(),
            x: None,
            y: None,
            mldsa: None,
            slhdsa: None,
            modulus: Some(to_hex(k.modulus())),
        }),
        crypto_rust_proto::public_key::KeyMaterialOneof::Rsa4096(k) => Ok(PublicKeyConfig {
            key_domain,
            algorithm: "RSA4".to_string(),
            x: None,
            y: None,
            mldsa: None,
            slhdsa: None,
            modulus: Some(to_hex(k.modulus())),
        }),
        crypto_rust_proto::public_key::KeyMaterialOneof::P384(_)
        | crypto_rust_proto::public_key::KeyMaterialOneof::HybridP384Slhdsa(_)
        | crypto_rust_proto::public_key::KeyMaterialOneof::HybridP384Mldsa(_) => {
            bail!("P-384 / hybrid P-384 PublicKey is not yet supported for JSON export")
        }
        _ => bail!("PublicKey protobuf is missing key_material"),
    }
}

fn export_proto_signature_container(
    sigc: crypto_rust_proto::SignatureContainerView<'_>,
) -> Result<SignatureContainerConfig> {
    let pkey = sigc
        .public_key_opt()
        .context("SignatureContainer protobuf is missing public_key")?;
    let sign = sigc
        .signature_opt()
        .context("SignatureContainer protobuf is missing signature")?;
    let public_key = export_proto_public_key(pkey)?;
    let signature = match sign.signature() {
        crypto_rust_proto::signature::SignatureOneof::P256(s) => SignatureDataConfig {
            algorithm: "P256".to_string(),
            r: Some(to_hex(s.r())),
            s: Some(to_hex(s.s())),
            mldsa: None,
            slhdsa: None,
        },
        crypto_rust_proto::signature::SignatureOneof::Mldsa(s) => SignatureDataConfig {
            algorithm: "ML44".to_string(),
            r: None,
            s: None,
            mldsa: Some(to_hex(s.mldsa())),
            slhdsa: None,
        },
        crypto_rust_proto::signature::SignatureOneof::HybridP256Mldsa(s) => SignatureDataConfig {
            algorithm: "M4P2".to_string(),
            r: Some(to_hex(s.r())),
            s: Some(to_hex(s.s())),
            mldsa: Some(to_hex(s.mldsa())),
            slhdsa: None,
        },
        crypto_rust_proto::signature::SignatureOneof::Slhdsa(s) => SignatureDataConfig {
            algorithm: "SPX+".to_string(),
            r: None,
            s: None,
            mldsa: None,
            slhdsa: Some(to_hex(s.slhdsa())),
        },
        crypto_rust_proto::signature::SignatureOneof::HybridP256Slhdsa(s) => SignatureDataConfig {
            algorithm: "H+S2".to_string(),
            r: Some(to_hex(s.r())),
            s: Some(to_hex(s.s())),
            mldsa: None,
            slhdsa: Some(to_hex(s.slhdsa())),
        },
        crypto_rust_proto::signature::SignatureOneof::P384(_)
        | crypto_rust_proto::signature::SignatureOneof::HybridP384Slhdsa(_)
        | crypto_rust_proto::signature::SignatureOneof::HybridP384Mldsa(_) => {
            bail!("P-384 / hybrid P-384 Signature is not yet supported for JSON export")
        }
        _ => bail!("Signature protobuf is missing signature material"),
    };
    Ok(SignatureContainerConfig {
        public_key,
        signature,
    })
}

fn imgdesc_config_from_proto_view<'a>(
    desc: imgdesc_rust_proto::ImageDescriptorView<'_>,
    sig_views: impl Iterator<Item = crypto_rust_proto::SignatureContainerView<'a>>,
) -> Result<ImgDescConfig> {
    let raw_ident = desc
        .identifier()
        .to_str()
        .context("Invalid UTF-8 in ImageDescriptor.identifier")?;
    let identifier = if raw_ident.as_bytes() == IMG_DESCRIPTOR_MAGIC {
        "ImageDescriptor".to_string()
    } else {
        raw_ident.to_string()
    };

    ensure!(
        desc.has_version(),
        "ImageDescriptor protobuf is missing PayloadVersion (version)"
    );
    let vers = desc.version();
    let image_vendor = normalize_proto_fixed_name_8(
        vers.image_vendor()
            .name()
            .to_str()
            .context("Invalid UTF-8 in PayloadVersion.image_vendor")?,
    );
    let image_family = normalize_proto_fixed_name_8(
        vers.image_family()
            .name()
            .to_str()
            .context("Invalid UTF-8 in PayloadVersion.image_family")?,
    );
    let image_domain = format_proto_image_domain(vers.image_domain())?;
    let image_timestamp =
        (u64::from(vers.image_timestamp().hi()) << 32) | u64::from(vers.image_timestamp().lo());
    let image_version = if vers.has_image_version() {
        Some(
            core::str::from_utf8(vers.image_version().version())
                .context("Invalid UTF-8 in PayloadVersion.image_version")?
                .to_string(),
        )
    } else {
        None
    };

    let mut regions = Vec::new();
    for reg in desc.region() {
        let name = normalize_proto_fixed_name_8(
            reg.name()
                .to_str()
                .context("Invalid UTF-8 in Region.name")?,
        );
        let f = reg.flags();
        ensure!(
            f._reserved() == 0,
            "Region '{name}' has reserved flag bits set in protobuf"
        );
        regions.push(RegionConfig {
            name,
            offset: NumberOrHex(reg.offset()),
            size: NumberOrHex(reg.size()),
            measurement_group: reg.measurement_group(),
            version: reg.version(),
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

    let mut measurements = Vec::new();
    for meas in desc.measurement() {
        let (alg_str, raw_data): (&str, &[u8]) = match meas.digest() {
            imgdesc_rust_proto::measurement::DigestOneof::Sha2256(d) => ("SHA2_256", d.data()),
            imgdesc_rust_proto::measurement::DigestOneof::Sha2384(d) => ("SHA2_384", d.data()),
            imgdesc_rust_proto::measurement::DigestOneof::Sha2512(d) => ("SHA2_512", d.data()),
            imgdesc_rust_proto::measurement::DigestOneof::Sha3256(d) => ("SHA3_256", d.data()),
            imgdesc_rust_proto::measurement::DigestOneof::Sha3384(d) => ("SHA3_384", d.data()),
            imgdesc_rust_proto::measurement::DigestOneof::Sha3512(d) => ("SHA3_512", d.data()),
            imgdesc_rust_proto::measurement::DigestOneof::not_set(_) => ("SHA2_256", &[]),
            _ => bail!(
                "Unsupported Measurement digest variant for group {}",
                meas.measurement_group()
            ),
        };
        let digest = (!raw_data.is_empty()).then(|| to_hex(raw_data));
        measurements.push(MeasurementConfig {
            measurement_group: meas.measurement_group(),
            algorithm: alg_str.to_string(),
            digest,
        });
    }

    let mut public_keys = Vec::new();
    for pk in desc.public_key() {
        public_keys.push(export_proto_public_key(pk)?);
    }

    let mut signatures = Vec::new();
    for sigc in sig_views {
        signatures.push(export_proto_signature_container(sigc)?);
    }

    Ok(ImgDescConfig {
        identifier,
        descriptor_offset: NumberOrHex(desc.descriptor_offset()),
        flash_size: None,
        descriptor_alignment: None,
        region_alignment: None,
        write_protect_alignment: None,
        max_imgd_size: None,
        allow_non_ascii_names: false,
        version: PayloadVersionConfig {
            security_version: vers.security_version(),
            image_vendor,
            image_family,
            image_domain,
            image_timestamp,
            image_version,
        },
        regions,
        measurements,
        public_keys,
        signatures,
    })
}

/// Decodes a binary Protobuf `ImageDescriptor` or `ImageDescriptorContainer` into an
/// [`ImgDescConfig`] with strict default validation settings (no auto-relaxation of alignments
/// or ASCII name rules, and allowing pre-measurement descriptors and unsigned containers).
pub fn imgdesc_config_from_protobuf_bytes(pb_bytes: &[u8]) -> Result<ImgDescConfig> {
    let container_res = imgdesc_rust_proto::ImageDescriptorContainer::parse(pb_bytes);
    let desc_res = imgdesc_rust_proto::ImageDescriptor::parse(pb_bytes);

    let (container_opt, container_err) = match container_res {
        Ok(c) => (Some(c), None),
        Err(e) => (None, Some(e)),
    };
    let (desc_opt, desc_err) = match desc_res {
        Ok(d) => (Some(d), None),
        Err(e) => (None, Some(e)),
    };

    let desc_has_body = desc_opt.as_ref().is_some_and(|d| {
        d.has_version()
            || !d.region().is_empty()
            || !d.measurement().is_empty()
            || !d.public_key().is_empty()
    });
    let container_has_sigs = container_opt
        .as_ref()
        .is_some_and(|c| !c.signature().is_empty());
    let container_has_desc = container_opt.as_ref().is_some_and(|c| {
        c.has_descriptor()
            && (c.descriptor().has_version()
                || !c.descriptor().identifier().is_empty()
                || !c.descriptor().region().is_empty()
                || !c.signature().is_empty())
    });

    // Reject ambiguous/merged payloads carrying both top-level ImageDescriptor body
    // fields and ImageDescriptorContainer fields (field 1 shares wire type 2).
    ensure!(
        !(desc_has_body && (container_has_sigs || container_has_desc)),
        "Ambiguous protobuf payload: contains both ImageDescriptor body fields and ImageDescriptorContainer fields"
    );

    if container_has_desc && let Some(container) = &container_opt {
        return imgdesc_config_from_proto_view(
            container.descriptor(),
            container.signature().into_iter(),
        );
    }
    if let Some(desc) = &desc_opt
        && (desc_has_body || !desc.identifier().is_empty())
    {
        return imgdesc_config_from_proto_view(desc.as_view(), core::iter::empty());
    }

    bail!(
        "Failed to parse .pb bytes as openprot.imgdesc.ImageDescriptor ({}) or ImageDescriptorContainer ({})",
        desc_err.as_ref().map_or_else(
            || "empty/unrecognized message".to_string(),
            |e| format!("{e}")
        ),
        container_err.as_ref().map_or_else(
            || "empty/unrecognized message".to_string(),
            |e| format!("{e}")
        ),
    )
}
