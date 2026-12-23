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

//! `ImageDescriptor` (`IMGD`) and `ImageDescriptorContainer` (`IMGC`) builders.

use crate::bssl::ZeroizingBytes;
use crate::builder::parse_key_domain;
use crate::crypto::MLDSA44_MU_BYTES;
use crate::crypto::MLDSA44_PRIVATE_SEED_BYTES;
use crate::crypto::MLDSA44_PUBLIC_KEY_LEN;
use crate::crypto::MLDSA44_SIGNATURE_LEN;
use crate::crypto::SLHDSA128S_SIGNATURE_LEN;
use crate::crypto::compute_mldsa44_mu;
use crate::crypto::from_hex;
use crate::crypto::hash_slices;
use crate::crypto::le_bytes;
use crate::crypto::mldsa44_sign_imgd;
use crate::crypto::p256_sign;
use crate::crypto::parse_mldsa44_private_seed;
use crate::crypto::parse_mldsa44_public_key;
use crate::crypto::parse_mldsa44_signature;
use crate::crypto::parse_p256_private_key;
use crate::crypto::parse_p256_public_key;
use crate::crypto::parse_p256_signature;
use crate::crypto::sha256;
use crate::crypto::to_hex;
use crate::imgdesc::composer::compose_flash_image;
use crate::imgdesc::composer::read_region_bytes;
use crate::imgdesc::config::ImgDescConfig;
use crate::imgdesc::config::MeasurementConfig;
use crate::imgdesc::config::NumberOrHex;
use crate::imgdesc::config::PublicKeyConfig;
use crate::imgdesc::config::SignatureContainerConfig;
use crate::imgdesc::config::SignatureDataConfig;
use crate::imgdesc::config::parse_image_domain;
use crate::imgdesc::verifier::HostCrypto;
use crate::imgdesc::verifier::stream_validate_standalone_imgc;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use anyhow::Context;
use anyhow::Result;
use anyhow::anyhow;
use anyhow::bail;
use anyhow::ensure;
use openprot_imgdesc::DescriptorSigner;
use openprot_imgdesc::HashAlgorithm;
use openprot_imgdesc::IMG_DESCRIPTOR_MAGIC;
use openprot_imgdesc::SUB_IMG_DESCRIPTOR_MAGIC;
use openprot_imgdesc::ValidationOptions;
use openprot_imgdesc::parse_and_validate_sigc;
use openprot_imgdesc::parse_single_root;
use openprot_imgdesc::validate_imgd_structure_with_options;
use openprot_imgdesc::verify_imgd_sigc_with_crypto;
use openprot_tlv::TlvAny;
use openprot_tlv::TlvBuilder;
use openprot_tlv::TlvData;
use openprot_tlv::TlvHeader;
use openprot_tlv::TlvObject;
use openprot_tlv::TlvQuery;
use openprot_tlv::word_size_of;
use proto::imgdesc::ImageDescriptorContainerExt;
use proto::imgdesc::ImageDescriptorExt;
use std::path::Path;
use std::path::PathBuf;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

/// Maximum total `IMGC` container size representable by a 16-bit TLV `word_len`
/// (`(2 + 65535) * 4 = 262,148` bytes).
pub const MAX_IMGC_SIZE_BYTES: usize = (2 + u16::MAX as usize) * size_of::<u32>();

/// Parses a `HashAlgorithm` string (`"SHA2_256"`, `"SHA2_384"`, `"SHA2_512"`, `"SHA3_256"`, `"SHA3_384"`, `"SHA3_512"`).
pub fn parse_hash_algorithm(s: &str) -> Result<HashAlgorithm> {
    match s.trim().to_ascii_uppercase().replace('-', "_").as_str() {
        "SHA2_256" | "SHA256" | "SH22" => Ok(HashAlgorithm::Sha2_256),
        "SHA2_384" | "SHA384" | "SH23" => Ok(HashAlgorithm::Sha2_384),
        "SHA2_512" | "SHA512" | "SH25" => Ok(HashAlgorithm::Sha2_512),
        "SHA3_256" | "SH32" => Ok(HashAlgorithm::Sha3_256),
        "SHA3_384" | "SH33" => Ok(HashAlgorithm::Sha3_384),
        "SHA3_512" | "SH35" => Ok(HashAlgorithm::Sha3_512),
        _ => bail!(
            "Unknown hash algorithm '{s}'. Valid values: SHA2_256, SHA2_384, SHA2_512, \
             SHA3_256, SHA3_384, SHA3_512"
        ),
    }
}

/// Expected byte length for a `HashAlgorithm` digest.
pub fn digest_byte_len(alg: HashAlgorithm) -> usize {
    match alg {
        HashAlgorithm::Sha2_256 | HashAlgorithm::Sha3_256 => 32,
        HashAlgorithm::Sha2_384 | HashAlgorithm::Sha3_384 => 48,
        HashAlgorithm::Sha2_512 | HashAlgorithm::Sha3_512 => 64,
    }
}

/// Validates and encodes a fixed 8-byte identifier (`image_vendor`, `image_family`, `Region.name`).
fn encode_fixed_name_8(field: &str, s: &str, allow_non_ascii: bool) -> Result<[u8; 8]> {
    if !allow_non_ascii {
        ensure!(
            !s.is_empty() && s.len() <= 8 && s.bytes().all(|b| b.is_ascii_graphic()),
            "{field} must be 1..=8 graphic ASCII characters (unless allow_non_ascii_names is enabled): '{s}'"
        );
        let mut out = [0u8; 8];
        out[..s.len()].copy_from_slice(s.as_bytes());
        return Ok(out);
    }

    if let Some(hex_str) = s.strip_prefix("hex:") {
        let raw = from_hex(hex_str).with_context(|| format!("Invalid hex in {field}"))?;
        let arr: [u8; 8] = raw
            .try_into()
            .map_err(|_| anyhow!("{field} 'hex:...' value must decode to 8 bytes"))?;
        return Ok(arr);
    }

    ensure!(
        !s.is_empty() && s.len() <= 8,
        "{field} must be 1..=8 bytes (got {} bytes; use 'hex:0000000000000000' for all-zero)",
        s.len()
    );
    let mut out = [0u8; 8];
    out[..s.len()].copy_from_slice(s.as_bytes());
    Ok(out)
}

/// Validates and NUL-pads the 16-byte `IMGD.identifier` (`"ImageDescriptor\0"` or `"SubImgDescriptor"`).
fn identifier_16(s: &str) -> Result<String> {
    ensure!(s.is_ascii(), "identifier must be ASCII (got '{s}')");
    ensure!(
        s.len() <= 16,
        "identifier exceeds 16 bytes (got {} bytes)",
        s.len()
    );
    let mut padded = String::from(s);
    padded.push_str(&"\0".repeat(16 - s.len()));
    ensure!(
        padded.as_bytes() == IMG_DESCRIPTOR_MAGIC || padded.as_bytes() == SUB_IMG_DESCRIPTOR_MAGIC,
        "identifier must be 'ImageDescriptor' or 'SubImgDescriptor' (got '{s}')"
    );
    Ok(padded)
}

/// Builds a `crypto_rust_proto::PublicKey` from [`PublicKeyConfig`].
pub fn build_public_key_proto(cfg: &PublicKeyConfig) -> Result<crypto_rust_proto::PublicKey> {
    let domain = parse_key_domain(&cfg.key_domain)?;
    let alg = cfg.algorithm.trim().to_ascii_uppercase();
    match alg.as_str() {
        "P256" => {
            let x = from_hex(cfg.x.as_deref().context("P256 public_key missing 'x'")?)?;
            let y = from_hex(cfg.y.as_deref().context("P256 public_key missing 'y'")?)?;
            ensure!(
                x.len() == 32 && y.len() == 32,
                "P256 x and y must be 32 bytes"
            );
            Ok(protobuf::proto!(crypto_rust_proto::PublicKey {
                key_domain: domain,
                p256: crypto_rust_proto::P256PublicMaterial { x, y }
            }))
        }
        "ML44" | "MLDSA" | "MLDSA44" => {
            let mldsa = from_hex(
                cfg.mldsa
                    .as_deref()
                    .context("ML44 public_key missing 'mldsa'")?,
            )?;
            ensure!(
                mldsa.len() == MLDSA44_PUBLIC_KEY_LEN,
                "ML44 public key must be 1312 bytes"
            );
            Ok(protobuf::proto!(crypto_rust_proto::PublicKey {
                key_domain: domain,
                mldsa: crypto_rust_proto::MlDsa44PublicMaterial { mldsa }
            }))
        }
        "M4P2" | "HYBRID_P256_MLDSA" | "HYBRID_P256_MLDSA44" => {
            let x = from_hex(cfg.x.as_deref().context("M4P2 public_key missing 'x'")?)?;
            let y = from_hex(cfg.y.as_deref().context("M4P2 public_key missing 'y'")?)?;
            let mldsa = from_hex(
                cfg.mldsa
                    .as_deref()
                    .context("M4P2 public_key missing 'mldsa'")?,
            )?;
            ensure!(
                x.len() == 32 && y.len() == 32 && mldsa.len() == MLDSA44_PUBLIC_KEY_LEN,
                "M4P2 public key requires 32B x, 32B y, and 1312B mldsa"
            );
            Ok(protobuf::proto!(crypto_rust_proto::PublicKey {
                key_domain: domain,
                hybrid_p256_mldsa: crypto_rust_proto::HybridP256MlDsa44PublicMaterial {
                    x,
                    y,
                    mldsa
                }
            }))
        }
        "SPX+" | "SLHDSA" => {
            let slhdsa = from_hex(
                cfg.slhdsa
                    .as_deref()
                    .context("SPX+ public_key missing 'slhdsa'")?,
            )?;
            ensure!(slhdsa.len() == 32, "SPX+ public key must be 32 bytes");
            Ok(protobuf::proto!(crypto_rust_proto::PublicKey {
                key_domain: domain,
                slhdsa: crypto_rust_proto::SlhDsaPublicMaterial { slhdsa }
            }))
        }
        "H+S2" | "HYBRID_P256_SLHDSA" => {
            let x = from_hex(cfg.x.as_deref().context("H+S2 public_key missing 'x'")?)?;
            let y = from_hex(cfg.y.as_deref().context("H+S2 public_key missing 'y'")?)?;
            let slhdsa = from_hex(
                cfg.slhdsa
                    .as_deref()
                    .context("H+S2 public_key missing 'slhdsa'")?,
            )?;
            ensure!(
                x.len() == 32 && y.len() == 32 && slhdsa.len() == 32,
                "H+S2 public key requires 32B x, 32B y, and 32B slhdsa"
            );
            Ok(protobuf::proto!(crypto_rust_proto::PublicKey {
                key_domain: domain,
                hybrid_p256_slhdsa: crypto_rust_proto::HybridP256SlhDsaPublicMaterial {
                    x,
                    y,
                    slhdsa
                }
            }))
        }
        "RSA2" | "RSA2048" => {
            let modulus = from_hex(
                cfg.modulus
                    .as_deref()
                    .context("RSA2 public_key missing 'modulus'")?,
            )?;
            ensure!(modulus.len() == 256, "RSA2048 modulus must be 256 bytes");
            Ok(protobuf::proto!(crypto_rust_proto::PublicKey {
                key_domain: domain,
                rsa2048: crypto_rust_proto::Rsa2048PublicMaterial { modulus }
            }))
        }
        "RSA3" | "RSA3072" => {
            let modulus = from_hex(
                cfg.modulus
                    .as_deref()
                    .context("RSA3 public_key missing 'modulus'")?,
            )?;
            ensure!(modulus.len() == 384, "RSA3072 modulus must be 384 bytes");
            Ok(protobuf::proto!(crypto_rust_proto::PublicKey {
                key_domain: domain,
                rsa3072: crypto_rust_proto::Rsa3072PublicMaterial { modulus }
            }))
        }
        "RSA4" | "RSA4096" => {
            let modulus = from_hex(
                cfg.modulus
                    .as_deref()
                    .context("RSA4 public_key missing 'modulus'")?,
            )?;
            ensure!(modulus.len() == 512, "RSA4096 modulus must be 512 bytes");
            Ok(protobuf::proto!(crypto_rust_proto::PublicKey {
                key_domain: domain,
                rsa4096: crypto_rust_proto::Rsa4096PublicMaterial { modulus }
            }))
        }
        _ => bail!("Unsupported public_key algorithm '{alg}'"),
    }
}

/// Builds a `crypto_rust_proto::Signature` from [`SignatureDataConfig`].
pub fn build_signature_proto(cfg: &SignatureDataConfig) -> Result<crypto_rust_proto::Signature> {
    let alg = cfg.algorithm.trim().to_ascii_uppercase();
    match alg.as_str() {
        "P256" => {
            let r = from_hex(cfg.r.as_deref().context("P256 signature missing 'r'")?)?;
            let s = from_hex(cfg.s.as_deref().context("P256 signature missing 's'")?)?;
            ensure!(
                r.len() == 32 && s.len() == 32,
                "P256 r and s must be 32 bytes"
            );
            Ok(protobuf::proto!(crypto_rust_proto::Signature {
                p256: crypto_rust_proto::P256Signature { r, s }
            }))
        }
        "ML44" | "MLDSA" | "MLDSA44" => {
            let mldsa = from_hex(
                cfg.mldsa
                    .as_deref()
                    .context("ML44 signature missing 'mldsa'")?,
            )?;
            ensure!(
                mldsa.len() == MLDSA44_SIGNATURE_LEN,
                "ML44 signature must be {MLDSA44_SIGNATURE_LEN} bytes"
            );
            Ok(protobuf::proto!(crypto_rust_proto::Signature {
                mldsa: crypto_rust_proto::MlDsa44Signature { mldsa }
            }))
        }
        "M4P2" | "HYBRID_P256_MLDSA" | "HYBRID_P256_MLDSA44" => {
            let r = from_hex(cfg.r.as_deref().context("M4P2 signature missing 'r'")?)?;
            let s = from_hex(cfg.s.as_deref().context("M4P2 signature missing 's'")?)?;
            let mldsa = from_hex(
                cfg.mldsa
                    .as_deref()
                    .context("M4P2 signature missing 'mldsa'")?,
            )?;
            ensure!(
                r.len() == 32 && s.len() == 32 && mldsa.len() == MLDSA44_SIGNATURE_LEN,
                "M4P2 signature requires 32B r, 32B s, and {MLDSA44_SIGNATURE_LEN}B mldsa"
            );
            Ok(protobuf::proto!(crypto_rust_proto::Signature {
                hybrid_p256_mldsa: crypto_rust_proto::HybridP256MlDsa44Signature { r, s, mldsa }
            }))
        }
        "SPX+" | "SLHDSA" => {
            let slhdsa = from_hex(
                cfg.slhdsa
                    .as_deref()
                    .context("SPX+ signature missing 'slhdsa'")?,
            )?;
            ensure!(
                slhdsa.len() == SLHDSA128S_SIGNATURE_LEN,
                "SPX+ signature must be {SLHDSA128S_SIGNATURE_LEN} bytes"
            );
            Ok(protobuf::proto!(crypto_rust_proto::Signature {
                slhdsa: crypto_rust_proto::SlhDsaSignature { slhdsa }
            }))
        }
        "H+S2" | "HYBRID_P256_SLHDSA" => {
            let r = from_hex(cfg.r.as_deref().context("H+S2 signature missing 'r'")?)?;
            let s = from_hex(cfg.s.as_deref().context("H+S2 signature missing 's'")?)?;
            let slhdsa = from_hex(
                cfg.slhdsa
                    .as_deref()
                    .context("H+S2 signature missing 'slhdsa'")?,
            )?;
            ensure!(
                r.len() == 32 && s.len() == 32 && slhdsa.len() == SLHDSA128S_SIGNATURE_LEN,
                "H+S2 signature requires 32B r, 32B s, and {SLHDSA128S_SIGNATURE_LEN}B slhdsa"
            );
            Ok(protobuf::proto!(crypto_rust_proto::Signature {
                hybrid_p256_slhdsa: crypto_rust_proto::HybridP256SlhDsaSignature { r, s, slhdsa }
            }))
        }
        _ => bail!("Unsupported signature algorithm '{alg}'"),
    }
}

/// Builds a `crypto_rust_proto::SignatureContainer` (`SIGC`) from [`SignatureContainerConfig`].
pub fn build_sigc_proto(
    cfg: &SignatureContainerConfig,
) -> Result<crypto_rust_proto::SignatureContainer> {
    let public_key = build_public_key_proto(&cfg.public_key)?;
    let signature = build_signature_proto(&cfg.signature)?;
    Ok(protobuf::proto!(crypto_rust_proto::SignatureContainer {
        public_key: public_key,
        signature: signature,
    }))
}

/// A validated unsigned `ImageDescriptor` (`IMGD`) wire image and its 32-byte `SHA-256(IMGD)` digest.
#[derive(Debug, Clone)]
pub struct UnsignedImgDesc {
    tlv_bytes: Vec<u8>,
    imgd_digest: [u8; 32],
    descriptor_offset: u32,
    image_domain: proto::imgdesc::ImageDomain,
}

impl UnsignedImgDesc {
    /// Parses and validates an unsigned `IMGD` (or extracts the inner `IMGD` from an `IMGC`)
    /// using wire-framing [`ValidationOptions::permissive`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_with_options(bytes, &ValidationOptions::permissive())
    }

    /// Parses and validates an unsigned `IMGD` (or extracts the inner `IMGD` from an `IMGC`)
    /// against `options`.
    pub fn from_bytes_with_options(bytes: &[u8], options: &ValidationOptions) -> Result<Self> {
        let first = parse_single_root(bytes)
            .map_err(|e| anyhow!("Malformed TLV container in ImageDescriptor: {e:?}"))?;

        let raw_imgd = if let Some(imgd) = first.cast::<proto::imgdesc::ImageDescriptor>() {
            validate_imgd_structure_with_options(&imgd, options, None)
                .map_err(|e| anyhow!("Invalid ImageDescriptor (IMGD) structure: {e:?}"))?;
            imgd.container.as_bytes().to_vec()
        } else if first.container.header.tag == proto::imgdesc::ImageDescriptorContainer::TAG {
            let (imgd_bytes, _) = stream_validate_standalone_imgc(bytes, options)
                .map_err(|e| anyhow!("Invalid ImageDescriptorContainer (IMGC) structure: {e:?}"))?;
            imgd_bytes
        } else {
            bail!("Expected 'IMGD' or 'IMGC' root container");
        };

        let imgd_data = TlvData::overlay_bytes(&raw_imgd)
            .map_err(|_| anyhow!("Validated IMGD has invalid alignment"))?;
        let imgd_item = imgd_data
            .iter::<proto::imgdesc::ImageDescriptor>()
            .next()
            .context("Validated IMGD is missing root header")?;
        let imgd_digest = sha256(&raw_imgd);
        let descriptor_offset = imgd_item.data.descriptor_offset;
        let vers = imgd_item
            .version()
            .context("IMGD is missing PayloadVersion (VERS)")?;
        let image_domain = vers.data.image_domain;

        Ok(Self {
            tlv_bytes: raw_imgd,
            imgd_digest,
            descriptor_offset,
            image_domain,
        })
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref();
        let bytes = std::fs::read(p).with_context(|| format!("Failed to read {}", p.display()))?;
        Self::from_bytes(&bytes)
    }

    /// Raw `IMGD` TLV bytes (including its 8-byte `TlvHeader`).
    pub fn as_bytes(&self) -> &[u8] {
        &self.tlv_bytes
    }

    /// Precomputed 32-byte `SHA-256(IMGD)` digest used for ECDSA P-256 signing and `KROT.IDDG`.
    pub fn imgd_digest(&self) -> &[u8; 32] {
        &self.imgd_digest
    }

    /// Computes the 64-byte FIPS 204 Pure ML-DSA-44 message representative `mu` over the
    /// raw `IMGD` TLV container bytes (`self.as_bytes()`).
    pub fn mldsa44_mu(
        &self,
        mldsa_public_key: &[u8; MLDSA44_PUBLIC_KEY_LEN],
    ) -> Result<[u8; MLDSA44_MU_BYTES]> {
        let mut mu = [0u8; MLDSA44_MU_BYTES];
        compute_mldsa44_mu(mldsa_public_key, &self.tlv_bytes, &mut mu)?;
        Ok(mu)
    }

    pub fn descriptor_offset(&self) -> u32 {
        self.descriptor_offset
    }

    pub fn image_domain(&self) -> proto::imgdesc::ImageDomain {
        self.image_domain
    }

    /// Default `KeyDomain` matching `VERS.image_domain` (`PROD -> PayloadProd`, `DEV -> PayloadDev`, `TEST -> PayloadTest`).
    pub fn default_key_domain(&self) -> Result<crypto_rust_proto::KeyDomain> {
        match self.image_domain {
            proto::imgdesc::ImageDomain::PROD => Ok(crypto_rust_proto::KeyDomain::PayloadProd),
            proto::imgdesc::ImageDomain::DEV => Ok(crypto_rust_proto::KeyDomain::PayloadDev),
            proto::imgdesc::ImageDomain::TEST => Ok(crypto_rust_proto::KeyDomain::PayloadTest),
            _ => bail!("Unsupported ImageDomain in IMGD.VERS"),
        }
    }
}

/// A validated signed `ImageDescriptorContainer` (`IMGC`) wire image.
#[derive(Debug, Clone)]
pub struct SignedImgDesc {
    tlv_bytes: Vec<u8>,
    unsigned_size: usize,
    imgd_digest: [u8; 32],
    descriptor_offset: u32,
}

impl SignedImgDesc {
    pub fn as_bytes(&self) -> &[u8] {
        &self.tlv_bytes
    }

    pub fn to_bytes(self) -> Vec<u8> {
        self.tlv_bytes
    }

    pub fn unsigned_size(&self) -> usize {
        self.unsigned_size
    }

    pub fn signed_size(&self) -> usize {
        self.tlv_bytes.len()
    }

    pub fn imgd_digest(&self) -> &[u8; 32] {
        &self.imgd_digest
    }

    pub fn descriptor_offset(&self) -> u32 {
        self.descriptor_offset
    }
}

/// Structured error returned by [`LocalSoftwareSigner`] when implementing [`DescriptorSigner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerError {
    SigningFailed(String),
    TlvEncodingFailed(String),
    OutputBufferTooSmall { needed: usize, available: usize },
}

impl core::fmt::Display for SignerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::SigningFailed(msg) => write!(f, "signing failed: {msg}"),
            Self::TlvEncodingFailed(msg) => write!(f, "SIGC TLV encoding failed: {msg}"),
            Self::OutputBufferTooSmall { needed, available } => write!(
                f,
                "SIGC output buffer too small (needed {needed} bytes, got {available})"
            ),
        }
    }
}

impl core::error::Error for SignerError {}

enum LocalSoftwareKeys {
    EcOnly(ZeroizingBytes<32>),
    MldsaOnly(ZeroizingBytes<MLDSA44_PRIVATE_SEED_BYTES>),
    Hybrid {
        ec: ZeroizingBytes<32>,
        mldsa: ZeroizingBytes<MLDSA44_PRIVATE_SEED_BYTES>,
    },
}

/// Local software signer implementing [`DescriptorSigner`] for P-256 (over `SHA-256(IMGD)`),
/// ML-DSA-44 (`ML44`, Pure ML-DSA-44 `mu` over raw `IMGD` bytes), and Hybrid P-256 + ML-DSA-44 (`M4P2`).
///
/// Key material is held privately and zeroized on drop via [`ZeroizingBytes`].
pub struct LocalSoftwareSigner {
    key_domain: crypto_rust_proto::KeyDomain,
    keys: LocalSoftwareKeys,
}

impl LocalSoftwareSigner {
    pub fn from_key_bytes(
        key_domain: crypto_rust_proto::KeyDomain,
        ec_priv_bytes: Option<&[u8]>,
        mldsa_priv_bytes: Option<&[u8]>,
    ) -> Result<Self> {
        let keys = match (ec_priv_bytes, mldsa_priv_bytes) {
            (Some(ec), None) => LocalSoftwareKeys::EcOnly(
                parse_p256_private_key(ec).context("Invalid EC P-256 private key")?,
            ),
            (None, Some(mldsa)) => LocalSoftwareKeys::MldsaOnly(
                parse_mldsa44_private_seed(mldsa).context("Invalid ML-DSA-44 private seed")?,
            ),
            (Some(ec), Some(mldsa)) => LocalSoftwareKeys::Hybrid {
                ec: parse_p256_private_key(ec).context("Invalid EC P-256 private key")?,
                mldsa: parse_mldsa44_private_seed(mldsa)
                    .context("Invalid ML-DSA-44 private seed")?,
            },
            (None, None) => bail!("At least one EC or ML-DSA private key must be provided"),
        };
        Ok(Self { key_domain, keys })
    }

    pub fn key_domain(&self) -> crypto_rust_proto::KeyDomain {
        self.key_domain
    }

    /// Signs the raw `IMGD` TLV bytes (`imgd_bytes`) and returns the `SignatureContainer` proto.
    pub fn sign_to_proto(
        &self,
        imgd_bytes: &[u8],
    ) -> core::result::Result<crypto_rust_proto::SignatureContainer, SignerError> {
        match &self.keys {
            LocalSoftwareKeys::EcOnly(ec_priv) => {
                let imgd_digest = sha256(imgd_bytes);
                let ((r, s), (x, y)) = p256_sign(ec_priv, &imgd_digest)
                    .map_err(|e| SignerError::SigningFailed(format!("{e:#}")))?;
                Ok(protobuf::proto!(crypto_rust_proto::SignatureContainer {
                    public_key: crypto_rust_proto::PublicKey {
                        key_domain: self.key_domain,
                        p256: crypto_rust_proto::P256PublicMaterial {
                            x: x.to_vec(),
                            y: y.to_vec(),
                        }
                    },
                    signature: crypto_rust_proto::Signature {
                        p256: crypto_rust_proto::P256Signature {
                            r: r.to_vec(),
                            s: s.to_vec(),
                        }
                    }
                }))
            }
            LocalSoftwareKeys::MldsaOnly(mldsa_seed) => {
                let (mldsa_pk, mldsa_sig) = mldsa44_sign_imgd(mldsa_seed, imgd_bytes)
                    .map_err(|e| SignerError::SigningFailed(format!("{e:#}")))?;
                Ok(protobuf::proto!(crypto_rust_proto::SignatureContainer {
                    public_key: crypto_rust_proto::PublicKey {
                        key_domain: self.key_domain,
                        mldsa: crypto_rust_proto::MlDsa44PublicMaterial {
                            mldsa: mldsa_pk.to_vec(),
                        }
                    },
                    signature: crypto_rust_proto::Signature {
                        mldsa: crypto_rust_proto::MlDsa44Signature {
                            mldsa: mldsa_sig.to_vec(),
                        }
                    }
                }))
            }
            LocalSoftwareKeys::Hybrid {
                ec: ec_priv,
                mldsa: mldsa_seed,
            } => {
                let imgd_digest = sha256(imgd_bytes);
                let ((r, s), (x, y)) = p256_sign(ec_priv, &imgd_digest)
                    .map_err(|e| SignerError::SigningFailed(format!("{e:#}")))?;
                let (mldsa_pk, mldsa_sig) = mldsa44_sign_imgd(mldsa_seed, imgd_bytes)
                    .map_err(|e| SignerError::SigningFailed(format!("{e:#}")))?;
                Ok(protobuf::proto!(crypto_rust_proto::SignatureContainer {
                    public_key: crypto_rust_proto::PublicKey {
                        key_domain: self.key_domain,
                        hybrid_p256_mldsa: crypto_rust_proto::HybridP256MlDsa44PublicMaterial {
                            x: x.to_vec(),
                            y: y.to_vec(),
                            mldsa: mldsa_pk.to_vec(),
                        }
                    },
                    signature: crypto_rust_proto::Signature {
                        hybrid_p256_mldsa: crypto_rust_proto::HybridP256MlDsa44Signature {
                            r: r.to_vec(),
                            s: s.to_vec(),
                            mldsa: mldsa_sig.to_vec(),
                        }
                    }
                }))
            }
        }
    }

    /// Encodes the signed `SignatureContainer` (`SIGC`) directly to wire TLV bytes.
    pub fn sign_to_sigc_bytes(
        &self,
        imgd_bytes: &[u8],
    ) -> core::result::Result<Vec<u8>, SignerError> {
        let proto = self.sign_to_proto(imgd_bytes)?;
        let words =
            openprot_tlv_proto_conv::message_to_tlv(imgdesc_descriptor::descriptor_set(), &proto)
                .map_err(|e| SignerError::TlvEncodingFailed(format!("{e}")))?;
        Ok(words.as_bytes().to_vec())
    }
}

impl DescriptorSigner for LocalSoftwareSigner {
    type Error = SignerError;

    fn sign_descriptor(
        &self,
        imgd_bytes: &[u8],
        out_buf: &mut [u8],
    ) -> core::result::Result<usize, Self::Error> {
        let sigc_bytes = self.sign_to_sigc_bytes(imgd_bytes)?;
        let available = out_buf.len();
        let needed = sigc_bytes.len();
        let dest = out_buf
            .get_mut(..needed)
            .ok_or(SignerError::OutputBufferTooSmall { needed, available })?;
        dest.copy_from_slice(&sigc_bytes);
        Ok(needed)
    }
}

/// Builds a `SignatureContainer` (`SIGC`) proto from detached public key(s) and signature(s):
/// - Only `(ec_pub, ec_sig)` -> `P256` `SIGC`
/// - Only `(mldsa_pub, mldsa_sig)` -> `ML44` `SIGC`
/// - Both `(ec_pub, ec_sig)` and `(mldsa_pub, mldsa_sig)` -> `M4P2` (`HybridP256MlDsa44`) `SIGC`
pub fn build_detached_sigc_proto(
    key_domain: crypto_rust_proto::KeyDomain,
    ec_pub_bytes: Option<&[u8]>,
    ec_sig_bytes: Option<&[u8]>,
    mldsa_pub_bytes: Option<&[u8]>,
    mldsa_sig_bytes: Option<&[u8]>,
) -> Result<crypto_rust_proto::SignatureContainer> {
    ensure!(
        ec_pub_bytes.is_some() == ec_sig_bytes.is_some(),
        "EC public key and EC signature must be provided together"
    );
    ensure!(
        mldsa_pub_bytes.is_some() == mldsa_sig_bytes.is_some(),
        "ML-DSA public key and ML-DSA signature must be provided together"
    );
    ensure!(
        ec_pub_bytes.is_some() || mldsa_pub_bytes.is_some(),
        "At least one EC or ML-DSA key+signature pair must be provided"
    );

    match (ec_pub_bytes, ec_sig_bytes, mldsa_pub_bytes, mldsa_sig_bytes) {
        (Some(ec_pk), Some(ec_sig), None, None) => {
            let (x_be, y_be) = parse_p256_public_key(ec_pk).context("Invalid EC public key")?;
            let (r_be, s_be) = parse_p256_signature(ec_sig).context("Invalid EC signature")?;
            let (x, y) = (le_bytes(&x_be), le_bytes(&y_be));
            let (r, s) = (le_bytes(&r_be), le_bytes(&s_be));
            Ok(protobuf::proto!(crypto_rust_proto::SignatureContainer {
                public_key: crypto_rust_proto::PublicKey {
                    key_domain: key_domain,
                    p256: crypto_rust_proto::P256PublicMaterial {
                        x: x.to_vec(),
                        y: y.to_vec(),
                    }
                },
                signature: crypto_rust_proto::Signature {
                    p256: crypto_rust_proto::P256Signature {
                        r: r.to_vec(),
                        s: s.to_vec(),
                    }
                }
            }))
        }
        (None, None, Some(mldsa_pk), Some(mldsa_sig)) => {
            let pk = parse_mldsa44_public_key(mldsa_pk).context("Invalid ML-DSA public key")?;
            let sig = parse_mldsa44_signature(mldsa_sig).context("Invalid ML-DSA signature")?;
            Ok(protobuf::proto!(crypto_rust_proto::SignatureContainer {
                public_key: crypto_rust_proto::PublicKey {
                    key_domain: key_domain,
                    mldsa: crypto_rust_proto::MlDsa44PublicMaterial { mldsa: pk.to_vec() }
                },
                signature: crypto_rust_proto::Signature {
                    mldsa: crypto_rust_proto::MlDsa44Signature {
                        mldsa: sig.to_vec(),
                    }
                }
            }))
        }
        (Some(ec_pk), Some(ec_sig), Some(mldsa_pk), Some(mldsa_sig)) => {
            let (x_be, y_be) = parse_p256_public_key(ec_pk).context("Invalid EC public key")?;
            let (r_be, s_be) = parse_p256_signature(ec_sig).context("Invalid EC signature")?;
            let (x, y) = (le_bytes(&x_be), le_bytes(&y_be));
            let (r, s) = (le_bytes(&r_be), le_bytes(&s_be));
            let pk = parse_mldsa44_public_key(mldsa_pk).context("Invalid ML-DSA public key")?;
            let sig = parse_mldsa44_signature(mldsa_sig).context("Invalid ML-DSA signature")?;
            Ok(protobuf::proto!(crypto_rust_proto::SignatureContainer {
                public_key: crypto_rust_proto::PublicKey {
                    key_domain: key_domain,
                    hybrid_p256_mldsa: crypto_rust_proto::HybridP256MlDsa44PublicMaterial {
                        x: x.to_vec(),
                        y: y.to_vec(),
                        mldsa: pk.to_vec(),
                    }
                },
                signature: crypto_rust_proto::Signature {
                    hybrid_p256_mldsa: crypto_rust_proto::HybridP256MlDsa44Signature {
                        r: r.to_vec(),
                        s: s.to_vec(),
                        mldsa: sig.to_vec(),
                    }
                }
            }))
        }
        _ => bail!("Invalid combination of detached key and signature arguments"),
    }
}

/// Wraps a frozen `UnsignedImgDesc` (and any existing `SIGC`s and forward-compatible
/// unknown child TLVs if the input was already an `IMGC`) plus one or more new
/// `SignatureContainer` (`SIGC`) items into an `ImageDescriptorContainer` (`IMGC`)
/// using `TlvBuilder::add_copy`.
pub struct SignedImgDescBuilder {
    unsigned: UnsignedImgDesc,
    existing_children_words: Vec<Vec<u32>>,
    existing_sigc_count: usize,
    new_signatures: Vec<crypto_rust_proto::SignatureContainer>,
    skip_signature_verification: bool,
}

impl SignedImgDescBuilder {
    pub fn new(unsigned: UnsignedImgDesc) -> Self {
        Self {
            unsigned,
            existing_children_words: Vec::new(),
            existing_sigc_count: 0,
            new_signatures: Vec::new(),
            skip_signature_verification: false,
        }
    }

    /// Loads either an unsigned `IMGD` or an existing signed `IMGC` (preserving its
    /// existing `SIGC`s and any forward-compatible unknown `IMGC` child TLVs verbatim)
    /// using [`ValidationOptions::permissive`].
    ///
    /// Note: [`build`](Self::build) validates the final `IMGC` with strict
    /// [`ValidationOptions::default`]. Callers working with custom alignments or
    /// non-ASCII names must use [`build_with_options`](Self::build_with_options).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_with_options(bytes, &ValidationOptions::permissive())
    }

    /// Loads either an unsigned `IMGD` or an existing signed `IMGC` validated against
    /// `options`, preserving existing `SIGC`s and unknown `IMGC` child TLVs verbatim.
    pub fn from_bytes_with_options(bytes: &[u8], options: &ValidationOptions) -> Result<Self> {
        let unsigned = UnsignedImgDesc::from_bytes_with_options(bytes, options)?;
        let mut existing_children_words = Vec::new();
        let mut existing_sigc_count = 0usize;
        if let Ok(data) = TlvData::overlay_bytes(bytes)
            && let Some(imgc) = data
                .iter::<proto::imgdesc::ImageDescriptorContainer>()
                .next()
        {
            for child in TlvData::overlay(imgc.extra).iter::<TlvAny>() {
                if child.container.header.tag == proto::imgdesc::ImageDescriptor::TAG {
                    continue;
                }
                if child.container.header.tag == proto::crypto::SignatureContainer::TAG {
                    existing_sigc_count += 1;
                }
                existing_children_words.push(child.container.as_words().to_vec());
            }
        }
        Ok(Self {
            unsigned,
            existing_children_words,
            existing_sigc_count,
            new_signatures: Vec::new(),
            skip_signature_verification: false,
        })
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref();
        let bytes = std::fs::read(p).with_context(|| format!("Failed to read {}", p.display()))?;
        Self::from_bytes(&bytes)
    }

    pub fn unsigned(&self) -> &UnsignedImgDesc {
        &self.unsigned
    }

    /// Opt out of cryptographic verification and key-domain checking of attached `SIGC`s
    /// during [`build`](Self::build) / [`build_with_options`](Self::build_with_options).
    pub fn skip_signature_verification(mut self, skip: bool) -> Self {
        self.skip_signature_verification = skip;
        self
    }

    pub fn add_signature_container(mut self, sigc: crypto_rust_proto::SignatureContainer) -> Self {
        self.new_signatures.push(sigc);
        self
    }

    pub fn add_raw_sigc_bytes(mut self, sigc_bytes: &[u8]) -> Result<Self> {
        let sigc = parse_and_validate_sigc(sigc_bytes)
            .map_err(|e| anyhow!("Invalid detached SIGC structure: {e:?}"))?;
        self.existing_children_words
            .push(sigc.container.as_words().to_vec());
        self.existing_sigc_count += 1;
        Ok(self)
    }

    /// Signs the frozen `UnsignedImgDesc` using `signer` (`DescriptorSigner::sign_descriptor`)
    /// and attaches the resulting `SIGC` container.
    pub fn add_signature_with_signer<S>(self, signer: &S) -> Result<Self>
    where
        S: DescriptorSigner + ?Sized,
        S::Error: core::fmt::Debug,
    {
        let mut sigc_buf = vec![0u8; MAX_IMGC_SIZE_BYTES];
        let len = signer
            .sign_descriptor(self.unsigned.as_bytes(), &mut sigc_buf)
            .map_err(|e| anyhow!("DescriptorSigner failed: {e:?}"))?;
        let sigc_bytes = sigc_buf
            .get(..len)
            .context("DescriptorSigner returned byte length exceeding output buffer")?;
        self.add_raw_sigc_bytes(sigc_bytes)
    }

    /// Builds and validates the `IMGC` using strict [`ValidationOptions::default`]
    /// (64 KiB descriptor/write-protect alignment, 4 KiB region alignment, ASCII names;
    /// `allow_sub_image_descriptor` is enabled automatically for `"SubImgDescriptor"`).
    ///
    /// Use [`build_with_options`](Self::build_with_options) for custom alignments or
    /// non-ASCII names.
    pub fn build(self) -> Result<SignedImgDesc> {
        let mut opts = ValidationOptions::default()
            .with_offsets(Some(self.unsigned.descriptor_offset()), None);
        if self
            .unsigned
            .as_bytes()
            .get(size_of::<TlvHeader>()..size_of::<TlvHeader>() + 16)
            == Some(SUB_IMG_DESCRIPTOR_MAGIC.as_slice())
        {
            opts.allow_sub_image_descriptor = true;
        }
        self.build_with_options(&opts)
    }

    pub fn build_with_options(self, options: &ValidationOptions) -> Result<SignedImgDesc> {
        let mut child_words = self.existing_children_words;
        let total_sigc_count = self.existing_sigc_count + self.new_signatures.len();
        for sigc_proto in &self.new_signatures {
            let encoded = openprot_tlv_proto_conv::message_to_tlv(
                imgdesc_descriptor::descriptor_set(),
                sigc_proto,
            )
            .context("Failed to convert SignatureContainer to TLV wire format")?;
            child_words.push(encoded);
        }

        ensure!(
            total_sigc_count > 0,
            "At least one SignatureContainer (SIGC) must be present to build an IMGC"
        );

        let unsigned_bytes = self.unsigned.as_bytes();
        let unsigned_size = unsigned_bytes.len();
        let unsigned_data = TlvData::overlay_bytes(unsigned_bytes)
            .map_err(|_| anyhow!("Unsigned IMGD has invalid alignment"))?;
        let imgd_item = unsigned_data
            .iter::<proto::imgdesc::ImageDescriptor>()
            .next()
            .context("Unsigned IMGD is missing its 'IMGD' root container")?;

        let mut children_total_bytes: usize = 0;
        for w in &child_words {
            let entry_bytes = w
                .len()
                .checked_mul(size_of::<u32>())
                .context("IMGC child byte length overflow")?;
            children_total_bytes = children_total_bytes
                .checked_add(entry_bytes)
                .context("Total IMGC children byte length overflow")?;
        }
        let total_size = size_of::<TlvHeader>()
            .checked_add(unsigned_size)
            .and_then(|s| s.checked_add(children_total_bytes))
            .context("Total IMGC byte length overflow")?;
        ensure!(
            total_size <= MAX_IMGC_SIZE_BYTES,
            "Signed IMGC size ({total_size} bytes) exceeds maximum limit ({MAX_IMGC_SIZE_BYTES} bytes)"
        );

        let mut buf = vec![0u32; total_size.div_ceil(4)];
        let (_, mut imgc) = TlvBuilder::new::<proto::imgdesc::ImageDescriptorContainer>(&mut buf)
            .map_err(|_| anyhow!("Failed to initialize IMGC TlvBuilder"))?;

        imgc.add_copy(&imgd_item)
            .map_err(|_| anyhow!("Failed to copy IMGD into IMGC"))?;

        for words in &child_words {
            let child_data = TlvData::overlay(words);
            let child_item = child_data
                .iter::<TlvAny>()
                .next()
                .context("Encoded IMGC child is missing TLV header")?;
            imgc.add_copy(&child_item)
                .map_err(|_| anyhow!("Failed to copy child TLV into IMGC"))?;
        }

        let tlv_bytes = imgc
            .finish()
            .into_bytes(&buf)
            .map_err(|_| anyhow!("Failed to finalize IMGC TlvBuilder"))?
            .to_vec();

        // Verify that the embedded IMGD inside IMGC is 100% byte-identical to `self.unsigned`.
        let embedded =
            tlv_bytes.get(size_of::<TlvHeader>()..size_of::<TlvHeader>() + unsigned_size);
        ensure!(
            embedded == Some(unsigned_bytes),
            "Embedded IMGD inside IMGC is not byte-identical to the unsigned IMGD"
        );

        stream_validate_standalone_imgc(&tlv_bytes, options)
            .map_err(|e| anyhow!("Built IMGC failed structural validation: {e:?}"))?;

        if !self.skip_signature_verification {
            let imgc_data = TlvData::overlay_bytes(&tlv_bytes)
                .map_err(|_| anyhow!("Built IMGC has invalid alignment"))?;
            let built_imgc = imgc_data
                .iter::<proto::imgdesc::ImageDescriptorContainer>()
                .next()
                .context("Built IMGC is missing root header")?;
            let built_imgd = built_imgc
                .descriptor()
                .context("Built IMGC is missing inner IMGD")?;
            for (idx, sigc) in built_imgc.signature().enumerate() {
                verify_imgd_sigc_with_crypto(&HostCrypto, &built_imgd, &sigc).map_err(|e| {
                    anyhow!("Attached SIGC[{idx}] failed verification against IMGD: {e:?}")
                })?;
            }
        }

        Ok(SignedImgDesc {
            tlv_bytes,
            unsigned_size,
            imgd_digest: *self.unsigned.imgd_digest(),
            descriptor_offset: self.unsigned.descriptor_offset(),
        })
    }
}

/// Output of `ImgDescBuilder::prepare`, containing the unsigned `IMGD`, optional composed
/// flash image (with `0xFF` in the descriptor region), and optional pre-wrapped `SignedImgDesc`
/// (when `config.signatures` was populated, e.g. from `tlvtool inspect --format json`).
pub struct PreparedImgDesc {
    pub config: ImgDescConfig,
    pub unsigned: UnsignedImgDesc,
    pub prebuilt_signed: Option<SignedImgDesc>,
    pub composed_image: Option<Vec<u8>>,
}

impl PreparedImgDesc {
    /// Signs this prepared descriptor using `signer` and wraps it into a validated [`SignedImgDesc`].
    pub fn sign_with<S>(&self, signer: &S) -> Result<SignedImgDesc>
    where
        S: DescriptorSigner + ?Sized,
        S::Error: core::fmt::Debug,
    {
        let mut opts = self.config.validation_options();
        if opts.flash_size.is_none()
            && let Some(img) = &self.composed_image
        {
            opts.flash_size = Some(
                u32::try_from(img.len()).context("Flash image size exceeds u32::MAX (4 GiB)")?,
            );
        }
        self.sign_with_options(signer, &opts)
    }

    /// Signs this prepared descriptor using `signer` and validates the built `IMGC` against `options`.
    pub fn sign_with_options<S>(
        &self,
        signer: &S,
        options: &ValidationOptions,
    ) -> Result<SignedImgDesc>
    where
        S: DescriptorSigner + ?Sized,
        S::Error: core::fmt::Debug,
    {
        let sb = match &self.prebuilt_signed {
            Some(pre) => SignedImgDescBuilder::from_bytes(pre.as_bytes())?,
            None => SignedImgDescBuilder::new(self.unsigned.clone()),
        };
        sb.add_signature_with_signer(signer)?
            .build_with_options(options)
    }
}

/// Builder that compiles an [`ImgDescConfig`] (`.json` or `.pb`) into an [`UnsignedImgDesc`]
/// (and optional composed flash image).
pub struct ImgDescBuilder {
    config: ImgDescConfig,
    base_dir: Option<PathBuf>,
    skip_signature_verification: bool,
    skip_prebuilt_signatures: bool,
}

impl ImgDescBuilder {
    pub fn from_config(config: ImgDescConfig, base_dir: Option<PathBuf>) -> Self {
        Self {
            config,
            base_dir,
            skip_signature_verification: false,
            skip_prebuilt_signatures: false,
        }
    }

    /// Opt out of cryptographic verification and key-domain checking of pre-populated
    /// `config.signatures` during [`prepare`](Self::prepare).
    pub fn skip_signature_verification(mut self, skip: bool) -> Self {
        self.skip_signature_verification = skip;
        self
    }

    /// Skip building and verifying `prebuilt_signed` from `config.signatures` during
    /// [`prepare`](Self::prepare), producing only the unsigned `IMGD` (used by
    /// `imgdesc prepare` when regenerating an unsigned descriptor from exported JSON).
    pub fn skip_prebuilt_signatures(mut self, skip: bool) -> Self {
        self.skip_prebuilt_signatures = skip;
        self
    }

    pub fn descriptor_alignment(mut self, align: u32) -> Self {
        self.config.descriptor_alignment = Some(NumberOrHex(align));
        self
    }

    pub fn region_alignment(mut self, align: u32) -> Self {
        self.config.region_alignment = Some(NumberOrHex(align));
        self
    }

    pub fn write_protect_alignment(mut self, align: u32) -> Self {
        self.config.write_protect_alignment = Some(NumberOrHex(align));
        self
    }

    pub fn max_imgd_size(mut self, max_bytes: u32) -> Self {
        self.config.max_imgd_size = Some(NumberOrHex(max_bytes));
        self
    }

    pub fn allow_non_ascii_names(mut self, allow: bool) -> Self {
        self.config.allow_non_ascii_names = allow;
        self
    }

    pub fn from_json_str(json_str: &str, base_dir: Option<PathBuf>) -> Result<Self> {
        let config: ImgDescConfig = serde_json::from_str(json_str)
            .context("Failed to parse ImageDescriptor JSON config")?;
        Ok(Self::from_config(config, base_dir))
    }

    /// Loads an `ImgDescBuilder` from either a JSON file (`.json`) or a binary Protobuf file (`.pb`).
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref();
        let base_dir = p.parent().map(Path::to_path_buf);
        if p.extension().is_some_and(|ext| ext == "pb") {
            let pb_bytes =
                std::fs::read(p).with_context(|| format!("Failed to read {}", p.display()))?;
            Self::from_protobuf_bytes(&pb_bytes, base_dir)
        } else {
            let content = std::fs::read_to_string(p)
                .with_context(|| format!("Failed to read {}", p.display()))?;
            Self::from_json_str(&content, base_dir)
        }
    }

    /// Decodes a binary Protobuf `ImageDescriptor` or `ImageDescriptorContainer` into
    /// [`ImgDescBuilder`] while preserving strict default validation options.
    pub fn from_protobuf_bytes(pb_bytes: &[u8], base_dir: Option<PathBuf>) -> Result<Self> {
        let config = crate::imgdesc::config::imgdesc_config_from_protobuf_bytes(pb_bytes)?;
        Ok(Self::from_config(config, base_dir))
    }

    /// Builds the unsigned `IMGD` (and optional composed flash image) from `self.config`.
    pub fn prepare(
        self,
        base_image: Option<&[u8]>,
        want_composed_image: bool,
    ) -> Result<PreparedImgDesc> {
        let precheck_opts = self.config.validation_options();
        ensure!(
            precheck_opts.has_valid_alignments(),
            "Configured descriptor, region, and write_protect alignments must be powers of two >= 4 bytes"
        );

        // Pre-validate metadata and region layout before allocating a potentially large
        // flash image buffer in `compose_flash_image`.
        let ident_padded = identifier_16(&self.config.identifier)?;
        let is_sub = ident_padded.as_bytes() == SUB_IMG_DESCRIPTOR_MAGIC;
        let desc_align = if is_sub {
            4u32
        } else {
            precheck_opts.descriptor_alignment
        };
        ensure!(
            self.config.descriptor_offset.0.is_multiple_of(desc_align),
            "descriptor_offset (0x{:08x}) is not aligned to 0x{desc_align:x} bytes",
            self.config.descriptor_offset.0
        );
        let allow_non_ascii = self.config.allow_non_ascii_names;
        let vendor_bytes = encode_fixed_name_8(
            "Image Vendor",
            &self.config.version.image_vendor,
            allow_non_ascii,
        )?;
        let family_bytes = encode_fixed_name_8(
            "Image Family",
            &self.config.version.image_family,
            allow_non_ascii,
        )?;
        let domain_proto = parse_image_domain(&self.config.version.image_domain)?;
        if let Some(iver_str) = &self.config.version.image_version {
            ensure!(
                !iver_str.is_empty() && iver_str.bytes().all(|b| (0x20..=0x7e).contains(&b)),
                "image_version must be non-empty printable ASCII"
            );
        }

        let mut region_name_bytes = Vec::with_capacity(self.config.regions.len());
        let mut region_spans: Vec<(u32, u32)> = Vec::with_capacity(self.config.regions.len());
        let mut found_desc_region = false;
        let reg_align = precheck_opts.region_alignment;
        let wp_align = precheck_opts.write_protect_alignment;
        for (idx, reg) in self.config.regions.iter().enumerate() {
            let reg_name = encode_fixed_name_8("Region Name", &reg.name, allow_non_ascii)?;
            region_name_bytes.push(reg_name);
            ensure!(
                reg.size.0 > 0,
                "Region #{idx} ('{}') has zero size",
                reg.name
            );
            let end = reg.offset.0.checked_add(reg.size.0).with_context(|| {
                format!(
                    "Region #{idx} ('{}') offset (0x{:08x}) + size (0x{:08x}) overflows u32",
                    reg.name, reg.offset.0, reg.size.0
                )
            })?;
            ensure!(
                reg.offset.0.is_multiple_of(reg_align) && reg.size.0.is_multiple_of(reg_align),
                "Region #{idx} ('{}') offset/size must be aligned to 0x{reg_align:x} bytes",
                reg.name
            );
            if reg.flags.write_protect {
                ensure!(
                    reg.offset.0.is_multiple_of(wp_align) && reg.size.0.is_multiple_of(wp_align),
                    "Write-protected region #{idx} ('{}') offset/size must be aligned to 0x{wp_align:x} bytes",
                    reg.name
                );
            }
            ensure!(
                !(reg.flags.persistent && reg.flags.measure),
                "Region #{idx} ('{}') cannot set both persistent and measure",
                reg.name
            );
            ensure!(
                !reg.flags.measure_deferred || reg.flags.measure,
                "Region #{idx} ('{}') sets measure_deferred without measure",
                reg.name
            );
            ensure!(
                reg.flags.measure || reg.measurement_group == 0,
                "Unmeasured region #{idx} ('{}') must have measurement_group == 0",
                reg.name
            );
            for (prev_idx, &(prev_start, prev_end)) in region_spans.iter().enumerate() {
                ensure!(
                    !(reg.offset.0 < prev_end && prev_start < end),
                    "Region #{idx} ('{}') overlaps region #{prev_idx}",
                    reg.name
                );
            }
            if !reg.flags.measure
                && !reg.flags.persistent
                && reg.offset.0 <= self.config.descriptor_offset.0
                && self.config.descriptor_offset.0 < end
            {
                found_desc_region = true;
            }
            region_spans.push((reg.offset.0, end));
        }
        ensure!(
            found_desc_region,
            "descriptor_offset (0x{:08x}) does not fall inside any unmeasured non-persistent region",
            self.config.descriptor_offset.0
        );

        let has_region_files = self.config.regions.iter().any(|r| r.file.is_some());
        let composed_image = if want_composed_image || base_image.is_some() || has_region_files {
            Some(compose_flash_image(
                &self.config,
                self.base_dir.as_deref(),
                base_image,
            )?)
        } else {
            None
        };

        let ts_lo = (self.config.version.image_timestamp & 0xFFFF_FFFF) as u32;
        let ts_hi = (self.config.version.image_timestamp >> 32) as u32;

        // `imgdesc.proto` declares fixed 8-byte names as proto3 `string` fields for
        // readability; we populate a valid UTF-8 8-byte placeholder and patch the raw
        // 8-byte fields in-place below so non-ASCII (`allow_non_ascii_names`) values work.
        let mut vers_proto = protobuf::proto!(imgdesc_rust_proto::PayloadVersion {
            security_version: self.config.version.security_version,
            image_vendor: identity_rust_proto::ImageVendor { name: "________" },
            image_family: identity_rust_proto::ImageFamily { name: "________" },
            image_domain: domain_proto,
            image_timestamp: imgdesc_rust_proto::Timestamp {
                lo: ts_lo,
                hi: ts_hi,
            },
        });
        if let Some(iver_str) = &self.config.version.image_version {
            vers_proto.set_image_version(protobuf::proto!(imgdesc_rust_proto::ImageVersion {
                version: iver_str.as_bytes().to_vec(),
            }));
        }

        let mut region_protos = Vec::with_capacity(self.config.regions.len());
        let mut measured_groups_in_order = Vec::new();
        let mut seen_groups = BTreeSet::new();

        for reg in &self.config.regions {
            if reg.flags.measure && seen_groups.insert(reg.measurement_group) {
                measured_groups_in_order.push(reg.measurement_group);
            }
            let r_proto = protobuf::proto!(imgdesc_rust_proto::Region {
                name: "________",
                offset: reg.offset.0,
                size: reg.size.0,
                measurement_group: reg.measurement_group,
                version: reg.version,
                flags: imgdesc_rust_proto::RegionFlags {
                    measure: reg.flags.measure,
                    measure_deferred: reg.flags.measure_deferred,
                    write_protect: reg.flags.write_protect,
                    persistent: reg.flags.persistent,
                    mailbox: reg.flags.mailbox,
                    rot_private: reg.flags.rot_private,
                    subregion: reg.flags.subregion,
                },
            });
            region_protos.push(r_proto);
        }

        // Resolve measurements: if `config.measurements` is empty, auto-generate SHA2_256
        // entries for every measured group in `measured_groups_in_order`.
        let meas_configs: Vec<MeasurementConfig> = if self.config.measurements.is_empty() {
            measured_groups_in_order
                .iter()
                .map(|&g| MeasurementConfig {
                    measurement_group: g,
                    algorithm: "SHA2_256".to_string(),
                    digest: None,
                })
                .collect()
        } else {
            self.config.measurements.clone()
        };

        let mut meas_protos = Vec::with_capacity(meas_configs.len());
        for m_cfg in &meas_configs {
            let alg = parse_hash_algorithm(&m_cfg.algorithm)?;
            let digest_bytes = if let Some(hex_str) = &m_cfg.digest {
                let raw = from_hex(hex_str).with_context(|| {
                    format!(
                        "Invalid digest hex for measurement_group {}",
                        m_cfg.measurement_group
                    )
                })?;
                let expected_len = digest_byte_len(alg);
                ensure!(
                    raw.len() == expected_len,
                    "Measurement group {} ({}) digest must be {expected_len} bytes (got {})",
                    m_cfg.measurement_group,
                    m_cfg.algorithm,
                    raw.len()
                );
                // When image or region files are available, cross-verify the pre-populated
                // digest against the actual region bytes so stale digests are caught early.
                let group_regions: Vec<_> = self
                    .config
                    .regions
                    .iter()
                    .filter(|r| r.flags.measure && r.measurement_group == m_cfg.measurement_group)
                    .collect();
                let can_verify_bytes = !group_regions.is_empty()
                    && (composed_image.is_some() || group_regions.iter().all(|r| r.file.is_some()));
                if can_verify_bytes {
                    let mut group_buffers = Vec::with_capacity(group_regions.len());
                    for reg in group_regions {
                        group_buffers.push(read_region_bytes(
                            reg,
                            self.base_dir.as_deref(),
                            composed_image.as_deref(),
                        )?);
                    }
                    let slice_refs: Vec<&[u8]> = group_buffers.iter().map(Vec::as_slice).collect();
                    let computed = hash_slices(alg, &slice_refs)?;
                    ensure!(
                        computed == raw,
                        "Pre-populated digest for measurement_group {} ({}) does not match image/region bytes (configured {}, computed {})",
                        m_cfg.measurement_group,
                        m_cfg.algorithm,
                        to_hex(&raw),
                        to_hex(&computed)
                    );
                }
                raw
            } else {
                let mut group_buffers = Vec::new();
                for reg in &self.config.regions {
                    if reg.flags.measure && reg.measurement_group == m_cfg.measurement_group {
                        let bytes = read_region_bytes(
                            reg,
                            self.base_dir.as_deref(),
                            composed_image.as_deref(),
                        )?;
                        group_buffers.push(bytes);
                    }
                }
                ensure!(
                    !group_buffers.is_empty(),
                    "Measurement group {} has no corresponding measured regions",
                    m_cfg.measurement_group
                );
                let slice_refs: Vec<&[u8]> = group_buffers.iter().map(Vec::as_slice).collect();
                hash_slices(alg, &slice_refs)?
            };

            let mut m_proto = protobuf::proto!(imgdesc_rust_proto::Measurement {
                measurement_group: m_cfg.measurement_group,
            });
            match alg {
                HashAlgorithm::Sha2_256 => {
                    m_proto.set_sha2_256(protobuf::proto!(crypto_rust_proto::Sha2_256Digest {
                        data: digest_bytes,
                    }));
                }
                HashAlgorithm::Sha2_384 => {
                    m_proto.set_sha2_384(protobuf::proto!(crypto_rust_proto::Sha2_384Digest {
                        data: digest_bytes,
                    }));
                }
                HashAlgorithm::Sha2_512 => {
                    m_proto.set_sha2_512(protobuf::proto!(crypto_rust_proto::Sha2_512Digest {
                        data: digest_bytes,
                    }));
                }
                HashAlgorithm::Sha3_256 => {
                    m_proto.set_sha3_256(protobuf::proto!(crypto_rust_proto::Sha3_256Digest {
                        data: digest_bytes,
                    }));
                }
                HashAlgorithm::Sha3_384 => {
                    m_proto.set_sha3_384(protobuf::proto!(crypto_rust_proto::Sha3_384Digest {
                        data: digest_bytes,
                    }));
                }
                HashAlgorithm::Sha3_512 => {
                    m_proto.set_sha3_512(protobuf::proto!(crypto_rust_proto::Sha3_512Digest {
                        data: digest_bytes,
                    }));
                }
            }
            meas_protos.push(m_proto);
        }

        let mut pkey_protos = Vec::with_capacity(self.config.public_keys.len());
        for pk_cfg in &self.config.public_keys {
            pkey_protos.push(build_public_key_proto(pk_cfg)?);
        }

        let imgd_proto = protobuf::proto!(imgdesc_rust_proto::ImageDescriptor {
            identifier: ident_padded,
            descriptor_offset: self.config.descriptor_offset.0,
            version: vers_proto,
            region: region_protos.into_iter(),
            measurement: meas_protos.into_iter(),
            public_key: pkey_protos.into_iter(),
        });

        let mut tlv_words = openprot_tlv_proto_conv::message_to_tlv(
            imgdesc_descriptor::descriptor_set(),
            &imgd_proto,
        )
        .context("Failed to convert ImageDescriptor protobuf to TLV wire format")?;

        // Write fixed 8-byte names directly into VERS and REGN TLV structs (supporting both
        // ASCII(Z) and raw 8-byte values when allow_non_ascii_names is enabled):
        let mut cur_word =
            word_size_of::<TlvHeader>() + word_size_of::<proto::imgdesc::ImageDescriptor>();
        let mut reg_idx = 0usize;
        while cur_word < tlv_words.len() {
            let hdr_end = cur_word
                .checked_add(2)
                .context("Child header offset overflow in encoded IMGD")?;
            let hdr_words = tlv_words
                .get(cur_word..hdr_end)
                .context("Truncated child header in encoded IMGD")?;
            let hdr = TlvHeader::read_from_bytes(hdr_words.as_bytes())
                .map_err(|_| anyhow!("Invalid child TlvHeader in encoded IMGD"))?;
            let payload_start = hdr_end;
            let payload_end = payload_start
                .checked_add(usize::from(hdr.word_len))
                .context("Child payload offset overflow in encoded IMGD")?;
            let payload_words = tlv_words
                .get_mut(payload_start..payload_end)
                .context("Truncated child payload in encoded IMGD")?;
            if hdr.tag == proto::imgdesc::PayloadVersion::TAG {
                let (vers_mut, _) =
                    proto::imgdesc::PayloadVersion::mut_from_prefix(payload_words.as_mut_bytes())
                        .map_err(|_| anyhow!("Undersized VERS payload"))?;
                vers_mut.image_vendor.name = vendor_bytes;
                vers_mut.image_family.name = family_bytes;
            } else if hdr.tag == proto::imgdesc::Region::TAG {
                let (reg_mut, _) =
                    proto::imgdesc::Region::mut_from_prefix(payload_words.as_mut_bytes())
                        .map_err(|_| anyhow!("Undersized REGN payload"))?;
                let name_bytes = region_name_bytes
                    .get(reg_idx)
                    .context("More REGN items encoded than configured")?;
                reg_mut.name = *name_bytes;
                reg_idx += 1;
            }
            cur_word = payload_end;
        }
        ensure!(
            reg_idx == region_name_bytes.len(),
            "Encoded REGN count ({reg_idx}) did not match configured region count ({})",
            region_name_bytes.len()
        );

        let mut opts = self.config.validation_options();
        if opts.flash_size.is_none()
            && let Some(img) = &composed_image
        {
            opts.flash_size = Some(
                u32::try_from(img.len()).context("Flash image size exceeds u32::MAX (4 GiB)")?,
            );
        }

        let unsigned = UnsignedImgDesc::from_bytes_with_options(tlv_words.as_bytes(), &opts)?;

        let prebuilt_signed =
            if !self.skip_prebuilt_signatures && !self.config.signatures.is_empty() {
                let mut sb = SignedImgDescBuilder::new(unsigned.clone())
                    .skip_signature_verification(self.skip_signature_verification);
                for sigc_cfg in &self.config.signatures {
                    sb = sb.add_signature_container(build_sigc_proto(sigc_cfg)?);
                }
                Some(sb.build_with_options(&opts)?)
            } else {
                None
            };

        Ok(PreparedImgDesc {
            config: self.config,
            unsigned,
            prebuilt_signed,
            composed_image,
        })
    }
}
