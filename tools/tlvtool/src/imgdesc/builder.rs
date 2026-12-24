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
use crate::crypto::MLDSA44_MU_BYTES;
use crate::crypto::MLDSA44_PRIVATE_SEED_BYTES;
use crate::crypto::MLDSA44_PUBLIC_KEY_LEN;
use crate::crypto::MLDSA44_SIGNATURE_LEN;
use crate::crypto::P384_PUBLIC_KEY_LEN;
use crate::crypto::P384_SCALAR_BYTES;
use crate::crypto::compute_mldsa44_mu;
use crate::crypto::from_hex;
use crate::crypto::hash_slices;
use crate::crypto::le_bytes;
use crate::crypto::mldsa44_sign_imgd;
use crate::crypto::p384_sign;
use crate::crypto::parse_mldsa44_private_seed;
use crate::crypto::parse_mldsa44_public_key;
use crate::crypto::parse_mldsa44_signature;
use crate::crypto::parse_p384_private_key;
use crate::crypto::parse_validated_p384_public_key;
use crate::crypto::parse_validated_p384_signature;
use crate::crypto::sha256;
use crate::crypto::sha384;
use crate::crypto::to_hex;
use crate::imgdesc::ImgDescError;
use crate::imgdesc::ImgDescResult;
use crate::imgdesc::composer::compose_flash_image;
use crate::imgdesc::composer::read_region_bytes;
use crate::imgdesc::config::ImgDescConfig;
use crate::imgdesc::config::MeasurementConfig;
use crate::imgdesc::config::NumberOrHex;
use crate::imgdesc::config::PublicKeyConfig;
use crate::imgdesc::config::RegionConfig;
use crate::imgdesc::config::SignatureContainerConfig;
use crate::imgdesc::config::SignatureDataConfig;
use crate::imgdesc::config::parse_image_domain;
use crate::imgdesc::config::parse_key_domain;
use crate::imgdesc::verifier::HostCrypto;
use crate::imgdesc::verifier::stream_validate_standalone_imgc;
use crate::imgdesc::with_aligned_tlv_bytes;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use openprot_imgdesc::DescriptorSigner;
use openprot_imgdesc::HashAlgorithm;
use openprot_imgdesc::IMG_DESCRIPTOR_MAGIC;
use openprot_imgdesc::SUB_IMG_DESCRIPTOR_MAGIC;
use openprot_imgdesc::ValidationOptions;
use openprot_imgdesc::parse_and_validate_sigc;
use openprot_imgdesc::parse_single_root;
use openprot_imgdesc::validate_imgd_structure_with_options;
use openprot_imgdesc::verify_imgd_sigc_with_domain;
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

/// Supported signing and attachment algorithms for `tlvtool imgdesc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImgDescSignAlg {
    /// Hybrid ECDSA P-384 + Pure ML-DSA-44 (`M4P3`).
    M4P3,
    /// Pure ML-DSA-44 (`ML44`).
    ML44,
}

impl ImgDescSignAlg {
    /// Parses an `imgdesc` signing algorithm name (`m4p3` or `ml44`, case-insensitive).
    pub fn parse_str(s: &str) -> ImgDescResult<Self> {
        match s.trim().to_ascii_uppercase().replace('-', "_").as_str() {
            "M4P3" | "HYBRID_P384_MLDSA" | "HYBRID_P384_MLDSA44" => Ok(Self::M4P3),
            "ML44" | "MLDSA" | "MLDSA44" => Ok(Self::ML44),
            _ => Err(ImgDescError::InvalidConfig(format!(
                "Unsupported imgdesc signature algorithm '{s}'. Supported values: m4p3 (Hybrid P-384 + ML-DSA-44), ml44 (Pure ML-DSA-44)"
            ))),
        }
    }

    /// Returns the canonical lowercase CLI algorithm identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::M4P3 => "m4p3",
            Self::ML44 => "ml44",
        }
    }
}

/// Parses a `HashAlgorithm` string (`"SHA2_256"`, `"SHA2_384"`, `"SHA2_512"`, `"SHA3_256"`, `"SHA3_384"`, `"SHA3_512"`).
pub fn parse_hash_algorithm(s: &str) -> ImgDescResult<HashAlgorithm> {
    match s.trim().to_ascii_uppercase().replace('-', "_").as_str() {
        "SHA2_256" | "SHA256" | "SH22" => Ok(HashAlgorithm::Sha2_256),
        "SHA2_384" | "SHA384" | "SH23" => Ok(HashAlgorithm::Sha2_384),
        "SHA2_512" | "SHA512" | "SH25" => Ok(HashAlgorithm::Sha2_512),
        "SHA3_256" | "SH32" => Ok(HashAlgorithm::Sha3_256),
        "SHA3_384" | "SH33" => Ok(HashAlgorithm::Sha3_384),
        "SHA3_512" | "SH35" => Ok(HashAlgorithm::Sha3_512),
        _ => Err(ImgDescError::InvalidConfig(format!(
            "Unknown hash algorithm '{s}'. Valid values: SHA2_256, SHA2_384, SHA2_512, \
             SHA3_256, SHA3_384, SHA3_512"
        ))),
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

fn decode_fixed_hex(
    field: Option<&str>,
    kind: &str,
    alg: &str,
    name: &str,
    expected: usize,
) -> ImgDescResult<Vec<u8>> {
    let hex_str = field
        .ok_or_else(|| ImgDescError::InvalidConfig(format!("{alg} {kind} missing '{name}'")))?;
    let bytes = from_hex(hex_str).map_err(|e| {
        ImgDescError::InvalidConfig(format!("Invalid hex in {alg} {kind} '{name}': {e}"))
    })?;
    if bytes.len() != expected {
        return Err(ImgDescError::InvalidConfig(format!(
            "{alg} {kind} '{name}' must be {expected} bytes (got {})",
            bytes.len()
        )));
    }
    Ok(bytes)
}

/// Validates that OpenPRoT wire little-endian P-384 coordinates `(x_le, y_le)` lie on `secp384r1`.
fn validate_p384_wire_le_point(x_le: &[u8], y_le: &[u8], alg: &str) -> ImgDescResult<()> {
    let x_arr: [u8; P384_SCALAR_BYTES] = x_le.try_into().map_err(|_| {
        ImgDescError::InvalidConfig(format!(
            "{alg} public_key 'x_le' must be {P384_SCALAR_BYTES} bytes"
        ))
    })?;
    let y_arr: [u8; P384_SCALAR_BYTES] = y_le.try_into().map_err(|_| {
        ImgDescError::InvalidConfig(format!(
            "{alg} public_key 'y_le' must be {P384_SCALAR_BYTES} bytes"
        ))
    })?;
    let mut xy_be = [0u8; P384_PUBLIC_KEY_LEN];
    xy_be[..P384_SCALAR_BYTES].copy_from_slice(&le_bytes(&x_arr));
    xy_be[P384_SCALAR_BYTES..].copy_from_slice(&le_bytes(&y_arr));
    if !crate::bssl::p384_validate_public_key(&xy_be)? {
        return Err(ImgDescError::InvalidConfig(format!(
            "{alg} public_key point (x_le, y_le) is not a valid point on the secp384r1 curve"
        )));
    }
    Ok(())
}

/// Builds a `crypto_rust_proto::PublicKey` from [`PublicKeyConfig`].
///
/// Validates P-384 curve membership via BoringSSL for `P384`, `M4P3`, and `H+S3`.
pub fn build_public_key_proto(
    cfg: &PublicKeyConfig,
) -> ImgDescResult<crypto_rust_proto::PublicKey> {
    let domain = parse_key_domain(&cfg.key_domain)?;
    let alg = cfg.algorithm.trim().to_ascii_uppercase();
    let hex = |f: Option<&str>, name: &str, len: usize| {
        decode_fixed_hex(f, "public_key", &alg, name, len)
    };
    match alg.as_str() {
        "P256" => {
            let x = hex(cfg.x_le.as_deref(), "x_le", 32)?;
            let y = hex(cfg.y_le.as_deref(), "y_le", 32)?;
            Ok(protobuf::proto!(crypto_rust_proto::PublicKey {
                key_domain: domain,
                p256: crypto_rust_proto::P256PublicMaterial { x, y }
            }))
        }
        "P384" => {
            let x = hex(cfg.x_le.as_deref(), "x_le", P384_SCALAR_BYTES)?;
            let y = hex(cfg.y_le.as_deref(), "y_le", P384_SCALAR_BYTES)?;
            validate_p384_wire_le_point(&x, &y, &alg)?;
            Ok(protobuf::proto!(crypto_rust_proto::PublicKey {
                key_domain: domain,
                p384: crypto_rust_proto::P384PublicMaterial { x, y }
            }))
        }
        "ML44" | "MLDSA" | "MLDSA44" => {
            let mldsa = hex(cfg.mldsa.as_deref(), "mldsa", MLDSA44_PUBLIC_KEY_LEN)?;
            Ok(protobuf::proto!(crypto_rust_proto::PublicKey {
                key_domain: domain,
                mldsa: crypto_rust_proto::MlDsa44PublicMaterial { mldsa }
            }))
        }
        "M4P2" | "HYBRID_P256_MLDSA" | "HYBRID_P256_MLDSA44" => {
            let x = hex(cfg.x_le.as_deref(), "x_le", 32)?;
            let y = hex(cfg.y_le.as_deref(), "y_le", 32)?;
            let mldsa = hex(cfg.mldsa.as_deref(), "mldsa", MLDSA44_PUBLIC_KEY_LEN)?;
            Ok(protobuf::proto!(crypto_rust_proto::PublicKey {
                key_domain: domain,
                hybrid_p256_mldsa: crypto_rust_proto::HybridP256MlDsa44PublicMaterial {
                    x,
                    y,
                    mldsa
                }
            }))
        }
        "M4P3" | "HYBRID_P384_MLDSA" | "HYBRID_P384_MLDSA44" => {
            let x = hex(cfg.x_le.as_deref(), "x_le", P384_SCALAR_BYTES)?;
            let y = hex(cfg.y_le.as_deref(), "y_le", P384_SCALAR_BYTES)?;
            validate_p384_wire_le_point(&x, &y, &alg)?;
            let mldsa = hex(cfg.mldsa.as_deref(), "mldsa", MLDSA44_PUBLIC_KEY_LEN)?;
            Ok(protobuf::proto!(crypto_rust_proto::PublicKey {
                key_domain: domain,
                hybrid_p384_mldsa: crypto_rust_proto::HybridP384MlDsa44PublicMaterial {
                    x,
                    y,
                    mldsa
                }
            }))
        }
        "SPX+" | "SLHDSA" => {
            let slhdsa = hex(cfg.slhdsa.as_deref(), "slhdsa", 32)?;
            Ok(protobuf::proto!(crypto_rust_proto::PublicKey {
                key_domain: domain,
                slhdsa: crypto_rust_proto::SlhDsaPublicMaterial { slhdsa }
            }))
        }
        "H+S2" | "HYBRID_P256_SLHDSA" => {
            let x = hex(cfg.x_le.as_deref(), "x_le", 32)?;
            let y = hex(cfg.y_le.as_deref(), "y_le", 32)?;
            let slhdsa = hex(cfg.slhdsa.as_deref(), "slhdsa", 32)?;
            Ok(protobuf::proto!(crypto_rust_proto::PublicKey {
                key_domain: domain,
                hybrid_p256_slhdsa: crypto_rust_proto::HybridP256SlhDsaPublicMaterial {
                    x,
                    y,
                    slhdsa
                }
            }))
        }
        "H+S3" | "HYBRID_P384_SLHDSA" => {
            let x = hex(cfg.x_le.as_deref(), "x_le", P384_SCALAR_BYTES)?;
            let y = hex(cfg.y_le.as_deref(), "y_le", P384_SCALAR_BYTES)?;
            validate_p384_wire_le_point(&x, &y, &alg)?;
            let slhdsa = hex(cfg.slhdsa.as_deref(), "slhdsa", 32)?;
            Ok(protobuf::proto!(crypto_rust_proto::PublicKey {
                key_domain: domain,
                hybrid_p384_slhdsa: crypto_rust_proto::HybridP384SlhDsaPublicMaterial {
                    x,
                    y,
                    slhdsa
                }
            }))
        }
        "RSA2" | "RSA2048" => {
            let modulus = hex(cfg.modulus.as_deref(), "modulus", 256)?;
            Ok(protobuf::proto!(crypto_rust_proto::PublicKey {
                key_domain: domain,
                rsa2048: crypto_rust_proto::Rsa2048PublicMaterial { modulus }
            }))
        }
        "RSA3" | "RSA3072" => {
            let modulus = hex(cfg.modulus.as_deref(), "modulus", 384)?;
            Ok(protobuf::proto!(crypto_rust_proto::PublicKey {
                key_domain: domain,
                rsa3072: crypto_rust_proto::Rsa3072PublicMaterial { modulus }
            }))
        }
        "RSA4" | "RSA4096" => {
            let modulus = hex(cfg.modulus.as_deref(), "modulus", 512)?;
            Ok(protobuf::proto!(crypto_rust_proto::PublicKey {
                key_domain: domain,
                rsa4096: crypto_rust_proto::Rsa4096PublicMaterial { modulus }
            }))
        }
        _ => Err(ImgDescError::InvalidConfig(format!(
            "Unsupported public_key algorithm '{alg}'"
        ))),
    }
}

/// Builds a `crypto_rust_proto::Signature` from [`SignatureDataConfig`].
///
/// Only `M4P3` (`HybridP384MlDsa44`) and `ML44` (`MlDsa44`) are supported for
/// `ImageDescriptor` signatures.
pub fn build_signature_proto(
    cfg: &SignatureDataConfig,
) -> ImgDescResult<crypto_rust_proto::Signature> {
    match ImgDescSignAlg::parse_str(&cfg.algorithm)? {
        ImgDescSignAlg::ML44 => {
            let mldsa = decode_fixed_hex(
                cfg.mldsa.as_deref(),
                "signature",
                "ML44",
                "mldsa",
                MLDSA44_SIGNATURE_LEN,
            )?;
            Ok(protobuf::proto!(crypto_rust_proto::Signature {
                mldsa: crypto_rust_proto::MlDsa44Signature { mldsa }
            }))
        }
        ImgDescSignAlg::M4P3 => {
            let r = decode_fixed_hex(
                cfg.r_le.as_deref(),
                "signature",
                "M4P3",
                "r_le",
                P384_SCALAR_BYTES,
            )?;
            let s = decode_fixed_hex(
                cfg.s_le.as_deref(),
                "signature",
                "M4P3",
                "s_le",
                P384_SCALAR_BYTES,
            )?;
            let mldsa = decode_fixed_hex(
                cfg.mldsa.as_deref(),
                "signature",
                "M4P3",
                "mldsa",
                MLDSA44_SIGNATURE_LEN,
            )?;
            Ok(protobuf::proto!(crypto_rust_proto::Signature {
                hybrid_p384_mldsa: crypto_rust_proto::HybridP384MlDsa44Signature { r, s, mldsa }
            }))
        }
    }
}

/// Builds a `crypto_rust_proto::SignatureContainer` (`SIGC`) from [`SignatureContainerConfig`],
/// requiring matching `M4P3` or `ML44` public key and signature algorithms.
pub fn build_sigc_proto(
    cfg: &SignatureContainerConfig,
) -> ImgDescResult<crypto_rust_proto::SignatureContainer> {
    let pk_alg = ImgDescSignAlg::parse_str(&cfg.public_key.algorithm)?;
    let sig_alg = ImgDescSignAlg::parse_str(&cfg.signature.algorithm)?;
    if pk_alg != sig_alg {
        return Err(ImgDescError::InvalidConfig(format!(
            "SIGC public_key algorithm '{}' does not match signature algorithm '{}'",
            cfg.public_key.algorithm, cfg.signature.algorithm
        )));
    }
    let public_key = build_public_key_proto(&cfg.public_key)?;
    let signature = build_signature_proto(&cfg.signature)?;
    Ok(protobuf::proto!(crypto_rust_proto::SignatureContainer {
        public_key: public_key,
        signature: signature,
    }))
}

fn bytes_to_words(bytes: &[u8]) -> ImgDescResult<Vec<u32>> {
    if !bytes.len().is_multiple_of(4) {
        return Err(ImgDescError::Tlv(format!(
            "TLV buffer length ({} bytes) is not 4-byte aligned",
            bytes.len()
        )));
    }
    Ok(bytes
        .as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(u32::from_le_bytes)
        .collect())
}

/// A validated unsigned `ImageDescriptor` (`IMGD`) wire image (stored 4-byte aligned) and its
/// `SHA-256` and `SHA-384` digests.
#[derive(Debug, Clone)]
pub struct UnsignedImgDesc {
    tlv_words: Vec<u32>,
    imgd_digest: [u8; 32],
    imgd_sha384: [u8; 48],
    descriptor_offset: u32,
    image_domain: proto::imgdesc::ImageDomain,
}

impl UnsignedImgDesc {
    /// Parses and validates an unsigned `IMGD` (or extracts the inner `IMGD` from an `IMGC`)
    /// using wire-framing [`ValidationOptions::permissive`].
    pub fn from_bytes(bytes: &[u8]) -> ImgDescResult<Self> {
        Self::from_bytes_with_options(bytes, &ValidationOptions::permissive())
    }

    /// Parses and validates an unsigned `IMGD` (or extracts the inner `IMGD` from an `IMGC`)
    /// against `options`.
    pub fn from_bytes_with_options(
        bytes: &[u8],
        options: &ValidationOptions,
    ) -> ImgDescResult<Self> {
        with_aligned_tlv_bytes(bytes, |aligned| {
            let first = parse_single_root(aligned).map_err(ImgDescError::Validation)?;

            let tlv_words = if let Some(imgd) = first.cast::<proto::imgdesc::ImageDescriptor>() {
                validate_imgd_structure_with_options(&imgd, options, None)
                    .map_err(ImgDescError::Validation)?;
                imgd.container.as_words().to_vec()
            } else if first.container.header.tag == proto::imgdesc::ImageDescriptorContainer::TAG {
                let (imgd_bytes, _) = stream_validate_standalone_imgc(aligned, options)
                    .map_err(ImgDescError::Validation)?;
                bytes_to_words(&imgd_bytes)?
            } else {
                return Err(ImgDescError::Tlv(
                    "Expected 'IMGD' or 'IMGC' root container".to_string(),
                ));
            };

            let imgd_data = TlvData::overlay(&tlv_words);
            let imgd_item = imgd_data
                .iter::<proto::imgdesc::ImageDescriptor>()
                .next()
                .ok_or_else(|| {
                    ImgDescError::Tlv("Validated IMGD is missing root header".to_string())
                })?;
            let raw_imgd = tlv_words.as_bytes();
            let imgd_digest = sha256(raw_imgd);
            let imgd_sha384 = sha384(raw_imgd).map_err(|_| crate::bssl::BsslBackendError)?;
            let descriptor_offset = imgd_item.data.descriptor_offset;
            let vers = imgd_item.version().ok_or_else(|| {
                ImgDescError::Tlv("IMGD is missing PayloadVersion (VERS)".to_string())
            })?;
            let image_domain = vers.data.image_domain;

            Ok(Self {
                tlv_words,
                imgd_digest,
                imgd_sha384,
                descriptor_offset,
                image_domain,
            })
        })
    }

    pub fn from_file(path: impl AsRef<Path>) -> ImgDescResult<Self> {
        let bytes = std::fs::read(path.as_ref())?;
        Self::from_bytes(&bytes)
    }

    /// Raw `IMGD` TLV 32-bit words (guaranteed 4-byte aligned).
    pub fn as_words(&self) -> &[u32] {
        &self.tlv_words
    }

    /// Raw `IMGD` TLV bytes (including its 8-byte `TlvHeader`).
    pub fn as_bytes(&self) -> &[u8] {
        self.tlv_words.as_bytes()
    }

    /// Precomputed 32-byte `SHA-256(IMGD)` digest used for `KROT.IDDG` (`Sha2_256`).
    pub fn imgd_digest(&self) -> &[u8; 32] {
        &self.imgd_digest
    }

    /// Precomputed 48-byte `SHA-384(IMGD)` digest used for ECDSA P-384 signing and `KROT.IDDG` (`Sha2_384`).
    pub fn imgd_sha384(&self) -> &[u8; 48] {
        &self.imgd_sha384
    }

    /// Computes the 64-byte FIPS 204 Pure ML-DSA-44 message representative `mu` over the
    /// raw `IMGD` TLV container bytes (`self.as_bytes()`).
    pub fn mldsa44_mu(
        &self,
        mldsa_public_key: &[u8; MLDSA44_PUBLIC_KEY_LEN],
    ) -> ImgDescResult<[u8; MLDSA44_MU_BYTES]> {
        let mut mu = [0u8; MLDSA44_MU_BYTES];
        compute_mldsa44_mu(mldsa_public_key, self.as_bytes(), &mut mu)
            .map_err(|_| crate::bssl::BsslBackendError)?;
        Ok(mu)
    }

    pub fn descriptor_offset(&self) -> u32 {
        self.descriptor_offset
    }

    pub fn image_domain(&self) -> proto::imgdesc::ImageDomain {
        self.image_domain
    }

    /// Default `KeyDomain` matching `VERS.image_domain` (`PROD -> PayloadProd`, `DEV -> PayloadDev`, `TEST -> PayloadTest`).
    pub fn default_key_domain(&self) -> ImgDescResult<crypto_rust_proto::KeyDomain> {
        match self.image_domain {
            proto::imgdesc::ImageDomain::PROD => Ok(crypto_rust_proto::KeyDomain::PayloadProd),
            proto::imgdesc::ImageDomain::DEV => Ok(crypto_rust_proto::KeyDomain::PayloadDev),
            proto::imgdesc::ImageDomain::TEST => Ok(crypto_rust_proto::KeyDomain::PayloadTest),
            _ => Err(ImgDescError::InvalidConfig(
                "Unsupported ImageDomain in IMGD.VERS".to_string(),
            )),
        }
    }
}

/// Structured error returned by [`LocalSoftwareSigner`] when implementing [`DescriptorSigner`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignerError {
    #[error("signing failed: {0}")]
    SigningFailed(String),
    #[error("SIGC TLV encoding failed: {0}")]
    TlvEncodingFailed(String),
    #[error("SIGC output buffer too small (needed {needed} bytes, got {available})")]
    OutputBufferTooSmall { needed: usize, available: usize },
}

enum LocalSoftwareKeys {
    MldsaOnly(ZeroizingBytes<MLDSA44_PRIVATE_SEED_BYTES>),
    Hybrid {
        ec: ZeroizingBytes<P384_SCALAR_BYTES>,
        mldsa: ZeroizingBytes<MLDSA44_PRIVATE_SEED_BYTES>,
    },
}

/// Local software signer implementing [`DescriptorSigner`] for Hybrid P-384 + ML-DSA-44 (`M4P3`)
/// and Pure ML-DSA-44 (`ML44`).
///
/// Key material is held privately in heap-boxed [`ZeroizingBytes`] and zeroized on drop.
pub struct LocalSoftwareSigner {
    key_domain: crypto_rust_proto::KeyDomain,
    keys: LocalSoftwareKeys,
}

impl LocalSoftwareSigner {
    /// Constructs a signer for `M4P3` (both P-384 and ML-DSA-44 keys) or `ML44` (ML-DSA-44 key
    /// only). Rejects standalone EC P-384 signing.
    pub fn from_key_bytes(
        key_domain: crypto_rust_proto::KeyDomain,
        ec_priv_bytes: Option<&[u8]>,
        mldsa_priv_bytes: Option<&[u8]>,
    ) -> ImgDescResult<Self> {
        let keys = match (ec_priv_bytes, mldsa_priv_bytes) {
            (Some(ec), Some(mldsa)) => LocalSoftwareKeys::Hybrid {
                ec: parse_p384_private_key(ec).map_err(|e| {
                    ImgDescError::InvalidConfig(format!("Invalid EC P-384 private key: {e:#}"))
                })?,
                mldsa: parse_mldsa44_private_seed(mldsa).map_err(|e| {
                    ImgDescError::InvalidConfig(format!("Invalid ML-DSA-44 private seed: {e:#}"))
                })?,
            },
            (None, Some(mldsa)) => {
                LocalSoftwareKeys::MldsaOnly(parse_mldsa44_private_seed(mldsa).map_err(|e| {
                    ImgDescError::InvalidConfig(format!("Invalid ML-DSA-44 private seed: {e:#}"))
                })?)
            }
            (Some(_), None) => {
                return Err(ImgDescError::InvalidConfig(
                    "Standalone EC P-384 signing is not supported for imgdesc; provide both --ec-private-key and --mldsa-private-key for m4p3, or only --mldsa-private-key for ml44".to_string(),
                ));
            }
            (None, None) => {
                return Err(ImgDescError::InvalidConfig(
                    "An ML-DSA-44 private key (ml44) or both EC P-384 and ML-DSA-44 private keys (m4p3) must be provided".to_string(),
                ));
            }
        };
        Ok(Self { key_domain, keys })
    }

    /// Like [`Self::from_key_bytes`], enforcing that supplied keys match an explicit `alg`.
    pub fn from_key_bytes_for_alg(
        key_domain: crypto_rust_proto::KeyDomain,
        alg: Option<ImgDescSignAlg>,
        ec_priv_bytes: Option<&[u8]>,
        mldsa_priv_bytes: Option<&[u8]>,
    ) -> ImgDescResult<Self> {
        if let Some(expected) = alg {
            match expected {
                ImgDescSignAlg::M4P3 if ec_priv_bytes.is_none() || mldsa_priv_bytes.is_none() => {
                    return Err(ImgDescError::InvalidConfig(
                        "--alg m4p3 requires both --ec-private-key (P-384) and --mldsa-private-key"
                            .to_string(),
                    ));
                }
                ImgDescSignAlg::ML44 if ec_priv_bytes.is_some() || mldsa_priv_bytes.is_none() => {
                    return Err(ImgDescError::InvalidConfig(
                        "--alg ml44 requires --mldsa-private-key and forbids --ec-private-key"
                            .to_string(),
                    ));
                }
                _ => {}
            }
        }
        Self::from_key_bytes(key_domain, ec_priv_bytes, mldsa_priv_bytes)
    }

    pub fn key_domain(&self) -> crypto_rust_proto::KeyDomain {
        self.key_domain
    }

    pub fn algorithm(&self) -> ImgDescSignAlg {
        match self.keys {
            LocalSoftwareKeys::MldsaOnly(_) => ImgDescSignAlg::ML44,
            LocalSoftwareKeys::Hybrid { .. } => ImgDescSignAlg::M4P3,
        }
    }

    /// Signs the raw `IMGD` TLV bytes (`imgd_bytes`) and returns the `SignatureContainer` proto.
    pub fn sign_to_proto(
        &self,
        imgd_bytes: &[u8],
    ) -> core::result::Result<crypto_rust_proto::SignatureContainer, SignerError> {
        match &self.keys {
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
                let imgd_sha384 =
                    sha384(imgd_bytes).map_err(|e| SignerError::SigningFailed(format!("{e:#}")))?;
                let ((r, s), (x, y)) = p384_sign(ec_priv, &imgd_sha384)
                    .map_err(|e| SignerError::SigningFailed(format!("{e:#}")))?;
                let (mldsa_pk, mldsa_sig) = mldsa44_sign_imgd(mldsa_seed, imgd_bytes)
                    .map_err(|e| SignerError::SigningFailed(format!("{e:#}")))?;
                Ok(protobuf::proto!(crypto_rust_proto::SignatureContainer {
                    public_key: crypto_rust_proto::PublicKey {
                        key_domain: self.key_domain,
                        hybrid_p384_mldsa: crypto_rust_proto::HybridP384MlDsa44PublicMaterial {
                            x: x.to_vec(),
                            y: y.to_vec(),
                            mldsa: mldsa_pk.to_vec(),
                        }
                    },
                    signature: crypto_rust_proto::Signature {
                        hybrid_p384_mldsa: crypto_rust_proto::HybridP384MlDsa44Signature {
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

/// A validated signed `ImageDescriptorContainer` (`IMGC`) wire image (stored 4-byte aligned).
#[derive(Debug, Clone)]
pub struct SignedImgDesc {
    tlv_words: Vec<u32>,
    unsigned_size: usize,
    imgd_digest: [u8; 32],
    imgd_sha384: [u8; 48],
    descriptor_offset: u32,
}

impl SignedImgDesc {
    pub fn as_words(&self) -> &[u32] {
        &self.tlv_words
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.tlv_words.as_bytes()
    }

    pub fn to_bytes(self) -> Vec<u8> {
        self.tlv_words.as_bytes().to_vec()
    }

    pub fn unsigned_size(&self) -> usize {
        self.unsigned_size
    }

    pub fn signed_size(&self) -> usize {
        self.tlv_words.as_bytes().len()
    }

    pub fn imgd_digest(&self) -> &[u8; 32] {
        &self.imgd_digest
    }

    pub fn imgd_sha384(&self) -> &[u8; 48] {
        &self.imgd_sha384
    }

    pub fn descriptor_offset(&self) -> u32 {
        self.descriptor_offset
    }
}

/// Builds a `SignatureContainer` (`SIGC`) proto from detached public key(s) and signature(s):
/// - Both `(ec_pub, ec_sig)` (P-384) and `(mldsa_pub, mldsa_sig)` -> `M4P3` (`HybridP384MlDsa44`)
/// - Only `(mldsa_pub, mldsa_sig)` -> `ML44` (`MlDsa44`)
///
/// Standalone EC P-384 attachment is rejected.
pub fn build_detached_sigc_proto(
    key_domain: crypto_rust_proto::KeyDomain,
    ec_pub_bytes: Option<&[u8]>,
    ec_sig_bytes: Option<&[u8]>,
    mldsa_pub_bytes: Option<&[u8]>,
    mldsa_sig_bytes: Option<&[u8]>,
) -> ImgDescResult<crypto_rust_proto::SignatureContainer> {
    if ec_pub_bytes.is_some() != ec_sig_bytes.is_some() {
        return Err(ImgDescError::InvalidConfig(
            "EC P-384 public key and EC P-384 signature must be provided together".to_string(),
        ));
    }
    if mldsa_pub_bytes.is_some() != mldsa_sig_bytes.is_some() {
        return Err(ImgDescError::InvalidConfig(
            "ML-DSA-44 public key and ML-DSA-44 signature must be provided together".to_string(),
        ));
    }
    if ec_pub_bytes.is_none() && mldsa_pub_bytes.is_none() {
        return Err(ImgDescError::InvalidConfig(
            "An ML-DSA-44 key+signature pair (ml44) or both EC P-384 and ML-DSA-44 pairs (m4p3) must be provided".to_string(),
        ));
    }

    match (ec_pub_bytes, ec_sig_bytes, mldsa_pub_bytes, mldsa_sig_bytes) {
        (None, None, Some(mldsa_pk), Some(mldsa_sig)) => {
            let pk = parse_mldsa44_public_key(mldsa_pk).map_err(|e| {
                ImgDescError::InvalidConfig(format!("Invalid ML-DSA-44 public key: {e:#}"))
            })?;
            let sig = parse_mldsa44_signature(mldsa_sig).map_err(|e| {
                ImgDescError::InvalidConfig(format!("Invalid ML-DSA-44 signature: {e:#}"))
            })?;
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
            let (x_be, y_be) = parse_validated_p384_public_key(ec_pk).map_err(|e| {
                ImgDescError::InvalidConfig(format!("Invalid EC P-384 public key: {e:#}"))
            })?;
            let (r_be, s_be) = parse_validated_p384_signature(ec_sig).map_err(|e| {
                ImgDescError::InvalidConfig(format!("Invalid EC P-384 signature: {e:#}"))
            })?;
            let (x, y) = (le_bytes(&x_be), le_bytes(&y_be));
            let (r, s) = (le_bytes(&r_be), le_bytes(&s_be));
            let pk = parse_mldsa44_public_key(mldsa_pk).map_err(|e| {
                ImgDescError::InvalidConfig(format!("Invalid ML-DSA-44 public key: {e:#}"))
            })?;
            let sig = parse_mldsa44_signature(mldsa_sig).map_err(|e| {
                ImgDescError::InvalidConfig(format!("Invalid ML-DSA-44 signature: {e:#}"))
            })?;
            Ok(protobuf::proto!(crypto_rust_proto::SignatureContainer {
                public_key: crypto_rust_proto::PublicKey {
                    key_domain: key_domain,
                    hybrid_p384_mldsa: crypto_rust_proto::HybridP384MlDsa44PublicMaterial {
                        x: x.to_vec(),
                        y: y.to_vec(),
                        mldsa: pk.to_vec(),
                    }
                },
                signature: crypto_rust_proto::Signature {
                    hybrid_p384_mldsa: crypto_rust_proto::HybridP384MlDsa44Signature {
                        r: r.to_vec(),
                        s: s.to_vec(),
                        mldsa: sig.to_vec(),
                    }
                }
            }))
        }
        (Some(_), Some(_), None, None) => Err(ImgDescError::InvalidConfig(
            "Standalone EC P-384 attachment is not supported for imgdesc; provide both EC P-384 and ML-DSA-44 keys/signatures for m4p3, or only ML-DSA-44 for ml44".to_string(),
        )),
        _ => Err(ImgDescError::InvalidConfig(
            "Invalid combination of detached key and signature arguments".to_string(),
        )),
    }
}

/// Like [`build_detached_sigc_proto`], enforcing that supplied files match an explicit `alg`.
pub fn build_detached_sigc_proto_for_alg(
    key_domain: crypto_rust_proto::KeyDomain,
    alg: Option<ImgDescSignAlg>,
    ec_pub_bytes: Option<&[u8]>,
    ec_sig_bytes: Option<&[u8]>,
    mldsa_pub_bytes: Option<&[u8]>,
    mldsa_sig_bytes: Option<&[u8]>,
) -> ImgDescResult<crypto_rust_proto::SignatureContainer> {
    if let Some(expected) = alg {
        match expected {
            ImgDescSignAlg::M4P3
                if ec_pub_bytes.is_none()
                    || ec_sig_bytes.is_none()
                    || mldsa_pub_bytes.is_none()
                    || mldsa_sig_bytes.is_none() =>
            {
                return Err(ImgDescError::InvalidConfig(
                    "--alg m4p3 requires --ec-public-key, --ec-signature, --mldsa-public-key, and --mldsa-signature".to_string(),
                ));
            }
            ImgDescSignAlg::ML44
                if ec_pub_bytes.is_some()
                    || ec_sig_bytes.is_some()
                    || mldsa_pub_bytes.is_none()
                    || mldsa_sig_bytes.is_none() =>
            {
                return Err(ImgDescError::InvalidConfig(
                    "--alg ml44 requires --mldsa-public-key and --mldsa-signature and forbids EC key/signature options".to_string(),
                ));
            }
            _ => {}
        }
    }
    build_detached_sigc_proto(
        key_domain,
        ec_pub_bytes,
        ec_sig_bytes,
        mldsa_pub_bytes,
        mldsa_sig_bytes,
    )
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
    allow_sub_image_descriptor: bool,
}

impl SignedImgDescBuilder {
    pub fn new(unsigned: UnsignedImgDesc) -> Self {
        Self {
            unsigned,
            existing_children_words: Vec::new(),
            existing_sigc_count: 0,
            new_signatures: Vec::new(),
            skip_signature_verification: false,
            allow_sub_image_descriptor: false,
        }
    }

    /// Loads either an unsigned `IMGD` or an existing signed `IMGC` (preserving its
    /// existing `SIGC`s and any forward-compatible unknown `IMGC` child TLVs verbatim)
    /// using [`ValidationOptions::permissive`].
    ///
    /// Note: [`build`](Self::build) validates the final `IMGC` with strict
    /// [`ValidationOptions::default`] (rejecting `"SubImgDescriptor"` unless
    /// [`allow_sub_image_descriptor`](Self::allow_sub_image_descriptor) or
    /// [`build_with_options`](Self::build_with_options) is used).
    pub fn from_bytes(bytes: &[u8]) -> ImgDescResult<Self> {
        Self::from_bytes_with_options(bytes, &ValidationOptions::permissive())
    }

    /// Loads either an unsigned `IMGD` or an existing signed `IMGC` validated against
    /// `options`, preserving existing `SIGC`s and unknown `IMGC` child TLVs verbatim.
    pub fn from_bytes_with_options(
        bytes: &[u8],
        options: &ValidationOptions,
    ) -> ImgDescResult<Self> {
        with_aligned_tlv_bytes(bytes, |aligned| {
            let unsigned = UnsignedImgDesc::from_bytes_with_options(aligned, options)?;
            let mut existing_children_words = Vec::new();
            let mut existing_sigc_count = 0usize;
            if let Ok(data) = TlvData::overlay_bytes(aligned)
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
                allow_sub_image_descriptor: false,
            })
        })
    }

    pub fn from_file(path: impl AsRef<Path>) -> ImgDescResult<Self> {
        let bytes = std::fs::read(path.as_ref())?;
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

    /// Opt into accepting subordinate `"SubImgDescriptor"` identifiers in [`build`](Self::build).
    pub fn allow_sub_image_descriptor(mut self, allow: bool) -> Self {
        self.allow_sub_image_descriptor = allow;
        self
    }

    pub fn add_signature_container(mut self, sigc: crypto_rust_proto::SignatureContainer) -> Self {
        self.new_signatures.push(sigc);
        self
    }

    pub fn add_raw_sigc_bytes(mut self, sigc_bytes: &[u8]) -> ImgDescResult<Self> {
        let words = with_aligned_tlv_bytes(sigc_bytes, |aligned| {
            let sigc = parse_and_validate_sigc(aligned).map_err(ImgDescError::Validation)?;
            Ok(sigc.container.as_words().to_vec())
        })?;
        self.existing_children_words.push(words);
        self.existing_sigc_count += 1;
        Ok(self)
    }

    /// Signs the frozen `UnsignedImgDesc` using `signer` (`DescriptorSigner::sign_descriptor`)
    /// and attaches the resulting `SIGC` container.
    pub fn add_signature_with_signer<S>(self, signer: &S) -> ImgDescResult<Self>
    where
        S: DescriptorSigner + ?Sized,
        S::Error: core::fmt::Debug,
    {
        let mut sigc_buf = vec![0u8; MAX_IMGC_SIZE_BYTES];
        let len = signer
            .sign_descriptor(self.unsigned.as_bytes(), &mut sigc_buf)
            .map_err(|e| SignerError::SigningFailed(format!("{e:?}")))?;
        let sigc_bytes = sigc_buf.get(..len).ok_or_else(|| {
            SignerError::SigningFailed(
                "DescriptorSigner returned byte length exceeding output buffer".to_string(),
            )
        })?;
        self.add_raw_sigc_bytes(sigc_bytes)
    }

    /// Builds and validates the `IMGC` using strict [`ValidationOptions::default`]
    /// (64 KiB descriptor/write-protect alignment, 4 KiB region alignment, ASCII names,
    /// and primary-only `"ImageDescriptor\0"` unless
    /// [`allow_sub_image_descriptor`](Self::allow_sub_image_descriptor) was enabled).
    ///
    /// Use [`build_with_options`](Self::build_with_options) for custom alignments or
    /// non-ASCII names.
    pub fn build(self) -> ImgDescResult<SignedImgDesc> {
        let mut opts = ValidationOptions::default()
            .with_offsets(Some(self.unsigned.descriptor_offset()), None);
        opts.allow_sub_image_descriptor = self.allow_sub_image_descriptor;
        self.build_with_options(&opts)
    }

    pub fn build_with_options(self, options: &ValidationOptions) -> ImgDescResult<SignedImgDesc> {
        let mut child_words = self.existing_children_words;
        let total_sigc_count = self.existing_sigc_count + self.new_signatures.len();
        for sigc_proto in &self.new_signatures {
            let encoded = openprot_tlv_proto_conv::message_to_tlv(
                imgdesc_descriptor::descriptor_set(),
                sigc_proto,
            )
            .map_err(|e| {
                ImgDescError::Protobuf(format!(
                    "Failed to convert SignatureContainer to TLV wire format: {e}"
                ))
            })?;
            child_words.push(encoded);
        }

        if total_sigc_count == 0 {
            return Err(ImgDescError::InvalidConfig(
                "At least one SignatureContainer (SIGC) must be present to build an IMGC"
                    .to_string(),
            ));
        }

        let unsigned_bytes = self.unsigned.as_bytes();
        let unsigned_size = unsigned_bytes.len();
        let unsigned_data = TlvData::overlay(self.unsigned.as_words());
        let imgd_item = unsigned_data
            .iter::<proto::imgdesc::ImageDescriptor>()
            .next()
            .ok_or_else(|| {
                ImgDescError::Tlv("Unsigned IMGD is missing its 'IMGD' root container".to_string())
            })?;

        let mut children_total_bytes: usize = 0;
        for w in &child_words {
            let entry_bytes = w
                .len()
                .checked_mul(size_of::<u32>())
                .ok_or_else(|| ImgDescError::Tlv("IMGC child byte length overflow".to_string()))?;
            children_total_bytes =
                children_total_bytes
                    .checked_add(entry_bytes)
                    .ok_or_else(|| {
                        ImgDescError::Tlv("Total IMGC children byte length overflow".to_string())
                    })?;
        }
        let total_size = size_of::<TlvHeader>()
            .checked_add(unsigned_size)
            .and_then(|s| s.checked_add(children_total_bytes))
            .ok_or_else(|| ImgDescError::Tlv("Total IMGC byte length overflow".to_string()))?;
        if total_size > MAX_IMGC_SIZE_BYTES {
            return Err(ImgDescError::Tlv(format!(
                "Signed IMGC size ({total_size} bytes) exceeds maximum limit ({MAX_IMGC_SIZE_BYTES} bytes)"
            )));
        }

        let mut buf = vec![0u32; total_size.div_ceil(4)];
        let (_, mut imgc) = TlvBuilder::new::<proto::imgdesc::ImageDescriptorContainer>(&mut buf)
            .map_err(|_| {
            ImgDescError::Tlv("Failed to initialize IMGC TlvBuilder".to_string())
        })?;

        imgc.add_copy(&imgd_item)
            .map_err(|_| ImgDescError::Tlv("Failed to copy IMGD into IMGC".to_string()))?;

        for words in &child_words {
            let child_data = TlvData::overlay(words);
            let child_item = child_data.iter::<TlvAny>().next().ok_or_else(|| {
                ImgDescError::Tlv("Encoded IMGC child is missing TLV header".to_string())
            })?;
            imgc.add_copy(&child_item)
                .map_err(|_| ImgDescError::Tlv("Failed to copy child TLV into IMGC".to_string()))?;
        }

        let tlv_words = imgc
            .finish()
            .into_words(&buf)
            .map_err(|_| ImgDescError::Tlv("Failed to finalize IMGC TlvBuilder".to_string()))?
            .to_vec();
        let tlv_bytes = tlv_words.as_bytes();

        // Verify that the embedded IMGD inside IMGC is 100% byte-identical to `self.unsigned`.
        let embedded =
            tlv_bytes.get(size_of::<TlvHeader>()..size_of::<TlvHeader>() + unsigned_size);
        if embedded != Some(unsigned_bytes) {
            return Err(ImgDescError::Tlv(
                "Embedded IMGD inside IMGC is not byte-identical to the unsigned IMGD".to_string(),
            ));
        }

        stream_validate_standalone_imgc(tlv_bytes, options).map_err(ImgDescError::Validation)?;

        if !self.skip_signature_verification {
            let imgc_data = TlvData::overlay(&tlv_words);
            let built_imgc = imgc_data
                .iter::<proto::imgdesc::ImageDescriptorContainer>()
                .next()
                .ok_or_else(|| {
                    ImgDescError::Tlv("Built IMGC is missing root header".to_string())
                })?;
            let built_imgd = built_imgc
                .descriptor()
                .ok_or_else(|| ImgDescError::Tlv("Built IMGC is missing inner IMGD".to_string()))?;
            for sigc in built_imgc.signature() {
                verify_imgd_sigc_with_domain(
                    &HostCrypto,
                    &built_imgd,
                    &sigc,
                    options.expected_key_domain,
                )
                .map_err(ImgDescError::SignatureVerificationFailed)?;
            }
        }

        Ok(SignedImgDesc {
            tlv_words,
            unsigned_size,
            imgd_digest: *self.unsigned.imgd_digest(),
            imgd_sha384: *self.unsigned.imgd_sha384(),
            descriptor_offset: self.unsigned.descriptor_offset(),
        })
    }
}

/// Validates and encodes a fixed 8-byte identifier (`image_vendor`, `image_family`, `Region.name`).
fn encode_fixed_name_8(field: &str, s: &str, allow_non_ascii: bool) -> ImgDescResult<[u8; 8]> {
    if !allow_non_ascii {
        if s.is_empty() || s.len() > 8 || !s.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(ImgDescError::InvalidConfig(format!(
                "{field} must be 1..=8 graphic ASCII characters (unless allow_non_ascii_names is enabled): '{s}'"
            )));
        }
        let mut out = [0u8; 8];
        out[..s.len()].copy_from_slice(s.as_bytes());
        return Ok(out);
    }

    if let Some(hex_str) = s.strip_prefix("hex:") {
        let raw = from_hex(hex_str)
            .map_err(|e| ImgDescError::InvalidConfig(format!("Invalid hex in {field}: {e}")))?;
        let arr: [u8; 8] = raw.try_into().map_err(|_| {
            ImgDescError::InvalidConfig(format!("{field} 'hex:...' value must decode to 8 bytes"))
        })?;
        return Ok(arr);
    }

    if s.is_empty() || s.len() > 8 {
        return Err(ImgDescError::InvalidConfig(format!(
            "{field} must be 1..=8 bytes (got {} bytes; use 'hex:0000000000000000' for all-zero)",
            s.len()
        )));
    }
    let mut out = [0u8; 8];
    out[..s.len()].copy_from_slice(s.as_bytes());
    Ok(out)
}

/// Validates and NUL-pads the 16-byte `IMGD.identifier` (`"ImageDescriptor\0"` or `"SubImgDescriptor"`).
fn identifier_16(s: &str) -> ImgDescResult<String> {
    if !s.is_ascii() {
        return Err(ImgDescError::InvalidConfig(format!(
            "identifier must be ASCII (got '{s}')"
        )));
    }
    if s.len() > 16 {
        return Err(ImgDescError::InvalidConfig(format!(
            "identifier exceeds 16 bytes (got {} bytes)",
            s.len()
        )));
    }
    let mut padded = String::from(s);
    padded.push_str(&"\0".repeat(16 - s.len()));
    if padded.as_bytes() != IMG_DESCRIPTOR_MAGIC && padded.as_bytes() != SUB_IMG_DESCRIPTOR_MAGIC {
        return Err(ImgDescError::InvalidConfig(format!(
            "identifier must be 'ImageDescriptor' or 'SubImgDescriptor' (got '{s}')"
        )));
    }
    Ok(padded)
}

fn hash_measurement_group(
    group_regions: &[&RegionConfig],
    alg: HashAlgorithm,
    base_dir: Option<&Path>,
    composed_image: Option<&[u8]>,
) -> ImgDescResult<Vec<u8>> {
    let mut group_buffers = Vec::with_capacity(group_regions.len());
    for reg in group_regions {
        group_buffers.push(read_region_bytes(reg, base_dir, composed_image)?);
    }
    let slice_refs: Vec<&[u8]> = group_buffers.iter().map(Vec::as_slice).collect();
    hash_slices(alg, &slice_refs).map_err(|_| crate::bssl::BsslBackendError.into())
}

/// Builds `imgdesc_rust_proto::Measurement` entries from `config`, auto-generating `SHA2_256`
/// entries for measured region groups when `config.measurements` is empty and cross-verifying
/// pre-populated digests when image or region files are available.
pub fn build_measurement_protos(
    config: &ImgDescConfig,
    base_dir: Option<&Path>,
    composed_image: Option<&[u8]>,
) -> ImgDescResult<Vec<imgdesc_rust_proto::Measurement>> {
    let mut measured_groups_in_order = Vec::new();
    let mut seen_groups = BTreeSet::new();
    for reg in &config.regions {
        if reg.flags.measure && seen_groups.insert(reg.measurement_group) {
            measured_groups_in_order.push(reg.measurement_group);
        }
    }

    let meas_configs: Vec<MeasurementConfig> = if config.measurements.is_empty() {
        measured_groups_in_order
            .iter()
            .map(|&g| MeasurementConfig {
                measurement_group: g,
                algorithm: "SHA2_256".to_string(),
                digest: None,
            })
            .collect()
    } else {
        config.measurements.clone()
    };

    let mut meas_protos = Vec::with_capacity(meas_configs.len());
    for m_cfg in &meas_configs {
        let alg = parse_hash_algorithm(&m_cfg.algorithm)?;
        let group_regions: Vec<&RegionConfig> = config
            .regions
            .iter()
            .filter(|r| r.flags.measure && r.measurement_group == m_cfg.measurement_group)
            .collect();

        let digest_bytes = if let Some(hex_str) = &m_cfg.digest {
            let raw = from_hex(hex_str).map_err(|e| {
                ImgDescError::InvalidConfig(format!(
                    "Invalid digest hex for measurement_group {}: {e}",
                    m_cfg.measurement_group
                ))
            })?;
            let expected_len = digest_byte_len(alg);
            if raw.len() != expected_len {
                return Err(ImgDescError::InvalidConfig(format!(
                    "Measurement group {} ({}) digest must be {expected_len} bytes (got {})",
                    m_cfg.measurement_group,
                    m_cfg.algorithm,
                    raw.len()
                )));
            }
            let can_verify_bytes = !group_regions.is_empty()
                && (composed_image.is_some() || group_regions.iter().all(|r| r.file.is_some()));
            if can_verify_bytes {
                let computed =
                    hash_measurement_group(&group_regions, alg, base_dir, composed_image)?;
                if computed != raw {
                    return Err(ImgDescError::InvalidConfig(format!(
                        "Pre-populated digest for measurement_group {} ({}) does not match image/region bytes (configured {}, computed {})",
                        m_cfg.measurement_group,
                        m_cfg.algorithm,
                        to_hex(&raw),
                        to_hex(&computed)
                    )));
                }
            }
            raw
        } else {
            if group_regions.is_empty() {
                return Err(ImgDescError::InvalidConfig(format!(
                    "Measurement group {} has no corresponding measured regions",
                    m_cfg.measurement_group
                )));
            }
            hash_measurement_group(&group_regions, alg, base_dir, composed_image)?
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
    Ok(meas_protos)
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
    pub fn sign_with<S>(&self, signer: &S) -> ImgDescResult<SignedImgDesc>
    where
        S: DescriptorSigner + ?Sized,
        S::Error: core::fmt::Debug,
    {
        let opts = self
            .config
            .validation_options_for_image(self.composed_image.as_deref())?;
        self.sign_with_options(signer, &opts)
    }

    /// Signs this prepared descriptor using `signer` and validates the built `IMGC` against `options`.
    pub fn sign_with_options<S>(
        &self,
        signer: &S,
        options: &ValidationOptions,
    ) -> ImgDescResult<SignedImgDesc>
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

struct PreparedLayout {
    ident_padded: String,
    vendor_bytes: [u8; 8],
    family_bytes: [u8; 8],
    domain_proto: imgdesc_rust_proto::ImageDomain,
    region_name_bytes: Vec<[u8; 8]>,
}

/// Builder that compiles an [`ImgDescConfig`] (`.json`) into an [`UnsignedImgDesc`]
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

    pub fn from_json_str(json_str: &str, base_dir: Option<PathBuf>) -> ImgDescResult<Self> {
        let config: ImgDescConfig = serde_json::from_str(json_str).map_err(|e| {
            ImgDescError::InvalidConfig(format!("Failed to parse ImageDescriptor JSON config: {e}"))
        })?;
        Ok(Self::from_config(config, base_dir))
    }

    /// Loads an `ImgDescBuilder` from a JSON configuration file.
    pub fn from_file(path: impl AsRef<Path>) -> ImgDescResult<Self> {
        let p = path.as_ref();
        let base_dir = p.parent().map(Path::to_path_buf);
        let content = std::fs::read_to_string(p)?;
        Self::from_json_str(&content, base_dir)
    }

    /// Pre-validates alignments, version fields, watchdog settings, and region layout before
    /// allocating a potentially large flash image buffer in `compose_flash_image`.
    fn prevalidate_layout(&self) -> ImgDescResult<PreparedLayout> {
        let precheck_opts = self.config.validation_options();
        if !precheck_opts.has_valid_alignments() {
            return Err(ImgDescError::InvalidConfig(
                "Configured descriptor, region, and write_protect alignments must be powers of two >= 4 bytes"
                    .to_string(),
            ));
        }

        let ident_padded = identifier_16(&self.config.identifier)?;
        let is_sub = ident_padded.as_bytes() == SUB_IMG_DESCRIPTOR_MAGIC;
        let desc_align = if is_sub {
            4u32
        } else {
            precheck_opts.descriptor_alignment
        };
        if !self.config.descriptor_offset.0.is_multiple_of(desc_align) {
            return Err(ImgDescError::InvalidConfig(format!(
                "descriptor_offset (0x{:08x}) is not aligned to 0x{desc_align:x} bytes",
                self.config.descriptor_offset.0
            )));
        }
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
        if let Some(iver_str) = &self.config.version.image_version
            && (iver_str.is_empty() || !iver_str.bytes().all(|b| (0x20..=0x7e).contains(&b)))
        {
            return Err(ImgDescError::InvalidConfig(
                "image_version must be non-empty printable ASCII".to_string(),
            ));
        }
        if let Some(tw) = &self.config.target_watchdog {
            tw.validate()?;
        }

        let mut region_name_bytes = Vec::with_capacity(self.config.regions.len());
        let mut region_spans: Vec<(u32, u32)> = Vec::with_capacity(self.config.regions.len());
        let mut found_desc_region = false;
        let reg_align = precheck_opts.region_alignment;
        let wp_align = precheck_opts.write_protect_alignment;
        for (idx, reg) in self.config.regions.iter().enumerate() {
            region_name_bytes.push(encode_fixed_name_8(
                "Region Name",
                &reg.name,
                allow_non_ascii,
            )?);
            if reg.size.0 == 0 {
                return Err(ImgDescError::InvalidConfig(format!(
                    "Region #{idx} ('{}') has zero size",
                    reg.name
                )));
            }
            let end = reg.offset.0.checked_add(reg.size.0).ok_or_else(|| {
                ImgDescError::InvalidConfig(format!(
                    "Region #{idx} ('{}') offset (0x{:08x}) + size (0x{:08x}) overflows u32",
                    reg.name, reg.offset.0, reg.size.0
                ))
            })?;
            if !reg.offset.0.is_multiple_of(reg_align) || !reg.size.0.is_multiple_of(reg_align) {
                return Err(ImgDescError::InvalidConfig(format!(
                    "Region #{idx} ('{}') offset/size must be aligned to 0x{reg_align:x} bytes",
                    reg.name
                )));
            }
            if reg.flags.write_protect
                && (!reg.offset.0.is_multiple_of(wp_align) || !reg.size.0.is_multiple_of(wp_align))
            {
                return Err(ImgDescError::InvalidConfig(format!(
                    "Write-protected region #{idx} ('{}') offset/size must be aligned to 0x{wp_align:x} bytes",
                    reg.name
                )));
            }
            if reg.flags.persistent && reg.flags.measure {
                return Err(ImgDescError::InvalidConfig(format!(
                    "Region #{idx} ('{}') cannot set both persistent and measure",
                    reg.name
                )));
            }
            if reg.flags.measure_deferred && !reg.flags.measure {
                return Err(ImgDescError::InvalidConfig(format!(
                    "Region #{idx} ('{}') sets measure_deferred without measure",
                    reg.name
                )));
            }
            if !reg.flags.measure && reg.measurement_group != 0 {
                return Err(ImgDescError::InvalidConfig(format!(
                    "Unmeasured region #{idx} ('{}') must have measurement_group == 0",
                    reg.name
                )));
            }
            for (prev_idx, &(prev_start, prev_end)) in region_spans.iter().enumerate() {
                if reg.offset.0 < prev_end && prev_start < end {
                    return Err(ImgDescError::InvalidConfig(format!(
                        "Region #{idx} ('{}') overlaps region #{prev_idx}",
                        reg.name
                    )));
                }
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
        if !found_desc_region {
            return Err(ImgDescError::InvalidConfig(format!(
                "descriptor_offset (0x{:08x}) does not fall inside any unmeasured non-persistent region",
                self.config.descriptor_offset.0
            )));
        }

        Ok(PreparedLayout {
            ident_padded,
            vendor_bytes,
            family_bytes,
            domain_proto,
            region_name_bytes,
        })
    }

    fn build_imgd_proto(
        &self,
        layout: &PreparedLayout,
        composed_image: Option<&[u8]>,
    ) -> ImgDescResult<imgdesc_rust_proto::ImageDescriptor> {
        let ts_lo = (self.config.version.image_timestamp & 0xFFFF_FFFF) as u32;
        let ts_hi = (self.config.version.image_timestamp >> 32) as u32;

        // `imgdesc.proto` declares fixed 8-byte names as proto3 `string` fields for
        // readability; we populate a valid UTF-8 8-byte placeholder and patch the raw
        // 8-byte fields in-place so non-ASCII (`allow_non_ascii_names`) values work.
        let mut vers_proto = protobuf::proto!(imgdesc_rust_proto::PayloadVersion {
            security_version: self.config.version.security_version,
            image_vendor: identity_rust_proto::ImageVendor { name: "________" },
            image_family: identity_rust_proto::ImageFamily { name: "________" },
            image_domain: layout.domain_proto,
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

        let region_protos: Vec<_> = self
            .config
            .regions
            .iter()
            .map(|reg| {
                protobuf::proto!(imgdesc_rust_proto::Region {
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
                })
            })
            .collect();

        let meas_protos =
            build_measurement_protos(&self.config, self.base_dir.as_deref(), composed_image)?;
        let mut pkey_protos = Vec::with_capacity(self.config.public_keys.len());
        for pk_cfg in &self.config.public_keys {
            pkey_protos.push(build_public_key_proto(pk_cfg)?);
        }

        let mut imgd_proto = protobuf::proto!(imgdesc_rust_proto::ImageDescriptor {
            identifier: layout.ident_padded.as_str(),
            descriptor_offset: self.config.descriptor_offset.0,
            version: vers_proto,
            region: region_protos.into_iter(),
            measurement: meas_protos.into_iter(),
            public_key: pkey_protos.into_iter(),
        });
        if let Some(tw) = self.config.target_watchdog {
            imgd_proto.set_target_watchdog(protobuf::proto!(imgdesc_rust_proto::TargetWatchdog {
                initial_delay_seconds: tw.initial_delay_seconds,
                watchdog_timeout_seconds: tw.watchdog_timeout_seconds,
                hold_in_reset_microseconds: tw.hold_in_reset_microseconds,
                disarm_after_seconds: tw.disarm_after_seconds,
            }));
        }
        Ok(imgd_proto)
    }

    fn patch_encoded_fixed_names(
        tlv_words: &mut [u32],
        layout: &PreparedLayout,
    ) -> ImgDescResult<()> {
        let mut cur_word =
            word_size_of::<TlvHeader>() + word_size_of::<proto::imgdesc::ImageDescriptor>();
        let mut reg_idx = 0usize;
        while cur_word < tlv_words.len() {
            let hdr_end = cur_word.checked_add(2).ok_or_else(|| {
                ImgDescError::Tlv("Child header offset overflow in encoded IMGD".to_string())
            })?;
            let hdr_words = tlv_words.get(cur_word..hdr_end).ok_or_else(|| {
                ImgDescError::Tlv("Truncated child header in encoded IMGD".to_string())
            })?;
            let hdr = TlvHeader::read_from_bytes(hdr_words.as_bytes()).map_err(|_| {
                ImgDescError::Tlv("Invalid child TlvHeader in encoded IMGD".to_string())
            })?;
            let payload_start = hdr_end;
            let payload_end = payload_start
                .checked_add(usize::from(hdr.word_len))
                .ok_or_else(|| {
                    ImgDescError::Tlv("Child payload offset overflow in encoded IMGD".to_string())
                })?;
            let payload_words = tlv_words
                .get_mut(payload_start..payload_end)
                .ok_or_else(|| {
                    ImgDescError::Tlv("Truncated child payload in encoded IMGD".to_string())
                })?;
            if hdr.tag == proto::imgdesc::PayloadVersion::TAG {
                let (vers_mut, _) =
                    proto::imgdesc::PayloadVersion::mut_from_prefix(payload_words.as_mut_bytes())
                        .map_err(|_| ImgDescError::Tlv("Undersized VERS payload".to_string()))?;
                vers_mut.image_vendor.name = layout.vendor_bytes;
                vers_mut.image_family.name = layout.family_bytes;
            } else if hdr.tag == proto::imgdesc::Region::TAG {
                let (reg_mut, _) =
                    proto::imgdesc::Region::mut_from_prefix(payload_words.as_mut_bytes())
                        .map_err(|_| ImgDescError::Tlv("Undersized REGN payload".to_string()))?;
                let name_bytes = layout.region_name_bytes.get(reg_idx).ok_or_else(|| {
                    ImgDescError::Tlv("More REGN items encoded than configured".to_string())
                })?;
                reg_mut.name = *name_bytes;
                reg_idx += 1;
            }
            cur_word = payload_end;
        }
        if reg_idx != layout.region_name_bytes.len() {
            return Err(ImgDescError::Tlv(format!(
                "Encoded REGN count ({reg_idx}) did not match configured region count ({})",
                layout.region_name_bytes.len()
            )));
        }
        Ok(())
    }

    /// Builds the unsigned `IMGD` (and optional composed flash image) from `self.config`.
    pub fn prepare(
        self,
        base_image: Option<&[u8]>,
        want_composed_image: bool,
    ) -> ImgDescResult<PreparedImgDesc> {
        let layout = self.prevalidate_layout()?;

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

        let imgd_proto = self.build_imgd_proto(&layout, composed_image.as_deref())?;
        let mut tlv_words = openprot_tlv_proto_conv::message_to_tlv(
            imgdesc_descriptor::descriptor_set(),
            &imgd_proto,
        )
        .map_err(|e| {
            ImgDescError::Protobuf(format!(
                "Failed to convert ImageDescriptor protobuf to TLV wire format: {e}"
            ))
        })?;
        Self::patch_encoded_fixed_names(&mut tlv_words, &layout)?;

        let opts = self
            .config
            .validation_options_for_image(composed_image.as_deref())?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::p384_public_from_private;
    use alloc::string::ToString;

    fn valid_p384_wire_le_hex() -> (String, String) {
        let mut priv_one = [0u8; P384_SCALAR_BYTES];
        priv_one[P384_SCALAR_BYTES - 1] = 1;
        let (x_le, y_le) = p384_public_from_private(&priv_one).unwrap();
        (to_hex(&x_le), to_hex(&y_le))
    }

    #[test]
    fn test_imgdesc_sign_alg_sigc_proto_policy_and_p384_curve_validation() {
        assert_eq!(
            ImgDescSignAlg::parse_str("m4p3").unwrap(),
            ImgDescSignAlg::M4P3
        );
        assert_eq!(
            ImgDescSignAlg::parse_str("hybrid_p384_mldsa44").unwrap(),
            ImgDescSignAlg::M4P3
        );
        assert_eq!(
            ImgDescSignAlg::parse_str("ML44").unwrap(),
            ImgDescSignAlg::ML44
        );
        assert_eq!(ImgDescSignAlg::M4P3.as_str(), "m4p3");
        assert_eq!(ImgDescSignAlg::ML44.as_str(), "ml44");

        for rejected in ["p256", "p384", "m4p2", "spx+", "h+s3", ""] {
            assert!(
                ImgDescSignAlg::parse_str(rejected).is_err(),
                "expected rejection for '{rejected}'"
            );
        }

        let (gx_le_hex, gy_le_hex) = valid_p384_wire_le_hex();

        let m4p3_cfg = SignatureContainerConfig {
            public_key: PublicKeyConfig {
                key_domain: "prod".to_string(),
                algorithm: "M4P3".to_string(),
                x_le: Some(gx_le_hex.clone()),
                y_le: Some(gy_le_hex.clone()),
                mldsa: Some("33".repeat(MLDSA44_PUBLIC_KEY_LEN)),
                ..Default::default()
            },
            signature: SignatureDataConfig {
                algorithm: "M4P3".to_string(),
                r_le: Some("44".repeat(48)),
                s_le: Some("55".repeat(48)),
                mldsa: Some("66".repeat(MLDSA44_SIGNATURE_LEN)),
                ..Default::default()
            },
        };
        assert!(build_sigc_proto(&m4p3_cfg).is_ok());

        let ml44_cfg = SignatureContainerConfig {
            public_key: PublicKeyConfig {
                key_domain: "prod".to_string(),
                algorithm: "ML44".to_string(),
                mldsa: Some("33".repeat(MLDSA44_PUBLIC_KEY_LEN)),
                ..Default::default()
            },
            signature: SignatureDataConfig {
                algorithm: "ML44".to_string(),
                mldsa: Some("66".repeat(MLDSA44_SIGNATURE_LEN)),
                ..Default::default()
            },
        };
        assert!(build_sigc_proto(&ml44_cfg).is_ok());

        // Mismatched M4P3 key + ML44 signature must fail.
        let mismatched = SignatureContainerConfig {
            public_key: m4p3_cfg.public_key.clone(),
            signature: ml44_cfg.signature.clone(),
        };
        assert!(build_sigc_proto(&mismatched).is_err());

        // Standalone P384 SIGC must fail, while embedded P384 on-curve PKEY succeeds.
        let p384_cfg = SignatureContainerConfig {
            public_key: PublicKeyConfig {
                key_domain: "prod".to_string(),
                algorithm: "P384".to_string(),
                x_le: Some(gx_le_hex.clone()),
                y_le: Some(gy_le_hex.clone()),
                ..Default::default()
            },
            signature: SignatureDataConfig {
                algorithm: "P384".to_string(),
                r_le: Some("44".repeat(48)),
                s_le: Some("55".repeat(48)),
                ..Default::default()
            },
        };
        assert!(build_sigc_proto(&p384_cfg).is_err());
        assert!(build_public_key_proto(&p384_cfg.public_key).is_ok());

        // Off-curve and all-zero P-384 points must fail for P384, M4P3, and H+S3!
        for (alg, mldsa, slhdsa) in [
            ("P384", None, None),
            ("M4P3", Some("33".repeat(MLDSA44_PUBLIC_KEY_LEN)), None),
            ("H+S3", None, Some("77".repeat(32))),
        ] {
            for (bad_x, bad_y) in [
                ("11".repeat(48), "22".repeat(48)),
                ("00".repeat(48), "00".repeat(48)),
            ] {
                let bad_pk = PublicKeyConfig {
                    key_domain: "prod".to_string(),
                    algorithm: alg.to_string(),
                    x_le: Some(bad_x),
                    y_le: Some(bad_y),
                    mldsa: mldsa.clone(),
                    slhdsa: slhdsa.clone(),
                    ..Default::default()
                };
                assert!(
                    build_public_key_proto(&bad_pk).is_err(),
                    "off-curve {alg} key must be rejected"
                );
            }
        }
    }

    #[test]
    fn test_parse_hash_algorithm_and_digest_lengths() {
        assert_eq!(
            digest_byte_len(parse_hash_algorithm("SHA2_256").unwrap()),
            32
        );
        assert_eq!(
            digest_byte_len(parse_hash_algorithm("SHA2_384").unwrap()),
            48
        );
        assert_eq!(
            digest_byte_len(parse_hash_algorithm("SHA2_512").unwrap()),
            64
        );
        assert_eq!(
            digest_byte_len(parse_hash_algorithm("SHA3-256").unwrap()),
            32
        );
        assert_eq!(
            digest_byte_len(parse_hash_algorithm("SHA3-384").unwrap()),
            48
        );
        assert_eq!(
            digest_byte_len(parse_hash_algorithm("SHA3-512").unwrap()),
            64
        );
        assert!(parse_hash_algorithm("MD5").is_err());
    }

    #[test]
    fn test_unsigned_imgdesc_and_local_software_signer_m4p3_and_ml44() {
        use crate::imgdesc::verifier::HostCrypto;
        use alloc::vec;
        use openprot_imgdesc::IMG_DESCRIPTOR_MAGIC;
        use openprot_imgdesc::parse_and_validate_sigc;
        use openprot_imgdesc::verify_imgd_sigc_with_crypto;
        use openprot_tlv::TlvBuilder;

        let mut buf = vec![0u32; 256];
        let (imgd_data, mut imgd) =
            TlvBuilder::new::<proto::imgdesc::ImageDescriptor>(&mut buf).unwrap();
        imgd_data.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd_data.descriptor_offset = 0x0001_0000;
        let vers = imgd.add::<proto::imgdesc::PayloadVersion>().unwrap();
        vers.security_version = 2;
        vers.image_vendor.name = *b"GOOGLE\0\0";
        vers.image_family.name = *b"TESTFAM\0";
        vers.image_domain = proto::imgdesc::ImageDomain::PROD;
        let reg = imgd.add::<proto::imgdesc::Region>().unwrap();
        reg.name = *b"IMGDESC\0";
        reg.offset = 0x0001_0000;
        reg.size = 0x0001_0000;
        reg.version = 1;
        reg.flags = proto::imgdesc::RegionFlags::new().with_write_protect(true);
        let raw_imgd = imgd.finish().into_bytes(&buf).unwrap().to_vec();

        // Unaligned 1-byte-shifted input slice must parse cleanly via with_aligned_tlv_bytes.
        let mut unaligned_imgd = vec![0xA5u8];
        unaligned_imgd.extend_from_slice(&raw_imgd);
        let unsigned = UnsignedImgDesc::from_bytes(&unaligned_imgd[1..]).unwrap();
        assert_eq!(unsigned.imgd_digest(), &sha256(&raw_imgd));
        assert_eq!(unsigned.imgd_sha384(), &sha384(&raw_imgd).unwrap());
        assert_eq!(unsigned.descriptor_offset(), 0x0001_0000);
        assert_eq!(
            unsigned.default_key_domain().unwrap(),
            crypto_rust_proto::KeyDomain::PayloadProd
        );

        let mut ec_priv = [0u8; P384_SCALAR_BYTES];
        ec_priv[P384_SCALAR_BYTES - 1] = 11;
        let mldsa_seed = [0x44u8; MLDSA44_PRIVATE_SEED_BYTES];

        // Standalone EC P-384 must be rejected.
        assert!(
            LocalSoftwareSigner::from_key_bytes(
                crypto_rust_proto::KeyDomain::PayloadProd,
                Some(&ec_priv),
                None,
            )
            .is_err()
        );
        // Algorithm flag mismatches must be rejected.
        assert!(
            LocalSoftwareSigner::from_key_bytes_for_alg(
                crypto_rust_proto::KeyDomain::PayloadProd,
                Some(ImgDescSignAlg::M4P3),
                None,
                Some(&mldsa_seed),
            )
            .is_err()
        );
        assert!(
            LocalSoftwareSigner::from_key_bytes_for_alg(
                crypto_rust_proto::KeyDomain::PayloadProd,
                Some(ImgDescSignAlg::ML44),
                Some(&ec_priv),
                Some(&mldsa_seed),
            )
            .is_err()
        );

        let imgd_tlv = TlvData::overlay(unsigned.as_words());
        let imgd_item = imgd_tlv
            .iter::<proto::imgdesc::ImageDescriptor>()
            .next()
            .unwrap();

        for (alg, ec_opt) in [
            (ImgDescSignAlg::M4P3, Some(ec_priv.as_slice())),
            (ImgDescSignAlg::ML44, None),
        ] {
            let signer = LocalSoftwareSigner::from_key_bytes_for_alg(
                crypto_rust_proto::KeyDomain::PayloadProd,
                Some(alg),
                ec_opt,
                Some(&mldsa_seed),
            )
            .unwrap();
            assert_eq!(signer.algorithm(), alg);
            let mut tiny = [0u8; 8];
            assert!(matches!(
                signer.sign_descriptor(unsigned.as_bytes(), &mut tiny),
                Err(SignerError::OutputBufferTooSmall { .. })
            ));
            let mut out = vec![0u8; 8192];
            let written = signer
                .sign_descriptor(unsigned.as_bytes(), &mut out)
                .unwrap();
            let sigc = parse_and_validate_sigc(&out[..written]).unwrap();
            verify_imgd_sigc_with_crypto(&HostCrypto, &imgd_item, &sigc).unwrap();
        }

        // Detached M4P3 (raw 96B big-endian P-384 + ML-DSA-44) & SignedImgDescBuilder:
        let ((r_le, s_le), (x_le, y_le)) = p384_sign(&ec_priv, unsigned.imgd_sha384()).unwrap();
        let (mldsa_pk, mldsa_sig) = mldsa44_sign_imgd(&mldsa_seed, unsigned.as_bytes()).unwrap();
        let mut ec_pub_be = Vec::with_capacity(96);
        ec_pub_be.extend_from_slice(&le_bytes(&x_le));
        ec_pub_be.extend_from_slice(&le_bytes(&y_le));
        let mut ec_sig_be = Vec::with_capacity(96);
        ec_sig_be.extend_from_slice(&le_bytes(&r_le));
        ec_sig_be.extend_from_slice(&le_bytes(&s_le));

        // Standalone EC P-384 attachment must fail:
        assert!(
            build_detached_sigc_proto(
                crypto_rust_proto::KeyDomain::PayloadProd,
                Some(&ec_pub_be),
                Some(&ec_sig_be),
                None,
                None,
            )
            .is_err()
        );
        // Mismatched --alg ml44 with EC inputs must fail:
        assert!(
            build_detached_sigc_proto_for_alg(
                crypto_rust_proto::KeyDomain::PayloadProd,
                Some(ImgDescSignAlg::ML44),
                Some(&ec_pub_be),
                Some(&ec_sig_be),
                Some(&mldsa_pk),
                Some(&mldsa_sig),
            )
            .is_err()
        );

        let detached_m4p3 = build_detached_sigc_proto_for_alg(
            crypto_rust_proto::KeyDomain::PayloadProd,
            Some(ImgDescSignAlg::M4P3),
            Some(&ec_pub_be),
            Some(&ec_sig_be),
            Some(&mldsa_pk),
            Some(&mldsa_sig),
        )
        .unwrap();
        let ml44_signer = LocalSoftwareSigner::from_key_bytes(
            crypto_rust_proto::KeyDomain::PayloadProd,
            None,
            Some(&mldsa_seed),
        )
        .unwrap();
        let raw_sigc = ml44_signer.sign_to_sigc_bytes(unsigned.as_bytes()).unwrap();
        let mut unaligned_sigc = vec![0x5Au8];
        unaligned_sigc.extend_from_slice(&raw_sigc);
        let signed = SignedImgDescBuilder::from_bytes(&unaligned_imgd[1..])
            .unwrap()
            .add_signature_container(detached_m4p3)
            .add_raw_sigc_bytes(&unaligned_sigc[1..])
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(signed.unsigned_size(), unsigned.as_bytes().len());
        assert_eq!(signed.imgd_digest(), unsigned.imgd_digest());
        assert_eq!(signed.imgd_sha384(), unsigned.imgd_sha384());
        assert_eq!(signed.descriptor_offset(), unsigned.descriptor_offset());

        // `build_with_options` must honor `options.expected_key_domain`:
        let wrong_domain_opts = ValidationOptions::default()
            .with_expected_key_domain(Some(proto::crypto::KeyDomain::BIOS_PROD));
        let err = SignedImgDescBuilder::new(unsigned.clone())
            .add_raw_sigc_bytes(&raw_sigc)
            .unwrap()
            .build_with_options(&wrong_domain_opts)
            .unwrap_err();
        assert!(
            matches!(
                err,
                ImgDescError::SignatureVerificationFailed(
                    openprot_imgdesc::ValidationError::KeyDomainMismatch
                )
            ),
            "expected KeyDomainMismatch for BIOS_PROD filter on PAYLOAD_PROD SIGC, got {err:?}"
        );
        let right_domain_opts = ValidationOptions::default()
            .with_expected_key_domain(Some(proto::crypto::KeyDomain::PAYLOAD_PROD));
        assert!(
            SignedImgDescBuilder::new(unsigned)
                .add_raw_sigc_bytes(&raw_sigc)
                .unwrap()
                .build_with_options(&right_domain_opts)
                .is_ok()
        );
    }

    #[test]
    fn test_signed_builder_requires_explicit_sub_img_opt_in_and_rejects_zero_watchdog() {
        let sub_json = r#"{
            "identifier": "SubImgDescriptor",
            "descriptor_offset": "0x00001004",
            "flash_size": "0x00003000",
            "version": {
                "security_version": 1,
                "image_vendor": "GOOGLE",
                "image_family": "SUBFAM",
                "image_domain": "PROD"
            },
            "regions": [
                {
                    "name": "SUB_DESC",
                    "offset": "0x00001000",
                    "size": "0x00002000",
                    "flags": {}
                }
            ]
        }"#;
        let prep = ImgDescBuilder::from_json_str(sub_json, None)
            .unwrap()
            .prepare(None, false)
            .unwrap();
        let signer = LocalSoftwareSigner::from_key_bytes(
            crypto_rust_proto::KeyDomain::PayloadProd,
            None,
            Some(&[0x55u8; 32]),
        )
        .unwrap();

        // Default SignedImgDescBuilder::build() must reject SubImgDescriptor unless opted in!
        assert!(
            SignedImgDescBuilder::new(prep.unsigned.clone())
                .add_signature_with_signer(&signer)
                .unwrap()
                .build()
                .is_err()
        );
        assert!(
            SignedImgDescBuilder::new(prep.unsigned)
                .allow_sub_image_descriptor(true)
                .add_signature_with_signer(&signer)
                .unwrap()
                .build()
                .is_ok()
        );

        // TargetWatchdogConfig with watchdog_timeout_seconds == 0 must fail prepare().
        let bad_twch_json = r#"{
            "descriptor_offset": "0x00010000",
            "flash_size": "0x00020000",
            "version": {
                "security_version": 1,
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
                "initial_delay_seconds": 0,
                "watchdog_timeout_seconds": 0,
                "hold_in_reset_microseconds": 1000,
                "disarm_after_seconds": 0
            }
        }"#;
        assert!(
            ImgDescBuilder::from_json_str(bad_twch_json, None)
                .unwrap()
                .prepare(None, false)
                .is_err()
        );
    }

    #[test]
    fn test_build_measurement_protos_computes_and_cross_checks_digests() {
        let json = r#"{
            "descriptor_offset": "0x00010000",
            "flash_size": "0x00020000",
            "version": {
                "security_version": 1,
                "image_vendor": "GOOGLE",
                "image_family": "TESTFAM",
                "image_domain": "PROD"
            },
            "regions": [
                {
                    "name": "RO_BOOT",
                    "offset": "0x00000000",
                    "size": "0x00010000",
                    "measurement_group": 1,
                    "flags": { "measure": true, "write_protect": true }
                },
                {
                    "name": "IMGDESC",
                    "offset": "0x00010000",
                    "size": "0x00010000",
                    "flags": { "write_protect": true }
                }
            ]
        }"#;
        let mut cfg: ImgDescConfig = serde_json::from_str(json).unwrap();
        let mut flash = vec![0xFFu8; 0x2_0000];
        flash[..0x1_0000].fill(0x41);

        let protos = build_measurement_protos(&cfg, None, Some(&flash)).unwrap();
        assert_eq!(protos.len(), 1);
        assert_eq!(protos[0].measurement_group(), 1);

        // Pre-populated wrong digest must fail cross-check against flash bytes:
        cfg.measurements.push(MeasurementConfig {
            measurement_group: 1,
            algorithm: "SHA2_256".to_string(),
            digest: Some("00".repeat(32)),
        });
        assert!(build_measurement_protos(&cfg, None, Some(&flash)).is_err());
    }
}
