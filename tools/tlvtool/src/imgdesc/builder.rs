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
use crate::crypto::mldsa44_sign_imgd;
use crate::crypto::p256_sign;
use crate::crypto::parse_mldsa44_private_seed;
use crate::crypto::parse_p256_private_key;
use crate::crypto::sha256;
use crate::imgdesc::config::PublicKeyConfig;
use crate::imgdesc::config::SignatureContainerConfig;
use crate::imgdesc::config::SignatureDataConfig;
use crate::imgdesc::verifier::stream_validate_standalone_imgc;
use alloc::format;
use alloc::vec::Vec;
use anyhow::Context;
use anyhow::Result;
use anyhow::anyhow;
use anyhow::bail;
use anyhow::ensure;
use openprot_imgdesc::DescriptorSigner;
use openprot_imgdesc::HashAlgorithm;
use openprot_imgdesc::ValidationOptions;
use openprot_imgdesc::parse_single_root;
use openprot_imgdesc::validate_imgd_structure_with_options;
use openprot_tlv::TlvData;
use openprot_tlv::TlvObject;
use openprot_tlv::TlvQuery;
use proto::imgdesc::ImageDescriptorExt;
use std::path::Path;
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
