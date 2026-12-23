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

use crate::builder::parse_key_domain;
use crate::crypto::MLDSA44_PUBLIC_KEY_LEN;
use crate::crypto::MLDSA44_SIGNATURE_LEN;
use crate::crypto::SLHDSA128S_SIGNATURE_LEN;
use crate::crypto::from_hex;
use crate::imgdesc::config::PublicKeyConfig;
use crate::imgdesc::config::SignatureContainerConfig;
use crate::imgdesc::config::SignatureDataConfig;
use anyhow::Context;
use anyhow::Result;
use anyhow::bail;
use anyhow::ensure;
use openprot_imgdesc::HashAlgorithm;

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
