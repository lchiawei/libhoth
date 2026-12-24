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

use crate::crypto::MLDSA44_PUBLIC_KEY_LEN;
use crate::crypto::MLDSA44_SIGNATURE_LEN;
use crate::crypto::P384_PUBLIC_KEY_LEN;
use crate::crypto::P384_SCALAR_BYTES;
use crate::crypto::from_hex;
use crate::crypto::le_bytes;
use crate::imgdesc::ImgDescError;
use crate::imgdesc::ImgDescResult;
use crate::imgdesc::config::PublicKeyConfig;
use crate::imgdesc::config::SignatureContainerConfig;
use crate::imgdesc::config::SignatureDataConfig;
use crate::imgdesc::config::parse_key_domain;
use alloc::format;
use alloc::vec::Vec;
use openprot_imgdesc::HashAlgorithm;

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::p384_public_from_private;
    use crate::crypto::to_hex;
    use alloc::string::String;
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
}
