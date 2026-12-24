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

//! Host-side implementations of [`StructureValidator`], [`ImgDescCrypto`], [`DescriptorVerifier`],
//! and [`RegionHasher`] for `tlvtool imgdesc verify`.

use crate::crypto::hash_slices;
use alloc::vec;
use alloc::vec::Vec;
use openprot_imgdesc::AuthorizedSigc;
use openprot_imgdesc::ByteSpan;
use openprot_imgdesc::DescriptorSource;
use openprot_imgdesc::DescriptorVerifier;
use openprot_imgdesc::HashAlgorithm;
use openprot_imgdesc::ImgDescCrypto;
use openprot_imgdesc::RegionHasher;
use openprot_imgdesc::SigcSpan;
use openprot_imgdesc::StructureValidator;
use openprot_imgdesc::ValidationError;
use openprot_imgdesc::ValidationOptions;
use openprot_imgdesc::VerifiedSigcInfo;
use openprot_imgdesc::verify_imgd_sigc_with_crypto;
use openprot_imgdesc::verify_krr_authorized_spans_streaming;
use openprot_imgdesc::verify_self_consistent_sigcs_streaming;
use openprot_tlv::TlvItem;

/// Distinct `ValidationError::CryptoBackendError` codes emitted by host BoringSSL adapters.
pub const CRYPTO_BACKEND_ERR_P384: u32 = 1;
pub const CRYPTO_BACKEND_ERR_MLDSA44: u32 = 2;
pub const CRYPTO_BACKEND_ERR_HASH: u32 = 3;

/// Host BoringSSL implementation of [`ImgDescCrypto`] (computes `SHA-384(message)` for
/// ECDSA P-384, FIPS 204 Pure ML-DSA-44 verification over raw `message` bytes, and
/// `SHA-384` hashing).
pub struct HostCrypto;

impl ImgDescCrypto for HostCrypto {
    fn ecdsa_p384_verify(
        &self,
        pub_key_x: &[u8; 48],
        pub_key_y: &[u8; 48],
        message: &[u8],
        sig_r: &[u8; 48],
        sig_s: &[u8; 48],
    ) -> core::result::Result<bool, ValidationError> {
        let hash = self.sha384(message)?;
        crate::bssl::p384_verify_le(pub_key_x, pub_key_y, &hash, sig_r, sig_s)
            .map_err(|_| ValidationError::CryptoBackendError(CRYPTO_BACKEND_ERR_P384))
    }

    fn mldsa44_verify(
        &self,
        pub_key: &[u8; 1312],
        signature: &[u8; 2420],
        message: &[u8],
    ) -> core::result::Result<bool, ValidationError> {
        crate::bssl::mldsa44_verify(pub_key, signature, message)
            .map_err(|_| ValidationError::CryptoBackendError(CRYPTO_BACKEND_ERR_MLDSA44))
    }

    fn sha384(&self, message: &[u8]) -> core::result::Result<[u8; 48], ValidationError> {
        crate::bssl::sha384(message)
            .map_err(|_| ValidationError::CryptoBackendError(CRYPTO_BACKEND_ERR_HASH))
    }
}

/// Host implementation of [`StructureValidator`].
pub struct HostStructureValidator {
    pub options: ValidationOptions,
}

impl StructureValidator for HostStructureValidator {
    fn validation_options(&self) -> ValidationOptions {
        self.options
    }
}

/// Host implementation of [`DescriptorVerifier`] supporting both self-consistent `SIGC`
/// verification and KRR (`KRSD` / `KRSL` / `KROT`) authorization (`KFIP` + `IDDG`),
/// including both `Sha2_256` and `Sha2_384` digests.
pub struct HostDescriptorVerifier<'a> {
    pub krot_item: Option<TlvItem<'a, proto::key_rotation::Descriptor>>,
}

impl<'a> DescriptorVerifier for HostDescriptorVerifier<'a> {
    fn verify_signature_container(
        &self,
        imgd: &TlvItem<'_, proto::imgdesc::ImageDescriptor>,
        sigc: &TlvItem<'_, proto::crypto::SignatureContainer>,
    ) -> core::result::Result<(), ValidationError> {
        verify_imgd_sigc_with_crypto(&HostCrypto, imgd, sigc)
    }

    fn verify_streamed_signatures<S: DescriptorSource + ?Sized>(
        &self,
        source: &S,
        imgd: &TlvItem<'_, proto::imgdesc::ImageDescriptor>,
        sigc_spans: &[SigcSpan],
        expected_key_domain: Option<proto::crypto::KeyDomain>,
        work_buf: &mut [u32],
    ) -> core::result::Result<VerifiedSigcInfo, ValidationError> {
        if let Some(krot) = &self.krot_item {
            let mut authorized = vec![AuthorizedSigc::default(); sigc_spans.len()];
            return verify_krr_authorized_spans_streaming(
                source,
                self,
                &HostCrypto,
                krot,
                imgd,
                expected_key_domain,
                sigc_spans,
                work_buf,
                &mut authorized,
            );
        }
        verify_self_consistent_sigcs_streaming(
            source,
            self,
            imgd,
            expected_key_domain,
            sigc_spans,
            work_buf,
        )
    }
}

/// Host implementation of [`RegionHasher`] operating over an in-memory flash image slice.
pub struct SliceRegionHasher<'a>(pub &'a [u8]);

impl<'a> RegionHasher for SliceRegionHasher<'a> {
    fn verify_measurement_group<I>(
        &self,
        group: u32,
        alg: HashAlgorithm,
        expected_digest: &[u8],
        spans: I,
    ) -> core::result::Result<(), ValidationError>
    where
        I: Iterator<Item = ByteSpan>,
    {
        let mut slices = Vec::new();
        for span in spans {
            let start = span.offset as usize;
            let end = start
                .checked_add(span.size as usize)
                .ok_or(ValidationError::FlashReadError)?;
            let slice = self
                .0
                .get(start..end)
                .ok_or(ValidationError::FlashReadError)?;
            slices.push(slice);
        }
        let computed = hash_slices(alg, &slices)
            .map_err(|_| ValidationError::CryptoBackendError(CRYPTO_BACKEND_ERR_HASH))?;
        if computed == expected_digest {
            Ok(())
        } else {
            Err(ValidationError::RegionHashMismatch { group })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::mldsa44_sign_imgd;
    use crate::crypto::p384_sign;
    use crate::crypto::sha256;
    use crate::crypto::sha384;

    #[test]
    fn test_host_crypto_p384_mldsa44_and_sha384() {
        let msg = b"OpenPRoT ImageDescriptor host crypto check";
        let digest = sha384(msg).unwrap();
        assert_eq!(HostCrypto.sha384(msg).unwrap(), digest);

        let mut priv_be = [0u8; 48];
        priv_be[47] = 7;
        let ((r_le, s_le), (x_le, y_le)) = p384_sign(&priv_be, &digest).unwrap();
        assert_eq!(
            HostCrypto.ecdsa_p384_verify(&x_le, &y_le, msg, &r_le, &s_le),
            Ok(true)
        );
        let mut bad_r = r_le;
        bad_r[0] ^= 0x01;
        assert_eq!(
            HostCrypto.ecdsa_p384_verify(&x_le, &y_le, msg, &bad_r, &s_le),
            Ok(false)
        );

        let seed = [0x42u8; 32];
        let (pk, sig) = mldsa44_sign_imgd(&seed, msg).unwrap();
        assert_eq!(HostCrypto.mldsa44_verify(&pk, &sig, msg), Ok(true));
        let mut bad_sig = sig;
        bad_sig[0] ^= 0x80;
        assert_eq!(HostCrypto.mldsa44_verify(&pk, &bad_sig, msg), Ok(false));
    }

    #[test]
    fn test_slice_region_hasher_checks_multi_span_and_bounds() {
        let image = [0x11u8; 16];
        let hasher = SliceRegionHasher(&image);
        let spans = [
            ByteSpan { offset: 0, size: 8 },
            ByteSpan { offset: 8, size: 8 },
        ];
        let expected_256 = sha256(&image);
        hasher
            .verify_measurement_group(1, HashAlgorithm::Sha2_256, &expected_256, spans.into_iter())
            .unwrap();

        let expected_384 = sha384(&image).unwrap();
        hasher
            .verify_measurement_group(2, HashAlgorithm::Sha2_384, &expected_384, spans.into_iter())
            .unwrap();

        let mut bad_digest = expected_256;
        bad_digest[0] ^= 0xFF;
        assert_eq!(
            hasher.verify_measurement_group(
                1,
                HashAlgorithm::Sha2_256,
                &bad_digest,
                spans.into_iter()
            ),
            Err(ValidationError::RegionHashMismatch { group: 1 })
        );

        assert_eq!(
            hasher.verify_measurement_group(
                1,
                HashAlgorithm::Sha2_256,
                &expected_256,
                [ByteSpan {
                    offset: 12,
                    size: 8
                }]
                .into_iter()
            ),
            Err(ValidationError::FlashReadError)
        );
    }
}
