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
use crate::crypto::sha256;
use crate::crypto::to_hex;
use alloc::vec;
use alloc::vec::Vec;
use anyhow::Context;
use anyhow::Result;
use anyhow::anyhow;
use anyhow::bail;
use anyhow::ensure;
use openprot_fingerprints::FingerprintableKey;
use openprot_imgdesc::AuthorizedSigc;
use openprot_imgdesc::ByteSpan;
use openprot_imgdesc::DescriptorSource;
use openprot_imgdesc::DescriptorVerifier;
use openprot_imgdesc::HashAlgorithm;
use openprot_imgdesc::ImgDescCrypto;
use openprot_imgdesc::MAX_FIRMWARE_IMGD_WORDS;
use openprot_imgdesc::MAX_STREAMED_SIGCS;
use openprot_imgdesc::RegionHasher;
use openprot_imgdesc::SIGC_WORK_WORDS;
use openprot_imgdesc::SigcSpan;
use openprot_imgdesc::SliceSource;
use openprot_imgdesc::StructureValidator;
use openprot_imgdesc::ValidationError;
use openprot_imgdesc::ValidationOptions;
use openprot_imgdesc::VerifiedSigcInfo;
use openprot_imgdesc::parse_and_validate_krr_root;
use openprot_imgdesc::peek_streamed_imgd_words;
use openprot_imgdesc::stream_and_validate_imgc;
use openprot_imgdesc::verify_imgd_sigc_with_crypto;
use openprot_imgdesc::verify_krr_authorized_spans_streaming;
use openprot_imgdesc::verify_self_consistent_sigcs_streaming;
use openprot_imgdesc::verify_sigc_with_crypto;
use openprot_tlv::TlvHeader;
use openprot_tlv::TlvItem;
use openprot_tlv::TlvQuery;
use proto::crypto::PublicKeyExt;
use proto::crypto::PublicKeyKeyMaterial;
use proto::crypto::SignatureContainerExt;
use proto::key_rotation::SealedDescriptorExt;
use proto::key_rotation::SignedDescriptorExt;
use zerocopy::FromBytes;

/// Distinct `ValidationError::CryptoBackendError` codes emitted by host BoringSSL adapters.
pub const CRYPTO_BACKEND_ERR_P256: u32 = 1;
pub const CRYPTO_BACKEND_ERR_MLDSA44: u32 = 2;
pub const CRYPTO_BACKEND_ERR_HASH: u32 = 3;

/// Host BoringSSL implementation of [`ImgDescCrypto`] (computes `SHA-256(message)` for
/// ECDSA P-256 and FIPS 204 Pure ML-DSA-44 verification over raw `message` bytes).
pub struct HostCrypto;

impl ImgDescCrypto for HostCrypto {
    fn ecdsa_p256_verify(
        &self,
        pub_key_x: &[u8; 32],
        pub_key_y: &[u8; 32],
        message: &[u8],
        sig_r: &[u8; 32],
        sig_s: &[u8; 32],
    ) -> core::result::Result<bool, ValidationError> {
        let hash = sha256(message);
        crate::bssl::p256_verify_le(pub_key_x, pub_key_y, &hash, sig_r, sig_s)
            .map_err(|_| ValidationError::CryptoBackendError(CRYPTO_BACKEND_ERR_P256))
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
/// verification and KRR (`KRSD` / `KRSL` / `KROT`) authorization (`KFIP` + `IDDG`).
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
        work_buf: &mut [u32],
    ) -> core::result::Result<VerifiedSigcInfo, ValidationError> {
        if let Some(krot) = &self.krot_item {
            let mut authorized = vec![AuthorizedSigc::default(); sigc_spans.len()];
            return verify_krr_authorized_spans_streaming(
                source,
                self,
                krot,
                imgd,
                sigc_spans,
                work_buf,
                &mut authorized,
            );
        }
        verify_self_consistent_sigcs_streaming(source, self, imgd, sigc_spans, work_buf)
    }
}

/// Validates a standalone `IMGC` buffer through the unified streaming engine with dynamically
/// sized `IMGD` and `SIGC` span buffers, returning `(raw_imgd_bytes, sigc_count)`.
pub(crate) fn stream_validate_standalone_imgc(
    bytes: &[u8],
    options: &ValidationOptions,
) -> core::result::Result<(Vec<u8>, usize), ValidationError> {
    let source = SliceSource(bytes);
    let imgd_words = peek_streamed_imgd_words(&source, 0)
        .unwrap_or(MAX_FIRMWARE_IMGD_WORDS)
        .max(MAX_FIRMWARE_IMGD_WORDS);
    let imgc_total_words = bytes
        .get(..size_of::<TlvHeader>())
        .and_then(|hdr_bytes| TlvHeader::read_from_bytes(hdr_bytes).ok())
        .map(|hdr| 2usize.saturating_add(usize::from(hdr.word_len)))
        .unwrap_or(SIGC_WORK_WORDS);
    let mut imgd_buf = vec![0u32; imgd_words];
    let mut work_buf = vec![0u32; SIGC_WORK_WORDS.max(imgc_total_words)];
    let validator = HostStructureValidator { options: *options };
    let mut span_cap = MAX_STREAMED_SIGCS;
    loop {
        let mut spans = vec![SigcSpan::default(); span_cap];
        match stream_and_validate_imgc(
            &source,
            0,
            &validator,
            &mut imgd_buf,
            &mut work_buf,
            &mut spans,
        ) {
            Ok((imgd, sigc_count)) => return Ok((imgd.container.as_bytes().to_vec(), sigc_count)),
            Err(ValidationError::TooManySignatures) if span_cap < 256 => {
                span_cap = (span_cap * 2).min(256);
            }
            Err(e) => return Err(e),
        }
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

fn pkey_sha256_fingerprint(pkey: &TlvItem<'_, proto::crypto::PublicKey>) -> Option<[u8; 32]> {
    match pkey.key_material()? {
        PublicKeyKeyMaterial::P256(k) => Some(k.data.fingerprint_sha256()),
        PublicKeyKeyMaterial::Mldsa(k) => Some(k.data.fingerprint_sha256()),
        PublicKeyKeyMaterial::HybridP256Mldsa(k) => Some(k.data.fingerprint_sha256()),
        PublicKeyKeyMaterial::Slhdsa(k) => Some(k.data.fingerprint_sha256()),
        PublicKeyKeyMaterial::HybridP256Slhdsa(k) => Some(k.data.fingerprint_sha256()),
        PublicKeyKeyMaterial::Rsa2048(k) => Some(k.data.fingerprint_sha256()),
        PublicKeyKeyMaterial::Rsa3072(k) => Some(k.data.fingerprint_sha256()),
        PublicKeyKeyMaterial::Rsa4096(k) => Some(k.data.fingerprint_sha256()),
        _ => None,
    }
}

/// Parses and validates a KRR binary (`KRSD`, `KRSL`, or bare `KROT`) and extracts its
/// inner `KROT` (`proto::key_rotation::Descriptor`) item.
///
/// Trust boundary note:
/// - For `KRSD`, every attached `SIGC` must carry `KeyDomain::ROTR` and verify
///   cryptographically over the `KROT` TLV bytes. Use [`parse_and_verify_krr_with_pin`]
///   to pin a trusted `ROTR` key SHA2-256 fingerprint.
/// - For `KRSL`, only TLV structure is validated; its hardware `KMAC256` seal is NOT
///   cryptographically verified on host because the device key is unavailable.
pub fn parse_and_verify_krr<'a>(
    krr_bytes: &'a [u8],
) -> Result<TlvItem<'a, proto::key_rotation::Descriptor>> {
    parse_and_verify_krr_with_pin(krr_bytes, None)
}

/// Like [`parse_and_verify_krr`], with optional `ROTR` public-key SHA2-256 fingerprint
/// pinning (`expected_rotr_fingerprint`).
///
/// When `expected_rotr_fingerprint` is `Some`, `krr_bytes` must be a `KRSD` container
/// and at least one verified `KeyDomain::ROTR` `SIGC` must match that fingerprint.
pub fn parse_and_verify_krr_with_pin<'a>(
    krr_bytes: &'a [u8],
    expected_rotr_fingerprint: Option<&[u8; 32]>,
) -> Result<TlvItem<'a, proto::key_rotation::Descriptor>> {
    let first = parse_and_validate_krr_root(krr_bytes)
        .map_err(|e| anyhow!("Invalid KRR TLV container: {e:?}"))?;

    if let Some(krsd) = first.cast::<proto::key_rotation::SignedDescriptor>() {
        let krot = krsd
            .descriptor()
            .context("KRSD is missing inner KROT descriptor")?;
        let krot_bytes = krot.container.as_bytes();
        let mut sig_count = 0usize;
        let mut matched_pin = false;
        for sigc in krsd.signature() {
            let pkey = sigc
                .public_key()
                .context("KRSD SIGC is missing PublicKey (PKEY)")?;
            ensure!(
                pkey.data.key_domain == proto::crypto::KeyDomain::ROTR,
                "KRSD signature key domain must be KeyDomain::ROTR (got {:?})",
                pkey.data.key_domain
            );
            verify_sigc_with_crypto(&HostCrypto, krot_bytes, &sigc)
                .map_err(|e| anyhow!("KRSD signature verification failed: {e:?}"))?;
            if let Some(expected_fp) = expected_rotr_fingerprint
                && pkey_sha256_fingerprint(&pkey).as_ref() == Some(expected_fp)
            {
                matched_pin = true;
            }
            sig_count += 1;
        }
        ensure!(sig_count > 0, "KRSD contains no SIGC signatures");
        if let Some(expected_fp) = expected_rotr_fingerprint {
            ensure!(
                matched_pin,
                "No verified ROTR signature in KRSD matched expected fingerprint {}",
                to_hex(expected_fp)
            );
        }
        Ok(krot)
    } else if let Some(krsl) = first.cast::<proto::key_rotation::SealedDescriptor>() {
        ensure!(
            expected_rotr_fingerprint.is_none(),
            "ROTR fingerprint pinning requires a signed KRSD container (got KRSL)"
        );
        krsl.descriptor()
            .context("KRSL is missing inner KROT descriptor")
    } else if let Some(krot) = first.cast::<proto::key_rotation::Descriptor>() {
        ensure!(
            expected_rotr_fingerprint.is_none(),
            "ROTR fingerprint pinning requires a signed KRSD container (got bare KROT)"
        );
        Ok(krot)
    } else {
        bail!("Expected 'KRSD', 'KRSL', or 'KROT' root container in KRR file");
    }
}
