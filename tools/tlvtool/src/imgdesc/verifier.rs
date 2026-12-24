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
use crate::imgdesc::ImgDescError;
use crate::imgdesc::ImgDescResult;
use crate::imgdesc::config::format_fixed_name_lossless;
use crate::imgdesc::with_aligned_tlv_bytes;
use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use openprot_fingerprints::FingerprintableKey;
use openprot_imgdesc::AuthorizedSigc;
use openprot_imgdesc::ByteSpan;
use openprot_imgdesc::DescriptorSource;
use openprot_imgdesc::DescriptorVerifier;
use openprot_imgdesc::HashAlgorithm;
use openprot_imgdesc::IMG_DESCRIPTOR_MAGIC;
use openprot_imgdesc::ImgDescCrypto;
use openprot_imgdesc::MAX_FIRMWARE_IMGD_WORDS;
use openprot_imgdesc::MAX_STREAMED_SIGCS;
use openprot_imgdesc::MeasurementScope;
use openprot_imgdesc::REGION_ALIGNMENT;
use openprot_imgdesc::RegionHasher;
use openprot_imgdesc::SIGC_WORK_WORDS;
use openprot_imgdesc::SUB_IMG_DESCRIPTOR_MAGIC;
use openprot_imgdesc::SigcSpan;
use openprot_imgdesc::SliceSource;
use openprot_imgdesc::StructureValidator;
use openprot_imgdesc::ValidationError;
use openprot_imgdesc::ValidationOptions;
use openprot_imgdesc::VerifiedSigcInfo;
use openprot_imgdesc::parse_and_validate_imgd_with_options;
use openprot_imgdesc::parse_and_validate_krr_root;
use openprot_imgdesc::peek_streamed_imgd_words;
use openprot_imgdesc::stream_and_validate_imgc;
use openprot_imgdesc::validate_sigc_structure;
use openprot_imgdesc::verify_descriptor_streaming;
use openprot_imgdesc::verify_imgd_sigc_with_crypto;
use openprot_imgdesc::verify_krr_authorized_spans_streaming;
use openprot_imgdesc::verify_self_consistent_sigcs_streaming;
use openprot_imgdesc::verify_sigc_with_crypto;
use openprot_tlv::TlvData;
use openprot_tlv::TlvHeader;
use openprot_tlv::TlvItem;
use openprot_tlv::TlvObject;
use openprot_tlv::TlvQuery;
use proto::crypto::PublicKeyExt;
use proto::crypto::PublicKeyKeyMaterial;
use proto::crypto::SignatureContainerExt;
use proto::crypto::SignatureExt;
use proto::crypto::SignatureSignature;
use proto::imgdesc::ImageDescriptorExt;
use proto::key_rotation::SealedDescriptorExt;
use proto::key_rotation::SignedDescriptorExt;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

/// Distinct `ValidationError::CryptoBackendError` codes emitted by host BoringSSL adapters.
pub const CRYPTO_BACKEND_ERR_P384: u32 = 1;
pub const CRYPTO_BACKEND_ERR_MLDSA44: u32 = 2;
pub const CRYPTO_BACKEND_ERR_HASH: u32 = 3;
pub const CRYPTO_BACKEND_ERR_P256: u32 = 4;

/// Maximum `SigcSpan` capacity dynamically allocated by host streaming helpers.
const MAX_HOST_STREAMED_SIGCS: usize = 256;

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

/// Allocates host-sized streaming scratch buffers for an `IMGC` at `stream_offset` and retries
/// `f` with doubling `SigcSpan` capacity (up to [`MAX_HOST_STREAMED_SIGCS`]) on `TooManySignatures`.
fn with_dynamic_streaming_buffers<T, F>(
    source_bytes: &[u8],
    stream_offset: usize,
    mut f: F,
) -> core::result::Result<T, ValidationError>
where
    F: FnMut(
        &SliceSource<'_>,
        &mut [u32],
        &mut [u32],
        &mut [SigcSpan],
    ) -> core::result::Result<T, ValidationError>,
{
    let source = SliceSource(source_bytes);
    let imgd_words = peek_streamed_imgd_words(&source, stream_offset)
        .unwrap_or(MAX_FIRMWARE_IMGD_WORDS)
        .max(MAX_FIRMWARE_IMGD_WORDS);
    let imgc_total_words = source_bytes
        .get(stream_offset..stream_offset.saturating_add(size_of::<TlvHeader>()))
        .and_then(|hdr_bytes| TlvHeader::read_from_bytes(hdr_bytes).ok())
        .map(|hdr| 2usize.saturating_add(usize::from(hdr.word_len)))
        .unwrap_or(SIGC_WORK_WORDS);
    let mut imgd_buf = vec![0u32; imgd_words];
    let mut work_buf = vec![0u32; SIGC_WORK_WORDS.max(imgc_total_words)];
    let mut span_cap = MAX_STREAMED_SIGCS;
    loop {
        let mut spans = vec![SigcSpan::default(); span_cap];
        match f(&source, &mut imgd_buf, &mut work_buf, &mut spans) {
            Err(ValidationError::TooManySignatures) if span_cap < MAX_HOST_STREAMED_SIGCS => {
                span_cap = (span_cap * 2).min(MAX_HOST_STREAMED_SIGCS);
            }
            other => return other,
        }
    }
}

/// Validates a standalone `IMGC` buffer through the unified streaming engine with dynamically
/// sized `IMGD` and `SIGC` span buffers, returning `(raw_imgd_bytes, sigc_count)`.
pub(crate) fn stream_validate_standalone_imgc(
    bytes: &[u8],
    options: &ValidationOptions,
) -> core::result::Result<(Vec<u8>, usize), ValidationError> {
    let validator = HostStructureValidator { options: *options };
    with_dynamic_streaming_buffers(bytes, 0, |source, imgd_buf, work_buf, spans| {
        let (imgd, sigc_count) =
            stream_and_validate_imgc(source, 0, &validator, imgd_buf, work_buf, spans)?;
        Ok((imgd.container.as_bytes().to_vec(), sigc_count))
    })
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

/// Trust provenance of the KRR input used during descriptor verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KrrTrustMode {
    /// Signed `KRSD` verified with a `KeyDomain::ROTR` key matching `--expected-rotr-fingerprint`.
    KrsdRotrPinned,
    /// Signed `KRSD` verified with a `KeyDomain::ROTR` key, without fingerprint pinning.
    KrsdRotrUnpinned,
    /// Sealed `KRSL` container (structure validated only; hardware `KMAC256` seal is not verified on host).
    KrslUnverifiedOnHost,
    /// Unsigned bare `KROT` container (structure validated only; no signature verified).
    KrotUnsigned,
}

impl core::fmt::Display for KrrTrustMode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::KrsdRotrPinned => f.write_str("KRSD (ROTR verified, fingerprint pinned)"),
            Self::KrsdRotrUnpinned => f.write_str(
                "KRSD (ROTR verified, UNPINNED; pass --expected-rotr-fingerprint to pin)",
            ),
            Self::KrslUnverifiedOnHost => f.write_str(
                "KRSL (UNVERIFIED on host: hardware KMAC256 seal cannot be checked off-device)",
            ),
            Self::KrotUnsigned => f.write_str("KROT (UNSIGNED: bare KROT is not authenticated)"),
        }
    }
}

/// Owned, 4-byte-aligned verified `KROT` descriptor extracted from a `KRSD`, `KRSL`, or bare `KROT`
/// together with its [`KrrTrustMode`].
#[derive(Debug, Clone)]
pub struct VerifiedKrr {
    krot_words: Vec<u32>,
    trust_mode: KrrTrustMode,
}

impl VerifiedKrr {
    /// Borrows the validated `KROT` TLV item.
    pub fn krot(&self) -> ImgDescResult<TlvItem<'_, proto::key_rotation::Descriptor>> {
        TlvData::overlay(&self.krot_words)
            .iter::<proto::key_rotation::Descriptor>()
            .next()
            .ok_or_else(|| {
                ImgDescError::Krr("Verified KRR is missing inner KROT descriptor".to_string())
            })
    }

    /// Raw wire bytes of the extracted `KROT` container.
    pub fn krot_bytes(&self) -> &[u8] {
        self.krot_words.as_bytes()
    }

    /// Trust provenance of the source KRR container.
    pub fn trust_mode(&self) -> KrrTrustMode {
        self.trust_mode
    }
}

/// Verifies a single `KRSD` `ROTR` `SIGC` over `krot_bytes`.
///
/// Scopes `HybridP256MlDsa44` (`M4P2`) verification strictly to `KRSD` `ROTR` records
/// (matching `tlvtool krr sign`, SHA-256 over `krot_bytes` for P-256 plus Pure ML-DSA-44).
/// All other algorithms delegate to [`verify_sigc_with_crypto`] (`M4P3` / `ML44` only).
fn verify_krsd_rotr_sigc(
    krot_bytes: &[u8],
    sigc: &TlvItem<'_, proto::crypto::SignatureContainer>,
) -> core::result::Result<(), ValidationError> {
    validate_sigc_structure(sigc)?;
    let pkey = sigc
        .public_key()
        .ok_or(ValidationError::MalformedSignatureContainer)?;
    let sign = sigc
        .signature()
        .ok_or(ValidationError::MalformedSignatureContainer)?;
    if let (
        Some(PublicKeyKeyMaterial::HybridP256Mldsa(pk)),
        Some(SignatureSignature::HybridP256Mldsa(sig)),
    ) = (pkey.key_material(), sign.signature())
    {
        let x: &[u8; 32] = zerocopy::transmute_ref!(&pk.data.x);
        let y: &[u8; 32] = zerocopy::transmute_ref!(&pk.data.y);
        let r: &[u8; 32] = zerocopy::transmute_ref!(&sig.data.r);
        let s: &[u8; 32] = zerocopy::transmute_ref!(&sig.data.s);
        let digest = sha256(krot_bytes);
        let ecdsa_ok = crate::bssl::p256_verify_p1363(x, y, &digest, r, s)
            .map_err(|_| ValidationError::CryptoBackendError(CRYPTO_BACKEND_ERR_P256))?;
        if !ecdsa_ok {
            return Err(ValidationError::InvalidEcdsaSignature);
        }
        let mldsa_ok = crate::bssl::mldsa44_verify(&pk.data.mldsa, &sig.data.mldsa, krot_bytes)
            .map_err(|_| ValidationError::CryptoBackendError(CRYPTO_BACKEND_ERR_MLDSA44))?;
        if !mldsa_ok {
            return Err(ValidationError::InvalidMldsaSignature);
        }
        return Ok(());
    }
    verify_sigc_with_crypto(&HostCrypto, krot_bytes, sigc)
}

/// Parses and validates a KRR binary (`KRSD`, `KRSL`, or bare `KROT`) and extracts its
/// inner `KROT` (`proto::key_rotation::Descriptor`) and [`KrrTrustMode`].
///
/// Trust boundary note:
/// - For `KRSD`, every attached `SIGC` must carry `KeyDomain::ROTR`, and at least one
///   `SIGC` must verify cryptographically (`1-of-N` over `M4P3`, `M4P2`, and `ML44`,
///   continuing past invalid or unsupported sibling `ROTR` signatures). Use
///   [`parse_and_verify_krr_with_pin`] to pin a trusted `ROTR` key SHA2-256 fingerprint.
/// - For `KRSL`, only TLV structure is validated; its hardware `KMAC256` seal is NOT
///   cryptographically verified on host because the device key is unavailable.
/// - For bare `KROT`, only TLV structure is validated; no signature is checked.
pub fn parse_and_verify_krr(krr_bytes: &[u8]) -> ImgDescResult<VerifiedKrr> {
    parse_and_verify_krr_with_pin(krr_bytes, None)
}

/// Like [`parse_and_verify_krr`], with optional `ROTR` public-key SHA2-256 fingerprint
/// pinning (`expected_rotr_fingerprint`).
///
/// When `expected_rotr_fingerprint` is `Some`, `krr_bytes` must be a `KRSD` container
/// and at least one verified `KeyDomain::ROTR` `SIGC` must match that fingerprint.
pub fn parse_and_verify_krr_with_pin(
    krr_bytes: &[u8],
    expected_rotr_fingerprint: Option<&[u8; 32]>,
) -> ImgDescResult<VerifiedKrr> {
    with_aligned_tlv_bytes(krr_bytes, |aligned| {
        let first = parse_and_validate_krr_root(aligned).map_err(ImgDescError::Validation)?;

        let (krot, trust_mode) =
            if let Some(krsd) = first.cast::<proto::key_rotation::SignedDescriptor>() {
                let krot = krsd.descriptor().ok_or_else(|| {
                    ImgDescError::Krr("KRSD is missing inner KROT descriptor".to_string())
                })?;
                let krot_bytes = krot.container.as_bytes();
                let mut total_sigcs = 0usize;
                let mut verified_count = 0usize;
                let mut first_err: Option<ValidationError> = None;
                let mut matched_pin = false;
                for sigc in krsd.signature() {
                    total_sigcs += 1;
                    let pkey = sigc.public_key().ok_or_else(|| {
                        ImgDescError::Krr("KRSD SIGC is missing PublicKey (PKEY)".to_string())
                    })?;
                    if pkey.data.key_domain != proto::crypto::KeyDomain::ROTR {
                        return Err(ImgDescError::Krr(format!(
                            "KRSD signature key domain must be KeyDomain::ROTR (got {:?})",
                            pkey.data.key_domain
                        )));
                    }
                    match verify_krsd_rotr_sigc(krot_bytes, &sigc) {
                        Ok(()) => {
                            verified_count += 1;
                            if let Some(expected_fp) = expected_rotr_fingerprint
                                && pkey
                                    .key_material()
                                    .map(|km| km.fingerprint_sha256())
                                    .as_ref()
                                    == Some(expected_fp)
                            {
                                matched_pin = true;
                            }
                        }
                        Err(e @ ValidationError::CryptoBackendError(_)) => {
                            return Err(ImgDescError::Validation(e));
                        }
                        Err(
                            e @ (ValidationError::InvalidEcdsaSignature
                            | ValidationError::InvalidMldsaSignature
                            | ValidationError::InvalidSignature
                            | ValidationError::UnsupportedCryptoAlgorithm),
                        ) => match (first_err, e) {
                            (None, err) => first_err = Some(err),
                            (Some(ValidationError::UnsupportedCryptoAlgorithm), err)
                                if err != ValidationError::UnsupportedCryptoAlgorithm =>
                            {
                                first_err = Some(err);
                            }
                            _ => {}
                        },
                        Err(e) => return Err(ImgDescError::Validation(e)),
                    }
                }
                if total_sigcs == 0 {
                    return Err(ImgDescError::Krr(
                        "KRSD contains no SIGC signatures".to_string(),
                    ));
                }
                if verified_count == 0 {
                    return Err(ImgDescError::SignatureVerificationFailed(
                        first_err.unwrap_or(ValidationError::NoValidSignatureFound),
                    ));
                }
                let mode = if let Some(expected_fp) = expected_rotr_fingerprint {
                    if !matched_pin {
                        return Err(ImgDescError::Krr(format!(
                            "No verified ROTR signature in KRSD matched expected fingerprint {}",
                            to_hex(expected_fp)
                        )));
                    }
                    KrrTrustMode::KrsdRotrPinned
                } else {
                    KrrTrustMode::KrsdRotrUnpinned
                };
                (krot, mode)
            } else if let Some(krsl) = first.cast::<proto::key_rotation::SealedDescriptor>() {
                if expected_rotr_fingerprint.is_some() {
                    return Err(ImgDescError::Krr(
                        "ROTR fingerprint pinning requires a signed KRSD container (got KRSL)"
                            .to_string(),
                    ));
                }
                let krot = krsl.descriptor().ok_or_else(|| {
                    ImgDescError::Krr("KRSL is missing inner KROT descriptor".to_string())
                })?;
                (krot, KrrTrustMode::KrslUnverifiedOnHost)
            } else if let Some(krot) = first.cast::<proto::key_rotation::Descriptor>() {
                if expected_rotr_fingerprint.is_some() {
                    return Err(ImgDescError::Krr(
                        "ROTR fingerprint pinning requires a signed KRSD container (got bare KROT)"
                            .to_string(),
                    ));
                }
                (krot, KrrTrustMode::KrotUnsigned)
            } else {
                return Err(ImgDescError::Krr(
                    "Expected 'KRSD', 'KRSL', or 'KROT' root container in KRR file".to_string(),
                ));
            };

        Ok(VerifiedKrr {
            krot_words: krot.container.as_words().to_vec(),
            trust_mode,
        })
    })
}

/// Finds the byte slice of the `IMGD` magic identifier (`"ImageDescriptor\0"` or
/// `"SubImgDescriptor"`) inside a valid `IMGC` or `IMGD` container slice.
///
/// Matches `shared/openprot/imgdesc/streaming.rs`: inside an `IMGC`, `IMGD` must be the
/// immediate first child at offset `size_of::<TlvHeader>()`.
fn find_imgd_magic_in_container(container_bytes: &[u8], root_tag: u32) -> Option<&[u8]> {
    let hdr_len = size_of::<TlvHeader>();
    if root_tag == proto::imgdesc::ImageDescriptor::TAG {
        let magic = container_bytes.get(hdr_len..hdr_len + 16)?;
        return (magic == IMG_DESCRIPTOR_MAGIC || magic == SUB_IMG_DESCRIPTOR_MAGIC)
            .then_some(magic);
    }
    if root_tag != proto::imgdesc::ImageDescriptorContainer::TAG {
        return None;
    }
    let child_hdr = TlvHeader::read_from_bytes(container_bytes.get(hdr_len..hdr_len * 2)?).ok()?;
    if child_hdr.tag != proto::imgdesc::ImageDescriptor::TAG
        || child_hdr.reserved != 0
        || child_hdr.flags.into_bits() != 0
    {
        return None;
    }
    let child_total = hdr_len.checked_add(usize::from(child_hdr.word_len) * 4)?;
    let child_end = hdr_len.checked_add(child_total)?;
    if child_end > container_bytes.len() {
        return None;
    }
    let magic = container_bytes.get(hdr_len * 2..hdr_len * 2 + 16)?;
    (magic == IMG_DESCRIPTOR_MAGIC || magic == SUB_IMG_DESCRIPTOR_MAGIC).then_some(magic)
}

/// Parses the leading `IMGC` or `IMGD` container header and `IMGD.identifier` once,
/// returning `(container_bytes, is_imgc, is_sub_descriptor)`.
fn extract_imgc_or_imgd_meta(slice: &[u8]) -> Option<(&[u8], bool, bool)> {
    let header_bytes = slice.get(..size_of::<TlvHeader>())?;
    let header = TlvHeader::read_from_bytes(header_bytes).ok()?;
    if header.reserved != 0 || header.flags.into_bits() != 0 || header.word_len == 0 {
        return None;
    }
    let is_imgc = if header.tag == proto::imgdesc::ImageDescriptorContainer::TAG {
        true
    } else if header.tag == proto::imgdesc::ImageDescriptor::TAG {
        false
    } else {
        return None;
    };
    let total_bytes = size_of::<TlvHeader>() + usize::from(header.word_len) * 4;
    let container_bytes = slice.get(..total_bytes)?;
    let magic = find_imgd_magic_in_container(container_bytes, header.tag)?;
    Some((container_bytes, is_imgc, magic == SUB_IMG_DESCRIPTOR_MAGIC))
}

/// Checks if `slice` begins with a valid `IMGC` or `IMGD` container whose `IMGD.identifier`
/// is `"ImageDescriptor\0"` or `"SubImgDescriptor"`, returning the exact container byte slice.
pub fn try_extract_imgc_or_imgd_at(slice: &[u8]) -> Option<&[u8]> {
    extract_imgc_or_imgd_meta(slice).map(|(bytes, _, _)| bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum DescriptorPriority {
    Unsigned = 0,
    SignedSubImgc = 1,
    SignedPrimaryImgcUnaligned = 2,
    SignedPrimaryImgcAligned = 3,
}

#[derive(Debug, Clone, Copy)]
struct ScannedCandidate<'a> {
    offset: usize,
    bytes: &'a [u8],
    priority: DescriptorPriority,
}

fn try_extract_imgc_or_imgd_with_priority<'a>(
    slice: &'a [u8],
    offset: usize,
    base_validation: &ValidationOptions,
    preferred_primary_align: u32,
) -> Option<(&'a [u8], DescriptorPriority)> {
    let (container_bytes, is_imgc, is_sub) = extract_imgc_or_imgd_meta(slice)?;
    if is_sub && !base_validation.allow_sub_image_descriptor {
        return None;
    }

    let offset_u32 = u32::try_from(offset).ok()?;
    let opts = base_validation.with_offsets(Some(offset_u32), base_validation.flash_size);

    if is_imgc {
        // Validate structural framing and offset binding so relocated or malformed decoy
        // IMGC containers in earlier flash sectors do not shadow the real IMGC.
        let (_, sigc_count) = stream_validate_standalone_imgc(container_bytes, &opts).ok()?;
        if sigc_count > 0 {
            if is_sub {
                return Some((container_bytes, DescriptorPriority::SignedSubImgc));
            }
            let aligned =
                preferred_primary_align >= 4 && offset_u32.is_multiple_of(preferred_primary_align);
            let prio = if aligned {
                DescriptorPriority::SignedPrimaryImgcAligned
            } else {
                DescriptorPriority::SignedPrimaryImgcUnaligned
            };
            return Some((container_bytes, prio));
        }
    } else {
        // Structurally validate bare IMGD so a coincidental 28-byte header/offset match
        // cannot shadow a real unsigned IMGD later in flash.
        with_aligned_tlv_bytes(container_bytes, |aligned| {
            parse_and_validate_imgd_with_options(aligned, &opts, None)
                .map(|_| ())
                .map_err(ImgDescError::Validation)
        })
        .ok()?;
    }
    Some((container_bytes, DescriptorPriority::Unsigned))
}

fn collect_flash_candidates<'a>(
    flash_bytes: &'a [u8],
    step: usize,
    base_validation: &ValidationOptions,
    preferred_primary_align: u32,
) -> Vec<ScannedCandidate<'a>> {
    let step = step.max(4);
    let mut candidates = Vec::new();
    let mut offset = 0usize;
    while let Some(tail) = flash_bytes.get(offset..) {
        if tail.is_empty() {
            break;
        }
        if let Some((bytes, priority)) = try_extract_imgc_or_imgd_with_priority(
            tail,
            offset,
            base_validation,
            preferred_primary_align,
        ) {
            candidates.push(ScannedCandidate {
                offset,
                bytes,
                priority,
            });
        }
        offset = match offset.checked_add(step) {
            Some(next) => next,
            None => break,
        };
    }
    // Highest priority first, preserving ascending flash offset within each tier.
    candidates.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.offset.cmp(&b.offset))
    });
    candidates
}

/// Scans `flash_bytes` at 4 KiB (`REGION_ALIGNMENT`) sector boundaries (and offset 0)
/// for a valid `IMGC` or `IMGD` container whose `descriptor_offset` matches its flash offset,
/// preferring an aligned signed primary `IMGC` (`"ImageDescriptor\0"`) over an unaligned primary
/// `IMGC` over a signed `"SubImgDescriptor"` `IMGC` over an unsigned `IMGD`.
pub fn scan_flash_for_imgdesc(flash_bytes: &[u8]) -> ImgDescResult<(usize, &[u8])> {
    let flash_size = u32::try_from(flash_bytes.len()).map_err(|_| {
        ImgDescError::InvalidConfig("Flash image size exceeds u32::MAX (4 GiB)".to_string())
    })?;
    let mut scan_opts = ValidationOptions::permissive();
    scan_opts.allow_sub_image_descriptor = true;
    scan_opts.flash_size = Some(flash_size);
    let primary_align = ValidationOptions::default().descriptor_alignment;
    let candidates = collect_flash_candidates(
        flash_bytes,
        REGION_ALIGNMENT as usize,
        &scan_opts,
        primary_align,
    );
    if let Some(best) = candidates.first() {
        return Ok((best.offset, best.bytes));
    }
    // Fallback for 4-byte-aligned SubImgDescriptor containers when none are at 4 KiB boundaries.
    let sub_candidates = collect_flash_candidates(flash_bytes, 4, &scan_opts, primary_align);
    if let Some(best) = sub_candidates.first() {
        return Ok((best.offset, best.bytes));
    }
    Err(ImgDescError::Tlv(format!(
        "No valid ImageDescriptor (IMGC/IMGD) found in {} bytes",
        flash_bytes.len()
    )))
}

/// Structured result returned by [`verify_imgdesc_bytes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationReport {
    pub vendor: String,
    pub family: String,
    pub descriptor_offset: u32,
    pub imgd_digest: [u8; 32],
    pub sigc_count: usize,
    pub krr_trust_mode: Option<KrrTrustMode>,
    pub verified_sigc_index: usize,
    pub verified_key_index: u16,
    pub measurement_groups_verified: usize,
    pub total_measurement_groups: usize,
    pub measurements_hashed: bool,
    pub measurement_scope: MeasurementScope,
}

impl core::fmt::Display for VerificationReport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let sig_summary = if let Some(trust_mode) = self.krr_trust_mode {
            let key_label = if self.verified_key_index == u16::MAX {
                "IDDG".to_string()
            } else {
                format!("KFIP[{}]", self.verified_key_index)
            };
            format!(
                "1 of {} verified (SIGC[{}], {key_label}; {trust_mode})",
                self.sigc_count, self.verified_sigc_index
            )
        } else {
            format!(
                "all {} verified (self-consistent, no --krr)",
                self.sigc_count
            )
        };
        let meas_summary = if self.measurements_hashed {
            format!(
                "{} group(s) hashed and verified ({:?})",
                self.measurement_groups_verified, self.measurement_scope
            )
        } else {
            format!(
                "{} group(s) structurally checked (no base image provided)",
                self.total_measurement_groups
            )
        };
        let trust_line = match self.krr_trust_mode {
            Some(mode) => format!("\n  KRR Trust Mode   : {mode}"),
            None => String::new(),
        };
        write!(
            f,
            "ImageDescriptor verification PASSED\n  Vendor / Family : {} / {}\n  Descriptor Offset: 0x{:08x}\n  SHA-256(IMGD)    : {}\n  Signatures (SIGC): {sig_summary}{trust_line}\n  Measurements     : {meas_summary}",
            self.vendor,
            self.family,
            self.descriptor_offset,
            to_hex(&self.imgd_digest),
        )
    }
}

/// Options for [`verify_imgdesc_bytes`].
pub struct VerifyOptions<'a> {
    pub file_bytes: &'a [u8],
    pub image_bytes: Option<&'a [u8]>,
    pub krr_bytes: Option<&'a [u8]>,
    pub expected_rotr_fingerprint: Option<[u8; 32]>,
    pub offset: Option<u32>,
    pub flash_size: Option<u32>,
    pub boot_only: bool,
    pub validation: ValidationOptions,
}

fn verify_single_descriptor(
    opts: &VerifyOptions<'_>,
    stream_offset: usize,
    inferred_offset: Option<u32>,
    inferred_image: Option<&[u8]>,
    verifier: &HostDescriptorVerifier<'_>,
    krr_trust_mode: Option<KrrTrustMode>,
) -> ImgDescResult<VerificationReport> {
    let effective_flash_size = match opts.flash_size.or(opts.validation.flash_size) {
        Some(fs) => Some(fs),
        None => match inferred_image {
            Some(img) => Some(u32::try_from(img.len()).map_err(|_| {
                ImgDescError::InvalidConfig("Flash image size exceeds u32::MAX (4 GiB)".to_string())
            })?),
            None => None,
        },
    };
    let effective_offset = inferred_offset.or(opts.validation.expected_descriptor_offset);
    let validation = opts
        .validation
        .with_offsets(effective_offset, effective_flash_size);
    let validator = HostStructureValidator {
        options: validation,
    };

    let scope = if opts.boot_only {
        MeasurementScope::BootImmediateOnly
    } else {
        MeasurementScope::All
    };

    let hasher = inferred_image.map(SliceRegionHasher);
    with_dynamic_streaming_buffers(
        opts.file_bytes,
        stream_offset,
        |source, imgd_buf, work_buf, sigc_spans| {
            let (imgd, sigc_count, verified_info) = verify_descriptor_streaming(
                source,
                stream_offset,
                &validator,
                verifier,
                hasher.as_ref().map(|h| (h, scope)),
                imgd_buf,
                work_buf,
                sigc_spans,
            )?;
            let vers = imgd.version().ok_or(ValidationError::MissingVersion)?;
            let (vendor, _) = format_fixed_name_lossless(&vers.data.image_vendor.name);
            let (family, _) = format_fixed_name_lossless(&vers.data.image_family.name);
            let total_measurement_groups = imgd.measurement().count();
            Ok(VerificationReport {
                vendor,
                family,
                descriptor_offset: imgd.data.descriptor_offset,
                imgd_digest: verified_info.imgd_digest,
                sigc_count,
                krr_trust_mode,
                verified_sigc_index: verified_info.sigc_idx,
                verified_key_index: verified_info.key_index,
                measurement_groups_verified: verified_info.verified_measurement_groups,
                total_measurement_groups,
                measurements_hashed: hasher.is_some(),
                measurement_scope: scope,
            })
        },
    )
    .map_err(ImgDescError::Validation)
}

/// Evaluates scanned flash candidates in priority order, stopping immediately if a
/// structurally and cryptographically valid `IMGC` fails measurement verification
/// (`RegionHashMismatch`) so tampered slot 0 can never fall back to a later slot.
fn verify_scanned_candidates(
    candidates: &[ScannedCandidate<'_>],
    opts: &VerifyOptions<'_>,
    verifier: &HostDescriptorVerifier<'_>,
    krr_trust_mode: Option<KrrTrustMode>,
) -> ImgDescResult<Option<VerificationReport>> {
    let mut first_err: Option<ImgDescError> = None;
    for cand in candidates {
        let found_off_u32 = u32::try_from(cand.offset).map_err(|_| {
            ImgDescError::InvalidConfig("Scanned descriptor offset exceeds u32::MAX".to_string())
        })?;
        match verify_single_descriptor(
            opts,
            cand.offset,
            Some(found_off_u32),
            opts.image_bytes.or(Some(opts.file_bytes)),
            verifier,
            krr_trust_mode,
        ) {
            Ok(report) => return Ok(Some(report)),
            Err(single_err) => {
                // If an IMGC passed structural + cryptographic (+ KRR) verification and failed
                // flash measurement hashing, abort immediately rather than falling through to
                // another slot or decoy.
                if cand.priority >= DescriptorPriority::SignedSubImgc
                    && matches!(
                        single_err,
                        ImgDescError::Validation(ValidationError::RegionHashMismatch { .. })
                    )
                {
                    return Err(single_err);
                }
                if first_err.is_none() {
                    first_err = Some(single_err);
                }
            }
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(None),
    }
}

/// Executes full structural, cryptographic, optional KRR, and optional region hash verification.
pub fn verify_imgdesc_bytes(opts: &VerifyOptions<'_>) -> ImgDescResult<VerificationReport> {
    if opts.expected_rotr_fingerprint.is_some() && opts.krr_bytes.is_none() {
        return Err(ImgDescError::InvalidConfig(
            "expected_rotr_fingerprint requires krr_bytes".to_string(),
        ));
    }
    let verified_krr = opts
        .krr_bytes
        .map(|krr| parse_and_verify_krr_with_pin(krr, opts.expected_rotr_fingerprint.as_ref()))
        .transpose()?;
    let krot_item = verified_krr.as_ref().map(VerifiedKrr::krot).transpose()?;
    let krr_trust_mode = verified_krr.as_ref().map(VerifiedKrr::trust_mode);
    let verifier = HostDescriptorVerifier { krot_item };

    // 1. Explicit `--offset`: bypass quick-extractor pre-filtering and invoke streaming
    //    verification directly. If offset == 0 and `file_bytes` is an exact standalone
    //    container with no `--image`, treat it as standalone rather than a flash image.
    if let Some(off) = opts.offset {
        let start = off as usize;
        if start >= opts.file_bytes.len() {
            return Err(ImgDescError::InvalidConfig(format!(
                "Offset 0x{off:x} exceeds file length"
            )));
        }
        let is_exact_standalone = off == 0
            && opts.image_bytes.is_none()
            && try_extract_imgc_or_imgd_at(opts.file_bytes)
                .is_some_and(|extracted| extracted.len() == opts.file_bytes.len());
        let (inferred_offset, inferred_image) = if is_exact_standalone {
            (None, None)
        } else {
            (Some(off), opts.image_bytes.or(Some(opts.file_bytes)))
        };
        return verify_single_descriptor(
            opts,
            start,
            inferred_offset,
            inferred_image,
            &verifier,
            krr_trust_mode,
        );
    }

    // 2. Standalone exact IMGC/IMGD file:
    if let Some(extracted) = try_extract_imgc_or_imgd_at(opts.file_bytes)
        && extracted.len() == opts.file_bytes.len()
    {
        return verify_single_descriptor(
            opts,
            0,
            None,
            opts.image_bytes,
            &verifier,
            krr_trust_mode,
        );
    }

    // 3. Full flash image auto-scan: collect structurally valid candidates bound to their
    //    flash offsets (using permissive size/alignment rules so real descriptors that violate
    //    strict options like `max_imgd_bytes` still surface their exact ValidationError), then
    //    verify candidates in strict priority order (aligned primary IMGC ahead of unaligned
    //    primary IMGC ahead of subordinate/unsigned).
    let mut scan_validation = ValidationOptions::permissive();
    scan_validation.allow_sub_image_descriptor = opts.validation.allow_sub_image_descriptor;
    scan_validation.flash_size = match opts.flash_size.or(opts.validation.flash_size) {
        Some(fs) => Some(fs),
        None => {
            let img = opts.image_bytes.unwrap_or(opts.file_bytes);
            Some(u32::try_from(img.len()).map_err(|_| {
                ImgDescError::InvalidConfig("Flash image size exceeds u32::MAX (4 GiB)".to_string())
            })?)
        }
    };
    let scan_step = (opts
        .validation
        .descriptor_alignment
        .min(opts.validation.region_alignment) as usize)
        .max(4);
    let primary_align = opts.validation.descriptor_alignment;

    let candidates =
        collect_flash_candidates(opts.file_bytes, scan_step, &scan_validation, primary_align);
    let aligned_err = match verify_scanned_candidates(&candidates, opts, &verifier, krr_trust_mode)
    {
        Ok(Some(report)) => return Ok(report),
        Ok(None) => None,
        Err(single_err) => {
            if matches!(
                single_err,
                ImgDescError::Validation(ValidationError::RegionHashMismatch { .. })
            ) {
                return Err(single_err);
            }
            Some(single_err)
        }
    };

    // Only run the full 4-byte scan for subordinate descriptors when explicitly enabled AND
    // no aligned primary IMGC verified (or failed measurement hashing).
    if opts.validation.allow_sub_image_descriptor && scan_step > 4 {
        let mut sub_only_validation = scan_validation;
        sub_only_validation.allow_sub_image_descriptor = true;
        let sub_candidates: Vec<_> =
            collect_flash_candidates(opts.file_bytes, 4, &sub_only_validation, primary_align)
                .into_iter()
                .filter(|cand| {
                    cand.priority == DescriptorPriority::SignedSubImgc
                        && !candidates.iter().any(|c| c.offset == cand.offset)
                })
                .collect();
        if !sub_candidates.is_empty() {
            match verify_scanned_candidates(&sub_candidates, opts, &verifier, krr_trust_mode) {
                Ok(Some(report)) => return Ok(report),
                Ok(None) => {}
                Err(err) => {
                    if matches!(
                        err,
                        ImgDescError::Validation(ValidationError::RegionHashMismatch { .. })
                    ) {
                        return Err(err);
                    }
                    return Err(aligned_err.unwrap_or(err));
                }
            }
        }
    }

    if let Some(err) = aligned_err {
        return Err(err);
    }

    Err(ImgDescError::Tlv(format!(
        "No valid ImageDescriptor (IMGC/IMGD) found at any 0x{scan_step:x}-byte boundary in {} bytes",
        opts.file_bytes.len()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RecordBuilder;
    use crate::crypto::Algorithm;
    use crate::crypto::mldsa44_sign_imgd;
    use crate::crypto::p384_sign;
    use crate::crypto::sha256;
    use crate::crypto::sha384;
    use openprot_tlv::TlvBuilder;
    use proto::imgdesc::ImageDescriptorContainerExt;

    type TestRegionSpec<'a> = (&'a [u8; 8], u32, u32, u32, bool, bool);

    fn build_signed_primary_imgc(
        desc_offset: u32,
        regions: &[TestRegionSpec<'_>],
        flash: Option<&[u8]>,
        ec_seed: u8,
        mldsa_seed: u8,
    ) -> Vec<u8> {
        let mut imgd_buf = vec![0u32; 512];
        let (imgd_data, mut imgd) =
            TlvBuilder::new::<proto::imgdesc::ImageDescriptor>(&mut imgd_buf).unwrap();
        imgd_data.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd_data.descriptor_offset = desc_offset;
        let vers = imgd.add::<proto::imgdesc::PayloadVersion>().unwrap();
        vers.security_version = 1;
        vers.image_vendor.name = *b"GOOGLE\0\0";
        vers.image_family.name = *b"TESTFAM\0";
        vers.image_domain = proto::imgdesc::ImageDomain::PROD;

        let mut measured_groups = Vec::new();
        for &(name, off, size, group, measure, wp) in regions {
            let reg = imgd.add::<proto::imgdesc::Region>().unwrap();
            reg.name = *name;
            reg.offset = off;
            reg.size = size;
            reg.measurement_group = group;
            reg.version = 1;
            reg.flags = proto::imgdesc::RegionFlags::new()
                .with_measure(measure)
                .with_write_protect(wp);
            if measure && !measured_groups.contains(&group) {
                measured_groups.push(group);
            }
        }
        if let Some(img) = flash {
            for group in measured_groups {
                let mut slices = Vec::new();
                for &(_, off, size, g, measure, _) in regions {
                    if measure && g == group {
                        slices.push(&img[off as usize..(off + size) as usize]);
                    }
                }
                let digest = hash_slices(HashAlgorithm::Sha2_256, &slices).unwrap();
                imgd.add_in::<proto::imgdesc::Measurement, _>(|m, mb| {
                    m.measurement_group = group;
                    let d = mb.add::<proto::crypto::Sha2_256Digest>()?;
                    d.data = digest.as_slice().try_into().unwrap();
                    Ok(())
                })
                .unwrap();
            }
        }
        let imgd_bytes = imgd.finish().into_bytes(&imgd_buf).unwrap().to_vec();

        let mut ec_priv = [0u8; 48];
        ec_priv[47] = ec_seed;
        let mldsa_seed_arr = [mldsa_seed; 32];
        let imgd_sha384 = sha384(&imgd_bytes).unwrap();
        let ((r_le, s_le), (x_le, y_le)) = p384_sign(&ec_priv, &imgd_sha384).unwrap();
        let (mldsa_pk, mldsa_sig) = mldsa44_sign_imgd(&mldsa_seed_arr, &imgd_bytes).unwrap();

        let mut imgc_buf = vec![0u32; 2048];
        let (_, mut imgc) =
            TlvBuilder::new::<proto::imgdesc::ImageDescriptorContainer>(&mut imgc_buf).unwrap();
        let imgd_tlv = TlvData::overlay_bytes(&imgd_bytes).unwrap();
        let imgd_item = imgd_tlv
            .iter::<proto::imgdesc::ImageDescriptor>()
            .next()
            .unwrap();
        imgc.add_copy(&imgd_item).unwrap();
        imgc.add_in::<proto::crypto::SignatureContainer, _>(|_, sigc| {
            sigc.add_in::<proto::crypto::PublicKey, _>(|pk, pkey| {
                pk.key_domain = proto::crypto::KeyDomain::PAYLOAD_PROD;
                let mat = pkey.add::<proto::crypto::HybridP384MlDsa44PublicMaterial>()?;
                mat.x = core::array::from_fn(|i| {
                    u32::from_le_bytes(x_le[4 * i..4 * i + 4].try_into().unwrap())
                });
                mat.y = core::array::from_fn(|i| {
                    u32::from_le_bytes(y_le[4 * i..4 * i + 4].try_into().unwrap())
                });
                mat.mldsa = mldsa_pk;
                Ok(())
            })?;
            sigc.add_in::<proto::crypto::Signature, _>(|_, sign| {
                let sig = sign.add::<proto::crypto::HybridP384MlDsa44Signature>()?;
                sig.r = core::array::from_fn(|i| {
                    u32::from_le_bytes(r_le[4 * i..4 * i + 4].try_into().unwrap())
                });
                sig.s = core::array::from_fn(|i| {
                    u32::from_le_bytes(s_le[4 * i..4 * i + 4].try_into().unwrap())
                });
                sig.mldsa = mldsa_sig;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        imgc.finish().into_bytes(&imgc_buf).unwrap().to_vec()
    }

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

    #[test]
    fn test_parse_and_verify_krr_1ofn_dual_m4p2_m4p3_rotr_pin_and_trust_modes() {
        let unsigned = RecordBuilder::new()
            .version(2)
            .image_vendor("GOOGLE")
            .image_family("TESTFAM")
            .add_fingerprint(
                crypto_rust_proto::KeyDomain::PayloadProd,
                Algorithm::Mldsa,
                [0xAA; 32],
            )
            .build_unsigned()
            .unwrap();
        let krot_bytes = unsigned.as_bytes();
        let bare_krr = parse_and_verify_krr(krot_bytes).unwrap();
        assert_eq!(bare_krr.trust_mode(), KrrTrustMode::KrotUnsigned);
        assert!(parse_and_verify_krr_with_pin(krot_bytes, Some(&[0x11; 32])).is_err());

        // Unaligned 1-byte-shifted KRR slice must still parse cleanly via with_aligned_tlv_bytes.
        let mut unaligned_krot = vec![0xA5u8];
        unaligned_krot.extend_from_slice(krot_bytes);
        assert_eq!(
            parse_and_verify_krr(&unaligned_krot[1..])
                .unwrap()
                .trust_mode(),
            KrrTrustMode::KrotUnsigned
        );

        let mut ec_priv = [0u8; 48];
        ec_priv[47] = 19;
        let mldsa_seed = [0x33u8; 32];
        let krot_sha384 = sha384(krot_bytes).unwrap();
        let ((r_le, s_le), (x_le, y_le)) = p384_sign(&ec_priv, &krot_sha384).unwrap();
        let (mldsa_pk, mldsa_sig) = mldsa44_sign_imgd(&mldsa_seed, krot_bytes).unwrap();

        let m4p3_sigc = protobuf::proto!(crypto_rust_proto::SignatureContainer {
            public_key: crypto_rust_proto::PublicKey {
                key_domain: crypto_rust_proto::KeyDomain::Rotr,
                hybrid_p384_mldsa: crypto_rust_proto::HybridP384MlDsa44PublicMaterial {
                    x: x_le.to_vec(),
                    y: y_le.to_vec(),
                    mldsa: mldsa_pk.to_vec(),
                },
            },
            signature: crypto_rust_proto::Signature {
                hybrid_p384_mldsa: crypto_rust_proto::HybridP384MlDsa44Signature {
                    r: r_le.to_vec(),
                    s: s_le.to_vec(),
                    mldsa: mldsa_sig.to_vec(),
                },
            },
        });
        let m4p2_sigc = protobuf::proto!(crypto_rust_proto::SignatureContainer {
            public_key: crypto_rust_proto::PublicKey {
                key_domain: crypto_rust_proto::KeyDomain::Rotr,
                hybrid_p256_mldsa: crypto_rust_proto::HybridP256MlDsa44PublicMaterial {
                    x: vec![0x11u8; 32],
                    y: vec![0x22u8; 32],
                    mldsa: mldsa_pk.to_vec(),
                },
            },
            signature: crypto_rust_proto::Signature {
                hybrid_p256_mldsa: crypto_rust_proto::HybridP256MlDsa44Signature {
                    r: vec![0x33u8; 32],
                    s: vec![0x44u8; 32],
                    mldsa: mldsa_sig.to_vec(),
                },
            },
        });

        let sigc_words = openprot_tlv_proto_conv::message_to_tlv(
            key_rotation_descriptor::descriptor_set(),
            &m4p3_sigc,
        )
        .unwrap();
        let m4p2_words = openprot_tlv_proto_conv::message_to_tlv(
            key_rotation_descriptor::descriptor_set(),
            &m4p2_sigc,
        )
        .unwrap();

        let krot_data = TlvData::overlay_bytes(krot_bytes).unwrap();
        let krot_item = krot_data
            .iter::<proto::key_rotation::Descriptor>()
            .next()
            .unwrap();
        let sigc_data = TlvData::overlay(&sigc_words);
        let sigc_item = sigc_data
            .iter::<proto::crypto::SignatureContainer>()
            .next()
            .unwrap();
        let m4p2_data = TlvData::overlay(&m4p2_words);
        let m4p2_item = m4p2_data
            .iter::<proto::crypto::SignatureContainer>()
            .next()
            .unwrap();

        let mut fp_input = Vec::with_capacity(96 + 1312);
        fp_input.extend_from_slice(&x_le);
        fp_input.extend_from_slice(&y_le);
        fp_input.extend_from_slice(&mldsa_pk);
        let rotr_fp = sha256(&fp_input);

        // Dual-signed transitional [M4P2, M4P3] KRSD must pass 1-of-N ROTR verification!
        let mut dual_buf = vec![0u32; 4096];
        let (_, mut dual_krsd) =
            TlvBuilder::new::<proto::key_rotation::SignedDescriptor>(&mut dual_buf).unwrap();
        dual_krsd.add_copy(&krot_item).unwrap();
        dual_krsd.add_copy(&m4p2_item).unwrap();
        dual_krsd.add_copy(&sigc_item).unwrap();
        let dual_krsd_bytes = dual_krsd.finish().into_bytes(&dual_buf).unwrap().to_vec();

        assert_eq!(
            parse_and_verify_krr(&dual_krsd_bytes).unwrap().trust_mode(),
            KrrTrustMode::KrsdRotrUnpinned
        );
        assert_eq!(
            parse_and_verify_krr_with_pin(&dual_krsd_bytes, Some(&rotr_fp))
                .unwrap()
                .trust_mode(),
            KrrTrustMode::KrsdRotrPinned
        );
        assert!(parse_and_verify_krr_with_pin(&dual_krsd_bytes, Some(&[0xFF; 32])).is_err());

        // KRSL returns KrslUnverifiedOnHost and rejects pinning.
        let mut krsl_buf = vec![0u32; 1024];
        let (_, mut krsl) =
            TlvBuilder::new::<proto::key_rotation::SealedDescriptor>(&mut krsl_buf).unwrap();
        krsl.add_copy(&krot_item).unwrap();
        krsl.add_in::<proto::crypto::KRSeal, _>(|_, seal| {
            let mac = seal.add::<proto::crypto::Kmac256Seal>()?;
            mac.data = [0x5A5A_5A5A; 8];
            Ok(())
        })
        .unwrap();
        let krsl_bytes = krsl.finish().into_bytes(&krsl_buf).unwrap().to_vec();
        assert_eq!(
            parse_and_verify_krr(&krsl_bytes).unwrap().trust_mode(),
            KrrTrustMode::KrslUnverifiedOnHost
        );
        assert!(parse_and_verify_krr_with_pin(&krsl_bytes, Some(&rotr_fp)).is_err());

        // Standalone P-384 SIGC (with no supported sibling) must fail closed.
        let p384_sigc = protobuf::proto!(crypto_rust_proto::SignatureContainer {
            public_key: crypto_rust_proto::PublicKey {
                key_domain: crypto_rust_proto::KeyDomain::Rotr,
                p384: crypto_rust_proto::P384PublicMaterial {
                    x: x_le.to_vec(),
                    y: y_le.to_vec(),
                },
            },
            signature: crypto_rust_proto::Signature {
                p384: crypto_rust_proto::P384Signature {
                    r: r_le.to_vec(),
                    s: s_le.to_vec(),
                },
            },
        });
        let p384_sigc_words = openprot_tlv_proto_conv::message_to_tlv(
            key_rotation_descriptor::descriptor_set(),
            &p384_sigc,
        )
        .unwrap();
        let p384_sigc_data = TlvData::overlay(&p384_sigc_words);
        let p384_sigc_item = p384_sigc_data
            .iter::<proto::crypto::SignatureContainer>()
            .next()
            .unwrap();
        let mut bad_buf = vec![0u32; 2048];
        let (_, mut bad_krsd) =
            TlvBuilder::new::<proto::key_rotation::SignedDescriptor>(&mut bad_buf).unwrap();
        bad_krsd.add_copy(&krot_item).unwrap();
        bad_krsd.add_copy(&p384_sigc_item).unwrap();
        let bad_krsd_bytes = bad_krsd.finish().into_bytes(&bad_buf).unwrap().to_vec();
        let err =
            parse_and_verify_krr(&bad_krsd_bytes).expect_err("standalone P-384 KRSD must fail");
        assert!(
            matches!(
                err,
                ImgDescError::SignatureVerificationFailed(
                    ValidationError::UnsupportedCryptoAlgorithm
                )
            ),
            "{err:?}"
        );
    }

    #[test]
    fn test_parse_and_verify_krr_m4p2_signed_record_builder_and_tamper() {
        use crate::crypto::from_hex;
        use crate::signature::HybridMaterial;
        use crate::signature::SignedRecordBuilder;

        let unsigned = RecordBuilder::new()
            .version(2)
            .image_vendor("GOOGLE")
            .image_family("TESTFAM")
            .add_fingerprint(
                crypto_rust_proto::KeyDomain::PayloadProd,
                Algorithm::Mldsa,
                [0xAA; 32],
            )
            .build_unsigned()
            .unwrap();
        assert_eq!(
            to_hex(&sha256(unsigned.as_bytes())),
            "2318270e98839b83fa9862fe6e4aac0345db994a2d02c5c3a2f0957edbc20aa6"
        );

        // Real P-256 public key and ECDSA-SHA256 signature (big-endian X||Y and r||s)
        // over the deterministic KROT bytes above.
        let p256_pub_be = from_hex(
            "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6\
             7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
        )
        .unwrap();
        let p256_sig_be = from_hex(
            "156f139c46c3f0dfd8ed32ddae83a710033a8c3d58bf02efe023aefd749d54ce\
             6580304b575d06b834a1c377d701fbd65dfab968cc94ddd469fa029c61aa9b6a",
        )
        .unwrap();
        let (mldsa_pk, mldsa_sig) = mldsa44_sign_imgd(&[0x77u8; 32], unsigned.as_bytes()).unwrap();

        let signed = SignedRecordBuilder::new(unsigned.clone())
            .add_hybrid_signature(
                crypto_rust_proto::KeyDomain::Rotr,
                &HybridMaterial {
                    ec_public_key: p256_pub_be.as_slice(),
                    mldsa_public_key: mldsa_pk.as_slice(),
                    ec_signature: p256_sig_be.as_slice(),
                    mldsa_signature: mldsa_sig.as_slice(),
                },
            )
            .unwrap()
            .build()
            .unwrap();
        let otp_fp: [u8; 32] = from_hex(signed.otp_fingerprint().unwrap())
            .unwrap()
            .try_into()
            .unwrap();

        assert_eq!(
            parse_and_verify_krr(signed.as_bytes())
                .unwrap()
                .trust_mode(),
            KrrTrustMode::KrsdRotrUnpinned
        );
        assert_eq!(
            parse_and_verify_krr_with_pin(signed.as_bytes(), Some(&otp_fp))
                .unwrap()
                .trust_mode(),
            KrrTrustMode::KrsdRotrPinned
        );
        let mut wrong_fp = otp_fp;
        wrong_fp[0] ^= 0xFF;
        assert!(matches!(
            parse_and_verify_krr_with_pin(signed.as_bytes(), Some(&wrong_fp)),
            Err(ImgDescError::Krr(_))
        ));

        // Tampering ECDSA P-256 signature must fail with InvalidEcdsaSignature.
        let mut bad_ec_sig = p256_sig_be.clone();
        bad_ec_sig[0] ^= 0x01;
        let bad_ec_krsd = SignedRecordBuilder::new(unsigned.clone())
            .add_hybrid_signature(
                crypto_rust_proto::KeyDomain::Rotr,
                &HybridMaterial {
                    ec_public_key: p256_pub_be.as_slice(),
                    mldsa_public_key: mldsa_pk.as_slice(),
                    ec_signature: bad_ec_sig.as_slice(),
                    mldsa_signature: mldsa_sig.as_slice(),
                },
            )
            .unwrap()
            .build()
            .unwrap();
        assert!(matches!(
            parse_and_verify_krr(bad_ec_krsd.as_bytes()),
            Err(ImgDescError::SignatureVerificationFailed(
                ValidationError::InvalidEcdsaSignature
            ))
        ));

        // Tampering ML-DSA-44 signature must fail with InvalidMldsaSignature.
        let mut bad_mldsa_sig = mldsa_sig;
        bad_mldsa_sig[0] ^= 0x01;
        let bad_mldsa_krsd = SignedRecordBuilder::new(unsigned)
            .add_hybrid_signature(
                crypto_rust_proto::KeyDomain::Rotr,
                &HybridMaterial {
                    ec_public_key: p256_pub_be.as_slice(),
                    mldsa_public_key: mldsa_pk.as_slice(),
                    ec_signature: p256_sig_be.as_slice(),
                    mldsa_signature: bad_mldsa_sig.as_slice(),
                },
            )
            .unwrap()
            .build()
            .unwrap();
        assert!(matches!(
            parse_and_verify_krr(bad_mldsa_krsd.as_bytes()),
            Err(ImgDescError::SignatureVerificationFailed(
                ValidationError::InvalidMldsaSignature
            ))
        ));
    }

    #[test]
    fn test_parse_and_verify_krr_1ofn_continues_past_tampered_first_sigc() {
        let unsigned = RecordBuilder::new()
            .version(2)
            .image_vendor("GOOGLE")
            .image_family("TESTFAM")
            .add_fingerprint(
                crypto_rust_proto::KeyDomain::PayloadProd,
                Algorithm::Mldsa,
                [0xBB; 32],
            )
            .build_unsigned()
            .unwrap();
        let krot_bytes = unsigned.as_bytes();
        let krot_sha384 = sha384(krot_bytes).unwrap();

        let mut ec_priv = [0u8; 48];
        ec_priv[47] = 29;
        let ((r_le, s_le), (x_le, y_le)) = p384_sign(&ec_priv, &krot_sha384).unwrap();
        let (mldsa_pk, mldsa_sig) = mldsa44_sign_imgd(&[0x55u8; 32], krot_bytes).unwrap();

        let make_m4p3 = |r: [u8; 48], s: [u8; 48], m_sig: [u8; 2420]| {
            let proto = protobuf::proto!(crypto_rust_proto::SignatureContainer {
                public_key: crypto_rust_proto::PublicKey {
                    key_domain: crypto_rust_proto::KeyDomain::Rotr,
                    hybrid_p384_mldsa: crypto_rust_proto::HybridP384MlDsa44PublicMaterial {
                        x: x_le.to_vec(),
                        y: y_le.to_vec(),
                        mldsa: mldsa_pk.to_vec(),
                    },
                },
                signature: crypto_rust_proto::Signature {
                    hybrid_p384_mldsa: crypto_rust_proto::HybridP384MlDsa44Signature {
                        r: r.to_vec(),
                        s: s.to_vec(),
                        mldsa: m_sig.to_vec(),
                    },
                },
            });
            openprot_tlv_proto_conv::message_to_tlv(
                key_rotation_descriptor::descriptor_set(),
                &proto,
            )
            .unwrap()
        };

        let mut bad_r = r_le;
        bad_r[0] ^= 0x01;
        let mut bad_mldsa = mldsa_sig;
        bad_mldsa[0] ^= 0x01;

        let valid_words = make_m4p3(r_le, s_le, mldsa_sig);
        let bad_ec_words = make_m4p3(bad_r, s_le, mldsa_sig);
        let bad_mldsa_words = make_m4p3(r_le, s_le, bad_mldsa);

        let mut fp_input = Vec::with_capacity(96 + 1312);
        fp_input.extend_from_slice(&x_le);
        fp_input.extend_from_slice(&y_le);
        fp_input.extend_from_slice(&mldsa_pk);
        let rotr_fp = sha256(&fp_input);

        let krot_data = TlvData::overlay_bytes(krot_bytes).unwrap();
        let krot_item = krot_data
            .iter::<proto::key_rotation::Descriptor>()
            .next()
            .unwrap();
        let build_krsd = |sigcs: &[&[u32]]| {
            let mut buf = vec![0u32; 4096];
            let (_, mut krsd) =
                TlvBuilder::new::<proto::key_rotation::SignedDescriptor>(&mut buf).unwrap();
            krsd.add_copy(&krot_item).unwrap();
            for words in sigcs {
                let item = TlvData::overlay(words)
                    .iter::<proto::crypto::SignatureContainer>()
                    .next()
                    .unwrap();
                krsd.add_copy(&item).unwrap();
            }
            krsd.finish().into_bytes(&buf).unwrap().to_vec()
        };

        // 1st M4P3 ROTR SIGC tampered (ECDSA) + 2nd valid pinned M4P3 ROTR SIGC -> PASSES!
        let krsd_bad_ec_first = build_krsd(&[&bad_ec_words, &valid_words]);
        assert_eq!(
            parse_and_verify_krr_with_pin(&krsd_bad_ec_first, Some(&rotr_fp))
                .unwrap()
                .trust_mode(),
            KrrTrustMode::KrsdRotrPinned
        );

        // 1st M4P3 ROTR SIGC tampered (ML-DSA) + 2nd valid pinned M4P3 ROTR SIGC -> PASSES!
        let krsd_bad_mldsa_first = build_krsd(&[&bad_mldsa_words, &valid_words]);
        assert_eq!(
            parse_and_verify_krr_with_pin(&krsd_bad_mldsa_first, Some(&rotr_fp))
                .unwrap()
                .trust_mode(),
            KrrTrustMode::KrsdRotrPinned
        );

        // Concrete verification failure takes precedence over UnsupportedCryptoAlgorithm.
        let p384_proto = protobuf::proto!(crypto_rust_proto::SignatureContainer {
            public_key: crypto_rust_proto::PublicKey {
                key_domain: crypto_rust_proto::KeyDomain::Rotr,
                p384: crypto_rust_proto::P384PublicMaterial {
                    x: x_le.to_vec(),
                    y: y_le.to_vec(),
                },
            },
            signature: crypto_rust_proto::Signature {
                p384: crypto_rust_proto::P384Signature {
                    r: r_le.to_vec(),
                    s: s_le.to_vec(),
                },
            },
        });
        let p384_words = openprot_tlv_proto_conv::message_to_tlv(
            key_rotation_descriptor::descriptor_set(),
            &p384_proto,
        )
        .unwrap();
        let krsd_unsup_then_bad = build_krsd(&[&p384_words, &bad_ec_words]);
        assert!(matches!(
            parse_and_verify_krr(&krsd_unsup_then_bad),
            Err(ImgDescError::SignatureVerificationFailed(
                ValidationError::InvalidEcdsaSignature
            ))
        ));
    }

    #[test]
    fn test_scan_flash_prefers_bound_imgd_and_requires_imgd_first_in_imgc() {
        let mut buf = vec![0u32; 256];
        let (imgd_data, mut imgd) =
            TlvBuilder::new::<proto::imgdesc::ImageDescriptor>(&mut buf).unwrap();
        imgd_data.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd_data.descriptor_offset = 0x0001_0000;
        let vers = imgd.add::<proto::imgdesc::PayloadVersion>().unwrap();
        vers.security_version = 1;
        vers.image_vendor.name = *b"GOOGLE\0\0";
        vers.image_family.name = *b"TESTFAM\0";
        vers.image_domain = proto::imgdesc::ImageDomain::PROD;
        let reg = imgd.add::<proto::imgdesc::Region>().unwrap();
        reg.name = *b"IMGDESC\0";
        reg.offset = 0x0001_0000;
        reg.size = 0x0001_0000;
        reg.version = 1;
        let imgd_bytes = imgd.finish().into_bytes(&buf).unwrap().to_vec();

        let mut flash = vec![0xFFu8; 0x2_0000];
        // Place a relocated decoy copy at offset 0 (bound to 0x10000) and real copy at 0x10000.
        flash[..imgd_bytes.len()].copy_from_slice(&imgd_bytes);
        flash[0x1_0000..0x1_0000 + imgd_bytes.len()].copy_from_slice(&imgd_bytes);

        let (found_off, found_bytes) = scan_flash_for_imgdesc(&flash).unwrap();
        assert_eq!(found_off, 0x1_0000);
        assert_eq!(found_bytes, imgd_bytes.as_slice());
        assert_eq!(
            try_extract_imgc_or_imgd_at(&flash[0x1_0000..]),
            Some(imgd_bytes.as_slice())
        );

        // An IMGC with an unknown child BEFORE IMGD must be rejected (matches streaming.rs).
        let mut bad_imgc_words = vec![
            proto::imgdesc::ImageDescriptorContainer::TAG,
            (3 + imgd_bytes.len() / 4) as u32,
            u32::from_le_bytes(*b"UNKN"),
            1,
            0xdead_beef,
        ];
        for chunk in imgd_bytes.as_chunks::<4>().0 {
            bad_imgc_words.push(u32::from_le_bytes(*chunk));
        }
        assert!(try_extract_imgc_or_imgd_at(bad_imgc_words.as_bytes()).is_none());
    }

    #[test]
    fn test_standalone_preserves_caller_validation_offset_and_flash_size() {
        let imgc_bytes = build_signed_primary_imgc(
            0x0002_0000,
            &[(b"IMGDESC\0", 0x0002_0000, 0x0001_0000, 0, false, true)],
            None,
            17,
            0x44,
        );
        // Caller specifies expected_descriptor_offset = 0x1_0000 via opts.validation: must fail!
        let err = verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: &imgc_bytes,
            image_bytes: None,
            krr_bytes: None,
            expected_rotr_fingerprint: None,
            offset: None,
            flash_size: None,
            boot_only: false,
            validation: ValidationOptions::for_flash(0x0001_0000, 0x0040_0000),
        })
        .unwrap_err();
        assert!(
            format!("{err:?}").contains("DescriptorOffsetMismatch"),
            "{err:?}"
        );

        // Matching offset + out-of-bounds flash_size in opts.validation must also fail!
        let err_oob = verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: &imgc_bytes,
            image_bytes: None,
            krr_bytes: None,
            expected_rotr_fingerprint: None,
            offset: None,
            flash_size: None,
            boot_only: false,
            validation: ValidationOptions::for_flash(0x0002_0000, 0x0002_8000),
        })
        .unwrap_err();
        assert!(
            format!("{err_oob:?}").contains("RegionOutOfBounds"),
            "{err_oob:?}"
        );
    }

    #[test]
    fn test_autoscan_aborts_on_slot0_tamper_and_prioritizes_aligned_primary_over_decoy() {
        let mut flash = vec![0xFFu8; 0x3_0000];
        flash[0x0000..0x1_0000].fill(0x41);

        // Slot 0 at 0x1_0000 measures 0x0000..0x1_0000.
        let slot0_imgc = build_signed_primary_imgc(
            0x0001_0000,
            &[
                (b"RO_BOOT\0", 0x0000_0000, 0x0001_0000, 1, true, true),
                (b"IMGDESC\0", 0x0001_0000, 0x0001_0000, 0, false, true),
            ],
            Some(&flash),
            21,
            0x51,
        );
        // Slot 1 at 0x2_0000 only declares an unmeasured region at 0x2_0000..0x3_0000.
        let slot1_imgc = build_signed_primary_imgc(
            0x0002_0000,
            &[(b"IMGDESC\0", 0x0002_0000, 0x0001_0000, 0, false, true)],
            Some(&flash),
            22,
            0x52,
        );

        flash[0x1_0000..0x1_0000 + slot0_imgc.len()].copy_from_slice(&slot0_imgc);
        flash[0x2_0000..0x2_0000 + slot1_imgc.len()].copy_from_slice(&slot1_imgc);

        // Tamper with measured RO_BOOT at 0x0000: auto-scan MUST fail with RegionHashMismatch
        // instead of falling through to slot 1!
        let mut tampered_flash = flash.clone();
        tampered_flash[0x0010] ^= 0xFF;
        let err = verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: &tampered_flash,
            image_bytes: None,
            krr_bytes: None,
            expected_rotr_fingerprint: None,
            offset: None,
            flash_size: None,
            boot_only: false,
            validation: ValidationOptions::default(),
        })
        .unwrap_err();
        assert!(format!("{err:?}").contains("RegionHashMismatch"), "{err:?}");

        // Place an unaligned 4 KiB decoy IMGC at 0x0000_1000 ahead of the real 64 KiB
        // descriptor at 0x0001_0000: real 64 KiB primary must run first and report
        // RegionHashMismatch (never masked by decoy's alignment failure).
        let decoy_imgc = build_signed_primary_imgc(
            0x0000_1000,
            &[(b"DECOY\0\0\0", 0x0000_1000, 0x0000_2000, 0, false, false)],
            None,
            25,
            0x55,
        );
        let mut decoy_flash = tampered_flash;
        decoy_flash[0x1000..0x1000 + decoy_imgc.len()].copy_from_slice(&decoy_imgc);
        let decoy_err = verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: &decoy_flash,
            image_bytes: None,
            krr_bytes: None,
            expected_rotr_fingerprint: None,
            offset: None,
            flash_size: None,
            boot_only: false,
            validation: ValidationOptions::default(),
        })
        .unwrap_err();
        assert!(
            format!("{decoy_err:?}").contains("RegionHashMismatch"),
            "{decoy_err:?}"
        );
    }

    #[test]
    fn test_verify_imgdesc_bytes_m4p3_with_sha384_kfip_and_iddg() {
        let imgc_bytes = build_signed_primary_imgc(
            0x0001_0000,
            &[(b"IMGDESC\0", 0x0001_0000, 0x0001_0000, 0, false, true)],
            None,
            23,
            0x7A,
        );
        let imgc_tlv = TlvData::overlay_bytes(&imgc_bytes).unwrap();
        let imgc = imgc_tlv
            .iter::<proto::imgdesc::ImageDescriptorContainer>()
            .next()
            .unwrap();
        let imgd = imgc.descriptor().unwrap();
        let imgd_sha384 = sha384(imgd.container.as_bytes()).unwrap();
        let pkey = imgc.signature().next().unwrap().public_key().unwrap();
        let km = pkey.key_material().unwrap();
        let kfip_sha384 = sha384(openprot_imgdesc::pkey_material_bytes(&km)).unwrap();

        // Build a KROT with Sha2_384 KFIP for M4P3:
        let krot_kfip_proto = protobuf::proto!(key_rotation_rust_proto::Descriptor {
            version: 2,
            image_vendor: identity_rust_proto::ImageVendor { name: "GOOGLE" },
            image_family: identity_rust_proto::ImageFamily { name: "TESTFAM" },
            fingerprint: [crypto_rust_proto::KeyFingerprint {
                key_domain: crypto_rust_proto::KeyDomain::PayloadProd,
                hybrid_p384_mldsa: crypto_rust_proto::HybridP384MlDsa44Fingerprint {
                    sha2_384: crypto_rust_proto::Sha2_384Digest {
                        data: kfip_sha384.to_vec(),
                    },
                },
            }],
        });
        let krot_kfip_words = openprot_tlv_proto_conv::message_to_tlv(
            key_rotation_descriptor::descriptor_set(),
            &krot_kfip_proto,
        )
        .unwrap();
        let kfip_report = verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: &imgc_bytes,
            image_bytes: None,
            krr_bytes: Some(krot_kfip_words.as_bytes()),
            expected_rotr_fingerprint: None,
            offset: None,
            flash_size: None,
            boot_only: false,
            validation: ValidationOptions::default(),
        })
        .unwrap();
        assert_eq!(kfip_report.krr_trust_mode, Some(KrrTrustMode::KrotUnsigned));
        assert_eq!(kfip_report.verified_key_index, 0);
        assert!(
            kfip_report.to_string().contains("UNSIGNED"),
            "{kfip_report}"
        );

        // Build a KROT with Sha2_384 IDDG (no KFIP):
        let krot_iddg_proto = protobuf::proto!(key_rotation_rust_proto::Descriptor {
            version: 2,
            image_vendor: identity_rust_proto::ImageVendor { name: "GOOGLE" },
            image_family: identity_rust_proto::ImageFamily { name: "TESTFAM" },
            img_descriptor_digest: [key_rotation_rust_proto::ImgDescriptorDigest {
                sha2_384: crypto_rust_proto::Sha2_384Digest {
                    data: imgd_sha384.to_vec(),
                },
            }],
        });
        let krot_iddg_words = openprot_tlv_proto_conv::message_to_tlv(
            key_rotation_descriptor::descriptor_set(),
            &krot_iddg_proto,
        )
        .unwrap();
        let iddg_report = verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: &imgc_bytes,
            image_bytes: None,
            krr_bytes: Some(krot_iddg_words.as_bytes()),
            expected_rotr_fingerprint: None,
            offset: None,
            flash_size: None,
            boot_only: false,
            validation: ValidationOptions::default(),
        })
        .unwrap();
        assert_eq!(iddg_report.krr_trust_mode, Some(KrrTrustMode::KrotUnsigned));
        assert_eq!(iddg_report.verified_key_index, u16::MAX);
    }

    #[test]
    fn test_autoscan_4b_sub_descriptor_region_hash_mismatch_not_masked_by_aligned_err() {
        let mut flash = vec![0xFFu8; 0x3_0000];
        flash[0x0000..0x1000].fill(0x41);

        // Place an aligned primary IMGC at 0x1_0000 whose signature is tampered, so the
        // aligned pass records `aligned_err = InvalidEcdsaSignature`.
        let mut bad_primary = build_signed_primary_imgc(
            0x0001_0000,
            &[(b"IMGDESC\0", 0x0001_0000, 0x0001_0000, 0, false, true)],
            None,
            31,
            0x61,
        );
        // Flip the last byte inside the SIGC payload (ML-DSA or EC signature bytes).
        let last_idx = bad_primary.len() - 1;
        bad_primary[last_idx] ^= 0xFF;
        flash[0x1_0000..0x1_0000 + bad_primary.len()].copy_from_slice(&bad_primary);

        // Build a cryptographically valid 4-byte-aligned SubImgDescriptor at 0x2004 measuring
        // [0x0000..0x1000], then tamper with [0x0000..0x1000].
        let mut imgd_buf = vec![0u32; 512];
        let (imgd_data, mut imgd) =
            TlvBuilder::new::<proto::imgdesc::ImageDescriptor>(&mut imgd_buf).unwrap();
        imgd_data.identifier = *SUB_IMG_DESCRIPTOR_MAGIC;
        imgd_data.descriptor_offset = 0x0000_2004;
        let vers = imgd.add::<proto::imgdesc::PayloadVersion>().unwrap();
        vers.security_version = 1;
        vers.image_vendor.name = *b"GOOGLE\0\0";
        vers.image_family.name = *b"SUBFAM\0\0";
        vers.image_domain = proto::imgdesc::ImageDomain::PROD;
        let r0 = imgd.add::<proto::imgdesc::Region>().unwrap();
        r0.name = *b"SUBCODE\0";
        r0.offset = 0x0000_0000;
        r0.size = 0x0000_1000;
        r0.measurement_group = 1;
        r0.version = 1;
        r0.flags = proto::imgdesc::RegionFlags::new().with_measure(true);
        let r1 = imgd.add::<proto::imgdesc::Region>().unwrap();
        r1.name = *b"SUBDESC\0";
        r1.offset = 0x0000_2000;
        r1.size = 0x0000_2000;
        r1.version = 1;
        let digest = sha256(&flash[0x0000..0x1000]);
        imgd.add_in::<proto::imgdesc::Measurement, _>(|m, mb| {
            m.measurement_group = 1;
            let d = mb.add::<proto::crypto::Sha2_256Digest>()?;
            d.data = digest;
            Ok(())
        })
        .unwrap();
        let sub_imgd_bytes = imgd.finish().into_bytes(&imgd_buf).unwrap().to_vec();
        let (pk, sig) = mldsa44_sign_imgd(&[0x62u8; 32], &sub_imgd_bytes).unwrap();
        let mut sub_imgc_buf = vec![0u32; 2048];
        let (_, mut sub_imgc) =
            TlvBuilder::new::<proto::imgdesc::ImageDescriptorContainer>(&mut sub_imgc_buf).unwrap();
        let sub_imgd_tlv = TlvData::overlay_bytes(&sub_imgd_bytes).unwrap();
        let sub_imgd_item = sub_imgd_tlv
            .iter::<proto::imgdesc::ImageDescriptor>()
            .next()
            .unwrap();
        sub_imgc.add_copy(&sub_imgd_item).unwrap();
        sub_imgc
            .add_in::<proto::crypto::SignatureContainer, _>(|_, sigc| {
                sigc.add_in::<proto::crypto::PublicKey, _>(|p, pkey| {
                    p.key_domain = proto::crypto::KeyDomain::PAYLOAD_PROD;
                    let mat = pkey.add::<proto::crypto::MlDsa44PublicMaterial>()?;
                    mat.mldsa = pk;
                    Ok(())
                })?;
                sigc.add_in::<proto::crypto::Signature, _>(|_, sign| {
                    let s = sign.add::<proto::crypto::MlDsa44Signature>()?;
                    s.mldsa = sig;
                    Ok(())
                })?;
                Ok(())
            })
            .unwrap();
        let sub_imgc_bytes = sub_imgc
            .finish()
            .into_bytes(&sub_imgc_buf)
            .unwrap()
            .to_vec();
        flash[0x2004..0x2004 + sub_imgc_bytes.len()].copy_from_slice(&sub_imgc_bytes);

        // Tamper measured SUBCODE region: 4-byte fallback must surface RegionHashMismatch
        // rather than masking it behind the aligned candidate's signature failure.
        flash[0x0010] ^= 0xFF;
        let opts = ValidationOptions {
            allow_sub_image_descriptor: true,
            ..ValidationOptions::default()
        };
        let err = verify_imgdesc_bytes(&VerifyOptions {
            file_bytes: &flash,
            image_bytes: None,
            krr_bytes: None,
            expected_rotr_fingerprint: None,
            offset: None,
            flash_size: None,
            boot_only: false,
            validation: opts,
        })
        .unwrap_err();
        assert!(
            matches!(
                err,
                ImgDescError::Validation(ValidationError::RegionHashMismatch { group: 1 })
            ),
            "expected RegionHashMismatch from 4-byte fallback, got: {err:?}"
        );
    }
}
