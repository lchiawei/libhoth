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

//! `#![no_std]`, zero-allocation streaming engine for `ImageDescriptorContainer`
//! (`IMGC`) validation and `KeyRotationRecord` (`KROT`) authorization.
//!
//! Operates over any random-access [`DescriptorSource`] (such as an external SPI flash
//! driver or an in-memory [`SliceSource`]) using caller-supplied scratch buffers so that
//! both constrained target firmware and host tooling execute the exact same parser and
//! authorization state machine.

use crate::DescriptorVerifier;
use crate::ImgDescCrypto;
use crate::MAX_FIRMWARE_IMGD_SIZE_BYTES;
use crate::MeasurementScope;
use crate::RegionHasher;
use crate::StructureValidator;
use crate::ValidationError;
use crate::compute_imgd_digest;
use crate::constant_time_eq_48;
use crate::key_domain_allowed;
use crate::pkey_material_bytes;
use crate::validator::MAX_UNKNOWN_CHILDREN;
use crate::validator::check_header_no_padding;
use crate::validator::expected_pkey_leaf_word_len;
use crate::validator::expected_sign_leaf_word_len;
use crate::validator::expected_sign_tag_for_pkey_tag;
use crate::validator::parse_and_validate_sigc;
use crate::validator::parse_single_root_words;
use crate::validator::pkey_material_tag;
use crate::validator::validate_pkey_item;
use crate::verify_all_measurements;
use crypto_tlv::HybridP384MlDsa44PublicMaterial;
use crypto_tlv::HybridP384MlDsa44Signature;
use crypto_tlv::KeyDomain;
use crypto_tlv::KeyFingerprint;
use crypto_tlv::PublicKey;
use crypto_tlv::PublicKeyExt;
use crypto_tlv::PublicKeyKeyMaterial;
use crypto_tlv::Sha2_256Digest;
use crypto_tlv::Sha2_384Digest;
use crypto_tlv::Signature;
use crypto_tlv::SignatureContainer;
use crypto_tlv::SignatureContainerExt;
use imgdesc_tlv::ImageDescriptor;
use imgdesc_tlv::ImageDescriptorContainer;
use imgdesc_tlv::ImageDescriptorExt;
use imgdesc_tlv::ImageDomain;
use key_rotation_tlv::Descriptor as KeyRotationRecord;
use key_rotation_tlv::DescriptorExt as KeyRotationRecordExt;
use key_rotation_tlv::ImgDescriptorDigestExt;
use openprot_fingerprints::constant_time_eq_32;
use openprot_sha256_sw::sha256;
use openprot_tlv::TlvAny;
use openprot_tlv::TlvData;
use openprot_tlv::TlvHeader;
use openprot_tlv::TlvItem;
use openprot_tlv::TlvObject;
use openprot_tlv::TlvQuery;
use openprot_tlv::word_size_of;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

/// Streaming work-tail scratch budget in 32-bit words (`4 KiB`; fits `M4P3` `SIGC` and
/// `2 KiB KROT + M4P3 PKEY`).
pub const SIGC_WORK_WORDS: usize = 1024;

/// Earl Grey target firmware `IMGD` buffer budget in 32-bit words (`512` words = `2 KiB`).
pub const MAX_FIRMWARE_IMGD_WORDS: usize = MAX_FIRMWARE_IMGD_SIZE_BYTES / 4;

/// Combined Earl Grey target firmware validation scratch buffer in 32-bit words
/// (`512` words `IMGD` + `1,024` words `SIGC`/`KROT` work tail = `6 KiB`).
pub const VALIDATION_SCRATCH_WORDS: usize = MAX_FIRMWARE_IMGD_WORDS + SIGC_WORK_WORDS;

/// Default capacity hint for streamed `SIGC` span and authorization tables.
pub const MAX_STREAMED_SIGCS: usize = 16;

/// Maximum number of unknown forward-compatible child TLVs permitted inside an `IMGC` container
/// (bounds external flash I/O amplification against malformed containers).
pub const MAX_UNKNOWN_IMGC_CHILDREN: usize = MAX_UNKNOWN_CHILDREN;

/// Maximum number of unknown forward-compatible child TLVs permitted inside a `SIGC` container.
pub const MAX_UNKNOWN_SIGC_CHILDREN: usize = MAX_UNKNOWN_CHILDREN;

const IMGC_PREFIX_WORDS: usize =
    word_size_of::<TlvHeader>() + word_size_of::<ImageDescriptorContainer>();
const SIGC_PREFIX_WORDS: usize = word_size_of::<TlvHeader>() + word_size_of::<SignatureContainer>();
const PKEY_PREFIX_WORDS: usize = word_size_of::<TlvHeader>() + word_size_of::<PublicKey>();
const SIGN_PREFIX_WORDS: usize = word_size_of::<TlvHeader>() + word_size_of::<Signature>();
const M4P3_PKEY_WORDS: usize = PKEY_PREFIX_WORDS
    + word_size_of::<TlvHeader>()
    + word_size_of::<HybridP384MlDsa44PublicMaterial>();
const M4P3_SIGN_WORDS: usize =
    SIGN_PREFIX_WORDS + word_size_of::<TlvHeader>() + word_size_of::<HybridP384MlDsa44Signature>();
const M4P3_SIGC_WORDS: usize = SIGC_PREFIX_WORDS + M4P3_PKEY_WORDS + M4P3_SIGN_WORDS;

const _: () = {
    assert!(MAX_FIRMWARE_IMGD_SIZE_BYTES.is_multiple_of(4));
    assert!(512 + M4P3_PKEY_WORDS <= SIGC_WORK_WORDS);
    assert!(M4P3_SIGC_WORDS <= SIGC_WORK_WORDS);
    assert!(VALIDATION_SCRATCH_WORDS == MAX_FIRMWARE_IMGD_WORDS + SIGC_WORK_WORDS);
    // Tag parity between `PublicKey` material leaves and zero-sized `KFIP` wrappers allows
    // tag-based digest extraction without 11-way monomorphization.
    use crypto_tlv as ct;
    assert!(ct::P256PublicMaterial::TAG == ct::P256Fingerprint::TAG);
    assert!(ct::SlhDsaPublicMaterial::TAG == ct::SlhDsaFingerprint::TAG);
    assert!(ct::MlDsa44PublicMaterial::TAG == ct::MlDsa44Fingerprint::TAG);
    assert!(ct::HybridP256SlhDsaPublicMaterial::TAG == ct::HybridP256SlhDsaFingerprint::TAG);
    assert!(ct::HybridP256MlDsa44PublicMaterial::TAG == ct::HybridP256MlDsa44Fingerprint::TAG);
    assert!(ct::P384PublicMaterial::TAG == ct::P384Fingerprint::TAG);
    assert!(ct::HybridP384SlhDsaPublicMaterial::TAG == ct::HybridP384SlhDsaFingerprint::TAG);
    assert!(ct::HybridP384MlDsa44PublicMaterial::TAG == ct::HybridP384MlDsa44Fingerprint::TAG);
    assert!(ct::Rsa2048PublicMaterial::TAG == ct::Rsa2048Fingerprint::TAG);
    assert!(ct::Rsa3072PublicMaterial::TAG == ct::Rsa3072Fingerprint::TAG);
    assert!(ct::Rsa4096PublicMaterial::TAG == ct::Rsa4096Fingerprint::TAG);
};

/// Random-access byte source for streaming `ImageDescriptorContainer` (`IMGC`) parsing.
///
/// `#![no_std]` firmware callers must pass concrete types for static dispatch rather than `&dyn`.
///
/// # Implementors
/// - Host tooling and unit tests: [`SliceSource`]
/// - Target firmware: `SpiFlashSource` (external SPI flash adapter)
pub trait DescriptorSource {
    /// Returns the total accessible length of the underlying source in bytes.
    fn total_len(&self) -> usize;

    /// Reads `out.len()` bytes starting at byte `offset` into `out`.
    fn read_at(&self, offset: usize, out: &mut [u8]) -> Result<(), ValidationError>;
}

/// In-memory byte-slice implementation of [`DescriptorSource`].
#[derive(Debug, Clone, Copy)]
pub struct SliceSource<'a>(pub &'a [u8]);

impl DescriptorSource for SliceSource<'_> {
    #[inline]
    fn total_len(&self) -> usize {
        self.0.len()
    }

    #[inline]
    fn read_at(&self, offset: usize, out: &mut [u8]) -> Result<(), ValidationError> {
        let end = offset
            .checked_add(out.len())
            .ok_or(ValidationError::FlashReadError)?;
        let src = self
            .0
            .get(offset..end)
            .ok_or(ValidationError::FlashReadError)?;
        for (d, s) in out.iter_mut().zip(src.iter()) {
            *d = *s;
        }
        Ok(())
    }
}

/// Compact flash/source byte span for a validated `SignatureContainer` (`SIGC`) and its
/// embedded `PublicKey` (`PKEY`).
///
/// Ordered `(u32, u32, u16, u16)` for an explicit 12-byte footprint without relying on field reordering.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SigcSpan {
    pub sigc_offset: u32,
    pub pkey_offset: u32,
    pub sigc_words: u16,
    pub pkey_words: u16,
}

/// Compact authorization record linking a `SIGC` index to its matched `KROT` `KFIP` index
/// (or `u16::MAX` when authorized solely via `KROT.IDDG`) and the `SHA-256` digest of its
/// validated `PKEY` TLV container bytes to prevent external-bus TOCTOU substitution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuthorizedSigc {
    pub sigc_idx: u8,
    pub key_index: u16,
    pub pkey_sha256: [u8; 32],
}

/// Cryptographic key algorithm family for a verified `PublicKey` (`PKEY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VerifiedKeyType {
    MlDsa44 = 1,
    HybridP384MlDsa44 = 2,
}

/// Compact in-RAM summary of the winning `PKEY` captured during Pass 3 signature verification
/// so callers can cache authorization metadata without a fourth external flash read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedKeySummary {
    pub key_domain: KeyDomain,
    pub key_type: VerifiedKeyType,
    pub sha256_fingerprint: [u8; 32],
}

/// Extracts a [`VerifiedKeySummary`] from a structurally validated `PublicKey` (`PKEY`).
pub fn summarize_pkey(pkey: &TlvItem<'_, PublicKey>) -> Option<VerifiedKeySummary> {
    let km = pkey.key_material()?;
    let key_type = match km {
        PublicKeyKeyMaterial::Mldsa(_) => VerifiedKeyType::MlDsa44,
        PublicKeyKeyMaterial::HybridP384Mldsa(_) => VerifiedKeyType::HybridP384MlDsa44,
        _ => return None,
    };
    Some(VerifiedKeySummary {
        key_domain: pkey.data.key_domain,
        key_type,
        sha256_fingerprint: sha256(pkey_material_bytes(&km)),
    })
}

/// Result metadata produced by streaming `SIGC` and `KROT` verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedSigcInfo {
    /// Zero-based index of the verified `SIGC` within the container.
    pub sigc_idx: usize,
    /// Zero-based `KROT` `KFIP` index, or `u16::MAX` for `IDDG`-only or self-consistent mode.
    pub key_index: u16,
    /// `SHA-256(IMGD)` digest over the complete `IMGD` TLV container bytes.
    pub imgd_digest: [u8; 32],
    /// `SHA-256(PKEY)` digest over the complete verified `PKEY` TLV container bytes.
    pub pkey_sha256: [u8; 32],
    /// Optional `KROT` `LegacyImageFamily` (`LGIF`) value when present.
    pub legacy_image_family: Option<u32>,
    /// In-RAM summary of the verified `PKEY` captured during Pass 3 before `work_buf` is reused.
    ///
    /// Set to `None` when authorization succeeded solely via a `KROT.IDDG` allowlist digest
    /// (`key_index == u16::MAX` in `KROT` mode) so callers never cache an unauthenticated key.
    pub verified_key: Option<VerifiedKeySummary>,
    /// Number of `MEAS` groups verified by `verify_descriptor_streaming` (`0` when measurement
    /// verification is not requested).
    pub verified_measurement_groups: usize,
}

fn read_header_at<S: DescriptorSource + ?Sized>(
    source: &S,
    offset: usize,
) -> Result<TlvHeader, ValidationError> {
    let mut hdr_words = [0_u32; 2];
    source.read_at(offset, hdr_words.as_mut_bytes())?;
    TlvHeader::read_from_bytes(hdr_words.as_bytes())
        .map_err(|_| ValidationError::MalformedTlvStream)
}

fn read_imgc_bounds<S: DescriptorSource + ?Sized>(
    source: &S,
    offset: usize,
) -> Result<(usize, usize), ValidationError> {
    if offset
        .checked_add(IMGC_PREFIX_WORDS * 4)
        .is_none_or(|end| end > source.total_len())
    {
        return Err(ValidationError::MalformedTlvStream);
    }
    let header = read_header_at(source, offset)?;
    check_header_no_padding(&header)?;

    let total_words = 2usize
        .checked_add(usize::from(header.word_len))
        .ok_or(ValidationError::MalformedTlvStream)?;
    let total_bytes = total_words
        .checked_mul(4)
        .ok_or(ValidationError::MalformedTlvStream)?;
    if offset
        .checked_add(total_bytes)
        .is_none_or(|end| end > source.total_len())
    {
        return Err(ValidationError::MalformedTlvStream);
    }
    if header.tag != ImageDescriptorContainer::TAG {
        return Err(ValidationError::MissingImageDescriptor);
    }
    if total_words < IMGC_PREFIX_WORDS.saturating_add(2) {
        return Err(ValidationError::MalformedTlvStream);
    }
    Ok((total_words, total_bytes))
}

fn check_source_child_allow_padding<S: DescriptorSource + ?Sized>(
    source: &S,
    child_offset: usize,
    child_hdr: &TlvHeader,
    child_words: usize,
) -> Result<(), ValidationError> {
    if child_hdr.reserved != 0 || (child_hdr.flags.into_bits() >> 2) != 0 {
        return Err(ValidationError::NonZeroReservedOrFlags);
    }
    if child_hdr.word_len == 0 || child_words < 3 {
        return Err(ValidationError::MalformedTlvStream);
    }
    let pad = usize::from(child_hdr.flags.padding_bytes());
    if pad > 0 {
        let last_word_offset = child_offset
            .checked_add(
                child_words
                    .checked_sub(1)
                    .and_then(|w| w.checked_mul(4))
                    .ok_or(ValidationError::MalformedTlvStream)?,
            )
            .ok_or(ValidationError::MalformedTlvStream)?;
        let mut last_word = [0_u8; 4];
        source.read_at(last_word_offset, &mut last_word)?;
        let unpadded = 4usize
            .checked_sub(pad)
            .ok_or(ValidationError::MalformedTlvStream)?;
        let pad_bytes = last_word
            .get(unpadded..)
            .ok_or(ValidationError::MalformedTlvStream)?;
        if pad_bytes.iter().any(|&b| b != 0) {
            return Err(ValidationError::NonZeroPaddingBytes);
        }
    }
    Ok(())
}

fn read_checked_child_header<S: DescriptorSource + ?Sized>(
    source: &S,
    base_offset: usize,
    rel_words: usize,
    total_words: usize,
) -> Result<(usize, TlvHeader, usize), ValidationError> {
    if total_words.saturating_sub(rel_words) < 2 {
        return Err(ValidationError::MalformedTlvStream);
    }
    let child_offset = base_offset
        .checked_add(
            rel_words
                .checked_mul(4)
                .ok_or(ValidationError::MalformedTlvStream)?,
        )
        .ok_or(ValidationError::MalformedTlvStream)?;
    let child_hdr = read_header_at(source, child_offset)?;
    let child_words = 2usize
        .checked_add(usize::from(child_hdr.word_len))
        .ok_or(ValidationError::MalformedTlvStream)?;
    if rel_words
        .checked_add(child_words)
        .is_none_or(|end| end > total_words)
    {
        return Err(ValidationError::MalformedTlvStream);
    }
    Ok((child_offset, child_hdr, child_words))
}

/// Scans `IMGC` child headers when the first child is not `IMGD` to preserve exact
/// error classification (`OutOfOrderOrInterleavedSubTlv` vs `MissingImageDescriptor` vs
/// child framing errors).
fn classify_non_imgd_first_child<S: DescriptorSource + ?Sized>(
    source: &S,
    offset: usize,
    total_words: usize,
) -> ValidationError {
    fn scan<S: DescriptorSource + ?Sized>(
        source: &S,
        offset: usize,
        total_words: usize,
    ) -> Result<(), ValidationError> {
        let mut rel_words = IMGC_PREFIX_WORDS;
        let mut unknown_count = 0usize;
        while rel_words < total_words {
            let (child_offset, child_hdr, child_words) =
                read_checked_child_header(source, offset, rel_words, total_words)?;
            if child_hdr.tag == ImageDescriptor::TAG {
                return Err(ValidationError::OutOfOrderOrInterleavedSubTlv);
            } else if child_hdr.tag == SignatureContainer::TAG {
                check_header_no_padding(&child_hdr)?;
            } else {
                unknown_count = unknown_count
                    .checked_add(1)
                    .ok_or(ValidationError::MalformedTlvStream)?;
                if unknown_count > MAX_UNKNOWN_IMGC_CHILDREN {
                    return Err(ValidationError::MalformedTlvStream);
                }
                check_source_child_allow_padding(source, child_offset, &child_hdr, child_words)?;
            }
            rel_words = rel_words
                .checked_add(child_words)
                .ok_or(ValidationError::MalformedTlvStream)?;
        }
        Err(ValidationError::MissingImageDescriptor)
    }

    scan(source, offset, total_words)
        .err()
        .unwrap_or(ValidationError::MissingImageDescriptor)
}

fn find_pkey_span_in_sigc(
    sigc: &TlvItem<'_, SignatureContainer>,
    sigc_offset: usize,
) -> Result<(u32, u16), ValidationError> {
    let mut rel_words = SIGC_PREFIX_WORDS;
    for child in TlvData::overlay(sigc.extra).iter::<TlvAny>() {
        let child_words = child.container.as_words().len();
        if child.container.header.tag == PublicKey::TAG {
            let pkey_offset = sigc_offset
                .checked_add(
                    rel_words
                        .checked_mul(4)
                        .ok_or(ValidationError::MalformedTlvStream)?,
                )
                .and_then(|off| u32::try_from(off).ok())
                .ok_or(ValidationError::MalformedTlvStream)?;
            let pkey_words =
                u16::try_from(child_words).map_err(|_| ValidationError::MalformedTlvStream)?;
            return Ok((pkey_offset, pkey_words));
        }
        rel_words = rel_words
            .checked_add(child_words)
            .ok_or(ValidationError::MalformedTlvStream)?;
    }
    Err(ValidationError::MalformedSignatureContainer)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExpectedSignKind {
    Known(u32),
    UnknownOnly,
}

fn expected_sign_kind_for_pkey_tag(tag: Option<u32>) -> Result<ExpectedSignKind, ValidationError> {
    match tag {
        Some(pk_tag) => {
            let sign_tag = expected_sign_tag_for_pkey_tag(pk_tag)
                .ok_or(ValidationError::MalformedSignatureContainer)?;
            Ok(ExpectedSignKind::Known(sign_tag))
        }
        None => Ok(ExpectedSignKind::UnknownOnly),
    }
}

fn validate_oversized_oneof_from_source<S: DescriptorSource + ?Sized>(
    source: &S,
    offset: usize,
    total_words: usize,
    prefix_words: usize,
    expected_leaf_word_len: fn(u32) -> Option<usize>,
) -> Result<Option<u32>, ValidationError> {
    if total_words < prefix_words {
        return Err(ValidationError::MalformedTlvStream);
    }
    let mut rel_words = prefix_words;
    let mut known_count = 0usize;
    let mut unknown_count = 0usize;
    let mut total_count = 0usize;
    let mut found_known_tag: Option<u32> = None;

    while rel_words < total_words {
        let (leaf_offset, leaf_hdr, leaf_words) =
            read_checked_child_header(source, offset, rel_words, total_words)?;
        total_count = total_count
            .checked_add(1)
            .ok_or(ValidationError::MalformedTlvStream)?;
        if let Some(known_word_len) = expected_leaf_word_len(leaf_hdr.tag) {
            check_header_no_padding(&leaf_hdr)?;
            if usize::from(leaf_hdr.word_len) != known_word_len {
                return Err(ValidationError::MalformedTlvStream);
            }
            known_count = known_count
                .checked_add(1)
                .ok_or(ValidationError::MalformedTlvStream)?;
            found_known_tag = Some(leaf_hdr.tag);
        } else {
            unknown_count = unknown_count
                .checked_add(1)
                .ok_or(ValidationError::MalformedTlvStream)?;
            if unknown_count > MAX_UNKNOWN_CHILDREN {
                return Err(ValidationError::MalformedTlvStream);
            }
            check_source_child_allow_padding(source, leaf_offset, &leaf_hdr, leaf_words)?;
        }
        rel_words = rel_words
            .checked_add(leaf_words)
            .ok_or(ValidationError::MalformedTlvStream)?;
    }

    if known_count > 1 || total_count == 0 {
        return Err(ValidationError::MalformedTlvStream);
    }
    Ok(found_known_tag)
}

fn validate_oversized_sigc_from_source<S: DescriptorSource + ?Sized>(
    source: &S,
    sigc_offset: usize,
    sigc_hdr: &TlvHeader,
    sigc_words: usize,
    pkey_work: &mut [u32],
) -> Result<(u32, u16), ValidationError> {
    check_header_no_padding(sigc_hdr)?;
    if sigc_words < SIGC_PREFIX_WORDS {
        return Err(ValidationError::MalformedTlvStream);
    }

    let mut rel_words = SIGC_PREFIX_WORDS;
    let mut pkey_span: Option<(u32, u16)> = None;
    let mut expected_sign_kind: Option<ExpectedSignKind> = None;
    let mut sign_count = 0usize;
    let mut unknown_count = 0usize;
    let mut seen_sign = false;

    while rel_words < sigc_words {
        let (sub_offset, sub_hdr, sub_words) =
            read_checked_child_header(source, sigc_offset, rel_words, sigc_words)?;

        if sub_hdr.tag == PublicKey::TAG {
            if seen_sign || pkey_span.is_some() {
                return Err(ValidationError::MalformedSignatureContainer);
            }
            check_header_no_padding(&sub_hdr)?;
            let found_pk_tag = if sub_words <= pkey_work.len() {
                let pkey_slice = pkey_work
                    .get_mut(..sub_words)
                    .ok_or(ValidationError::MalformedSignatureContainer)?;
                source.read_at(sub_offset, pkey_slice.as_mut_bytes())?;
                let root = parse_single_root_words(pkey_slice)?;
                let pkey = root
                    .cast::<PublicKey>()
                    .ok_or(ValidationError::MalformedTlvStream)?;
                validate_pkey_item(&pkey)?;
                pkey.key_material().map(|km| pkey_material_tag(&km))
            } else {
                validate_oversized_oneof_from_source(
                    source,
                    sub_offset,
                    sub_words,
                    PKEY_PREFIX_WORDS,
                    expected_pkey_leaf_word_len,
                )?
            };
            expected_sign_kind = Some(expected_sign_kind_for_pkey_tag(found_pk_tag)?);
            let pkey_off_u32 =
                u32::try_from(sub_offset).map_err(|_| ValidationError::MalformedTlvStream)?;
            let pkey_w_u16 =
                u16::try_from(sub_words).map_err(|_| ValidationError::MalformedTlvStream)?;
            pkey_span = Some((pkey_off_u32, pkey_w_u16));
        } else if sub_hdr.tag == Signature::TAG {
            check_header_no_padding(&sub_hdr)?;
            if sign_count > 0 {
                return Err(ValidationError::MalformedSignatureContainer);
            }
            seen_sign = true;
            sign_count = 1;
            let found_sign_tag = validate_oversized_oneof_from_source(
                source,
                sub_offset,
                sub_words,
                SIGN_PREFIX_WORDS,
                expected_sign_leaf_word_len,
            )?;
            match (expected_sign_kind, found_sign_tag) {
                (Some(ExpectedSignKind::Known(exp_tag)), Some(actual_tag))
                    if exp_tag == actual_tag => {}
                (Some(ExpectedSignKind::UnknownOnly), None) => {}
                _ => return Err(ValidationError::MalformedSignatureContainer),
            }
        } else {
            unknown_count = unknown_count
                .checked_add(1)
                .ok_or(ValidationError::MalformedSignatureContainer)?;
            if unknown_count > MAX_UNKNOWN_SIGC_CHILDREN {
                return Err(ValidationError::MalformedSignatureContainer);
            }
            check_source_child_allow_padding(source, sub_offset, &sub_hdr, sub_words)?;
        }

        rel_words = rel_words
            .checked_add(sub_words)
            .ok_or(ValidationError::MalformedTlvStream)?;
    }

    if sign_count != 1 {
        return Err(ValidationError::MalformedSignatureContainer);
    }
    pkey_span.ok_or(ValidationError::MalformedSignatureContainer)
}

fn peek_imgd_in_imgc<S: DescriptorSource + ?Sized>(
    source: &S,
    offset: usize,
) -> Result<(usize, usize, usize, usize), ValidationError> {
    let (total_words, total_bytes) = read_imgc_bounds(source, offset)?;
    let imgd_offset = offset
        .checked_add(IMGC_PREFIX_WORDS * 4)
        .ok_or(ValidationError::MalformedTlvStream)?;
    let imgd_hdr = read_header_at(source, imgd_offset)?;
    if imgd_hdr.tag != ImageDescriptor::TAG {
        return Err(classify_non_imgd_first_child(source, offset, total_words));
    }
    check_header_no_padding(&imgd_hdr)?;
    let imgd_words = 2usize
        .checked_add(usize::from(imgd_hdr.word_len))
        .ok_or(ValidationError::MalformedTlvStream)?;
    if IMGC_PREFIX_WORDS
        .checked_add(imgd_words)
        .is_none_or(|end| end > total_words)
    {
        return Err(ValidationError::MalformedTlvStream);
    }
    Ok((total_words, total_bytes, imgd_offset, imgd_words))
}

/// Peeks the 8-byte `IMGC` and `IMGD` headers at `offset` in `source` and returns the
/// total word length of the inner `IMGD` (`2 + imgd_hdr.word_len`).
///
/// Host callers use this helper to allocate an exact-sized `imgd_buf` without enforcing a
/// fixed firmware size ceiling.
pub fn peek_streamed_imgd_words<S: DescriptorSource + ?Sized>(
    source: &S,
    offset: usize,
) -> Result<usize, ValidationError> {
    let (_, _, _, imgd_words) = peek_imgd_in_imgc(source, offset)?;
    Ok(imgd_words)
}

/// Streams and validates the `IMGC` header and inner `IMGD` at `offset` into `imgd_buf`,
/// returning `(imgd, total_words, imgd_words)`.
pub fn stream_and_validate_imgd_prefix<'a, S, V>(
    source: &S,
    offset: usize,
    validator: &V,
    imgd_buf: &'a mut [u32],
) -> Result<(TlvItem<'a, ImageDescriptor>, usize, usize), ValidationError>
where
    S: DescriptorSource + ?Sized,
    V: StructureValidator,
{
    let (total_words, total_bytes, imgd_offset, imgd_words) = peek_imgd_in_imgc(source, offset)?;

    let options = validator.validation_options();
    if !options.has_valid_alignments() {
        return Err(ValidationError::InvalidValidationOptions);
    }
    let imgd_bytes = imgd_words
        .checked_mul(4)
        .ok_or(ValidationError::MalformedTlvStream)?;
    if let Some(max_bytes) = options.max_imgd_bytes
        && imgd_bytes > max_bytes
    {
        return Err(ValidationError::DescriptorTooLarge);
    }
    let imgd_slice = imgd_buf
        .get_mut(..imgd_words)
        .ok_or(ValidationError::DescriptorTooLarge)?;
    source.read_at(imgd_offset, imgd_slice.as_mut_bytes())?;

    let total_bytes_u32 =
        u32::try_from(total_bytes).map_err(|_| ValidationError::MalformedTlvStream)?;
    let imgd =
        validator.parse_and_validate_descriptor(imgd_slice.as_bytes(), Some(total_bytes_u32))?;
    Ok((imgd, total_words, imgd_words))
}

/// Streams and structurally validates an `ImageDescriptorContainer` (`IMGC`) at `offset` in
/// `source` without capping the total `IMGC` container size.
///
/// Reads and validates the inner `IMGD` into `imgd_buf`, then streams and validates every
/// `SIGC` (including oversized `SIGC` and `PKEY` entries larger than `work_buf`) and unknown
/// forward-compatible child TLV using `work_buf`, recording validated `SIGC` spans into
/// `out_spans`.
///
/// # Caller Precondition
/// Callers verifying a descriptor stored at a known flash offset must set
/// `ValidationOptions::expected_descriptor_offset = Some(offset_u32)` (for example via
/// [`crate::ValidationOptions::for_flash`] or [`crate::ValidationOptions::earlgrey_for_flash`])
/// so `IMGD.descriptor_offset` is cryptographically bound to the actual storage offset.
pub fn stream_and_validate_imgc<'a, S, V>(
    source: &S,
    offset: usize,
    validator: &V,
    imgd_buf: &'a mut [u32],
    work_buf: &mut [u32],
    out_spans: &mut [SigcSpan],
) -> Result<(TlvItem<'a, ImageDescriptor>, usize), ValidationError>
where
    S: DescriptorSource + ?Sized,
    V: StructureValidator,
{
    let (imgd, total_words, imgd_words) =
        stream_and_validate_imgd_prefix(source, offset, validator, imgd_buf)?;

    let mut sigc_count = 0usize;
    let mut unknown_count = 0usize;
    let mut seen_non_imgd = false;
    let mut rel_words = IMGC_PREFIX_WORDS
        .checked_add(imgd_words)
        .ok_or(ValidationError::MalformedTlvStream)?;

    while rel_words < total_words {
        let (child_offset, child_hdr, child_words) =
            read_checked_child_header(source, offset, rel_words, total_words)?;

        if child_hdr.tag == ImageDescriptor::TAG {
            if seen_non_imgd {
                return Err(ValidationError::OutOfOrderOrInterleavedSubTlv);
            }
            return Err(ValidationError::DuplicateImageDescriptor);
        } else if child_hdr.tag == SignatureContainer::TAG {
            seen_non_imgd = true;
            check_header_no_padding(&child_hdr)?;
            let slot = out_spans
                .get_mut(sigc_count)
                .ok_or(ValidationError::TooManySignatures)?;
            let (pkey_offset, pkey_words) = if child_words <= work_buf.len() {
                let sigc_slice = work_buf
                    .get_mut(..child_words)
                    .ok_or(ValidationError::MalformedTlvStream)?;
                source.read_at(child_offset, sigc_slice.as_mut_bytes())?;
                let sigc = parse_and_validate_sigc(sigc_slice.as_bytes())?;
                find_pkey_span_in_sigc(&sigc, child_offset)?
            } else {
                validate_oversized_sigc_from_source(
                    source,
                    child_offset,
                    &child_hdr,
                    child_words,
                    work_buf,
                )?
            };
            let sigc_offset_u32 =
                u32::try_from(child_offset).map_err(|_| ValidationError::MalformedTlvStream)?;
            let sigc_words_u16 =
                u16::try_from(child_words).map_err(|_| ValidationError::MalformedTlvStream)?;
            *slot = SigcSpan {
                sigc_offset: sigc_offset_u32,
                sigc_words: sigc_words_u16,
                pkey_offset,
                pkey_words,
            };
            sigc_count = sigc_count
                .checked_add(1)
                .ok_or(ValidationError::TooManySignatures)?;
        } else {
            seen_non_imgd = true;
            unknown_count = unknown_count
                .checked_add(1)
                .ok_or(ValidationError::MalformedTlvStream)?;
            if unknown_count > MAX_UNKNOWN_IMGC_CHILDREN {
                return Err(ValidationError::MalformedTlvStream);
            }
            check_source_child_allow_padding(source, child_offset, &child_hdr, child_words)?;
        }

        rel_words = rel_words
            .checked_add(child_words)
            .ok_or(ValidationError::MalformedTlvStream)?;
    }

    if sigc_count == 0 {
        return Err(ValidationError::MissingSignatureContainer);
    }

    Ok((imgd, sigc_count))
}

/// Streams, parses, and structurally validates the `PublicKey` (`PKEY`) described by `span`
/// from `source` into `pkey_buf`.
pub fn read_pkey_from_span<'b, S: DescriptorSource + ?Sized>(
    source: &S,
    span: &SigcSpan,
    pkey_buf: &'b mut [u32],
) -> Result<TlvItem<'b, PublicKey>, ValidationError> {
    let words_len = usize::from(span.pkey_words);
    let offset = usize::try_from(span.pkey_offset)
        .map_err(|_| ValidationError::MalformedSignatureContainer)?;
    let slice = pkey_buf
        .get_mut(..words_len)
        .ok_or(ValidationError::WorkBufferTooSmall)?;
    source.read_at(offset, slice.as_mut_bytes())?;
    let root = parse_single_root_words(slice)?;
    let pkey = root
        .cast::<PublicKey>()
        .ok_or(ValidationError::MalformedSignatureContainer)?;
    validate_pkey_item(&pkey)?;
    Ok(pkey)
}

fn read_pkey_key_domain_from_span<S: DescriptorSource + ?Sized>(
    source: &S,
    span: &SigcSpan,
) -> Result<KeyDomain, ValidationError> {
    if usize::from(span.pkey_words) < PKEY_PREFIX_WORDS {
        return Err(ValidationError::MalformedSignatureContainer);
    }
    let domain_offset = usize::try_from(span.pkey_offset)
        .ok()
        .and_then(|off| off.checked_add(8))
        .ok_or(ValidationError::MalformedSignatureContainer)?;
    let mut raw = [0u8; 4];
    source.read_at(domain_offset, &mut raw)?;
    Ok(KeyDomain(u32::from_le_bytes(raw)))
}

enum LazySha384 {
    Uncomputed,
    Computed([u8; 48]),
    Unsupported,
}

impl LazySha384 {
    fn matches(
        &mut self,
        expected: &[u8; 48],
        compute: impl FnOnce() -> Result<[u8; 48], ValidationError>,
    ) -> Result<Option<bool>, ValidationError> {
        match *self {
            Self::Uncomputed => match compute() {
                Ok(d384) => {
                    *self = Self::Computed(d384);
                    Ok(Some(constant_time_eq_48(&d384, expected)))
                }
                Err(ValidationError::UnsupportedCryptoAlgorithm) => {
                    *self = Self::Unsupported;
                    Ok(None)
                }
                Err(e) => Err(e),
            },
            Self::Computed(ref d384) => Ok(Some(constant_time_eq_48(d384, expected))),
            Self::Unsupported => Ok(None),
        }
    }
}

enum KfipDigest<'a> {
    Sha256(&'a [u8; 32]),
    Sha384(&'a [u8; 48]),
}

fn extract_kfip_digest<'a>(
    pkey_domain: KeyDomain,
    pkey_alg_tag: u32,
    kfip: &TlvItem<'a, KeyFingerprint>,
) -> Option<KfipDigest<'a>> {
    if pkey_domain != kfip.data.key_domain {
        return None;
    }
    for alg_child in TlvData::overlay(kfip.extra).iter::<TlvAny>() {
        if alg_child.container.header.tag != pkey_alg_tag {
            continue;
        }
        for digest_child in TlvData::overlay(alg_child.extra).iter::<TlvAny>() {
            if let Some(d256) = digest_child.cast::<Sha2_256Digest>() {
                return Some(KfipDigest::Sha256(&d256.data.data));
            }
            if let Some(d384) = digest_child.cast::<Sha2_384Digest>() {
                return Some(KfipDigest::Sha384(&d384.data.data));
            }
        }
        return None;
    }
    None
}

#[inline(never)]
fn match_krot_iddg<C: ImgDescCrypto>(
    crypto: &C,
    krot: &TlvItem<'_, KeyRotationRecord>,
    imgd_bytes: &[u8],
    imgd_digest: &[u8; 32],
) -> Result<(bool, bool), ValidationError> {
    let mut saw_unsupported_iddg = false;
    let mut imgd_sha384 = LazySha384::Uncomputed;
    for iddg in krot.img_descriptor_digest() {
        if let Some(sh22) = iddg.sha2_256() {
            if constant_time_eq_32(&sh22.data.data, imgd_digest) {
                return Ok((true, saw_unsupported_iddg));
            }
        } else if let Some(sh23) = iddg.sha2_384() {
            match imgd_sha384.matches(&sh23.data.data, || crypto.sha384(imgd_bytes))? {
                Some(true) => return Ok((true, saw_unsupported_iddg)),
                Some(false) => {}
                None => saw_unsupported_iddg = true,
            }
        }
    }
    Ok((false, saw_unsupported_iddg))
}

fn insert_authorized_sigc(
    out_authorized: &mut [AuthorizedSigc],
    authorized_count: &mut usize,
    kfip_authorized_count: &mut usize,
    entry: AuthorizedSigc,
    is_kfip: bool,
) -> Result<(), ValidationError> {
    let err = ValidationError::TooManySignatures;
    if out_authorized.get(*authorized_count).is_none() {
        return Err(err);
    }
    let target_idx = if is_kfip {
        let mut pos = *authorized_count;
        while pos > *kfip_authorized_count {
            let prev_idx = pos.checked_sub(1).ok_or(err)?;
            let prev_val = *out_authorized.get(prev_idx).ok_or(err)?;
            *out_authorized.get_mut(pos).ok_or(err)? = prev_val;
            pos = prev_idx;
        }
        let idx = *kfip_authorized_count;
        *kfip_authorized_count = idx.checked_add(1).ok_or(err)?;
        idx
    } else {
        *authorized_count
    };
    *out_authorized.get_mut(target_idx).ok_or(err)? = entry;
    *authorized_count = authorized_count.checked_add(1).ok_or(err)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn match_krot_sigc_spans<S, C>(
    source: &S,
    crypto: &C,
    krot: &TlvItem<'_, KeyRotationRecord>,
    imgd_domain: ImageDomain,
    expected_key_domain: Option<KeyDomain>,
    iddg_matched: bool,
    saw_unsupported_iddg: bool,
    sigc_spans: &[SigcSpan],
    pkey_buf: &mut [u32],
    out_authorized: &mut [AuthorizedSigc],
) -> Result<usize, ValidationError>
where
    S: DescriptorSource + ?Sized,
    C: ImgDescCrypto,
{
    let mut authorized_count = 0usize;
    let mut kfip_authorized_count = 0usize;
    let mut saw_allowed_domain = false;
    let mut saw_oversized_allowed_pkey = false;
    let mut saw_krot_matched_disallowed_domain = false;
    let mut saw_any_disallowed_domain = false;
    let mut saw_unsupported_kfip = false;
    // Tracks the last-seen allowed-domain key that failed KROT authorization; when all seen
    // keys have disallowed domains, KeyDomainMismatch takes precedence below.
    let mut last_allowed_untrusted_domain = KeyDomain::UNSPECIFIED;

    let too_many = ValidationError::TooManySignatures;
    let mut sigc_idx = 0usize;
    for span in sigc_spans {
        let sigc_idx_u8 = u8::try_from(sigc_idx).map_err(|_| too_many)?;
        sigc_idx = sigc_idx.checked_add(1).ok_or(too_many)?;
        if usize::from(span.pkey_words) > pkey_buf.len() {
            let key_domain = read_pkey_key_domain_from_span(source, span)?;
            let domain_ok = key_domain_allowed(key_domain, imgd_domain, expected_key_domain);
            if domain_ok {
                saw_allowed_domain = true;
                saw_oversized_allowed_pkey = true;
                last_allowed_untrusted_domain = key_domain;
            } else {
                saw_any_disallowed_domain = true;
                if iddg_matched {
                    saw_krot_matched_disallowed_domain = true;
                }
            }
            continue;
        }

        let pkey = read_pkey_from_span(source, span, pkey_buf)?;
        let domain_ok = key_domain_allowed(pkey.data.key_domain, imgd_domain, expected_key_domain);
        if domain_ok {
            saw_allowed_domain = true;
            last_allowed_untrusted_domain = pkey.data.key_domain;
        } else {
            saw_any_disallowed_domain = true;
        }

        let mut matched_kfip = None;
        if let Some(km) = pkey.key_material() {
            let pkey_alg_tag = pkey_material_tag(&km);
            let km_bytes = pkey_material_bytes(&km);
            let mut pkey_fp_sha256: Option<[u8; 32]> = None;
            let mut pkey_sha384 = LazySha384::Uncomputed;

            let mut kfip_idx = 0usize;
            for kfip in krot.fingerprint() {
                let is_match = match extract_kfip_digest(pkey.data.key_domain, pkey_alg_tag, &kfip)
                {
                    Some(KfipDigest::Sha256(expected_256)) => {
                        let fp = pkey_fp_sha256.get_or_insert_with(|| sha256(km_bytes));
                        constant_time_eq_32(fp, expected_256)
                    }
                    Some(KfipDigest::Sha384(expected_384)) => {
                        match pkey_sha384.matches(expected_384, || crypto.sha384(km_bytes))? {
                            Some(matched) => matched,
                            None => {
                                if domain_ok {
                                    saw_unsupported_kfip = true;
                                }
                                false
                            }
                        }
                    }
                    None => false,
                };
                if is_match {
                    let idx_u16 = u16::try_from(kfip_idx).map_err(|_| too_many)?;
                    if idx_u16 == u16::MAX {
                        // u16::MAX is reserved as the IDDG-only sentinel.
                        return Err(too_many);
                    }
                    matched_kfip = Some(idx_u16);
                    break;
                }
                kfip_idx = kfip_idx.checked_add(1).ok_or(too_many)?;
            }
        }

        if domain_ok && (matched_kfip.is_some() || iddg_matched) {
            let entry = AuthorizedSigc {
                sigc_idx: sigc_idx_u8,
                key_index: matched_kfip.unwrap_or(u16::MAX),
                pkey_sha256: sha256(pkey.container.as_bytes()),
            };
            insert_authorized_sigc(
                out_authorized,
                &mut authorized_count,
                &mut kfip_authorized_count,
                entry,
                matched_kfip.is_some(),
            )?;
        } else if !domain_ok && (matched_kfip.is_some() || iddg_matched) {
            saw_krot_matched_disallowed_domain = true;
        }
    }

    if authorized_count == 0 {
        if saw_krot_matched_disallowed_domain || (saw_any_disallowed_domain && !saw_allowed_domain)
        {
            return Err(ValidationError::KeyDomainMismatch);
        }
        if (!iddg_matched && saw_unsupported_iddg) || saw_unsupported_kfip {
            return Err(ValidationError::UnsupportedCryptoAlgorithm);
        }
        if saw_oversized_allowed_pkey {
            return Err(ValidationError::WorkBufferTooSmall);
        }
        return Err(ValidationError::UntrustedOrRevokedKey {
            key_domain: last_allowed_untrusted_domain,
        });
    }

    Ok(authorized_count)
}

/// Authorizes streamed `sigc_spans` against `krot` (`image_vendor`, `image_family`, `KFIP`,
/// `IDDG`, and [`key_domain_allowed`]), writing authorized candidates (each bound to
/// `SHA-256(PKEY)`) into `out_authorized` and returning
/// `(authorized_count, imgd_digest, legacy_image_family)`.
///
/// `KFIP`-matched candidates are ordered ahead of `IDDG`-only candidates (`key_index == u16::MAX`)
/// so prepending an unauthenticated `SIGC` cannot shadow a `KFIP`-trusted signature.
/// Calls `match_krot_iddg` and `match_krot_sigc_spans` as non-nested siblings to minimize peak
/// stack depth.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn match_krot_spans<S, C>(
    source: &S,
    crypto: &C,
    krot: &TlvItem<'_, KeyRotationRecord>,
    imgd: &TlvItem<'_, ImageDescriptor>,
    expected_key_domain: Option<KeyDomain>,
    sigc_spans: &[SigcSpan],
    pkey_buf: &mut [u32],
    out_authorized: &mut [AuthorizedSigc],
) -> Result<(usize, [u8; 32], Option<u32>), ValidationError>
where
    S: DescriptorSource + ?Sized,
    C: ImgDescCrypto,
{
    let vers = imgd.version().ok_or(ValidationError::MissingVersion)?;
    if krot.data.image_vendor.name != vers.data.image_vendor.name
        || krot.data.image_family.name != vers.data.image_family.name
    {
        return Err(ValidationError::VendorOrFamilyMismatch);
    }

    let legacy_image_family = krot.legacy_image_family().map(|lgif| lgif.data.family);
    let imgd_digest = compute_imgd_digest(imgd);
    let (iddg_matched, saw_unsupported_iddg) =
        match_krot_iddg(crypto, krot, imgd.container.as_bytes(), &imgd_digest)?;
    let authorized_count = match_krot_sigc_spans(
        source,
        crypto,
        krot,
        vers.data.image_domain,
        expected_key_domain,
        iddg_matched,
        saw_unsupported_iddg,
        sigc_spans,
        pkey_buf,
        out_authorized,
    )?;

    Ok((authorized_count, imgd_digest, legacy_image_family))
}

/// Streams each `KROT`-authorized `SIGC` from `source` into `work_buf`, verifies that the
/// re-read `PKEY` matches `auth.pkey_sha256` (defending against external-bus TOCTOU
/// substitution), and invokes `verifier.verify_signature_container`, returning the first valid
/// `(sigc_idx, key_index, pkey_sha256, verified_key)`.
///
/// Fails closed immediately with [`ValidationError::FlashReadError`] if a re-read `PKEY`
/// digest mismatches `auth.pkey_sha256` or if the backend reports a read failure, propagates
/// [`ValidationError::CryptoBackendError`] immediately, preserves `KFIP`-matched candidate
/// failures and oversized `KFIP` [`ValidationError::WorkBufferTooSmall`] over appended `IDDG`-only
/// failures, returns [`ValidationError::WorkBufferTooSmall`] if `IDDG`-only candidates only failed
/// because `work_buf` was too small, and otherwise returns [`ValidationError::InvalidSignature`].
#[inline(never)]
pub fn verify_authorized_sigcs_streaming<S, V>(
    source: &S,
    verifier: &V,
    imgd: &TlvItem<'_, ImageDescriptor>,
    sigc_spans: &[SigcSpan],
    authorized: &[AuthorizedSigc],
    work_buf: &mut [u32],
) -> Result<(usize, u16, [u8; 32], Option<VerifiedKeySummary>), ValidationError>
where
    S: DescriptorSource + ?Sized,
    V: DescriptorVerifier,
{
    let mut saw_kfip_oversized = false;
    let mut saw_oversized = false;
    let mut first_kfip_err: Option<ValidationError> = None;
    let mut last_err: Option<ValidationError> = None;
    for auth in authorized {
        let sigc_idx = usize::from(auth.sigc_idx);
        let span = sigc_spans
            .get(sigc_idx)
            .ok_or(ValidationError::MalformedSignatureContainer)?;
        let sigc_words_len = usize::from(span.sigc_words);
        let Some(sigc_slice) = work_buf.get_mut(..sigc_words_len) else {
            if auth.key_index != u16::MAX {
                saw_kfip_oversized = true;
            } else {
                saw_oversized = true;
            }
            continue;
        };
        let sigc_offset = usize::try_from(span.sigc_offset)
            .map_err(|_| ValidationError::MalformedSignatureContainer)?;
        source.read_at(sigc_offset, sigc_slice.as_mut_bytes())?;
        let sigc = parse_and_validate_sigc(sigc_slice.as_bytes())?;
        let pkey = sigc
            .public_key()
            .ok_or(ValidationError::MalformedSignatureContainer)?;
        let reread_pkey_sha256 = sha256(pkey.container.as_bytes());
        if !constant_time_eq_32(&reread_pkey_sha256, &auth.pkey_sha256) {
            return Err(ValidationError::FlashReadError);
        }
        match verifier.verify_signature_container(imgd, &sigc) {
            Ok(()) => {
                // Only record a verified key summary when authorized via KROT.KFIP; IDDG-only
                // matches (`u16::MAX`) do not authenticate the signing key's identity.
                let verified_key = if auth.key_index == u16::MAX {
                    None
                } else {
                    summarize_pkey(&pkey)
                };
                return Ok((sigc_idx, auth.key_index, auth.pkey_sha256, verified_key));
            }
            Err(e @ (ValidationError::FlashReadError | ValidationError::CryptoBackendError(_))) => {
                return Err(e);
            }
            Err(e) => {
                if auth.key_index != u16::MAX
                    && (first_kfip_err.is_none()
                        || matches!(
                            first_kfip_err,
                            Some(ValidationError::UnsupportedCryptoAlgorithm)
                        ))
                {
                    first_kfip_err = Some(e);
                }
                last_err = Some(e);
            }
        }
    }
    if let Some(err) = first_kfip_err {
        Err(err)
    } else if saw_kfip_oversized {
        Err(ValidationError::WorkBufferTooSmall)
    } else if let Some(err) = last_err {
        Err(err)
    } else if saw_oversized {
        Err(ValidationError::WorkBufferTooSmall)
    } else {
        Err(ValidationError::InvalidSignature)
    }
}

/// Authorizes `sigc_spans` against `krot` using `crypto` (for optional `SHA-384` `KFIP`/`IDDG`
/// matching), optional `expected_key_domain`, and caller-supplied `out_authorized` storage, then
/// cryptographically verifies the first valid candidate streamed from `source` through `work_buf`.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn verify_krr_authorized_spans_streaming<S, V, C>(
    source: &S,
    verifier: &V,
    crypto: &C,
    krot: &TlvItem<'_, KeyRotationRecord>,
    imgd: &TlvItem<'_, ImageDescriptor>,
    expected_key_domain: Option<KeyDomain>,
    sigc_spans: &[SigcSpan],
    work_buf: &mut [u32],
    out_authorized: &mut [AuthorizedSigc],
) -> Result<VerifiedSigcInfo, ValidationError>
where
    S: DescriptorSource + ?Sized,
    V: DescriptorVerifier,
    C: ImgDescCrypto,
{
    let (authorized_count, imgd_digest, legacy_image_family) = match_krot_spans(
        source,
        crypto,
        krot,
        imgd,
        expected_key_domain,
        sigc_spans,
        work_buf,
        out_authorized,
    )?;
    let auth_slice = out_authorized
        .get(..authorized_count)
        .ok_or(ValidationError::TooManySignatures)?;
    let (sigc_idx, key_index, pkey_sha256, verified_key) = verify_authorized_sigcs_streaming(
        source, verifier, imgd, sigc_spans, auth_slice, work_buf,
    )?;
    Ok(VerifiedSigcInfo {
        sigc_idx,
        key_index,
        imgd_digest,
        pkey_sha256,
        legacy_image_family,
        verified_key,
        verified_measurement_groups: 0,
    })
}

/// Streams and verifies every `SIGC` in `sigc_spans` via `verifier.verify_signature_container`.
///
/// Requires at least one `SIGC` (returns [`ValidationError::NoValidSignatureFound`] if
/// `sigc_spans` is empty). Enforces [`key_domain_allowed`] with `expected_key_domain` on every
/// `SIGC`, including oversized entries larger than `work_buf`, before returning
/// [`ValidationError::WorkBufferTooSmall`].
#[inline(never)]
pub fn verify_self_consistent_sigcs_streaming<S, V>(
    source: &S,
    verifier: &V,
    imgd: &TlvItem<'_, ImageDescriptor>,
    expected_key_domain: Option<KeyDomain>,
    sigc_spans: &[SigcSpan],
    work_buf: &mut [u32],
) -> Result<VerifiedSigcInfo, ValidationError>
where
    S: DescriptorSource + ?Sized,
    V: DescriptorVerifier,
{
    if sigc_spans.is_empty() {
        return Err(ValidationError::NoValidSignatureFound);
    }
    let vers = imgd.version().ok_or(ValidationError::MissingVersion)?;
    let mut first_pkey_sha256 = [0u8; 32];
    let mut first_verified_key = None;
    let mut idx = 0usize;
    for span in sigc_spans {
        let sigc_words_len = usize::from(span.sigc_words);
        let Some(sigc_slice) = work_buf.get_mut(..sigc_words_len) else {
            if usize::from(span.pkey_words) > work_buf.len() {
                let key_domain = read_pkey_key_domain_from_span(source, span)?;
                if !key_domain_allowed(key_domain, vers.data.image_domain, expected_key_domain) {
                    return Err(ValidationError::KeyDomainMismatch);
                }
            } else {
                let pkey = read_pkey_from_span(source, span, work_buf)?;
                if !key_domain_allowed(
                    pkey.data.key_domain,
                    vers.data.image_domain,
                    expected_key_domain,
                ) {
                    return Err(ValidationError::KeyDomainMismatch);
                }
            }
            return Err(ValidationError::WorkBufferTooSmall);
        };
        let sigc_offset = usize::try_from(span.sigc_offset)
            .map_err(|_| ValidationError::MalformedSignatureContainer)?;
        source.read_at(sigc_offset, sigc_slice.as_mut_bytes())?;
        let sigc = parse_and_validate_sigc(sigc_slice.as_bytes())?;
        let pkey = sigc
            .public_key()
            .ok_or(ValidationError::MalformedSignatureContainer)?;
        if !key_domain_allowed(
            pkey.data.key_domain,
            vers.data.image_domain,
            expected_key_domain,
        ) {
            return Err(ValidationError::KeyDomainMismatch);
        }
        verifier.verify_signature_container(imgd, &sigc)?;
        if idx == 0 {
            first_pkey_sha256 = sha256(pkey.container.as_bytes());
            first_verified_key = summarize_pkey(&pkey);
        }
        idx = idx
            .checked_add(1)
            .ok_or(ValidationError::TooManySignatures)?;
    }
    Ok(VerifiedSigcInfo {
        sigc_idx: 0,
        key_index: u16::MAX,
        imgd_digest: compute_imgd_digest(imgd),
        pkey_sha256: first_pkey_sha256,
        legacy_image_family: None,
        verified_key: first_verified_key,
        verified_measurement_groups: 0,
    })
}

/// Top-level end-to-end streaming verification orchestrator for an `ImageDescriptorContainer`
/// (`IMGC`) at `offset` in `source`.
///
/// Executes:
/// 1. Structural and semantic streaming validation (`StructureValidator::stream_and_validate_container`)
/// 2. Cryptographic and optional `KROT` policy verification (`DescriptorVerifier::verify_streamed_signatures`)
/// 3. Optional flash region measurement verification (`verify_all_measurements`)
///
/// # Caller Precondition
/// Callers verifying a descriptor stored at a known flash offset must set
/// `ValidationOptions::expected_descriptor_offset = Some(offset_u32)` (for example via
/// [`crate::ValidationOptions::for_flash`] or [`crate::ValidationOptions::earlgrey_for_flash`])
/// so `IMGD.descriptor_offset` is bound to `offset`.
#[allow(clippy::too_many_arguments)]
pub fn verify_descriptor_streaming<'a, S, V, D, H>(
    source: &S,
    offset: usize,
    validator: &V,
    verifier: &D,
    hasher: Option<(&H, MeasurementScope)>,
    imgd_buf: &'a mut [u32],
    work_buf: &mut [u32],
    out_spans: &mut [SigcSpan],
) -> Result<(TlvItem<'a, ImageDescriptor>, usize, VerifiedSigcInfo), ValidationError>
where
    S: DescriptorSource + ?Sized,
    V: StructureValidator,
    D: DescriptorVerifier,
    H: RegionHasher,
{
    let (imgd, sigc_count) =
        validator.stream_and_validate_container(source, offset, imgd_buf, work_buf, out_spans)?;
    let spans = out_spans
        .get(..sigc_count)
        .ok_or(ValidationError::TooManySignatures)?;
    let mut verified = verifier.verify_streamed_signatures(
        source,
        &imgd,
        spans,
        validator.validation_options().expected_key_domain,
        work_buf,
    )?;
    if let Some((region_hasher, scope)) = hasher {
        verified.verified_measurement_groups =
            verify_all_measurements(&imgd, region_hasher, scope)?;
    }
    Ok((imgd, sigc_count, verified))
}

#[cfg(test)]
mod streaming_prefix_tests {
    use super::*;
    use crate::IMG_DESCRIPTOR_MAGIC;
    use crate::ValidationOptions;
    use crypto_tlv::KeyDomain;
    use crypto_tlv::MlDsa44Fingerprint;
    use crypto_tlv::MlDsa44PublicMaterial;
    use crypto_tlv::MlDsa44Signature;
    use crypto_tlv::P256PublicMaterial;
    use identity_tlv::ImageFamily;
    use identity_tlv::ImageVendor;
    use imgdesc_tlv::ImageDomain;
    use imgdesc_tlv::PayloadVersion;
    use imgdesc_tlv::Region;
    use imgdesc_tlv::RegionFlags;
    use openprot_tlv::TlvBuilder;
    use openprot_tlv::TlvData;

    struct OptsValidator(ValidationOptions);
    impl StructureValidator for OptsValidator {
        fn validation_options(&self) -> ValidationOptions {
            self.0
        }
    }

    fn build_minimal_imgd(buf: &mut [u32], desc_offset: u32) -> &[u8] {
        let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(buf).unwrap();
        imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = desc_offset;
        b.add_in::<PayloadVersion, _>(|vers, _| {
            vers.security_version = 1;
            vers.image_vendor = ImageVendor {
                name: *b"GOOGLE\0\0",
            };
            vers.image_family = ImageFamily {
                name: *b"FAM1\0\0\0\0",
            };
            vers.image_domain = ImageDomain::PROD;
            Ok(())
        })
        .unwrap();
        *b.add::<Region>().unwrap() = Region {
            name: *b"IMGDESC\0",
            offset: desc_offset,
            size: 0x4000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new(),
        };
        b.finish().into_bytes(buf).unwrap()
    }

    #[test]
    fn test_slice_source_and_imgd_prefix_streaming() {
        let mut imgd_buf = [0u32; 128];
        let imgd_bytes = build_minimal_imgd(&mut imgd_buf, 0x2000);
        let imgd_item = TlvData::overlay_bytes(imgd_bytes)
            .unwrap()
            .iter::<ImageDescriptor>()
            .next()
            .unwrap();
        let mut imgc_buf = [0u32; 256];
        let (_, mut b) = TlvBuilder::new::<ImageDescriptorContainer>(&mut imgc_buf).unwrap();
        b.add_copy(&imgd_item).unwrap();
        let imgc_bytes = b.finish().into_bytes(&imgc_buf).unwrap();

        let src = SliceSource(imgc_bytes);
        let mut read_back = [0u8; 8];
        src.read_at(0, &mut read_back).unwrap();
        assert_eq!(&read_back[..4], b"IMGC");
        assert_eq!(
            src.read_at(imgc_bytes.len(), &mut read_back),
            Err(ValidationError::FlashReadError)
        );

        let peeked = peek_streamed_imgd_words(&src, 0).unwrap();
        assert_eq!(peeked, imgd_bytes.len() / 4);

        let opts = ValidationOptions {
            expected_descriptor_offset: Some(0x2000),
            flash_size: Some(0x8000),
            max_imgd_bytes: None,
            descriptor_alignment: 0x1000,
            region_alignment: 0x1000,
            write_protect_alignment: 0x1000,
            require_ascii_names: true,
            allow_sub_image_descriptor: false,
            expected_key_domain: None,
        };
        let mut out_buf = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let (parsed, total_w, imgd_w) =
            stream_and_validate_imgd_prefix(&src, 0, &OptsValidator(opts), &mut out_buf).unwrap();
        assert_eq!(parsed.data.descriptor_offset, 0x2000);
        assert_eq!(imgd_w, peeked);
        assert_eq!(total_w, imgc_bytes.len() / 4);

        // Too-small imgd_buf returns DescriptorTooLarge:
        let mut tiny = [0u32; 4];
        assert_eq!(
            stream_and_validate_imgd_prefix(&src, 0, &OptsValidator(opts), &mut tiny).err(),
            Some(ValidationError::DescriptorTooLarge)
        );

        // Non-IMGD first child followed by IMGD returns OutOfOrderOrInterleavedSubTlv:
        let mut bad_imgc = [0u32; 256];
        bad_imgc[0] = ImageDescriptorContainer::TAG;
        bad_imgc[2] = u32::from_le_bytes(*b"UNKN");
        bad_imgc[3] = 1;
        let imgd_w_slice = <[u32]>::ref_from_bytes(imgd_bytes).unwrap();
        bad_imgc[5..5 + imgd_w_slice.len()].copy_from_slice(imgd_w_slice);
        bad_imgc[1] = (3 + imgd_w_slice.len()) as u32;
        let bad_len = (5 + imgd_w_slice.len()) * 4;
        assert_eq!(
            peek_streamed_imgd_words(&SliceSource(&bad_imgc.as_bytes()[..bad_len]), 0),
            Err(ValidationError::OutOfOrderOrInterleavedSubTlv)
        );

        // Missing SIGC inside IMGC returns MissingSignatureContainer:
        let mut work = [0u32; SIGC_WORK_WORDS];
        let mut spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        assert_eq!(
            OptsValidator(opts)
                .stream_and_validate_container(&src, 0, &mut out_buf, &mut work, &mut spans)
                .err(),
            Some(ValidationError::MissingSignatureContainer)
        );

        // Valid in-buffer SIGC scans cleanly and read_pkey_from_span extracts the PKEY:
        let mut signed_buf = [0u32; 512];
        let (_, mut sb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut signed_buf).unwrap();
        sb.add_copy(&imgd_item).unwrap();
        sb.add_in::<SignatureContainer, _>(|_, scb| {
            scb.add_in::<PublicKey, _>(|pk, pkb| {
                pk.key_domain = crypto_tlv::KeyDomain::PAYLOAD_PROD;
                let _ = pkb.add::<crypto_tlv::P256PublicMaterial>()?;
                Ok(())
            })?;
            scb.add_in::<Signature, _>(|_, sigb| {
                let _ = sigb.add::<crypto_tlv::P256Signature>()?;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let signed_bytes = sb.finish().into_bytes(&signed_buf).unwrap();
        let signed_src = SliceSource(signed_bytes);
        let (_, n) = OptsValidator(opts)
            .stream_and_validate_container(&signed_src, 0, &mut out_buf, &mut work, &mut spans)
            .unwrap();
        assert_eq!(n, 1);
        let pkey = read_pkey_from_span(&signed_src, &spans[0], &mut work).unwrap();
        assert_eq!(pkey.data.key_domain, crypto_tlv::KeyDomain::PAYLOAD_PROD);
        let mut tiny_work = [0u32; 4];
        assert_eq!(
            read_pkey_from_span(&signed_src, &spans[0], &mut tiny_work).err(),
            Some(ValidationError::WorkBufferTooSmall)
        );
    }

    #[test]
    fn test_stream_imgc_ordering_oversized_sigc_and_read_pkey_validation() {
        let mut imgd_buf = [0u32; 128];
        let imgd_bytes = build_minimal_imgd(&mut imgd_buf, 0x2000);
        let imgd_item = TlvData::overlay_bytes(imgd_bytes)
            .unwrap()
            .iter::<ImageDescriptor>()
            .next()
            .unwrap();
        let opts = ValidationOptions {
            expected_descriptor_offset: Some(0x2000),
            flash_size: Some(0x8000),
            max_imgd_bytes: None,
            descriptor_alignment: 0x1000,
            region_alignment: 0x1000,
            write_protect_alignment: 0x1000,
            require_ascii_names: true,
            allow_sub_image_descriptor: false,
            expected_key_domain: None,
        };
        let validator = OptsValidator(opts);

        // 1. Unknown TLV before IMGD inside IMGC must be rejected:
        let mut bad_imgc_buf = [0u32; 256];
        bad_imgc_buf[0] = ImageDescriptorContainer::TAG;
        bad_imgc_buf[2] = u32::from_le_bytes(*b"UNKN");
        bad_imgc_buf[3] = 1;
        bad_imgc_buf[4] = 0;
        let imgd_words = <[u32]>::ref_from_bytes(imgd_bytes).unwrap();
        bad_imgc_buf[5..5 + imgd_words.len()].copy_from_slice(imgd_words);
        bad_imgc_buf[1] = (3 + imgd_words.len()) as u32;
        let bad_imgc_len = (2 + 3 + imgd_words.len()) * 4;
        let mut s_imgd = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut s_work = [0u32; SIGC_WORK_WORDS];
        let mut s_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        assert_eq!(
            stream_and_validate_imgc(
                &SliceSource(&bad_imgc_buf.as_bytes()[..bad_imgc_len]),
                0,
                &validator,
                &mut s_imgd,
                &mut s_work,
                &mut s_spans,
            )
            .err(),
            Some(ValidationError::OutOfOrderOrInterleavedSubTlv)
        );

        // 2. Valid IMGC with ML44 SIGC scanned with oversized path (work_buf < SIGC words):
        let mut ml44_imgc_buf = [0u32; 1200];
        let (_, mut mb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut ml44_imgc_buf).unwrap();
        mb.add_copy(&imgd_item).unwrap();
        mb.add_in::<SignatureContainer, _>(|_, sb| {
            sb.add_in::<PublicKey, _>(|pkey, pb| {
                pkey.key_domain = KeyDomain::PAYLOAD_PROD;
                let k = pb.add::<MlDsa44PublicMaterial>()?;
                k.mldsa = [0x42u8; 1312];
                Ok(())
            })?;
            sb.add_in::<Signature, _>(|_, sigb| {
                let s = sigb.add::<MlDsa44Signature>()?;
                s.mldsa = [0x24u8; 2420];
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let ml44_bytes = mb.finish().into_bytes(&ml44_imgc_buf).unwrap();
        let src = SliceSource(ml44_bytes);
        assert_eq!(peek_streamed_imgd_words(&src, 0).unwrap(), imgd_words.len());

        // Small work_buf (400 words < ML44 SIGC 944 words) exercises validate_oversized_sigc_from_source:
        let mut small_work = [0u32; 400];
        let (parsed_imgd, count) = validator
            .stream_and_validate_container(&src, 0, &mut s_imgd, &mut small_work, &mut s_spans)
            .unwrap();
        assert_eq!(parsed_imgd.data.descriptor_offset, 0x2000);
        assert_eq!(count, 1);

        let mut pk_work = [0u32; 400];
        let pkey = read_pkey_from_span(&src, &s_spans[0], &mut pk_work).unwrap();
        assert_eq!(pkey.data.key_domain, KeyDomain::PAYLOAD_PROD);

        // Undersized pkey_buf returns WorkBufferTooSmall:
        let mut tiny_pk = [0u32; 4];
        assert_eq!(
            read_pkey_from_span(&src, &s_spans[0], &mut tiny_pk).err(),
            Some(ValidationError::WorkBufferTooSmall)
        );

        // 3. read_pkey_from_span rejects malformed PKEYs via validate_pkey_item:
        // 3a. Non-zero reserved byte on PKEY header:
        let mut bad_hdr_pkey = [0u32; 21];
        bad_hdr_pkey[0] = PublicKey::TAG;
        bad_hdr_pkey[1] = 0x0001_0013; // word_len = 19, reserved = 1
        bad_hdr_pkey[2] = KeyDomain::PAYLOAD_PROD.0;
        let bad_span = SigcSpan {
            sigc_offset: 0,
            sigc_words: 21,
            pkey_offset: 0,
            pkey_words: 21,
        };
        assert_eq!(
            read_pkey_from_span(
                &SliceSource(bad_hdr_pkey.as_bytes()),
                &bad_span,
                &mut pk_work
            )
            .err(),
            Some(ValidationError::NonZeroReservedOrFlags)
        );

        // 3b. Valid PKEY header but inner P256PublicMaterial has wrong word_len (15 instead of 16):
        let mut bad_inner_pkey = [0u32; 20];
        bad_inner_pkey[0] = PublicKey::TAG;
        bad_inner_pkey[1] = 18; // 1 (key_domain) + 2 (leaf hdr) + 15 (bad P256 len)
        bad_inner_pkey[2] = KeyDomain::PAYLOAD_PROD.0;
        bad_inner_pkey[3] = P256PublicMaterial::TAG;
        bad_inner_pkey[4] = 15;
        let bad_inner_span = SigcSpan {
            sigc_offset: 0,
            sigc_words: 20,
            pkey_offset: 0,
            pkey_words: 20,
        };
        assert_eq!(
            read_pkey_from_span(
                &SliceSource(bad_inner_pkey.as_bytes()),
                &bad_inner_span,
                &mut pk_work,
            )
            .err(),
            Some(ValidationError::MalformedTlvStream)
        );

        // 3c. Valid PKEY header with 2 key material children (violates oneof count == 1):
        let mut two_keys_pkey = [0u32; 39];
        two_keys_pkey[0] = PublicKey::TAG;
        two_keys_pkey[1] = 37; // 1 + 18 + 18
        two_keys_pkey[2] = KeyDomain::PAYLOAD_PROD.0;
        two_keys_pkey[3] = P256PublicMaterial::TAG;
        two_keys_pkey[4] = 16;
        two_keys_pkey[21] = P256PublicMaterial::TAG;
        two_keys_pkey[22] = 16;
        let two_keys_span = SigcSpan {
            sigc_offset: 0,
            sigc_words: 39,
            pkey_offset: 0,
            pkey_words: 39,
        };
        assert_eq!(
            read_pkey_from_span(
                &SliceSource(two_keys_pkey.as_bytes()),
                &two_keys_span,
                &mut pk_work,
            )
            .err(),
            Some(ValidationError::MalformedTlvStream)
        );
    }

    #[test]
    fn test_summarize_pkey_supported_and_unsupported_variants() {
        let mut ml_buf = [0u32; 400];
        let (pk, mut b) = TlvBuilder::new::<PublicKey>(&mut ml_buf).unwrap();
        pk.key_domain = KeyDomain::PAYLOAD_PROD;
        let mat = b.add::<crypto_tlv::MlDsa44PublicMaterial>().unwrap();
        mat.mldsa = [0x5Au8; 1312];
        let expected_ml = sha256(mat.as_bytes());
        let ml_bytes = b.finish().into_bytes(&ml_buf).unwrap();
        let ml_item = TlvData::overlay_bytes(ml_bytes)
            .unwrap()
            .iter::<PublicKey>()
            .next()
            .unwrap();
        assert_eq!(
            summarize_pkey(&ml_item),
            Some(VerifiedKeySummary {
                key_domain: KeyDomain::PAYLOAD_PROD,
                key_type: VerifiedKeyType::MlDsa44,
                sha256_fingerprint: expected_ml,
            })
        );

        let mut p384_buf = [0u32; 64];
        let (pk384, mut b384) = TlvBuilder::new::<PublicKey>(&mut p384_buf).unwrap();
        pk384.key_domain = KeyDomain::PAYLOAD_PROD;
        let _ = b384.add::<crypto_tlv::P384PublicMaterial>().unwrap();
        let p384_bytes = b384.finish().into_bytes(&p384_buf).unwrap();
        let p384_item = TlvData::overlay_bytes(p384_bytes)
            .unwrap()
            .iter::<PublicKey>()
            .next()
            .unwrap();
        assert_eq!(summarize_pkey(&p384_item), None);
    }

    #[test]
    fn test_match_krot_spans_sha256_sha384_and_oversized_pkey() {
        struct MockSha384(bool);
        impl ImgDescCrypto for MockSha384 {
            fn sha384(&self, msg: &[u8]) -> Result<[u8; 48], ValidationError> {
                if self.0 {
                    Ok(crate::test_mock_mldsa44::mock_sha384(msg))
                } else {
                    Err(ValidationError::UnsupportedCryptoAlgorithm)
                }
            }
        }

        let mut imgd_buf = [0u32; 128];
        let imgd_bytes = build_minimal_imgd(&mut imgd_buf, 0x2000);
        let imgd_item = TlvData::overlay_bytes(imgd_bytes)
            .unwrap()
            .iter::<ImageDescriptor>()
            .next()
            .unwrap();
        let mut imgc_buf = [0u32; 1536];
        let (_, mut b) = TlvBuilder::new::<ImageDescriptorContainer>(&mut imgc_buf).unwrap();
        b.add_copy(&imgd_item).unwrap();
        let pk_mat = MlDsa44PublicMaterial {
            mldsa: [0x33; 1312],
        };
        let pk_fp_256 = sha256(pk_mat.as_bytes());
        let pk_fp_384 = crate::test_mock_mldsa44::mock_sha384(pk_mat.as_bytes());
        b.add_in::<SignatureContainer, _>(|_, scb| {
            scb.add_in::<PublicKey, _>(|pk, pkb| {
                pk.key_domain = KeyDomain::PAYLOAD_PROD;
                *pkb.add::<MlDsa44PublicMaterial>()? = pk_mat;
                Ok(())
            })?;
            scb.add_in::<Signature, _>(|_, sigb| {
                let _ = sigb.add::<MlDsa44Signature>()?;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let imgc_bytes = b.finish().into_bytes(&imgc_buf).unwrap();

        let opts = ValidationOptions {
            expected_descriptor_offset: Some(0x2000),
            flash_size: Some(0x8000),
            max_imgd_bytes: None,
            descriptor_alignment: 0x1000,
            region_alignment: 0x1000,
            write_protect_alignment: 0x1000,
            require_ascii_names: true,
            allow_sub_image_descriptor: false,
            expected_key_domain: None,
        };
        let src = SliceSource(imgc_bytes);
        let mut s_imgd = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut s_work = [0u32; SIGC_WORK_WORDS];
        let mut s_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        let (imgd, n_sigc) = stream_and_validate_imgc(
            &src,
            0,
            &OptsValidator(opts),
            &mut s_imgd,
            &mut s_work,
            &mut s_spans,
        )
        .unwrap();
        assert_eq!(n_sigc, 1);

        // SHA-256 KFIP matches:
        let mut k256_buf = [0u32; 128];
        let (k, mut kb) = TlvBuilder::new::<KeyRotationRecord>(&mut k256_buf).unwrap();
        k.version = 2;
        k.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        k.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        kb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<MlDsa44Fingerprint, _>(|_, eb| {
                eb.add::<Sha2_256Digest>()?.data = pk_fp_256;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let k256_bytes = kb.finish().into_bytes(&k256_buf).unwrap();
        let k256 = TlvData::overlay_bytes(k256_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        let mut auth = [AuthorizedSigc::default(); MAX_STREAMED_SIGCS];
        let (n_auth, imgd_digest, _) = match_krot_spans(
            &src,
            &MockSha384(false),
            &k256,
            &imgd,
            None,
            &s_spans[..n_sigc],
            &mut s_work,
            &mut auth,
        )
        .unwrap();
        assert_eq!(n_auth, 1);
        assert_eq!(auth[0].key_index, 0);

        // expected_key_domain = Some(PAYLOAD_PROD) accepts PAYLOAD_PROD and rejects BIOS_PROD / ROTR:
        let (n_auth_strict, _, _) = match_krot_spans(
            &src,
            &MockSha384(false),
            &k256,
            &imgd,
            Some(KeyDomain::PAYLOAD_PROD),
            &s_spans[..n_sigc],
            &mut s_work,
            &mut auth,
        )
        .unwrap();
        assert_eq!(n_auth_strict, 1);
        assert_eq!(
            match_krot_spans(
                &src,
                &MockSha384(false),
                &k256,
                &imgd,
                Some(KeyDomain::BIOS_PROD),
                &s_spans[..n_sigc],
                &mut s_work,
                &mut auth,
            ),
            Err(ValidationError::KeyDomainMismatch)
        );
        assert_eq!(
            match_krot_spans(
                &src,
                &MockSha384(false),
                &k256,
                &imgd,
                Some(KeyDomain::ROTR),
                &s_spans[..n_sigc],
                &mut s_work,
                &mut auth,
            ),
            Err(ValidationError::KeyDomainMismatch)
        );

        // IDDG-only KROT also enforces expected_key_domain:
        let mut kiddg_buf = [0u32; 128];
        let (ki, mut kib) = TlvBuilder::new::<KeyRotationRecord>(&mut kiddg_buf).unwrap();
        ki.version = 2;
        ki.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        ki.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        kib.add_in::<key_rotation_tlv::ImgDescriptorDigest, _>(|_, ib| {
            ib.add::<Sha2_256Digest>()?.data = imgd_digest;
            Ok(())
        })
        .unwrap();
        let kiddg_bytes = kib.finish().into_bytes(&kiddg_buf).unwrap();
        let kiddg = TlvData::overlay_bytes(kiddg_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        let (n_iddg, _, _) = match_krot_spans(
            &src,
            &MockSha384(false),
            &kiddg,
            &imgd,
            Some(KeyDomain::PAYLOAD_PROD),
            &s_spans[..n_sigc],
            &mut s_work,
            &mut auth,
        )
        .unwrap();
        assert_eq!(n_iddg, 1);
        assert_eq!(auth[0].key_index, u16::MAX);
        assert_eq!(
            match_krot_spans(
                &src,
                &MockSha384(false),
                &kiddg,
                &imgd,
                Some(KeyDomain::BIOS_PROD),
                &s_spans[..n_sigc],
                &mut s_work,
                &mut auth,
            ),
            Err(ValidationError::KeyDomainMismatch)
        );
        assert_eq!(
            match_krot_spans(
                &src,
                &MockSha384(false),
                &kiddg,
                &imgd,
                Some(KeyDomain::ROTR),
                &s_spans[..n_sigc],
                &mut s_work,
                &mut auth,
            ),
            Err(ValidationError::KeyDomainMismatch)
        );

        // Undersized pkey_buf returns WorkBufferTooSmall (not UntrustedOrRevokedKey),
        // but still rejects disallowed expected_key_domain with KeyDomainMismatch:
        let mut tiny_pkey = [0u32; 8];
        assert_eq!(
            match_krot_spans(
                &src,
                &MockSha384(false),
                &k256,
                &imgd,
                None,
                &s_spans[..n_sigc],
                &mut tiny_pkey,
                &mut auth,
            ),
            Err(ValidationError::WorkBufferTooSmall)
        );
        assert_eq!(
            match_krot_spans(
                &src,
                &MockSha384(false),
                &k256,
                &imgd,
                Some(KeyDomain::BIOS_PROD),
                &s_spans[..n_sigc],
                &mut tiny_pkey,
                &mut auth,
            ),
            Err(ValidationError::KeyDomainMismatch)
        );

        // SHA-384 KFIP fails closed when sha384 unsupported and succeeds when enabled:
        let mut k384_buf = [0u32; 128];
        let (k3, mut kb3) = TlvBuilder::new::<KeyRotationRecord>(&mut k384_buf).unwrap();
        k3.version = 2;
        k3.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        k3.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        kb3.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<MlDsa44Fingerprint, _>(|_, eb| {
                eb.add::<Sha2_384Digest>()?.data = pk_fp_384;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let k384_bytes = kb3.finish().into_bytes(&k384_buf).unwrap();
        let k384 = TlvData::overlay_bytes(k384_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        assert_eq!(
            match_krot_spans(
                &src,
                &MockSha384(false),
                &k384,
                &imgd,
                None,
                &s_spans[..n_sigc],
                &mut s_work,
                &mut auth,
            ),
            Err(ValidationError::UnsupportedCryptoAlgorithm)
        );
        let (n_auth384, _, _) = match_krot_spans(
            &src,
            &MockSha384(true),
            &k384,
            &imgd,
            None,
            &s_spans[..n_sigc],
            &mut s_work,
            &mut auth,
        )
        .unwrap();
        assert_eq!(n_auth384, 1);

        // Requesting ROTR on a DEV image must still fail with KeyDomainMismatch:
        let mut dev_imgd_buf = [0u32; 128];
        let (di, mut db) = TlvBuilder::new::<ImageDescriptor>(&mut dev_imgd_buf).unwrap();
        di.identifier = *IMG_DESCRIPTOR_MAGIC;
        di.descriptor_offset = 0x2000;
        db.add_in::<PayloadVersion, _>(|vers, _| {
            vers.security_version = 1;
            vers.image_vendor = ImageVendor {
                name: *b"GOOGLE\0\0",
            };
            vers.image_family = ImageFamily {
                name: *b"FAM1\0\0\0\0",
            };
            vers.image_domain = ImageDomain::DEV;
            Ok(())
        })
        .unwrap();
        *db.add::<Region>().unwrap() = Region {
            name: *b"IMGDESC\0",
            offset: 0x2000,
            size: 0x4000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new(),
        };
        let dev_imgd_bytes = db.finish().into_bytes(&dev_imgd_buf).unwrap();
        let dev_imgd_item = TlvData::overlay_bytes(dev_imgd_bytes)
            .unwrap()
            .iter::<ImageDescriptor>()
            .next()
            .unwrap();
        let mut dev_imgc_buf = [0u32; 1536];
        let (_, mut dcb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut dev_imgc_buf).unwrap();
        dcb.add_copy(&dev_imgd_item).unwrap();
        dcb.add_in::<SignatureContainer, _>(|_, scb| {
            scb.add_in::<PublicKey, _>(|pk, pkb| {
                pk.key_domain = KeyDomain::ROTR;
                *pkb.add::<MlDsa44PublicMaterial>()? = pk_mat;
                Ok(())
            })?;
            scb.add_in::<Signature, _>(|_, sigb| {
                let _ = sigb.add::<MlDsa44Signature>()?;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let dev_src = SliceSource(dcb.finish().into_bytes(&dev_imgc_buf).unwrap());
        let (dev_imgd, dev_n) = stream_and_validate_imgc(
            &dev_src,
            0,
            &OptsValidator(opts),
            &mut s_imgd,
            &mut s_work,
            &mut s_spans,
        )
        .unwrap();
        let mut krotr_buf = [0u32; 128];
        let (kr, mut krb) = TlvBuilder::new::<KeyRotationRecord>(&mut krotr_buf).unwrap();
        kr.version = 2;
        kr.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        kr.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        krb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::ROTR;
            fpb.add_in::<MlDsa44Fingerprint, _>(|_, eb| {
                eb.add::<Sha2_256Digest>()?.data = pk_fp_256;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let krotr_bytes = krb.finish().into_bytes(&krotr_buf).unwrap();
        let krotr = TlvData::overlay_bytes(krotr_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        assert_eq!(
            match_krot_spans(
                &dev_src,
                &MockSha384(false),
                &krotr,
                &dev_imgd,
                Some(KeyDomain::ROTR),
                &s_spans[..dev_n],
                &mut s_work,
                &mut auth,
            ),
            Err(ValidationError::KeyDomainMismatch)
        );
    }

    #[test]
    fn test_toctou_pkey_substitution_rejected() {
        use crate::ByteSpan;
        use crate::HashAlgorithm;
        use crate::ImgDescCrypto;
        use crate::test_mock_mldsa44::mock_ecdsa_p384_sign;
        use crate::test_mock_mldsa44::mock_ecdsa_p384_verify;
        use crate::test_mock_mldsa44::mock_mldsa44_pub_from_seed;
        use crate::test_mock_mldsa44::mock_mldsa44_sign;
        use crate::test_mock_mldsa44::mock_mldsa44_verify;
        use crate::verify_imgd_sigc_with_crypto;
        use core::cell::Cell;
        use crypto_tlv::HybridP384MlDsa44Fingerprint;
        use crypto_tlv::Sha2_256Digest;
        use key_rotation_tlv::KeyFingerprint;
        use openprot_fingerprints::FingerprintableKey;

        struct LocalCrypto;
        impl ImgDescCrypto for LocalCrypto {
            fn ecdsa_p384_verify(
                &self,
                pub_key_x: &[u8; 48],
                pub_key_y: &[u8; 48],
                message: &[u8],
                sig_r: &[u8; 48],
                sig_s: &[u8; 48],
            ) -> Result<bool, ValidationError> {
                Ok(mock_ecdsa_p384_verify(
                    pub_key_x, pub_key_y, message, sig_r, sig_s,
                ))
            }

            fn mldsa44_verify(
                &self,
                pub_key: &[u8; 1312],
                signature: &[u8; 2420],
                message: &[u8],
            ) -> Result<bool, ValidationError> {
                Ok(mock_mldsa44_verify(pub_key, signature, message))
            }
        }

        struct LocalKrrVerifier<'a>(&'a TlvItem<'a, KeyRotationRecord>);
        impl DescriptorVerifier for LocalKrrVerifier<'_> {
            fn verify_signature_container(
                &self,
                imgd: &TlvItem<'_, ImageDescriptor>,
                sigc: &TlvItem<'_, SignatureContainer>,
            ) -> Result<(), ValidationError> {
                verify_imgd_sigc_with_crypto(&LocalCrypto, imgd, sigc)
            }

            fn verify_streamed_signatures<S: DescriptorSource + ?Sized>(
                &self,
                source: &S,
                imgd: &TlvItem<'_, ImageDescriptor>,
                sigc_spans: &[SigcSpan],
                expected_key_domain: Option<KeyDomain>,
                work_buf: &mut [u32],
            ) -> Result<VerifiedSigcInfo, ValidationError> {
                let mut auth = [AuthorizedSigc::default(); MAX_STREAMED_SIGCS];
                verify_krr_authorized_spans_streaming(
                    source,
                    self,
                    &LocalCrypto,
                    self.0,
                    imgd,
                    expected_key_domain,
                    sigc_spans,
                    work_buf,
                    &mut auth,
                )
            }
        }

        struct UnusedHasher;
        impl RegionHasher for UnusedHasher {
            fn verify_measurement_group<I>(
                &self,
                _group: u32,
                _alg: HashAlgorithm,
                _expected_digest: &[u8],
                _spans: I,
            ) -> Result<(), ValidationError>
            where
                I: Iterator<Item = ByteSpan>,
            {
                Ok(())
            }
        }

        let build_m4p3_imgc = |buf: &mut [u32],
                               imgd_item: &TlvItem<'_, ImageDescriptor>,
                               imgd_bytes: &[u8],
                               x: &[u8; 48],
                               y: &[u8; 48],
                               seed: &[u8; 32]|
         -> (usize, [u8; 1312]) {
            let mldsa_pk = mock_mldsa44_pub_from_seed(seed);
            let mldsa_sig = mock_mldsa44_sign(&mldsa_pk, imgd_bytes);
            let (r, s) = mock_ecdsa_p384_sign(x, y, imgd_bytes);

            let (_, mut b) = TlvBuilder::new::<ImageDescriptorContainer>(buf).unwrap();
            b.add_copy(imgd_item).unwrap();
            b.add_in::<SignatureContainer, _>(|_, sb| {
                sb.add_in::<PublicKey, _>(|pkey, pb| {
                    pkey.key_domain = KeyDomain::PAYLOAD_PROD;
                    let k = pb.add::<HybridP384MlDsa44PublicMaterial>()?;
                    k.x.as_mut_bytes().copy_from_slice(x);
                    k.y.as_mut_bytes().copy_from_slice(y);
                    k.mldsa = mldsa_pk;
                    Ok(())
                })?;
                sb.add_in::<Signature, _>(|_, sigb| {
                    let sig = sigb.add::<HybridP384MlDsa44Signature>()?;
                    sig.r.as_mut_bytes().copy_from_slice(&r);
                    sig.s.as_mut_bytes().copy_from_slice(&s);
                    sig.mldsa = mldsa_sig;
                    Ok(())
                })?;
                Ok(())
            })
            .unwrap();
            (b.finish().into_bytes(buf).unwrap().len(), mldsa_pk)
        };

        let mut imgd_buf = [0u32; 128];
        let imgd_bytes = build_minimal_imgd(&mut imgd_buf, 0x2000);
        let imgd_item = TlvData::overlay_bytes(imgd_bytes)
            .unwrap()
            .iter::<ImageDescriptor>()
            .next()
            .unwrap();
        let opts = ValidationOptions {
            expected_descriptor_offset: None,
            flash_size: None,
            max_imgd_bytes: None,
            descriptor_alignment: 0x1000,
            region_alignment: 0x1000,
            write_protect_alignment: 0x1000,
            require_ascii_names: true,
            allow_sub_image_descriptor: false,
            expected_key_domain: None,
        };

        let honest_x = [0x11u8; 48];
        let honest_y = [0x22u8; 48];
        let honest_seed = [0x33u8; 32];
        let atk_x = [0xEEu8; 48];
        let atk_y = [0xFFu8; 48];
        let atk_seed = [0xDDu8; 32];

        let mut honest_buf = [0u32; 1536];
        let (honest_len, honest_mldsa) = build_m4p3_imgc(
            &mut honest_buf,
            &imgd_item,
            imgd_bytes,
            &honest_x,
            &honest_y,
            &honest_seed,
        );
        let honest_bytes = &honest_buf.as_bytes()[..honest_len];

        let mut attacker_buf = [0u32; 1536];
        let (attacker_len, _) = build_m4p3_imgc(
            &mut attacker_buf,
            &imgd_item,
            imgd_bytes,
            &atk_x,
            &atk_y,
            &atk_seed,
        );
        let attacker_bytes = &attacker_buf.as_bytes()[..attacker_len];
        assert_eq!(honest_bytes.len(), attacker_bytes.len());

        // KROT authorizes ONLY the honest M4P3 key:
        let honest_fp = HybridP384MlDsa44PublicMaterial {
            x: <[u32; 12]>::read_from_bytes(&honest_x).unwrap(),
            y: <[u32; 12]>::read_from_bytes(&honest_y).unwrap(),
            mldsa: honest_mldsa,
        }
        .fingerprint_sha256();
        let mut krot_buf = [0u32; 128];
        let (krot, mut kb) = TlvBuilder::new::<KeyRotationRecord>(&mut krot_buf).unwrap();
        krot.version = 2;
        krot.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        krot.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        kb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<HybridP384MlDsa44Fingerprint, _>(|_, eb| {
                eb.add::<Sha2_256Digest>()?.data = honest_fp;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let krot_bytes = kb.finish().into_bytes(&krot_buf).unwrap();
        let krot_item = TlvData::overlay_bytes(krot_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();

        // Honest non-mutating source succeeds and reports exact PKEY SHA-256:
        let mut s_imgd_buf = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut s_work_buf = [0u32; SIGC_WORK_WORDS];
        let mut s_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        let honest_source = SliceSource(honest_bytes);
        let (honest_imgd, honest_sigcs) = stream_and_validate_imgc(
            &honest_source,
            0,
            &OptsValidator(opts),
            &mut s_imgd_buf,
            &mut s_work_buf,
            &mut s_spans,
        )
        .unwrap();
        let span0 = s_spans[0];
        let expected_pkey_sha256 = sha256(
            read_pkey_from_span(&honest_source, &span0, &mut s_work_buf)
                .unwrap()
                .container
                .as_bytes(),
        );
        let mut auth_buf = [AuthorizedSigc::default(); MAX_STREAMED_SIGCS];
        let honest_info = verify_krr_authorized_spans_streaming(
            &honest_source,
            &LocalKrrVerifier(&krot_item),
            &LocalCrypto,
            &krot_item,
            &honest_imgd,
            None,
            &s_spans[..honest_sigcs],
            &mut s_work_buf,
            &mut auth_buf,
        )
        .unwrap();
        assert_eq!(honest_info.pkey_sha256, expected_pkey_sha256);

        // Mutating TOCTOU source: serves honest_bytes until Pass 2 PKEY read, then switches to
        // attacker_bytes on the Pass 3 SIGC read:
        struct MutatingToctouSource<'a> {
            honest: &'a [u8],
            attacker: &'a [u8],
            pkey_offset: usize,
            pkey_len: usize,
            sigc_offset: usize,
            sigc_len: usize,
            saw_pkey_read: Cell<bool>,
            swapped_sigc: Cell<bool>,
        }
        impl DescriptorSource for MutatingToctouSource<'_> {
            fn total_len(&self) -> usize {
                self.honest.len()
            }
            fn read_at(&self, offset: usize, out: &mut [u8]) -> Result<(), ValidationError> {
                if offset == self.pkey_offset && out.len() == self.pkey_len {
                    self.saw_pkey_read.set(true);
                    return SliceSource(self.honest).read_at(offset, out);
                }
                if self.saw_pkey_read.get()
                    && offset == self.sigc_offset
                    && out.len() == self.sigc_len
                {
                    self.swapped_sigc.set(true);
                    return SliceSource(self.attacker).read_at(offset, out);
                }
                SliceSource(self.honest).read_at(offset, out)
            }
        }

        // 1. Direct verify_krr_authorized_spans_streaming rejects Pass 3 PKEY swap with FlashReadError:
        let toctou_direct = MutatingToctouSource {
            honest: honest_bytes,
            attacker: attacker_bytes,
            pkey_offset: usize::try_from(span0.pkey_offset).unwrap(),
            pkey_len: usize::from(span0.pkey_words) * 4,
            sigc_offset: usize::try_from(span0.sigc_offset).unwrap(),
            sigc_len: usize::from(span0.sigc_words) * 4,
            saw_pkey_read: Cell::new(false),
            swapped_sigc: Cell::new(false),
        };
        assert_eq!(
            verify_krr_authorized_spans_streaming(
                &toctou_direct,
                &LocalKrrVerifier(&krot_item),
                &LocalCrypto,
                &krot_item,
                &honest_imgd,
                None,
                &s_spans[..honest_sigcs],
                &mut s_work_buf,
                &mut auth_buf,
            ),
            Err(ValidationError::FlashReadError)
        );
        assert!(toctou_direct.saw_pkey_read.get());
        assert!(toctou_direct.swapped_sigc.get());

        // 2. Full verify_descriptor_streaming rejects Pass 3 PKEY swap with FlashReadError:
        let toctou_orch = MutatingToctouSource {
            honest: honest_bytes,
            attacker: attacker_bytes,
            pkey_offset: usize::try_from(span0.pkey_offset).unwrap(),
            pkey_len: usize::from(span0.pkey_words) * 4,
            sigc_offset: usize::try_from(span0.sigc_offset).unwrap(),
            sigc_len: usize::from(span0.sigc_words) * 4,
            saw_pkey_read: Cell::new(false),
            swapped_sigc: Cell::new(false),
        };
        let mut orch_imgd = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut orch_work = [0u32; SIGC_WORK_WORDS];
        let mut orch_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        assert_eq!(
            verify_descriptor_streaming(
                &toctou_orch,
                0,
                &OptsValidator(opts),
                &LocalKrrVerifier(&krot_item),
                None::<(&UnusedHasher, _)>,
                &mut orch_imgd,
                &mut orch_work,
                &mut orch_spans,
            )
            .err(),
            Some(ValidationError::FlashReadError)
        );
        assert!(toctou_orch.saw_pkey_read.get());
        assert!(toctou_orch.swapped_sigc.get());
    }

    #[test]
    fn test_kfip_oversized_beats_trailing_iddg_and_expected_key_domain_streaming() {
        use crate::ByteSpan;
        use crate::HashAlgorithm;
        use crate::ImgDescCrypto;
        use crate::test_mock_mldsa44::mock_mldsa44_pub_from_seed;
        use crate::test_mock_mldsa44::mock_mldsa44_sign;
        use crate::test_mock_mldsa44::mock_mldsa44_verify;
        use crate::verify_imgd_sigc_with_crypto;
        use crypto_tlv::P256Signature;
        use key_rotation_tlv::ImgDescriptorDigest;
        use openprot_fingerprints::FingerprintableKey;

        struct LocalCrypto;
        impl ImgDescCrypto for LocalCrypto {
            fn mldsa44_verify(
                &self,
                pub_key: &[u8; 1312],
                signature: &[u8; 2420],
                message: &[u8],
            ) -> Result<bool, ValidationError> {
                Ok(mock_mldsa44_verify(pub_key, signature, message))
            }
        }
        struct LocalKrrVerifier<'a>(&'a TlvItem<'a, KeyRotationRecord>);
        impl DescriptorVerifier for LocalKrrVerifier<'_> {
            fn verify_signature_container(
                &self,
                imgd: &TlvItem<'_, ImageDescriptor>,
                sigc: &TlvItem<'_, SignatureContainer>,
            ) -> Result<(), ValidationError> {
                verify_imgd_sigc_with_crypto(&LocalCrypto, imgd, sigc)
            }
            fn verify_streamed_signatures<S: DescriptorSource + ?Sized>(
                &self,
                source: &S,
                imgd: &TlvItem<'_, ImageDescriptor>,
                sigc_spans: &[SigcSpan],
                expected_key_domain: Option<KeyDomain>,
                work_buf: &mut [u32],
            ) -> Result<VerifiedSigcInfo, ValidationError> {
                let mut auth = [AuthorizedSigc::default(); MAX_STREAMED_SIGCS];
                verify_krr_authorized_spans_streaming(
                    source,
                    self,
                    &LocalCrypto,
                    self.0,
                    imgd,
                    expected_key_domain,
                    sigc_spans,
                    work_buf,
                    &mut auth,
                )
            }
        }
        struct UnusedHasher;
        impl RegionHasher for UnusedHasher {
            fn verify_measurement_group<I>(
                &self,
                _group: u32,
                _alg: HashAlgorithm,
                _expected_digest: &[u8],
                _spans: I,
            ) -> Result<(), ValidationError>
            where
                I: Iterator<Item = ByteSpan>,
            {
                Ok(())
            }
        }

        let mut imgd_buf = [0u32; 128];
        let imgd_bytes = build_minimal_imgd(&mut imgd_buf, 0x2000);
        let imgd_item = TlvData::overlay_bytes(imgd_bytes)
            .unwrap()
            .iter::<ImageDescriptor>()
            .next()
            .unwrap();
        let imgd_digest = compute_imgd_digest(&imgd_item);
        let mldsa_pk = mock_mldsa44_pub_from_seed(&[0x61u8; 32]);
        let mldsa_sig = mock_mldsa44_sign(&mldsa_pk, imgd_bytes);
        let mldsa_fp = MlDsa44PublicMaterial { mldsa: mldsa_pk }.fingerprint_sha256();

        // SIGC #0: ML44 (PKEY 333w fits in 400w work_buf; full SIGC 944w exceeds 400w work_buf).
        // SIGC #1: small unsupported P256 SIGC (~40w, authorized only via KROT.IDDG).
        let mut imgc_buf = [0u32; 1536];
        let (_, mut b) = TlvBuilder::new::<ImageDescriptorContainer>(&mut imgc_buf).unwrap();
        b.add_copy(&imgd_item).unwrap();
        b.add_in::<SignatureContainer, _>(|_, sb| {
            sb.add_in::<PublicKey, _>(|pkey, pb| {
                pkey.key_domain = KeyDomain::PAYLOAD_PROD;
                pb.add::<MlDsa44PublicMaterial>()?.mldsa = mldsa_pk;
                Ok(())
            })?;
            sb.add_in::<Signature, _>(|_, sigb| {
                sigb.add::<MlDsa44Signature>()?.mldsa = mldsa_sig;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        b.add_in::<SignatureContainer, _>(|_, sb| {
            sb.add_in::<PublicKey, _>(|pkey, pb| {
                pkey.key_domain = KeyDomain::PAYLOAD_PROD;
                let _ = pb.add::<P256PublicMaterial>()?;
                Ok(())
            })?;
            sb.add_in::<Signature, _>(|_, sigb| {
                let _ = sigb.add::<P256Signature>()?;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let imgc_bytes = b.finish().into_bytes(&imgc_buf).unwrap();

        let mut krot_buf = [0u32; 160];
        let (krot, mut kb) = TlvBuilder::new::<KeyRotationRecord>(&mut krot_buf).unwrap();
        krot.version = 2;
        krot.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        krot.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        kb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<MlDsa44Fingerprint, _>(|_, eb| {
                eb.add::<Sha2_256Digest>()?.data = mldsa_fp;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        kb.add_in::<ImgDescriptorDigest, _>(|_, ib| {
            ib.add::<Sha2_256Digest>()?.data = imgd_digest;
            Ok(())
        })
        .unwrap();
        let krot_bytes = kb.finish().into_bytes(&krot_buf).unwrap();
        let krot_item = TlvData::overlay_bytes(krot_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();

        let opts = ValidationOptions {
            expected_descriptor_offset: Some(0x2000),
            flash_size: Some(0x8000),
            max_imgd_bytes: None,
            descriptor_alignment: 0x1000,
            region_alignment: 0x1000,
            write_protect_alignment: 0x1000,
            require_ascii_names: true,
            allow_sub_image_descriptor: false,
            expected_key_domain: None,
        };
        let mut s_imgd = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut small_work = [0u32; 400];
        let mut s_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        assert_eq!(
            verify_descriptor_streaming(
                &SliceSource(imgc_bytes),
                0,
                &OptsValidator(opts),
                &LocalKrrVerifier(&krot_item),
                None::<(&UnusedHasher, _)>,
                &mut s_imgd,
                &mut small_work,
                &mut s_spans,
            )
            .err(),
            Some(ValidationError::WorkBufferTooSmall)
        );

        // With full work_buf, verify_descriptor_streaming enforces options.expected_key_domain:
        let mut full_work = [0u32; SIGC_WORK_WORDS];
        let (_, _, ok_info) = verify_descriptor_streaming(
            &SliceSource(imgc_bytes),
            0,
            &OptsValidator(opts.with_expected_key_domain(Some(KeyDomain::PAYLOAD_PROD))),
            &LocalKrrVerifier(&krot_item),
            None::<(&UnusedHasher, _)>,
            &mut s_imgd,
            &mut full_work,
            &mut s_spans,
        )
        .unwrap();
        assert_eq!(ok_info.sigc_idx, 0);
        assert_eq!(ok_info.key_index, 0);
        assert_eq!(ok_info.verified_measurement_groups, 0);
        assert_eq!(
            verify_descriptor_streaming(
                &SliceSource(imgc_bytes),
                0,
                &OptsValidator(opts.with_expected_key_domain(Some(KeyDomain::BIOS_PROD))),
                &LocalKrrVerifier(&krot_item),
                None::<(&UnusedHasher, _)>,
                &mut s_imgd,
                &mut full_work,
                &mut s_spans,
            )
            .err(),
            Some(ValidationError::KeyDomainMismatch)
        );
        assert_eq!(
            verify_descriptor_streaming(
                &SliceSource(imgc_bytes),
                0,
                &OptsValidator(opts.with_expected_key_domain(Some(KeyDomain::ROTR))),
                &LocalKrrVerifier(&krot_item),
                None::<(&UnusedHasher, _)>,
                &mut s_imgd,
                &mut full_work,
                &mut s_spans,
            )
            .err(),
            Some(ValidationError::KeyDomainMismatch)
        );
    }
}

#[cfg(test)]
mod reference_oracle {
    //! Minimal, whole-buffer in-memory reference oracle used exclusively in unit tests as
    //! differential ground truth for the streaming `IMGC` and `KROT` engine.

    use super::*;
    use crate::ImgDescCrypto;
    use crate::ValidationOptions;
    use crate::validator::check_header_allow_padding;
    use crate::validator::for_each_child_exact;
    use crate::validator::parse_single_root;
    use crate::validator::validate_imgd_structure_with_options;
    use crate::validator::validate_sigc_structure;
    use crate::verify_imgd_sigc_with_domain;
    use crate::verify_sigc_with_crypto;
    use crypto_tlv::SignatureContainerExt;
    use imgdesc_tlv::ImageDescriptorContainerExt;

    pub fn oracle_validate_imgc<'a>(
        source_bytes: &'a [u8],
        offset: usize,
        options: &ValidationOptions,
    ) -> Result<
        (
            TlvItem<'a, ImageDescriptorContainer>,
            TlvItem<'a, ImageDescriptor>,
            usize,
        ),
        ValidationError,
    > {
        let hdr_end = offset
            .checked_add(8)
            .ok_or(ValidationError::MalformedTlvStream)?;
        let hdr_bytes = source_bytes
            .get(offset..hdr_end)
            .ok_or(ValidationError::MalformedTlvStream)?;
        let hdr = TlvHeader::read_from_bytes(hdr_bytes)
            .map_err(|_| ValidationError::MalformedTlvStream)?;
        check_header_no_padding(&hdr)?;

        let total_bytes = (2usize
            .checked_add(usize::from(hdr.word_len))
            .ok_or(ValidationError::MalformedTlvStream)?)
        .checked_mul(4)
        .ok_or(ValidationError::MalformedTlvStream)?;
        let end = offset
            .checked_add(total_bytes)
            .ok_or(ValidationError::MalformedTlvStream)?;
        let imgc_bytes = source_bytes
            .get(offset..end)
            .ok_or(ValidationError::MalformedTlvStream)?;

        let first = parse_single_root(imgc_bytes)?;
        if first.container.header.tag != ImageDescriptorContainer::TAG {
            return Err(ValidationError::MissingImageDescriptor);
        }
        let imgc = first
            .cast::<ImageDescriptorContainer>()
            .ok_or(ValidationError::MalformedTlvStream)?;
        let total_bytes_u32 =
            u32::try_from(total_bytes).map_err(|_| ValidationError::MalformedTlvStream)?;

        let mut found_imgd: Option<TlvItem<'a, ImageDescriptor>> = None;
        let mut sigc_count = 0usize;
        let mut unknown_count = 0usize;
        let mut seen_non_imgd = false;

        for_each_child_exact(imgc.extra, |child| {
            if child.container.header.tag == ImageDescriptor::TAG {
                if seen_non_imgd {
                    return Err(ValidationError::OutOfOrderOrInterleavedSubTlv);
                }
                if found_imgd.is_some() {
                    return Err(ValidationError::DuplicateImageDescriptor);
                }
                let imgd = child
                    .cast::<ImageDescriptor>()
                    .ok_or(ValidationError::MalformedTlvStream)?;
                validate_imgd_structure_with_options(&imgd, options, Some(total_bytes_u32))?;
                found_imgd = Some(imgd);
            } else if child.container.header.tag == SignatureContainer::TAG {
                seen_non_imgd = true;
                let sigc = child
                    .cast::<SignatureContainer>()
                    .ok_or(ValidationError::MalformedSignatureContainer)?;
                validate_sigc_structure(&sigc)?;
                sigc_count = sigc_count
                    .checked_add(1)
                    .ok_or(ValidationError::MalformedTlvStream)?;
            } else {
                seen_non_imgd = true;
                unknown_count = unknown_count
                    .checked_add(1)
                    .ok_or(ValidationError::MalformedTlvStream)?;
                if unknown_count > MAX_UNKNOWN_IMGC_CHILDREN {
                    return Err(ValidationError::MalformedTlvStream);
                }
                check_header_allow_padding(
                    &child.container.header,
                    &child.container.payload,
                    false,
                )?;
            }
            Ok(())
        })?;

        let imgd = found_imgd.ok_or(ValidationError::MissingImageDescriptor)?;
        if sigc_count == 0 {
            return Err(ValidationError::MissingSignatureContainer);
        }
        Ok((imgc, imgd, sigc_count))
    }

    pub fn oracle_verify_krr<C: ImgDescCrypto>(
        crypto: &C,
        imgc: &TlvItem<'_, ImageDescriptorContainer>,
        imgd: &TlvItem<'_, ImageDescriptor>,
        krot: &TlvItem<'_, KeyRotationRecord>,
        expected_key_domain: Option<KeyDomain>,
        work_buf_words: usize,
    ) -> Result<VerifiedSigcInfo, ValidationError> {
        use openprot_fingerprints::verify_public_key_matches_fingerprint;

        let vers = imgd.version().ok_or(ValidationError::MissingVersion)?;
        if krot.data.image_vendor.name != vers.data.image_vendor.name
            || krot.data.image_family.name != vers.data.image_family.name
        {
            return Err(ValidationError::VendorOrFamilyMismatch);
        }
        let legacy_image_family = krot.legacy_image_family().map(|lgif| lgif.data.family);
        let imgd_bytes = imgd.container.as_bytes();
        let imgd_digest = compute_imgd_digest(imgd);
        let (iddg_matched, saw_unsupported_iddg) =
            match_krot_iddg(crypto, krot, imgd_bytes, &imgd_digest)?;

        let mut saw_allowed_domain = false;
        let mut saw_oversized_allowed_pkey = false;
        let mut saw_krot_matched_disallowed_domain = false;
        let mut saw_any_disallowed_domain = false;
        let mut saw_unsupported_kfip = false;
        let mut last_allowed_untrusted_domain = KeyDomain::UNSPECIFIED;

        let mut kfip_candidates = [None; MAX_STREAMED_SIGCS];
        let mut kfip_count = 0usize;
        let mut iddg_candidates = [None; MAX_STREAMED_SIGCS];
        let mut iddg_count = 0usize;

        for (sigc_idx, sigc) in imgc.signature().enumerate() {
            let pkey = sigc
                .public_key()
                .ok_or(ValidationError::MalformedSignatureContainer)?;
            let domain_ok = key_domain_allowed(
                pkey.data.key_domain,
                vers.data.image_domain,
                expected_key_domain,
            );
            if pkey.container.as_words().len() > work_buf_words {
                if domain_ok {
                    saw_allowed_domain = true;
                    saw_oversized_allowed_pkey = true;
                    last_allowed_untrusted_domain = pkey.data.key_domain;
                } else {
                    saw_any_disallowed_domain = true;
                    if iddg_matched {
                        saw_krot_matched_disallowed_domain = true;
                    }
                }
                continue;
            }
            if domain_ok {
                saw_allowed_domain = true;
                last_allowed_untrusted_domain = pkey.data.key_domain;
            } else {
                saw_any_disallowed_domain = true;
            }
            let mut pkey_sha384 = LazySha384::Uncomputed;
            let mut matched_kfip = None;
            for (kfip_idx, kfip) in krot.fingerprint().enumerate() {
                let mut is_match = verify_public_key_matches_fingerprint(&pkey, &kfip);
                if !is_match
                    && let Some(km) = pkey.key_material()
                    && let Some(KfipDigest::Sha384(expected_384)) =
                        extract_kfip_digest(pkey.data.key_domain, pkey_material_tag(&km), &kfip)
                {
                    match pkey_sha384
                        .matches(expected_384, || crypto.sha384(pkey_material_bytes(&km)))?
                    {
                        Some(m) => is_match = m,
                        None => {
                            if domain_ok {
                                saw_unsupported_kfip = true;
                            }
                        }
                    }
                }
                if is_match {
                    let idx_u16 =
                        u16::try_from(kfip_idx).map_err(|_| ValidationError::TooManySignatures)?;
                    if idx_u16 == u16::MAX {
                        return Err(ValidationError::TooManySignatures);
                    }
                    matched_kfip = Some(idx_u16);
                    break;
                }
            }

            if domain_ok && let Some(kfip_idx) = matched_kfip {
                let slot = kfip_candidates
                    .get_mut(kfip_count)
                    .ok_or(ValidationError::TooManySignatures)?;
                *slot = Some((sigc_idx, kfip_idx));
                kfip_count += 1;
            } else if domain_ok && iddg_matched {
                let slot = iddg_candidates
                    .get_mut(iddg_count)
                    .ok_or(ValidationError::TooManySignatures)?;
                *slot = Some((sigc_idx, u16::MAX));
                iddg_count += 1;
            } else if !domain_ok && (matched_kfip.is_some() || iddg_matched) {
                saw_krot_matched_disallowed_domain = true;
            }
        }

        let mut saw_kfip_oversized = false;
        let mut saw_oversized = false;
        let mut first_kfip_err: Option<ValidationError> = None;
        let mut last_err: Option<ValidationError> = None;
        let found_authorized = kfip_count > 0 || iddg_count > 0;
        for &(sigc_idx, key_index) in kfip_candidates[..kfip_count]
            .iter()
            .chain(iddg_candidates[..iddg_count].iter())
            .flatten()
        {
            let sigc = imgc
                .signature()
                .nth(sigc_idx)
                .ok_or(ValidationError::MalformedSignatureContainer)?;
            let pkey = sigc
                .public_key()
                .ok_or(ValidationError::MalformedSignatureContainer)?;
            if sigc.container.as_words().len() > work_buf_words {
                if key_index != u16::MAX {
                    saw_kfip_oversized = true;
                } else {
                    saw_oversized = true;
                }
                continue;
            }
            match verify_sigc_with_crypto(crypto, imgd_bytes, &sigc) {
                Ok(()) => {
                    return Ok(VerifiedSigcInfo {
                        sigc_idx,
                        key_index,
                        imgd_digest,
                        pkey_sha256: sha256(pkey.container.as_bytes()),
                        legacy_image_family,
                        verified_key: if key_index == u16::MAX {
                            None
                        } else {
                            summarize_pkey(&pkey)
                        },
                        verified_measurement_groups: 0,
                    });
                }
                Err(
                    e @ (ValidationError::FlashReadError | ValidationError::CryptoBackendError(_)),
                ) => return Err(e),
                Err(e) => {
                    if key_index != u16::MAX
                        && (first_kfip_err.is_none()
                            || matches!(
                                first_kfip_err,
                                Some(ValidationError::UnsupportedCryptoAlgorithm)
                            ))
                    {
                        first_kfip_err = Some(e);
                    }
                    last_err = Some(e);
                }
            }
        }

        if found_authorized {
            if let Some(err) = first_kfip_err {
                Err(err)
            } else if saw_kfip_oversized {
                Err(ValidationError::WorkBufferTooSmall)
            } else if let Some(err) = last_err {
                Err(err)
            } else if saw_oversized {
                Err(ValidationError::WorkBufferTooSmall)
            } else {
                Err(ValidationError::InvalidSignature)
            }
        } else if saw_krot_matched_disallowed_domain
            || (saw_any_disallowed_domain && !saw_allowed_domain)
        {
            Err(ValidationError::KeyDomainMismatch)
        } else if (!iddg_matched && saw_unsupported_iddg) || saw_unsupported_kfip {
            Err(ValidationError::UnsupportedCryptoAlgorithm)
        } else if saw_oversized_allowed_pkey {
            Err(ValidationError::WorkBufferTooSmall)
        } else {
            Err(ValidationError::UntrustedOrRevokedKey {
                key_domain: last_allowed_untrusted_domain,
            })
        }
    }

    pub fn oracle_verify_self_consistent<C: ImgDescCrypto>(
        crypto: &C,
        imgc: &TlvItem<'_, ImageDescriptorContainer>,
        imgd: &TlvItem<'_, ImageDescriptor>,
        expected_key_domain: Option<KeyDomain>,
        work_buf_words: usize,
    ) -> Result<VerifiedSigcInfo, ValidationError> {
        let vers = imgd.version().ok_or(ValidationError::MissingVersion)?;
        let mut has_sigc = false;
        let mut first_pkey_sha256 = [0u8; 32];
        let mut first_verified_key = None;
        for (idx, sigc) in imgc.signature().enumerate() {
            if sigc.container.as_words().len() > work_buf_words {
                let pkey = sigc
                    .public_key()
                    .ok_or(ValidationError::MalformedSignatureContainer)?;
                if !key_domain_allowed(
                    pkey.data.key_domain,
                    vers.data.image_domain,
                    expected_key_domain,
                ) {
                    return Err(ValidationError::KeyDomainMismatch);
                }
                return Err(ValidationError::WorkBufferTooSmall);
            }
            verify_imgd_sigc_with_domain(crypto, imgd, &sigc, expected_key_domain)?;
            if idx == 0 {
                let pkey = sigc
                    .public_key()
                    .ok_or(ValidationError::MalformedSignatureContainer)?;
                first_pkey_sha256 = sha256(pkey.container.as_bytes());
                first_verified_key = summarize_pkey(&pkey);
            }
            has_sigc = true;
        }
        if !has_sigc {
            return Err(ValidationError::NoValidSignatureFound);
        }
        Ok(VerifiedSigcInfo {
            sigc_idx: 0,
            key_index: u16::MAX,
            imgd_digest: compute_imgd_digest(imgd),
            pkey_sha256: first_pkey_sha256,
            legacy_image_family: None,
            verified_key: first_verified_key,
            verified_measurement_groups: 0,
        })
    }
}

#[cfg(test)]
mod differential_tests {
    use super::reference_oracle::*;
    use super::*;
    use crate::IMG_DESCRIPTOR_MAGIC;
    use crate::ImgDescCrypto;
    use crate::ValidationOptions;
    use crate::test_mock_mldsa44::MLDSA44_PUBLIC_KEY_BYTES;
    use crate::test_mock_mldsa44::mock_ecdsa_p384_sign;
    use crate::test_mock_mldsa44::mock_ecdsa_p384_verify;
    use crate::test_mock_mldsa44::mock_mldsa44_pub_from_seed;
    use crate::test_mock_mldsa44::mock_mldsa44_sign;
    use crate::test_mock_mldsa44::mock_mldsa44_verify;
    use crate::test_mock_mldsa44::mock_sha384;
    use crate::verify_imgd_sigc_with_crypto;
    use crypto_tlv::HybridP256SlhDsaSignature;
    use crypto_tlv::HybridP384MlDsa44Fingerprint;
    use crypto_tlv::HybridP384MlDsa44PublicMaterial;
    use crypto_tlv::MlDsa44Fingerprint;
    use crypto_tlv::MlDsa44PublicMaterial;
    use crypto_tlv::MlDsa44Signature;
    use crypto_tlv::P256PublicMaterial;
    use crypto_tlv::P256Signature;
    use crypto_tlv::P384PublicMaterial;
    use crypto_tlv::P384Signature;
    use crypto_tlv::Sha2_256Digest;
    use crypto_tlv::Sha2_384Digest;
    use crypto_tlv::SlhDsaPublicMaterial;
    use crypto_tlv::SlhDsaSignature;
    use identity_tlv::ImageFamily;
    use identity_tlv::ImageVendor;
    use imgdesc_tlv::ImageDomain;
    use imgdesc_tlv::ImageVersion;
    use imgdesc_tlv::PayloadVersion;
    use imgdesc_tlv::Region;
    use imgdesc_tlv::RegionFlags;
    use imgdesc_tlv::Timestamp;
    use key_rotation_tlv::ImgDescriptorDigest;
    use key_rotation_tlv::KeyFingerprint;
    use key_rotation_tlv::LegacyImageFamily;
    use openprot_fingerprints::FingerprintableKey;
    use openprot_tlv::TlvBuilder;

    struct OptsValidator(ValidationOptions);
    impl StructureValidator for OptsValidator {
        fn validation_options(&self) -> ValidationOptions {
            self.0
        }
    }

    struct DiffCrypto {
        allow_sha384: bool,
    }
    impl ImgDescCrypto for DiffCrypto {
        fn ecdsa_p384_verify(
            &self,
            pub_key_x: &[u8; 48],
            pub_key_y: &[u8; 48],
            message: &[u8],
            sig_r: &[u8; 48],
            sig_s: &[u8; 48],
        ) -> Result<bool, ValidationError> {
            Ok(mock_ecdsa_p384_verify(
                pub_key_x, pub_key_y, message, sig_r, sig_s,
            ))
        }

        fn mldsa44_verify(
            &self,
            pub_key: &[u8; 1312],
            signature: &[u8; 2420],
            message: &[u8],
        ) -> Result<bool, ValidationError> {
            Ok(mock_mldsa44_verify(pub_key, signature, message))
        }

        fn sha384(&self, message: &[u8]) -> Result<[u8; 48], ValidationError> {
            if self.allow_sha384 {
                Ok(mock_sha384(message))
            } else {
                Err(ValidationError::UnsupportedCryptoAlgorithm)
            }
        }
    }

    struct DiffVerifier<'a> {
        krot: Option<&'a TlvItem<'a, KeyRotationRecord>>,
        allow_sha384: bool,
    }
    impl DescriptorVerifier for DiffVerifier<'_> {
        fn verify_signature_container(
            &self,
            imgd: &TlvItem<'_, ImageDescriptor>,
            sigc: &TlvItem<'_, SignatureContainer>,
        ) -> Result<(), ValidationError> {
            verify_imgd_sigc_with_crypto(
                &DiffCrypto {
                    allow_sha384: self.allow_sha384,
                },
                imgd,
                sigc,
            )
        }

        fn verify_streamed_signatures<S: DescriptorSource + ?Sized>(
            &self,
            source: &S,
            imgd: &TlvItem<'_, ImageDescriptor>,
            sigc_spans: &[SigcSpan],
            expected_key_domain: Option<KeyDomain>,
            work_buf: &mut [u32],
        ) -> Result<VerifiedSigcInfo, ValidationError> {
            if let Some(krot) = self.krot {
                let mut authorized = [AuthorizedSigc::default(); MAX_STREAMED_SIGCS];
                verify_krr_authorized_spans_streaming(
                    source,
                    self,
                    &DiffCrypto {
                        allow_sha384: self.allow_sha384,
                    },
                    krot,
                    imgd,
                    expected_key_domain,
                    sigc_spans,
                    work_buf,
                    &mut authorized,
                )
            } else {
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
    }

    struct UnusedHasher;
    impl RegionHasher for UnusedHasher {
        fn verify_measurement_group<I>(
            &self,
            _group: u32,
            _alg: crate::HashAlgorithm,
            _expected_digest: &[u8],
            _spans: I,
        ) -> Result<(), ValidationError>
        where
            I: Iterator<Item = crate::ByteSpan>,
        {
            Ok(())
        }
    }

    fn opts_4k(expected_offset: Option<u32>, flash_size: Option<u32>) -> ValidationOptions {
        ValidationOptions {
            expected_descriptor_offset: expected_offset,
            flash_size,
            max_imgd_bytes: None,
            descriptor_alignment: 0x1000,
            region_alignment: 0x1000,
            write_protect_alignment: 0x1000,
            require_ascii_names: true,
            allow_sub_image_descriptor: false,
            expected_key_domain: None,
        }
    }

    fn build_basic_imgd(buf: &mut [u32], desc_offset: u32, desc_reg_size: u32) -> &[u8] {
        let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(buf).unwrap();
        imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = desc_offset;
        b.add_in::<PayloadVersion, _>(|vers, vb| {
            vers.security_version = 3;
            vers.image_vendor = ImageVendor {
                name: *b"GOOGLE\0\0",
            };
            vers.image_family = ImageFamily {
                name: *b"FAM1\0\0\0\0",
            };
            vers.image_domain = ImageDomain::PROD;
            vers.image_timestamp = Timestamp { lo: 42, hi: 0 };
            let _ = vb.add_with_ext::<ImageVersion>(b"2.0.0")?;
            Ok(())
        })
        .unwrap();
        *b.add::<Region>().unwrap() = Region {
            name: *b"IMGDESC\0",
            offset: desc_offset,
            size: desc_reg_size,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new().with_write_protect(true),
        };
        b.finish().into_bytes(buf).unwrap()
    }

    fn add_ml44_sigc(
        b: &mut TlvBuilder<'_>,
        imgd_bytes: &[u8],
        seed: &[u8; 32],
        key_domain: KeyDomain,
    ) -> [u8; MLDSA44_PUBLIC_KEY_BYTES] {
        let mldsa_pk = mock_mldsa44_pub_from_seed(seed);
        let mldsa_sig = mock_mldsa44_sign(&mldsa_pk, imgd_bytes);
        b.add_in::<SignatureContainer, _>(|_, sb| {
            sb.add_in::<PublicKey, _>(|pkey, pb| {
                pkey.key_domain = key_domain;
                let k = pb.add::<MlDsa44PublicMaterial>()?;
                k.mldsa = mldsa_pk;
                Ok(())
            })?;
            sb.add_in::<Signature, _>(|_, sigb| {
                let sig = sigb.add::<MlDsa44Signature>()?;
                sig.mldsa = mldsa_sig;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        mldsa_pk
    }

    fn add_m4p3_sigc(
        b: &mut TlvBuilder<'_>,
        imgd_bytes: &[u8],
        pk_x: &[u8; 48],
        pk_y: &[u8; 48],
        seed: &[u8; 32],
        key_domain: KeyDomain,
    ) -> [u8; MLDSA44_PUBLIC_KEY_BYTES] {
        let mldsa_pk = mock_mldsa44_pub_from_seed(seed);
        let mldsa_sig = mock_mldsa44_sign(&mldsa_pk, imgd_bytes);
        let (r, s) = mock_ecdsa_p384_sign(pk_x, pk_y, imgd_bytes);
        b.add_in::<SignatureContainer, _>(|_, sb| {
            sb.add_in::<PublicKey, _>(|pkey, pb| {
                pkey.key_domain = key_domain;
                let k = pb.add::<HybridP384MlDsa44PublicMaterial>()?;
                k.x.as_mut_bytes().copy_from_slice(pk_x);
                k.y.as_mut_bytes().copy_from_slice(pk_y);
                k.mldsa = mldsa_pk;
                Ok(())
            })?;
            sb.add_in::<Signature, _>(|_, sigb| {
                let sig = sigb.add::<HybridP384MlDsa44Signature>()?;
                sig.r.as_mut_bytes().copy_from_slice(&r);
                sig.s.as_mut_bytes().copy_from_slice(&s);
                sig.mldsa = mldsa_sig;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        mldsa_pk
    }

    fn add_spx_sigc(b: &mut TlvBuilder<'_>, pk_word: u32, key_domain: KeyDomain) {
        b.add_in::<SignatureContainer, _>(|_, sb| {
            sb.add_in::<PublicKey, _>(|pkey, pb| {
                pkey.key_domain = key_domain;
                let k = pb.add::<SlhDsaPublicMaterial>()?;
                k.slhdsa = [pk_word; 8];
                Ok(())
            })?;
            sb.add_in::<Signature, _>(|_, sigb| {
                let sig = sigb.add::<SlhDsaSignature>()?;
                sig.slhdsa[0] = pk_word;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
    }

    /// Asserts exact equivalence between streaming validation + optional KRR/self verification
    /// and the whole-buffer reference oracle with configurable `work_buf_words` and `allow_sha384`.
    fn assert_equiv_structure_and_auth_with_cfg(
        source_bytes: &[u8],
        offset: usize,
        options: &ValidationOptions,
        krot: Option<&TlvItem<'_, KeyRotationRecord>>,
        imgd_buf_words: usize,
        work_buf_words: usize,
        allow_sha384: bool,
    ) -> Result<(usize, Option<VerifiedSigcInfo>), ValidationError> {
        let oracle_struct = oracle_validate_imgc(source_bytes, offset, options);

        let source = SliceSource(source_bytes);
        let validator = OptsValidator(*options);
        let mut imgd_backing = [0u32; 1024];
        let mut work_backing = [0u32; 2048];
        let mut spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        let stream_struct = stream_and_validate_imgc(
            &source,
            offset,
            &validator,
            &mut imgd_backing[..imgd_buf_words],
            &mut work_backing[..work_buf_words],
            &mut spans,
        );

        let verifier = DiffVerifier { krot, allow_sha384 };
        let crypto = DiffCrypto { allow_sha384 };
        let mut orch_imgd_backing = [0u32; 1024];
        let mut orch_work_backing = [0u32; 2048];
        let mut orch_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        let orch_res = verify_descriptor_streaming(
            &source,
            offset,
            &validator,
            &verifier,
            None::<(&UnusedHasher, _)>,
            &mut orch_imgd_backing[..imgd_buf_words],
            &mut orch_work_backing[..work_buf_words],
            &mut orch_spans,
        );

        match (&oracle_struct, &stream_struct) {
            (Ok((_, o_imgd, o_sigcs)), Ok((s_imgd, s_sigcs))) => {
                assert_eq!(o_imgd.container.as_bytes(), s_imgd.container.as_bytes());
                assert_eq!(o_sigcs, s_sigcs);
            }
            (Err(o_err), Err(s_err)) => {
                assert_eq!(
                    o_err, s_err,
                    "oracle error {o_err:?} != streaming error {s_err:?}"
                );
                assert_eq!(orch_res.err(), Some(*s_err));
                return Err(*s_err);
            }
            (o, s) => panic!(
                "oracle ({:?}) and streaming ({:?}) disagreed on structure",
                o.as_ref().map(|(_, _, c)| *c),
                s.as_ref().map(|(_, c)| *c),
            ),
        }

        let (o_imgc, o_imgd, _) = oracle_struct.unwrap();
        let (s_imgd, s_sigcs) = stream_struct.unwrap();

        let (o_auth, s_auth) = if let Some(krot_item) = krot {
            let mut authorized = [AuthorizedSigc::default(); MAX_STREAMED_SIGCS];
            (
                oracle_verify_krr(
                    &crypto,
                    &o_imgc,
                    &o_imgd,
                    krot_item,
                    options.expected_key_domain,
                    work_buf_words,
                ),
                verify_krr_authorized_spans_streaming(
                    &source,
                    &verifier,
                    &crypto,
                    krot_item,
                    &s_imgd,
                    options.expected_key_domain,
                    &spans[..s_sigcs],
                    &mut work_backing[..work_buf_words],
                    &mut authorized,
                ),
            )
        } else {
            (
                oracle_verify_self_consistent(
                    &crypto,
                    &o_imgc,
                    &o_imgd,
                    options.expected_key_domain,
                    work_buf_words,
                ),
                verify_self_consistent_sigcs_streaming(
                    &source,
                    &verifier,
                    &s_imgd,
                    options.expected_key_domain,
                    &spans[..s_sigcs],
                    &mut work_backing[..work_buf_words],
                ),
            )
        };
        assert_eq!(o_auth, s_auth, "auth mismatch between oracle and streaming");
        match (&s_auth, &orch_res) {
            (Ok(s_info), Ok((o2_imgd, o2_sigcs, o2_info))) => {
                assert_eq!(o2_imgd.container.as_bytes(), s_imgd.container.as_bytes());
                assert_eq!(*o2_sigcs, s_sigcs);
                assert_eq!(o2_info, s_info);
            }
            (Err(s_e), Err(o2_e)) => assert_eq!(s_e, o2_e),
            _ => panic!("verify_descriptor_streaming disagreed with step-by-step streaming"),
        }
        let info = s_auth?;
        Ok((s_sigcs, Some(info)))
    }

    fn assert_equiv_structure_and_auth(
        source_bytes: &[u8],
        offset: usize,
        options: &ValidationOptions,
        krot: Option<&TlvItem<'_, KeyRotationRecord>>,
        imgd_buf_words: usize,
    ) -> Result<(usize, Option<VerifiedSigcInfo>), ValidationError> {
        assert_equiv_structure_and_auth_with_cfg(
            source_bytes,
            offset,
            options,
            krot,
            imgd_buf_words,
            SIGC_WORK_WORDS,
            false,
        )
    }

    #[test]
    fn test_differential_valid_algorithms_multi_sigc_oversized_and_offset() {
        let mut imgd_buf = [0u32; 256];
        let imgd_bytes = build_basic_imgd(&mut imgd_buf, 0x2000, 0x8000);
        let imgd_item = TlvData::overlay_bytes(imgd_bytes)
            .unwrap()
            .iter::<ImageDescriptor>()
            .next()
            .unwrap();
        let imgd_digest = compute_imgd_digest(&imgd_item);
        let opts = opts_4k(Some(0x2000), Some(0x1_0000));

        let pk_x = [0x31u8; 48];
        let pk_y = [0x41u8; 48];
        let seed_a = [0x51u8; 32];
        let seed_b = [0x61u8; 32];
        let seed_c = [0x71u8; 32];

        // 1. Valid M4P3 at non-zero flash offset (0x2000 inside 64 KiB flash):
        let mut m4p3_imgc_buf = [0u32; 1536];
        let (_, mut b) = TlvBuilder::new::<ImageDescriptorContainer>(&mut m4p3_imgc_buf).unwrap();
        b.add_copy(&imgd_item).unwrap();
        let _ = add_m4p3_sigc(
            &mut b,
            imgd_bytes,
            &[0x91u8; 48],
            &[0x92u8; 48],
            &seed_c,
            KeyDomain::PAYLOAD_PROD,
        );
        let m4p3_iddg_bytes = b.finish().into_bytes(&m4p3_imgc_buf).unwrap();

        let mut flash = [0xFFu32; 0x4000]; // 64 KiB (4-byte aligned)
        let off = 0x2000usize;
        flash.as_mut_bytes()[off..off + m4p3_iddg_bytes.len()].copy_from_slice(m4p3_iddg_bytes);
        assert_eq!(
            peek_streamed_imgd_words(&SliceSource(flash.as_bytes()), off).unwrap() * 4,
            imgd_bytes.len()
        );
        let (sigcs, info) =
            assert_equiv_structure_and_auth(flash.as_bytes(), off, &opts, None, 512).unwrap();
        assert_eq!(sigcs, 1);
        assert_eq!(info.unwrap().imgd_digest, imgd_digest);

        // 2. Valid ML44:
        let mut ml44_buf = [0u32; 1536];
        let (_, mut mb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut ml44_buf).unwrap();
        mb.add_copy(&imgd_item).unwrap();
        let ml44_pk = add_ml44_sigc(&mut mb, imgd_bytes, &seed_a, KeyDomain::PAYLOAD_PROD);
        let ml44_bytes = mb.finish().into_bytes(&ml44_buf).unwrap();
        assert_equiv_structure_and_auth(ml44_bytes, 0, &opts_4k(None, None), None, 512).unwrap();

        // 3. Dual M4P3 (> 6 KiB total IMGC!) + unknown forward-compatible child TLV:
        let mut dual_buf = [0u32; 2560];
        let (_, mut db) = TlvBuilder::new::<ImageDescriptorContainer>(&mut dual_buf).unwrap();
        db.add_copy(&imgd_item).unwrap();
        let _ = add_m4p3_sigc(
            &mut db,
            imgd_bytes,
            &[0x11u8; 48],
            &[0x22u8; 48],
            &seed_a,
            KeyDomain::PAYLOAD_PROD,
        );
        let m4p3_pk2 = add_m4p3_sigc(
            &mut db,
            imgd_bytes,
            &pk_x,
            &pk_y,
            &seed_b,
            KeyDomain::PAYLOAD_PROD,
        );
        let dual_base = db.finish().into_bytes(&dual_buf).unwrap();
        // Append an unknown forward-compatible child TLV with 2-byte zero padding:
        let mut dual_ext = [0u32; 2600];
        let base_words = dual_base.len() / 4;
        dual_ext[..base_words].copy_from_slice(&dual_buf[..base_words]);
        dual_ext[base_words] = u32::from_le_bytes(*b"FUTR");
        dual_ext[base_words + 1] = 0x0200_0001; // word_len = 1, padding_bytes = 2
        dual_ext[base_words + 2] = 0x0000_5A42; // 2 payload bytes + 2 zero pad bytes
        dual_ext[1] += 3;
        let dual_total_bytes = (base_words + 3) * 4;
        assert!(dual_total_bytes > VALIDATION_SCRATCH_WORDS * 4);
        let (sigcs, _) = assert_equiv_structure_and_auth(
            &dual_ext.as_bytes()[..dual_total_bytes],
            0,
            &opts_4k(None, None),
            None,
            512,
        )
        .unwrap();
        assert_eq!(sigcs, 2);

        // 4. Oversized > 15 KiB IMGC: two SPX+ (> 4 KiB each) + authorized M4P3 (1-of-N fallback!):
        let mut spx_buf = [0u32; 5500];
        let (_, mut sb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut spx_buf).unwrap();
        sb.add_copy(&imgd_item).unwrap();
        add_spx_sigc(&mut sb, 0xAAAA_0001, KeyDomain::PAYLOAD_PROD);
        add_spx_sigc(&mut sb, 0xBBBB_0002, KeyDomain::PAYLOAD_PROD);
        let _ = add_m4p3_sigc(
            &mut sb,
            imgd_bytes,
            &pk_x,
            &pk_y,
            &seed_b,
            KeyDomain::PAYLOAD_PROD,
        );
        let spx_bytes = sb.finish().into_bytes(&spx_buf).unwrap();
        assert!(spx_bytes.len() > 15 * 1024);

        // Build KROT with LGIF + KFIP[0]=ML44 + KFIP[1]=M4P3 (matching SIGC #2!) + IDDG:
        let ml44_fp = MlDsa44PublicMaterial { mldsa: ml44_pk }.fingerprint_sha256();
        let m4p3_fp = HybridP384MlDsa44PublicMaterial {
            x: <[u32; 12]>::read_from_bytes(&pk_x).unwrap(),
            y: <[u32; 12]>::read_from_bytes(&pk_y).unwrap(),
            mldsa: m4p3_pk2,
        }
        .fingerprint_sha256();
        let mut krot_buf = [0u32; 256];
        let (krot, mut kb) = TlvBuilder::new::<KeyRotationRecord>(&mut krot_buf).unwrap();
        krot.version = 2;
        krot.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        krot.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        kb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<MlDsa44Fingerprint, _>(|_, eb| {
                eb.add::<Sha2_256Digest>()?.data = ml44_fp;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        kb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<HybridP384MlDsa44Fingerprint, _>(|_, eb| {
                eb.add::<Sha2_256Digest>()?.data = m4p3_fp;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        kb.add_in::<ImgDescriptorDigest, _>(|_, idb| {
            idb.add::<Sha2_256Digest>()?.data = imgd_digest;
            Ok(())
        })
        .unwrap();
        kb.add::<LegacyImageFamily>().unwrap().family = 0x1234;
        let krot_bytes = kb.finish().into_bytes(&krot_buf).unwrap();
        let krot_item = TlvData::overlay_bytes(krot_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();

        let (sigcs, info) = assert_equiv_structure_and_auth(
            spx_bytes,
            0,
            &opts_4k(None, None),
            Some(&krot_item),
            512,
        )
        .unwrap();
        assert_eq!(sigcs, 3);
        let info = info.unwrap();
        assert_eq!(info.sigc_idx, 2); // skipped 2 SPX+ SIGCs, verified M4P3 at index 2!
        assert_eq!(info.key_index, 1); // KFIP[1] preferred over IDDG!
        assert_eq!(info.legacy_image_family, Some(0x1234));

        // 5. KFIP + IDDG both matching SIGC #0 => key_index == 0 (KFIP preferred!):
        let (sigcs_ml44, info_ml44) = assert_equiv_structure_and_auth(
            ml44_bytes,
            0,
            &opts_4k(None, None),
            Some(&krot_item),
            512,
        )
        .unwrap();
        assert_eq!(sigcs_ml44, 1);
        assert_eq!(info_ml44.unwrap().key_index, 0);

        // 6. IDDG-only match (M4P3 key not in KROT KFIPs) => key_index == u16::MAX, verified_key == None:
        let (_, info_iddg) = assert_equiv_structure_and_auth(
            m4p3_iddg_bytes,
            0,
            &opts_4k(None, None),
            Some(&krot_item),
            512,
        )
        .unwrap();
        let info_iddg = info_iddg.unwrap();
        assert_eq!(info_iddg.key_index, u16::MAX);
        assert_eq!(info_iddg.verified_key, None);

        // 7. IMGD > 2 KiB (two embedded ML44 public keys): accepted by host options, rejected by earlgrey():
        let mut large_imgd_buf = [0u32; 1024];
        let (lg, mut lgb) = TlvBuilder::new::<ImageDescriptor>(&mut large_imgd_buf).unwrap();
        lg.identifier = *IMG_DESCRIPTOR_MAGIC;
        lg.descriptor_offset = 0x1_0000;
        lgb.add_in::<PayloadVersion, _>(|vers, _| {
            vers.image_vendor = ImageVendor {
                name: *b"GOOGLE\0\0",
            };
            vers.image_family = ImageFamily {
                name: *b"FAM1\0\0\0\0",
            };
            vers.image_domain = ImageDomain::PROD;
            Ok(())
        })
        .unwrap();
        *lgb.add::<Region>().unwrap() = Region {
            name: *b"IMGDESC\0",
            offset: 0x1_0000,
            size: 0x1_0000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new().with_write_protect(true),
        };
        for _ in 0..2 {
            lgb.add_in::<PublicKey, _>(|pkey, pb| {
                pkey.key_domain = KeyDomain::PAYLOAD_PROD;
                pb.add::<MlDsa44PublicMaterial>()?.mldsa = [0x42u8; MLDSA44_PUBLIC_KEY_BYTES];
                Ok(())
            })
            .unwrap();
        }
        let lg_bytes = lgb.finish().into_bytes(&large_imgd_buf).unwrap();
        assert!(lg_bytes.len() > MAX_FIRMWARE_IMGD_SIZE_BYTES);
        let lg_item = TlvData::overlay_bytes(lg_bytes)
            .unwrap()
            .iter::<ImageDescriptor>()
            .next()
            .unwrap();
        let mut lg_imgc_buf = [0u32; 2048];
        let (_, mut lgcb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut lg_imgc_buf).unwrap();
        lgcb.add_copy(&lg_item).unwrap();
        let _ = add_m4p3_sigc(
            &mut lgcb,
            lg_bytes,
            &pk_x,
            &pk_y,
            &seed_b,
            KeyDomain::PAYLOAD_PROD,
        );
        let lg_imgc_bytes = lgcb.finish().into_bytes(&lg_imgc_buf).unwrap();

        let peeked_words = peek_streamed_imgd_words(&SliceSource(lg_imgc_bytes), 0).unwrap();
        assert_eq!(peeked_words * 4, lg_bytes.len());
        assert_equiv_structure_and_auth(
            lg_imgc_bytes,
            0,
            &ValidationOptions::default(),
            None,
            peeked_words,
        )
        .unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth(
                lg_imgc_bytes,
                0,
                &ValidationOptions::earlgrey(),
                None,
                MAX_FIRMWARE_IMGD_WORDS,
            ),
            Err(ValidationError::DescriptorTooLarge)
        );
    }

    #[test]
    fn test_differential_adversarial_framing_oversized_sigc_and_mixed_domain_krot() {
        let mut imgd_buf = [0u32; 256];
        let imgd_bytes = build_basic_imgd(&mut imgd_buf, 0x2000, 0x8000);
        let imgd_words = <[u32]>::ref_from_bytes(imgd_bytes).unwrap();
        let imgd_item = TlvData::overlay_bytes(imgd_bytes)
            .unwrap()
            .iter::<ImageDescriptor>()
            .next()
            .unwrap();
        let imgd_digest = compute_imgd_digest(&imgd_item);
        let opts = opts_4k(None, None);
        let pk_x = [0x31u8; 48];
        let pk_y = [0x41u8; 48];
        let seed = [0x51u8; 32];

        // 1. Truncated header (< 8B):
        assert_eq!(
            assert_equiv_structure_and_auth(&[0u8; 4], 0, &opts, None, 512),
            Err(ValidationError::MalformedTlvStream)
        );

        // 2. word_len == 0 on IMGC:
        let zero_len = [ImageDescriptorContainer::TAG, 0];
        assert_eq!(
            assert_equiv_structure_and_auth(zero_len.as_bytes(), 0, &opts, None, 512),
            Err(ValidationError::MalformedTlvStream)
        );

        // 3. Trailing unparsed smuggling word inside IMGC:
        let mut smuggle = [0u32; 1536];
        let (_, mut sb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut smuggle).unwrap();
        sb.add_copy(&imgd_item).unwrap();
        let _ = add_m4p3_sigc(
            &mut sb,
            imgd_bytes,
            &pk_x,
            &pk_y,
            &seed,
            KeyDomain::PAYLOAD_PROD,
        );
        let base_len = sb.finish().into_bytes(&smuggle).unwrap().len();
        let base_w = base_len / 4;
        smuggle[base_w] = 0xDEAD_BEEF;
        smuggle[1] += 1;
        assert_eq!(
            assert_equiv_structure_and_auth(
                &smuggle.as_bytes()[..(base_w + 1) * 4],
                0,
                &opts,
                None,
                512
            ),
            Err(ValidationError::MalformedTlvStream)
        );

        // 4. Duplicate IMGD (contiguous => DuplicateImageDescriptor):
        let mut dup_imgd = [0u32; 1536];
        let (_, mut db) = TlvBuilder::new::<ImageDescriptorContainer>(&mut dup_imgd).unwrap();
        db.add_copy(&imgd_item).unwrap();
        db.add_copy(&imgd_item).unwrap();
        let _ = add_m4p3_sigc(
            &mut db,
            imgd_bytes,
            &pk_x,
            &pk_y,
            &seed,
            KeyDomain::PAYLOAD_PROD,
        );
        let dup_bytes = db.finish().into_bytes(&dup_imgd).unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth(dup_bytes, 0, &opts, None, 512),
            Err(ValidationError::DuplicateImageDescriptor)
        );

        // 5. SIGC before IMGD (=> OutOfOrderOrInterleavedSubTlv):
        let mut sigc_first = [0u32; 1536];
        let (_, mut sfb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut sigc_first).unwrap();
        let _ = add_m4p3_sigc(
            &mut sfb,
            imgd_bytes,
            &pk_x,
            &pk_y,
            &seed,
            KeyDomain::PAYLOAD_PROD,
        );
        sfb.add_copy(&imgd_item).unwrap();
        let sf_bytes = sfb.finish().into_bytes(&sigc_first).unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth(sf_bytes, 0, &opts, None, 512),
            Err(ValidationError::OutOfOrderOrInterleavedSubTlv)
        );

        // 6. 0 SIGCs (=> MissingSignatureContainer):
        let mut no_sigc = [0u32; 256];
        let (_, mut nsb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut no_sigc).unwrap();
        nsb.add_copy(&imgd_item).unwrap();
        let ns_bytes = nsb.finish().into_bytes(&no_sigc).unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth(ns_bytes, 0, &opts, None, 512),
            Err(ValidationError::MissingSignatureContainer)
        );

        // 7a. Oversized SIGC (> 4 KiB) with mismatched SIGN leaf (SPX+ PKEY + H+S2 SIGN):
        let mut bad_spx = [0u32; 2560];
        let (_, mut bsb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut bad_spx).unwrap();
        bsb.add_copy(&imgd_item).unwrap();
        bsb.add_in::<SignatureContainer, _>(|_, scb| {
            scb.add_in::<PublicKey, _>(|pkey, pb| {
                pkey.key_domain = KeyDomain::PAYLOAD_PROD;
                let _ = pb.add::<SlhDsaPublicMaterial>()?;
                Ok(())
            })?;
            scb.add_in::<Signature, _>(|_, sigb| {
                let _ = sigb.add::<HybridP256SlhDsaSignature>()?;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let bad_spx_bytes = bsb.finish().into_bytes(&bad_spx).unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth(bad_spx_bytes, 0, &opts, None, 512),
            Err(ValidationError::MalformedSignatureContainer)
        );

        // 7b. Oversized SIGC missing PKEY (only SPX+ SIGN):
        let mut no_pk_spx = [0u32; 2560];
        let (_, mut npb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut no_pk_spx).unwrap();
        npb.add_copy(&imgd_item).unwrap();
        npb.add_in::<SignatureContainer, _>(|_, scb| {
            scb.add_in::<Signature, _>(|_, sigb| {
                let _ = sigb.add::<SlhDsaSignature>()?;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let no_pk_bytes = npb.finish().into_bytes(&no_pk_spx).unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth(no_pk_bytes, 0, &opts, None, 512),
            Err(ValidationError::MalformedSignatureContainer)
        );

        // 7c. Oversized SIGC with SIGN before PKEY:
        let mut order_spx = [0u32; 2560];
        let (_, mut osb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut order_spx).unwrap();
        osb.add_copy(&imgd_item).unwrap();
        osb.add_in::<SignatureContainer, _>(|_, scb| {
            scb.add_in::<Signature, _>(|_, sigb| {
                let _ = sigb.add::<SlhDsaSignature>()?;
                Ok(())
            })?;
            scb.add_in::<PublicKey, _>(|pkey, pb| {
                pkey.key_domain = KeyDomain::PAYLOAD_PROD;
                let _ = pb.add::<SlhDsaPublicMaterial>()?;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let order_spx_bytes = osb.finish().into_bytes(&order_spx).unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth(order_spx_bytes, 0, &opts, None, 512),
            Err(ValidationError::MalformedSignatureContainer)
        );

        // 7d. Oversized SIGC with bad trailing pad byte on unknown child sub-TLV:
        let mut pad_spx = [0u32; 2560];
        let (_, mut psb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut pad_spx).unwrap();
        psb.add_copy(&imgd_item).unwrap();
        add_spx_sigc(&mut psb, 0x1111_2222, KeyDomain::PAYLOAD_PROD);
        let pad_base_len = psb.finish().into_bytes(&pad_spx).unwrap().len();
        let pad_base_w = pad_base_len / 4;
        // Append 3-word unknown TLV with padding_bytes = 1 and non-zero pad byte 0xFF inside SIGC:
        let sigc_start_w = 2 + imgd_words.len();
        pad_spx[pad_base_w] = u32::from_le_bytes(*b"UNKN");
        pad_spx[pad_base_w + 1] = 0x0100_0001; // word_len = 1, padding_bytes = 1
        pad_spx[pad_base_w + 2] = 0xFF00_0001; // top byte (pad byte) is 0xFF != 0!
        pad_spx[sigc_start_w + 1] += 3;
        pad_spx[1] += 3;
        assert_eq!(
            assert_equiv_structure_and_auth(
                &pad_spx.as_bytes()[..(pad_base_w + 3) * 4],
                0,
                &opts,
                None,
                512
            ),
            Err(ValidationError::NonZeroPaddingBytes)
        );

        // 8. Mixed-domain multi-SIGC KROT error precedence:
        // Build IMGC with SIGC #0 = PAYLOAD_DEV (pk_dev) and SIGC #1 = PAYLOAD_PROD (pk_prod):
        let dev_x = [0xD1u8; 48];
        let dev_y = [0xD2u8; 48];
        let dev_seed = [0xD3u8; 32];
        let mut mixed_buf = [0u32; 2560];
        let (_, mut mxb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut mixed_buf).unwrap();
        mxb.add_copy(&imgd_item).unwrap();
        let dev_mldsa = add_m4p3_sigc(
            &mut mxb,
            imgd_bytes,
            &dev_x,
            &dev_y,
            &dev_seed,
            KeyDomain::PAYLOAD_DEV,
        );
        let prod_mldsa = add_m4p3_sigc(
            &mut mxb,
            imgd_bytes,
            &pk_x,
            &pk_y,
            &seed,
            KeyDomain::PAYLOAD_PROD,
        );
        let mixed_bytes = mxb.finish().into_bytes(&mixed_buf).unwrap();

        let dev_fp = HybridP384MlDsa44PublicMaterial {
            x: <[u32; 12]>::read_from_bytes(&dev_x).unwrap(),
            y: <[u32; 12]>::read_from_bytes(&dev_y).unwrap(),
            mldsa: dev_mldsa,
        }
        .fingerprint_sha256();

        // 8a. KROT matches the wrong-domain PAYLOAD_DEV key => KeyDomainMismatch!
        let mut krot_dev_buf = [0u32; 128];
        let (kd, mut kdb) = TlvBuilder::new::<KeyRotationRecord>(&mut krot_dev_buf).unwrap();
        kd.version = 2;
        kd.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        kd.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        kdb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_DEV;
            fpb.add_in::<HybridP384MlDsa44Fingerprint, _>(|_, eb| {
                eb.add::<Sha2_256Digest>()?.data = dev_fp;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let krot_dev_bytes = kdb.finish().into_bytes(&krot_dev_buf).unwrap();
        let krot_dev = TlvData::overlay_bytes(krot_dev_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth(mixed_bytes, 0, &opts, Some(&krot_dev), 512),
            Err(ValidationError::KeyDomainMismatch)
        );

        // 8b. KROT matches NEITHER key, and IMGC has an allowed-domain PAYLOAD_PROD key
        //     => UntrustedOrRevokedKey { key_domain: PAYLOAD_PROD }!
        let mut krot_other_buf = [0u32; 128];
        let (ko, mut kob) = TlvBuilder::new::<KeyRotationRecord>(&mut krot_other_buf).unwrap();
        ko.version = 2;
        ko.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        ko.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        kob.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<HybridP384MlDsa44Fingerprint, _>(|_, eb| {
                eb.add::<Sha2_256Digest>()?.data = [0x99u8; 32];
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let krot_other_bytes = kob.finish().into_bytes(&krot_other_buf).unwrap();
        let krot_other = TlvData::overlay_bytes(krot_other_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth(mixed_bytes, 0, &opts, Some(&krot_other), 512),
            Err(ValidationError::UntrustedOrRevokedKey {
                key_domain: KeyDomain::PAYLOAD_PROD
            })
        );

        // 8c. Wrong vendor in KROT => VendorOrFamilyMismatch:
        let mut krot_badv_buf = [0u32; 128];
        let (kbv, kbvb) = TlvBuilder::new::<KeyRotationRecord>(&mut krot_badv_buf).unwrap();
        kbv.version = 2;
        kbv.image_vendor = ImageVendor {
            name: *b"WRONGV\0\0",
        };
        kbv.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        let krot_badv_bytes = kbvb.finish().into_bytes(&krot_badv_buf).unwrap();
        let krot_badv = TlvData::overlay_bytes(krot_badv_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth(mixed_bytes, 0, &opts, Some(&krot_badv), 512),
            Err(ValidationError::VendorOrFamilyMismatch)
        );

        // 9. Single-bit flip in IMGD inside signed M4P3 IMGC => InvalidEcdsaSignature (both
        //    self-consistent and KROT mode):
        let mut flip_buf = [0u32; 1536];
        let (_, mut fb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut flip_buf).unwrap();
        fb.add_copy(&imgd_item).unwrap();
        let _ = add_m4p3_sigc(
            &mut fb,
            imgd_bytes,
            &pk_x,
            &pk_y,
            &seed,
            KeyDomain::PAYLOAD_PROD,
        );
        let flip_len = fb.finish().into_bytes(&flip_buf).unwrap().len();
        // IMGC hdr (2w) + IMGD hdr (2w) + IMGD fixed (5w) + VERS hdr (2w) => security_version at word 11
        flip_buf[11] ^= 1;
        assert_eq!(
            assert_equiv_structure_and_auth(&flip_buf.as_bytes()[..flip_len], 0, &opts, None, 512),
            Err(ValidationError::InvalidEcdsaSignature)
        );
        let prod_fp = HybridP384MlDsa44PublicMaterial {
            x: <[u32; 12]>::read_from_bytes(&pk_x).unwrap(),
            y: <[u32; 12]>::read_from_bytes(&pk_y).unwrap(),
            mldsa: prod_mldsa,
        }
        .fingerprint_sha256();
        let mut krot_prod_buf = [0u32; 128];
        let (kp, mut kpb) = TlvBuilder::new::<KeyRotationRecord>(&mut krot_prod_buf).unwrap();
        kp.version = 2;
        kp.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        kp.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        kpb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<HybridP384MlDsa44Fingerprint, _>(|_, eb| {
                eb.add::<Sha2_256Digest>()?.data = prod_fp;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let krot_prod_bytes = kpb.finish().into_bytes(&krot_prod_buf).unwrap();
        let krot_prod = TlvData::overlay_bytes(krot_prod_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth(
                &flip_buf.as_bytes()[..flip_len],
                0,
                &opts,
                Some(&krot_prod),
                512,
            ),
            Err(ValidationError::InvalidEcdsaSignature)
        );

        // 10. Wrong family in KROT => VendorOrFamilyMismatch:
        let mut krot_badf_buf = [0u32; 128];
        let (kbf, kbfb) = TlvBuilder::new::<KeyRotationRecord>(&mut krot_badf_buf).unwrap();
        kbf.version = 2;
        kbf.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        kbf.image_family = ImageFamily {
            name: *b"WRONGF\0\0",
        };
        let krot_badf_bytes = kbfb.finish().into_bytes(&krot_badf_buf).unwrap();
        let krot_badf = TlvData::overlay_bytes(krot_badf_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth(mixed_bytes, 0, &opts, Some(&krot_badf), 512),
            Err(ValidationError::VendorOrFamilyMismatch)
        );

        // 11. Wrong-domain ONLY (no allowed-domain SIGC, unmatched by KROT) => KeyDomainMismatch:
        let mut dev_only_buf = [0u32; 1536];
        let (_, mut dob) = TlvBuilder::new::<ImageDescriptorContainer>(&mut dev_only_buf).unwrap();
        dob.add_copy(&imgd_item).unwrap();
        let _ = add_m4p3_sigc(
            &mut dob,
            imgd_bytes,
            &dev_x,
            &dev_y,
            &dev_seed,
            KeyDomain::PAYLOAD_DEV,
        );
        let dev_only_bytes = dob.finish().into_bytes(&dev_only_buf).unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth(dev_only_bytes, 0, &opts, Some(&krot_other), 512),
            Err(ValidationError::KeyDomainMismatch)
        );

        // 12. Child TLV with word_len == 0 inside IMGC => MalformedTlvStream:
        let mut zero_child = [0u32; 1536];
        let (_, mut zcb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut zero_child).unwrap();
        zcb.add_copy(&imgd_item).unwrap();
        let _ = add_m4p3_sigc(
            &mut zcb,
            imgd_bytes,
            &pk_x,
            &pk_y,
            &seed,
            KeyDomain::PAYLOAD_PROD,
        );
        let zc_w = zcb.finish().into_bytes(&zero_child).unwrap().len() / 4;
        zero_child[zc_w] = u32::from_le_bytes(*b"ZERO");
        zero_child[zc_w + 1] = 0; // word_len == 0
        zero_child[1] += 2;
        assert_eq!(
            assert_equiv_structure_and_auth(
                &zero_child.as_bytes()[..(zc_w + 2) * 4],
                0,
                &opts,
                None,
                512,
            ),
            Err(ValidationError::MalformedTlvStream)
        );

        // 13. Non-contiguous duplicate IMGD (IMGD, SIGC, IMGD => OutOfOrderOrInterleavedSubTlv):
        let mut inter_imgd = [0u32; 1536];
        let (_, mut iib) = TlvBuilder::new::<ImageDescriptorContainer>(&mut inter_imgd).unwrap();
        iib.add_copy(&imgd_item).unwrap();
        let _ = add_m4p3_sigc(
            &mut iib,
            imgd_bytes,
            &pk_x,
            &pk_y,
            &seed,
            KeyDomain::PAYLOAD_PROD,
        );
        iib.add_copy(&imgd_item).unwrap();
        let inter_bytes = iib.finish().into_bytes(&inter_imgd).unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth(inter_bytes, 0, &opts, None, 512),
            Err(ValidationError::OutOfOrderOrInterleavedSubTlv)
        );

        // 14. TooManySignatures when caller out_spans slice is smaller than SIGC count:
        let mut one_span = [SigcSpan::default(); 1];
        let mut imgd_out = [0u32; 512];
        let mut work_out = [0u32; SIGC_WORK_WORDS];
        assert_eq!(
            stream_and_validate_imgc(
                &SliceSource(mixed_bytes),
                0,
                &OptsValidator(opts),
                &mut imgd_out,
                &mut work_out,
                &mut one_span,
            )
            .err(),
            Some(ValidationError::TooManySignatures)
        );

        // 15. DescriptorSource FlashReadError propagation:
        struct FaultySource;
        impl DescriptorSource for FaultySource {
            fn total_len(&self) -> usize {
                4096
            }
            fn read_at(&self, _offset: usize, _out: &mut [u8]) -> Result<(), ValidationError> {
                Err(ValidationError::FlashReadError)
            }
        }
        assert_eq!(
            stream_and_validate_imgc(
                &FaultySource,
                0,
                &OptsValidator(opts),
                &mut imgd_out,
                &mut work_out,
                &mut one_span,
            )
            .err(),
            Some(ValidationError::FlashReadError)
        );

        // 16. Oversized SPX+ only authorized via IDDG (larger than 4 KiB work_buf)
        //     => WorkBufferTooSmall in BOTH oracle and streaming:
        let mut spx_only_buf = [0u32; 2560];
        let (_, mut sob) = TlvBuilder::new::<ImageDescriptorContainer>(&mut spx_only_buf).unwrap();
        sob.add_copy(&imgd_item).unwrap();
        add_spx_sigc(&mut sob, 0xCAFE_BABE, KeyDomain::PAYLOAD_PROD);
        let spx_only_bytes = sob.finish().into_bytes(&spx_only_buf).unwrap();
        let mut krot_iddg_buf = [0u32; 128];
        let (ki, mut kib) = TlvBuilder::new::<KeyRotationRecord>(&mut krot_iddg_buf).unwrap();
        ki.version = 2;
        ki.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        ki.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        kib.add_in::<ImgDescriptorDigest, _>(|_, idb| {
            idb.add::<Sha2_256Digest>()?.data = imgd_digest;
            Ok(())
        })
        .unwrap();
        let krot_iddg_bytes = kib.finish().into_bytes(&krot_iddg_buf).unwrap();
        let krot_iddg = TlvData::overlay_bytes(krot_iddg_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth(spx_only_bytes, 0, &opts, Some(&krot_iddg), 512),
            Err(ValidationError::WorkBufferTooSmall)
        );

        // 17. Differential parity in self-consistent mode on oversized > 4 KiB SPX+ SIGC:
        // 17a. Matching KeyDomain => WorkBufferTooSmall in BOTH oracle and streaming:
        assert_eq!(
            assert_equiv_structure_and_auth(spx_only_bytes, 0, &opts, None, 512),
            Err(ValidationError::WorkBufferTooSmall)
        );

        // 17b. Mismatched KeyDomain (PAYLOAD_DEV on PROD image) => KeyDomainMismatch
        //      in BOTH oracle and streaming (even with 4 KiB work_buf):
        let mut spx_dev_buf = [0u32; 2560];
        let (_, mut sdb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut spx_dev_buf).unwrap();
        sdb.add_copy(&imgd_item).unwrap();
        add_spx_sigc(&mut sdb, 0xDEAD_C0DE, KeyDomain::PAYLOAD_DEV);
        let spx_dev_bytes = sdb.finish().into_bytes(&spx_dev_buf).unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth(spx_dev_bytes, 0, &opts, None, 512),
            Err(ValidationError::KeyDomainMismatch)
        );
    }

    #[test]
    fn test_unknown_children_cap_in_imgc_and_sigc_and_verified_key_summary() {
        // Unknown TLVs beyond MAX_UNKNOWN_IMGC_CHILDREN inside IMGC must be rejected
        // identically by both streaming and whole-buffer oracle.
        let mut imgd_buf = [0u32; 256];
        let imgd_bytes = build_basic_imgd(&mut imgd_buf, 0x1000, 0x3000);
        let p384_x = [0x11u8; 48];
        let p384_y = [0x22u8; 48];
        let seed = [0x33u8; 32];
        let mut sigc_wrap_buf = [0u32; 1200];
        let (_, mut sb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut sigc_wrap_buf).unwrap();
        let mldsa_pk = add_m4p3_sigc(
            &mut sb,
            imgd_bytes,
            &p384_x,
            &p384_y,
            &seed,
            KeyDomain::PAYLOAD_PROD,
        );
        let sigc_wrap = sb.finish().into_bytes(&sigc_wrap_buf).unwrap();
        let sigc_bytes = &sigc_wrap[8..];

        // Build IMGC with 64 unknown children (at cap -> OK) and 65 unknown children (over cap -> Err).
        let build_with_unknowns = |unknown_count: usize| -> [u32; 1536] {
            let mut out = [0u32; 1536];
            let mut cursor = 2usize; // reserve IMGC header
            let imgd_w = imgd_bytes.len() / 4;
            out[cursor..cursor + imgd_w]
                .as_mut_bytes()
                .copy_from_slice(imgd_bytes);
            cursor += imgd_w;
            let sigc_w = sigc_bytes.len() / 4;
            out[cursor..cursor + sigc_w]
                .as_mut_bytes()
                .copy_from_slice(sigc_bytes);
            cursor += sigc_w;
            for _ in 0..unknown_count {
                out[cursor] = u32::from_le_bytes(*b"UNKN");
                out[cursor + 1] = 1; // word_len = 1 (3 words total)
                out[cursor + 2] = 0;
                cursor += 3;
            }
            out[0] = ImageDescriptorContainer::TAG;
            out[1] = (cursor - 2) as u32;
            out
        };

        let opts = opts_4k(Some(0x1000), None);
        let ok_words = build_with_unknowns(MAX_UNKNOWN_IMGC_CHILDREN);
        let ok_total_words = 2 + ok_words[1] as usize;
        let ok_bytes = ok_words[..ok_total_words].as_bytes();
        let mut imgd_out = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut work = [0u32; SIGC_WORK_WORDS];
        let mut spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        assert!(oracle_validate_imgc(ok_bytes, 0, &opts).is_ok());
        let (parsed_imgd, sigc_count) = stream_and_validate_imgc(
            &SliceSource(ok_bytes),
            0,
            &OptsValidator(opts),
            &mut imgd_out,
            &mut work,
            &mut spans,
        )
        .unwrap();
        assert_eq!(sigc_count, 1);

        // Verify VerifiedSigcInfo carries exact in-RAM VerifiedKeySummary.
        let verified = verify_self_consistent_sigcs_streaming(
            &SliceSource(ok_bytes),
            &DiffVerifier {
                krot: None,
                allow_sha384: false,
            },
            &parsed_imgd,
            None,
            &spans[..sigc_count],
            &mut work,
        )
        .unwrap();
        let summary = verified
            .verified_key
            .expect("verified_key must be populated");
        assert_eq!(summary.key_domain, KeyDomain::PAYLOAD_PROD);
        assert_eq!(summary.key_type, VerifiedKeyType::HybridP384MlDsa44);
        let mut pk_mat = HybridP384MlDsa44PublicMaterial {
            x: [0u32; 12],
            y: [0u32; 12],
            mldsa: mldsa_pk,
        };
        pk_mat.x.as_mut_bytes().copy_from_slice(&p384_x);
        pk_mat.y.as_mut_bytes().copy_from_slice(&p384_y);
        assert_eq!(summary.sha256_fingerprint, pk_mat.fingerprint_sha256());

        let too_many_words = build_with_unknowns(MAX_UNKNOWN_IMGC_CHILDREN + 1);
        let too_many_total_words = 2 + too_many_words[1] as usize;
        let too_many_bytes = too_many_words[..too_many_total_words].as_bytes();
        assert_eq!(
            oracle_validate_imgc(too_many_bytes, 0, &opts).err(),
            Some(ValidationError::MalformedTlvStream)
        );
        assert_eq!(
            stream_and_validate_imgc(
                &SliceSource(too_many_bytes),
                0,
                &OptsValidator(opts),
                &mut imgd_out,
                &mut work,
                &mut spans,
            )
            .err(),
            Some(ValidationError::MalformedTlvStream)
        );

        // Unknown TLVs beyond MAX_UNKNOWN_SIGC_CHILDREN inside SIGC must be rejected.
        let mut bad_sigc = [0u32; 1536];
        let orig_sigc_w = sigc_bytes.len() / 4;
        bad_sigc[..orig_sigc_w]
            .as_mut_bytes()
            .copy_from_slice(sigc_bytes);
        let mut cur = orig_sigc_w;
        for _ in 0..(MAX_UNKNOWN_SIGC_CHILDREN + 1) {
            bad_sigc[cur] = u32::from_le_bytes(*b"UNKN");
            bad_sigc[cur + 1] = 1;
            bad_sigc[cur + 2] = 0;
            cur += 3;
        }
        bad_sigc[1] = (cur - 2) as u32;
        assert_eq!(
            parse_and_validate_sigc(bad_sigc[..cur].as_bytes()).err(),
            Some(ValidationError::MalformedSignatureContainer)
        );

        // IMGC starting with UNKN children (non-IMGD first child) must enforce
        // MAX_UNKNOWN_IMGC_CHILDREN identically in classify_non_imgd_first_child and oracle.
        let build_leading_unknowns = |unknown_count: usize, append_imgd: bool| -> [u32; 1024] {
            let mut out = [0u32; 1024];
            let mut cursor = 2usize;
            for _ in 0..unknown_count {
                out[cursor] = u32::from_le_bytes(*b"UNKN");
                out[cursor + 1] = 1;
                out[cursor + 2] = 0;
                cursor += 3;
            }
            if append_imgd {
                let imgd_w = imgd_bytes.len() / 4;
                out[cursor..cursor + imgd_w]
                    .as_mut_bytes()
                    .copy_from_slice(imgd_bytes);
                cursor += imgd_w;
            }
            out[0] = ImageDescriptorContainer::TAG;
            out[1] = (cursor - 2) as u32;
            out
        };

        for (unknown_count, append_imgd, expected_err) in [
            (
                MAX_UNKNOWN_IMGC_CHILDREN,
                false,
                ValidationError::MissingImageDescriptor,
            ),
            (
                MAX_UNKNOWN_IMGC_CHILDREN,
                true,
                ValidationError::OutOfOrderOrInterleavedSubTlv,
            ),
            (
                MAX_UNKNOWN_IMGC_CHILDREN + 1,
                false,
                ValidationError::MalformedTlvStream,
            ),
            (
                MAX_UNKNOWN_IMGC_CHILDREN + 1,
                true,
                ValidationError::MalformedTlvStream,
            ),
        ] {
            let lead_words = build_leading_unknowns(unknown_count, append_imgd);
            let lead_total_words = 2 + lead_words[1] as usize;
            let lead_bytes = lead_words[..lead_total_words].as_bytes();
            assert_eq!(
                oracle_validate_imgc(lead_bytes, 0, &opts).err(),
                Some(expected_err)
            );
            assert_eq!(
                stream_and_validate_imgc(
                    &SliceSource(lead_bytes),
                    0,
                    &OptsValidator(opts),
                    &mut imgd_out,
                    &mut work,
                    &mut spans,
                )
                .err(),
                Some(expected_err)
            );
        }
    }

    #[test]
    fn test_iddg_sha384_error_propagation_and_work_buffer_diagnostics() {
        assert_eq!(core::mem::size_of::<SigcSpan>(), 12);

        let opts = ValidationOptions {
            expected_descriptor_offset: Some(0x1000),
            flash_size: Some(0x4000),
            max_imgd_bytes: None,
            descriptor_alignment: 0x1000,
            region_alignment: 0x1000,
            write_protect_alignment: 0x1000,
            require_ascii_names: true,
            allow_sub_image_descriptor: false,
            expected_key_domain: None,
        };
        let mut imgd_buf = [0u32; 256];
        let imgd_bytes = build_basic_imgd(&mut imgd_buf, 0x1000, 0x2000);
        let imgd_item = TlvData::overlay_bytes(imgd_bytes)
            .unwrap()
            .iter::<ImageDescriptor>()
            .next()
            .unwrap();

        let p384_x = [0x11u8; 48];
        let p384_y = [0x22u8; 48];
        let seed = [0x33u8; 32];
        let mut imgc_buf = [0u32; 1536];
        let (_, mut cb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut imgc_buf).unwrap();
        cb.add_copy(&imgd_item).unwrap();
        let _ = add_m4p3_sigc(
            &mut cb,
            imgd_bytes,
            &p384_x,
            &p384_y,
            &seed,
            KeyDomain::PAYLOAD_PROD,
        );
        let imgc_bytes = cb.finish().into_bytes(&imgc_buf).unwrap();

        // 1. Invalid alignment in stream_and_validate_imgd_prefix returns InvalidValidationOptions.
        let mut bad_opts = opts;
        bad_opts.descriptor_alignment = 5;
        let mut imgd_out = [0u32; 512];
        assert_eq!(
            stream_and_validate_imgd_prefix(
                &SliceSource(imgc_bytes),
                0,
                &OptsValidator(bad_opts),
                &mut imgd_out,
            )
            .err(),
            Some(ValidationError::InvalidValidationOptions)
        );

        // 2. IDDG containing Sha2_384Digest returns UnsupportedCryptoAlgorithm when sha384 is unimplemented.
        let mut krot_384_buf = [0u32; 128];
        let (k, mut kb) = TlvBuilder::new::<KeyRotationRecord>(&mut krot_384_buf).unwrap();
        k.version = 2;
        k.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        k.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        kb.add_in::<ImgDescriptorDigest, _>(|_, idb| {
            idb.add::<Sha2_384Digest>()?.data = mock_sha384(imgd_bytes);
            Ok(())
        })
        .unwrap();
        let krot_384_bytes = kb.finish().into_bytes(&krot_384_buf).unwrap();
        let krot_384 = TlvData::overlay_bytes(krot_384_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth(imgc_bytes, 0, &opts, Some(&krot_384), 512),
            Err(ValidationError::UnsupportedCryptoAlgorithm)
        );

        // 3. Pass 1 streaming validation has no static PKEY size ceiling (even 4-word work_buf
        //    streams via validate_oversized_sigc_from_source + validate_oversized_oneof_from_source),
        //    while read_pkey_from_span and Pass 3 report WorkBufferTooSmall cleanly.
        let mut tiny_work = [0u32; 4];
        let mut spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        let (_, tiny_sigc_count) = stream_and_validate_imgc(
            &SliceSource(imgc_bytes),
            0,
            &OptsValidator(opts),
            &mut imgd_out,
            &mut tiny_work,
            &mut spans,
        )
        .unwrap();
        assert_eq!(tiny_sigc_count, 1);
        assert_eq!(
            read_pkey_from_span(&SliceSource(imgc_bytes), &spans[0], &mut tiny_work).err(),
            Some(ValidationError::WorkBufferTooSmall)
        );

        let mut work = [0u32; SIGC_WORK_WORDS];
        let (s_imgd, sigc_count) = stream_and_validate_imgc(
            &SliceSource(imgc_bytes),
            0,
            &OptsValidator(opts),
            &mut imgd_out,
            &mut work,
            &mut spans,
        )
        .unwrap();
        assert_eq!(sigc_count, 1);

        // Work buffer large enough for M4P3 PKEY (357w) but too small for M4P3 SIGC (992w)
        // authorizes in Pass 2 (with SHA-384 enabled) and fails Pass 3 with WorkBufferTooSmall.
        let mut pkey_only_work = [0u32; 400];
        let mut auth = [AuthorizedSigc::default(); MAX_STREAMED_SIGCS];
        assert_eq!(
            verify_krr_authorized_spans_streaming(
                &SliceSource(imgc_bytes),
                &DiffVerifier {
                    krot: Some(&krot_384),
                    allow_sha384: true,
                },
                &DiffCrypto { allow_sha384: true },
                &krot_384,
                &s_imgd,
                None,
                &spans[..sigc_count],
                &mut pkey_only_work,
                &mut auth,
            )
            .err(),
            Some(ValidationError::WorkBufferTooSmall)
        );

        // 4. verify_authorized_sigcs_streaming propagates FlashReadError immediately and
        //    preserves InvalidMldsaSignature / UnsupportedCryptoAlgorithm instead of collapsing
        //    to InvalidSignature.
        struct FixedErrVerifier(ValidationError);
        impl DescriptorVerifier for FixedErrVerifier {
            fn verify_signature_container(
                &self,
                _imgd: &TlvItem<'_, ImageDescriptor>,
                _sigc: &TlvItem<'_, SignatureContainer>,
            ) -> Result<(), ValidationError> {
                Err(self.0)
            }

            fn verify_streamed_signatures<S: DescriptorSource + ?Sized>(
                &self,
                _source: &S,
                _imgd: &TlvItem<'_, ImageDescriptor>,
                _sigc_spans: &[SigcSpan],
                _expected_key_domain: Option<KeyDomain>,
                _work_buf: &mut [u32],
            ) -> Result<VerifiedSigcInfo, ValidationError> {
                Err(self.0)
            }
        }

        let mut pk_work = [0u32; 400];
        let pkey = read_pkey_from_span(&SliceSource(imgc_bytes), &spans[0], &mut pk_work).unwrap();
        let auth_entry = [AuthorizedSigc {
            sigc_idx: 0,
            key_index: 0,
            pkey_sha256: sha256(pkey.container.as_bytes()),
        }];

        for expected in [
            ValidationError::FlashReadError,
            ValidationError::InvalidMldsaSignature,
            ValidationError::UnsupportedCryptoAlgorithm,
        ] {
            assert_eq!(
                verify_authorized_sigcs_streaming(
                    &SliceSource(imgc_bytes),
                    &FixedErrVerifier(expected),
                    &s_imgd,
                    &spans[..sigc_count],
                    &auth_entry,
                    &mut work,
                )
                .err(),
                Some(expected)
            );
        }

        // Prove FlashReadError returns immediately without advancing to a second candidate.
        struct FailFirstThenOkVerifier(core::cell::Cell<usize>, ValidationError);
        impl DescriptorVerifier for FailFirstThenOkVerifier {
            fn verify_signature_container(
                &self,
                _imgd: &TlvItem<'_, ImageDescriptor>,
                _sigc: &TlvItem<'_, SignatureContainer>,
            ) -> Result<(), ValidationError> {
                let n = self.0.get();
                self.0.set(n + 1);
                if n == 0 { Err(self.1) } else { Ok(()) }
            }

            fn verify_streamed_signatures<S: DescriptorSource + ?Sized>(
                &self,
                _source: &S,
                _imgd: &TlvItem<'_, ImageDescriptor>,
                _sigc_spans: &[SigcSpan],
                _expected_key_domain: Option<KeyDomain>,
                _work_buf: &mut [u32],
            ) -> Result<VerifiedSigcInfo, ValidationError> {
                Err(self.1)
            }
        }
        let two_auth = [auth_entry[0], auth_entry[0]];
        let fail_fast =
            FailFirstThenOkVerifier(core::cell::Cell::new(0), ValidationError::FlashReadError);
        assert_eq!(
            verify_authorized_sigcs_streaming(
                &SliceSource(imgc_bytes),
                &fail_fast,
                &s_imgd,
                &spans[..sigc_count],
                &two_auth,
                &mut work,
            )
            .err(),
            Some(ValidationError::FlashReadError)
        );
        assert_eq!(fail_fast.0.get(), 1);

        // Undersized work_buf for authorized SIGC returns WorkBufferTooSmall.
        assert_eq!(
            verify_authorized_sigcs_streaming(
                &SliceSource(imgc_bytes),
                &FixedErrVerifier(ValidationError::InvalidSignature),
                &s_imgd,
                &spans[..sigc_count],
                &auth_entry,
                &mut tiny_work,
            )
            .err(),
            Some(ValidationError::WorkBufferTooSmall)
        );

        // verify_self_consistent_sigcs_streaming with undersized work_buf returns WorkBufferTooSmall.
        assert_eq!(
            verify_self_consistent_sigcs_streaming(
                &SliceSource(imgc_bytes),
                &FixedErrVerifier(ValidationError::InvalidSignature),
                &s_imgd,
                None,
                &spans[..sigc_count],
                &mut tiny_work,
            )
            .err(),
            Some(ValidationError::WorkBufferTooSmall)
        );
    }

    #[test]
    fn test_differential_forward_compat_p384_oversized_extensions_iddg_priority_and_kfip384() {
        let mut imgd_buf = [0u32; 256];
        let imgd_bytes = build_basic_imgd(&mut imgd_buf, 0x2000, 0x8000);
        let imgd_item = TlvData::overlay_bytes(imgd_bytes)
            .unwrap()
            .iter::<ImageDescriptor>()
            .next()
            .unwrap();
        let imgd_digest = compute_imgd_digest(&imgd_item);
        let opts = opts_4k(Some(0x2000), Some(0x1_0000));

        let pk_x = [0x31u8; 48];
        let pk_y = [0x41u8; 48];
        let seed = [0x51u8; 32];

        // 1. Multi-SIGC forward-compat with standard 4 KiB work_buf:
        //    SIGC[0] = Standalone P384 (unsupported algorithm, structurally valid)
        //    SIGC[1] = Future unknown FUTK/FUTS with oversized PKEY (1100w > SIGC_WORK_WORDS)
        //    SIGC[2] = Authorized M4P3 whose PKEY carries an unknown 16w extension (total SIGC 1010w <= 1024w)
        //    SIGC[3] = Oversized SPX+ (> 4 KiB) whose SIGN carries an unknown extension child
        let mut multi_buf = [0u32; 7000];
        let mldsa_pk = mock_mldsa44_pub_from_seed(&seed);
        let mldsa_sig = mock_mldsa44_sign(&mldsa_pk, imgd_bytes);
        let (ec_r, ec_s) = mock_ecdsa_p384_sign(&pk_x, &pk_y, imgd_bytes);

        let mut cur = 2usize;
        let imgd_w = imgd_bytes.len() / 4;
        multi_buf[cur..cur + imgd_w]
            .as_mut_bytes()
            .copy_from_slice(imgd_bytes);
        cur += imgd_w;

        // SIGC[0]: Standalone P384
        let mut p384_tmp = [0u32; 256];
        let (_, mut mb) = TlvBuilder::new::<SignatureContainer>(&mut p384_tmp).unwrap();
        mb.add_in::<PublicKey, _>(|pk, pb| {
            pk.key_domain = KeyDomain::PAYLOAD_PROD;
            let _ = pb.add::<P384PublicMaterial>()?;
            Ok(())
        })
        .unwrap();
        mb.add_in::<Signature, _>(|_, sb| {
            let _ = sb.add::<P384Signature>()?;
            Ok(())
        })
        .unwrap();
        let p384_w = mb.finish().into_bytes(&p384_tmp).unwrap().len() / 4;
        multi_buf[cur..cur + p384_w].copy_from_slice(&p384_tmp[..p384_w]);
        cur += p384_w;

        // SIGC[1]: Future unknown algorithm with oversized PKEY (> SIGC_WORK_WORDS = 1024)
        let fut_start = cur;
        let fut_pkey_payload_w = 1100u32;
        let fut_sign_payload_w = 600u32;
        multi_buf[cur] = SignatureContainer::TAG;
        cur += 2;
        multi_buf[cur] = PublicKey::TAG;
        multi_buf[cur + 1] = 1 + 2 + fut_pkey_payload_w;
        multi_buf[cur + 2] = KeyDomain::PAYLOAD_PROD.0;
        multi_buf[cur + 3] = u32::from_le_bytes(*b"FUTK");
        multi_buf[cur + 4] = fut_pkey_payload_w;
        cur += 5 + fut_pkey_payload_w as usize;
        multi_buf[cur] = Signature::TAG;
        multi_buf[cur + 1] = 2 + fut_sign_payload_w;
        multi_buf[cur + 2] = u32::from_le_bytes(*b"FUTS");
        multi_buf[cur + 3] = fut_sign_payload_w;
        cur += 4 + fut_sign_payload_w as usize;
        multi_buf[fut_start + 1] = (cur - fut_start - 2) as u32;

        // SIGC[2]: Authorized M4P3 whose PKEY has an unknown 16-word extension (total SIGC 1010w <= 1024w)
        let mut m4p3_tmp = [0u32; 1200];
        let mut p_cur = 2usize;
        m4p3_tmp[0] = SignatureContainer::TAG;
        let pkey_start = p_cur;
        m4p3_tmp[p_cur] = PublicKey::TAG;
        p_cur += 2;
        m4p3_tmp[p_cur] = KeyDomain::PAYLOAD_PROD.0;
        p_cur += 1;
        let mut pk_leaf_buf = [0u32; 400];
        let (k, pb) = TlvBuilder::new::<HybridP384MlDsa44PublicMaterial>(&mut pk_leaf_buf).unwrap();
        k.x.as_mut_bytes().copy_from_slice(&pk_x);
        k.y.as_mut_bytes().copy_from_slice(&pk_y);
        k.mldsa = mldsa_pk;
        let pk_leaf_w = pb.finish().into_bytes(&pk_leaf_buf).unwrap().len() / 4;
        m4p3_tmp[p_cur..p_cur + pk_leaf_w].copy_from_slice(&pk_leaf_buf[..pk_leaf_w]);
        p_cur += pk_leaf_w;
        m4p3_tmp[p_cur] = u32::from_le_bytes(*b"EXTK");
        m4p3_tmp[p_cur + 1] = 16;
        p_cur += 18;
        m4p3_tmp[pkey_start + 1] = (p_cur - pkey_start - 2) as u32;
        let mut sig_leaf_buf = [0u32; 700];
        let (_, mut sgb) = TlvBuilder::new::<Signature>(&mut sig_leaf_buf).unwrap();
        let sg = sgb.add::<HybridP384MlDsa44Signature>().unwrap();
        sg.r.as_mut_bytes().copy_from_slice(&ec_r);
        sg.s.as_mut_bytes().copy_from_slice(&ec_s);
        sg.mldsa = mldsa_sig;
        let sg_w = sgb.finish().into_bytes(&sig_leaf_buf).unwrap().len() / 4;
        m4p3_tmp[p_cur..p_cur + sg_w].copy_from_slice(&sig_leaf_buf[..sg_w]);
        p_cur += sg_w;
        m4p3_tmp[1] = (p_cur - 2) as u32;
        assert!(p_cur <= SIGC_WORK_WORDS);
        multi_buf[cur..cur + p_cur].copy_from_slice(&m4p3_tmp[..p_cur]);
        cur += p_cur;

        // SIGC[3]: Oversized SPX+ (> 4 KiB) with unknown extension child inside SIGN
        let mut spx_ext_tmp = [0u32; 2200];
        let mut sc = 2usize;
        spx_ext_tmp[0] = SignatureContainer::TAG;
        let mut spx_pk_buf = [0u32; 32];
        let (spk, mut spkb) = TlvBuilder::new::<PublicKey>(&mut spx_pk_buf).unwrap();
        spk.key_domain = KeyDomain::PAYLOAD_PROD;
        let _ = spkb.add::<SlhDsaPublicMaterial>().unwrap();
        let spx_pk_w = spkb.finish().into_bytes(&spx_pk_buf).unwrap().len() / 4;
        spx_ext_tmp[sc..sc + spx_pk_w].copy_from_slice(&spx_pk_buf[..spx_pk_w]);
        sc += spx_pk_w;
        let sign_start = sc;
        spx_ext_tmp[sc] = Signature::TAG;
        sc += 2;
        let mut spx_sg_buf = [0u32; 2100];
        let (_, spxsb) = TlvBuilder::new::<SlhDsaSignature>(&mut spx_sg_buf).unwrap();
        let spx_sg_w = spxsb.finish().into_bytes(&spx_sg_buf).unwrap().len() / 4;
        spx_ext_tmp[sc..sc + spx_sg_w].copy_from_slice(&spx_sg_buf[..spx_sg_w]);
        sc += spx_sg_w;
        spx_ext_tmp[sc] = u32::from_le_bytes(*b"EXTS");
        spx_ext_tmp[sc + 1] = 4;
        sc += 6;
        spx_ext_tmp[sign_start + 1] = (sc - sign_start - 2) as u32;
        spx_ext_tmp[1] = (sc - 2) as u32;
        assert!(sc > SIGC_WORK_WORDS);
        multi_buf[cur..cur + sc].copy_from_slice(&spx_ext_tmp[..sc]);
        cur += sc;

        multi_buf[0] = ImageDescriptorContainer::TAG;
        multi_buf[1] = (cur - 2) as u32;
        let multi_bytes = &multi_buf.as_bytes()[..cur * 4];

        let m4p3_fp = HybridP384MlDsa44PublicMaterial {
            x: <[u32; 12]>::read_from_bytes(&pk_x).unwrap(),
            y: <[u32; 12]>::read_from_bytes(&pk_y).unwrap(),
            mldsa: mldsa_pk,
        }
        .fingerprint_sha256();
        let mut krot_buf = [0u32; 128];
        let (k, mut kb) = TlvBuilder::new::<KeyRotationRecord>(&mut krot_buf).unwrap();
        k.version = 2;
        k.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        k.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        kb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<HybridP384MlDsa44Fingerprint, _>(|_, eb| {
                eb.add::<Sha2_256Digest>()?.data = m4p3_fp;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let krot_bytes = kb.finish().into_bytes(&krot_buf).unwrap();
        let krot_item = TlvData::overlay_bytes(krot_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();

        let (sigc_count, info) =
            assert_equiv_structure_and_auth(multi_bytes, 0, &opts, Some(&krot_item), 512).unwrap();
        assert_eq!(sigc_count, 4);
        let info = info.unwrap();
        assert_eq!(info.sigc_idx, 2);
        assert_eq!(info.key_index, 0);
        assert!(info.verified_key.is_some());

        // 2. IDDG allowlist vs KFIP priority: prepending an attacker M4P3 SIGC[0] ahead of a
        //    KFIP-trusted M4P3 SIGC[1] when KROT has both IDDG and KFIP[0] must pick SIGC[1]
        //    (key_index == 0, verified_key == Some(...)) in both streaming and oracle!
        let atk_x = [0xAAu8; 48];
        let atk_y = [0xBBu8; 48];
        let atk_seed = [0xCCu8; 32];
        let mut prio_buf = [0u32; 2560];
        let (_, mut pb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut prio_buf).unwrap();
        pb.add_copy(&imgd_item).unwrap();
        let _ = add_m4p3_sigc(
            &mut pb,
            imgd_bytes,
            &atk_x,
            &atk_y,
            &atk_seed,
            KeyDomain::PAYLOAD_PROD,
        );
        let _ = add_m4p3_sigc(
            &mut pb,
            imgd_bytes,
            &pk_x,
            &pk_y,
            &seed,
            KeyDomain::PAYLOAD_PROD,
        );
        let prio_bytes = pb.finish().into_bytes(&prio_buf).unwrap();

        let mut krot_both_buf = [0u32; 128];
        let (k2, mut kb2) = TlvBuilder::new::<KeyRotationRecord>(&mut krot_both_buf).unwrap();
        k2.version = 2;
        k2.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        k2.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        kb2.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<HybridP384MlDsa44Fingerprint, _>(|_, eb| {
                eb.add::<Sha2_256Digest>()?.data = m4p3_fp;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        kb2.add_in::<ImgDescriptorDigest, _>(|_, idb| {
            idb.add::<Sha2_256Digest>()?.data = imgd_digest;
            Ok(())
        })
        .unwrap();
        let krot_both_bytes = kb2.finish().into_bytes(&krot_both_buf).unwrap();
        let krot_both = TlvData::overlay_bytes(krot_both_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        let (_, prio_info) =
            assert_equiv_structure_and_auth(prio_bytes, 0, &opts, Some(&krot_both), 512).unwrap();
        let prio_info = prio_info.unwrap();
        assert_eq!(prio_info.sigc_idx, 1);
        assert_eq!(prio_info.key_index, 0);
        assert_eq!(prio_info.verified_key.unwrap().sha256_fingerprint, m4p3_fp);

        // 3. KFIP carrying Sha2_384Digest returns UnsupportedCryptoAlgorithm when sha384 is disabled.
        let mut krot_kfip384_buf = [0u32; 128];
        let (k3, mut kb3) = TlvBuilder::new::<KeyRotationRecord>(&mut krot_kfip384_buf).unwrap();
        k3.version = 2;
        k3.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        k3.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        kb3.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<HybridP384MlDsa44Fingerprint, _>(|_, eb| {
                eb.add::<Sha2_384Digest>()?.data = [0x77u8; 48];
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let krot_kfip384_bytes = kb3.finish().into_bytes(&krot_kfip384_buf).unwrap();
        let krot_kfip384 = TlvData::overlay_bytes(krot_kfip384_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth(prio_bytes, 0, &opts, Some(&krot_kfip384), 512),
            Err(ValidationError::UnsupportedCryptoAlgorithm)
        );

        // 4. verify_self_consistent_sigcs_streaming enforces key_domain even if the caller's
        //    DescriptorVerifier::verify_signature_container omits key_domain checking.
        struct NoDomainCheckVerifier;
        impl DescriptorVerifier for NoDomainCheckVerifier {
            fn verify_signature_container(
                &self,
                imgd: &TlvItem<'_, ImageDescriptor>,
                sigc: &TlvItem<'_, SignatureContainer>,
            ) -> Result<(), ValidationError> {
                crate::verify_sigc_with_crypto(
                    &DiffCrypto {
                        allow_sha384: false,
                    },
                    imgd.container.as_bytes(),
                    sigc,
                )
            }

            fn verify_streamed_signatures<S: DescriptorSource + ?Sized>(
                &self,
                source: &S,
                imgd: &TlvItem<'_, ImageDescriptor>,
                sigc_spans: &[SigcSpan],
                expected_key_domain: Option<KeyDomain>,
                work_buf: &mut [u32],
            ) -> Result<VerifiedSigcInfo, ValidationError> {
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
        let mut dev_buf = [0u32; 1536];
        let (_, mut dvb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut dev_buf).unwrap();
        dvb.add_copy(&imgd_item).unwrap();
        let _ = add_m4p3_sigc(
            &mut dvb,
            imgd_bytes,
            &pk_x,
            &pk_y,
            &seed,
            KeyDomain::PAYLOAD_DEV,
        );
        let dev_bytes = dvb.finish().into_bytes(&dev_buf).unwrap();
        let mut s_imgd = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut s_work = [0u32; SIGC_WORK_WORDS];
        let mut s_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        assert_eq!(
            verify_descriptor_streaming(
                &SliceSource(dev_bytes),
                0,
                &OptsValidator(opts),
                &NoDomainCheckVerifier,
                None::<(&UnusedHasher, _)>,
                &mut s_imgd,
                &mut s_work,
                &mut s_spans,
            )
            .err(),
            Some(ValidationError::KeyDomainMismatch)
        );
    }

    #[test]
    fn test_differential_sha384_kfip_iddg_and_dynamic_oversized_pkey() {
        let mut imgd_buf = [0u32; 256];
        let imgd_bytes = build_basic_imgd(&mut imgd_buf, 0x2000, 0x8000);
        let imgd_item = TlvData::overlay_bytes(imgd_bytes)
            .unwrap()
            .iter::<ImageDescriptor>()
            .next()
            .unwrap();
        let opts = opts_4k(Some(0x2000), Some(0x1_0000));

        let pk_x = [0x31u8; 48];
        let pk_y = [0x41u8; 48];
        let seed = [0x51u8; 32];
        let mut imgc_buf = [0u32; 1536];
        let (_, mut b) = TlvBuilder::new::<ImageDescriptorContainer>(&mut imgc_buf).unwrap();
        b.add_copy(&imgd_item).unwrap();
        let mldsa_pk = add_m4p3_sigc(
            &mut b,
            imgd_bytes,
            &pk_x,
            &pk_y,
            &seed,
            KeyDomain::PAYLOAD_PROD,
        );
        let imgc_bytes = b.finish().into_bytes(&imgc_buf).unwrap();

        let pk_mat = HybridP384MlDsa44PublicMaterial {
            x: <[u32; 12]>::read_from_bytes(&pk_x).unwrap(),
            y: <[u32; 12]>::read_from_bytes(&pk_y).unwrap(),
            mldsa: mldsa_pk,
        };
        let kfip_sha384 = mock_sha384(pk_mat.as_bytes());
        let imgd_sha384 = mock_sha384(imgd_bytes);

        // 1. Sha2_384 KFIP authorization: fails closed when sha384 is unimplemented, succeeds when enabled.
        let mut krot_kfip384_buf = [0u32; 160];
        let (k, mut kb) = TlvBuilder::new::<KeyRotationRecord>(&mut krot_kfip384_buf).unwrap();
        k.version = 2;
        k.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        k.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        // Prepend a non-matching Sha2_384 KFIP to prove lazy single-hash evaluation across multiple KFIPs.
        kb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<HybridP384MlDsa44Fingerprint, _>(|_, eb| {
                eb.add::<Sha2_384Digest>()?.data = [0xAAu8; 48];
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        kb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<HybridP384MlDsa44Fingerprint, _>(|_, eb| {
                eb.add::<Sha2_384Digest>()?.data = kfip_sha384;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let krot_kfip384_bytes = kb.finish().into_bytes(&krot_kfip384_buf).unwrap();
        let krot_kfip384 = TlvData::overlay_bytes(krot_kfip384_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();

        assert_eq!(
            assert_equiv_structure_and_auth_with_cfg(
                imgc_bytes,
                0,
                &opts,
                Some(&krot_kfip384),
                512,
                SIGC_WORK_WORDS,
                false,
            ),
            Err(ValidationError::UnsupportedCryptoAlgorithm)
        );
        let (_, kfip384_info) = assert_equiv_structure_and_auth_with_cfg(
            imgc_bytes,
            0,
            &opts,
            Some(&krot_kfip384),
            512,
            SIGC_WORK_WORDS,
            true,
        )
        .unwrap();
        let kfip384_info = kfip384_info.unwrap();
        assert_eq!(kfip384_info.sigc_idx, 0);
        assert_eq!(kfip384_info.key_index, 1);
        assert_eq!(
            kfip384_info.verified_key.unwrap().key_type,
            VerifiedKeyType::HybridP384MlDsa44
        );

        // Wrong Sha2_384 KFIP with sha384 enabled returns UntrustedOrRevokedKey (not UnsupportedCryptoAlgorithm):
        let mut krot_wrong_kfip384_buf = [0u32; 128];
        let (kw, mut kwb) =
            TlvBuilder::new::<KeyRotationRecord>(&mut krot_wrong_kfip384_buf).unwrap();
        kw.version = 2;
        kw.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        kw.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        kwb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<HybridP384MlDsa44Fingerprint, _>(|_, eb| {
                eb.add::<Sha2_384Digest>()?.data = [0xEEu8; 48];
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let krot_wrong_kfip384 =
            TlvData::overlay_bytes(kwb.finish().into_bytes(&krot_wrong_kfip384_buf).unwrap())
                .unwrap()
                .iter::<KeyRotationRecord>()
                .next()
                .unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth_with_cfg(
                imgc_bytes,
                0,
                &opts,
                Some(&krot_wrong_kfip384),
                512,
                SIGC_WORK_WORDS,
                true,
            ),
            Err(ValidationError::UntrustedOrRevokedKey {
                key_domain: KeyDomain::PAYLOAD_PROD
            })
        );

        // 2. Sha2_384 IDDG authorization: fails closed when sha384 is unimplemented, succeeds when enabled.
        let mut krot_iddg384_buf = [0u32; 160];
        let (ki, mut kib) = TlvBuilder::new::<KeyRotationRecord>(&mut krot_iddg384_buf).unwrap();
        ki.version = 2;
        ki.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        ki.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        // Prepend a non-matching Sha2_384 IDDG to prove lazy single-hash evaluation across multiple IDDGs.
        kib.add_in::<ImgDescriptorDigest, _>(|_, idb| {
            idb.add::<Sha2_384Digest>()?.data = [0xBBu8; 48];
            Ok(())
        })
        .unwrap();
        kib.add_in::<ImgDescriptorDigest, _>(|_, idb| {
            idb.add::<Sha2_384Digest>()?.data = imgd_sha384;
            Ok(())
        })
        .unwrap();
        let krot_iddg384_bytes = kib.finish().into_bytes(&krot_iddg384_buf).unwrap();
        let krot_iddg384 = TlvData::overlay_bytes(krot_iddg384_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth_with_cfg(
                imgc_bytes,
                0,
                &opts,
                Some(&krot_iddg384),
                512,
                SIGC_WORK_WORDS,
                false,
            ),
            Err(ValidationError::UnsupportedCryptoAlgorithm)
        );
        let (_, iddg384_info) = assert_equiv_structure_and_auth_with_cfg(
            imgc_bytes,
            0,
            &opts,
            Some(&krot_iddg384),
            512,
            SIGC_WORK_WORDS,
            true,
        )
        .unwrap();
        let iddg384_info = iddg384_info.unwrap();
        assert_eq!(iddg384_info.key_index, u16::MAX);
        assert_eq!(iddg384_info.verified_key, None);

        // Wrong Sha2_384 IDDG with sha384 enabled returns UntrustedOrRevokedKey (not UnsupportedCryptoAlgorithm):
        let mut krot_wrong_iddg384_buf = [0u32; 128];
        let (kwi, mut kwib) =
            TlvBuilder::new::<KeyRotationRecord>(&mut krot_wrong_iddg384_buf).unwrap();
        kwi.version = 2;
        kwi.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        kwi.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        kwib.add_in::<ImgDescriptorDigest, _>(|_, idb| {
            idb.add::<Sha2_384Digest>()?.data = [0xFEu8; 48];
            Ok(())
        })
        .unwrap();
        let krot_wrong_iddg384 =
            TlvData::overlay_bytes(kwib.finish().into_bytes(&krot_wrong_iddg384_buf).unwrap())
                .unwrap()
                .iter::<KeyRotationRecord>()
                .next()
                .unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth_with_cfg(
                imgc_bytes,
                0,
                &opts,
                Some(&krot_wrong_iddg384),
                512,
                SIGC_WORK_WORDS,
                true,
            ),
            Err(ValidationError::UntrustedOrRevokedKey {
                key_domain: KeyDomain::PAYLOAD_PROD
            })
        );

        // Sha2_384 KFIP matching a disallowed-domain (PAYLOAD_DEV) key on a PROD image returns
        // KeyDomainMismatch when sha384 is enabled (matching Sha2_256 behavior):
        let mut dev_imgc_buf = [0u32; 1536];
        let (_, mut db) = TlvBuilder::new::<ImageDescriptorContainer>(&mut dev_imgc_buf).unwrap();
        db.add_copy(&imgd_item).unwrap();
        let _ = add_m4p3_sigc(
            &mut db,
            imgd_bytes,
            &pk_x,
            &pk_y,
            &seed,
            KeyDomain::PAYLOAD_DEV,
        );
        let dev_imgc_bytes = db.finish().into_bytes(&dev_imgc_buf).unwrap();
        let mut krot_dev_kfip384_buf = [0u32; 128];
        let (kdk, mut kdkb) =
            TlvBuilder::new::<KeyRotationRecord>(&mut krot_dev_kfip384_buf).unwrap();
        kdk.version = 2;
        kdk.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        kdk.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        kdkb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_DEV;
            fpb.add_in::<HybridP384MlDsa44Fingerprint, _>(|_, eb| {
                eb.add::<Sha2_384Digest>()?.data = kfip_sha384;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let krot_dev_kfip384 =
            TlvData::overlay_bytes(kdkb.finish().into_bytes(&krot_dev_kfip384_buf).unwrap())
                .unwrap()
                .iter::<KeyRotationRecord>()
                .next()
                .unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth_with_cfg(
                dev_imgc_bytes,
                0,
                &opts,
                Some(&krot_dev_kfip384),
                512,
                SIGC_WORK_WORDS,
                true,
            ),
            Err(ValidationError::KeyDomainMismatch)
        );

        // 3. Prove lazy at-most-once sha384 evaluation and immediate CryptoBackendError propagation:
        struct CountingSha384Crypto {
            calls: core::cell::Cell<usize>,
            fail_err: Option<ValidationError>,
        }
        impl ImgDescCrypto for CountingSha384Crypto {
            fn sha384(&self, message: &[u8]) -> Result<[u8; 48], ValidationError> {
                self.calls.set(self.calls.get() + 1);
                if let Some(err) = self.fail_err {
                    return Err(err);
                }
                Ok(mock_sha384(message))
            }
        }
        let mut s_imgd = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut s_work = [0u32; SIGC_WORK_WORDS];
        let mut s_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        let src = SliceSource(imgc_bytes);
        let (parsed_imgd, sigc_count) = stream_and_validate_imgc(
            &src,
            0,
            &OptsValidator(opts),
            &mut s_imgd,
            &mut s_work,
            &mut s_spans,
        )
        .unwrap();
        let mut auth = [AuthorizedSigc::default(); MAX_STREAMED_SIGCS];

        let count_kfip = CountingSha384Crypto {
            calls: core::cell::Cell::new(0),
            fail_err: None,
        };
        let (n_auth, _, _) = match_krot_spans(
            &src,
            &count_kfip,
            &krot_kfip384,
            &parsed_imgd,
            None,
            &s_spans[..sigc_count],
            &mut s_work,
            &mut auth,
        )
        .unwrap();
        assert_eq!(n_auth, 1);
        assert_eq!(count_kfip.calls.get(), 1);

        let count_iddg = CountingSha384Crypto {
            calls: core::cell::Cell::new(0),
            fail_err: None,
        };
        let (n_auth_iddg, _, _) = match_krot_spans(
            &src,
            &count_iddg,
            &krot_iddg384,
            &parsed_imgd,
            None,
            &s_spans[..sigc_count],
            &mut s_work,
            &mut auth,
        )
        .unwrap();
        assert_eq!(n_auth_iddg, 1);
        assert_eq!(count_iddg.calls.get(), 1);

        let fail_backend = CountingSha384Crypto {
            calls: core::cell::Cell::new(0),
            fail_err: Some(ValidationError::CryptoBackendError(0x1337)),
        };
        assert_eq!(
            match_krot_spans(
                &src,
                &fail_backend,
                &krot_kfip384,
                &parsed_imgd,
                None,
                &s_spans[..sigc_count],
                &mut s_work,
                &mut auth,
            ),
            Err(ValidationError::CryptoBackendError(0x1337))
        );
        assert_eq!(
            match_krot_spans(
                &src,
                &fail_backend,
                &krot_iddg384,
                &parsed_imgd,
                None,
                &s_spans[..sigc_count],
                &mut s_work,
                &mut auth,
            ),
            Err(ValidationError::CryptoBackendError(0x1337))
        );

        // 4. Dynamic work_buf > 4 KiB (2048 words = 8 KiB) handles an oversized simulated EG2
        //    PKEY (> 2,048 B: 659 words = 2,636 B) and SIGC (> 4 KiB: 1,294 words = 5,176 B)
        //    cleanly with no static PKEY size ceiling!
        let mldsa_sig = mock_mldsa44_sign(&mldsa_pk, imgd_bytes);
        let (ec_r, ec_s) = mock_ecdsa_p384_sign(&pk_x, &pk_y, imgd_bytes);

        let mut eg2_imgc = [0u32; 2048];
        let mut cur = 2usize;
        let imgd_w = imgd_bytes.len() / 4;
        eg2_imgc[cur..cur + imgd_w]
            .as_mut_bytes()
            .copy_from_slice(imgd_bytes);
        cur += imgd_w;

        let sigc_start = cur;
        eg2_imgc[cur] = SignatureContainer::TAG;
        cur += 2;
        let pkey_start = cur;
        eg2_imgc[cur] = PublicKey::TAG;
        cur += 2;
        eg2_imgc[cur] = KeyDomain::PAYLOAD_PROD.0;
        cur += 1;
        let mut pk_leaf_buf = [0u32; 400];
        let (k, pb) = TlvBuilder::new::<HybridP384MlDsa44PublicMaterial>(&mut pk_leaf_buf).unwrap();
        k.x.as_mut_bytes().copy_from_slice(&pk_x);
        k.y.as_mut_bytes().copy_from_slice(&pk_y);
        k.mldsa = mldsa_pk;
        let pk_leaf_w = pb.finish().into_bytes(&pk_leaf_buf).unwrap().len() / 4;
        eg2_imgc[cur..cur + pk_leaf_w].copy_from_slice(&pk_leaf_buf[..pk_leaf_w]);
        cur += pk_leaf_w;
        // Append 300-word unknown extension inside PKEY so PKEY = 659 words (2,636 B > 2,048 B):
        eg2_imgc[cur] = u32::from_le_bytes(*b"EG2K");
        eg2_imgc[cur + 1] = 300;
        cur += 302;
        let eg2_pkey_words = cur - pkey_start;
        assert!(eg2_pkey_words * 4 > 2048);
        eg2_imgc[pkey_start + 1] = (eg2_pkey_words - 2) as u32;

        let mut sig_leaf_buf = [0u32; 700];
        let (_, mut sgb) = TlvBuilder::new::<Signature>(&mut sig_leaf_buf).unwrap();
        let sg = sgb.add::<HybridP384MlDsa44Signature>().unwrap();
        sg.r.as_mut_bytes().copy_from_slice(&ec_r);
        sg.s.as_mut_bytes().copy_from_slice(&ec_s);
        sg.mldsa = mldsa_sig;
        let sg_w = sgb.finish().into_bytes(&sig_leaf_buf).unwrap().len() / 4;
        eg2_imgc[cur..cur + sg_w].copy_from_slice(&sig_leaf_buf[..sg_w]);
        cur += sg_w;

        let eg2_sigc_words = cur - sigc_start;
        assert!(eg2_sigc_words > SIGC_WORK_WORDS);
        eg2_imgc[sigc_start + 1] = (eg2_sigc_words - 2) as u32;
        eg2_imgc[0] = ImageDescriptorContainer::TAG;
        eg2_imgc[1] = (cur - 2) as u32;
        let eg2_bytes = &eg2_imgc.as_bytes()[..cur * 4];

        // Standard 4 KiB work_buf hits WorkBufferTooSmall on the 5,176 B SIGC:
        assert_eq!(
            assert_equiv_structure_and_auth_with_cfg(
                eg2_bytes,
                0,
                &opts,
                Some(&krot_kfip384),
                512,
                SIGC_WORK_WORDS,
                true,
            ),
            Err(ValidationError::WorkBufferTooSmall)
        );
        // Caller-owned 8 KiB work_buf (2048 words) verifies the 2,636 B PKEY + 5,176 B SIGC cleanly!
        let (eg2_count, eg2_info) = assert_equiv_structure_and_auth_with_cfg(
            eg2_bytes,
            0,
            &opts,
            Some(&krot_kfip384),
            512,
            2048,
            true,
        )
        .unwrap();
        assert_eq!(eg2_count, 1);
        assert_eq!(eg2_info.unwrap().key_index, 1);

        // 5. Oversized allowed-domain PKEY (> pkey_buf) returns WorkBufferTooSmall in KROT mode
        //    (both KFIP-only and IDDG-matched), while disallowed-domain returns KeyDomainMismatch.
        assert_eq!(
            assert_equiv_structure_and_auth_with_cfg(
                eg2_bytes,
                0,
                &opts,
                Some(&krot_kfip384),
                512,
                300,
                true,
            ),
            Err(ValidationError::WorkBufferTooSmall)
        );
        assert_eq!(
            assert_equiv_structure_and_auth_with_cfg(
                eg2_bytes,
                0,
                &opts,
                Some(&krot_iddg384),
                512,
                300,
                true,
            ),
            Err(ValidationError::WorkBufferTooSmall)
        );
        // Flip oversized PKEY key_domain to PAYLOAD_DEV on a PROD image -> KeyDomainMismatch:
        let mut eg2_dev = eg2_imgc;
        eg2_dev[pkey_start + 2] = KeyDomain::PAYLOAD_DEV.0;
        let eg2_dev_bytes = &eg2_dev.as_bytes()[..cur * 4];
        assert_eq!(
            assert_equiv_structure_and_auth_with_cfg(
                eg2_dev_bytes,
                0,
                &opts,
                Some(&krot_iddg384),
                512,
                300,
                true,
            ),
            Err(ValidationError::KeyDomainMismatch)
        );

        // 6. Appended IDDG-only unsupported P256 SIGC must never overwrite a KFIP-matched
        //    SIGC's InvalidMldsaSignature / InvalidEcdsaSignature error.
        let mut err_prec_buf = [0u32; 2048];
        let (_, mut epb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut err_prec_buf).unwrap();
        epb.add_copy(&imgd_item).unwrap();
        // SIGC[0]: KFIP-matched M4P3 key with corrupted ML-DSA signature:
        epb.add_in::<SignatureContainer, _>(|_, sb| {
            sb.add_in::<PublicKey, _>(|pkey, pb| {
                pkey.key_domain = KeyDomain::PAYLOAD_PROD;
                let k = pb.add::<HybridP384MlDsa44PublicMaterial>()?;
                k.x.as_mut_bytes().copy_from_slice(&pk_x);
                k.y.as_mut_bytes().copy_from_slice(&pk_y);
                k.mldsa = mldsa_pk;
                Ok(())
            })?;
            sb.add_in::<Signature, _>(|_, sigb| {
                let s = sigb.add::<HybridP384MlDsa44Signature>()?;
                s.r.as_mut_bytes().copy_from_slice(&ec_r);
                s.s.as_mut_bytes().copy_from_slice(&ec_s);
                let mut bad_mldsa = mldsa_sig;
                bad_mldsa[0] ^= 0xFF;
                s.mldsa = bad_mldsa;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        // SIGC[1]: appended IDDG-only P256 (UnsupportedCryptoAlgorithm):
        epb.add_in::<SignatureContainer, _>(|_, sb| {
            sb.add_in::<PublicKey, _>(|pkey, pb| {
                pkey.key_domain = KeyDomain::PAYLOAD_PROD;
                let k = pb.add::<P256PublicMaterial>()?;
                k.x = [0xAA; 8];
                k.y = [0xBB; 8];
                Ok(())
            })?;
            sb.add_in::<Signature, _>(|_, sigb| {
                let s = sigb.add::<P256Signature>()?;
                s.r = [0xCC; 8];
                s.s = [0xDD; 8];
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let err_prec_bytes = epb.finish().into_bytes(&err_prec_buf).unwrap();

        let mut krot_both_buf = [0u32; 128];
        let (kb_both, mut kbb) = TlvBuilder::new::<KeyRotationRecord>(&mut krot_both_buf).unwrap();
        kb_both.version = 2;
        kb_both.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        kb_both.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        kbb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<HybridP384MlDsa44Fingerprint, _>(|_, eb| {
                eb.add::<Sha2_384Digest>()?.data = kfip_sha384;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        kbb.add_in::<ImgDescriptorDigest, _>(|_, idb| {
            idb.add::<Sha2_256Digest>()?.data = compute_imgd_digest(&imgd_item);
            Ok(())
        })
        .unwrap();
        let krot_both_bytes = kbb.finish().into_bytes(&krot_both_buf).unwrap();
        let krot_both = TlvData::overlay_bytes(krot_both_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        assert_eq!(
            assert_equiv_structure_and_auth_with_cfg(
                err_prec_bytes,
                0,
                &opts,
                Some(&krot_both),
                512,
                SIGC_WORK_WORDS,
                true,
            ),
            Err(ValidationError::InvalidMldsaSignature)
        );
        // Oversized KFIP-matched M4P3 SIGC (PKEY 357w fits in 400w; SIGC 992w exceeds 400w)
        // followed by a small IDDG-only unsupported P256 SIGC must return WorkBufferTooSmall
        // (not UnsupportedCryptoAlgorithm) in both oracle and streaming:
        assert_eq!(
            assert_equiv_structure_and_auth_with_cfg(
                err_prec_bytes,
                0,
                &opts,
                Some(&krot_both),
                512,
                400,
                true,
            ),
            Err(ValidationError::WorkBufferTooSmall)
        );

        // 6b. Differential check for ValidationOptions::expected_key_domain across KFIP, IDDG,
        //     and self-consistent modes:
        let opts_payload = opts.with_expected_key_domain(Some(KeyDomain::PAYLOAD_PROD));
        let opts_bios = opts.with_expected_key_domain(Some(KeyDomain::BIOS_PROD));
        let opts_rotr = opts.with_expected_key_domain(Some(KeyDomain::ROTR));
        for krot_opt in [Some(&krot_kfip384), Some(&krot_iddg384), None] {
            assert!(
                assert_equiv_structure_and_auth_with_cfg(
                    imgc_bytes,
                    0,
                    &opts_payload,
                    krot_opt,
                    512,
                    SIGC_WORK_WORDS,
                    true,
                )
                .is_ok()
            );
            assert_eq!(
                assert_equiv_structure_and_auth_with_cfg(
                    imgc_bytes,
                    0,
                    &opts_bios,
                    krot_opt,
                    512,
                    SIGC_WORK_WORDS,
                    true,
                ),
                Err(ValidationError::KeyDomainMismatch)
            );
            assert_eq!(
                assert_equiv_structure_and_auth_with_cfg(
                    imgc_bytes,
                    0,
                    &opts_rotr,
                    krot_opt,
                    512,
                    SIGC_WORK_WORDS,
                    true,
                ),
                Err(ValidationError::KeyDomainMismatch)
            );
        }

        // 7. verify_descriptor_streaming with BootImmediateOnly fails closed when IMGD has zero
        //    boot-immediate measurement groups:
        let mut s_imgd_boot = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut s_work_boot = [0u32; SIGC_WORK_WORDS];
        let mut s_spans_boot = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        assert_eq!(
            verify_descriptor_streaming(
                &SliceSource(imgc_bytes),
                0,
                &OptsValidator(opts),
                &DiffVerifier {
                    krot: Some(&krot_kfip384),
                    allow_sha384: true,
                },
                Some((&UnusedHasher, MeasurementScope::BootImmediateOnly)),
                &mut s_imgd_boot,
                &mut s_work_boot,
                &mut s_spans_boot,
            )
            .err(),
            Some(ValidationError::MissingMeasurementDigest { group: 0 })
        );
    }
}
