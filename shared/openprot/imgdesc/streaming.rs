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

use crate::ImgDescCrypto;
use crate::MAX_FIRMWARE_IMGD_SIZE_BYTES;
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
}
