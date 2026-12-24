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

use crate::MAX_FIRMWARE_IMGD_SIZE_BYTES;
use crate::StructureValidator;
use crate::ValidationError;
use crate::validator::MAX_UNKNOWN_CHILDREN;
use crate::validator::check_header_no_padding;
use crate::validator::parse_and_validate_sigc;
use crate::validator::parse_single_root_words;
use crate::validator::validate_pkey_item;
use crypto_tlv::HybridP384MlDsa44PublicMaterial;
use crypto_tlv::HybridP384MlDsa44Signature;
use crypto_tlv::PublicKey;
use crypto_tlv::Signature;
use crypto_tlv::SignatureContainer;
use imgdesc_tlv::ImageDescriptor;
use imgdesc_tlv::ImageDescriptorContainer;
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
/// `SIGC` and unknown forward-compatible child TLV using `work_buf`, recording validated
/// `SIGC` spans into `out_spans`.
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
            let sigc_slice = work_buf
                .get_mut(..child_words)
                .ok_or(ValidationError::WorkBufferTooSmall)?;
            source.read_at(child_offset, sigc_slice.as_mut_bytes())?;
            let sigc = parse_and_validate_sigc(sigc_slice.as_bytes())?;
            let (pkey_offset, pkey_words) = find_pkey_span_in_sigc(&sigc, child_offset)?;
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

#[cfg(test)]
mod streaming_prefix_tests {
    use super::*;
    use crate::IMG_DESCRIPTOR_MAGIC;
    use crate::ValidationOptions;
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
}
