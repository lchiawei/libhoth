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
use crate::imgdesc::config::format_fixed_name_lossless;
use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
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
use openprot_imgdesc::IMG_DESCRIPTOR_MAGIC;
use openprot_imgdesc::ImgDescCrypto;
use openprot_imgdesc::MAX_FIRMWARE_IMGD_WORDS;
use openprot_imgdesc::MAX_STREAMED_SIGCS;
use openprot_imgdesc::MAX_UNKNOWN_CHILDREN;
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
use openprot_imgdesc::parse_and_validate_krr_root;
use openprot_imgdesc::peek_streamed_imgd_words;
use openprot_imgdesc::stream_and_validate_imgc;
use openprot_imgdesc::verify_descriptor_streaming;
use openprot_imgdesc::verify_imgd_sigc_with_crypto;
use openprot_imgdesc::verify_krr_authorized_spans_streaming;
use openprot_imgdesc::verify_self_consistent_sigcs_streaming;
use openprot_imgdesc::verify_sigc_with_crypto;
use openprot_tlv::TlvHeader;
use openprot_tlv::TlvItem;
use openprot_tlv::TlvObject;
use openprot_tlv::TlvQuery;
use proto::crypto::PublicKeyExt;
use proto::crypto::PublicKeyKeyMaterial;
use proto::crypto::SignatureContainerExt;
use proto::imgdesc::ImageDescriptorExt;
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

/// Finds the byte offset of the `IMGD` magic identifier (`"ImageDescriptor\0"` or
/// `"SubImgDescriptor"`) inside a valid `IMGC` or `IMGD` container slice.
fn find_imgd_magic_in_container(container_bytes: &[u8], root_tag: u32) -> Option<&[u8]> {
    if root_tag == proto::imgdesc::ImageDescriptor::TAG {
        let magic = container_bytes.get(size_of::<TlvHeader>()..size_of::<TlvHeader>() + 16)?;
        return (magic == IMG_DESCRIPTOR_MAGIC || magic == SUB_IMG_DESCRIPTOR_MAGIC)
            .then_some(magic);
    }
    if root_tag != proto::imgdesc::ImageDescriptorContainer::TAG {
        return None;
    }
    let mut cursor = size_of::<TlvHeader>();
    let mut skipped = 0usize;
    while cursor < container_bytes.len() {
        let child_hdr = TlvHeader::read_from_bytes(
            container_bytes.get(cursor..cursor + size_of::<TlvHeader>())?,
        )
        .ok()?;
        if child_hdr.reserved != 0 {
            return None;
        }
        let child_total =
            size_of::<TlvHeader>().checked_add(usize::from(child_hdr.word_len) * 4)?;
        let child_end = cursor.checked_add(child_total)?;
        if child_end > container_bytes.len() {
            return None;
        }
        if child_hdr.tag == proto::imgdesc::ImageDescriptor::TAG {
            if child_hdr.flags.into_bits() != 0 {
                return None;
            }
            let magic_start = cursor + size_of::<TlvHeader>();
            let magic = container_bytes.get(magic_start..magic_start + 16)?;
            return (magic == IMG_DESCRIPTOR_MAGIC || magic == SUB_IMG_DESCRIPTOR_MAGIC)
                .then_some(magic);
        }
        if child_hdr.tag == proto::crypto::SignatureContainer::TAG {
            // In IMGC, IMGD must precede SIGC.
            return None;
        }
        skipped += 1;
        if skipped > MAX_UNKNOWN_CHILDREN {
            return None;
        }
        cursor = child_end;
    }
    None
}

/// Checks if `slice` begins with a valid `IMGC` or `IMGD` container whose `IMGD.identifier`
/// is `"ImageDescriptor\0"` or `"SubImgDescriptor"`, returning the exact container byte slice.
pub fn try_extract_imgc_or_imgd_at(slice: &[u8]) -> Option<&[u8]> {
    let header_bytes = slice.get(..size_of::<TlvHeader>())?;
    let header = TlvHeader::read_from_bytes(header_bytes).ok()?;
    if header.reserved != 0 || header.flags.into_bits() != 0 || header.word_len == 0 {
        return None;
    }
    if header.tag != proto::imgdesc::ImageDescriptorContainer::TAG
        && header.tag != proto::imgdesc::ImageDescriptor::TAG
    {
        return None;
    }
    let total_bytes = size_of::<TlvHeader>() + usize::from(header.word_len) * 4;
    let container_bytes = slice.get(..total_bytes)?;
    find_imgd_magic_in_container(container_bytes, header.tag)?;
    Some(container_bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum DescriptorPriority {
    Unsigned = 0,
    SignedSubImgc = 1,
    SignedPrimaryImgc = 2,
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
) -> Option<(&'a [u8], DescriptorPriority)> {
    let container_bytes = try_extract_imgc_or_imgd_at(slice)?;
    let header = TlvHeader::read_from_bytes(container_bytes.get(..size_of::<TlvHeader>())?).ok()?;
    let is_imgc = header.tag == proto::imgdesc::ImageDescriptorContainer::TAG;
    let magic = find_imgd_magic_in_container(container_bytes, header.tag)?;
    let is_sub = magic == SUB_IMG_DESCRIPTOR_MAGIC;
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
            return Some((container_bytes, DescriptorPriority::SignedPrimaryImgc));
        }
    } else {
        // Check `IMGD.descriptor_offset` (bytes 24..28 of the IMGD container) matches
        // the flash offset so relocated unsigned IMGDs do not shadow real descriptors.
        let desc_off_bytes =
            container_bytes.get(size_of::<TlvHeader>() + 16..size_of::<TlvHeader>() + 20)?;
        let actual_off = u32::from_le_bytes(desc_off_bytes.try_into().ok()?);
        if actual_off != offset_u32 {
            return None;
        }
    }
    Some((container_bytes, DescriptorPriority::Unsigned))
}

fn collect_flash_candidates<'a>(
    flash_bytes: &'a [u8],
    step: usize,
    base_validation: &ValidationOptions,
) -> Vec<ScannedCandidate<'a>> {
    let step = step.max(4);
    let mut candidates = Vec::new();
    let mut offset = 0usize;
    while let Some(tail) = flash_bytes.get(offset..) {
        if tail.is_empty() {
            break;
        }
        if let Some((bytes, priority)) =
            try_extract_imgc_or_imgd_with_priority(tail, offset, base_validation)
        {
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
/// preferring a signed primary `IMGC` (`"ImageDescriptor\0"`) over a signed `"SubImgDescriptor"`
/// `IMGC` over an unsigned `IMGD`.
pub fn scan_flash_for_imgdesc(flash_bytes: &[u8]) -> Result<(usize, &[u8])> {
    let flash_size =
        u32::try_from(flash_bytes.len()).context("Flash image size exceeds u32::MAX (4 GiB)")?;
    let mut scan_opts = ValidationOptions::permissive();
    scan_opts.allow_sub_image_descriptor = true;
    scan_opts.flash_size = Some(flash_size);
    let candidates = collect_flash_candidates(flash_bytes, REGION_ALIGNMENT as usize, &scan_opts);
    if let Some(best) = candidates.first() {
        return Ok((best.offset, best.bytes));
    }
    // Fallback for 4-byte-aligned SubImgDescriptor containers when none are at 4 KiB boundaries.
    let sub_candidates = collect_flash_candidates(flash_bytes, 4, &scan_opts);
    if let Some(best) = sub_candidates.first() {
        return Ok((best.offset, best.bytes));
    }
    bail!(
        "No valid ImageDescriptor (IMGC/IMGD) found in {} bytes",
        flash_bytes.len()
    )
}

/// Structured result returned by [`verify_imgdesc_bytes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationReport {
    pub vendor: String,
    pub family: String,
    pub descriptor_offset: u32,
    pub imgd_digest: [u8; 32],
    pub sigc_count: usize,
    pub krr_authorized: bool,
    pub verified_sigc_index: usize,
    pub verified_key_index: u16,
    pub measurement_groups_verified: usize,
    pub total_measurement_groups: usize,
    pub measurements_hashed: bool,
    pub measurement_scope: MeasurementScope,
}

impl core::fmt::Display for VerificationReport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let sig_summary = if self.krr_authorized {
            let key_label = if self.verified_key_index == u16::MAX {
                "IDDG".to_string()
            } else {
                format!("KFIP[{}]", self.verified_key_index)
            };
            format!(
                "1 of {} verified (SIGC[{}], {key_label}) (KRR authorized)",
                self.sigc_count, self.verified_sigc_index
            )
        } else {
            format!("all {} verified", self.sigc_count)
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
        write!(
            f,
            "ImageDescriptor verification PASSED\n  Vendor / Family : {} / {}\n  Descriptor Offset: 0x{:08x}\n  SHA-256(IMGD)    : {}\n  Signatures (SIGC): {sig_summary}\n  Measurements     : {meas_summary}",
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

#[allow(clippy::too_many_arguments)]
fn verify_single_descriptor(
    source_bytes: &[u8],
    stream_offset: usize,
    inferred_offset: Option<u32>,
    inferred_image: Option<&[u8]>,
    explicit_flash_size: Option<u32>,
    base_validation: &ValidationOptions,
    verifier: &HostDescriptorVerifier<'_>,
    krr_authorized: bool,
    boot_only: bool,
) -> Result<VerificationReport> {
    let effective_flash_size = match explicit_flash_size {
        Some(fs) => Some(fs),
        None => match inferred_image {
            Some(img) => Some(
                u32::try_from(img.len()).context("Flash image size exceeds u32::MAX (4 GiB)")?,
            ),
            None => None,
        },
    };

    let validation = base_validation.with_offsets(inferred_offset, effective_flash_size);
    let validator = HostStructureValidator {
        options: validation,
    };

    let scope = if boot_only {
        MeasurementScope::BootImmediateOnly
    } else {
        MeasurementScope::All
    };

    let source = SliceSource(source_bytes);
    let imgd_words = peek_streamed_imgd_words(&source, stream_offset)
        .unwrap_or(MAX_FIRMWARE_IMGD_WORDS)
        .max(MAX_FIRMWARE_IMGD_WORDS);
    let imgc_total_words = source_bytes
        .get(stream_offset..stream_offset.saturating_add(size_of::<TlvHeader>()))
        .and_then(|hdr_bytes| TlvHeader::read_from_bytes(hdr_bytes).ok())
        .map(|hdr| 2usize.saturating_add(usize::from(hdr.word_len)))
        .unwrap_or(SIGC_WORK_WORDS);
    let work_words = SIGC_WORK_WORDS.max(imgc_total_words);
    let mut imgd_buf = vec![0u32; imgd_words];
    let mut work_buf = vec![0u32; work_words];

    let mut span_cap = MAX_STREAMED_SIGCS;
    loop {
        let mut sigc_spans = vec![SigcSpan::default(); span_cap];
        let res = match inferred_image {
            Some(img) => {
                let hasher = SliceRegionHasher(img);
                verify_descriptor_streaming(
                    &source,
                    stream_offset,
                    &validator,
                    verifier,
                    Some((&hasher, scope)),
                    &mut imgd_buf,
                    &mut work_buf,
                    &mut sigc_spans,
                )
            }
            None => verify_descriptor_streaming(
                &source,
                stream_offset,
                &validator,
                verifier,
                None::<(&SliceRegionHasher<'_>, _)>,
                &mut imgd_buf,
                &mut work_buf,
                &mut sigc_spans,
            ),
        };
        match res {
            Ok((imgd, sigc_count, verified_info)) => {
                let vers = imgd.version().context("Missing VERS")?;
                let (vendor, _) = format_fixed_name_lossless(&vers.data.image_vendor.name);
                let (family, _) = format_fixed_name_lossless(&vers.data.image_family.name);
                let total_measurement_groups = imgd.measurement().count();
                let boot_group_count = imgd
                    .measurement()
                    .filter(|m| {
                        let g = m.data.measurement_group;
                        imgd.region().any(|r| {
                            r.data.flags.measure()
                                && r.data.measurement_group == g
                                && !r.data.flags.measure_deferred()
                        })
                    })
                    .count();
                if boot_only {
                    ensure!(
                        boot_group_count > 0,
                        "No boot-immediate (!measure_deferred) measurement groups found in descriptor"
                    );
                }
                let measurement_groups_verified = if boot_only {
                    boot_group_count
                } else {
                    total_measurement_groups
                };
                return Ok(VerificationReport {
                    vendor,
                    family,
                    descriptor_offset: imgd.data.descriptor_offset,
                    imgd_digest: verified_info.imgd_digest,
                    sigc_count,
                    krr_authorized,
                    verified_sigc_index: verified_info.sigc_idx,
                    verified_key_index: verified_info.key_index,
                    measurement_groups_verified,
                    total_measurement_groups,
                    measurements_hashed: inferred_image.is_some(),
                    measurement_scope: scope,
                });
            }
            Err(ValidationError::TooManySignatures) if span_cap < 256 => {
                span_cap = (span_cap * 2).min(256);
            }
            Err(e) => bail!("Verification failed: {e:?}"),
        }
    }
}

/// Executes full structural, cryptographic, optional KRR, and optional region hash verification.
pub fn verify_imgdesc_bytes(opts: &VerifyOptions<'_>) -> Result<VerificationReport> {
    if opts.expected_rotr_fingerprint.is_some() {
        ensure!(
            opts.krr_bytes.is_some(),
            "expected_rotr_fingerprint requires krr_bytes"
        );
    }
    let krot_item = match opts.krr_bytes {
        Some(krr) => Some(parse_and_verify_krr_with_pin(
            krr,
            opts.expected_rotr_fingerprint.as_ref(),
        )?),
        None => None,
    };
    let verifier = HostDescriptorVerifier { krot_item };
    let krr_authorized = opts.krr_bytes.is_some();

    // 1. Explicit `--offset`: bypass quick-extractor pre-filtering and invoke streaming
    //    verification directly. If offset == 0 and `file_bytes` is an exact standalone
    //    container with no `--image`, treat it as standalone rather than a flash image.
    if let Some(off) = opts.offset {
        let start = off as usize;
        ensure!(
            start < opts.file_bytes.len(),
            "Offset 0x{off:x} exceeds file length"
        );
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
            opts.file_bytes,
            start,
            inferred_offset,
            inferred_image,
            opts.flash_size,
            &opts.validation,
            &verifier,
            krr_authorized,
            opts.boot_only,
        );
    }

    // 2. Standalone exact IMGC/IMGD file:
    if let Some(extracted) = try_extract_imgc_or_imgd_at(opts.file_bytes)
        && extracted.len() == opts.file_bytes.len()
    {
        return verify_single_descriptor(
            opts.file_bytes,
            0,
            None,
            opts.image_bytes,
            opts.flash_size,
            &opts.validation,
            &verifier,
            krr_authorized,
            opts.boot_only,
        );
    }

    // 3. Full flash image auto-scan: collect structurally valid candidates bound to their
    //    flash offsets (using permissive size/alignment rules so real descriptors that violate
    //    strict options like `max_imgd_bytes` still surface their exact ValidationError), then
    //    verify candidates in priority order so an earlier decoy cannot shadow a valid IMGC.
    let mut scan_validation = ValidationOptions::permissive();
    scan_validation.allow_sub_image_descriptor = opts.validation.allow_sub_image_descriptor;
    scan_validation.flash_size = match opts.flash_size {
        Some(fs) => Some(fs),
        None => {
            let img = opts.image_bytes.unwrap_or(opts.file_bytes);
            Some(u32::try_from(img.len()).context("Flash image size exceeds u32::MAX (4 GiB)")?)
        }
    };
    let scan_step = (opts
        .validation
        .descriptor_alignment
        .min(opts.validation.region_alignment) as usize)
        .max(4);
    let mut candidates = collect_flash_candidates(opts.file_bytes, scan_step, &scan_validation);
    if opts.validation.allow_sub_image_descriptor && scan_step > 4 {
        let extra = collect_flash_candidates(opts.file_bytes, 4, &scan_validation);
        for cand in extra {
            if !candidates.iter().any(|c| c.offset == cand.offset) {
                candidates.push(cand);
            }
        }
        candidates.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.offset.cmp(&b.offset))
        });
    }

    if candidates.is_empty() {
        bail!(
            "No valid ImageDescriptor (IMGC/IMGD) found at any 0x{scan_step:x}-byte boundary in {} bytes",
            opts.file_bytes.len()
        );
    }

    let mut first_err: Option<anyhow::Error> = None;
    for cand in candidates {
        let found_off_u32 =
            u32::try_from(cand.offset).context("Scanned descriptor offset exceeds u32::MAX")?;
        match verify_single_descriptor(
            opts.file_bytes,
            cand.offset,
            Some(found_off_u32),
            opts.image_bytes.or(Some(opts.file_bytes)),
            opts.flash_size,
            &opts.validation,
            &verifier,
            krr_authorized,
            opts.boot_only,
        ) {
            Ok(report) => return Ok(report),
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }

    Err(first_err.unwrap_or_else(|| anyhow!("ImageDescriptor verification failed")))
}
