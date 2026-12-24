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

//! `ImageDescriptor` 2.0 (`IMGC` / `IMGD`) validation, verification,
//! region measurement, and signing traits for `#![no_std]` firmware and host tooling.

#![no_std]

pub mod streaming;
pub mod validator;

use crypto_tlv::KeyDomain;
use crypto_tlv::PublicKeyExt;
use crypto_tlv::PublicKeyKeyMaterial;
use crypto_tlv::SignatureContainer;
use crypto_tlv::SignatureContainerExt;
use crypto_tlv::SignatureExt;
use crypto_tlv::SignatureSignature;
use imgdesc_tlv::ImageDescriptor;
use imgdesc_tlv::ImageDescriptorExt;
use imgdesc_tlv::ImageDomain;
use imgdesc_tlv::MeasurementDigest;
use imgdesc_tlv::MeasurementExt;
use openprot_sha256_sw::sha256;
use openprot_tlv::TlvItem;
use zerocopy::IntoBytes;

pub use streaming::AuthorizedSigc;
pub use streaming::DescriptorSource;
pub use streaming::MAX_FIRMWARE_IMGD_WORDS;
pub use streaming::MAX_STREAMED_SIGCS;
pub use streaming::MAX_UNKNOWN_IMGC_CHILDREN;
pub use streaming::MAX_UNKNOWN_SIGC_CHILDREN;
pub use streaming::SIGC_WORK_WORDS;
pub use streaming::SigcSpan;
pub use streaming::SliceSource;
pub use streaming::VALIDATION_SCRATCH_WORDS;
pub use streaming::VerifiedKeySummary;
pub use streaming::VerifiedKeyType;
pub use streaming::VerifiedSigcInfo;
pub use streaming::match_krot_spans;
pub use streaming::peek_streamed_imgd_words;
pub use streaming::read_pkey_from_span;
pub use streaming::stream_and_validate_imgc;
pub use streaming::stream_and_validate_imgd_prefix;
pub use streaming::summarize_pkey;
pub use streaming::verify_authorized_sigcs_streaming;
pub use streaming::verify_descriptor_streaming;
pub use streaming::verify_krr_authorized_spans_streaming;
pub use streaming::verify_self_consistent_sigcs_streaming;

pub use validator::MAX_UNKNOWN_CHILDREN;
pub use validator::cast_exact_leaf;
pub use validator::check_header_allow_padding;
pub use validator::check_header_no_padding;
pub use validator::extract_ascii_name;
pub use validator::for_each_child_exact;
pub use validator::parse_and_validate_imgd;
pub use validator::parse_and_validate_imgd_with_options;
pub use validator::parse_and_validate_krr_root;
pub use validator::parse_and_validate_sigc;
pub use validator::parse_single_root;
pub use validator::parse_single_root_words;
pub use validator::validate_imgd_structure;
pub use validator::validate_imgd_structure_with_options;
pub use validator::validate_krot_structure;
pub use validator::validate_meas_item;
pub use validator::validate_pkey_item;
pub use validator::validate_sigc_structure;
pub use validator::validate_sign_item;
pub use validator::validate_vers_item;
pub use validator::validate_vers_item_with_options;

/// Fixed 16-byte identifier for a primary `ImageDescriptor` (`"ImageDescriptor\0"`).
pub const IMG_DESCRIPTOR_MAGIC: &[u8; 16] = b"ImageDescriptor\0";

/// Fixed 16-byte identifier for a subordinate `ImageDescriptor` (`"SubImgDescriptor"`).
pub const SUB_IMG_DESCRIPTOR_MAGIC: &[u8; 16] = b"SubImgDescriptor";

/// Earl Grey target firmware `IMGD` buffer budget (`2 KiB`, or `512` 32-bit words).
///
/// Earl Grey firmware buffers the full `IMGD` inside a `6 KiB` scratch region (`512` words for
/// `IMGD` plus `1,024` words for `SIGC`/`KROT`) against SPI flash TOCTOU. `ValidationOptions::new`
/// leaves `max_imgd_bytes` unconstrained (`None`), whereas `ValidationOptions::earlgrey` enforces
/// this `2 KiB` ceiling.
pub const MAX_FIRMWARE_IMGD_SIZE_BYTES: usize = 2048;

/// Default flash region alignment (`4 KiB` SPI erase sector granularity).
pub const REGION_ALIGNMENT: u32 = 4096;

/// Default primary descriptor and `write_protect` alignment (`64 KiB` SPI NOR lockdown sector).
pub const DEFAULT_LOCKDOWN_ALIGNMENT: u32 = 0x1_0000;

/// Configurable structural and layout validation constraints for `IMGD` and `IMGC`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidationOptions {
    /// Expected flash byte offset of `IMGC` or `IMGD` (if known by the caller).
    pub expected_descriptor_offset: Option<u32>,
    /// Optional total flash capacity in bytes to bound-check `REGN.offset + REGN.size`.
    pub flash_size: Option<u32>,
    /// Optional maximum `IMGD` container size in bytes (`None` allows any valid TLV size).
    pub max_imgd_bytes: Option<usize>,
    /// Required byte alignment for primary `"ImageDescriptor\0"` `descriptor_offset`
    /// (`"SubImgDescriptor"` always requires 4-byte TLV word alignment).
    pub descriptor_alignment: u32,
    /// Required byte alignment for every `REGN.offset` and `REGN.size`.
    pub region_alignment: u32,
    /// Required byte alignment for `REGN.offset` and `REGN.size` when `write_protect = true`.
    pub write_protect_alignment: u32,
    /// Enforce 1..=8 graphic ASCII (`0x21..=0x7e`) + NUL padding on `image_vendor`,
    /// `image_family`, and `REGN.name`.
    pub require_ascii_names: bool,
    /// Allow subordinate `"SubImgDescriptor"` identifiers in addition to primary
    /// `"ImageDescriptor\0"`. Defaults to `false` in [`Self::new`] and [`Self::earlgrey`] so
    /// top-level boot validation rejects subordinate descriptors.
    pub allow_sub_image_descriptor: bool,
    /// Optional caller-required signing `KeyDomain`. `None` allows all roles compatible with
    /// `VERS.image_domain` (`ROTR | PAYLOAD_PROD | BIOS_PROD` on `PROD`,
    /// `PAYLOAD_DEV | BIOS_DEV` on `DEV`, `PAYLOAD_TEST` on `TEST`); callers verifying one
    /// image class (for example payload vs BIOS) must set this field to prevent cross-domain
    /// key substitution.
    pub expected_key_domain: Option<KeyDomain>,
}

impl ValidationOptions {
    /// Returns the standard policy (`64 KiB` primary descriptor & `write_protect` alignment,
    /// `4 KiB` region alignment, `ASCII(Z)` names, unconstrained `IMGD` size, primary-only
    /// descriptor identifiers, and no restricted `expected_key_domain`).
    pub const fn new() -> Self {
        Self {
            expected_descriptor_offset: None,
            flash_size: None,
            max_imgd_bytes: None,
            descriptor_alignment: DEFAULT_LOCKDOWN_ALIGNMENT,
            region_alignment: REGION_ALIGNMENT,
            write_protect_alignment: DEFAULT_LOCKDOWN_ALIGNMENT,
            require_ascii_names: true,
            allow_sub_image_descriptor: false,
            expected_key_domain: None,
        }
    }

    /// Returns the minimal wire-framing policy (`4`-byte alignment, unconstrained `IMGD` size,
    /// arbitrary 8-byte vendor/family/region identifiers, and subordinate descriptors allowed).
    pub const fn permissive() -> Self {
        Self {
            expected_descriptor_offset: None,
            flash_size: None,
            max_imgd_bytes: None,
            descriptor_alignment: 4,
            region_alignment: 4,
            write_protect_alignment: 4,
            require_ascii_names: false,
            allow_sub_image_descriptor: true,
            expected_key_domain: None,
        }
    }

    /// Returns the Earl Grey target firmware policy (`64 KiB` lockdown alignment, `4 KiB`
    /// region alignment, `ASCII(Z)` names, `max_imgd_bytes = Some(2048)`, and primary-only
    /// descriptor identifiers).
    pub const fn earlgrey() -> Self {
        let mut opts = Self::new();
        opts.max_imgd_bytes = Some(MAX_FIRMWARE_IMGD_SIZE_BYTES);
        opts
    }

    /// Sets `expected_descriptor_offset` and `flash_size` on `self`.
    pub const fn with_offsets(
        mut self,
        expected_descriptor_offset: Option<u32>,
        flash_size: Option<u32>,
    ) -> Self {
        self.expected_descriptor_offset = expected_descriptor_offset;
        self.flash_size = flash_size;
        self
    }

    /// Restricts signature authorization to a single `KeyDomain` (in addition to `VERS.image_domain`
    /// isolation).
    pub const fn with_expected_key_domain(mut self, key_domain: Option<KeyDomain>) -> Self {
        self.expected_key_domain = key_domain;
        self
    }

    /// Returns the standard policy bound to a known descriptor flash offset and total flash size.
    pub const fn for_flash(offset: u32, flash_size: u32) -> Self {
        Self::new().with_offsets(Some(offset), Some(flash_size))
    }

    /// Returns the Earl Grey target firmware policy bound to a known descriptor flash offset
    /// and total flash size.
    pub const fn earlgrey_for_flash(offset: u32, flash_size: u32) -> Self {
        Self::earlgrey().with_offsets(Some(offset), Some(flash_size))
    }

    /// Returns `true` when `align` is a power-of-two byte boundary of at least `4` bytes.
    pub const fn is_valid_alignment(align: u32) -> bool {
        align >= 4 && align.is_power_of_two()
    }

    /// Returns `true` when all three configured alignments are powers of two `>= 4` bytes.
    pub const fn has_valid_alignments(&self) -> bool {
        Self::is_valid_alignment(self.descriptor_alignment)
            && Self::is_valid_alignment(self.region_alignment)
            && Self::is_valid_alignment(self.write_protect_alignment)
    }
}

impl Default for ValidationOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// Supported hash algorithms for `Measurement` (`MEAS`) digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    Sha2_256,
    Sha2_384,
    Sha2_512,
    Sha3_256,
    Sha3_384,
    Sha3_512,
}

/// Structured validation and verification errors for `ImageDescriptor` 2.0.
///
/// Kept to `<= 8` bytes on all targets (including 32-bit RISC-V) so `Result<_, ValidationError>`
/// returns in registers without stack spills.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationError {
    MalformedTlvStream,
    NonZeroReservedOrFlags,
    NonZeroPaddingBytes,
    OutOfOrderOrInterleavedSubTlv,
    MissingImageDescriptor,
    DuplicateImageDescriptor,
    MissingSignatureContainer,
    InvalidIdentifier,
    DescriptorOffsetMismatch { actual: u32 },
    MissingVersion,
    DuplicateVersion,
    InvalidAsciiString,
    InvalidImageDomain,
    MissingRegions,
    UnalignedRegion { index: u16 },
    RegionOutOfBounds { index: u16 },
    RegionOverlap { index_a: u16, index_b: u16 },
    DescriptorRegionMissingOrInvalid,
    DeferredWithoutMeasure { index: u16 },
    PersistentRegionCannotBeMeasured { index: u16 },
    UnmeasuredRegionHasNonZeroGroup { index: u16 },
    InconsistentDeferredFlagInGroup { group: u32 },
    MeasurementGroupMismatch { group: u32 },
    DuplicateMeasurementGroup { group: u32 },
    MissingMeasurementDigest { group: u32 },
    InvalidEmbeddedPublicKey,
    InvalidTargetWatchdog,
    MalformedSignatureContainer,
    UnsupportedCryptoAlgorithm,
    UntrustedOrRevokedKey { key_domain: KeyDomain },
    KeyDomainMismatch,
    VendorOrFamilyMismatch,
    InvalidSignature,
    InvalidEcdsaSignature,
    InvalidMldsaSignature,
    CryptoBackendError(u32),
    NoValidSignatureFound,
    RegionHashMismatch { group: u32 },
    DescriptorTooLarge,
    WorkBufferTooSmall,
    InvalidValidationOptions,
    TooManySignatures,
    FlashReadError,
}

const _: () = {
    assert!(core::mem::size_of::<ValidationError>() <= 8);
};

#[cfg(not(target_os = "none"))]
impl core::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::MalformedTlvStream => f.write_str("malformed TLV stream"),
            Self::NonZeroReservedOrFlags => f.write_str("non-zero reserved or flag bits"),
            Self::NonZeroPaddingBytes => f.write_str("non-zero TLV padding bytes"),
            Self::OutOfOrderOrInterleavedSubTlv => {
                f.write_str("out-of-order or interleaved sub-TLV")
            }
            Self::MissingImageDescriptor => f.write_str("missing ImageDescriptor"),
            Self::DuplicateImageDescriptor => f.write_str("duplicate ImageDescriptor"),
            Self::MissingSignatureContainer => f.write_str("missing SignatureContainer"),
            Self::InvalidIdentifier => f.write_str("invalid descriptor identifier"),
            Self::DescriptorOffsetMismatch { actual } => {
                write!(f, "descriptor offset mismatch (actual=0x{actual:x})")
            }
            Self::MissingVersion => f.write_str("missing PayloadVersion"),
            Self::DuplicateVersion => f.write_str("duplicate PayloadVersion"),
            Self::InvalidAsciiString => f.write_str("invalid ASCII string"),
            Self::InvalidImageDomain => f.write_str("invalid image domain"),
            Self::MissingRegions => f.write_str("missing regions"),
            Self::UnalignedRegion { index } => write!(f, "unaligned region at index {index}"),
            Self::RegionOutOfBounds { index } => {
                write!(f, "region out of bounds at index {index}")
            }
            Self::RegionOverlap { index_a, index_b } => {
                write!(f, "overlapping regions at indices {index_a} and {index_b}")
            }
            Self::DescriptorRegionMissingOrInvalid => {
                f.write_str("descriptor region missing or invalid")
            }
            Self::DeferredWithoutMeasure { index } => {
                write!(f, "measure_deferred set without measure at index {index}")
            }
            Self::PersistentRegionCannotBeMeasured { index } => {
                write!(f, "persistent region cannot be measured at index {index}")
            }
            Self::UnmeasuredRegionHasNonZeroGroup { index } => write!(
                f,
                "unmeasured region has non-zero measurement group at index {index}"
            ),
            Self::InconsistentDeferredFlagInGroup { group } => write!(
                f,
                "inconsistent measure_deferred flag in measurement group {group}"
            ),
            Self::MeasurementGroupMismatch { group } => {
                write!(f, "measurement group {group} mismatch")
            }
            Self::DuplicateMeasurementGroup { group } => {
                write!(f, "duplicate measurement group {group}")
            }
            Self::MissingMeasurementDigest { group } => {
                write!(f, "missing measurement digest for group {group}")
            }
            Self::InvalidEmbeddedPublicKey => f.write_str("invalid embedded public key"),
            Self::InvalidTargetWatchdog => f.write_str("invalid target watchdog configuration"),
            Self::MalformedSignatureContainer => f.write_str("malformed SignatureContainer"),
            Self::UnsupportedCryptoAlgorithm => f.write_str("unsupported cryptographic algorithm"),
            Self::UntrustedOrRevokedKey { key_domain } => {
                write!(f, "untrusted or revoked key (domain=0x{:x})", key_domain.0)
            }
            Self::KeyDomainMismatch => f.write_str("key domain mismatch"),
            Self::VendorOrFamilyMismatch => f.write_str("vendor or family mismatch"),
            Self::InvalidSignature => f.write_str("invalid signature"),
            Self::InvalidEcdsaSignature => f.write_str("invalid ECDSA signature"),
            Self::InvalidMldsaSignature => f.write_str("invalid ML-DSA signature"),
            Self::CryptoBackendError(code) => write!(f, "crypto backend error ({code})"),
            Self::NoValidSignatureFound => f.write_str("no valid signature found"),
            Self::RegionHashMismatch { group } => {
                write!(f, "region hash mismatch for group {group}")
            }
            Self::DescriptorTooLarge => f.write_str("descriptor too large"),
            Self::WorkBufferTooSmall => f.write_str("work buffer too small"),
            Self::InvalidValidationOptions => f.write_str("invalid validation options"),
            Self::TooManySignatures => f.write_str("too many signatures"),
            Self::FlashReadError => f.write_str("flash read error"),
        }
    }
}

#[cfg(not(target_os = "none"))]
impl core::error::Error for ValidationError {}

/// Structure-validating trait: checks TLV wire framing, canonical section grouping,
/// region bounds, configurable sector alignment, pairwise non-overlap, descriptor containment,
/// and 1-to-1 `MEAS` group mappings.
///
/// Uses monomorphized static dispatch (not dyn-compatible).
///
/// # Implementors
/// - Host tooling (`tlvtool`): `HostStructureValidator`
/// - Earl Grey target firmware: `EarlgreyStructureValidator`
pub trait StructureValidator: Sized {
    /// Returns configurable alignment, IMGD size, bounds, and ASCII(Z) options.
    fn validation_options(&self) -> ValidationOptions {
        ValidationOptions::default()
    }
    /// Validates a parsed IMGD against self.validation_options() and optional IMGC size.
    #[inline]
    fn validate_descriptor(
        &self,
        imgd: &TlvItem<'_, ImageDescriptor>,
        imgc_total_len: Option<u32>,
    ) -> Result<(), ValidationError> {
        validate_imgd_structure_with_options(imgd, &self.validation_options(), imgc_total_len)
    }
    /// Parses raw IMGD bytes (enforcing single-root framing) and validates the IMGD.
    #[inline]
    fn parse_and_validate_descriptor<'a>(
        &self,
        bytes: &'a [u8],
        imgc_total_len: Option<u32>,
    ) -> Result<TlvItem<'a, ImageDescriptor>, ValidationError> {
        parse_and_validate_imgd_with_options(bytes, &self.validation_options(), imgc_total_len)
    }
    /// Streams and structurally validates an `IMGC` container at `offset` in `source`,
    /// reading the inner `IMGD` into `imgd_buf` and recording validated `SIGC` spans into
    /// `out_spans`.
    #[inline]
    fn stream_and_validate_container<'a, S: DescriptorSource + ?Sized>(
        &self,
        source: &S,
        offset: usize,
        imgd_buf: &'a mut [u32],
        work_buf: &mut [u32],
        out_spans: &mut [SigcSpan],
    ) -> Result<(TlvItem<'a, ImageDescriptor>, usize), ValidationError> {
        stream_and_validate_imgc(source, offset, self, imgd_buf, work_buf, out_spans)
    }
}

/// Cryptographic signature verification and hashing provider for `ImageDescriptor` 2.0 (`SIGC`
/// and `KROT`).
///
/// Every method receives raw message bytes (`message`, for example `imgd.container.as_bytes()`)
/// and defaults to failing closed with [`ValidationError::UnsupportedCryptoAlgorithm`]. This lets
/// future CNSA 2.0 algorithms be added to the trait without breaking existing targets or pulling
/// unused cryptographic code into constrained firmware builds.
///
/// # Implementors
/// - Host tooling (`tlvtool`): verifies ECDSA P-384 (`SHA-384` + `ECDSA_verify_p1363`), Pure
///   ML-DSA-44 (`MLDSA44_verify`), and `SHA-384` digests via BoringSSL.
/// - Target firmware: delegates supported algorithms to hardware accelerators or embedded crypto
///   services and leaves unsupported algorithms at the fail-closed default.
///
/// `#![no_std]` firmware callers must pass concrete types for static dispatch rather than `&dyn`.
pub trait ImgDescCrypto {
    /// Verifies a little-endian ECDSA P-384 signature (`sig_r`, `sig_s`) over `message`
    /// using little-endian public key coordinates (`pub_key_x`, `pub_key_y`).
    ///
    /// Implementors hash `message` with `SHA-384` before ECDSA verification.
    fn ecdsa_p384_verify(
        &self,
        _pub_key_x: &[u8; 48],
        _pub_key_y: &[u8; 48],
        _message: &[u8],
        _sig_r: &[u8; 48],
        _sig_s: &[u8; 48],
    ) -> Result<bool, ValidationError> {
        Err(ValidationError::UnsupportedCryptoAlgorithm)
    }

    /// Verifies a FIPS 204 Pure ML-DSA-44 signature (`signature`) over `message`
    /// using the 1,312-byte public key (`pub_key`).
    ///
    /// Implementors derive External-`mu` (or run Pure ML-DSA-44 verification directly)
    /// over `message`.
    fn mldsa44_verify(
        &self,
        _pub_key: &[u8; 1312],
        _signature: &[u8; 2420],
        _message: &[u8],
    ) -> Result<bool, ValidationError> {
        Err(ValidationError::UnsupportedCryptoAlgorithm)
    }

    /// Computes a 48-byte `SHA-384` digest over `message`.
    fn sha384(&self, _message: &[u8]) -> Result<[u8; 48], ValidationError> {
        Err(ValidationError::UnsupportedCryptoAlgorithm)
    }
}

/// Constant-time comparison for 48-byte digests (`SHA-384`) to prevent timing attacks.
#[inline(never)]
pub fn constant_time_eq_48(a: &[u8; 48], b: &[u8; 48]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

/// Returns the canonical wire key-material bytes for `km`, matching
/// [`openprot_fingerprints::FingerprintableKey`] byte-for-byte.
pub fn pkey_material_bytes<'a>(km: &PublicKeyKeyMaterial<'a>) -> &'a [u8] {
    match km {
        PublicKeyKeyMaterial::P256(item) => item.data.as_bytes(),
        PublicKeyKeyMaterial::Slhdsa(item) => item.data.as_bytes(),
        PublicKeyKeyMaterial::Mldsa(item) => item.data.as_bytes(),
        PublicKeyKeyMaterial::HybridP256Slhdsa(item) => item.data.as_bytes(),
        PublicKeyKeyMaterial::HybridP256Mldsa(item) => item.data.as_bytes(),
        PublicKeyKeyMaterial::Rsa2048(item) => item.data.as_bytes(),
        PublicKeyKeyMaterial::Rsa3072(item) => item.data.as_bytes(),
        PublicKeyKeyMaterial::Rsa4096(item) => item.data.as_bytes(),
        PublicKeyKeyMaterial::P384(item) => item.data.as_bytes(),
        PublicKeyKeyMaterial::HybridP384Slhdsa(item) => item.data.as_bytes(),
        PublicKeyKeyMaterial::HybridP384Mldsa(item) => item.data.as_bytes(),
    }
}

/// Computes the 32-byte `SHA-256(IMGD)` digest over the complete `IMGD` TLV container
/// (including its 8-byte `TlvHeader`).
pub fn compute_imgd_digest(imgd: &TlvItem<'_, ImageDescriptor>) -> [u8; 32] {
    sha256(imgd.container.as_bytes())
}

/// Verifies a single `SignatureContainer` (`SIGC`) against the signed TLV container bytes
/// (`signed_bytes`, e.g. `imgd.container.as_bytes()`).
///
/// - For `M4P3` (`HybridP384MlDsa44`), verifies ECDSA P-384 first and only invokes
///   [`ImgDescCrypto::mldsa44_verify`] if ECDSA succeeds (2-of-2 hybrid policy).
/// - For `ML44`, delegates `signed_bytes` to [`ImgDescCrypto::mldsa44_verify`].
/// - All other algorithm pairs fail closed with [`ValidationError::UnsupportedCryptoAlgorithm`].
pub fn verify_sigc_with_crypto<C: ImgDescCrypto>(
    crypto: &C,
    signed_bytes: &[u8],
    sigc: &TlvItem<'_, SignatureContainer>,
) -> Result<(), ValidationError> {
    validate_sigc_structure(sigc)?;
    let pkey = sigc
        .public_key()
        .ok_or(ValidationError::MalformedSignatureContainer)?;
    let sign = sigc
        .signature()
        .ok_or(ValidationError::MalformedSignatureContainer)?;

    match (pkey.key_material(), sign.signature()) {
        (
            Some(PublicKeyKeyMaterial::HybridP384Mldsa(pk)),
            Some(SignatureSignature::HybridP384Mldsa(sig)),
        ) => {
            let x: &[u8; 48] = zerocopy::transmute_ref!(&pk.data.x);
            let y: &[u8; 48] = zerocopy::transmute_ref!(&pk.data.y);
            let r: &[u8; 48] = zerocopy::transmute_ref!(&sig.data.r);
            let s: &[u8; 48] = zerocopy::transmute_ref!(&sig.data.s);
            let ecdsa_ok = crypto.ecdsa_p384_verify(x, y, signed_bytes, r, s)?;
            if !ecdsa_ok {
                return Err(ValidationError::InvalidEcdsaSignature);
            }
            let mldsa_ok = crypto.mldsa44_verify(&pk.data.mldsa, &sig.data.mldsa, signed_bytes)?;
            if !mldsa_ok {
                return Err(ValidationError::InvalidMldsaSignature);
            }
            Ok(())
        }
        (Some(PublicKeyKeyMaterial::Mldsa(pk)), Some(SignatureSignature::Mldsa(sig))) => {
            let ok = crypto.mldsa44_verify(&pk.data.mldsa, &sig.data.mldsa, signed_bytes)?;
            if !ok {
                return Err(ValidationError::InvalidMldsaSignature);
            }
            Ok(())
        }
        _ => Err(ValidationError::UnsupportedCryptoAlgorithm),
    }
}

/// Checks whether a `KeyDomain` in `SIGC.PKEY` or `KROT.KFIP` is compatible with
/// the payload's `ImageDomain` in `IMGD.VERS`.
///
/// Allows all domain-compatible roles (`ROTR | PAYLOAD_PROD | BIOS_PROD` on `PROD`,
/// `PAYLOAD_DEV | BIOS_DEV` on `DEV`, `PAYLOAD_TEST` on `TEST`) while restricting
/// `KeyDomain::ROTR` to `ImageDomain::PROD` to preserve PROD/DEV authority isolation.
/// Callers verifying a single image class (such as payload vs BIOS) must set
/// [`ValidationOptions::expected_key_domain`] (enforced via [`key_domain_allowed`]) to prevent
/// cross-domain key substitution.
pub fn key_domain_matches_image_domain(key_domain: KeyDomain, image_domain: ImageDomain) -> bool {
    match image_domain {
        ImageDomain::PROD => matches!(
            key_domain,
            KeyDomain::ROTR | KeyDomain::PAYLOAD_PROD | KeyDomain::BIOS_PROD
        ),
        ImageDomain::DEV => matches!(key_domain, KeyDomain::PAYLOAD_DEV | KeyDomain::BIOS_DEV),
        ImageDomain::TEST => matches!(key_domain, KeyDomain::PAYLOAD_TEST),
        _ => false,
    }
}

/// Checks whether `key_domain` is compatible with `image_domain` and matches an optional
/// caller-selected `expected` [`KeyDomain`].
///
/// Passing `expected = None` allows all domain-compatible roles. Setting `expected = Some(role)`
/// restricts acceptance to that role without ever weakening `PROD`/`DEV`/`TEST` isolation.
pub fn key_domain_allowed(
    key_domain: KeyDomain,
    image_domain: ImageDomain,
    expected: Option<KeyDomain>,
) -> bool {
    key_domain_matches_image_domain(key_domain, image_domain)
        && expected.is_none_or(|req| key_domain == req)
}

/// Verifies that `sigc`'s embedded `PKEY.key_domain` satisfies [`key_domain_allowed`] against
/// `imgd`'s `VERS.image_domain` and `expected_key_domain`, then cryptographically verifies `sigc`
/// over `imgd.container.as_bytes()`.
#[inline]
pub fn verify_imgd_sigc_with_domain<C: ImgDescCrypto>(
    crypto: &C,
    imgd: &TlvItem<'_, ImageDescriptor>,
    sigc: &TlvItem<'_, SignatureContainer>,
    expected_key_domain: Option<KeyDomain>,
) -> Result<(), ValidationError> {
    let vers = imgd.version().ok_or(ValidationError::MissingVersion)?;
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
    verify_sigc_with_crypto(crypto, imgd.container.as_bytes(), sigc)
}

/// Verifies that `sigc`'s embedded `PKEY.key_domain` matches `imgd`'s `VERS.image_domain`
/// and cryptographically verifies `sigc` over `imgd.container.as_bytes()`.
#[inline]
pub fn verify_imgd_sigc_with_crypto<C: ImgDescCrypto>(
    crypto: &C,
    imgd: &TlvItem<'_, ImageDescriptor>,
    sigc: &TlvItem<'_, SignatureContainer>,
) -> Result<(), ValidationError> {
    verify_imgd_sigc_with_domain(crypto, imgd, sigc, None)
}

/// Descriptor-verifying trait: abstracts `SIGC` cryptographic verification and `KROT`
/// key-rotation authorization over the `ImageDescriptor` (`IMGD`) TLV container.
///
/// Uses monomorphized static dispatch (not dyn-compatible).
///
/// # Implementors
/// - Host tooling (`tlvtool`): `HostDescriptorVerifier` (self-consistent or `--krr` mode)
/// - Earl Grey target firmware: `EarlgreyDescriptorVerifier` and `EarlgreyActiveKrotVerifier`
///   (streamed `SIGC` check and sealed `KROT` policy)
pub trait DescriptorVerifier {
    /// Verifies a single `SIGC` signature container against the raw `IMGD` container bytes.
    ///
    /// Implementors must enforce [`key_domain_matches_image_domain`] (returning
    /// [`ValidationError::KeyDomainMismatch`] on domain violations) in addition to cryptographic
    /// signature verification (for example by delegating to [`verify_imgd_sigc_with_crypto`]).
    fn verify_signature_container(
        &self,
        imgd: &TlvItem<'_, ImageDescriptor>,
        sigc: &TlvItem<'_, SignatureContainer>,
    ) -> Result<(), ValidationError>;

    /// Evaluates authorization policy (`1-of-N` `SIGC` / `KROT` `KFIP` / `IDDG` or
    /// self-consistent verification) over streamed `sigc_spans` read from `source`, enforcing
    /// [`key_domain_allowed`] with `expected_key_domain`.
    fn verify_streamed_signatures<S: DescriptorSource + ?Sized>(
        &self,
        source: &S,
        imgd: &TlvItem<'_, ImageDescriptor>,
        sigc_spans: &[SigcSpan],
        expected_key_domain: Option<KeyDomain>,
        work_buf: &mut [u32],
    ) -> Result<VerifiedSigcInfo, ValidationError>;
}

/// Descriptor-signing trait: signs `IMGD` bytes and emits a detached `SIGC` TLV container.
///
/// # Implementors
/// - Host tooling (`tlvtool`): `LocalSoftwareSigner` and external Cloud KMS / HSM wrappers
/// - Earl Grey target firmware: omitted from firmware builds
pub trait DescriptorSigner {
    /// Signer-specific error type returned when signing or encoding fails.
    type Error;

    /// Signs raw `IMGD` TLV bytes (`imgd_bytes`) and writes a complete `SIGC` TLV (`PKEY` + `SIGN`)
    /// into `out_buf`, returning the number of bytes written.
    fn sign_descriptor(&self, imgd_bytes: &[u8], out_buf: &mut [u8]) -> Result<usize, Self::Error>;
}

/// Contiguous byte span in flash to be hashed as part of a `measurement_group`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteSpan {
    pub offset: u32,
    pub size: u32,
}

/// Controls which measurement groups (`measure_deferred` flag) are hashed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeasurementScope {
    /// Verify all `MEAS` groups (default for host tooling `tlvtool imgdesc verify`).
    All,
    /// Verify only immediate boot groups (`measure_deferred == false`).
    BootImmediateOnly,
    /// Verify only post-boot deferred groups (`measure_deferred == true`).
    DeferredOnly,
}

/// Region-measuring trait: abstracts flash reading and multi-span digest verification.
///
/// # Implementors
/// - Host tooling (`tlvtool`): `SliceRegionHasher` (in-memory image slice, SHA-2 and SHA-3)
/// - Earl Grey target firmware: `SpiFlashRegionHasher` (batches spans via `spi_flash_ops`
///   IPC to `task_spidev`, streaming SPI flash reads into the hardware `HMAC` `SHA-256` block)
///
/// Uses monomorphized static dispatch (not dyn-compatible).
pub trait RegionHasher {
    /// Hashes `spans` in declaration order with `alg` and checks equality with `expected_digest`.
    fn verify_measurement_group<I>(
        &self,
        group: u32,
        alg: HashAlgorithm,
        expected_digest: &[u8],
        spans: I,
    ) -> Result<(), ValidationError>
    where
        I: Iterator<Item = ByteSpan>;
}

/// Returns an iterator of [`ByteSpan`]s for every `REGN` in `imgd` with `write_protect = true`.
pub fn write_protected_spans<'a>(
    imgd: &'a TlvItem<'a, ImageDescriptor>,
) -> impl Iterator<Item = ByteSpan> + 'a {
    imgd.region().filter_map(|r| {
        if r.data.flags.write_protect() {
            Some(ByteSpan {
                offset: r.data.offset,
                size: r.data.size,
            })
        } else {
            None
        }
    })
}

/// Verifies `MEAS` groups in `imgd` according to `scope` (`All`, `BootImmediateOnly`, or
/// `DeferredOnly`), feeding each group's measured `REGN` spans in the exact order they appear
/// in `imgd.region()`, and returns the number of verified measurement groups.
///
/// Fails closed with [`ValidationError::MissingMeasurementDigest`] (`group: 0`) when `scope` is
/// [`MeasurementScope::BootImmediateOnly`] and zero boot-immediate groups exist in `imgd`.
pub fn verify_all_measurements<H: RegionHasher>(
    imgd: &TlvItem<'_, ImageDescriptor>,
    hasher: &H,
    scope: MeasurementScope,
) -> Result<usize, ValidationError> {
    let mut verified_groups = 0usize;
    for meas in imgd.measurement() {
        let group = meas.data.measurement_group;
        let is_deferred = validator::check_group_deferred_flag(imgd, group)?;

        if (scope == MeasurementScope::BootImmediateOnly && is_deferred)
            || (scope == MeasurementScope::DeferredOnly && !is_deferred)
        {
            continue;
        }

        let (alg, expected_bytes): (HashAlgorithm, &[u8]) = match meas
            .digest()
            .ok_or(ValidationError::MissingMeasurementDigest { group })?
        {
            MeasurementDigest::Sha2256(d) => (HashAlgorithm::Sha2_256, d.data.data.as_bytes()),
            MeasurementDigest::Sha2384(d) => (HashAlgorithm::Sha2_384, d.data.data.as_bytes()),
            MeasurementDigest::Sha2512(d) => (HashAlgorithm::Sha2_512, d.data.data.as_bytes()),
            MeasurementDigest::Sha3256(d) => (HashAlgorithm::Sha3_256, d.data.data.as_bytes()),
            MeasurementDigest::Sha3384(d) => (HashAlgorithm::Sha3_384, d.data.data.as_bytes()),
            MeasurementDigest::Sha3512(d) => (HashAlgorithm::Sha3_512, d.data.data.as_bytes()),
        };

        let spans = imgd.region().filter_map(move |r| {
            if r.data.flags.measure() && r.data.measurement_group == group {
                Some(ByteSpan {
                    offset: r.data.offset,
                    size: r.data.size,
                })
            } else {
                None
            }
        });

        hasher.verify_measurement_group(group, alg, expected_bytes, spans)?;
        verified_groups = verified_groups
            .checked_add(1)
            .ok_or(ValidationError::MalformedTlvStream)?;
    }
    if scope == MeasurementScope::BootImmediateOnly && verified_groups == 0 {
        return Err(ValidationError::MissingMeasurementDigest { group: 0 });
    }
    Ok(verified_groups)
}

#[cfg(test)]
pub(crate) mod test_mock_mldsa44 {
    use openprot_sha256_sw::Sha256;
    use openprot_sha256_sw::sha256;

    pub(crate) const MLDSA44_PUBLIC_KEY_BYTES: usize = 1312;
    pub(crate) const MLDSA44_SIGNATURE_BYTES: usize = 2420;

    fn expand_sha256_stream(domain: &[u8], seed: &[u8], out: &mut [u8]) {
        for (idx, chunk) in out.chunks_mut(32).enumerate() {
            let mut h = Sha256::new();
            h.update(domain);
            h.update(seed);
            h.update(&(idx as u32).to_le_bytes());
            let block = h.finalize();
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }

    pub(crate) fn mock_mldsa44_pub_from_seed(seed: &[u8; 32]) -> [u8; MLDSA44_PUBLIC_KEY_BYTES] {
        let mut pk = [0u8; MLDSA44_PUBLIC_KEY_BYTES];
        expand_sha256_stream(b"MOCK-MLDSA44-PK", seed, &mut pk);
        pk
    }

    pub(crate) fn mock_mldsa44_sign(
        pub_key: &[u8; MLDSA44_PUBLIC_KEY_BYTES],
        message: &[u8],
    ) -> [u8; MLDSA44_SIGNATURE_BYTES] {
        let msg_hash = sha256(message);
        let mut tag_h = Sha256::new();
        tag_h.update(b"MOCK-MLDSA44-SIG");
        tag_h.update(pub_key);
        tag_h.update(&msg_hash);
        let tag = tag_h.finalize();

        let mut sig = [0u8; MLDSA44_SIGNATURE_BYTES];
        expand_sha256_stream(b"MOCK-MLDSA44-BLK", &tag, &mut sig);
        sig
    }

    pub(crate) fn mock_mldsa44_verify(
        pub_key: &[u8; MLDSA44_PUBLIC_KEY_BYTES],
        signature: &[u8; MLDSA44_SIGNATURE_BYTES],
        message: &[u8],
    ) -> bool {
        let expected = mock_mldsa44_sign(pub_key, message);
        signature == &expected
    }

    pub(crate) fn mock_sha384(message: &[u8]) -> [u8; 48] {
        let mut h0 = Sha256::new();
        h0.update(b"MOCK-SHA384-0");
        h0.update(message);
        let d0 = h0.finalize();

        let mut h1 = Sha256::new();
        h1.update(b"MOCK-SHA384-1");
        h1.update(message);
        let d1 = h1.finalize();

        let mut out = [0u8; 48];
        out[..32].copy_from_slice(&d0);
        out[32..48].copy_from_slice(&d1[..16]);
        out
    }

    fn mock_p384_component(domain: &[u8], coord: &[u8; 48], msg_hash: &[u8; 48]) -> [u8; 48] {
        let mut h0 = Sha256::new();
        h0.update(domain);
        h0.update(b"0");
        h0.update(coord);
        h0.update(msg_hash);
        let d0 = h0.finalize();

        let mut h1 = Sha256::new();
        h1.update(domain);
        h1.update(b"1");
        h1.update(coord);
        h1.update(msg_hash);
        let d1 = h1.finalize();

        let mut out = [0u8; 48];
        out[..32].copy_from_slice(&d0);
        out[32..48].copy_from_slice(&d1[..16]);
        out
    }

    pub(crate) fn mock_ecdsa_p384_sign(
        x: &[u8; 48],
        y: &[u8; 48],
        message: &[u8],
    ) -> ([u8; 48], [u8; 48]) {
        let hash = mock_sha384(message);
        (
            mock_p384_component(b"MOCK-P384-R", x, &hash),
            mock_p384_component(b"MOCK-P384-S", y, &hash),
        )
    }

    pub(crate) fn mock_ecdsa_p384_verify(
        x: &[u8; 48],
        y: &[u8; 48],
        message: &[u8],
        sig_r: &[u8; 48],
        sig_s: &[u8; 48],
    ) -> bool {
        let (exp_r, exp_s) = mock_ecdsa_p384_sign(x, y, message);
        sig_r == &exp_r && sig_s == &exp_s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_mock_mldsa44::MLDSA44_PUBLIC_KEY_BYTES;
    use crate::test_mock_mldsa44::mock_ecdsa_p384_sign;
    use crate::test_mock_mldsa44::mock_ecdsa_p384_verify;
    use crate::test_mock_mldsa44::mock_mldsa44_pub_from_seed;
    use crate::test_mock_mldsa44::mock_mldsa44_sign;
    use crate::test_mock_mldsa44::mock_mldsa44_verify;
    use crate::test_mock_mldsa44::mock_sha384;
    use crypto_tlv::HybridP256MlDsa44Fingerprint;
    use crypto_tlv::HybridP256MlDsa44PublicMaterial;
    use crypto_tlv::HybridP256MlDsa44Signature;
    use crypto_tlv::HybridP384MlDsa44Fingerprint;
    use crypto_tlv::HybridP384MlDsa44PublicMaterial;
    use crypto_tlv::HybridP384MlDsa44Signature;
    use crypto_tlv::MlDsa44Fingerprint;
    use crypto_tlv::MlDsa44PublicMaterial;
    use crypto_tlv::MlDsa44Signature;
    use crypto_tlv::P256Fingerprint;
    use crypto_tlv::P256PublicMaterial;
    use crypto_tlv::P256Signature;
    use crypto_tlv::P384Fingerprint;
    use crypto_tlv::P384PublicMaterial;
    use crypto_tlv::P384Signature;
    use crypto_tlv::PublicKey;
    use crypto_tlv::Sha2_256Digest;
    use crypto_tlv::Signature;
    use crypto_tlv::SignatureContainer;
    use identity_tlv::ImageFamily;
    use identity_tlv::ImageVendor;
    use imgdesc_tlv::ImageDescriptor;
    use imgdesc_tlv::ImageDescriptorContainer;
    use imgdesc_tlv::ImageDescriptorContainerExt;
    use imgdesc_tlv::ImageDescriptorExt;
    use imgdesc_tlv::ImageDomain;
    use imgdesc_tlv::ImageVersion;
    use imgdesc_tlv::Measurement;
    use imgdesc_tlv::PayloadVersion;
    use imgdesc_tlv::Region;
    use imgdesc_tlv::RegionFlags;
    use imgdesc_tlv::TargetWatchdog;
    use imgdesc_tlv::Timestamp;
    use key_rotation_tlv::Descriptor as KeyRotationRecord;
    use key_rotation_tlv::ImgDescriptorDigest;
    use key_rotation_tlv::KeyFingerprint;
    use openprot_fingerprints::FingerprintableKey;
    use openprot_sha256_sw::Sha256;
    use openprot_sha256_sw::sha256;
    use openprot_tlv::TlvAny;
    use openprot_tlv::TlvBuilder;
    use openprot_tlv::TlvData;
    use openprot_tlv::TlvObject;
    use zerocopy::FromBytes;
    use zerocopy::IntoBytes;

    #[test]
    fn test_validation_options_and_error_display() {
        let std_opts = ValidationOptions::default();
        assert_eq!(std_opts, ValidationOptions::new());
        assert!(std_opts.has_valid_alignments());
        assert_eq!(std_opts.max_imgd_bytes, None);
        assert!(!std_opts.allow_sub_image_descriptor);
        assert_eq!(std_opts.expected_key_domain, None);

        let restricted = std_opts.with_expected_key_domain(Some(KeyDomain::PAYLOAD_PROD));
        assert_eq!(
            restricted.expected_key_domain,
            Some(KeyDomain::PAYLOAD_PROD)
        );

        let eg_opts = ValidationOptions::earlgrey_for_flash(0x1_0000, 0x40_0000);
        assert!(eg_opts.has_valid_alignments());
        assert_eq!(eg_opts.max_imgd_bytes, Some(MAX_FIRMWARE_IMGD_SIZE_BYTES));
        assert_eq!(eg_opts.expected_descriptor_offset, Some(0x1_0000));
        assert_eq!(eg_opts.flash_size, Some(0x40_0000));

        let perm = ValidationOptions::permissive();
        assert!(perm.has_valid_alignments());
        assert!(perm.allow_sub_image_descriptor);
        assert!(!perm.require_ascii_names);

        assert!(!ValidationOptions::is_valid_alignment(0));
        assert!(!ValidationOptions::is_valid_alignment(2));
        assert!(!ValidationOptions::is_valid_alignment(6));
        assert!(ValidationOptions::is_valid_alignment(4));
        assert!(ValidationOptions::is_valid_alignment(REGION_ALIGNMENT));

        struct BufWriter {
            buf: [u8; 128],
            len: usize,
        }
        impl core::fmt::Write for BufWriter {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let bytes = s.as_bytes();
                let end = self.len.checked_add(bytes.len()).ok_or(core::fmt::Error)?;
                let dst = self.buf.get_mut(self.len..end).ok_or(core::fmt::Error)?;
                dst.copy_from_slice(bytes);
                self.len = end;
                Ok(())
            }
        }
        fn check_error_trait(e: &dyn core::error::Error, expected: &str) {
            use core::fmt::Write;
            let mut w = BufWriter {
                buf: [0u8; 128],
                len: 0,
            };
            write!(&mut w, "{e}").unwrap();
            assert_eq!(&w.buf[..w.len], expected.as_bytes());
        }
        check_error_trait(
            &ValidationError::WorkBufferTooSmall,
            "work buffer too small",
        );
        check_error_trait(
            &ValidationError::DescriptorOffsetMismatch { actual: 0x1000 },
            "descriptor offset mismatch (actual=0x1000)",
        );
        check_error_trait(
            &ValidationError::CryptoBackendError(2),
            "crypto backend error (2)",
        );
        check_error_trait(
            &ValidationError::InvalidTargetWatchdog,
            "invalid target watchdog configuration",
        );
    }

    #[test]
    fn test_tlv_framing_and_truncation_attacks() {
        // 1. Truncated header (< 2 words):
        assert_eq!(
            parse_single_root([u32::from_le_bytes(*b"IMGC")].as_bytes()).err(),
            Some(ValidationError::MalformedTlvStream)
        );
        // 2. Zero-length TLV (word_len == 0):
        assert_eq!(
            parse_single_root([u32::from_le_bytes(*b"IMGC"), 0].as_bytes()).err(),
            Some(ValidationError::MalformedTlvStream)
        );
        // 3. Buffer overflow jump (word_len exceeds buffer):
        assert_eq!(
            parse_single_root([u32::from_le_bytes(*b"IMGC"), 10, 0].as_bytes()).err(),
            Some(ValidationError::MalformedTlvStream)
        );
        // 3b. Unparsed trailing words after root container:
        assert_eq!(
            parse_single_root([u32::from_le_bytes(*b"IMGC"), 1, 0, 0xDEAD_BEEF].as_bytes()).err(),
            Some(ValidationError::MalformedTlvStream)
        );
        // 3c. Word-aligned entry point parses valid single root:
        let valid_root = [u32::from_le_bytes(*b"UNKN"), 1, 0x1234_5678];
        let parsed = parse_single_root_words(&valid_root).unwrap();
        assert_eq!(parsed.container.header.tag, u32::from_le_bytes(*b"UNKN"));
        assert_eq!(for_each_child_exact(&valid_root, |_| Ok(())), Ok(1));
        assert_eq!(
            for_each_child_exact(&[u32::from_le_bytes(*b"UNKN"), 2, 0], |_| Ok(())),
            Err(ValidationError::MalformedTlvStream)
        );
        // 4. Non-zero reserved byte or invalid flags:
        assert_eq!(
            parse_single_root([u32::from_le_bytes(*b"UNKN"), 0x0001_0001, 0].as_bytes()).err(),
            Some(ValidationError::NonZeroReservedOrFlags)
        );
        assert_eq!(
            parse_single_root([u32::from_le_bytes(*b"UNKN"), 0x0400_0001, 0].as_bytes()).err(),
            Some(ValidationError::NonZeroReservedOrFlags)
        );
        // 5. Known fixed leaf (REGN) with wrong word_len (9 instead of 7):
        let bad_regn_words = [Region::TAG, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let bad_regn_any = TlvData::overlay(&bad_regn_words)
            .iter::<TlvAny>()
            .next()
            .unwrap();
        assert_eq!(
            cast_exact_leaf::<Region>(&bad_regn_any).err(),
            Some(ValidationError::MalformedTlvStream)
        );
        // 6. Non-zero padding byte in IVER inside VERS:
        let mut vers_words = [0u32; 13];
        vers_words[0] = PayloadVersion::TAG;
        vers_words[1] = 11; // 8 fixed + 3 IVER words
        vers_words[3..5]
            .as_mut_bytes()
            .copy_from_slice(b"GOOGLE\0\0");
        vers_words[5..7]
            .as_mut_bytes()
            .copy_from_slice(b"FAM1\0\0\0\0");
        vers_words[7] = ImageDomain::PROD.0;
        vers_words[10] = u32::from_le_bytes(*b"IVER");
        vers_words[11] = 0x0100_0001; // 1 word, padding_bytes = 1
        vers_words[12] = u32::from_le_bytes(*b"1.0X"); // trailing byte 'X' != 0
        let vers_item = TlvData::overlay(&vers_words)
            .iter::<PayloadVersion>()
            .next()
            .unwrap();
        assert_eq!(
            validate_vers_item(&vers_item),
            Err(ValidationError::NonZeroPaddingBytes)
        );
        // Valid zero-padded IVER passes:
        vers_words[12] = u32::from_le_bytes(*b"1.0\0");
        let vers_ok = TlvData::overlay(&vers_words)
            .iter::<PayloadVersion>()
            .next()
            .unwrap();
        validate_vers_item(&vers_ok).unwrap();
        // Invalid domain rejected:
        vers_words[7] = ImageDomain::UNSPECIFIED.0;
        let vers_bad_dom = TlvData::overlay(&vers_words)
            .iter::<PayloadVersion>()
            .next()
            .unwrap();
        assert_eq!(
            validate_vers_item(&vers_bad_dom),
            Err(ValidationError::InvalidImageDomain)
        );
        // 7. Multiple children inside oneof container (MEAS with 2 digests):
        let mut meas_words = [0u32; 21];
        meas_words[0] = Measurement::TAG;
        meas_words[1] = 19; // 1 fixed + 9 + 9
        meas_words[2] = 1; // group 1
        meas_words[3] = Sha2_256Digest::TAG;
        meas_words[4] = 8;
        meas_words[13] = Sha2_256Digest::TAG;
        meas_words[14] = 8;
        let meas_item = TlvData::overlay(&meas_words)
            .iter::<Measurement>()
            .next()
            .unwrap();
        assert_eq!(
            validate_meas_item(&meas_item),
            Err(ValidationError::MalformedTlvStream)
        );
        // Missing digest rejected with MissingMeasurementDigest:
        let empty_meas_words = [Measurement::TAG, 1, 7];
        let empty_meas = TlvData::overlay(&empty_meas_words)
            .iter::<Measurement>()
            .next()
            .unwrap();
        assert_eq!(
            validate_meas_item(&empty_meas),
            Err(ValidationError::MissingMeasurementDigest { group: 7 })
        );
    }

    #[test]
    fn test_ascii_string_and_null_terminator_bounds() {
        // Completely filled 8-byte string without zero-padding is valid and bounded to 8 bytes:
        assert_eq!(extract_ascii_name(b"BOOTLOAD").unwrap(), "BOOTLOAD");
        // Properly zero-padded string:
        assert_eq!(extract_ascii_name(b"BIOS\0\0\0\0").unwrap(), "BIOS");
        // Non-zero bytes after NUL terminator is rejected:
        assert_eq!(
            extract_ascii_name(b"BIOS\0ABC"),
            Err(ValidationError::InvalidAsciiString)
        );
        // Non-ASCII byte is rejected:
        assert_eq!(
            extract_ascii_name(&[b'A', 0xFF, 0, 0, 0, 0, 0, 0]),
            Err(ValidationError::InvalidAsciiString)
        );
        // Empty string is rejected:
        assert_eq!(
            extract_ascii_name(&[0u8; 8]),
            Err(ValidationError::InvalidAsciiString)
        );
    }

    #[test]
    fn test_tag_overloading_word_sizes_and_sigc_downgrade_and_order() {
        // 1. Overloaded tags P256, ML44, M4P2 with wrong fixed word_len under PKEY:
        for (tag, bad_words) in [
            (P256PublicMaterial::TAG, 15u16),
            (P256PublicMaterial::TAG, 17u16),
            (MlDsa44PublicMaterial::TAG, 16u16),
            (MlDsa44PublicMaterial::TAG, 605u16), // SIGN size instead of PKEY (328 words)
            (HybridP256MlDsa44PublicMaterial::TAG, 16u16),
            (HybridP256MlDsa44PublicMaterial::TAG, 621u16), // SIGN size instead of PKEY (344 words)
        ] {
            let mut buf = [0u32; 640];
            buf[0] = PublicKey::TAG;
            buf[1] = 1 + u32::from(bad_words) + 2;
            buf[2] = KeyDomain::PAYLOAD_PROD.0;
            buf[3] = tag;
            buf[4] = u32::from(bad_words);
            let total_words = 2 + (buf[1] as usize);
            let item = TlvData::overlay(&buf[..total_words])
                .iter::<PublicKey>()
                .next()
                .unwrap();
            assert_eq!(
                validate_pkey_item(&item),
                Err(ValidationError::MalformedTlvStream)
            );
        }

        // 2. Overloaded tags P256, ML44, M4P2 with wrong fixed word_len under SIGN:
        for (tag, bad_words) in [
            (P256Signature::TAG, 15u16),
            (P256Signature::TAG, 17u16),
            (MlDsa44Signature::TAG, 328u16), // PKEY size instead of SIGN (605 words)
            (HybridP256MlDsa44Signature::TAG, 344u16), // PKEY size instead of SIGN (621 words)
        ] {
            let mut buf = [0u32; 400];
            buf[0] = Signature::TAG;
            buf[1] = u32::from(bad_words) + 2;
            buf[2] = tag;
            buf[3] = u32::from(bad_words);
            let total_words = 2 + (buf[1] as usize);
            let item = TlvData::overlay(&buf[..total_words])
                .iter::<Signature>()
                .next()
                .unwrap();
            assert_eq!(
                validate_sign_item(&item),
                Err(ValidationError::MalformedTlvStream)
            );
        }

        // 3. SIGC downgrade mismatch: M4P2 PKEY paired with P256 SIGN:
        let mut mismatch_buf = [0u32; 512];
        let (_, mut sb) = TlvBuilder::new::<SignatureContainer>(&mut mismatch_buf).unwrap();
        sb.add_in::<PublicKey, _>(|pkey, pb| {
            pkey.key_domain = KeyDomain::PAYLOAD_PROD;
            let _ = pb.add::<HybridP256MlDsa44PublicMaterial>()?;
            Ok(())
        })
        .unwrap();
        sb.add_in::<Signature, _>(|_, sigb| {
            let _ = sigb.add::<P256Signature>()?;
            Ok(())
        })
        .unwrap();
        let mismatch_bytes = sb.finish().into_bytes(&mismatch_buf).unwrap();
        assert_eq!(
            parse_and_validate_sigc(mismatch_bytes).err(),
            Some(ValidationError::MalformedSignatureContainer)
        );

        // 4. SIGC mismatch: P256 PKEY paired with ML44 SIGN:
        let mut mismatch_buf2 = [0u32; 700];
        let (_, mut sb2) = TlvBuilder::new::<SignatureContainer>(&mut mismatch_buf2).unwrap();
        sb2.add_in::<PublicKey, _>(|pkey, pb| {
            pkey.key_domain = KeyDomain::PAYLOAD_PROD;
            let _ = pb.add::<P256PublicMaterial>()?;
            Ok(())
        })
        .unwrap();
        sb2.add_in::<Signature, _>(|_, sigb| {
            let _ = sigb.add::<MlDsa44Signature>()?;
            Ok(())
        })
        .unwrap();
        let mismatch_bytes2 = sb2.finish().into_bytes(&mismatch_buf2).unwrap();
        assert_eq!(
            parse_and_validate_sigc(mismatch_bytes2).err(),
            Some(ValidationError::MalformedSignatureContainer)
        );

        // 5. Child order violation inside SIGC: SIGN before PKEY:
        let mut order_buf = [0u32; 128];
        let (_, mut ob) = TlvBuilder::new::<SignatureContainer>(&mut order_buf).unwrap();
        ob.add_in::<Signature, _>(|_, sigb| {
            let _ = sigb.add::<P256Signature>()?;
            Ok(())
        })
        .unwrap();
        ob.add_in::<PublicKey, _>(|pkey, pb| {
            pkey.key_domain = KeyDomain::PAYLOAD_PROD;
            let _ = pb.add::<P256PublicMaterial>()?;
            Ok(())
        })
        .unwrap();
        let order_bytes = ob.finish().into_bytes(&order_buf).unwrap();
        assert_eq!(
            parse_and_validate_sigc(order_bytes).err(),
            Some(ValidationError::MalformedSignatureContainer)
        );
    }

    #[test]
    fn test_persistent_measured_region_rejected() {
        let mut buf = [0u32; 256];
        let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(&mut buf).unwrap();
        imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = 0x1_0000;
        b.add_in::<PayloadVersion, _>(|vers, _| {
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
            name: *b"NVRAM\0\0\0",
            offset: 0x0000,
            size: 0x1000,
            measurement_group: 1,
            version: 1,
            flags: RegionFlags::new().with_persistent(true).with_measure(true),
        };
        *b.add::<Region>().unwrap() = Region {
            name: *b"IMGDESC\0",
            offset: 0x1_0000,
            size: 0x1000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new(),
        };
        let bytes = b.finish().into_bytes(&buf).unwrap();
        let data = TlvData::overlay_bytes(bytes).unwrap();
        let item = data.iter::<ImageDescriptor>().next().unwrap();
        assert_eq!(
            validate_imgd_structure(&item, None, None, None),
            Err(ValidationError::PersistentRegionCannotBeMeasured { index: 0 })
        );
    }

    #[test]
    fn test_sub_img_descriptor_rejected_by_default_and_persistent_descriptor_rejected() {
        // SubImgDescriptor must be rejected by default() and earlgrey(), and accepted
        // only when allow_sub_image_descriptor = true.
        let mut sub_buf = [0u32; 256];
        let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(&mut sub_buf).unwrap();
        imgd.identifier = *SUB_IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = 0x1_0000;
        b.add_in::<PayloadVersion, _>(|vers, vb| {
            vers.security_version = 1;
            vers.image_vendor = ImageVendor {
                name: *b"GOOGLE\0\0",
            };
            vers.image_family = ImageFamily {
                name: *b"FAM1\0\0\0\0",
            };
            vers.image_domain = ImageDomain::PROD;
            vers.image_timestamp = Timestamp { lo: 1, hi: 0 };
            let _ = vb.add_with_ext::<ImageVersion>(b"1.0.0")?;
            Ok(())
        })
        .unwrap();
        b.add_in::<Region, _>(|r, _| {
            r.name = *b"SUBDESC\0";
            r.offset = 0x1_0000;
            r.size = 0x1_0000;
            r.measurement_group = 0;
            r.version = 1;
            r.flags = RegionFlags::new();
            Ok(())
        })
        .unwrap();
        let sub_bytes = b.finish().into_bytes(&sub_buf).unwrap();

        assert_eq!(
            parse_and_validate_imgd_with_options(
                sub_bytes,
                &ValidationOptions::default().with_offsets(Some(0x1_0000), None),
                None,
            )
            .err(),
            Some(ValidationError::InvalidIdentifier)
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(
                sub_bytes,
                &ValidationOptions::earlgrey().with_offsets(Some(0x1_0000), None),
                None,
            )
            .err(),
            Some(ValidationError::InvalidIdentifier)
        );
        let allow_sub = ValidationOptions {
            allow_sub_image_descriptor: true,
            ..ValidationOptions::default().with_offsets(Some(0x1_0000), None)
        };
        assert!(parse_and_validate_imgd_with_options(sub_bytes, &allow_sub, None).is_ok());

        // Descriptor-covering region must not have persistent = true.
        let mut pers_buf = [0u32; 256];
        let (imgd, mut pb) = TlvBuilder::new::<ImageDescriptor>(&mut pers_buf).unwrap();
        imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = 0x1_0000;
        pb.add_in::<PayloadVersion, _>(|vers, vb| {
            vers.security_version = 1;
            vers.image_vendor = ImageVendor {
                name: *b"GOOGLE\0\0",
            };
            vers.image_family = ImageFamily {
                name: *b"FAM1\0\0\0\0",
            };
            vers.image_domain = ImageDomain::PROD;
            vers.image_timestamp = Timestamp { lo: 1, hi: 0 };
            let _ = vb.add_with_ext::<ImageVersion>(b"1.0.0")?;
            Ok(())
        })
        .unwrap();
        pb.add_in::<Region, _>(|r, _| {
            r.name = *b"DESC\0\0\0\0";
            r.offset = 0x1_0000;
            r.size = 0x1_0000;
            r.measurement_group = 0;
            r.version = 1;
            r.flags = RegionFlags::new().with_persistent(true);
            Ok(())
        })
        .unwrap();
        let pers_bytes = pb.finish().into_bytes(&pers_buf).unwrap();
        assert_eq!(
            parse_and_validate_imgd_with_options(
                pers_bytes,
                &ValidationOptions::earlgrey().with_offsets(Some(0x1_0000), None),
                None,
            )
            .err(),
            Some(ValidationError::DescriptorRegionMissingOrInvalid)
        );
    }

    #[test]
    fn test_target_watchdog_twch_validation() {
        let opts = ValidationOptions::for_flash(0x1_0000, 0x4_0000);
        let twch_sample = TargetWatchdog {
            initial_delay_seconds: 10,
            watchdog_timeout_seconds: 30,
            hold_in_reset_microseconds: 5000,
            disarm_after_seconds: 120,
        };

        let add_vers = |b: &mut TlvBuilder<'_>| {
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
        };
        let desc_reg = Region {
            name: *b"IMGDESC\0",
            offset: 0x1_0000,
            size: 0x1_0000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new().with_write_protect(true),
        };
        let meas_reg = Region {
            name: *b"RO_BOOT\0",
            offset: 0x0000,
            size: 0x1_0000,
            measurement_group: 1,
            version: 1,
            flags: RegionFlags::new().with_measure(true),
        };

        // 1a. Valid IMGD with VERS -> REGN -> TWCH (optional MEAS/PKEY omitted):
        let mut buf = [0u32; 256];
        let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(&mut buf).unwrap();
        imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = 0x1_0000;
        add_vers(&mut b);
        *b.add::<Region>().unwrap() = desc_reg;
        *b.add::<TargetWatchdog>().unwrap() = twch_sample;
        let valid_bytes = b.finish().into_bytes(&buf).unwrap();
        let parsed = parse_and_validate_imgd_with_options(valid_bytes, &opts, None).unwrap();
        assert_eq!(*parsed.target_watchdog().unwrap().data, twch_sample);

        // 1b. Valid IMGD with full canonical order VERS -> REGN -> MEAS -> PKEY -> TWCH:
        let mut full_buf = [0u32; 256];
        let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(&mut full_buf).unwrap();
        imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = 0x1_0000;
        add_vers(&mut b);
        *b.add::<Region>().unwrap() = meas_reg;
        *b.add::<Region>().unwrap() = desc_reg;
        b.add_in::<Measurement, _>(|m, mb| {
            m.measurement_group = 1;
            let _ = mb.add::<Sha2_256Digest>()?;
            Ok(())
        })
        .unwrap();
        b.add_in::<PublicKey, _>(|pk, pb| {
            pk.key_domain = KeyDomain::PAYLOAD_PROD;
            let _ = pb.add::<P384PublicMaterial>()?;
            Ok(())
        })
        .unwrap();
        *b.add::<TargetWatchdog>().unwrap() = twch_sample;
        let full_bytes = b.finish().into_bytes(&full_buf).unwrap();
        let parsed_full = parse_and_validate_imgd_with_options(full_bytes, &opts, None).unwrap();
        assert_eq!(*parsed_full.target_watchdog().unwrap().data, twch_sample);

        // 2. Duplicate TWCH rejected with MalformedTlvStream:
        let mut dup_buf = [0u32; 256];
        let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(&mut dup_buf).unwrap();
        imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = 0x1_0000;
        add_vers(&mut b);
        *b.add::<Region>().unwrap() = desc_reg;
        *b.add::<TargetWatchdog>().unwrap() = twch_sample;
        *b.add::<TargetWatchdog>().unwrap() = twch_sample;
        let dup_bytes = b.finish().into_bytes(&dup_buf).unwrap();
        assert_eq!(
            parse_and_validate_imgd_with_options(dup_bytes, &opts, None).err(),
            Some(ValidationError::MalformedTlvStream)
        );

        // 2b. Interleaved TWCH -> UNKN -> TWCH rejected with OutOfOrderOrInterleavedSubTlv:
        let mut inter_twch = [0u32; 256];
        let valid_w = valid_bytes.len() / 4;
        inter_twch[..valid_w].copy_from_slice(&buf[..valid_w]);
        inter_twch[valid_w] = u32::from_le_bytes(*b"UNKN");
        inter_twch[valid_w + 1] = 1;
        inter_twch[valid_w + 3] = TargetWatchdog::TAG;
        inter_twch[valid_w + 4] = 4;
        inter_twch[1] += 9;
        assert_eq!(
            parse_and_validate_imgd_with_options(inter_twch[..valid_w + 9].as_bytes(), &opts, None)
                .err(),
            Some(ValidationError::OutOfOrderOrInterleavedSubTlv)
        );

        // 3. Out-of-order TWCH before PKEY, MEAS, REGN, and VERS rejected:
        // 3a. TWCH before PKEY:
        let mut oo_pkey = [0u32; 256];
        let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(&mut oo_pkey).unwrap();
        imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = 0x1_0000;
        add_vers(&mut b);
        *b.add::<Region>().unwrap() = desc_reg;
        *b.add::<TargetWatchdog>().unwrap() = twch_sample;
        b.add_in::<PublicKey, _>(|pk, pb| {
            pk.key_domain = KeyDomain::PAYLOAD_PROD;
            let _ = pb.add::<P384PublicMaterial>()?;
            Ok(())
        })
        .unwrap();
        assert_eq!(
            parse_and_validate_imgd_with_options(
                b.finish().into_bytes(&oo_pkey).unwrap(),
                &opts,
                None
            )
            .err(),
            Some(ValidationError::OutOfOrderOrInterleavedSubTlv)
        );

        // 3b. TWCH before MEAS:
        let mut oo_meas = [0u32; 256];
        let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(&mut oo_meas).unwrap();
        imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = 0x1_0000;
        add_vers(&mut b);
        *b.add::<Region>().unwrap() = meas_reg;
        *b.add::<Region>().unwrap() = desc_reg;
        *b.add::<TargetWatchdog>().unwrap() = twch_sample;
        b.add_in::<Measurement, _>(|m, mb| {
            m.measurement_group = 1;
            let _ = mb.add::<Sha2_256Digest>()?;
            Ok(())
        })
        .unwrap();
        assert_eq!(
            parse_and_validate_imgd_with_options(
                b.finish().into_bytes(&oo_meas).unwrap(),
                &opts,
                None
            )
            .err(),
            Some(ValidationError::OutOfOrderOrInterleavedSubTlv)
        );

        // 3c. TWCH before REGN:
        let mut oo_regn = [0u32; 256];
        let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(&mut oo_regn).unwrap();
        imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = 0x1_0000;
        add_vers(&mut b);
        *b.add::<TargetWatchdog>().unwrap() = twch_sample;
        *b.add::<Region>().unwrap() = desc_reg;
        assert_eq!(
            parse_and_validate_imgd_with_options(
                b.finish().into_bytes(&oo_regn).unwrap(),
                &opts,
                None
            )
            .err(),
            Some(ValidationError::OutOfOrderOrInterleavedSubTlv)
        );

        // 3d. TWCH before VERS:
        let mut oo_vers = [0u32; 256];
        let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(&mut oo_vers).unwrap();
        imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = 0x1_0000;
        *b.add::<TargetWatchdog>().unwrap() = twch_sample;
        add_vers(&mut b);
        *b.add::<Region>().unwrap() = desc_reg;
        assert_eq!(
            parse_and_validate_imgd_with_options(
                b.finish().into_bytes(&oo_vers).unwrap(),
                &opts,
                None
            )
            .err(),
            Some(ValidationError::OutOfOrderOrInterleavedSubTlv)
        );

        // 4. Malformed and padded TWCH leaves rejected:
        let mut base_buf = [0u32; 256];
        let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(&mut base_buf).unwrap();
        imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = 0x1_0000;
        add_vers(&mut b);
        *b.add::<Region>().unwrap() = desc_reg;
        let base_words = b.finish().into_bytes(&base_buf).unwrap().len() / 4;

        // 4a. Forward-compatible TWCH with trailing extension words accepted (zero or padded):
        for (hdr_word1, extra_word) in [(5u32, 0x1234_5678u32), (0x0100_0005u32, 0x0012_3456u32)] {
            let mut raw = [0u32; 256];
            raw[..base_words].copy_from_slice(&base_buf[..base_words]);
            raw[base_words] = TargetWatchdog::TAG;
            raw[base_words + 1] = hdr_word1;
            raw[base_words + 2] = twch_sample.initial_delay_seconds;
            raw[base_words + 3] = twch_sample.watchdog_timeout_seconds;
            raw[base_words + 4] = twch_sample.hold_in_reset_microseconds;
            raw[base_words + 5] = twch_sample.disarm_after_seconds;
            raw[base_words + 6] = extra_word;
            let added = 7usize;
            raw[1] += added as u32;
            let total = base_words + added;
            let parsed_ext =
                parse_and_validate_imgd_with_options(raw[..total].as_bytes(), &opts, None).unwrap();
            assert_eq!(*parsed_ext.target_watchdog().unwrap().data, twch_sample);
        }

        // 4b. Truncated, exact-length padded, reserved-bit, and non-zero-padded TWCH rejected:
        for (hdr_word1, payload_words, extra_word, expected_err) in [
            (3u32, 3usize, 0u32, ValidationError::MalformedTlvStream),
            (
                0x0100_0004u32,
                4usize,
                0u32,
                ValidationError::NonZeroReservedOrFlags,
            ),
            (
                0x0001_0004u32,
                4usize,
                0u32,
                ValidationError::NonZeroReservedOrFlags,
            ),
            (
                0x0100_0005u32,
                5usize,
                0xFF00_0000u32,
                ValidationError::NonZeroPaddingBytes,
            ),
        ] {
            let mut raw = [0u32; 256];
            raw[..base_words].copy_from_slice(&base_buf[..base_words]);
            raw[base_words] = TargetWatchdog::TAG;
            raw[base_words + 1] = hdr_word1;
            if payload_words == 5 {
                raw[base_words + 6] = extra_word;
            }
            let added = 2 + payload_words;
            raw[1] += added as u32;
            let total = base_words + added;
            assert_eq!(
                parse_and_validate_imgd_with_options(raw[..total].as_bytes(), &opts, None).err(),
                Some(expected_err)
            );
        }

        // 5. watchdog_timeout_seconds == 0 rejected with InvalidTargetWatchdog;
        //    watchdog_timeout_seconds == 1 (with disarm_after_seconds == 0) accepted:
        let mut zero_timeout_buf = [0u32; 256];
        let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(&mut zero_timeout_buf).unwrap();
        imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = 0x1_0000;
        add_vers(&mut b);
        *b.add::<Region>().unwrap() = desc_reg;
        *b.add::<TargetWatchdog>().unwrap() = TargetWatchdog {
            watchdog_timeout_seconds: 0,
            ..twch_sample
        };
        assert_eq!(
            parse_and_validate_imgd_with_options(
                b.finish().into_bytes(&zero_timeout_buf).unwrap(),
                &opts,
                None
            )
            .err(),
            Some(ValidationError::InvalidTargetWatchdog)
        );

        let min_twch = TargetWatchdog {
            initial_delay_seconds: 0,
            watchdog_timeout_seconds: 1,
            hold_in_reset_microseconds: 0,
            disarm_after_seconds: 0,
        };
        let mut min_timeout_buf = [0u32; 256];
        let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(&mut min_timeout_buf).unwrap();
        imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = 0x1_0000;
        add_vers(&mut b);
        *b.add::<Region>().unwrap() = desc_reg;
        *b.add::<TargetWatchdog>().unwrap() = min_twch;
        let parsed_min = parse_and_validate_imgd_with_options(
            b.finish().into_bytes(&min_timeout_buf).unwrap(),
            &opts,
            None,
        )
        .unwrap();
        assert_eq!(*parsed_min.target_watchdog().unwrap().data, min_twch);
    }

    struct TestValidator {
        expected_offset: Option<u32>,
        flash_size: Option<u32>,
    }

    fn test_opts_4k(expected_offset: Option<u32>, flash_size: Option<u32>) -> ValidationOptions {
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

    impl StructureValidator for TestValidator {
        fn validation_options(&self) -> ValidationOptions {
            test_opts_4k(self.expected_offset, self.flash_size)
        }
    }

    fn build_valid_imgd<'a>(buf: &'a mut [u32], flash: &[u8]) -> &'a [u8] {
        let g1_digest = sha256(&flash[0x0000..0x2000]);
        let g2_digest = sha256(&flash[0x4000..0x5000]);

        let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(buf).unwrap();
        imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = 0x2000;

        b.add_in::<PayloadVersion, _>(|vers, vb| {
            vers.security_version = 1;
            vers.image_vendor = ImageVendor {
                name: *b"GOOGLE\0\0",
            };
            vers.image_family = ImageFamily {
                name: *b"FAM1\0\0\0\0",
            };
            vers.image_domain = ImageDomain::PROD;
            vers.image_timestamp = Timestamp { lo: 100, hi: 0 };
            let _ = vb.add_with_ext::<ImageVersion>(b"1.0.0")?;
            Ok(())
        })
        .unwrap();

        *b.add::<Region>().unwrap() = Region {
            name: *b"RO_BOOT\0",
            offset: 0x0000,
            size: 0x2000,
            measurement_group: 1,
            version: 1,
            flags: RegionFlags::new()
                .with_measure(true)
                .with_write_protect(true),
        };
        *b.add::<Region>().unwrap() = Region {
            name: *b"IMGDESC\0",
            offset: 0x2000,
            size: 0x2000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new().with_write_protect(true),
        };
        *b.add::<Region>().unwrap() = Region {
            name: *b"DEFERRED",
            offset: 0x4000,
            size: 0x1000,
            measurement_group: 2,
            version: 1,
            flags: RegionFlags::new()
                .with_measure(true)
                .with_measure_deferred(true),
        };

        b.add_in::<Measurement, _>(|meas, mb| {
            meas.measurement_group = 1;
            let sh22 = mb.add::<Sha2_256Digest>()?;
            sh22.data.as_mut_bytes().copy_from_slice(&g1_digest);
            Ok(())
        })
        .unwrap();

        b.add_in::<Measurement, _>(|meas, mb| {
            meas.measurement_group = 2;
            let sh22 = mb.add::<Sha2_256Digest>()?;
            sh22.data.as_mut_bytes().copy_from_slice(&g2_digest);
            Ok(())
        })
        .unwrap();

        b.finish().into_bytes(buf).unwrap()
    }

    #[test]
    fn test_section_ordering_and_region_invariants() {
        // Out-of-order sub-TLVs inside IMGD (MEAS before REGN):
        let mut buf = [0u32; 256];
        let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(&mut buf).unwrap();
        imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = 0x1_0000;
        b.add_in::<PayloadVersion, _>(|vers, _| {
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
        b.add_in::<Measurement, _>(|meas, mb| {
            meas.measurement_group = 1;
            let _ = mb.add::<Sha2_256Digest>()?;
            Ok(())
        })
        .unwrap();
        *b.add::<Region>().unwrap() = Region {
            name: *b"RO_BOOT\0",
            offset: 0x0000,
            size: 0x2000,
            measurement_group: 1,
            version: 1,
            flags: RegionFlags::new().with_measure(true),
        };
        let bytes = b.finish().into_bytes(&buf).unwrap();
        let data = TlvData::overlay_bytes(bytes).unwrap();
        let item = data.iter::<ImageDescriptor>().next().unwrap();
        assert_eq!(
            validate_imgd_structure(&item, None, None, None),
            Err(ValidationError::OutOfOrderOrInterleavedSubTlv)
        );

        // Unknown TLV interleaved between two REGNs inside IMGD must be rejected:
        let mut interleave_buf = [0u32; 256];
        let (imgd_il, mut bil) = TlvBuilder::new::<ImageDescriptor>(&mut interleave_buf).unwrap();
        imgd_il.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd_il.descriptor_offset = 0x1_0000;
        bil.add_in::<PayloadVersion, _>(|vers, _| {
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
        *bil.add::<Region>().unwrap() = Region {
            name: *b"RO_BOOT\0",
            offset: 0x0000,
            size: 0x1000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new(),
        };
        let partial_bytes = bil.finish().into_bytes(&interleave_buf).unwrap();
        let mut raw_il = [0u32; 64];
        let partial_words = <[u32]>::ref_from_bytes(partial_bytes).unwrap();
        raw_il[..partial_words.len()].copy_from_slice(partial_words);
        let extra_tail = [
            u32::from_le_bytes(*b"UNKN"),
            1,
            0,
            Region::TAG,
            7,
            u32::from_le_bytes(*b"IMG_"),
            u32::from_le_bytes(*b"DESC"),
            0x1_0000,
            0x1000,
            0,
            1,
            0,
        ];
        raw_il[partial_words.len()..partial_words.len() + extra_tail.len()]
            .copy_from_slice(&extra_tail);
        raw_il[1] += extra_tail.len() as u32;
        let total_il_words = partial_words.len() + extra_tail.len();
        assert_eq!(
            parse_and_validate_imgd(raw_il[..total_il_words].as_bytes(), None, None, None).err(),
            Some(ValidationError::OutOfOrderOrInterleavedSubTlv)
        );

        // Unaligned region (not 4 KiB aligned):
        let mut buf2 = [0u32; 256];
        let (imgd2, mut b2) = TlvBuilder::new::<ImageDescriptor>(&mut buf2).unwrap();
        imgd2.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd2.descriptor_offset = 0x1_0000;
        b2.add_in::<PayloadVersion, _>(|vers, _| {
            vers.image_vendor = ImageVendor {
                name: *b"OPENPROT", // full 8-byte string without NUL!
            };
            vers.image_family = ImageFamily {
                name: *b"BOOTLOAD", // full 8-byte string without NUL!
            };
            vers.image_domain = ImageDomain::PROD;
            Ok(())
        })
        .unwrap();
        *b2.add::<Region>().unwrap() = Region {
            name: *b"UNALIGND",
            offset: 0x0100, // not 4096-aligned!
            size: 0x1000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new(),
        };
        let bytes2 = b2.finish().into_bytes(&buf2).unwrap();
        let data2 = TlvData::overlay_bytes(bytes2).unwrap();
        let item2 = data2.iter::<ImageDescriptor>().next().unwrap();
        assert_eq!(
            validate_imgd_structure(&item2, None, None, None),
            Err(ValidationError::UnalignedRegion { index: 0 })
        );

        // Overlapping regions:
        let mut buf3 = [0u32; 256];
        let (imgd3, mut b3) = TlvBuilder::new::<ImageDescriptor>(&mut buf3).unwrap();
        imgd3.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd3.descriptor_offset = 0x1_0000;
        b3.add_in::<PayloadVersion, _>(|vers, _| {
            vers.image_vendor = ImageVendor { name: *b"OPENPROT" };
            vers.image_family = ImageFamily { name: *b"BOOTLOAD" };
            vers.image_domain = ImageDomain::PROD;
            Ok(())
        })
        .unwrap();
        *b3.add::<Region>().unwrap() = Region {
            name: *b"IMGDESC\0",
            offset: 0x1_0000,
            size: 0x2000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new(),
        };
        *b3.add::<Region>().unwrap() = Region {
            name: *b"OVERLAP\0",
            offset: 0x1_1000,
            size: 0x1000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new(),
        };
        let bytes3 = b3.finish().into_bytes(&buf3).unwrap();
        let data3 = TlvData::overlay_bytes(bytes3).unwrap();
        let item3 = data3.iter::<ImageDescriptor>().next().unwrap();
        assert_eq!(
            validate_imgd_structure(&item3, None, None, None),
            Err(ValidationError::RegionOverlap {
                index_a: 0,
                index_b: 1
            })
        );

        // Valid RegionFlags bits 3..=6 (persistent, mailbox, rot_private, subregion) accepted,
        // while reserved bit 7 is rejected:
        let mut buf4 = [0u32; 256];
        let (imgd4, mut b4) = TlvBuilder::new::<ImageDescriptor>(&mut buf4).unwrap();
        imgd4.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd4.descriptor_offset = 0x1_0000;
        b4.add_in::<PayloadVersion, _>(|vers, _| {
            vers.image_vendor = ImageVendor { name: *b"OPENPROT" };
            vers.image_family = ImageFamily { name: *b"BOOTLOAD" };
            vers.image_domain = ImageDomain::PROD;
            Ok(())
        })
        .unwrap();
        *b4.add::<Region>().unwrap() = Region {
            name: *b"IMGDESC\0",
            offset: 0x1_0000,
            size: 0x1_0000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new()
                .with_write_protect(true)
                .with_mailbox(true)
                .with_rot_private(true)
                .with_subregion(true),
        };
        *b4.add::<Region>().unwrap() = Region {
            name: *b"PERSIST\0",
            offset: 0x2_0000,
            size: 0x1_0000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new()
                .with_write_protect(true)
                .with_persistent(true)
                .with_mailbox(true)
                .with_rot_private(true)
                .with_subregion(true),
        };
        let bytes4 = b4.finish().into_bytes(&buf4).unwrap();
        let data4 = TlvData::overlay_bytes(bytes4).unwrap();
        let item4 = data4.iter::<ImageDescriptor>().next().unwrap();
        assert_eq!(validate_imgd_structure(&item4, None, None, None), Ok(()));

        let mut bad_flags_bytes = [0u8; 256];
        bad_flags_bytes[..bytes4.len()].copy_from_slice(bytes4);
        // Flip bit 7 (reserved bit) of the Region.flags word (the last 4 bytes of the IMGD):
        let flags_byte_idx = bytes4.len() - 4;
        bad_flags_bytes[flags_byte_idx] |= 0x80;
        let bad_data4 = TlvData::overlay_bytes(&bad_flags_bytes[..bytes4.len()]).unwrap();
        let bad_item4 = bad_data4.iter::<ImageDescriptor>().next().unwrap();
        assert_eq!(
            validate_imgd_structure(&bad_item4, None, None, None),
            Err(ValidationError::NonZeroReservedOrFlags)
        );
    }

    #[test]
    fn test_configurable_validation_options_alignment_ascii_and_imgd_size() {
        // 1. Default 64 KiB alignment rejects 0x2000 primary descriptor_offset and 0x1000 write_protect:
        let mut flash = [0xAAu8; 0x5000];
        flash[0x0000..0x2000].fill(0x11);
        flash[0x4000..0x5000].fill(0x22);
        let mut small_buf = [0u32; 256];
        let small_imgd = build_valid_imgd(&mut small_buf, &flash);
        assert_eq!(
            parse_and_validate_imgd(small_imgd, Some(0x2000), Some(0x5000), None).err(),
            Some(ValidationError::DescriptorRegionMissingOrInvalid)
        );
        // Adjusted 4 KiB alignment accepts it:
        let opts_4k = test_opts_4k(Some(0x2000), Some(0x5000));
        parse_and_validate_imgd_with_options(small_imgd, &opts_4k, None).unwrap();

        // Non-power-of-two or < 4 alignments (0, 2, 3, 12, 0x3000) are always rejected,
        // even when a specific branch (such as write_protect) is not exercised:
        for bad_align in [0u32, 2, 3, 12, 0x3000] {
            let mut bad_desc = opts_4k;
            bad_desc.descriptor_alignment = bad_align;
            assert_eq!(
                parse_and_validate_imgd_with_options(small_imgd, &bad_desc, None).err(),
                Some(ValidationError::InvalidValidationOptions)
            );

            let mut bad_reg = opts_4k;
            bad_reg.region_alignment = bad_align;
            assert_eq!(
                parse_and_validate_imgd_with_options(small_imgd, &bad_reg, None).err(),
                Some(ValidationError::InvalidValidationOptions)
            );

            let mut bad_wp = opts_4k;
            bad_wp.write_protect_alignment = bad_align;
            assert_eq!(
                parse_and_validate_imgd_with_options(small_imgd, &bad_wp, None).err(),
                Some(ValidationError::InvalidValidationOptions)
            );
        }

        // 2. IMGD > 2 KiB (two embedded ML44 subordinate public keys = ~2,900 bytes):
        let mut large_buf = [0u32; 1024];
        let (imgd_lg, mut blg) = TlvBuilder::new::<ImageDescriptor>(&mut large_buf).unwrap();
        imgd_lg.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd_lg.descriptor_offset = 0x1_0000;
        blg.add_in::<PayloadVersion, _>(|vers, _| {
            vers.image_vendor = ImageVendor {
                name: [0x80, 0xFF, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00],
            };
            vers.image_family = ImageFamily {
                name: [0xE6, 0x97, 0xA5, 0xE6, 0x9C, 0xAC, 0x00, 0x00],
            };
            vers.image_domain = ImageDomain::PROD;
            Ok(())
        })
        .unwrap();
        *blg.add::<Region>().unwrap() = Region {
            name: [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x00, 0x00],
            offset: 0x1_0000,
            size: 0x1_0000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new().with_write_protect(true),
        };
        for _ in 0..2 {
            blg.add_in::<PublicKey, _>(|pkey, pb| {
                pkey.key_domain = KeyDomain::PAYLOAD_PROD;
                let k = pb.add::<MlDsa44PublicMaterial>()?;
                k.mldsa = [0x42u8; MLDSA44_PUBLIC_KEY_BYTES];
                Ok(())
            })
            .unwrap();
        }
        let large_bytes = blg.finish().into_bytes(&large_buf).unwrap();
        assert!(large_bytes.len() > MAX_FIRMWARE_IMGD_SIZE_BYTES);

        // Default require_ascii_names = true rejects non-ASCII vendor/family/region names:
        assert_eq!(
            parse_and_validate_imgd(large_bytes, Some(0x1_0000), None, None).err(),
            Some(ValidationError::InvalidAsciiString)
        );

        // Relaxing require_ascii_names accepts both > 2 KiB IMGD and non-ASCII 8-byte names:
        let relaxed_opts = ValidationOptions {
            require_ascii_names: false,
            ..ValidationOptions::default().with_offsets(Some(0x1_0000), None)
        };
        parse_and_validate_imgd_with_options(large_bytes, &relaxed_opts, None).unwrap();

        // Earl Grey 2 KiB cap rejects the > 2 KiB IMGD even when non-ASCII names are allowed:
        let earlgrey_non_ascii = ValidationOptions {
            require_ascii_names: false,
            ..ValidationOptions::earlgrey().with_offsets(Some(0x1_0000), None)
        };
        assert_eq!(
            parse_and_validate_imgd_with_options(large_bytes, &earlgrey_non_ascii, None).err(),
            Some(ValidationError::DescriptorTooLarge)
        );
    }

    #[test]
    fn test_parse_and_validate_descriptor_helpers() {
        let mut flash = [0xAAu8; 0x5000];
        flash[0x0000..0x2000].fill(0x11);
        flash[0x4000..0x5000].fill(0x22);

        let mut imgd_buf = [0u32; 256];
        let imgd_bytes = build_valid_imgd(&mut imgd_buf, &flash);

        // StructureValidator::parse_and_validate_descriptor happy path & rejections:
        let validator = TestValidator {
            expected_offset: Some(0x2000),
            flash_size: Some(0x5000),
        };
        let parsed_imgd = validator
            .parse_and_validate_descriptor(imgd_bytes, Some(0x1000))
            .unwrap();
        assert_eq!(parsed_imgd.data.descriptor_offset, 0x2000);
        validator
            .validate_descriptor(&parsed_imgd, Some(0x1000))
            .unwrap();

        // Wrong expected_descriptor_offset is rejected:
        let wrong_off_validator = TestValidator {
            expected_offset: Some(0x1000),
            flash_size: Some(0x5000),
        };
        assert_eq!(
            wrong_off_validator
                .parse_and_validate_descriptor(imgd_bytes, None)
                .err(),
            Some(ValidationError::DescriptorOffsetMismatch { actual: 0x2000 })
        );

        // Trailing bytes after IMGD violate single-root framing:
        let mut padded_imgd = [0u8; 512];
        padded_imgd[..imgd_bytes.len()].copy_from_slice(imgd_bytes);
        assert_eq!(
            validator
                .parse_and_validate_descriptor(&padded_imgd[..imgd_bytes.len() + 4], None)
                .err(),
            Some(ValidationError::MalformedTlvStream)
        );
    }

    #[test]
    fn test_region_layout_flags_and_measurement_group_invariants() {
        let make_imgd =
            |buf: &mut [u32], desc_offset: u32, regions: &[Region], meas_groups: &[u32]| -> usize {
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
                for r in regions {
                    *b.add::<Region>().unwrap() = *r;
                }
                for &g in meas_groups {
                    b.add_in::<Measurement, _>(|m, mb| {
                        m.measurement_group = g;
                        let _ = mb.add::<Sha2_256Digest>()?;
                        Ok(())
                    })
                    .unwrap();
                }
                b.finish().into_bytes(buf).unwrap().len()
            };

        let opts = test_opts_4k(Some(0x2000), Some(0x8000));
        let desc_reg = Region {
            name: *b"IMGDESC\0",
            offset: 0x2000,
            size: 0x1000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new(),
        };

        // 1. u32::MAX offset + size overflow rejected:
        let mut buf = [0u32; 256];
        let len = make_imgd(
            &mut buf,
            0x2000,
            &[
                Region {
                    name: *b"OVF\0\0\0\0\0",
                    offset: 0xFFFF_F000,
                    size: 0x2000,
                    measurement_group: 0,
                    version: 1,
                    flags: RegionFlags::new(),
                },
                desc_reg,
            ],
            &[],
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::RegionOutOfBounds { index: 0 })
        );

        // 2. Region exceeds flash_size:
        let len = make_imgd(
            &mut buf,
            0x2000,
            &[
                desc_reg,
                Region {
                    name: *b"OOB\0\0\0\0\0",
                    offset: 0x7000,
                    size: 0x2000,
                    measurement_group: 0,
                    version: 1,
                    flags: RegionFlags::new(),
                },
            ],
            &[],
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::RegionOutOfBounds { index: 1 })
        );

        // 3. Zero-size region rejected:
        let len = make_imgd(
            &mut buf,
            0x2000,
            &[
                Region {
                    name: *b"ZERO\0\0\0\0",
                    offset: 0x0000,
                    size: 0,
                    measurement_group: 0,
                    version: 1,
                    flags: RegionFlags::new(),
                },
                desc_reg,
            ],
            &[],
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::RegionOutOfBounds { index: 0 })
        );

        // 4. Unsorted REGN list with overlapping non-adjacent regions rejected:
        let len = make_imgd(
            &mut buf,
            0x2000,
            &[
                Region {
                    name: *b"HIGH\0\0\0\0",
                    offset: 0x5000,
                    size: 0x2000,
                    measurement_group: 0,
                    version: 1,
                    flags: RegionFlags::new(),
                },
                desc_reg,
                Region {
                    name: *b"MID\0\0\0\0\0",
                    offset: 0x4000,
                    size: 0x2000,
                    measurement_group: 0,
                    version: 1,
                    flags: RegionFlags::new(),
                },
            ],
            &[],
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::RegionOverlap {
                index_a: 0,
                index_b: 2,
            })
        );

        // 5a. Missing descriptor REGN:
        let len = make_imgd(
            &mut buf,
            0x2000,
            &[Region {
                name: *b"CODE\0\0\0\0",
                offset: 0x0000,
                size: 0x1000,
                measurement_group: 0,
                version: 1,
                flags: RegionFlags::new(),
            }],
            &[],
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::DescriptorRegionMissingOrInvalid)
        );

        // 5b. Descriptor spilling past REGN.size (imgc_total_len > desc_reg.size):
        let len = make_imgd(&mut buf, 0x2000, &[desc_reg], &[]);
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, Some(0x1004)).err(),
            Some(ValidationError::DescriptorRegionMissingOrInvalid)
        );

        // 5c. Descriptor REGN with measure = true rejected:
        let len = make_imgd(
            &mut buf,
            0x2000,
            &[Region {
                name: *b"IMGDESC\0",
                offset: 0x2000,
                size: 0x1000,
                measurement_group: 1,
                version: 1,
                flags: RegionFlags::new().with_measure(true),
            }],
            &[1],
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::DescriptorRegionMissingOrInvalid)
        );

        // 6a. Flag invariant: measure_deferred && !measure:
        let len = make_imgd(
            &mut buf,
            0x2000,
            &[
                Region {
                    name: *b"BADDEF\0\0",
                    offset: 0x0000,
                    size: 0x1000,
                    measurement_group: 0,
                    version: 1,
                    flags: RegionFlags::new().with_measure_deferred(true),
                },
                desc_reg,
            ],
            &[],
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::DeferredWithoutMeasure { index: 0 })
        );

        // 6b. Flag invariant: !measure && measurement_group != 0:
        let len = make_imgd(
            &mut buf,
            0x2000,
            &[
                Region {
                    name: *b"BADGRP\0\0",
                    offset: 0x0000,
                    size: 0x1000,
                    measurement_group: 3,
                    version: 1,
                    flags: RegionFlags::new(),
                },
                desc_reg,
            ],
            &[],
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::UnmeasuredRegionHasNonZeroGroup { index: 0 })
        );

        // 6c. Flag invariant: InconsistentDeferredFlagInGroup:
        let len = make_imgd(
            &mut buf,
            0x2000,
            &[
                Region {
                    name: *b"G1_IMM\0\0",
                    offset: 0x0000,
                    size: 0x1000,
                    measurement_group: 1,
                    version: 1,
                    flags: RegionFlags::new().with_measure(true),
                },
                desc_reg,
                Region {
                    name: *b"G1_DEF\0\0",
                    offset: 0x3000,
                    size: 0x1000,
                    measurement_group: 1,
                    version: 1,
                    flags: RegionFlags::new()
                        .with_measure(true)
                        .with_measure_deferred(true),
                },
            ],
            &[1],
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::InconsistentDeferredFlagInGroup { group: 1 })
        );

        // 7a. Orphan MEAS group (no matching REGN):
        let len = make_imgd(&mut buf, 0x2000, &[desc_reg], &[9]);
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::MeasurementGroupMismatch { group: 9 })
        );

        // 7b. Missing MEAS for measured group:
        let len = make_imgd(
            &mut buf,
            0x2000,
            &[
                Region {
                    name: *b"MEAS1\0\0\0",
                    offset: 0x0000,
                    size: 0x1000,
                    measurement_group: 1,
                    version: 1,
                    flags: RegionFlags::new().with_measure(true),
                },
                desc_reg,
            ],
            &[],
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::MeasurementGroupMismatch { group: 1 })
        );

        // 7c. Duplicate MEAS for same group:
        let len = make_imgd(
            &mut buf,
            0x2000,
            &[
                Region {
                    name: *b"MEAS1\0\0\0",
                    offset: 0x0000,
                    size: 0x1000,
                    measurement_group: 1,
                    version: 1,
                    flags: RegionFlags::new().with_measure(true),
                },
                desc_reg,
            ],
            &[1, 1],
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&buf.as_bytes()[..len], &opts, None).err(),
            Some(ValidationError::DuplicateMeasurementGroup { group: 1 })
        );
    }

    struct MockCrypto;

    impl ImgDescCrypto for MockCrypto {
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
            Ok(mock_sha384(message))
        }
    }

    fn wrap_imgc_m4p3<'a>(
        buf: &'a mut [u32],
        imgd_bytes: &[u8],
        pk_x: &[u8; 48],
        pk_y: &[u8; 48],
        mldsa_seed: &[u8; 32],
        key_domain: KeyDomain,
    ) -> (&'a [u8], [u8; MLDSA44_PUBLIC_KEY_BYTES]) {
        let imgd_data = TlvData::overlay_bytes(imgd_bytes).unwrap();
        let imgd_item = imgd_data.iter::<ImageDescriptor>().next().unwrap();
        let mldsa_pk = mock_mldsa44_pub_from_seed(mldsa_seed);
        let mldsa_sig = mock_mldsa44_sign(&mldsa_pk, imgd_bytes);
        let (r, s) = mock_ecdsa_p384_sign(pk_x, pk_y, imgd_bytes);

        let (_, mut b) = TlvBuilder::new::<ImageDescriptorContainer>(buf).unwrap();
        b.add_copy(&imgd_item).unwrap();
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
        (b.finish().into_bytes(buf).unwrap(), mldsa_pk)
    }

    #[test]
    fn test_granular_signature_errors_and_verify_imgd_sigc() {
        // 1. Full (ImageDomain x KeyDomain) compatibility matrix:
        let all_key_domains = [
            KeyDomain::UNSPECIFIED,
            KeyDomain::PAYLOAD_PROD,
            KeyDomain::PAYLOAD_DEV,
            KeyDomain::PAYLOAD_TEST,
            KeyDomain::ROTR,
            KeyDomain::BIOS_PROD,
            KeyDomain::BIOS_DEV,
            KeyDomain::AUTHZ_CMD,
        ];
        for kd in all_key_domains {
            assert_eq!(
                key_domain_matches_image_domain(kd, ImageDomain::PROD),
                matches!(
                    kd,
                    KeyDomain::ROTR | KeyDomain::PAYLOAD_PROD | KeyDomain::BIOS_PROD
                ),
                "PROD x {kd:?}"
            );
            assert_eq!(
                key_domain_matches_image_domain(kd, ImageDomain::DEV),
                matches!(kd, KeyDomain::PAYLOAD_DEV | KeyDomain::BIOS_DEV),
                "DEV x {kd:?}"
            );
            assert_eq!(
                key_domain_matches_image_domain(kd, ImageDomain::TEST),
                kd == KeyDomain::PAYLOAD_TEST,
                "TEST x {kd:?}"
            );
            assert!(
                !key_domain_matches_image_domain(kd, ImageDomain::UNSPECIFIED),
                "UNSPECIFIED x {kd:?}"
            );
            assert_eq!(
                key_domain_allowed(kd, ImageDomain::PROD, None),
                key_domain_matches_image_domain(kd, ImageDomain::PROD),
            );
            assert_eq!(
                key_domain_allowed(kd, ImageDomain::PROD, Some(KeyDomain::PAYLOAD_PROD)),
                kd == KeyDomain::PAYLOAD_PROD,
            );
            // Requesting ROTR on a DEV or TEST image must never weaken PROD/DEV isolation:
            assert!(!key_domain_allowed(
                kd,
                ImageDomain::DEV,
                Some(KeyDomain::ROTR)
            ));
            assert!(!key_domain_allowed(
                kd,
                ImageDomain::TEST,
                Some(KeyDomain::ROTR)
            ));
        }

        // 2. Hybrid M4P3 happy path + granular errors (InvalidEcdsaSignature, InvalidMldsaSignature, CryptoBackendError):
        let seed = [0x55u8; 32];
        let mldsa_pk = mock_mldsa44_pub_from_seed(&seed);
        let pk_x = [0x11u8; 48];
        let pk_y = [0x22u8; 48];
        let msg = b"test signed payload";
        let (r, s) = mock_ecdsa_p384_sign(&pk_x, &pk_y, msg);
        let mldsa_sig = mock_mldsa44_sign(&mldsa_pk, msg);

        let build_hybrid_sigc = |buf: &mut [u32], bad_ecdsa: bool, bad_mldsa: bool| -> usize {
            let (_, mut sb) = TlvBuilder::new::<SignatureContainer>(buf).unwrap();
            sb.add_in::<PublicKey, _>(|pkey, pb| {
                pkey.key_domain = KeyDomain::ROTR;
                let k = pb.add::<HybridP384MlDsa44PublicMaterial>()?;
                k.x.as_mut_bytes().copy_from_slice(&pk_x);
                k.y.as_mut_bytes().copy_from_slice(&pk_y);
                k.mldsa = mldsa_pk;
                Ok(())
            })
            .unwrap();
            sb.add_in::<Signature, _>(|_, sigb| {
                let sig = sigb.add::<HybridP384MlDsa44Signature>()?;
                let mut r_mod = r;
                if bad_ecdsa {
                    r_mod[0] ^= 0xFF;
                }
                sig.r.as_mut_bytes().copy_from_slice(&r_mod);
                sig.s.as_mut_bytes().copy_from_slice(&s);
                let mut mldsa_mod = mldsa_sig;
                if bad_mldsa {
                    mldsa_mod[0] ^= 0xFF;
                }
                sig.mldsa = mldsa_mod;
                Ok(())
            })
            .unwrap();
            sb.finish().into_bytes(buf).unwrap().len()
        };

        let mut good_buf = [0u32; 1500];
        let good_len = build_hybrid_sigc(&mut good_buf, false, false);
        let good_sigc = TlvData::overlay_bytes(&good_buf.as_bytes()[..good_len])
            .unwrap()
            .iter::<SignatureContainer>()
            .next()
            .unwrap();
        verify_sigc_with_crypto(&MockCrypto, msg, &good_sigc).unwrap();

        // Default ImgDescCrypto fails closed with UnsupportedCryptoAlgorithm on all methods:
        struct DefaultCrypto;
        impl ImgDescCrypto for DefaultCrypto {}
        assert_eq!(
            verify_sigc_with_crypto(&DefaultCrypto, msg, &good_sigc),
            Err(ValidationError::UnsupportedCryptoAlgorithm)
        );
        assert_eq!(
            DefaultCrypto.sha384(msg),
            Err(ValidationError::UnsupportedCryptoAlgorithm)
        );

        let mut sigc_buf = [0u32; 1500];
        let bad_ecdsa_len = build_hybrid_sigc(&mut sigc_buf, true, false);
        let bad_ecdsa_sigc = TlvData::overlay_bytes(&sigc_buf.as_bytes()[..bad_ecdsa_len])
            .unwrap()
            .iter::<SignatureContainer>()
            .next()
            .unwrap();
        assert_eq!(
            verify_sigc_with_crypto(&MockCrypto, msg, &bad_ecdsa_sigc),
            Err(ValidationError::InvalidEcdsaSignature)
        );

        let mut sigc_buf2 = [0u32; 1500];
        let bad_mldsa_len = build_hybrid_sigc(&mut sigc_buf2, false, true);
        let bad_mldsa_sigc = TlvData::overlay_bytes(&sigc_buf2.as_bytes()[..bad_mldsa_len])
            .unwrap()
            .iter::<SignatureContainer>()
            .next()
            .unwrap();
        assert_eq!(
            verify_sigc_with_crypto(&MockCrypto, msg, &bad_mldsa_sigc),
            Err(ValidationError::InvalidMldsaSignature)
        );

        struct FailingBackendCrypto;
        impl ImgDescCrypto for FailingBackendCrypto {
            fn ecdsa_p384_verify(
                &self,
                _pub_key_x: &[u8; 48],
                _pub_key_y: &[u8; 48],
                _message: &[u8],
                _sig_r: &[u8; 48],
                _sig_s: &[u8; 48],
            ) -> Result<bool, ValidationError> {
                Err(ValidationError::CryptoBackendError(0xDEAD_BEEF))
            }
            fn mldsa44_verify(
                &self,
                _pub_key: &[u8; 1312],
                _signature: &[u8; 2420],
                _message: &[u8],
            ) -> Result<bool, ValidationError> {
                Err(ValidationError::CryptoBackendError(0xDEAD_BEEF))
            }
        }
        assert_eq!(
            verify_sigc_with_crypto(&FailingBackendCrypto, msg, &bad_mldsa_sigc),
            Err(ValidationError::CryptoBackendError(0xDEAD_BEEF))
        );

        // 2b. Standalone P384, P256, and M4P2 pass structural framing but are rejected with
        //     UnsupportedCryptoAlgorithm in verify_sigc_with_crypto:
        let mut unsup_buf = [0u32; 1500];
        for case in 0..3 {
            let (_, mut sb) = TlvBuilder::new::<SignatureContainer>(&mut unsup_buf).unwrap();
            match case {
                0 => {
                    sb.add_in::<PublicKey, _>(|pk, pb| {
                        pk.key_domain = KeyDomain::PAYLOAD_PROD;
                        let _ = pb.add::<P384PublicMaterial>()?;
                        Ok(())
                    })
                    .unwrap();
                    sb.add_in::<Signature, _>(|_, sigb| {
                        let _ = sigb.add::<P384Signature>()?;
                        Ok(())
                    })
                    .unwrap();
                }
                1 => {
                    sb.add_in::<PublicKey, _>(|pk, pb| {
                        pk.key_domain = KeyDomain::PAYLOAD_PROD;
                        let _ = pb.add::<P256PublicMaterial>()?;
                        Ok(())
                    })
                    .unwrap();
                    sb.add_in::<Signature, _>(|_, sigb| {
                        let _ = sigb.add::<P256Signature>()?;
                        Ok(())
                    })
                    .unwrap();
                }
                _ => {
                    sb.add_in::<PublicKey, _>(|pk, pb| {
                        pk.key_domain = KeyDomain::PAYLOAD_PROD;
                        let _ = pb.add::<HybridP256MlDsa44PublicMaterial>()?;
                        Ok(())
                    })
                    .unwrap();
                    sb.add_in::<Signature, _>(|_, sigb| {
                        let _ = sigb.add::<HybridP256MlDsa44Signature>()?;
                        Ok(())
                    })
                    .unwrap();
                }
            }
            let bytes = sb.finish().into_bytes(&unsup_buf).unwrap();
            let sigc = parse_and_validate_sigc(bytes).unwrap();
            assert_eq!(
                verify_sigc_with_crypto(&MockCrypto, msg, &sigc),
                Err(ValidationError::UnsupportedCryptoAlgorithm)
            );
        }

        // 3. verify_imgd_sigc_with_crypto (static dispatch and wrong key_domain):
        let mut flash = [0xAAu8; 0x5000];
        flash[0x0000..0x2000].fill(0x11);
        flash[0x4000..0x5000].fill(0x22);
        let mut imgd_buf = [0u32; 256];
        let imgd_bytes = build_valid_imgd(&mut imgd_buf, &flash);
        let imgd = TlvData::overlay_bytes(imgd_bytes)
            .unwrap()
            .iter::<ImageDescriptor>()
            .next()
            .unwrap();

        let prod_pk_x = [0x33u8; 48];
        let prod_pk_y = [0x44u8; 48];
        let mut prod_imgc_buf = [0u32; 1536];
        let (prod_imgc_bytes, _) = wrap_imgc_m4p3(
            &mut prod_imgc_buf,
            imgd_bytes,
            &prod_pk_x,
            &prod_pk_y,
            &seed,
            KeyDomain::PAYLOAD_PROD,
        );
        let prod_imgc = TlvData::overlay_bytes(prod_imgc_bytes)
            .unwrap()
            .iter::<ImageDescriptorContainer>()
            .next()
            .unwrap();
        let prod_sigc = prod_imgc.signature().next().unwrap();

        verify_imgd_sigc_with_crypto(&MockCrypto, &imgd, &prod_sigc).unwrap();
        verify_imgd_sigc_with_domain(
            &MockCrypto,
            &imgd,
            &prod_sigc,
            Some(KeyDomain::PAYLOAD_PROD),
        )
        .unwrap();
        assert_eq!(
            verify_imgd_sigc_with_domain(
                &MockCrypto,
                &imgd,
                &prod_sigc,
                Some(KeyDomain::BIOS_PROD)
            ),
            Err(ValidationError::KeyDomainMismatch)
        );
        assert_eq!(
            verify_imgd_sigc_with_domain(&MockCrypto, &imgd, &prod_sigc, Some(KeyDomain::ROTR)),
            Err(ValidationError::KeyDomainMismatch)
        );

        let mut dev_imgc_buf = [0u32; 1536];
        let (dev_imgc_bytes, _) = wrap_imgc_m4p3(
            &mut dev_imgc_buf,
            imgd_bytes,
            &prod_pk_x,
            &prod_pk_y,
            &seed,
            KeyDomain::PAYLOAD_DEV,
        );
        let dev_imgc = TlvData::overlay_bytes(dev_imgc_bytes)
            .unwrap()
            .iter::<ImageDescriptorContainer>()
            .next()
            .unwrap();
        let dev_sigc = dev_imgc.signature().next().unwrap();
        assert_eq!(
            verify_imgd_sigc_with_crypto(&MockCrypto, &imgd, &dev_sigc),
            Err(ValidationError::KeyDomainMismatch)
        );
    }

    #[test]
    fn test_pkey_material_bytes_parity_all_11_variants_and_constant_time_eq_48() {
        use crypto_tlv::HybridP256SlhDsaPublicMaterial;
        use crypto_tlv::HybridP384SlhDsaPublicMaterial;
        use crypto_tlv::Rsa2048PublicMaterial;
        use crypto_tlv::Rsa3072PublicMaterial;
        use crypto_tlv::Rsa4096PublicMaterial;
        use crypto_tlv::SlhDsaPublicMaterial;

        fn check_variant<F>(add_key: F)
        where
            F: FnOnce(&mut TlvBuilder<'_>) -> Result<(), openprot_tlv::TlvError>,
        {
            let mut buf = [0u32; 512];
            let (pk, mut b) = TlvBuilder::new::<PublicKey>(&mut buf).unwrap();
            pk.key_domain = KeyDomain::PAYLOAD_PROD;
            add_key(&mut b).unwrap();
            let bytes = b.finish().into_bytes(&buf).unwrap();
            let pkey = TlvData::overlay_bytes(bytes)
                .unwrap()
                .iter::<PublicKey>()
                .next()
                .unwrap();
            let km = pkey.key_material().unwrap();
            assert_eq!(sha256(pkey_material_bytes(&km)), km.fingerprint_sha256());
        }

        // 1. P256
        check_variant(|b| {
            let k = b.add::<P256PublicMaterial>()?;
            k.x = [1, 2, 3, 4, 5, 6, 7, 8];
            k.y = [9, 10, 11, 12, 13, 14, 15, 16];
            Ok(())
        });
        // 2. SLH-DSA
        check_variant(|b| {
            b.add::<SlhDsaPublicMaterial>()?.slhdsa = [0x11; 8];
            Ok(())
        });
        // 3. ML-DSA-44
        check_variant(|b| {
            b.add::<MlDsa44PublicMaterial>()?.mldsa = [0x22; 1312];
            Ok(())
        });
        // 4. Hybrid P-256 + SLH-DSA
        check_variant(|b| {
            let k = b.add::<HybridP256SlhDsaPublicMaterial>()?;
            k.x = [0x33; 8];
            k.y = [0x44; 8];
            k.slhdsa = [0x55; 8];
            Ok(())
        });
        // 5. Hybrid P-256 + ML-DSA-44
        check_variant(|b| {
            let k = b.add::<HybridP256MlDsa44PublicMaterial>()?;
            k.x = [0x66; 8];
            k.y = [0x77; 8];
            k.mldsa = [0x88; 1312];
            Ok(())
        });
        // 6. RSA-2048
        check_variant(|b| {
            b.add::<Rsa2048PublicMaterial>()?.modulus = [0x99; 256];
            Ok(())
        });
        // 7. RSA-3072
        check_variant(|b| {
            b.add::<Rsa3072PublicMaterial>()?.modulus = [0xAA; 384];
            Ok(())
        });
        // 8. RSA-4096
        check_variant(|b| {
            b.add::<Rsa4096PublicMaterial>()?.modulus = [0xBB; 512];
            Ok(())
        });
        // 9. P384
        check_variant(|b| {
            let k = b.add::<P384PublicMaterial>()?;
            k.x = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
            k.y = [13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24];
            Ok(())
        });
        // 10. Hybrid P-384 + SLH-DSA
        check_variant(|b| {
            let k = b.add::<HybridP384SlhDsaPublicMaterial>()?;
            k.x = [0xCC; 12];
            k.y = [0xDD; 12];
            k.slhdsa = [0xEE; 8];
            Ok(())
        });
        // 11. Hybrid P-384 + ML-DSA-44
        check_variant(|b| {
            let k = b.add::<HybridP384MlDsa44PublicMaterial>()?;
            k.x = [0x12; 12];
            k.y = [0x34; 12];
            k.mldsa = [0x56; 1312];
            Ok(())
        });

        // Constant-time 48-byte digest comparison checks:
        let a = [0x5Au8; 48];
        assert!(constant_time_eq_48(&a, &a));
        for flip_idx in [0usize, 23, 47] {
            let mut b = a;
            b[flip_idx] ^= 0x01;
            assert!(!constant_time_eq_48(&a, &b));
        }
    }

    struct SliceHasher<'a>(&'a [u8]);

    impl<'a> RegionHasher for SliceHasher<'a> {
        fn verify_measurement_group<I>(
            &self,
            group: u32,
            alg: HashAlgorithm,
            expected_digest: &[u8],
            spans: I,
        ) -> Result<(), ValidationError>
        where
            I: Iterator<Item = ByteSpan>,
        {
            if alg != HashAlgorithm::Sha2_256 {
                return Err(ValidationError::UnsupportedCryptoAlgorithm);
            }
            let mut hasher = Sha256::new();
            for span in spans {
                let start = span.offset as usize;
                let end = start + span.size as usize;
                let slice = self
                    .0
                    .get(start..end)
                    .ok_or(ValidationError::FlashReadError)?;
                hasher.update(slice);
            }
            let digest = hasher.finalize();
            if digest.as_slice() == expected_digest {
                Ok(())
            } else {
                Err(ValidationError::RegionHashMismatch { group })
            }
        }
    }

    #[test]
    fn test_deferred_only_measurements_and_write_protected_spans() {
        let mut flash = [0xAAu8; 0x5000];
        flash[0x0000..0x2000].fill(0x11);
        flash[0x4000..0x5000].fill(0x22);

        let mut imgd_buf = [0u32; 256];
        let imgd_bytes = build_valid_imgd(&mut imgd_buf, &flash);
        let validator = TestValidator {
            expected_offset: Some(0x2000),
            flash_size: Some(0x5000),
        };
        let imgd = validator
            .parse_and_validate_descriptor(imgd_bytes, None)
            .unwrap();

        // 1. write_protected_spans yields only REGNs with write_protect = true in order:
        let mut wp_iter = write_protected_spans(&imgd);
        assert_eq!(
            wp_iter.next(),
            Some(ByteSpan {
                offset: 0x0000,
                size: 0x2000,
            })
        );
        assert_eq!(
            wp_iter.next(),
            Some(ByteSpan {
                offset: 0x2000,
                size: 0x2000,
            })
        );
        assert_eq!(wp_iter.next(), None);

        // 2. MeasurementScope::DeferredOnly skips immediate group 1 and checks deferred group 2:
        // Corrupt immediate boot region (group 1) -> DeferredOnly succeeds, BootImmediateOnly fails:
        flash[0x0000] ^= 0xFF;
        let hasher_bad_boot = SliceHasher(&flash);
        assert_eq!(
            verify_all_measurements(&imgd, &hasher_bad_boot, MeasurementScope::DeferredOnly),
            Ok(1)
        );
        assert_eq!(
            verify_all_measurements(&imgd, &hasher_bad_boot, MeasurementScope::BootImmediateOnly),
            Err(ValidationError::RegionHashMismatch { group: 1 })
        );

        // Restore boot region and corrupt deferred region (group 2) -> DeferredOnly fails, BootImmediateOnly succeeds:
        flash[0x0000] ^= 0xFF;
        flash[0x4000] ^= 0xFF;
        let hasher_bad_deferred = SliceHasher(&flash);
        assert_eq!(
            verify_all_measurements(
                &imgd,
                &hasher_bad_deferred,
                MeasurementScope::BootImmediateOnly,
            ),
            Ok(1)
        );
        assert_eq!(
            verify_all_measurements(&imgd, &hasher_bad_deferred, MeasurementScope::DeferredOnly),
            Err(ValidationError::RegionHashMismatch { group: 2 })
        );

        // Restore deferred region -> All verifies both groups (2):
        flash[0x4000] ^= 0xFF;
        let hasher_ok = SliceHasher(&flash);
        assert_eq!(
            verify_all_measurements(&imgd, &hasher_ok, MeasurementScope::All),
            Ok(2)
        );

        // 3. BootImmediateOnly fails closed when zero boot-immediate groups exist
        //    (both all-deferred and zero-MEAS descriptors):
        let mut def_only_buf = [0u32; 256];
        let (def_imgd, mut db) = TlvBuilder::new::<ImageDescriptor>(&mut def_only_buf).unwrap();
        def_imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        def_imgd.descriptor_offset = 0x2000;
        db.add_in::<PayloadVersion, _>(|vers, _| {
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
        *db.add::<Region>().unwrap() = Region {
            name: *b"IMGDESC\0",
            offset: 0x2000,
            size: 0x2000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new(),
        };
        *db.add::<Region>().unwrap() = Region {
            name: *b"DEFONLY\0",
            offset: 0x4000,
            size: 0x1000,
            measurement_group: 2,
            version: 1,
            flags: RegionFlags::new()
                .with_measure(true)
                .with_measure_deferred(true),
        };
        let def_digest = sha256(&flash[0x4000..0x5000]);
        db.add_in::<Measurement, _>(|m, mb| {
            m.measurement_group = 2;
            mb.add::<Sha2_256Digest>()?.data = def_digest;
            Ok(())
        })
        .unwrap();
        let def_bytes = db.finish().into_bytes(&def_only_buf).unwrap();
        let def_item = TlvData::overlay_bytes(def_bytes)
            .unwrap()
            .iter::<ImageDescriptor>()
            .next()
            .unwrap();
        assert_eq!(
            verify_all_measurements(&def_item, &hasher_ok, MeasurementScope::DeferredOnly),
            Ok(1)
        );
        assert_eq!(
            verify_all_measurements(&def_item, &hasher_ok, MeasurementScope::All),
            Ok(1)
        );
        assert_eq!(
            verify_all_measurements(&def_item, &hasher_ok, MeasurementScope::BootImmediateOnly),
            Err(ValidationError::MissingMeasurementDigest { group: 0 })
        );

        let mut no_meas_buf = [0u32; 256];
        let (nm_imgd, mut nb) = TlvBuilder::new::<ImageDescriptor>(&mut no_meas_buf).unwrap();
        nm_imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        nm_imgd.descriptor_offset = 0x2000;
        nb.add_in::<PayloadVersion, _>(|vers, _| {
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
        *nb.add::<Region>().unwrap() = Region {
            name: *b"IMGDESC\0",
            offset: 0x2000,
            size: 0x2000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new(),
        };
        let nm_bytes = nb.finish().into_bytes(&no_meas_buf).unwrap();
        let nm_item = TlvData::overlay_bytes(nm_bytes)
            .unwrap()
            .iter::<ImageDescriptor>()
            .next()
            .unwrap();
        assert_eq!(
            verify_all_measurements(&nm_item, &hasher_ok, MeasurementScope::All),
            Ok(0)
        );
        assert_eq!(
            verify_all_measurements(&nm_item, &hasher_ok, MeasurementScope::DeferredOnly),
            Ok(0)
        );
        assert_eq!(
            verify_all_measurements(&nm_item, &hasher_ok, MeasurementScope::BootImmediateOnly),
            Err(ValidationError::MissingMeasurementDigest { group: 0 })
        );
    }

    #[test]
    fn test_forward_compat_regn_oneof_p384_and_embedded_pkey() {
        use crypto_tlv::HybridP384MlDsa44Fingerprint;
        use crypto_tlv::HybridP384MlDsa44PublicMaterial;
        use crypto_tlv::HybridP384MlDsa44Signature;
        use crypto_tlv::HybridP384SlhDsaFingerprint;
        use crypto_tlv::HybridP384SlhDsaPublicMaterial;
        use crypto_tlv::HybridP384SlhDsaSignature;
        use crypto_tlv::P384Fingerprint;
        use crypto_tlv::P384PublicMaterial;
        use crypto_tlv::P384Signature;
        use crypto_tlv::Sha2_384Digest;
        use crypto_tlv::Sha2_512Digest;

        let opts = ValidationOptions::for_flash(0x1_0000, 0x4_0000);
        let eg_opts = ValidationOptions::earlgrey_for_flash(0x1_0000, 0x4_0000);
        assert_eq!(opts.expected_descriptor_offset, Some(0x1_0000));
        assert_eq!(opts.flash_size, Some(0x4_0000));
        assert_eq!(eg_opts.max_imgd_bytes, Some(MAX_FIRMWARE_IMGD_SIZE_BYTES));
        assert_eq!(eg_opts.expected_descriptor_offset, Some(0x1_0000));

        // 1. REGN with trailing extension bytes (zero-padded) accepted; non-zero padding rejected;
        //    padding flag on unextended REGN rejected.
        let build_imgd_with_regn_ext =
            |ext_flags_word: u32, ext_payload: u32, add_ext: bool| -> ([u32; 256], usize) {
                let mut buf = [0u32; 256];
                let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(&mut buf).unwrap();
                imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
                imgd.descriptor_offset = 0x1_0000;
                b.add_in::<PayloadVersion, _>(|vers, vb| {
                    vers.security_version = 1;
                    vers.image_vendor = ImageVendor {
                        name: *b"GOOGLE\0\0",
                    };
                    vers.image_family = ImageFamily {
                        name: *b"FAM1\0\0\0\0",
                    };
                    vers.image_domain = ImageDomain::PROD;
                    let _ = vb.add_with_ext::<ImageVersion>(b"1.0.0")?;
                    Ok(())
                })
                .unwrap();
                let mut reg_buf = [0u32; 16];
                reg_buf[0] = Region::TAG;
                reg_buf[1] = if add_ext {
                    8 | ext_flags_word
                } else {
                    7 | ext_flags_word
                };
                reg_buf[2..4]
                    .as_mut_bytes()
                    .copy_from_slice(b"DESC\0\0\0\0");
                reg_buf[4] = 0x1_0000;
                reg_buf[5] = 0x1_0000;
                let reg_words = if add_ext {
                    reg_buf[9] = ext_payload;
                    10
                } else {
                    9
                };
                let prefix_len = b.finish().into_bytes(&buf).unwrap().len() / 4;
                buf[prefix_len..prefix_len + reg_words].copy_from_slice(&reg_buf[..reg_words]);
                buf[1] += reg_words as u32;
                (buf, (prefix_len + reg_words) * 4)
            };

        let (ext_ok, ext_ok_len) = build_imgd_with_regn_ext(0x0100_0000, 0x0011_2233, true);
        assert!(
            parse_and_validate_imgd_with_options(&ext_ok.as_bytes()[..ext_ok_len], &opts, None)
                .is_ok()
        );
        let (ext_bad_pad, ext_bad_pad_len) =
            build_imgd_with_regn_ext(0x0100_0000, 0xFF11_2233, true);
        assert_eq!(
            parse_and_validate_imgd_with_options(
                &ext_bad_pad.as_bytes()[..ext_bad_pad_len],
                &opts,
                None
            )
            .err(),
            Some(ValidationError::NonZeroPaddingBytes)
        );
        let (no_ext_pad_flag, no_ext_pad_flag_len) =
            build_imgd_with_regn_ext(0x0100_0000, 0, false);
        assert_eq!(
            parse_and_validate_imgd_with_options(
                &no_ext_pad_flag.as_bytes()[..no_ext_pad_flag_len],
                &opts,
                None
            )
            .err(),
            Some(ValidationError::NonZeroReservedOrFlags)
        );

        // 2. Embedded IMGD PublicKey with unknown key material accepted when key_domain != UNSPECIFIED,
        //    rejected when key_domain == UNSPECIFIED.
        for (domain, expect_ok) in [
            (KeyDomain::PAYLOAD_PROD, true),
            (KeyDomain::UNSPECIFIED, false),
        ] {
            let mut buf = [0u32; 256];
            let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(&mut buf).unwrap();
            imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
            imgd.descriptor_offset = 0x1_0000;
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
                name: *b"DESC\0\0\0\0",
                offset: 0x1_0000,
                size: 0x1_0000,
                measurement_group: 0,
                version: 1,
                flags: RegionFlags::new(),
            };
            let prefix_w = b.finish().into_bytes(&buf).unwrap().len() / 4;
            buf[prefix_w] = PublicKey::TAG;
            buf[prefix_w + 1] = 4; // key_domain (1w) + UNKN (3w)
            buf[prefix_w + 2] = domain.0;
            buf[prefix_w + 3] = u32::from_le_bytes(*b"FUTK");
            buf[prefix_w + 4] = 1;
            buf[prefix_w + 5] = 0x1234_5678;
            buf[1] += 6;
            let total_bytes = (prefix_w + 6) * 4;
            let res =
                parse_and_validate_imgd_with_options(&buf.as_bytes()[..total_bytes], &opts, None);
            if expect_ok {
                assert_eq!(res.err(), None);
            } else {
                assert_eq!(res.err(), Some(ValidationError::InvalidEmbeddedPublicKey));
            }
        }

        // 3. MEAS forward compatibility: 1 unknown only -> MissingMeasurementDigest,
        //    1 known + 1 unknown -> Ok, 2 known -> MalformedTlvStream, >64 unknown -> MalformedTlvStream.
        let mut meas_unk_only = [0u32; 6];
        meas_unk_only[0] = Measurement::TAG;
        meas_unk_only[1] = 4;
        meas_unk_only[2] = 7;
        meas_unk_only[3] = u32::from_le_bytes(*b"FUTD");
        meas_unk_only[4] = 1;
        let mi = TlvData::overlay(&meas_unk_only)
            .iter::<Measurement>()
            .next()
            .unwrap();
        assert_eq!(
            validate_meas_item(&mi),
            Err(ValidationError::MissingMeasurementDigest { group: 7 })
        );

        let mut meas_known_plus_unk = [0u32; 16];
        meas_known_plus_unk[0] = Measurement::TAG;
        meas_known_plus_unk[1] = 14;
        meas_known_plus_unk[2] = 7;
        meas_known_plus_unk[3] = Sha2_256Digest::TAG;
        meas_known_plus_unk[4] = 8;
        meas_known_plus_unk[13] = u32::from_le_bytes(*b"FUTD");
        meas_known_plus_unk[14] = 1;
        let mi = TlvData::overlay(&meas_known_plus_unk)
            .iter::<Measurement>()
            .next()
            .unwrap();
        assert!(validate_meas_item(&mi).is_ok());

        let mut meas_many_unk = [0u32; 300];
        meas_many_unk[0] = Measurement::TAG;
        meas_many_unk[2] = 7;
        let mut cur = 3usize;
        for _ in 0..(MAX_UNKNOWN_CHILDREN + 1) {
            meas_many_unk[cur] = u32::from_le_bytes(*b"FUTD");
            meas_many_unk[cur + 1] = 1;
            cur += 3;
        }
        meas_many_unk[1] = (cur - 2) as u32;
        let mi = TlvData::overlay(&meas_many_unk[..cur])
            .iter::<Measurement>()
            .next()
            .unwrap();
        assert_eq!(
            validate_meas_item(&mi),
            Err(ValidationError::MalformedTlvStream)
        );

        // 4. PKEY / SIGN forward compatibility: 1 unknown accepted, 2 known rejected, >64 unknown rejected.
        let mut pkey_unk = [0u32; 6];
        pkey_unk[0] = PublicKey::TAG;
        pkey_unk[1] = 4;
        pkey_unk[2] = KeyDomain::PAYLOAD_PROD.0;
        pkey_unk[3] = u32::from_le_bytes(*b"FUTK");
        pkey_unk[4] = 1;
        let pk = TlvData::overlay(&pkey_unk)
            .iter::<PublicKey>()
            .next()
            .unwrap();
        assert!(validate_pkey_item(&pk).is_ok());

        let mut pkey_two_known = [0u32; 39];
        pkey_two_known[0] = PublicKey::TAG;
        pkey_two_known[1] = 37;
        pkey_two_known[2] = KeyDomain::PAYLOAD_PROD.0;
        pkey_two_known[3] = P256PublicMaterial::TAG;
        pkey_two_known[4] = 16;
        pkey_two_known[21] = P256PublicMaterial::TAG;
        pkey_two_known[22] = 16;
        let pk = TlvData::overlay(&pkey_two_known)
            .iter::<PublicKey>()
            .next()
            .unwrap();
        assert_eq!(
            validate_pkey_item(&pk),
            Err(ValidationError::MalformedTlvStream)
        );

        let mut pkey_many_unk = [0u32; 300];
        pkey_many_unk[0] = PublicKey::TAG;
        pkey_many_unk[2] = KeyDomain::PAYLOAD_PROD.0;
        let mut cur = 3usize;
        for _ in 0..(MAX_UNKNOWN_CHILDREN + 1) {
            pkey_many_unk[cur] = u32::from_le_bytes(*b"FUTK");
            pkey_many_unk[cur + 1] = 1;
            cur += 3;
        }
        pkey_many_unk[1] = (cur - 2) as u32;
        let pk = TlvData::overlay(&pkey_many_unk[..cur])
            .iter::<PublicKey>()
            .next()
            .unwrap();
        assert_eq!(
            validate_pkey_item(&pk),
            Err(ValidationError::MalformedTlvStream)
        );

        let mut sign_unk = [0u32; 5];
        sign_unk[0] = Signature::TAG;
        sign_unk[1] = 3;
        sign_unk[2] = u32::from_le_bytes(*b"FUTS");
        sign_unk[3] = 1;
        let sg = TlvData::overlay(&sign_unk)
            .iter::<Signature>()
            .next()
            .unwrap();
        assert!(validate_sign_item(&sg).is_ok());

        let mut sign_two_known = [0u32; 38];
        sign_two_known[0] = Signature::TAG;
        sign_two_known[1] = 36;
        sign_two_known[2] = P256Signature::TAG;
        sign_two_known[3] = 16;
        sign_two_known[20] = P256Signature::TAG;
        sign_two_known[21] = 16;
        let sg = TlvData::overlay(&sign_two_known)
            .iter::<Signature>()
            .next()
            .unwrap();
        assert_eq!(
            validate_sign_item(&sg),
            Err(ValidationError::MalformedTlvStream)
        );

        let mut sign_many_unk = [0u32; 300];
        sign_many_unk[0] = Signature::TAG;
        let mut cur = 2usize;
        for _ in 0..(MAX_UNKNOWN_CHILDREN + 1) {
            sign_many_unk[cur] = u32::from_le_bytes(*b"FUTS");
            sign_many_unk[cur + 1] = 1;
            cur += 3;
        }
        sign_many_unk[1] = (cur - 2) as u32;
        let sg = TlvData::overlay(&sign_many_unk[..cur])
            .iter::<Signature>()
            .next()
            .unwrap();
        assert_eq!(
            validate_sign_item(&sg),
            Err(ValidationError::MalformedTlvStream)
        );

        // 5. P-384 / H+S3 / M4P3 wrong-size rejection in PKEY, SIGN, and KROT KFIP.
        for (tag, bad_words) in [
            (P384PublicMaterial::TAG, 23u16),
            (HybridP384SlhDsaPublicMaterial::TAG, 31u16),
            (HybridP384MlDsa44PublicMaterial::TAG, 359u16),
        ] {
            let mut buf = [0u32; 400];
            buf[0] = PublicKey::TAG;
            buf[1] = 1 + 2 + u32::from(bad_words);
            buf[2] = KeyDomain::PAYLOAD_PROD.0;
            buf[3] = tag;
            buf[4] = u32::from(bad_words);
            let total = 2 + buf[1] as usize;
            let pk = TlvData::overlay(&buf[..total])
                .iter::<PublicKey>()
                .next()
                .unwrap();
            assert_eq!(
                validate_pkey_item(&pk),
                Err(ValidationError::MalformedTlvStream)
            );
        }
        for (tag, bad_words) in [
            (P384Signature::TAG, 23u16),
            (HybridP384SlhDsaSignature::TAG, 100u16),
            (HybridP384MlDsa44Signature::TAG, 100u16),
        ] {
            let mut buf = [0u32; 120];
            buf[0] = Signature::TAG;
            buf[1] = 2 + u32::from(bad_words);
            buf[2] = tag;
            buf[3] = u32::from(bad_words);
            let total = 2 + buf[1] as usize;
            let sg = TlvData::overlay(&buf[..total])
                .iter::<Signature>()
                .next()
                .unwrap();
            assert_eq!(
                validate_sign_item(&sg),
                Err(ValidationError::MalformedTlvStream)
            );
        }
        for tag in [
            P384Fingerprint::TAG,
            HybridP384SlhDsaFingerprint::TAG,
            HybridP384MlDsa44Fingerprint::TAG,
        ] {
            let mut buf = [0u32; 20];
            buf[0] = KeyRotationRecord::TAG;
            buf[1] = 5 + 2 + 1 + 2 + 2; // raw non-digest payload inside alg container
            buf[2] = 2;
            buf[3..5].as_mut_bytes().copy_from_slice(b"GOOGLE\0\0");
            buf[5..7].as_mut_bytes().copy_from_slice(b"FAM1\0\0\0\0");
            buf[7] = KeyFingerprint::TAG;
            buf[8] = 5;
            buf[9] = KeyDomain::PAYLOAD_PROD.0;
            buf[10] = tag;
            buf[11] = 2;
            let krot = TlvData::overlay(&buf[..14])
                .iter::<KeyRotationRecord>()
                .next()
                .unwrap();
            assert_eq!(
                validate_krot_structure(&krot),
                Err(ValidationError::MalformedTlvStream)
            );
        }

        // 6. KROT KFIP and IDDG forward compatibility and IDDG Sha2_512 treated as unknown child.
        let mut krot_unk_kfip = [0u32; 20];
        krot_unk_kfip[0] = KeyRotationRecord::TAG;
        krot_unk_kfip[1] = 5 + 2 + 4;
        krot_unk_kfip[2] = 2;
        krot_unk_kfip[3..5]
            .as_mut_bytes()
            .copy_from_slice(b"GOOGLE\0\0");
        krot_unk_kfip[5..7]
            .as_mut_bytes()
            .copy_from_slice(b"FAM1\0\0\0\0");
        krot_unk_kfip[7] = KeyFingerprint::TAG;
        krot_unk_kfip[8] = 4;
        krot_unk_kfip[9] = KeyDomain::PAYLOAD_PROD.0;
        krot_unk_kfip[10] = u32::from_le_bytes(*b"FUTK");
        krot_unk_kfip[11] = 1;
        let krot = TlvData::overlay(&krot_unk_kfip[..13])
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        assert!(validate_krot_structure(&krot).is_ok());

        // IDDG with Sha2_256 + Sha2_512 (Sha2_512 is unknown extension child, not a known IDDG arm):
        let mut krot_iddg_512 = [0u32; 40];
        krot_iddg_512[0] = KeyRotationRecord::TAG;
        krot_iddg_512[2] = 2;
        krot_iddg_512[3..5]
            .as_mut_bytes()
            .copy_from_slice(b"GOOGLE\0\0");
        krot_iddg_512[5..7]
            .as_mut_bytes()
            .copy_from_slice(b"FAM1\0\0\0\0");
        krot_iddg_512[7] = ImgDescriptorDigest::TAG;
        krot_iddg_512[8] = 10 + 18; // SH22 (10w) + SH25 (18w)
        krot_iddg_512[9] = Sha2_256Digest::TAG;
        krot_iddg_512[10] = 8;
        krot_iddg_512[19] = Sha2_512Digest::TAG;
        krot_iddg_512[20] = 16;
        krot_iddg_512[1] = 5 + 2 + 28;
        let krot = TlvData::overlay(&krot_iddg_512[..37])
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        assert!(validate_krot_structure(&krot).is_ok());

        // IDDG with Sha2_256 + Sha2_384 (2 known arms) must be rejected:
        let mut krot_iddg_two = [0u32; 40];
        krot_iddg_two[0] = KeyRotationRecord::TAG;
        krot_iddg_two[2] = 2;
        krot_iddg_two[3..5]
            .as_mut_bytes()
            .copy_from_slice(b"GOOGLE\0\0");
        krot_iddg_two[5..7]
            .as_mut_bytes()
            .copy_from_slice(b"FAM1\0\0\0\0");
        krot_iddg_two[7] = ImgDescriptorDigest::TAG;
        krot_iddg_two[8] = 10 + 14; // SH22 (10w) + SH23 (14w)
        krot_iddg_two[9] = Sha2_256Digest::TAG;
        krot_iddg_two[10] = 8;
        krot_iddg_two[19] = Sha2_384Digest::TAG;
        krot_iddg_two[20] = 12;
        krot_iddg_two[1] = 5 + 2 + 24;
        let krot = TlvData::overlay(&krot_iddg_two[..33])
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        assert_eq!(
            validate_krot_structure(&krot),
            Err(ValidationError::MalformedTlvStream)
        );

        // 7. Invalid alignments return InvalidValidationOptions; imgc_total_len == Some(0) returns MalformedTlvStream.
        let (ok_imgd, ok_len) = build_imgd_with_regn_ext(0, 0, false);
        let mut bad_align = opts;
        bad_align.region_alignment = 3;
        assert_eq!(
            parse_and_validate_imgd_with_options(&ok_imgd.as_bytes()[..ok_len], &bad_align, None)
                .err(),
            Some(ValidationError::InvalidValidationOptions)
        );
        assert_eq!(
            parse_and_validate_imgd_with_options(&ok_imgd.as_bytes()[..ok_len], &opts, Some(0))
                .err(),
            Some(ValidationError::MalformedTlvStream)
        );

        // 8. IMGD > 64 unknown children rejected; exactly 64 accepted.
        for (unk_n, expect_ok) in [
            (MAX_UNKNOWN_CHILDREN, true),
            (MAX_UNKNOWN_CHILDREN + 1, false),
        ] {
            let mut buf = [0u32; 512];
            let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(&mut buf).unwrap();
            imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
            imgd.descriptor_offset = 0x1_0000;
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
                name: *b"DESC\0\0\0\0",
                offset: 0x1_0000,
                size: 0x1_0000,
                measurement_group: 0,
                version: 1,
                flags: RegionFlags::new(),
            };
            let mut cur = b.finish().into_bytes(&buf).unwrap().len() / 4;
            for _ in 0..unk_n {
                buf[cur] = u32::from_le_bytes(*b"UNKN");
                buf[cur + 1] = 1;
                cur += 3;
            }
            buf[1] = (cur - 2) as u32;
            let res = parse_and_validate_imgd_with_options(&buf.as_bytes()[..cur * 4], &opts, None);
            if expect_ok {
                assert_eq!(res.err(), None, "unexpected error at {unk_n}");
            } else {
                assert_eq!(res.err(), Some(ValidationError::MalformedTlvStream));
            }
        }

        // 9. verify_all_measurements rejects mixed measure_deferred and empty group.
        let mut mixed_def_buf = [0u32; 256];
        let (imgd, mut mb) = TlvBuilder::new::<ImageDescriptor>(&mut mixed_def_buf).unwrap();
        imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = 0x1_0000;
        *mb.add::<Region>().unwrap() = Region {
            name: *b"REG1\0\0\0\0",
            offset: 0,
            size: 0x1000,
            measurement_group: 1,
            version: 1,
            flags: RegionFlags::new().with_measure(true),
        };
        *mb.add::<Region>().unwrap() = Region {
            name: *b"REG2\0\0\0\0",
            offset: 0x1000,
            size: 0x1000,
            measurement_group: 1,
            version: 1,
            flags: RegionFlags::new()
                .with_measure(true)
                .with_measure_deferred(true),
        };
        mb.add_in::<Measurement, _>(|m, b| {
            m.measurement_group = 1;
            let _ = b.add::<Sha2_256Digest>()?;
            Ok(())
        })
        .unwrap();
        let mixed_def_bytes = mb.finish().into_bytes(&mixed_def_buf).unwrap();
        let mixed_def_imgd = TlvData::overlay_bytes(mixed_def_bytes)
            .unwrap()
            .iter::<ImageDescriptor>()
            .next()
            .unwrap();
        let dummy_flash = [0u8; 0x2000];
        assert_eq!(
            verify_all_measurements(
                &mixed_def_imgd,
                &SliceHasher(&dummy_flash),
                MeasurementScope::All
            ),
            Err(ValidationError::InconsistentDeferredFlagInGroup { group: 1 })
        );

        let mut empty_grp_buf = [0u32; 128];
        let (imgd, mut eb) = TlvBuilder::new::<ImageDescriptor>(&mut empty_grp_buf).unwrap();
        imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = 0x1_0000;
        eb.add_in::<Measurement, _>(|m, b| {
            m.measurement_group = 9;
            let _ = b.add::<Sha2_256Digest>()?;
            Ok(())
        })
        .unwrap();
        let empty_grp_bytes = eb.finish().into_bytes(&empty_grp_buf).unwrap();
        let empty_grp_imgd = TlvData::overlay_bytes(empty_grp_bytes)
            .unwrap()
            .iter::<ImageDescriptor>()
            .next()
            .unwrap();
        assert_eq!(
            verify_all_measurements(
                &empty_grp_imgd,
                &SliceHasher(&dummy_flash),
                MeasurementScope::All
            ),
            Err(ValidationError::MeasurementGroupMismatch { group: 9 })
        );

        // 10. ValidationError Display + core::error::Error smoke test (no_std).
        struct BufWriter {
            buf: [u8; 128],
            len: usize,
        }
        impl core::fmt::Write for BufWriter {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let bytes = s.as_bytes();
                let end = self.len.checked_add(bytes.len()).ok_or(core::fmt::Error)?;
                let dst = self.buf.get_mut(self.len..end).ok_or(core::fmt::Error)?;
                dst.copy_from_slice(bytes);
                self.len = end;
                Ok(())
            }
        }
        fn check_error_trait(e: &dyn core::error::Error, expected: &str) {
            use core::fmt::Write;
            let mut w = BufWriter {
                buf: [0u8; 128],
                len: 0,
            };
            write!(&mut w, "{e}").unwrap();
            assert_eq!(&w.buf[..w.len], expected.as_bytes());
        }
        check_error_trait(
            &ValidationError::WorkBufferTooSmall,
            "work buffer too small",
        );
        check_error_trait(
            &ValidationError::InvalidValidationOptions,
            "invalid validation options",
        );
        check_error_trait(
            &ValidationError::DescriptorOffsetMismatch { actual: 0x1000 },
            "descriptor offset mismatch (actual=0x1000)",
        );
        check_error_trait(
            &ValidationError::UnalignedRegion { index: 2 },
            "unaligned region at index 2",
        );
        check_error_trait(
            &ValidationError::RegionOverlap {
                index_a: 1,
                index_b: 3,
            },
            "overlapping regions at indices 1 and 3",
        );
        check_error_trait(
            &ValidationError::CryptoBackendError(2),
            "crypto backend error (2)",
        );
    }

    #[test]
    fn test_sigc_p384_unknown_forward_compat_and_krr_structural_bounds() {
        use crypto_tlv::HybridP384MlDsa44PublicMaterial;
        use crypto_tlv::HybridP384MlDsa44Signature;
        use crypto_tlv::HybridP384SlhDsaPublicMaterial;
        use crypto_tlv::HybridP384SlhDsaSignature;
        use crypto_tlv::Kmac256Seal;
        use crypto_tlv::P384PublicMaterial;
        use crypto_tlv::P384Signature;
        use crypto_tlv::Rsa2048PublicMaterial;
        use crypto_tlv::Sha3_256Digest;
        use key_rotation_tlv::KRSeal;
        use key_rotation_tlv::LegacyImageFamily;
        use key_rotation_tlv::SealedDescriptor;
        use key_rotation_tlv::SignedDescriptor;

        assert!(core::mem::size_of::<ValidationError>() <= 8);

        // 1. validate_sigc_structure accepts matching P384, H+S3, P256, M4P2, and unknown
        //    (FUTK, FUTS), while verify_sigc_with_crypto returns UnsupportedCryptoAlgorithm.
        //    M4P3 also passes validate_sigc_structure and invokes ECDSA P-384 verification.
        let mut sigc_buf = [0u32; 4096];
        let build_and_check_sigc =
            |buf: &mut [u32],
             add_pk: &dyn Fn(&mut TlvBuilder<'_>) -> Result<(), openprot_tlv::TlvError>,
             add_sig: &dyn Fn(&mut TlvBuilder<'_>) -> Result<(), openprot_tlv::TlvError>,
             expected_verify_err: ValidationError|
             -> Result<(), ValidationError> {
                let (_, mut sb) = TlvBuilder::new::<SignatureContainer>(buf).unwrap();
                sb.add_in::<PublicKey, _>(|pk, pb| {
                    pk.key_domain = KeyDomain::PAYLOAD_PROD;
                    add_pk(pb)
                })
                .unwrap();
                sb.add_in::<Signature, _>(|_, sigb| add_sig(sigb)).unwrap();
                let bytes = sb.finish().into_bytes(buf).unwrap();
                let sigc = parse_and_validate_sigc(bytes)?;
                assert_eq!(
                    verify_sigc_with_crypto(&MockCrypto, b"msg", &sigc),
                    Err(expected_verify_err)
                );
                Ok(())
            };

        build_and_check_sigc(
            &mut sigc_buf,
            &|pb| {
                let _ = pb.add::<P384PublicMaterial>()?;
                Ok(())
            },
            &|sb| {
                let _ = sb.add::<P384Signature>()?;
                Ok(())
            },
            ValidationError::UnsupportedCryptoAlgorithm,
        )
        .unwrap();
        build_and_check_sigc(
            &mut sigc_buf,
            &|pb| {
                let _ = pb.add::<HybridP384SlhDsaPublicMaterial>()?;
                Ok(())
            },
            &|sb| {
                let _ = sb.add::<HybridP384SlhDsaSignature>()?;
                Ok(())
            },
            ValidationError::UnsupportedCryptoAlgorithm,
        )
        .unwrap();
        build_and_check_sigc(
            &mut sigc_buf,
            &|pb| {
                let _ = pb.add::<HybridP384MlDsa44PublicMaterial>()?;
                Ok(())
            },
            &|sb| {
                let _ = sb.add::<HybridP384MlDsa44Signature>()?;
                Ok(())
            },
            ValidationError::InvalidEcdsaSignature,
        )
        .unwrap();

        // Unknown future algorithm pair (FUTK, FUTS) passes validate_sigc_structure.
        let fut_sigc: [u32; 13] = [
            SignatureContainer::TAG,
            11,
            PublicKey::TAG,
            4,
            KeyDomain::PAYLOAD_PROD.0,
            u32::from_le_bytes(*b"FUTK"),
            1,
            0x1234_5678,
            Signature::TAG,
            3,
            u32::from_le_bytes(*b"FUTS"),
            1,
            0x8765_4321,
        ];
        let parsed_fut = parse_and_validate_sigc(fut_sigc.as_bytes()).unwrap();
        assert_eq!(
            verify_sigc_with_crypto(&MockCrypto, b"msg", &parsed_fut),
            Err(ValidationError::UnsupportedCryptoAlgorithm)
        );

        // Mismatched pairs (P384 + P256, P384 + FUTS, FUTK + P256, RSA2048 + FUTS) rejected.
        let mut bad_buf = [0u32; 512];
        let (_, mut sb) = TlvBuilder::new::<SignatureContainer>(&mut bad_buf).unwrap();
        sb.add_in::<PublicKey, _>(|pk, pb| {
            pk.key_domain = KeyDomain::PAYLOAD_PROD;
            let _ = pb.add::<P384PublicMaterial>()?;
            Ok(())
        })
        .unwrap();
        sb.add_in::<Signature, _>(|_, sigb| {
            let _ = sigb.add::<P256Signature>()?;
            Ok(())
        })
        .unwrap();
        let bad_bytes = sb.finish().into_bytes(&bad_buf).unwrap();
        assert_eq!(
            parse_and_validate_sigc(bad_bytes).err(),
            Some(ValidationError::MalformedSignatureContainer)
        );

        let mixed_known_unk: [u32; 28] = {
            let mut w = [0u32; 28];
            w[0] = SignatureContainer::TAG;
            w[1] = 26;
            w[2] = PublicKey::TAG;
            w[3] = 19; // key_domain (1) + P256 (18)
            w[4] = KeyDomain::PAYLOAD_PROD.0;
            w[5] = P256PublicMaterial::TAG;
            w[6] = 16;
            w[23] = Signature::TAG;
            w[24] = 3;
            w[25] = u32::from_le_bytes(*b"FUTS");
            w[26] = 1;
            w
        };
        assert_eq!(
            parse_and_validate_sigc(mixed_known_unk.as_bytes()).err(),
            Some(ValidationError::MalformedSignatureContainer)
        );

        let mut rsa_unk = [0u32; 128];
        rsa_unk[0] = SignatureContainer::TAG;
        rsa_unk[2] = PublicKey::TAG;
        rsa_unk[3] = 1 + 2 + (core::mem::size_of::<Rsa2048PublicMaterial>() as u32 / 4);
        rsa_unk[4] = KeyDomain::PAYLOAD_PROD.0;
        rsa_unk[5] = Rsa2048PublicMaterial::TAG;
        rsa_unk[6] = core::mem::size_of::<Rsa2048PublicMaterial>() as u32 / 4;
        let sign_pos = 2 + 2 + rsa_unk[3] as usize;
        rsa_unk[sign_pos] = Signature::TAG;
        rsa_unk[sign_pos + 1] = 3;
        rsa_unk[sign_pos + 2] = u32::from_le_bytes(*b"FUTS");
        rsa_unk[sign_pos + 3] = 1;
        rsa_unk[1] = (sign_pos + 5 - 2) as u32;
        assert_eq!(
            parse_and_validate_sigc(rsa_unk[..sign_pos + 5].as_bytes()).err(),
            Some(ValidationError::MalformedSignatureContainer)
        );

        // 2. KFIP accepts Sha2_256 + Sha3_256 (SHA-3 treated as unknown extension), rejects
        //    version == 0, UNSPECIFIED KFIP domain, duplicate LGIF, and >64 unknown children.
        let mut kfip_sh3 = [0u32; 40];
        kfip_sh3[0] = KeyRotationRecord::TAG;
        kfip_sh3[2] = 2;
        kfip_sh3[3..5].as_mut_bytes().copy_from_slice(b"GOOGLE\0\0");
        kfip_sh3[5..7]
            .as_mut_bytes()
            .copy_from_slice(b"FAM1\0\0\0\0");
        kfip_sh3[7] = KeyFingerprint::TAG;
        kfip_sh3[8] = 1 + 2 + 10 + 10; // key_domain + P256 hdr + SH22(10) + SH32(10)
        kfip_sh3[9] = KeyDomain::PAYLOAD_PROD.0;
        kfip_sh3[10] = P256Fingerprint::TAG;
        kfip_sh3[11] = 20;
        kfip_sh3[12] = Sha2_256Digest::TAG;
        kfip_sh3[13] = 8;
        kfip_sh3[22] = Sha3_256Digest::TAG;
        kfip_sh3[23] = 8;
        kfip_sh3[1] = 5 + 2 + kfip_sh3[8];
        let total = 2 + kfip_sh3[1] as usize;
        assert!(parse_and_validate_krr_root(kfip_sh3[..total].as_bytes()).is_ok());

        // version == 0 rejected:
        let mut krot_v0 = kfip_sh3;
        krot_v0[2] = 0;
        assert_eq!(
            parse_and_validate_krr_root(krot_v0[..total].as_bytes()).err(),
            Some(ValidationError::MalformedTlvStream)
        );

        // KFIP.key_domain == UNSPECIFIED rejected:
        let mut krot_unspec = kfip_sh3;
        krot_unspec[9] = KeyDomain::UNSPECIFIED.0;
        assert_eq!(
            parse_and_validate_krr_root(krot_unspec[..total].as_bytes()).err(),
            Some(ValidationError::MalformedTlvStream)
        );

        // Duplicate LGIF rejected:
        let mut dup_lgif = [0u32; 32];
        let (k, mut kb) = TlvBuilder::new::<KeyRotationRecord>(&mut dup_lgif).unwrap();
        k.version = 1;
        k.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        k.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        kb.add::<LegacyImageFamily>().unwrap().family = 1;
        kb.add::<LegacyImageFamily>().unwrap().family = 2;
        let dup_lgif_bytes = kb.finish().into_bytes(&dup_lgif).unwrap();
        assert_eq!(
            parse_and_validate_krr_root(dup_lgif_bytes).err(),
            Some(ValidationError::MalformedTlvStream)
        );

        // 3. KRSL structural validation: missing SEAL, SEAL before KROT, duplicate SEAL,
        //    bad Kmac256Seal size, empty SEAL, and valid KRSL.
        let mut valid_krot_buf = [0u32; 32];
        let (vk, vkb) = TlvBuilder::new::<KeyRotationRecord>(&mut valid_krot_buf).unwrap();
        vk.version = 2;
        vk.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        vk.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        let valid_krot_bytes = vkb.finish().into_bytes(&valid_krot_buf).unwrap();
        let valid_krot = TlvData::overlay_bytes(valid_krot_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();

        // Valid KRSL (KROT + single SEAL with Kmac256Seal):
        let mut krsl_ok = [0u32; 64];
        let (_, mut sb) = TlvBuilder::new::<SealedDescriptor>(&mut krsl_ok).unwrap();
        sb.add_copy(&valid_krot).unwrap();
        sb.add_in::<KRSeal, _>(|_, b| {
            b.add::<Kmac256Seal>()?.data = [0xAAAA_AAAAu32; 8];
            Ok(())
        })
        .unwrap();
        let krsl_ok_bytes = sb.finish().into_bytes(&krsl_ok).unwrap();
        assert!(parse_and_validate_krr_root(krsl_ok_bytes).is_ok());

        // Missing SEAL rejected:
        let mut krsl_no_seal = [0u32; 64];
        let (_, mut sb) = TlvBuilder::new::<SealedDescriptor>(&mut krsl_no_seal).unwrap();
        sb.add_copy(&valid_krot).unwrap();
        let krsl_no_seal_bytes = sb.finish().into_bytes(&krsl_no_seal).unwrap();
        assert_eq!(
            parse_and_validate_krr_root(krsl_no_seal_bytes).err(),
            Some(ValidationError::MalformedTlvStream)
        );

        // SEAL before KROT rejected:
        let mut krsl_reordered = [0u32; 64];
        let (_, mut sb) = TlvBuilder::new::<SealedDescriptor>(&mut krsl_reordered).unwrap();
        sb.add_in::<KRSeal, _>(|_, b| {
            b.add::<Kmac256Seal>()?.data = [0xAAAA_AAAAu32; 8];
            Ok(())
        })
        .unwrap();
        sb.add_copy(&valid_krot).unwrap();
        let krsl_reordered_bytes = sb.finish().into_bytes(&krsl_reordered).unwrap();
        assert_eq!(
            parse_and_validate_krr_root(krsl_reordered_bytes).err(),
            Some(ValidationError::MalformedTlvStream)
        );

        // Duplicate SEAL rejected:
        let mut krsl_dup_seal = [0u32; 64];
        let (_, mut sb) = TlvBuilder::new::<SealedDescriptor>(&mut krsl_dup_seal).unwrap();
        sb.add_copy(&valid_krot).unwrap();
        for _ in 0..2 {
            sb.add_in::<KRSeal, _>(|_, b| {
                b.add::<Kmac256Seal>()?.data = [0xAAAA_AAAAu32; 8];
                Ok(())
            })
            .unwrap();
        }
        let krsl_dup_bytes = sb.finish().into_bytes(&krsl_dup_seal).unwrap();
        assert_eq!(
            parse_and_validate_krr_root(krsl_dup_bytes).err(),
            Some(ValidationError::MalformedTlvStream)
        );

        // Bad Kmac256Seal length (4 words instead of 8 words) rejected:
        let mut krsl_bad_kmsl = [0u32; 64];
        let krot_w = valid_krot_bytes.len() / 4;
        krsl_bad_kmsl[0] = SealedDescriptor::TAG;
        krsl_bad_kmsl[2..2 + krot_w]
            .as_mut_bytes()
            .copy_from_slice(valid_krot_bytes);
        let seal_pos = 2 + krot_w;
        krsl_bad_kmsl[seal_pos] = KRSeal::TAG;
        krsl_bad_kmsl[seal_pos + 1] = 6; // KMSL hdr (2) + bad 4 words
        krsl_bad_kmsl[seal_pos + 2] = Kmac256Seal::TAG;
        krsl_bad_kmsl[seal_pos + 3] = 4;
        krsl_bad_kmsl[1] = (krot_w + 8) as u32;
        assert_eq!(
            parse_and_validate_krr_root(krsl_bad_kmsl[..seal_pos + 8].as_bytes()).err(),
            Some(ValidationError::MalformedTlvStream)
        );

        // 4. >MAX_UNKNOWN_CHILDREN rejected in VERS, KROT, KRSD, and KRSL.
        let mut vers_unk = [0u32; 300];
        vers_unk[0] = PayloadVersion::TAG;
        vers_unk[3..5].as_mut_bytes().copy_from_slice(b"GOOGLE\0\0");
        vers_unk[5..7]
            .as_mut_bytes()
            .copy_from_slice(b"FAM1\0\0\0\0");
        vers_unk[7] = ImageDomain::PROD.0;
        let mut cur = 10usize; // hdr(2) + PayloadVersion fixed(8)
        for _ in 0..(MAX_UNKNOWN_CHILDREN + 1) {
            vers_unk[cur] = u32::from_le_bytes(*b"UNKN");
            vers_unk[cur + 1] = 1;
            cur += 3;
        }
        vers_unk[1] = (cur - 2) as u32;
        let vers_item = TlvData::overlay(&vers_unk[..cur])
            .iter::<PayloadVersion>()
            .next()
            .unwrap();
        assert_eq!(
            validate_vers_item(&vers_item),
            Err(ValidationError::MalformedTlvStream)
        );

        let mut krot_unk = [0u32; 300];
        krot_unk[0] = KeyRotationRecord::TAG;
        krot_unk[2] = 1;
        krot_unk[3..5].as_mut_bytes().copy_from_slice(b"GOOGLE\0\0");
        krot_unk[5..7]
            .as_mut_bytes()
            .copy_from_slice(b"FAM1\0\0\0\0");
        let mut cur = 7usize;
        for _ in 0..(MAX_UNKNOWN_CHILDREN + 1) {
            krot_unk[cur] = u32::from_le_bytes(*b"UNKN");
            krot_unk[cur + 1] = 1;
            cur += 3;
        }
        krot_unk[1] = (cur - 2) as u32;
        assert_eq!(
            parse_and_validate_krr_root(krot_unk[..cur].as_bytes()).err(),
            Some(ValidationError::MalformedTlvStream)
        );

        let mut krsd_unk = [0u32; 400];
        krsd_unk[0] = SignedDescriptor::TAG;
        let mut cur = 2usize;
        krsd_unk[cur..cur + krot_w]
            .as_mut_bytes()
            .copy_from_slice(valid_krot_bytes);
        cur += krot_w;
        krsd_unk[cur..cur + fut_sigc.len()].copy_from_slice(&fut_sigc);
        cur += fut_sigc.len();
        for _ in 0..(MAX_UNKNOWN_CHILDREN + 1) {
            krsd_unk[cur] = u32::from_le_bytes(*b"UNKN");
            krsd_unk[cur + 1] = 1;
            cur += 3;
        }
        krsd_unk[1] = (cur - 2) as u32;
        assert_eq!(
            parse_and_validate_krr_root(krsd_unk[..cur].as_bytes()).err(),
            Some(ValidationError::MalformedTlvStream)
        );

        // 5. imgc_total_len smaller than IMGD + 8 bytes rejected, and unknown TLV before VERS rejected.
        let mut imgd_buf = [0u32; 256];
        let (imgd, mut b) = TlvBuilder::new::<ImageDescriptor>(&mut imgd_buf).unwrap();
        imgd.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd.descriptor_offset = 0x1_0000;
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
            name: *b"DESC\0\0\0\0",
            offset: 0x1_0000,
            size: 0x1_0000,
            measurement_group: 0,
            version: 1,
            flags: RegionFlags::new(),
        };
        let ok_imgd_bytes = b.finish().into_bytes(&imgd_buf).unwrap();
        let too_small_imgc = ok_imgd_bytes.len() as u32; // missing +8 IMGC header
        assert_eq!(
            parse_and_validate_imgd_with_options(
                ok_imgd_bytes,
                &ValidationOptions::default(),
                Some(too_small_imgc),
            )
            .err(),
            Some(ValidationError::MalformedTlvStream)
        );

        // Unknown sub-TLV before VERS inside IMGD rejected with OutOfOrderOrInterleavedSubTlv:
        let ok_w = ok_imgd_bytes.len() / 4;
        let mut unk_first = [0u32; 256];
        // Copy IMGD header + fixed fields (7 words = 2 hdr + 5 data)
        unk_first[..7].copy_from_slice(&imgd_buf[..7]);
        unk_first[7] = u32::from_le_bytes(*b"UNKN");
        unk_first[8] = 1;
        unk_first[9] = 0;
        let tail_w = ok_w - 7;
        unk_first[10..10 + tail_w].copy_from_slice(&imgd_buf[7..ok_w]);
        unk_first[1] = (5 + 3 + tail_w) as u32;
        assert_eq!(
            parse_and_validate_imgd_with_options(
                unk_first[..10 + tail_w].as_bytes(),
                &ValidationOptions::default(),
                None,
            )
            .err(),
            Some(ValidationError::OutOfOrderOrInterleavedSubTlv)
        );
    }

    struct SelfVerifier;

    impl DescriptorVerifier for SelfVerifier {
        fn verify_signature_container(
            &self,
            imgd: &TlvItem<'_, ImageDescriptor>,
            sigc: &TlvItem<'_, SignatureContainer>,
        ) -> Result<(), ValidationError> {
            verify_imgd_sigc_with_crypto(&MockCrypto, imgd, sigc)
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

    struct KrrVerifier<'a>(&'a TlvItem<'a, KeyRotationRecord>);

    impl DescriptorVerifier for KrrVerifier<'_> {
        fn verify_signature_container(
            &self,
            imgd: &TlvItem<'_, ImageDescriptor>,
            sigc: &TlvItem<'_, SignatureContainer>,
        ) -> Result<(), ValidationError> {
            verify_imgd_sigc_with_crypto(&MockCrypto, imgd, sigc)
        }

        fn verify_streamed_signatures<S: DescriptorSource + ?Sized>(
            &self,
            source: &S,
            imgd: &TlvItem<'_, ImageDescriptor>,
            sigc_spans: &[SigcSpan],
            expected_key_domain: Option<KeyDomain>,
            work_buf: &mut [u32],
        ) -> Result<VerifiedSigcInfo, ValidationError> {
            let mut authorized = [AuthorizedSigc::default(); MAX_STREAMED_SIGCS];
            verify_krr_authorized_spans_streaming(
                source,
                self,
                &MockCrypto,
                self.0,
                imgd,
                expected_key_domain,
                sigc_spans,
                work_buf,
                &mut authorized,
            )
        }
    }

    #[test]
    fn test_happy_path_mldsa44_and_hybrid_m4p3() {
        let mut flash = [0xAAu8; 0x5000];
        flash[0x0000..0x2000].fill(0x11);
        flash[0x4000..0x5000].fill(0x22);

        let mut imgd_buf = [0u32; 256];
        let imgd_bytes = build_valid_imgd(&mut imgd_buf, &flash);
        let pk_x = [0x33u8; 48];
        let pk_y = [0x44u8; 48];
        let seed = [0x77u8; 32];

        let validator = TestValidator {
            expected_offset: Some(0x2000),
            flash_size: Some(0x5000),
        };
        let hasher = SliceHasher(&flash);
        let mut s_imgd_buf = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut s_work_buf = [0u32; SIGC_WORK_WORDS];
        let mut s_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];

        let imgd_data = TlvData::overlay_bytes(imgd_bytes).unwrap();
        let imgd_item = imgd_data.iter::<ImageDescriptor>().next().unwrap();

        // 1. Pure ML44:
        let mldsa_pk = mock_mldsa44_pub_from_seed(&seed);
        let mldsa_sig = mock_mldsa44_sign(&mldsa_pk, imgd_bytes);
        let mut ml44_buf = [0u32; 1536];
        let (_, mut b) = TlvBuilder::new::<ImageDescriptorContainer>(&mut ml44_buf).unwrap();
        b.add_copy(&imgd_item).unwrap();
        b.add_in::<SignatureContainer, _>(|_, sb| {
            sb.add_in::<PublicKey, _>(|pkey, pb| {
                pkey.key_domain = KeyDomain::PAYLOAD_PROD;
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
        let ml44_bytes = b.finish().into_bytes(&ml44_buf).unwrap();
        let (_, _, ml44_info) = verify_descriptor_streaming(
            &SliceSource(ml44_bytes),
            0,
            &validator,
            &SelfVerifier,
            Some((&hasher, MeasurementScope::All)),
            &mut s_imgd_buf,
            &mut s_work_buf,
            &mut s_spans,
        )
        .unwrap();
        assert_eq!(
            ml44_info.verified_key.unwrap().key_type,
            VerifiedKeyType::MlDsa44
        );
        assert_eq!(ml44_info.verified_measurement_groups, 2);

        // No hasher reports 0 verified measurement groups; BootImmediateOnly reports 1:
        let (_, _, no_hash_info) = verify_descriptor_streaming(
            &SliceSource(ml44_bytes),
            0,
            &validator,
            &SelfVerifier,
            None::<(&SliceHasher<'_>, _)>,
            &mut s_imgd_buf,
            &mut s_work_buf,
            &mut s_spans,
        )
        .unwrap();
        assert_eq!(no_hash_info.verified_measurement_groups, 0);
        let (_, _, imm_info) = verify_descriptor_streaming(
            &SliceSource(ml44_bytes),
            0,
            &validator,
            &SelfVerifier,
            Some((&hasher, MeasurementScope::BootImmediateOnly)),
            &mut s_imgd_buf,
            &mut s_work_buf,
            &mut s_spans,
        )
        .unwrap();
        assert_eq!(imm_info.verified_measurement_groups, 1);

        // 2. Hybrid M4P3 (ECDSA P-384 + ML-DSA-44):
        let mut m4p3_buf = [0u32; 1536];
        let (m4p3_bytes, _) = wrap_imgc_m4p3(
            &mut m4p3_buf,
            imgd_bytes,
            &pk_x,
            &pk_y,
            &seed,
            KeyDomain::PAYLOAD_PROD,
        );
        let (_, _, m4p3_info) = verify_descriptor_streaming(
            &SliceSource(m4p3_bytes),
            0,
            &validator,
            &SelfVerifier,
            Some((&hasher, MeasurementScope::All)),
            &mut s_imgd_buf,
            &mut s_work_buf,
            &mut s_spans,
        )
        .unwrap();
        assert_eq!(
            m4p3_info.verified_key.unwrap().key_type,
            VerifiedKeyType::HybridP384MlDsa44
        );
        assert_eq!(m4p3_info.verified_measurement_groups, 2);
    }

    #[test]
    fn test_krot_kfip_tag_overloading_and_self_consistent_streaming() {
        // 1. Overloaded tags P256, P384, ML44, M4P2, M4P3 under KFIP inside KROT carrying raw key words (no digest sub-TLV):
        for tag in [
            P256Fingerprint::TAG,
            P384Fingerprint::TAG,
            MlDsa44Fingerprint::TAG,
            HybridP256MlDsa44Fingerprint::TAG,
            HybridP384MlDsa44Fingerprint::TAG,
        ] {
            let mut buf = [0u32; 40];
            // KROT fixed struct is 5 words (version + vendor[8] + family[8]).
            let kfip_words = 1 + 2 + 16; // key_domain + alg hdr + 16 raw zero words (invalid child stream!)
            buf[0] = KeyRotationRecord::TAG;
            buf[1] = 5 + 2 + kfip_words;
            buf[2] = 2; // version
            buf[3..5].as_mut_bytes().copy_from_slice(b"GOOGLE\0\0");
            buf[5..7].as_mut_bytes().copy_from_slice(b"FAM1\0\0\0\0");
            buf[7] = KeyFingerprint::TAG;
            buf[8] = kfip_words;
            buf[9] = KeyDomain::PAYLOAD_PROD.0;
            buf[10] = tag;
            buf[11] = 16; // raw 16 zero words -> zero-length inner child header fails!
            let total_words = 2 + (buf[1] as usize);
            let krot = TlvData::overlay(&buf[..total_words])
                .iter::<KeyRotationRecord>()
                .next()
                .unwrap();
            assert_eq!(
                validate_krot_structure(&krot),
                Err(ValidationError::MalformedTlvStream)
            );
        }

        // 2. verify_self_consistent_sigcs_streaming (valid, wrong-domain, and empty SIGC rejection):
        let mut flash = [0xAAu8; 0x5000];
        flash[0x0000..0x2000].fill(0x11);
        flash[0x4000..0x5000].fill(0x22);
        let mut imgd_buf = [0u32; 256];
        let imgd_bytes = build_valid_imgd(&mut imgd_buf, &flash);
        let validator = TestValidator {
            expected_offset: Some(0x2000),
            flash_size: Some(0x5000),
        };
        let pk_x = [0x33u8; 48];
        let pk_y = [0x44u8; 48];
        let seed = [0x55u8; 32];

        let mut prod_imgc_buf = [0u32; 1536];
        let (prod_imgc_bytes, _) = wrap_imgc_m4p3(
            &mut prod_imgc_buf,
            imgd_bytes,
            &pk_x,
            &pk_y,
            &seed,
            KeyDomain::PAYLOAD_PROD,
        );
        let prod_source = SliceSource(prod_imgc_bytes);
        let mut prod_imgd_buf = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut work_buf = [0u32; SIGC_WORK_WORDS];
        let mut prod_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        let (prod_imgd, prod_sigcs) = stream_and_validate_imgc(
            &prod_source,
            0,
            &validator,
            &mut prod_imgd_buf,
            &mut work_buf,
            &mut prod_spans,
        )
        .unwrap();
        verify_self_consistent_sigcs_streaming(
            &prod_source,
            &SelfVerifier,
            &prod_imgd,
            None,
            &prod_spans[..prod_sigcs],
            &mut work_buf,
        )
        .unwrap();
        verify_self_consistent_sigcs_streaming(
            &prod_source,
            &SelfVerifier,
            &prod_imgd,
            Some(KeyDomain::PAYLOAD_PROD),
            &prod_spans[..prod_sigcs],
            &mut work_buf,
        )
        .unwrap();
        assert_eq!(
            verify_self_consistent_sigcs_streaming(
                &prod_source,
                &SelfVerifier,
                &prod_imgd,
                Some(KeyDomain::BIOS_PROD),
                &prod_spans[..prod_sigcs],
                &mut work_buf,
            ),
            Err(ValidationError::KeyDomainMismatch)
        );

        let mut dev_imgc_buf = [0u32; 1536];
        let (dev_imgc_bytes, _) = wrap_imgc_m4p3(
            &mut dev_imgc_buf,
            imgd_bytes,
            &pk_x,
            &pk_y,
            &seed,
            KeyDomain::PAYLOAD_DEV,
        );
        let dev_source = SliceSource(dev_imgc_bytes);
        let mut dev_imgd_buf = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut dev_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        let (dev_imgd, dev_sigcs) = stream_and_validate_imgc(
            &dev_source,
            0,
            &validator,
            &mut dev_imgd_buf,
            &mut work_buf,
            &mut dev_spans,
        )
        .unwrap();
        assert_eq!(
            verify_self_consistent_sigcs_streaming(
                &dev_source,
                &SelfVerifier,
                &dev_imgd,
                None,
                &dev_spans[..dev_sigcs],
                &mut work_buf,
            ),
            Err(ValidationError::KeyDomainMismatch)
        );

        assert_eq!(
            verify_self_consistent_sigcs_streaming(
                &prod_source,
                &SelfVerifier,
                &prod_imgd,
                None,
                &[],
                &mut work_buf,
            ),
            Err(ValidationError::NoValidSignatureFound)
        );
    }

    #[test]
    fn test_krr_kfip_and_iddg_authorization_and_tamper_detection() {
        let mut flash = [0xAAu8; 0x5000];
        flash[0x0000..0x2000].fill(0x11);
        flash[0x4000..0x5000].fill(0x22);

        let mut imgd_buf = [0u32; 256];
        let imgd_bytes = build_valid_imgd(&mut imgd_buf, &flash);
        let pk_x = [0x33u8; 48];
        let pk_y = [0x44u8; 48];
        let seed = [0x55u8; 32];

        let mut imgc_buf = [0u32; 1536];
        let (imgc_bytes, mldsa_pk) = wrap_imgc_m4p3(
            &mut imgc_buf,
            imgd_bytes,
            &pk_x,
            &pk_y,
            &seed,
            KeyDomain::PAYLOAD_PROD,
        );
        let validator = TestValidator {
            expected_offset: Some(0x2000),
            flash_size: Some(0x5000),
        };
        let mut s_imgd_buf = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut s_work_buf = [0u32; SIGC_WORK_WORDS];
        let mut s_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        let source = SliceSource(imgc_bytes);
        let (imgd, sigc_count) = stream_and_validate_imgc(
            &source,
            0,
            &validator,
            &mut s_imgd_buf,
            &mut s_work_buf,
            &mut s_spans,
        )
        .unwrap();
        let imgd_digest = compute_imgd_digest(&imgd);

        // Build KROT authorizing M4P3 key via KFIP:
        let m4p3_pk = HybridP384MlDsa44PublicMaterial {
            x: <[u32; 12]>::read_from_bytes(&pk_x).unwrap(),
            y: <[u32; 12]>::read_from_bytes(&pk_y).unwrap(),
            mldsa: mldsa_pk,
        };
        let kfip_hash = m4p3_pk.fingerprint_sha256();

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
                let d = eb.add::<Sha2_256Digest>()?;
                d.data = kfip_hash;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let krot_bytes = kb.finish().into_bytes(&krot_buf).unwrap();
        let krot_data = TlvData::overlay_bytes(krot_bytes).unwrap();
        let krot_item = krot_data.iter::<KeyRotationRecord>().next().unwrap();
        parse_and_validate_krr_root(krot_bytes).unwrap();

        let mut auth_buf = [AuthorizedSigc::default(); MAX_STREAMED_SIGCS];
        verify_krr_authorized_spans_streaming(
            &source,
            &KrrVerifier(&krot_item),
            &MockCrypto,
            &krot_item,
            &imgd,
            None,
            &s_spans[..sigc_count],
            &mut s_work_buf,
            &mut auth_buf,
        )
        .unwrap();

        // Unauthorized KROT (different key fingerprint):
        let mut bad_krot_buf = [0u32; 128];
        let (bad_krot, mut bkb) = TlvBuilder::new::<KeyRotationRecord>(&mut bad_krot_buf).unwrap();
        bad_krot.version = 2;
        bad_krot.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        bad_krot.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        bkb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<HybridP384MlDsa44Fingerprint, _>(|_, eb| {
                let d = eb.add::<Sha2_256Digest>()?;
                d.data = [0x99u8; 32];
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let bad_krot_bytes = bkb.finish().into_bytes(&bad_krot_buf).unwrap();
        let bad_krot_data = TlvData::overlay_bytes(bad_krot_bytes).unwrap();
        let bad_krot_item = bad_krot_data.iter::<KeyRotationRecord>().next().unwrap();
        assert_eq!(
            verify_krr_authorized_spans_streaming(
                &source,
                &KrrVerifier(&bad_krot_item),
                &MockCrypto,
                &bad_krot_item,
                &imgd,
                None,
                &s_spans[..sigc_count],
                &mut s_work_buf,
                &mut auth_buf,
            ),
            Err(ValidationError::UntrustedOrRevokedKey {
                key_domain: KeyDomain::PAYLOAD_PROD
            })
        );

        // Authorized via IDDG (ImgDescriptorDigest) even without matching KFIP:
        let mut iddg_krot_buf = [0u32; 128];
        let (iddg_krot, mut ikb) =
            TlvBuilder::new::<KeyRotationRecord>(&mut iddg_krot_buf).unwrap();
        iddg_krot.version = 2;
        iddg_krot.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        iddg_krot.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        ikb.add_in::<ImgDescriptorDigest, _>(|_, idb| {
            let d = idb.add::<Sha2_256Digest>()?;
            d.data = imgd_digest;
            Ok(())
        })
        .unwrap();
        let iddg_krot_bytes = ikb.finish().into_bytes(&iddg_krot_buf).unwrap();
        let iddg_krot_data = TlvData::overlay_bytes(iddg_krot_bytes).unwrap();
        let iddg_krot_item = iddg_krot_data.iter::<KeyRotationRecord>().next().unwrap();
        verify_krr_authorized_spans_streaming(
            &source,
            &KrrVerifier(&iddg_krot_item),
            &MockCrypto,
            &iddg_krot_item,
            &imgd,
            None,
            &s_spans[..sigc_count],
            &mut s_work_buf,
            &mut auth_buf,
        )
        .unwrap();

        // IDDG-pinned PROD descriptor signed with PAYLOAD_DEV key must fail KeyDomainMismatch:
        let mut dev_imgc_buf = [0u32; 1536];
        let (dev_imgc_bytes, _) = wrap_imgc_m4p3(
            &mut dev_imgc_buf,
            imgd_bytes,
            &pk_x,
            &pk_y,
            &seed,
            KeyDomain::PAYLOAD_DEV,
        );
        let dev_source = SliceSource(dev_imgc_bytes);
        let mut dev_imgd_buf = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut dev_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
        let (dev_imgd, dev_sigcs) = stream_and_validate_imgc(
            &dev_source,
            0,
            &validator,
            &mut dev_imgd_buf,
            &mut s_work_buf,
            &mut dev_spans,
        )
        .unwrap();
        assert_eq!(
            verify_krr_authorized_spans_streaming(
                &dev_source,
                &KrrVerifier(&iddg_krot_item),
                &MockCrypto,
                &iddg_krot_item,
                &dev_imgd,
                None,
                &dev_spans[..dev_sigcs],
                &mut s_work_buf,
                &mut auth_buf,
            ),
            Err(ValidationError::KeyDomainMismatch)
        );

        // Corrupt deferred region in flash: BootImmediateOnly succeeds (1 group), All fails!
        flash[0x4000] ^= 0x01;
        let hasher = SliceHasher(&flash);
        assert_eq!(
            verify_all_measurements(&imgd, &hasher, MeasurementScope::BootImmediateOnly),
            Ok(1)
        );
        assert_eq!(
            verify_all_measurements(&imgd, &hasher, MeasurementScope::All),
            Err(ValidationError::RegionHashMismatch { group: 2 })
        );
    }

    #[test]
    fn test_krr_kfip_only_m4p3_ml44_fallback_and_vendor_mismatch() {
        let mut flash = [0xAAu8; 0x5000];
        flash[0x0000..0x2000].fill(0x11);
        flash[0x4000..0x5000].fill(0x22);
        let mut imgd_buf = [0u32; 256];
        let imgd_bytes = build_valid_imgd(&mut imgd_buf, &flash);
        let imgd_data = TlvData::overlay_bytes(imgd_bytes).unwrap();
        let imgd_item = imgd_data.iter::<ImageDescriptor>().next().unwrap();
        let validator = TestValidator {
            expected_offset: Some(0x2000),
            flash_size: Some(0x5000),
        };
        let mut s_imgd_buf = [0u32; MAX_FIRMWARE_IMGD_WORDS];
        let mut s_work_buf = [0u32; SIGC_WORK_WORDS];
        let mut s_spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];

        // 1. Single-bit flip in IMGD inside signed M4P3 IMGC fails signature verification:
        let pk_x = [0x33u8; 48];
        let pk_y = [0x44u8; 48];
        let seed = [0x88u8; 32];
        let mut m4p3_imgc_buf = [0u32; 1536];
        let m4p3_imgc_len = wrap_imgc_m4p3(
            &mut m4p3_imgc_buf,
            imgd_bytes,
            &pk_x,
            &pk_y,
            &seed,
            KeyDomain::PAYLOAD_PROD,
        )
        .0
        .len();
        // Flip bit 0 of security_version inside the embedded IMGD (still structurally valid!):
        let mut flipped = [0u32; 1536];
        flipped[..m4p3_imgc_len / 4].copy_from_slice(&m4p3_imgc_buf[..m4p3_imgc_len / 4]);
        // IMGC hdr (2w) + IMGD hdr (2w) + IMGD fixed (5w) + VERS hdr (2w) => security_version at word 11
        flipped[11] ^= 1;
        let flipped_source = SliceSource(&flipped.as_bytes()[..m4p3_imgc_len]);
        let (flipped_imgd, flipped_sigcs) = stream_and_validate_imgc(
            &flipped_source,
            0,
            &validator,
            &mut s_imgd_buf,
            &mut s_work_buf,
            &mut s_spans,
        )
        .unwrap();
        assert_eq!(
            verify_self_consistent_sigcs_streaming(
                &flipped_source,
                &SelfVerifier,
                &flipped_imgd,
                None,
                &s_spans[..flipped_sigcs],
                &mut s_work_buf,
            ),
            Err(ValidationError::InvalidEcdsaSignature)
        );

        // 2. True ML44 KFIP-only KRR (NO IDDG):
        let mldsa_pk = mock_mldsa44_pub_from_seed(&seed);
        let mldsa_sig = mock_mldsa44_sign(&mldsa_pk, imgd_bytes);

        let mut ml44_imgc_buf = [0u32; 1536];
        let (_, mut mb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut ml44_imgc_buf).unwrap();
        mb.add_copy(&imgd_item).unwrap();
        mb.add_in::<SignatureContainer, _>(|_, sb| {
            sb.add_in::<PublicKey, _>(|pkey, pb| {
                pkey.key_domain = KeyDomain::PAYLOAD_PROD;
                let k = pb.add::<MlDsa44PublicMaterial>()?;
                k.mldsa = mldsa_pk;
                Ok(())
            })?;
            sb.add_in::<Signature, _>(|_, sigb| {
                let s = sigb.add::<MlDsa44Signature>()?;
                s.mldsa = mldsa_sig;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let ml44_imgc_bytes = mb.finish().into_bytes(&ml44_imgc_buf).unwrap();
        let ml44_source = SliceSource(ml44_imgc_bytes);
        let (ml44_imgd, ml44_sigcs) = stream_and_validate_imgc(
            &ml44_source,
            0,
            &validator,
            &mut s_imgd_buf,
            &mut s_work_buf,
            &mut s_spans,
        )
        .unwrap();

        let ml44_fp = MlDsa44PublicMaterial { mldsa: mldsa_pk }.fingerprint_sha256();
        let mut ml44_krot_buf = [0u32; 128];
        let (ml44_krot, mut mkb) =
            TlvBuilder::new::<KeyRotationRecord>(&mut ml44_krot_buf).unwrap();
        ml44_krot.version = 2;
        ml44_krot.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        ml44_krot.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        mkb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<MlDsa44Fingerprint, _>(|_, eb| {
                let d = eb.add::<Sha2_256Digest>()?;
                d.data = ml44_fp;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let ml44_krot_bytes = mkb.finish().into_bytes(&ml44_krot_buf).unwrap();
        let ml44_krot_item = TlvData::overlay_bytes(ml44_krot_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        let mut auth_buf = [AuthorizedSigc::default(); MAX_STREAMED_SIGCS];
        verify_krr_authorized_spans_streaming(
            &ml44_source,
            &KrrVerifier(&ml44_krot_item),
            &MockCrypto,
            &ml44_krot_item,
            &ml44_imgd,
            None,
            &s_spans[..ml44_sigcs],
            &mut s_work_buf,
            &mut auth_buf,
        )
        .unwrap();

        // 3. True M4P3 KFIP-only KRR (NO IDDG) + 1-of-N fallback (1st SIGC rotated out, 2nd SIGC authorized):
        let (r2, s2) = mock_ecdsa_p384_sign(&pk_x, &pk_y, imgd_bytes);
        let mut multi_buf = [0u32; 3072];
        let (_, mut multb) = TlvBuilder::new::<ImageDescriptorContainer>(&mut multi_buf).unwrap();
        multb.add_copy(&imgd_item).unwrap();
        // SIGC #1: rotated-out P384 key (not in KROT)
        multb
            .add_in::<SignatureContainer, _>(|_, sb| {
                sb.add_in::<PublicKey, _>(|pkey, pb| {
                    pkey.key_domain = KeyDomain::PAYLOAD_PROD;
                    let k = pb.add::<P384PublicMaterial>()?;
                    k.x.as_mut_bytes().copy_from_slice(&[0x11u8; 48]);
                    k.y.as_mut_bytes().copy_from_slice(&[0x22u8; 48]);
                    Ok(())
                })?;
                sb.add_in::<Signature, _>(|_, sigb| {
                    let s = sigb.add::<P384Signature>()?;
                    s.r.as_mut_bytes().copy_from_slice(&[0x33u8; 48]);
                    s.s.as_mut_bytes().copy_from_slice(&[0x44u8; 48]);
                    Ok(())
                })?;
                Ok(())
            })
            .unwrap();
        // SIGC #2: authorized M4P3 key
        multb
            .add_in::<SignatureContainer, _>(|_, sb| {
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
                    s.r.as_mut_bytes().copy_from_slice(&r2);
                    s.s.as_mut_bytes().copy_from_slice(&s2);
                    s.mldsa = mldsa_sig;
                    Ok(())
                })?;
                Ok(())
            })
            .unwrap();
        let multi_bytes = multb.finish().into_bytes(&multi_buf).unwrap();
        let multi_source = SliceSource(multi_bytes);
        let (multi_imgd, multi_sigcs) = stream_and_validate_imgc(
            &multi_source,
            0,
            &validator,
            &mut s_imgd_buf,
            &mut s_work_buf,
            &mut s_spans,
        )
        .unwrap();

        let m4p3_fp = HybridP384MlDsa44PublicMaterial {
            x: <[u32; 12]>::read_from_bytes(&pk_x).unwrap(),
            y: <[u32; 12]>::read_from_bytes(&pk_y).unwrap(),
            mldsa: mldsa_pk,
        }
        .fingerprint_sha256();
        let mut m4p3_krot_buf = [0u32; 128];
        let (m4p3_krot, mut hkb) =
            TlvBuilder::new::<KeyRotationRecord>(&mut m4p3_krot_buf).unwrap();
        m4p3_krot.version = 2;
        m4p3_krot.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        m4p3_krot.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        hkb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<HybridP384MlDsa44Fingerprint, _>(|_, eb| {
                let d = eb.add::<Sha2_256Digest>()?;
                d.data = m4p3_fp;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let m4p3_krot_bytes = hkb.finish().into_bytes(&m4p3_krot_buf).unwrap();
        let m4p3_krot_item = TlvData::overlay_bytes(m4p3_krot_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        verify_krr_authorized_spans_streaming(
            &multi_source,
            &KrrVerifier(&m4p3_krot_item),
            &MockCrypto,
            &m4p3_krot_item,
            &multi_imgd,
            None,
            &s_spans[..multi_sigcs],
            &mut s_work_buf,
            &mut auth_buf,
        )
        .unwrap();

        // 4. VendorOrFamilyMismatch rejected even when KFIP matches:
        let mut bad_vf_buf = [0u32; 128];
        let (bad_vf, mut vfb) = TlvBuilder::new::<KeyRotationRecord>(&mut bad_vf_buf).unwrap();
        bad_vf.version = 2;
        bad_vf.image_vendor = ImageVendor {
            name: *b"OTHER\0\0\0",
        };
        bad_vf.image_family = ImageFamily {
            name: *b"FAM1\0\0\0\0",
        };
        vfb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<HybridP384MlDsa44Fingerprint, _>(|_, eb| {
                let d = eb.add::<Sha2_256Digest>()?;
                d.data = m4p3_fp;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let bad_vf_bytes = vfb.finish().into_bytes(&bad_vf_buf).unwrap();
        let bad_vf_item = TlvData::overlay_bytes(bad_vf_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        assert_eq!(
            verify_krr_authorized_spans_streaming(
                &multi_source,
                &KrrVerifier(&bad_vf_item),
                &MockCrypto,
                &bad_vf_item,
                &multi_imgd,
                None,
                &s_spans[..multi_sigcs],
                &mut s_work_buf,
                &mut auth_buf,
            ),
            Err(ValidationError::VendorOrFamilyMismatch)
        );

        // Wrong image_family must also fail VendorOrFamilyMismatch:
        let mut bad_fam_buf = [0u32; 128];
        let (bad_fam, mut fmb) = TlvBuilder::new::<KeyRotationRecord>(&mut bad_fam_buf).unwrap();
        bad_fam.version = 2;
        bad_fam.image_vendor = ImageVendor {
            name: *b"GOOGLE\0\0",
        };
        bad_fam.image_family = ImageFamily {
            name: *b"OTHER\0\0\0",
        };
        fmb.add_in::<KeyFingerprint, _>(|kfip, fpb| {
            kfip.key_domain = KeyDomain::PAYLOAD_PROD;
            fpb.add_in::<HybridP384MlDsa44Fingerprint, _>(|_, eb| {
                let d = eb.add::<Sha2_256Digest>()?;
                d.data = m4p3_fp;
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
        let bad_fam_bytes = fmb.finish().into_bytes(&bad_fam_buf).unwrap();
        let bad_fam_item = TlvData::overlay_bytes(bad_fam_bytes)
            .unwrap()
            .iter::<KeyRotationRecord>()
            .next()
            .unwrap();
        assert_eq!(
            verify_krr_authorized_spans_streaming(
                &multi_source,
                &KrrVerifier(&bad_fam_item),
                &MockCrypto,
                &bad_fam_item,
                &multi_imgd,
                None,
                &s_spans[..multi_sigcs],
                &mut s_work_buf,
                &mut auth_buf,
            ),
            Err(ValidationError::VendorOrFamilyMismatch)
        );
    }
}
