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

pub mod validator;

use crypto_tlv::KeyDomain;

pub use validator::MAX_UNKNOWN_CHILDREN;
pub use validator::cast_exact_leaf;
pub use validator::check_header_allow_padding;
pub use validator::check_header_no_padding;
pub use validator::extract_ascii_name;
pub use validator::for_each_child_exact;
pub use validator::parse_and_validate_imgd;
pub use validator::parse_and_validate_imgd_with_options;
pub use validator::parse_and_validate_sigc;
pub use validator::parse_single_root;
pub use validator::parse_single_root_words;
pub use validator::validate_imgd_structure;
pub use validator::validate_imgd_structure_with_options;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crypto_tlv::HybridP256MlDsa44PublicMaterial;
    use crypto_tlv::HybridP256MlDsa44Signature;
    use crypto_tlv::MlDsa44PublicMaterial;
    use crypto_tlv::MlDsa44Signature;
    use crypto_tlv::P256PublicMaterial;
    use crypto_tlv::P256Signature;
    use crypto_tlv::P384PublicMaterial;
    use crypto_tlv::PublicKey;
    use crypto_tlv::Sha2_256Digest;
    use crypto_tlv::Signature;
    use crypto_tlv::SignatureContainer;
    use identity_tlv::ImageFamily;
    use identity_tlv::ImageVendor;
    use imgdesc_tlv::ImageDescriptor;
    use imgdesc_tlv::ImageDescriptorExt;
    use imgdesc_tlv::ImageDomain;
    use imgdesc_tlv::ImageVersion;
    use imgdesc_tlv::Measurement;
    use imgdesc_tlv::PayloadVersion;
    use imgdesc_tlv::Region;
    use imgdesc_tlv::RegionFlags;
    use imgdesc_tlv::TargetWatchdog;
    use imgdesc_tlv::Timestamp;
    use openprot_tlv::TlvAny;
    use openprot_tlv::TlvBuilder;
    use openprot_tlv::TlvData;
    use openprot_tlv::TlvObject;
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
}
