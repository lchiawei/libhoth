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

//! `#![no_std]`, zero-allocation structural and layout validator for
//! `ImageDescriptorContainer` (`IMGC`) and `ImageDescriptor` (`IMGD`).

use crate::IMG_DESCRIPTOR_MAGIC;
use crate::SUB_IMG_DESCRIPTOR_MAGIC;
use crate::ValidationError;
use crate::ValidationOptions;
use crypto_tlv::HybridP256MlDsa44Fingerprint;
use crypto_tlv::HybridP256MlDsa44PublicMaterial;
use crypto_tlv::HybridP256MlDsa44Signature;
use crypto_tlv::HybridP256SlhDsaFingerprint;
use crypto_tlv::HybridP256SlhDsaPublicMaterial;
use crypto_tlv::HybridP256SlhDsaSignature;
use crypto_tlv::HybridP384MlDsa44Fingerprint;
use crypto_tlv::HybridP384MlDsa44PublicMaterial;
use crypto_tlv::HybridP384MlDsa44Signature;
use crypto_tlv::HybridP384SlhDsaFingerprint;
use crypto_tlv::HybridP384SlhDsaPublicMaterial;
use crypto_tlv::HybridP384SlhDsaSignature;
use crypto_tlv::KeyDomain;
use crypto_tlv::Kmac256Seal;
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
use crypto_tlv::PublicKeyExt;
use crypto_tlv::PublicKeyKeyMaterial;
use crypto_tlv::Rsa2048Fingerprint;
use crypto_tlv::Rsa2048PublicMaterial;
use crypto_tlv::Rsa3072Fingerprint;
use crypto_tlv::Rsa3072PublicMaterial;
use crypto_tlv::Rsa4096Fingerprint;
use crypto_tlv::Rsa4096PublicMaterial;
use crypto_tlv::Sha2_256Digest;
use crypto_tlv::Sha2_384Digest;
use crypto_tlv::Sha2_512Digest;
use crypto_tlv::Sha3_256Digest;
use crypto_tlv::Sha3_384Digest;
use crypto_tlv::Sha3_512Digest;
use crypto_tlv::Signature;
use crypto_tlv::SignatureContainer;
use crypto_tlv::SignatureContainerExt;
use crypto_tlv::SignatureExt;
use crypto_tlv::SignatureSignature;
use crypto_tlv::SlhDsaFingerprint;
use crypto_tlv::SlhDsaPublicMaterial;
use crypto_tlv::SlhDsaSignature;
use imgdesc_tlv::ImageDescriptor;
use imgdesc_tlv::ImageDescriptorExt;
use imgdesc_tlv::ImageDomain;
use imgdesc_tlv::ImageVersion;
use imgdesc_tlv::ImageVersionExt;
use imgdesc_tlv::Measurement;
use imgdesc_tlv::PayloadVersion;
use imgdesc_tlv::Region;
use imgdesc_tlv::TargetWatchdog;
use key_rotation_tlv::Descriptor;
use key_rotation_tlv::ImgDescriptorDigest;
use key_rotation_tlv::KRSeal;
use key_rotation_tlv::KeyFingerprint;
use key_rotation_tlv::LegacyImageFamily;
use key_rotation_tlv::SealedDescriptor;
use key_rotation_tlv::SignedDescriptor;
use openprot_tlv::TlvAny;
use openprot_tlv::TlvData;
use openprot_tlv::TlvHeader;
use openprot_tlv::TlvItem;
use openprot_tlv::TlvObject;
use openprot_tlv::TlvQuery;
use openprot_tlv::word_size_of;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

/// Maximum number of unknown forward-compatible child TLVs permitted inside a single container
/// (bounds external flash I/O amplification and parser work against malformed descriptors).
pub const MAX_UNKNOWN_CHILDREN: usize = 64;

// All 11 `KFIP` algorithm wrappers and `ImgDescriptorDigest` are zero-sized `TlvData` containers,
// so non-generic `TlvItem<'_, TlvAny>` traversal inspects their exact child payload without
// 11-way monomorphization.
const _: () = {
    assert!(core::mem::size_of::<P256Fingerprint>() == 0);
    assert!(core::mem::size_of::<SlhDsaFingerprint>() == 0);
    assert!(core::mem::size_of::<MlDsa44Fingerprint>() == 0);
    assert!(core::mem::size_of::<HybridP256SlhDsaFingerprint>() == 0);
    assert!(core::mem::size_of::<HybridP256MlDsa44Fingerprint>() == 0);
    assert!(core::mem::size_of::<P384Fingerprint>() == 0);
    assert!(core::mem::size_of::<HybridP384SlhDsaFingerprint>() == 0);
    assert!(core::mem::size_of::<HybridP384MlDsa44Fingerprint>() == 0);
    assert!(core::mem::size_of::<Rsa2048Fingerprint>() == 0);
    assert!(core::mem::size_of::<Rsa3072Fingerprint>() == 0);
    assert!(core::mem::size_of::<Rsa4096Fingerprint>() == 0);
    assert!(core::mem::size_of::<ImgDescriptorDigest>() == 0);
};

/// Validates and extracts a fixed-width 8-byte ASCII name (`image_vendor`, `image_family`, `Region.name`).
///
/// The field must contain 1..=8 printable ASCII graphic characters (`0x21..=0x7e`)
/// and any remaining bytes after the first `0x00` must also be `0x00`.
/// If all 8 bytes are filled with printable ASCII characters (no `0x00` terminator),
/// the slice safely terminates at length 8 without reading past the array.
pub fn extract_ascii_name(bytes: &[u8; 8]) -> Result<&str, ValidationError> {
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    if len == 0 {
        return Err(ValidationError::InvalidAsciiString);
    }
    let (prefix, suffix) = bytes
        .split_at_checked(len)
        .ok_or(ValidationError::InvalidAsciiString)?;
    if !prefix.iter().all(u8::is_ascii_graphic) {
        return Err(ValidationError::InvalidAsciiString);
    }
    if suffix.iter().any(|&b| b != 0) {
        return Err(ValidationError::InvalidAsciiString);
    }
    core::str::from_utf8(prefix).map_err(|_| ValidationError::InvalidAsciiString)
}

/// Validates a TLV header for a fixed-size leaf or container that carries no byte padding.
pub fn check_header_no_padding(header: &TlvHeader) -> Result<(), ValidationError> {
    if header.reserved != 0 || header.flags.into_bits() != 0 {
        return Err(ValidationError::NonZeroReservedOrFlags);
    }
    if header.word_len == 0 {
        return Err(ValidationError::MalformedTlvStream);
    }
    Ok(())
}

/// Validates a TLV header that may carry `0..=3` zero-filled trailing padding bytes.
pub fn check_header_allow_padding(
    header: &TlvHeader,
    payload_words: &[u32],
    require_nonempty: bool,
) -> Result<(), ValidationError> {
    if header.reserved != 0 || (header.flags.into_bits() >> 2) != 0 {
        return Err(ValidationError::NonZeroReservedOrFlags);
    }
    if header.word_len == 0 {
        return Err(ValidationError::MalformedTlvStream);
    }
    let pad = usize::from(header.flags.padding_bytes());
    let raw_bytes = payload_words.as_bytes();
    let unpadded_len = raw_bytes
        .len()
        .checked_sub(pad)
        .ok_or(ValidationError::MalformedTlvStream)?;
    if require_nonempty && unpadded_len == 0 {
        return Err(ValidationError::MalformedTlvStream);
    }
    let (_, pad_bytes) = raw_bytes
        .split_at_checked(unpadded_len)
        .ok_or(ValidationError::MalformedTlvStream)?;
    if pad_bytes.iter().any(|&b| b != 0) {
        return Err(ValidationError::NonZeroPaddingBytes);
    }
    Ok(())
}

/// Iterates all direct children in `extra` via [`TlvAny`], verifying that child word lengths
/// sum to `extra.len()` so truncated headers/payloads and trailing gaps are rejected.
pub fn for_each_child_exact<'a>(
    extra: &'a [u32],
    mut f: impl FnMut(TlvItem<'a, TlvAny>) -> Result<(), ValidationError>,
) -> Result<usize, ValidationError> {
    let mut consumed = 0usize;
    let mut count = 0usize;
    for child in TlvData::overlay(extra).iter::<TlvAny>() {
        consumed = consumed
            .checked_add(child.container.as_words().len())
            .ok_or(ValidationError::MalformedTlvStream)?;
        count = count
            .checked_add(1)
            .ok_or(ValidationError::MalformedTlvStream)?;
        f(child)?;
    }
    if consumed != extra.len() {
        return Err(ValidationError::MalformedTlvStream);
    }
    Ok(count)
}

/// Parses 4-byte aligned `words` as a single root TLV container consuming the entire slice.
pub fn parse_single_root_words(words: &[u32]) -> Result<TlvItem<'_, TlvAny>, ValidationError> {
    let (hdr_words, _) = words
        .split_at_checked(2)
        .ok_or(ValidationError::MalformedTlvStream)?;
    let hdr = TlvHeader::ref_from_bytes(hdr_words.as_bytes())
        .map_err(|_| ValidationError::MalformedTlvStream)?;
    check_header_no_padding(hdr)?;

    let data = TlvData::overlay(words);
    let first = data
        .iter::<TlvAny>()
        .next()
        .ok_or(ValidationError::MalformedTlvStream)?;
    if first.container.as_words().len() != words.len() {
        return Err(ValidationError::MalformedTlvStream);
    }
    Ok(first)
}

/// Parses `bytes` as a single root TLV container consuming the entire buffer.
///
/// Requires `bytes` to be 4-byte aligned; callers holding aligned `[u32]` storage can call
/// [`parse_single_root_words`] directly.
pub fn parse_single_root(bytes: &[u8]) -> Result<TlvItem<'_, TlvAny>, ValidationError> {
    let words = <[u32]>::ref_from_bytes(bytes).map_err(|_| ValidationError::MalformedTlvStream)?;
    parse_single_root_words(words)
}

/// Casts `item` to fixed-size leaf `T`, verifying zero header padding and no extra trailing words.
pub fn cast_exact_leaf<'a, T: TlvObject>(
    item: &TlvItem<'a, TlvAny>,
) -> Result<TlvItem<'a, T>, ValidationError> {
    check_header_no_padding(&item.container.header)?;
    let typed = item
        .cast::<T>()
        .ok_or(ValidationError::MalformedTlvStream)?;
    if !typed.extra.is_empty() {
        return Err(ValidationError::MalformedTlvStream);
    }
    Ok(typed)
}

/// Validates direct children of a oneof container in `extra`.
///
/// Calls `check_known` on each child; `Ok(true)` counts a known arm while `Ok(false)` validates
/// the child as an unknown forward-compatible extension (capped at [`MAX_UNKNOWN_CHILDREN`]).
/// Rejects more than one known arm and returns `(known_count, total_count)`.
fn validate_oneof_children(
    extra: &[u32],
    mut check_known: impl FnMut(&TlvItem<'_, TlvAny>) -> Result<bool, ValidationError>,
) -> Result<(usize, usize), ValidationError> {
    let mut known_count = 0usize;
    let mut unknown_count = 0usize;
    let mut total_count = 0usize;
    for_each_child_exact(extra, |child| {
        total_count = total_count
            .checked_add(1)
            .ok_or(ValidationError::MalformedTlvStream)?;
        if check_known(&child)? {
            known_count = known_count
                .checked_add(1)
                .ok_or(ValidationError::MalformedTlvStream)?;
        } else {
            unknown_count = unknown_count
                .checked_add(1)
                .ok_or(ValidationError::MalformedTlvStream)?;
            if unknown_count > MAX_UNKNOWN_CHILDREN {
                return Err(ValidationError::MalformedTlvStream);
            }
            check_header_allow_padding(&child.container.header, &child.container.payload, false)?;
        }
        Ok(())
    })?;
    if known_count > 1 {
        return Err(ValidationError::MalformedTlvStream);
    }
    Ok((known_count, total_count))
}

fn validate_oneof_nonempty(
    extra: &[u32],
    check_known: impl FnMut(&TlvItem<'_, TlvAny>) -> Result<bool, ValidationError>,
) -> Result<(), ValidationError> {
    let (_, total_count) = validate_oneof_children(extra, check_known)?;
    if total_count == 0 {
        return Err(ValidationError::MalformedTlvStream);
    }
    Ok(())
}

fn check_exact_leaf_word_len(
    item: &TlvItem<'_, TlvAny>,
    expected_words: usize,
) -> Result<(), ValidationError> {
    check_header_no_padding(&item.container.header)?;
    if usize::from(item.container.header.word_len) != expected_words {
        return Err(ValidationError::MalformedTlvStream);
    }
    Ok(())
}

fn validate_digest_leaf(item: &TlvItem<'_, TlvAny>) -> Result<bool, ValidationError> {
    let expected = match item.container.header.tag {
        Sha2_256Digest::TAG => Some(word_size_of::<Sha2_256Digest>()),
        Sha3_256Digest::TAG => Some(word_size_of::<Sha3_256Digest>()),
        Sha2_384Digest::TAG => Some(word_size_of::<Sha2_384Digest>()),
        Sha3_384Digest::TAG => Some(word_size_of::<Sha3_384Digest>()),
        Sha2_512Digest::TAG => Some(word_size_of::<Sha2_512Digest>()),
        Sha3_512Digest::TAG => Some(word_size_of::<Sha3_512Digest>()),
        _ => None,
    };
    if let Some(words) = expected {
        check_exact_leaf_word_len(item, words)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Validates a `PayloadVersion` (`VERS`) item and its optional `ImageVersion` (`IVER`) child.
pub fn validate_vers_item(vers: &TlvItem<'_, PayloadVersion>) -> Result<(), ValidationError> {
    validate_vers_item_with_options(vers, true)
}

/// Validates a `PayloadVersion` (`VERS`) item with configurable `ASCII(Z)` enforcement on
/// `image_vendor` and `image_family`.
///
/// The optional `ImageVersion` (`IVER`) child always enforces printable ASCII (`0x20..=0x7e`)
/// regardless of `require_ascii_names`. `VERS.security_version == 0` is wire-valid for initial
/// factory images while host tooling requires explicit configuration.
pub fn validate_vers_item_with_options(
    vers: &TlvItem<'_, PayloadVersion>,
    require_ascii_names: bool,
) -> Result<(), ValidationError> {
    check_header_no_padding(&vers.container.header)?;
    if require_ascii_names {
        extract_ascii_name(&vers.data.image_vendor.name)?;
        extract_ascii_name(&vers.data.image_family.name)?;
    }

    match vers.data.image_domain {
        ImageDomain::PROD | ImageDomain::DEV | ImageDomain::TEST => {}
        _ => return Err(ValidationError::InvalidImageDomain),
    }

    validate_oneof_children(vers.extra, |child| {
        if child.container.header.tag == ImageVersion::TAG {
            check_header_allow_padding(&child.container.header, &child.container.payload, true)?;
            let iver = child
                .cast::<ImageVersion>()
                .ok_or(ValidationError::MalformedTlvStream)?;
            let ver_bytes = iver.version();
            if ver_bytes.is_empty() || !ver_bytes.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
                return Err(ValidationError::InvalidAsciiString);
            }
            Ok(true)
        } else {
            Ok(false)
        }
    })?;
    Ok(())
}

/// Validates a `Measurement` (`MEAS`) item and its single known digest leaf, allowing bounded
/// unknown extension children for forward compatibility.
pub fn validate_meas_item(meas: &TlvItem<'_, Measurement>) -> Result<(), ValidationError> {
    check_header_no_padding(&meas.container.header)?;
    let (known_count, _) = validate_oneof_children(meas.extra, validate_digest_leaf)?;
    if known_count == 0 {
        return Err(ValidationError::MissingMeasurementDigest {
            group: meas.data.measurement_group,
        });
    }
    Ok(())
}

pub(crate) fn expected_pkey_leaf_word_len(tag: u32) -> Option<usize> {
    match tag {
        P256PublicMaterial::TAG => Some(word_size_of::<P256PublicMaterial>()),
        SlhDsaPublicMaterial::TAG => Some(word_size_of::<SlhDsaPublicMaterial>()),
        MlDsa44PublicMaterial::TAG => Some(word_size_of::<MlDsa44PublicMaterial>()),
        HybridP256SlhDsaPublicMaterial::TAG => {
            Some(word_size_of::<HybridP256SlhDsaPublicMaterial>())
        }
        HybridP256MlDsa44PublicMaterial::TAG => {
            Some(word_size_of::<HybridP256MlDsa44PublicMaterial>())
        }
        P384PublicMaterial::TAG => Some(word_size_of::<P384PublicMaterial>()),
        HybridP384SlhDsaPublicMaterial::TAG => {
            Some(word_size_of::<HybridP384SlhDsaPublicMaterial>())
        }
        HybridP384MlDsa44PublicMaterial::TAG => {
            Some(word_size_of::<HybridP384MlDsa44PublicMaterial>())
        }
        Rsa2048PublicMaterial::TAG => Some(word_size_of::<Rsa2048PublicMaterial>()),
        Rsa3072PublicMaterial::TAG => Some(word_size_of::<Rsa3072PublicMaterial>()),
        Rsa4096PublicMaterial::TAG => Some(word_size_of::<Rsa4096PublicMaterial>()),
        _ => None,
    }
}

pub(crate) fn expected_sign_leaf_word_len(tag: u32) -> Option<usize> {
    match tag {
        P256Signature::TAG => Some(word_size_of::<P256Signature>()),
        SlhDsaSignature::TAG => Some(word_size_of::<SlhDsaSignature>()),
        MlDsa44Signature::TAG => Some(word_size_of::<MlDsa44Signature>()),
        HybridP256SlhDsaSignature::TAG => Some(word_size_of::<HybridP256SlhDsaSignature>()),
        HybridP256MlDsa44Signature::TAG => Some(word_size_of::<HybridP256MlDsa44Signature>()),
        P384Signature::TAG => Some(word_size_of::<P384Signature>()),
        HybridP384SlhDsaSignature::TAG => Some(word_size_of::<HybridP384SlhDsaSignature>()),
        HybridP384MlDsa44Signature::TAG => Some(word_size_of::<HybridP384MlDsa44Signature>()),
        _ => None,
    }
}

pub(crate) fn expected_sign_tag_for_pkey_tag(tag: u32) -> Option<u32> {
    match tag {
        P256PublicMaterial::TAG => Some(P256Signature::TAG),
        SlhDsaPublicMaterial::TAG => Some(SlhDsaSignature::TAG),
        MlDsa44PublicMaterial::TAG => Some(MlDsa44Signature::TAG),
        HybridP256SlhDsaPublicMaterial::TAG => Some(HybridP256SlhDsaSignature::TAG),
        HybridP256MlDsa44PublicMaterial::TAG => Some(HybridP256MlDsa44Signature::TAG),
        P384PublicMaterial::TAG => Some(P384Signature::TAG),
        HybridP384SlhDsaPublicMaterial::TAG => Some(HybridP384SlhDsaSignature::TAG),
        HybridP384MlDsa44PublicMaterial::TAG => Some(HybridP384MlDsa44Signature::TAG),
        _ => None,
    }
}

pub(crate) fn pkey_material_tag(km: &PublicKeyKeyMaterial<'_>) -> u32 {
    match km {
        PublicKeyKeyMaterial::P256(_) => P256PublicMaterial::TAG,
        PublicKeyKeyMaterial::Slhdsa(_) => SlhDsaPublicMaterial::TAG,
        PublicKeyKeyMaterial::Mldsa(_) => MlDsa44PublicMaterial::TAG,
        PublicKeyKeyMaterial::HybridP256Slhdsa(_) => HybridP256SlhDsaPublicMaterial::TAG,
        PublicKeyKeyMaterial::HybridP256Mldsa(_) => HybridP256MlDsa44PublicMaterial::TAG,
        PublicKeyKeyMaterial::P384(_) => P384PublicMaterial::TAG,
        PublicKeyKeyMaterial::HybridP384Slhdsa(_) => HybridP384SlhDsaPublicMaterial::TAG,
        PublicKeyKeyMaterial::HybridP384Mldsa(_) => HybridP384MlDsa44PublicMaterial::TAG,
        PublicKeyKeyMaterial::Rsa2048(_) => Rsa2048PublicMaterial::TAG,
        PublicKeyKeyMaterial::Rsa3072(_) => Rsa3072PublicMaterial::TAG,
        PublicKeyKeyMaterial::Rsa4096(_) => Rsa4096PublicMaterial::TAG,
    }
}

fn signature_variant_tag(sig: &SignatureSignature<'_>) -> u32 {
    match sig {
        SignatureSignature::P256(_) => P256Signature::TAG,
        SignatureSignature::Slhdsa(_) => SlhDsaSignature::TAG,
        SignatureSignature::Mldsa(_) => MlDsa44Signature::TAG,
        SignatureSignature::HybridP256Slhdsa(_) => HybridP256SlhDsaSignature::TAG,
        SignatureSignature::HybridP256Mldsa(_) => HybridP256MlDsa44Signature::TAG,
        SignatureSignature::P384(_) => P384Signature::TAG,
        SignatureSignature::HybridP384Slhdsa(_) => HybridP384SlhDsaSignature::TAG,
        SignatureSignature::HybridP384Mldsa(_) => HybridP384MlDsa44Signature::TAG,
    }
}

/// Validates a `PublicKey` (`PKEY`) item and its key-material leaf, allowing at most one known
/// arm and bounded unknown extension/future-algorithm children.
pub fn validate_pkey_item(pkey: &TlvItem<'_, PublicKey>) -> Result<(), ValidationError> {
    check_header_no_padding(&pkey.container.header)?;
    validate_oneof_nonempty(pkey.extra, |child| {
        if let Some(words) = expected_pkey_leaf_word_len(child.container.header.tag) {
            check_exact_leaf_word_len(child, words)?;
            Ok(true)
        } else {
            Ok(false)
        }
    })
}

/// Validates a `Signature` (`SIGN`) item and its signature leaf, allowing at most one known
/// arm and bounded unknown extension/future-algorithm children.
pub fn validate_sign_item(sign: &TlvItem<'_, Signature>) -> Result<(), ValidationError> {
    check_header_no_padding(&sign.container.header)?;
    validate_oneof_nonempty(sign.extra, |child| {
        if let Some(words) = expected_sign_leaf_word_len(child.container.header.tag) {
            check_exact_leaf_word_len(child, words)?;
            Ok(true)
        } else {
            Ok(false)
        }
    })
}

/// Validates a single `SignatureContainer` (`SIGC`) structure (`PKEY` + `SIGN` algorithm pairing).
pub fn validate_sigc_structure(
    sigc: &TlvItem<'_, SignatureContainer>,
) -> Result<(), ValidationError> {
    check_header_no_padding(&sigc.container.header)?;

    let mut pkey_count = 0usize;
    let mut sign_count = 0usize;
    let mut unknown_count = 0usize;
    let mut seen_sign = false;

    for_each_child_exact(sigc.extra, |child| {
        if child.container.header.tag == PublicKey::TAG {
            if seen_sign {
                return Err(ValidationError::MalformedSignatureContainer);
            }
            pkey_count = pkey_count
                .checked_add(1)
                .ok_or(ValidationError::MalformedSignatureContainer)?;
            let pkey = child
                .cast::<PublicKey>()
                .ok_or(ValidationError::MalformedTlvStream)?;
            validate_pkey_item(&pkey)?;
        } else if child.container.header.tag == Signature::TAG {
            seen_sign = true;
            sign_count = sign_count
                .checked_add(1)
                .ok_or(ValidationError::MalformedSignatureContainer)?;
            let sign = child
                .cast::<Signature>()
                .ok_or(ValidationError::MalformedTlvStream)?;
            validate_sign_item(&sign)?;
        } else {
            unknown_count = unknown_count
                .checked_add(1)
                .ok_or(ValidationError::MalformedSignatureContainer)?;
            if unknown_count > MAX_UNKNOWN_CHILDREN {
                return Err(ValidationError::MalformedSignatureContainer);
            }
            check_header_allow_padding(&child.container.header, &child.container.payload, false)?;
        }
        Ok(())
    })?;

    if pkey_count != 1 || sign_count != 1 {
        return Err(ValidationError::MalformedSignatureContainer);
    }

    let pkey = sigc
        .public_key()
        .ok_or(ValidationError::MalformedSignatureContainer)?;
    let sign = sigc
        .signature()
        .ok_or(ValidationError::MalformedSignatureContainer)?;

    match (pkey.key_material(), sign.signature()) {
        (Some(km), Some(sig))
            if expected_sign_tag_for_pkey_tag(pkey_material_tag(&km))
                == Some(signature_variant_tag(&sig)) =>
        {
            Ok(())
        }
        (None, None) => Ok(()),
        _ => Err(ValidationError::MalformedSignatureContainer),
    }
}

/// Parses and validates a standalone detached `SignatureContainer` (`SIGC`) buffer.
pub fn parse_and_validate_sigc(
    bytes: &[u8],
) -> Result<TlvItem<'_, SignatureContainer>, ValidationError> {
    let first = parse_single_root(bytes)?;
    let sigc = first
        .cast::<SignatureContainer>()
        .ok_or(ValidationError::MalformedSignatureContainer)?;
    validate_sigc_structure(&sigc)?;
    Ok(sigc)
}

fn is_known_kfip_alg_tag(tag: u32) -> bool {
    matches!(
        tag,
        P256Fingerprint::TAG
            | SlhDsaFingerprint::TAG
            | MlDsa44Fingerprint::TAG
            | HybridP256SlhDsaFingerprint::TAG
            | HybridP256MlDsa44Fingerprint::TAG
            | P384Fingerprint::TAG
            | HybridP384SlhDsaFingerprint::TAG
            | HybridP384MlDsa44Fingerprint::TAG
            | Rsa2048Fingerprint::TAG
            | Rsa3072Fingerprint::TAG
            | Rsa4096Fingerprint::TAG
    )
}

fn validate_sha2_256_384_digest_leaf(item: &TlvItem<'_, TlvAny>) -> Result<bool, ValidationError> {
    let expected = match item.container.header.tag {
        Sha2_256Digest::TAG => Some(word_size_of::<Sha2_256Digest>()),
        Sha2_384Digest::TAG => Some(word_size_of::<Sha2_384Digest>()),
        _ => None,
    };
    if let Some(words) = expected {
        check_exact_leaf_word_len(item, words)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

fn validate_sha2_256_384_container(item: &TlvItem<'_, TlvAny>) -> Result<(), ValidationError> {
    check_header_no_padding(&item.container.header)?;
    validate_oneof_nonempty(item.extra, validate_sha2_256_384_digest_leaf)
}

/// Validates the TLV framing of a `KeyRotationRecord` (`KROT`).
pub fn validate_krot_structure(krot: &TlvItem<'_, Descriptor>) -> Result<(), ValidationError> {
    check_header_no_padding(&krot.container.header)?;
    if krot.data.version == 0 {
        return Err(ValidationError::MalformedTlvStream);
    }
    let mut lgif_count = 0usize;
    let mut krot_unknown_count = 0usize;
    for_each_child_exact(krot.extra, |child| {
        match child.container.header.tag {
            KeyFingerprint::TAG => {
                check_header_no_padding(&child.container.header)?;
                let kfip = child
                    .cast::<KeyFingerprint>()
                    .ok_or(ValidationError::MalformedTlvStream)?;
                if kfip.data.key_domain == KeyDomain::UNSPECIFIED {
                    return Err(ValidationError::MalformedTlvStream);
                }
                validate_oneof_nonempty(kfip.extra, |alg_child| {
                    if is_known_kfip_alg_tag(alg_child.container.header.tag) {
                        validate_sha2_256_384_container(alg_child)?;
                        Ok(true)
                    } else {
                        Ok(false)
                    }
                })?;
            }
            ImgDescriptorDigest::TAG => {
                validate_sha2_256_384_container(&child)?;
            }
            LegacyImageFamily::TAG => {
                lgif_count = lgif_count
                    .checked_add(1)
                    .ok_or(ValidationError::MalformedTlvStream)?;
                if lgif_count > 1 {
                    return Err(ValidationError::MalformedTlvStream);
                }
                cast_exact_leaf::<LegacyImageFamily>(&child)?;
            }
            _ => {
                krot_unknown_count = krot_unknown_count
                    .checked_add(1)
                    .ok_or(ValidationError::MalformedTlvStream)?;
                if krot_unknown_count > MAX_UNKNOWN_CHILDREN {
                    return Err(ValidationError::MalformedTlvStream);
                }
                check_header_allow_padding(
                    &child.container.header,
                    &child.container.payload,
                    false,
                )?;
            }
        }
        Ok(())
    })?;
    Ok(())
}

/// Parses and structurally validates a KRR buffer (`KRSD`, `KRSL`, or bare `KROT`).
pub fn parse_and_validate_krr_root(bytes: &[u8]) -> Result<TlvItem<'_, TlvAny>, ValidationError> {
    let root = parse_single_root(bytes)?;
    match root.container.header.tag {
        SignedDescriptor::TAG => {
            let krsd = root
                .cast::<SignedDescriptor>()
                .ok_or(ValidationError::MalformedTlvStream)?;
            let mut has_krot = false;
            let mut sig_count = 0usize;
            let mut unknown_count = 0usize;
            for_each_child_exact(krsd.extra, |child| {
                if child.container.header.tag == Descriptor::TAG {
                    if has_krot || sig_count > 0 {
                        return Err(ValidationError::MalformedTlvStream);
                    }
                    let krot = child
                        .cast::<Descriptor>()
                        .ok_or(ValidationError::MalformedTlvStream)?;
                    validate_krot_structure(&krot)?;
                    has_krot = true;
                } else if child.container.header.tag == SignatureContainer::TAG {
                    let sigc = child
                        .cast::<SignatureContainer>()
                        .ok_or(ValidationError::MalformedSignatureContainer)?;
                    validate_sigc_structure(&sigc)?;
                    sig_count = sig_count
                        .checked_add(1)
                        .ok_or(ValidationError::MalformedTlvStream)?;
                } else {
                    unknown_count = unknown_count
                        .checked_add(1)
                        .ok_or(ValidationError::MalformedTlvStream)?;
                    if unknown_count > MAX_UNKNOWN_CHILDREN {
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
            if !has_krot || sig_count == 0 {
                return Err(ValidationError::MalformedTlvStream);
            }
        }
        SealedDescriptor::TAG => {
            let krsl = root
                .cast::<SealedDescriptor>()
                .ok_or(ValidationError::MalformedTlvStream)?;
            let mut has_krot = false;
            let mut seal_count = 0usize;
            let mut unknown_count = 0usize;
            for_each_child_exact(krsl.extra, |child| {
                if child.container.header.tag == Descriptor::TAG {
                    if has_krot || seal_count > 0 {
                        return Err(ValidationError::MalformedTlvStream);
                    }
                    let krot = child
                        .cast::<Descriptor>()
                        .ok_or(ValidationError::MalformedTlvStream)?;
                    validate_krot_structure(&krot)?;
                    has_krot = true;
                } else if child.container.header.tag == KRSeal::TAG {
                    check_header_no_padding(&child.container.header)?;
                    seal_count = seal_count
                        .checked_add(1)
                        .ok_or(ValidationError::MalformedTlvStream)?;
                    if seal_count > 1 {
                        return Err(ValidationError::MalformedTlvStream);
                    }
                    let seal = child
                        .cast::<KRSeal>()
                        .ok_or(ValidationError::MalformedTlvStream)?;
                    validate_oneof_nonempty(seal.extra, |sc| {
                        if sc.container.header.tag == Kmac256Seal::TAG {
                            check_exact_leaf_word_len(sc, word_size_of::<Kmac256Seal>())?;
                            Ok(true)
                        } else {
                            Ok(false)
                        }
                    })?;
                } else {
                    unknown_count = unknown_count
                        .checked_add(1)
                        .ok_or(ValidationError::MalformedTlvStream)?;
                    if unknown_count > MAX_UNKNOWN_CHILDREN {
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
            if !has_krot || seal_count != 1 {
                return Err(ValidationError::MalformedTlvStream);
            }
        }
        Descriptor::TAG => {
            let krot = root
                .cast::<Descriptor>()
                .ok_or(ValidationError::MalformedTlvStream)?;
            validate_krot_structure(&krot)?;
        }
        _ => return Err(ValidationError::MalformedTlvStream),
    }
    Ok(root)
}

fn imgd_child_stage(tag: u32) -> Option<u8> {
    match tag {
        PayloadVersion::TAG => Some(1),
        Region::TAG => Some(2),
        Measurement::TAG => Some(3),
        PublicKey::TAG => Some(4),
        TargetWatchdog::TAG => Some(5),
        _ => None,
    }
}

fn validate_single_region(
    a: &Region,
    index: usize,
    options: &ValidationOptions,
    desc_start: u32,
    desc_end: u32,
    found_descriptor_region: &mut bool,
) -> Result<(), ValidationError> {
    let idx = u16::try_from(index).unwrap_or(u16::MAX);
    if options.require_ascii_names {
        extract_ascii_name(&a.name)?;
    }

    if a.size == 0 {
        return Err(ValidationError::RegionOutOfBounds { index: idx });
    }
    if !a.offset.is_multiple_of(options.region_alignment)
        || !a.size.is_multiple_of(options.region_alignment)
    {
        return Err(ValidationError::UnalignedRegion { index: idx });
    }
    if a.flags.write_protect()
        && (!a.offset.is_multiple_of(options.write_protect_alignment)
            || !a.size.is_multiple_of(options.write_protect_alignment))
    {
        return Err(ValidationError::UnalignedRegion { index: idx });
    }
    let a_end = a
        .offset
        .checked_add(a.size)
        .ok_or(ValidationError::RegionOutOfBounds { index: idx })?;
    if options.flash_size.is_some_and(|limit| a_end > limit) {
        return Err(ValidationError::RegionOutOfBounds { index: idx });
    }
    if (a.flags.into_bits() >> 7) != 0 {
        return Err(ValidationError::NonZeroReservedOrFlags);
    }
    if a.flags.measure_deferred() && !a.flags.measure() {
        return Err(ValidationError::DeferredWithoutMeasure { index: idx });
    }
    if a.flags.persistent() && a.flags.measure() {
        return Err(ValidationError::PersistentRegionCannotBeMeasured { index: idx });
    }
    if !a.flags.measure() && a.measurement_group != 0 {
        return Err(ValidationError::UnmeasuredRegionHasNonZeroGroup { index: idx });
    }

    if a.offset < desc_end && desc_start < a_end && a.flags.persistent() {
        return Err(ValidationError::DescriptorRegionMissingOrInvalid);
    }
    if a.offset <= desc_start && desc_end <= a_end {
        if a.flags.measure() || a.flags.persistent() {
            return Err(ValidationError::DescriptorRegionMissingOrInvalid);
        }
        *found_descriptor_region = true;
    }
    Ok(())
}

fn validate_imgd_children(
    imgd: &TlvItem<'_, ImageDescriptor>,
    options: &ValidationOptions,
    desc_start: u32,
    desc_end: u32,
) -> Result<(), ValidationError> {
    let mut stage = 0u8;
    let mut seen_unknown_since_stage = false;
    let mut vers_count = 0usize;
    let mut region_count = 0usize;
    let mut twch_count = 0usize;
    let mut unknown_count = 0usize;
    let mut found_descriptor_region = false;

    for_each_child_exact(imgd.extra, |child| {
        let tag = child.container.header.tag;
        if let Some(next_stage) = imgd_child_stage(tag) {
            if next_stage < stage || (next_stage == stage && seen_unknown_since_stage) {
                return Err(ValidationError::OutOfOrderOrInterleavedSubTlv);
            }
            stage = next_stage;
            seen_unknown_since_stage = false;
        } else {
            if stage == 0 {
                return Err(ValidationError::OutOfOrderOrInterleavedSubTlv);
            }
            seen_unknown_since_stage = true;
        }

        match tag {
            PayloadVersion::TAG => {
                vers_count = vers_count
                    .checked_add(1)
                    .ok_or(ValidationError::MalformedTlvStream)?;
                if vers_count > 1 {
                    return Err(ValidationError::DuplicateVersion);
                }
                let vers = child
                    .cast::<PayloadVersion>()
                    .ok_or(ValidationError::MalformedTlvStream)?;
                validate_vers_item_with_options(&vers, options.require_ascii_names)?;
            }
            Region::TAG => {
                let idx = region_count;
                region_count = region_count
                    .checked_add(1)
                    .ok_or(ValidationError::MalformedTlvStream)?;
                check_header_allow_padding(
                    &child.container.header,
                    &child.container.payload,
                    false,
                )?;
                let reg = child
                    .cast::<Region>()
                    .ok_or(ValidationError::MalformedTlvStream)?;
                if reg.extra.is_empty() && child.container.header.flags.padding_bytes() != 0 {
                    return Err(ValidationError::NonZeroReservedOrFlags);
                }
                validate_single_region(
                    reg.data,
                    idx,
                    options,
                    desc_start,
                    desc_end,
                    &mut found_descriptor_region,
                )?;
            }
            Measurement::TAG => {
                let meas = child
                    .cast::<Measurement>()
                    .ok_or(ValidationError::MalformedTlvStream)?;
                validate_meas_item(&meas)?;
            }
            PublicKey::TAG => {
                let pkey = child
                    .cast::<PublicKey>()
                    .ok_or(ValidationError::MalformedTlvStream)?;
                validate_pkey_item(&pkey)?;
                if pkey.data.key_domain == KeyDomain::UNSPECIFIED {
                    return Err(ValidationError::InvalidEmbeddedPublicKey);
                }
            }
            TargetWatchdog::TAG => {
                twch_count = twch_count
                    .checked_add(1)
                    .ok_or(ValidationError::MalformedTlvStream)?;
                if twch_count > 1 {
                    return Err(ValidationError::MalformedTlvStream);
                }
                check_header_allow_padding(
                    &child.container.header,
                    &child.container.payload,
                    false,
                )?;
                let twch = child
                    .cast::<TargetWatchdog>()
                    .ok_or(ValidationError::MalformedTlvStream)?;
                if twch.extra.is_empty() && child.container.header.flags.padding_bytes() != 0 {
                    return Err(ValidationError::NonZeroReservedOrFlags);
                }
                if twch.data.watchdog_timeout_seconds == 0 {
                    return Err(ValidationError::InvalidTargetWatchdog);
                }
            }
            _ => {
                unknown_count = unknown_count
                    .checked_add(1)
                    .ok_or(ValidationError::MalformedTlvStream)?;
                if unknown_count > MAX_UNKNOWN_CHILDREN {
                    return Err(ValidationError::MalformedTlvStream);
                }
                check_header_allow_padding(
                    &child.container.header,
                    &child.container.payload,
                    false,
                )?;
            }
        }
        Ok(())
    })?;

    if vers_count == 0 {
        return Err(ValidationError::MissingVersion);
    }
    if region_count == 0 {
        return Err(ValidationError::MissingRegions);
    }
    if !found_descriptor_region {
        return Err(ValidationError::DescriptorRegionMissingOrInvalid);
    }
    Ok(())
}

fn validate_region_non_overlap(imgd: &TlvItem<'_, ImageDescriptor>) -> Result<(), ValidationError> {
    let mut i = 0usize;
    for reg_a in imgd.region() {
        let idx_a = u16::try_from(i).unwrap_or(u16::MAX);
        let a = reg_a.data;
        let a_end = a
            .offset
            .checked_add(a.size)
            .ok_or(ValidationError::RegionOutOfBounds { index: idx_a })?;
        let next_i = i
            .checked_add(1)
            .ok_or(ValidationError::MalformedTlvStream)?;
        let mut j = 0usize;
        for reg_b in imgd.region() {
            if j >= next_i {
                let idx_b = u16::try_from(j).unwrap_or(u16::MAX);
                let b = reg_b.data;
                let b_end = b
                    .offset
                    .checked_add(b.size)
                    .ok_or(ValidationError::RegionOutOfBounds { index: idx_b })?;
                if !(a_end <= b.offset || b_end <= a.offset) {
                    return Err(ValidationError::RegionOverlap {
                        index_a: idx_a,
                        index_b: idx_b,
                    });
                }
            }
            j = j
                .checked_add(1)
                .ok_or(ValidationError::MalformedTlvStream)?;
        }
        i = next_i;
    }
    Ok(())
}

/// Verifies that `group` has at least one measured region and that every region in `group`
/// shares the same `measure_deferred` flag, returning that flag.
pub(crate) fn check_group_deferred_flag(
    imgd: &TlvItem<'_, ImageDescriptor>,
    group: u32,
) -> Result<bool, ValidationError> {
    let mut expected_deferred: Option<bool> = None;
    for reg in imgd.region() {
        if reg.data.flags.measure() && reg.data.measurement_group == group {
            let is_deferred = reg.data.flags.measure_deferred();
            if let Some(prev) = expected_deferred {
                if prev != is_deferred {
                    return Err(ValidationError::InconsistentDeferredFlagInGroup { group });
                }
            } else {
                expected_deferred = Some(is_deferred);
            }
        }
    }
    expected_deferred.ok_or(ValidationError::MeasurementGroupMismatch { group })
}

fn validate_meas_bijection(imgd: &TlvItem<'_, ImageDescriptor>) -> Result<(), ValidationError> {
    let mut idx_m = 0usize;
    for meas_a in imgd.measurement() {
        let g = meas_a.data.measurement_group;
        let next_m = idx_m
            .checked_add(1)
            .ok_or(ValidationError::MalformedTlvStream)?;
        let mut idx_b = 0usize;
        for meas_b in imgd.measurement() {
            if idx_b >= next_m && meas_b.data.measurement_group == g {
                return Err(ValidationError::DuplicateMeasurementGroup { group: g });
            }
            idx_b = idx_b
                .checked_add(1)
                .ok_or(ValidationError::MalformedTlvStream)?;
        }
        check_group_deferred_flag(imgd, g)?;
        idx_m = next_m;
    }

    for reg in imgd.region() {
        if reg.data.flags.measure() {
            let g = reg.data.measurement_group;
            if !imgd.measurement().any(|m| m.data.measurement_group == g) {
                return Err(ValidationError::MeasurementGroupMismatch { group: g });
            }
        }
    }
    Ok(())
}

/// Validates an `ImageDescriptor` (`IMGD`) item using default [`ValidationOptions`].
pub fn validate_imgd_structure(
    imgd: &TlvItem<'_, ImageDescriptor>,
    expected_descriptor_offset: Option<u32>,
    flash_size: Option<u32>,
    imgc_total_len: Option<u32>,
) -> Result<(), ValidationError> {
    let options = ValidationOptions::default().with_offsets(expected_descriptor_offset, flash_size);
    validate_imgd_structure_with_options(imgd, &options, imgc_total_len)
}

/// Validates an `ImageDescriptor` (`IMGD`) item against `options` and all framing and layout invariants.
pub fn validate_imgd_structure_with_options(
    imgd: &TlvItem<'_, ImageDescriptor>,
    options: &ValidationOptions,
    imgc_total_len: Option<u32>,
) -> Result<(), ValidationError> {
    check_header_no_padding(&imgd.container.header)?;
    if !options.has_valid_alignments() {
        return Err(ValidationError::InvalidValidationOptions);
    }
    if let Some(max_bytes) = options.max_imgd_bytes
        && imgd.container.as_bytes().len() > max_bytes
    {
        return Err(ValidationError::DescriptorTooLarge);
    }

    let is_primary = &imgd.data.identifier == IMG_DESCRIPTOR_MAGIC;
    let is_sub = &imgd.data.identifier == SUB_IMG_DESCRIPTOR_MAGIC;
    if !(is_primary || (options.allow_sub_image_descriptor && is_sub)) {
        return Err(ValidationError::InvalidIdentifier);
    }

    if !imgd.data.descriptor_offset.is_multiple_of(4) {
        return Err(ValidationError::DescriptorRegionMissingOrInvalid);
    }
    if is_primary
        && !imgd
            .data
            .descriptor_offset
            .is_multiple_of(options.descriptor_alignment)
    {
        return Err(ValidationError::DescriptorRegionMissingOrInvalid);
    }
    if let Some(expected) = options.expected_descriptor_offset
        && imgd.data.descriptor_offset != expected
    {
        return Err(ValidationError::DescriptorOffsetMismatch {
            actual: imgd.data.descriptor_offset,
        });
    }

    let desc_start = imgd.data.descriptor_offset;
    let min_imgc_len = imgd
        .container
        .as_bytes()
        .len()
        .checked_add(8)
        .ok_or(ValidationError::MalformedTlvStream)?;
    let desc_len = match imgc_total_len {
        Some(len) => {
            let len_usize =
                usize::try_from(len).map_err(|_| ValidationError::MalformedTlvStream)?;
            if len_usize < min_imgc_len {
                return Err(ValidationError::MalformedTlvStream);
            }
            len
        }
        None => u32::try_from(imgd.container.as_bytes().len())
            .map_err(|_| ValidationError::MalformedTlvStream)?,
    };
    let desc_end = desc_start
        .checked_add(desc_len)
        .ok_or(ValidationError::DescriptorRegionMissingOrInvalid)?;

    validate_imgd_children(imgd, options, desc_start, desc_end)?;
    validate_region_non_overlap(imgd)?;
    validate_meas_bijection(imgd)?;
    Ok(())
}

/// Parses and validates a raw byte buffer as an unsigned `ImageDescriptor` (`IMGD`) using default [`ValidationOptions`].
pub fn parse_and_validate_imgd(
    bytes: &[u8],
    expected_descriptor_offset: Option<u32>,
    flash_size: Option<u32>,
    imgc_total_len: Option<u32>,
) -> Result<TlvItem<'_, ImageDescriptor>, ValidationError> {
    let options = ValidationOptions::default().with_offsets(expected_descriptor_offset, flash_size);
    parse_and_validate_imgd_with_options(bytes, &options, imgc_total_len)
}

/// Parses and validates a raw byte buffer as an unsigned `ImageDescriptor` (`IMGD`) against `options`.
pub fn parse_and_validate_imgd_with_options<'a>(
    bytes: &'a [u8],
    options: &ValidationOptions,
    imgc_total_len: Option<u32>,
) -> Result<TlvItem<'a, ImageDescriptor>, ValidationError> {
    let first = parse_single_root(bytes)?;
    if first.container.header.tag != ImageDescriptor::TAG {
        return Err(ValidationError::MissingImageDescriptor);
    }
    let imgd = first
        .cast::<ImageDescriptor>()
        .ok_or(ValidationError::MalformedTlvStream)?;
    validate_imgd_structure_with_options(&imgd, options, imgc_total_len)?;
    Ok(imgd)
}
