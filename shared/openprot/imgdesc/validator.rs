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
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

/// Maximum number of unknown forward-compatible child TLVs permitted inside a single container
/// (bounds external flash I/O amplification and parser work against malformed descriptors).
pub const MAX_UNKNOWN_CHILDREN: usize = 64;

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

/// Parses `bytes` as a single root TLV container consuming the entire buffer.
pub fn parse_single_root(bytes: &[u8]) -> Result<TlvItem<'_, TlvAny>, ValidationError> {
    let words = <[u32]>::ref_from_bytes(bytes).map_err(|_| ValidationError::MalformedTlvStream)?;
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

fn validate_digest_leaf(
    item: &TlvItem<'_, TlvAny>,
    allow_512: bool,
) -> Result<bool, ValidationError> {
    match item.container.header.tag {
        Sha2_256Digest::TAG => {
            cast_exact_leaf::<Sha2_256Digest>(item)?;
            Ok(true)
        }
        Sha3_256Digest::TAG => {
            cast_exact_leaf::<Sha3_256Digest>(item)?;
            Ok(true)
        }
        Sha2_384Digest::TAG => {
            cast_exact_leaf::<Sha2_384Digest>(item)?;
            Ok(true)
        }
        Sha3_384Digest::TAG => {
            cast_exact_leaf::<Sha3_384Digest>(item)?;
            Ok(true)
        }
        Sha2_512Digest::TAG if allow_512 => {
            cast_exact_leaf::<Sha2_512Digest>(item)?;
            Ok(true)
        }
        Sha3_512Digest::TAG if allow_512 => {
            cast_exact_leaf::<Sha3_512Digest>(item)?;
            Ok(true)
        }
        _ => {
            check_header_allow_padding(&item.container.header, &item.container.payload, false)?;
            Ok(false)
        }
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
/// regardless of `require_ascii_names`.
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

    let mut iver_count = 0usize;
    let mut unknown_count = 0usize;
    for_each_child_exact(vers.extra, |child| {
        if child.container.header.tag == ImageVersion::TAG {
            check_header_allow_padding(&child.container.header, &child.container.payload, true)?;
            iver_count = iver_count
                .checked_add(1)
                .ok_or(ValidationError::MalformedTlvStream)?;
            if iver_count > 1 {
                return Err(ValidationError::MalformedTlvStream);
            }
            let iver = child
                .cast::<ImageVersion>()
                .ok_or(ValidationError::MalformedTlvStream)?;
            let ver_bytes = iver.version();
            if ver_bytes.is_empty() || !ver_bytes.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
                return Err(ValidationError::InvalidAsciiString);
            }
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
    Ok(())
}

fn validate_sha2_256_384_digest_leaf(item: &TlvItem<'_, TlvAny>) -> Result<bool, ValidationError> {
    match item.container.header.tag {
        Sha2_256Digest::TAG => {
            cast_exact_leaf::<Sha2_256Digest>(item)?;
            Ok(true)
        }
        Sha2_384Digest::TAG => {
            cast_exact_leaf::<Sha2_384Digest>(item)?;
            Ok(true)
        }
        _ => {
            check_header_allow_padding(&item.container.header, &item.container.payload, false)?;
            Ok(false)
        }
    }
}

/// Validates a `Measurement` (`MEAS`) item and its single known digest leaf, allowing bounded
/// unknown extension children for forward compatibility.
pub fn validate_meas_item(meas: &TlvItem<'_, Measurement>) -> Result<(), ValidationError> {
    check_header_no_padding(&meas.container.header)?;
    let mut known_count = 0usize;
    let mut unknown_count = 0usize;
    for_each_child_exact(meas.extra, |child| {
        if validate_digest_leaf(&child, true)? {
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
        }
        Ok(())
    })?;
    if known_count > 1 {
        return Err(ValidationError::MalformedTlvStream);
    }
    if known_count == 0 {
        return Err(ValidationError::MissingMeasurementDigest {
            group: meas.data.measurement_group,
        });
    }
    Ok(())
}

/// Validates a `PublicKey` (`PKEY`) item and its key-material leaf, allowing at most one known
/// arm and bounded unknown extension/future-algorithm children.
pub fn validate_pkey_item(pkey: &TlvItem<'_, PublicKey>) -> Result<(), ValidationError> {
    check_header_no_padding(&pkey.container.header)?;
    let mut known_count = 0usize;
    let mut unknown_count = 0usize;
    let mut total_count = 0usize;
    for_each_child_exact(pkey.extra, |child| {
        total_count = total_count
            .checked_add(1)
            .ok_or(ValidationError::MalformedTlvStream)?;
        let is_known = match child.container.header.tag {
            P256PublicMaterial::TAG => {
                cast_exact_leaf::<P256PublicMaterial>(&child)?;
                true
            }
            SlhDsaPublicMaterial::TAG => {
                cast_exact_leaf::<SlhDsaPublicMaterial>(&child)?;
                true
            }
            MlDsa44PublicMaterial::TAG => {
                cast_exact_leaf::<MlDsa44PublicMaterial>(&child)?;
                true
            }
            HybridP256SlhDsaPublicMaterial::TAG => {
                cast_exact_leaf::<HybridP256SlhDsaPublicMaterial>(&child)?;
                true
            }
            HybridP256MlDsa44PublicMaterial::TAG => {
                cast_exact_leaf::<HybridP256MlDsa44PublicMaterial>(&child)?;
                true
            }
            P384PublicMaterial::TAG => {
                cast_exact_leaf::<P384PublicMaterial>(&child)?;
                true
            }
            HybridP384SlhDsaPublicMaterial::TAG => {
                cast_exact_leaf::<HybridP384SlhDsaPublicMaterial>(&child)?;
                true
            }
            HybridP384MlDsa44PublicMaterial::TAG => {
                cast_exact_leaf::<HybridP384MlDsa44PublicMaterial>(&child)?;
                true
            }
            Rsa2048PublicMaterial::TAG => {
                cast_exact_leaf::<Rsa2048PublicMaterial>(&child)?;
                true
            }
            Rsa3072PublicMaterial::TAG => {
                cast_exact_leaf::<Rsa3072PublicMaterial>(&child)?;
                true
            }
            Rsa4096PublicMaterial::TAG => {
                cast_exact_leaf::<Rsa4096PublicMaterial>(&child)?;
                true
            }
            _ => {
                check_header_allow_padding(
                    &child.container.header,
                    &child.container.payload,
                    false,
                )?;
                false
            }
        };
        if is_known {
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
        }
        Ok(())
    })?;
    if known_count > 1 || total_count == 0 {
        return Err(ValidationError::MalformedTlvStream);
    }
    Ok(())
}

/// Validates a `Signature` (`SIGN`) item and its signature leaf, allowing at most one known
/// arm and bounded unknown extension/future-algorithm children.
pub fn validate_sign_item(sign: &TlvItem<'_, Signature>) -> Result<(), ValidationError> {
    check_header_no_padding(&sign.container.header)?;
    let mut known_count = 0usize;
    let mut unknown_count = 0usize;
    let mut total_count = 0usize;
    for_each_child_exact(sign.extra, |child| {
        total_count = total_count
            .checked_add(1)
            .ok_or(ValidationError::MalformedTlvStream)?;
        let is_known = match child.container.header.tag {
            P256Signature::TAG => {
                cast_exact_leaf::<P256Signature>(&child)?;
                true
            }
            SlhDsaSignature::TAG => {
                cast_exact_leaf::<SlhDsaSignature>(&child)?;
                true
            }
            MlDsa44Signature::TAG => {
                cast_exact_leaf::<MlDsa44Signature>(&child)?;
                true
            }
            HybridP256SlhDsaSignature::TAG => {
                cast_exact_leaf::<HybridP256SlhDsaSignature>(&child)?;
                true
            }
            HybridP256MlDsa44Signature::TAG => {
                cast_exact_leaf::<HybridP256MlDsa44Signature>(&child)?;
                true
            }
            P384Signature::TAG => {
                cast_exact_leaf::<P384Signature>(&child)?;
                true
            }
            HybridP384SlhDsaSignature::TAG => {
                cast_exact_leaf::<HybridP384SlhDsaSignature>(&child)?;
                true
            }
            HybridP384MlDsa44Signature::TAG => {
                cast_exact_leaf::<HybridP384MlDsa44Signature>(&child)?;
                true
            }
            _ => {
                check_header_allow_padding(
                    &child.container.header,
                    &child.container.payload,
                    false,
                )?;
                false
            }
        };
        if is_known {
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
        }
        Ok(())
    })?;
    if known_count > 1 || total_count == 0 {
        return Err(ValidationError::MalformedTlvStream);
    }
    Ok(())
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
        (Some(PublicKeyKeyMaterial::P256(_)), Some(SignatureSignature::P256(_)))
        | (Some(PublicKeyKeyMaterial::Mldsa(_)), Some(SignatureSignature::Mldsa(_)))
        | (
            Some(PublicKeyKeyMaterial::HybridP256Mldsa(_)),
            Some(SignatureSignature::HybridP256Mldsa(_)),
        )
        | (Some(PublicKeyKeyMaterial::Slhdsa(_)), Some(SignatureSignature::Slhdsa(_)))
        | (
            Some(PublicKeyKeyMaterial::HybridP256Slhdsa(_)),
            Some(SignatureSignature::HybridP256Slhdsa(_)),
        )
        | (Some(PublicKeyKeyMaterial::P384(_)), Some(SignatureSignature::P384(_)))
        | (
            Some(PublicKeyKeyMaterial::HybridP384Slhdsa(_)),
            Some(SignatureSignature::HybridP384Slhdsa(_)),
        )
        | (
            Some(PublicKeyKeyMaterial::HybridP384Mldsa(_)),
            Some(SignatureSignature::HybridP384Mldsa(_)),
        )
        | (None, None) => Ok(()),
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

fn validate_kfip_alg_container<'a, T: TlvObject<Extension = TlvData>>(
    item: &TlvItem<'a, TlvAny>,
) -> Result<(), ValidationError> {
    check_header_no_padding(&item.container.header)?;
    let alg = item
        .cast::<T>()
        .ok_or(ValidationError::MalformedTlvStream)?;
    let mut known_count = 0usize;
    let mut unknown_count = 0usize;
    let mut total_count = 0usize;
    for_each_child_exact(alg.extra, |d| {
        total_count = total_count
            .checked_add(1)
            .ok_or(ValidationError::MalformedTlvStream)?;
        if validate_sha2_256_384_digest_leaf(&d)? {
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
        }
        Ok(())
    })?;
    if known_count > 1 || total_count == 0 {
        return Err(ValidationError::MalformedTlvStream);
    }
    Ok(())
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
                let mut known_count = 0usize;
                let mut unknown_count = 0usize;
                let mut total_count = 0usize;
                for_each_child_exact(kfip.extra, |alg_child| {
                    total_count = total_count
                        .checked_add(1)
                        .ok_or(ValidationError::MalformedTlvStream)?;
                    let is_known = match alg_child.container.header.tag {
                        P256Fingerprint::TAG => {
                            validate_kfip_alg_container::<P256Fingerprint>(&alg_child)?;
                            true
                        }
                        SlhDsaFingerprint::TAG => {
                            validate_kfip_alg_container::<SlhDsaFingerprint>(&alg_child)?;
                            true
                        }
                        MlDsa44Fingerprint::TAG => {
                            validate_kfip_alg_container::<MlDsa44Fingerprint>(&alg_child)?;
                            true
                        }
                        HybridP256SlhDsaFingerprint::TAG => {
                            validate_kfip_alg_container::<HybridP256SlhDsaFingerprint>(&alg_child)?;
                            true
                        }
                        HybridP256MlDsa44Fingerprint::TAG => {
                            validate_kfip_alg_container::<HybridP256MlDsa44Fingerprint>(
                                &alg_child,
                            )?;
                            true
                        }
                        P384Fingerprint::TAG => {
                            validate_kfip_alg_container::<P384Fingerprint>(&alg_child)?;
                            true
                        }
                        HybridP384SlhDsaFingerprint::TAG => {
                            validate_kfip_alg_container::<HybridP384SlhDsaFingerprint>(&alg_child)?;
                            true
                        }
                        HybridP384MlDsa44Fingerprint::TAG => {
                            validate_kfip_alg_container::<HybridP384MlDsa44Fingerprint>(
                                &alg_child,
                            )?;
                            true
                        }
                        Rsa2048Fingerprint::TAG => {
                            validate_kfip_alg_container::<Rsa2048Fingerprint>(&alg_child)?;
                            true
                        }
                        Rsa3072Fingerprint::TAG => {
                            validate_kfip_alg_container::<Rsa3072Fingerprint>(&alg_child)?;
                            true
                        }
                        Rsa4096Fingerprint::TAG => {
                            validate_kfip_alg_container::<Rsa4096Fingerprint>(&alg_child)?;
                            true
                        }
                        _ => {
                            check_header_allow_padding(
                                &alg_child.container.header,
                                &alg_child.container.payload,
                                false,
                            )?;
                            false
                        }
                    };
                    if is_known {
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
                    }
                    Ok(())
                })?;
                if known_count > 1 || total_count == 0 {
                    return Err(ValidationError::MalformedTlvStream);
                }
            }
            ImgDescriptorDigest::TAG => {
                check_header_no_padding(&child.container.header)?;
                let iddg = child
                    .cast::<ImgDescriptorDigest>()
                    .ok_or(ValidationError::MalformedTlvStream)?;
                let mut known_count = 0usize;
                let mut unknown_count = 0usize;
                let mut total_count = 0usize;
                for_each_child_exact(iddg.extra, |d| {
                    total_count = total_count
                        .checked_add(1)
                        .ok_or(ValidationError::MalformedTlvStream)?;
                    if validate_sha2_256_384_digest_leaf(&d)? {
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
                    }
                    Ok(())
                })?;
                if known_count > 1 || total_count == 0 {
                    return Err(ValidationError::MalformedTlvStream);
                }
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
                    let mut seal_known = 0usize;
                    let mut seal_unknown = 0usize;
                    let mut seal_total = 0usize;
                    for_each_child_exact(seal.extra, |sc| {
                        seal_total = seal_total
                            .checked_add(1)
                            .ok_or(ValidationError::MalformedTlvStream)?;
                        if sc.container.header.tag == Kmac256Seal::TAG {
                            cast_exact_leaf::<Kmac256Seal>(&sc)?;
                            seal_known = seal_known
                                .checked_add(1)
                                .ok_or(ValidationError::MalformedTlvStream)?;
                        } else {
                            seal_unknown = seal_unknown
                                .checked_add(1)
                                .ok_or(ValidationError::MalformedTlvStream)?;
                            if seal_unknown > MAX_UNKNOWN_CHILDREN {
                                return Err(ValidationError::MalformedTlvStream);
                            }
                            check_header_allow_padding(
                                &sc.container.header,
                                &sc.container.payload,
                                false,
                            )?;
                        }
                        Ok(())
                    })?;
                    if seal_known > 1 || seal_total == 0 {
                        return Err(ValidationError::MalformedTlvStream);
                    }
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
    if !ValidationOptions::is_valid_alignment(options.region_alignment)
        || !a.offset.is_multiple_of(options.region_alignment)
        || !a.size.is_multiple_of(options.region_alignment)
    {
        return Err(ValidationError::UnalignedRegion { index: idx });
    }
    if a.flags.write_protect()
        && (!ValidationOptions::is_valid_alignment(options.write_protect_alignment)
            || !a.offset.is_multiple_of(options.write_protect_alignment)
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

    let mut stage = 0u8;
    let mut seen_unknown_since_stage = false;
    let mut vers_count = 0usize;
    let mut region_count = 0usize;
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

    // Check pairwise non-overlap across all REGN entries:
    for (i, reg_a) in imgd.region().enumerate() {
        let idx_a = u16::try_from(i).unwrap_or(u16::MAX);
        let a = reg_a.data;
        let a_end = a
            .offset
            .checked_add(a.size)
            .ok_or(ValidationError::RegionOutOfBounds { index: idx_a })?;
        for (j, reg_b) in imgd.region().enumerate().skip(i.saturating_add(1)) {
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
    }

    // Check MEAS bijection and measure_deferred consistency per group:
    for (idx_m, meas_a) in imgd.measurement().enumerate() {
        let g = meas_a.data.measurement_group;
        for meas_b in imgd.measurement().skip(idx_m.saturating_add(1)) {
            if meas_b.data.measurement_group == g {
                return Err(ValidationError::DuplicateMeasurementGroup { group: g });
            }
        }

        let mut group_region_count = 0usize;
        let mut expected_deferred: Option<bool> = None;
        for reg in imgd.region() {
            if reg.data.flags.measure() && reg.data.measurement_group == g {
                group_region_count = group_region_count
                    .checked_add(1)
                    .ok_or(ValidationError::MalformedTlvStream)?;
                let is_def = reg.data.flags.measure_deferred();
                if let Some(prev) = expected_deferred {
                    if prev != is_def {
                        return Err(ValidationError::InconsistentDeferredFlagInGroup { group: g });
                    }
                } else {
                    expected_deferred = Some(is_def);
                }
            }
        }
        if group_region_count == 0 {
            return Err(ValidationError::MeasurementGroupMismatch { group: g });
        }
    }

    for reg in imgd.region() {
        if reg.data.flags.measure() {
            let g = reg.data.measurement_group;
            let has_meas = imgd.measurement().any(|m| m.data.measurement_group == g);
            if !has_meas {
                return Err(ValidationError::MeasurementGroupMismatch { group: g });
            }
        }
    }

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
