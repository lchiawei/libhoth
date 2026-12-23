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

//! Cryptographic primitives, public key parsing, and key fingerprints.
//!
//! Every parser accepts the encodings that real signing services hand out
//! (raw, DER/SPKI, PEM) and normalises them into the `crypto_tlv` public
//! material structs the firmware uses. Fingerprints are then computed by the
//! firmware's own [`FingerprintableKey`] implementation, so the tool cannot
//! disagree with the device about what a fingerprint covers.
//!
//! # Byte order
//!
//! `crypto.proto` stores P-256 coordinates and scalars **little-endian** on
//! the wire, so their parsers return big-endian DER bytes and convert once in
//! [`le_bytes`] / [`le_words`]. RSA moduli stay **big-endian** to match the
//! V1 payload `ImageDescriptor` bytes that firmware fingerprints on flash.

use alloc::string::String;
use alloc::vec::Vec;
use anyhow::Context;
use anyhow::Result;
use anyhow::anyhow;
use anyhow::bail;
use anyhow::ensure;
use base64::Engine as _;
use crypto_tlv::HybridP256MlDsa44PublicMaterial;
use crypto_tlv::HybridP256SlhDsaPublicMaterial;
use crypto_tlv::MlDsa44PublicMaterial;
use crypto_tlv::P256PublicMaterial;
use crypto_tlv::Rsa2048PublicMaterial;
use crypto_tlv::Rsa3072PublicMaterial;
use crypto_tlv::Rsa4096PublicMaterial;
use crypto_tlv::SlhDsaPublicMaterial;
use openprot_fingerprints::FingerprintableKey;
use serde::Deserialize;
use serde::Serialize;

// -----------------------------------------------------------------------------
// FIPS 180-4 SHA2-256 (shared no_std) & BoringSSL-backed Host Primitives
// -----------------------------------------------------------------------------

pub use crate::bssl::BsslBackendError;
pub use crate::bssl::ZeroizingBytes;
pub use crate::bssl::ZeroizingVec;
pub use openprot_sha256_sw::Sha256;
pub use openprot_sha256_sw::sha256;

/// Length of an ML-DSA-44 private seed, in bytes.
pub const MLDSA44_PRIVATE_SEED_BYTES: usize = 32;

/// Length of an ML-DSA-44 message representative `mu`, in bytes.
pub const MLDSA44_MU_BYTES: usize = 64;

/// Length of an ML-DSA-44 public key, in bytes.
pub const MLDSA44_PUBLIC_KEY_LEN: usize = 1312;

/// Length of an ML-DSA-44 signature, in bytes.
pub const MLDSA44_SIGNATURE_LEN: usize = 2420;

/// Length of a raw P-256 public key (`x || y`), in bytes.
pub const P256_PUBLIC_KEY_LEN: usize = 64;

/// Length of a raw P-256 signature (`r || s`), in bytes.
pub const P256_SIGNATURE_LEN: usize = 64;

/// Length of an SLH-DSA-SHA2-128s public key (`PK.seed || PK.root`), in bytes.
pub const SLHDSA128S_PUBLIC_KEY_LEN: usize = 32;

/// Length of an SLH-DSA-SHA2-128s signature, in bytes.
pub const SLHDSA128S_SIGNATURE_LEN: usize = 7856;

/// The only RSA public exponent the firmware supports (F4); it is not carried
/// on the wire, so any other exponent must be rejected at build time.
const RSA_PUBLIC_EXPONENT_F4: [u8; 3] = [0x01, 0x00, 0x01];

/// DER `AlgorithmIdentifier` contents for RSA (`rsaEncryption` OID `1.2.840.113549.1.1.1`, NULL).
const RSA_SPKI_ALGORITHM_ID: [u8; 13] = [
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, // rsaEncryption
    0x05, 0x00, // NULL
];

/// DER `AlgorithmIdentifier` contents for ECDSA P-256 (`id-ecPublicKey`, `prime256v1`).
const P256_SPKI_ALGORITHM_ID: [u8; 19] = [
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // 1.2.840.10045.2.1
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, // 1.2.840.10045.3.1.7
];

/// DER-encoded ML-DSA-44 OID (`2.16.840.1.101.3.4.3.17`, RFC 9881).
const MLDSA44_OID_DER: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11,
];

/// DER-encoded pure SLH-DSA-SHA2-128s OID (`2.16.840.1.101.3.4.3.20`, FIPS 205).
const SLHDSA128S_OID_DER: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x14,
];

/// DER-encoded pre-hash SLH-DSA-SHA2-128s-with-SHA256 OID (`2.16.840.1.101.3.4.3.35`, FIPS 205).
const HASH_SLHDSA128S_SHA256_OID_DER: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x23,
];

// -----------------------------------------------------------------------------
// Encoding Utilities
// -----------------------------------------------------------------------------

pub fn to_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

pub fn from_hex(s: &str) -> Result<Vec<u8>> {
    let trimmed = s.trim();
    let clean = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    Ok(hex::decode(clean)?)
}

/// Decodes `s` as either hex or standard base64.
pub fn decode_hex_or_base64(s: &str) -> Option<Vec<u8>> {
    let clean = s.trim();
    from_hex(clean)
        .ok()
        .or_else(|| base64::engine::general_purpose::STANDARD.decode(clean).ok())
}

/// Strips PEM armour from `data` (requiring matching `BEGIN`/`END` headers and
/// strictly base64-decoding the PEM body) or decodes unarmoured text as hex or
/// standard base64.
///
/// Returns `None` if `data` is not UTF-8 text, has mismatched PEM boundaries,
/// or the body does not decode.
pub fn decode_pem_or_hex(data: &[u8]) -> Option<Vec<u8>> {
    let text = core::str::from_utf8(data).ok()?;
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return None;
    }
    let has_armor = lines.iter().any(|l| l.starts_with("-----"));
    if has_armor {
        let first = lines.first()?;
        let last = lines.last()?;
        let label = first.strip_prefix("-----BEGIN ")?.strip_suffix("-----")?;
        if label.is_empty() {
            return None;
        }
        let end_label = last.strip_prefix("-----END ")?.strip_suffix("-----")?;
        if label != end_label || lines.len() < 3 {
            return None;
        }
        let inner = &lines[1..lines.len() - 1];
        if inner.iter().any(|l| l.starts_with("-----")) {
            return None;
        }
        let body: String = inner.iter().copied().collect();
        base64::engine::general_purpose::STANDARD.decode(&body).ok()
    } else {
        let body: String = lines.into_iter().collect();
        decode_hex_or_base64(&body)
    }
}

/// Like [`decode_pem_or_hex`], but zeroes both intermediate and returned buffers
/// on drop for private key inputs.
fn decode_pem_or_hex_secret(data: &[u8]) -> Option<ZeroizingVec> {
    let text = core::str::from_utf8(data).ok()?;
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return None;
    }
    let has_armor = lines.iter().any(|l| l.starts_with("-----"));
    if has_armor {
        let first = lines.first()?;
        let last = lines.last()?;
        let label = first.strip_prefix("-----BEGIN ")?.strip_suffix("-----")?;
        if label.is_empty() {
            return None;
        }
        let end_label = last.strip_prefix("-----END ")?.strip_suffix("-----")?;
        if label != end_label || lines.len() < 3 {
            return None;
        }
        let inner = &lines[1..lines.len() - 1];
        if inner.iter().any(|l| l.starts_with("-----")) {
            return None;
        }
        let mut body_bytes = Vec::with_capacity(inner.iter().map(|l| l.len()).sum());
        for line in inner {
            body_bytes.extend_from_slice(line.as_bytes());
        }
        let body = ZeroizingVec::new(body_bytes);
        base64::engine::general_purpose::STANDARD
            .decode(body.as_slice())
            .ok()
            .map(ZeroizingVec::new)
    } else {
        let mut body_bytes = Vec::with_capacity(lines.iter().map(|l| l.len()).sum());
        for line in lines {
            body_bytes.extend_from_slice(line.as_bytes());
        }
        let body = ZeroizingVec::new(body_bytes);
        let body_str = core::str::from_utf8(body.as_slice()).ok()?;
        decode_hex_or_base64(body_str).map(ZeroizingVec::new)
    }
}

fn decode_pem(data: &[u8]) -> Option<Vec<u8>> {
    decode_pem_or_hex(data)
}

/// Tries `parse` on `data` as given, then on its PEM-decoded body.
fn raw_or_pem<T>(data: &[u8], parse: impl Fn(&[u8]) -> Option<T>) -> Option<T> {
    parse(data).or_else(|| decode_pem(data).as_deref().and_then(parse))
}

/// Reverses a big-endian 256-bit integer into the little-endian byte order
/// `crypto.proto` mandates for P-256 coordinates and scalars.
pub fn le_bytes(be: &[u8; 32]) -> [u8; 32] {
    let mut le = *be;
    le.reverse();
    le
}

/// Packs a big-endian 256-bit integer into little-endian `[u32; 8]`
/// (`word[0]` holds the least significant 32 bits).
pub fn le_words(be: &[u8; 32]) -> [u32; 8] {
    words_of(&le_bytes(be))
}

/// Views 32 bytes as the eight native TLV words they occupy, in memory order.
fn words_of(bytes: &[u8; 32]) -> [u32; 8] {
    let mut out = [0u32; 8];
    for (word, chunk) in out.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*chunk);
    }
    out
}

// -----------------------------------------------------------------------------
// Minimal DER reader
// -----------------------------------------------------------------------------

const DER_INTEGER: u8 = 0x02;
const DER_BIT_STRING: u8 = 0x03;
const DER_OCTET_STRING: u8 = 0x04;
const DER_SEQUENCE: u8 = 0x30;
const DER_CTX_PRIM_0: u8 = 0x80;
const DER_CTX_PRIM_1: u8 = 0x81;
const DER_CTX_CONS_0: u8 = 0xA0;

/// Length of an ML-DSA-44 expanded private key (FIPS 204 / RFC 9881), in bytes.
const MLDSA44_EXPANDED_PRIVATE_KEY_LEN: usize = 2560;

/// Reads the next DER `(tag, value)` from `data`, advancing `pos` past it.
///
/// Handles short- and long-form lengths. Every access is bounds checked, so a
/// truncated or malformed encoding yields `None` rather than panicking on
/// untrusted input.
fn der_next<'a>(data: &'a [u8], pos: &mut usize) -> Option<(u8, &'a [u8])> {
    let tag = *data.get(*pos)?;
    let first = *data.get(pos.checked_add(1)?)? as usize;
    let (len, hdr) = if first < 0x80 {
        (first, 2usize)
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let len_start = pos.checked_add(2)?;
        let len_end = len_start.checked_add(n)?;
        let len_bytes = data.get(len_start..len_end)?;
        // Reject non-minimal DER length encodings (leading zero octet or long-form < 128).
        if len_bytes.first() == Some(&0) {
            return None;
        }
        let len = len_bytes
            .iter()
            .fold(0usize, |acc, b| acc << 8 | *b as usize);
        if len < 0x80 {
            return None;
        }
        (len, 2usize.checked_add(n)?)
    };
    let val_start = pos.checked_add(hdr)?;
    let val_end = val_start.checked_add(len)?;
    let value = data.get(val_start..val_end)?;
    *pos = val_end;
    Some((tag, value))
}

/// Reads the next DER element, requiring it to carry `tag`.
fn der_expect<'a>(data: &'a [u8], pos: &mut usize, tag: u8) -> Option<&'a [u8]> {
    match der_next(data, pos)? {
        (t, value) if t == tag => Some(value),
        _ => None,
    }
}

/// Validates a non-negative minimal DER INTEGER value and strips the single
/// leading `0x00` sign-padding octet when required for a set MSB.
fn der_unsigned(value: &[u8]) -> Option<&[u8]> {
    match value {
        [] => None,
        [0x00] => Some(value),
        [0x00, next, ..] if *next & 0x80 != 0 => Some(&value[1..]),
        [0x00, ..] => None,
        [first, ..] if *first & 0x80 != 0 => None,
        _ => Some(value),
    }
}

// -----------------------------------------------------------------------------
// P-256 Public Key & Signature Parsing
// -----------------------------------------------------------------------------

/// Splits a 64-byte `a || b` buffer into its two 32-byte halves.
fn split_halves(data: &[u8; 64]) -> ([u8; 32], [u8; 32]) {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    for (dst, &src) in a.iter_mut().zip(data.iter().take(32)) {
        *dst = src;
    }
    for (dst, &src) in b.iter_mut().zip(data.iter().skip(32)) {
        *dst = src;
    }
    (a, b)
}

/// Extracts an uncompressed SEC1 P-256 point (`0x04 || X || Y`) from a bare
/// 65-byte point or a DER X.509 `SubjectPublicKeyInfo` with the P-256
/// `AlgorithmIdentifier`.
fn uncompressed_point(data: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    let raw = if data.len() == P256_PUBLIC_KEY_LEN + 1 {
        data
    } else {
        let (alg_id, key) = spki_parts(data)?;
        if alg_id != P256_SPKI_ALGORITHM_ID {
            return None;
        }
        key
    };
    let [0x04, rest @ ..] = raw else {
        return None;
    };
    let point: &[u8; P256_PUBLIC_KEY_LEN] = rest.try_into().ok()?;
    Some(split_halves(point))
}

/// Parses a P-256 public key into its big-endian `(x, y)` coordinates.
pub fn parse_p256_public_key(data: &[u8]) -> Result<([u8; 32], [u8; 32])> {
    // Bare `X || Y`, with no SEC1 point prefix.
    if let Ok(xy) = <&[u8; P256_PUBLIC_KEY_LEN]>::try_from(data) {
        return Ok(split_halves(xy));
    }
    // A bare SEC1 point, binary DER/SPKI wrapping one, or PEM of either.
    raw_or_pem(data, uncompressed_point).context("Unrecognized P-256 public key encoding")
}

/// Parses a P-256 signature into its big-endian `(r, s)` scalars.
pub fn parse_p256_signature(data: &[u8]) -> Result<([u8; 32], [u8; 32])> {
    if let Ok(rs) = <&[u8; P256_SIGNATURE_LEN]>::try_from(data) {
        return Ok(split_halves(rs));
    }
    parse_der_signature(data).context("Expected 64-byte raw or DER P-256 signature")
}

/// Parses a DER `SEQUENCE { INTEGER r, INTEGER s }` ECDSA signature.
fn parse_der_signature(data: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    let seq = der_expect(data, &mut 0, DER_SEQUENCE)?;
    let mut pos = 0;
    let r = pad_to_32(der_unsigned(der_expect(seq, &mut pos, DER_INTEGER)?)?)?;
    let s = pad_to_32(der_unsigned(der_expect(seq, &mut pos, DER_INTEGER)?)?)?;
    Some((r, s))
}

/// Left-pads a big-endian integer of at most 32 bytes to exactly 32.
fn pad_to_32(bytes: &[u8]) -> Option<[u8; 32]> {
    if bytes.len() > 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(bytes);
    Some(out)
}

// -----------------------------------------------------------------------------
// ML-DSA-44 / SLH-DSA Public Key & Signature Parsing
// -----------------------------------------------------------------------------

/// Splits an X.509 `SubjectPublicKeyInfo`
/// (`SEQUENCE { AlgorithmIdentifier, BIT STRING { 0x00, key } }`) into its
/// raw `AlgorithmIdentifier` contents and `subjectPublicKey` payload bytes.
fn spki_parts(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut outer_pos = 0;
    let spki = der_expect(data, &mut outer_pos, DER_SEQUENCE)?;
    if outer_pos != data.len() {
        return None;
    }
    let mut pos = 0;
    let alg_id = der_expect(spki, &mut pos, DER_SEQUENCE)?;
    let [0x00, key @ ..] = der_expect(spki, &mut pos, DER_BIT_STRING)? else {
        return None;
    };
    (pos == spki.len()).then_some((alg_id, key))
}

/// The `subjectPublicKey` payload of an X.509 `SubjectPublicKeyInfo` whose
/// `AlgorithmIdentifier` matches `expected_alg_id`.
fn spki_key_with_alg<'a>(data: &'a [u8], expected_alg_id: &[u8]) -> Option<&'a [u8]> {
    let (alg_id, key) = spki_parts(data)?;
    (alg_id == expected_alg_id).then_some(key)
}

/// An `N`-byte opaque public key, either bare or wrapped in DER SPKI matching
/// one of `allowed_alg_ids` (exact `AlgorithmIdentifier` contents with no
/// unexpected trailing parameters).
fn raw_or_spki_with_alg<const N: usize>(data: &[u8], allowed_alg_ids: &[&[u8]]) -> Option<[u8; N]> {
    if let Ok(raw) = <[u8; N]>::try_from(data) {
        return Some(raw);
    }
    let (alg_id, key) = spki_parts(data)?;
    if !allowed_alg_ids.contains(&alg_id) {
        return None;
    }
    key.try_into().ok()
}

pub fn parse_mldsa44_public_key(data: &[u8]) -> Result<[u8; MLDSA44_PUBLIC_KEY_LEN]> {
    raw_or_pem(data, |b| raw_or_spki_with_alg(b, &[&MLDSA44_OID_DER]))
        .context("Expected 1312-byte raw or SPKI PEM ML-DSA-44 public key")
}

/// Parses an SLH-DSA-SHA2-128s public key from raw bytes, `RAW:SPHINCS+` PEM,
/// or DER/PEM SPKI (accepting both pure `id-slh-dsa-sha2-128s` and pre-hash
/// `id-hash-slh-dsa-sha2-128s-with-sha256` OIDs with absent parameters).
pub fn parse_slhdsa128s_public_key(data: &[u8]) -> Result<[u8; SLHDSA128S_PUBLIC_KEY_LEN]> {
    raw_or_pem(data, |b| {
        raw_or_spki_with_alg(b, &[&SLHDSA128S_OID_DER, &HASH_SLHDSA128S_SHA256_OID_DER])
    })
    .context("Expected 32-byte raw, RAW PEM, or SPKI SLH-DSA-SHA2-128s public key")
}

pub fn parse_mldsa44_signature(data: &[u8]) -> Result<[u8; MLDSA44_SIGNATURE_LEN]> {
    raw_or_pem(data, |b| <[u8; MLDSA44_SIGNATURE_LEN]>::try_from(b).ok())
        .context("Expected 2420-byte raw, hex, or base64 ML-DSA-44 signature")
}

/// Strictly parses a DER-encoded PKCS#8 / RFC 5958 `OneAsymmetricKey` for ML-DSA-44
/// (`OID 2.16.840.1.101.3.4.3.17`, absent algorithm parameters) and extracts the
/// 32-byte seed from a seed-bearing RFC 9881 / OpenSSL `privateKey` encoding:
/// - `[0]` implicit primitive `OCTET STRING` of exact 32 bytes (RFC 9881 `seed` CHOICE)
/// - `OCTET STRING` of exact 32 bytes (wrapped seed)
/// - `SEQUENCE { OCTET STRING(32), OCTET STRING(2560) }` (RFC 9881 `both` CHOICE)
///
/// If an optional v2 `[1] IMPLICIT PublicKey` field is present, verifies it
/// matches the public key derived from the seed. Rejects SPKI public keys,
/// expanded-only 2560-byte private keys, wrong OIDs or unexpected algorithm
/// parameters, and any trailing bytes.
fn parse_mldsa44_pkcs8_der(bytes: &[u8]) -> Option<ZeroizingBytes<MLDSA44_PRIVATE_SEED_BYTES>> {
    let mut outer_pos = 0;
    let pki = der_expect(bytes, &mut outer_pos, DER_SEQUENCE)?;
    if outer_pos != bytes.len() {
        return None;
    }

    let mut pos = 0;
    let version = der_expect(pki, &mut pos, DER_INTEGER)?;
    let allow_public_key = match version {
        [0x00] => false,
        [0x01] => true,
        _ => return None,
    };

    let alg_id = der_expect(pki, &mut pos, DER_SEQUENCE)?;
    if alg_id != MLDSA44_OID_DER {
        return None;
    }

    let priv_key = der_expect(pki, &mut pos, DER_OCTET_STRING)?;

    // Optional RFC 5958 trailing fields: [0] IMPLICIT Attributes and (v2 only) [1] IMPLICIT PublicKey.
    if pos < pki.len() && pki.get(pos) == Some(&DER_CTX_CONS_0) {
        let _attrs = der_expect(pki, &mut pos, DER_CTX_CONS_0)?;
    }
    let embedded_pub_key =
        if allow_public_key && pos < pki.len() && pki.get(pos) == Some(&DER_CTX_PRIM_1) {
            Some(der_expect(pki, &mut pos, DER_CTX_PRIM_1)?)
        } else {
            None
        };
    if pos != pki.len() {
        return None;
    }

    let mut inner_pos = 0;
    let (inner_tag, inner_val) = der_next(priv_key, &mut inner_pos)?;
    if inner_pos != priv_key.len() {
        return None;
    }

    let seed_slice: &[u8] = match inner_tag {
        DER_CTX_PRIM_0 | DER_OCTET_STRING => inner_val,
        DER_SEQUENCE => {
            // RFC 9881 Section 6 `both` choice (`SEQUENCE { seed, expandedKey }`):
            // BoringSSL's public `openssl/mldsa.h` API does not expose expanded-key
            // serialization for direct byte comparison, so `seed` is authoritative and
            // any optional v2 `publicKey` field is cross-checked below against
            // `mldsa44_pub_from_seed(&seed)`.
            let mut seq_pos = 0;
            let seed_bytes = der_expect(inner_val, &mut seq_pos, DER_OCTET_STRING)?;
            let expanded_bytes = der_expect(inner_val, &mut seq_pos, DER_OCTET_STRING)?;
            if seq_pos != inner_val.len()
                || expanded_bytes.len() != MLDSA44_EXPANDED_PRIVATE_KEY_LEN
            {
                return None;
            }
            seed_bytes
        }
        _ => return None,
    };
    if seed_slice.len() != MLDSA44_PRIVATE_SEED_BYTES {
        return None;
    }
    let mut seed = ZeroizingBytes::new([0u8; MLDSA44_PRIVATE_SEED_BYTES]);
    seed.copy_from_slice(seed_slice);

    if let Some(pk_bits) = embedded_pub_key {
        let [0x00, expected_pk @ ..] = pk_bits else {
            return None;
        };
        if expected_pk.len() != MLDSA44_PUBLIC_KEY_LEN {
            return None;
        }
        let mut derived_pk = [0u8; MLDSA44_PUBLIC_KEY_LEN];
        crate::bssl::mldsa44_pub_from_seed(&seed, &mut derived_pk).ok()?;
        if derived_pk.as_slice() != expected_pk {
            return None;
        }
    }

    Some(seed)
}

/// Parses a 32-byte ML-DSA-44 private seed from raw 32 bytes, hex/base64/PEM,
/// or a strict PKCS#8 / RFC 5958 DER/PEM `OneAsymmetricKey` tagged with the
/// ML-DSA-44 OID.
pub fn parse_mldsa44_private_seed(
    data: &[u8],
) -> Result<ZeroizingBytes<MLDSA44_PRIVATE_SEED_BYTES>> {
    if data.len() == MLDSA44_PRIVATE_SEED_BYTES {
        let mut seed = ZeroizingBytes::new([0u8; MLDSA44_PRIVATE_SEED_BYTES]);
        seed.copy_from_slice(data);
        return Ok(seed);
    }
    if let Some(decoded) = decode_pem_or_hex_secret(data) {
        if decoded.len() == MLDSA44_PRIVATE_SEED_BYTES {
            let mut seed = ZeroizingBytes::new([0u8; MLDSA44_PRIVATE_SEED_BYTES]);
            seed.copy_from_slice(decoded.as_slice());
            return Ok(seed);
        }
        if let Some(seed) = parse_mldsa44_pkcs8_der(decoded.as_slice()) {
            return Ok(seed);
        }
    }
    if let Some(seed) = parse_mldsa44_pkcs8_der(data) {
        return Ok(seed);
    }
    Err(anyhow!(
        "Expected 32-byte raw, PEM/hex, or PKCS#8 ML-DSA-44 private seed"
    ))
}

/// Derives an encoded 1312-byte ML-DSA-44 public key from a 32-byte private `seed`.
pub fn mldsa44_pub_from_seed(
    seed: &[u8; MLDSA44_PRIVATE_SEED_BYTES],
    out_public_key: &mut [u8; MLDSA44_PUBLIC_KEY_LEN],
) -> Result<()> {
    crate::bssl::mldsa44_pub_from_seed(seed, out_public_key)
}

/// Computes the 64-byte FIPS 204 Pure ML-DSA-44 message representative `mu`
/// (empty context) over `message` under `public_key`.
pub fn compute_mldsa44_mu(
    public_key: &[u8; MLDSA44_PUBLIC_KEY_LEN],
    message: &[u8],
    out_mu: &mut [u8; MLDSA44_MU_BYTES],
) -> Result<()> {
    crate::bssl::compute_mldsa44_mu(public_key, message, out_mu)
}

/// Signs a pre-computed 64-byte ML-DSA-44 message representative `mu` with a
/// 32-byte private `seed` using BoringSSL's randomized ML-DSA-44 signer.
pub fn mldsa44_sign_mu(
    seed: &[u8; MLDSA44_PRIVATE_SEED_BYTES],
    mu: &[u8; MLDSA44_MU_BYTES],
    out_signature: &mut [u8; MLDSA44_SIGNATURE_LEN],
) -> Result<()> {
    crate::bssl::mldsa44_sign_mu(seed, mu, out_signature)
}

/// Signs raw `IMGD` TLV container bytes with a 32-byte ML-DSA-44 private `seed`
/// using BoringSSL's randomized FIPS 204 Pure ML-DSA-44 signer (empty context),
/// returning `(public_key, signature)`.
pub fn mldsa44_sign_imgd(
    seed: &[u8; MLDSA44_PRIVATE_SEED_BYTES],
    imgd_bytes: &[u8],
) -> Result<([u8; MLDSA44_PUBLIC_KEY_LEN], [u8; MLDSA44_SIGNATURE_LEN])> {
    crate::bssl::mldsa44_sign(seed, imgd_bytes)
}

/// Verifies an encoded 2420-byte ML-DSA-44 `signature` over a pre-computed
/// 64-byte `mu` against an encoded 1312-byte `public_key`.
pub fn mldsa44_verify_mu(
    public_key: &[u8; MLDSA44_PUBLIC_KEY_LEN],
    signature: &[u8; MLDSA44_SIGNATURE_LEN],
    mu: &[u8; MLDSA44_MU_BYTES],
) -> core::result::Result<bool, BsslBackendError> {
    crate::bssl::mldsa44_verify_mu(public_key, signature, mu)
}

/// Verifies an encoded 2420-byte ML-DSA-44 `signature` over raw `message` bytes
/// (empty context) against an encoded 1312-byte `public_key`.
pub fn mldsa44_verify(
    public_key: &[u8; MLDSA44_PUBLIC_KEY_LEN],
    signature: &[u8; MLDSA44_SIGNATURE_LEN],
    message: &[u8],
) -> core::result::Result<bool, BsslBackendError> {
    crate::bssl::mldsa44_verify(public_key, signature, message)
}

// -----------------------------------------------------------------------------
// RSA Public Key Parsing
// -----------------------------------------------------------------------------

/// Parses a PKCS#1 `RSAPublicKey ::= SEQUENCE { modulus, publicExponent }`
/// into big-endian `(n, e)` with DER sign padding removed, rejecting trailing
/// bytes inside or after the outer `SEQUENCE`.
fn rsa_pkcs1(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut outer_pos = 0;
    let seq = der_expect(data, &mut outer_pos, DER_SEQUENCE)?;
    if outer_pos != data.len() {
        return None;
    }
    let mut pos = 0;
    let n = der_unsigned(der_expect(seq, &mut pos, DER_INTEGER)?)?;
    let e = der_unsigned(der_expect(seq, &mut pos, DER_INTEGER)?)?;
    (pos == seq.len()).then_some((n, e))
}

/// Parses either a PKCS#1 `RSAPublicKey` or an X.509 `SubjectPublicKeyInfo`
/// with the `rsaEncryption` `AlgorithmIdentifier` wrapping one, returning
/// big-endian `(n, e)`.
fn rsa_der(data: &[u8]) -> Option<(&[u8], &[u8])> {
    rsa_pkcs1(data).or_else(|| rsa_pkcs1(spki_key_with_alg(data, &RSA_SPKI_ALGORITHM_ID)?))
}

/// Parses an RSA public key (DER/PEM, PKCS#1 or SPKI) whose modulus is exactly
/// `N` bytes and whose exponent is 65537, returning the big-endian modulus.
pub fn parse_rsa_public_key<const N: usize>(data: &[u8]) -> Result<[u8; N]> {
    let (n, e) = raw_or_pem(data, |b| rsa_der(b).map(|(n, e)| (n.to_vec(), e.to_vec())))
        .context("Unrecognized RSA public key encoding")?;
    ensure!(
        e == RSA_PUBLIC_EXPONENT_F4,
        "RSA public exponent must be 65537 (got 0x{})",
        to_hex(&e)
    );
    <[u8; N]>::try_from(n.as_slice())
        .map_err(|_| anyhow!("RSA modulus must be {} bits (got {})", N * 8, n.len() * 8))
}

// -----------------------------------------------------------------------------
// Key Material & Fingerprints
// -----------------------------------------------------------------------------

/// Signature algorithm selecting which `KeyFingerprint` arm a key populates.
///
/// Variant names and their `snake_case` JSON spellings track the `key_type`
/// oneof in `crypto.proto` one-to-one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Algorithm {
    P256,
    Slhdsa,
    Rsa2048,
    Rsa3072,
    Rsa4096,
    HybridP256Slhdsa,
    Mldsa,
    HybridP256Mldsa,
}

impl Algorithm {
    /// Whether keys of this algorithm are supplied as an EC part and a PQ part.
    pub fn is_hybrid(self) -> bool {
        matches!(self, Self::HybridP256Slhdsa | Self::HybridP256Mldsa)
    }
}

/// Encoded public key input, shaped by whether the algorithm is hybrid.
#[derive(Debug, Clone, Copy)]
pub enum KeyBytes<'a> {
    Single(&'a [u8]),
    Hybrid { ec: &'a [u8], pq: &'a [u8] },
}

/// A public key in the exact form the firmware fingerprints it.
#[derive(Debug, Clone, PartialEq)]
pub enum KeyMaterial {
    P256(P256PublicMaterial),
    Slhdsa(SlhDsaPublicMaterial),
    Rsa2048(Rsa2048PublicMaterial),
    Rsa3072(Rsa3072PublicMaterial),
    Rsa4096(Rsa4096PublicMaterial),
    HybridP256Slhdsa(HybridP256SlhDsaPublicMaterial),
    Mldsa(MlDsa44PublicMaterial),
    HybridP256Mldsa(HybridP256MlDsa44PublicMaterial),
}

/// Builds the little-endian P-256 coordinates of `key`.
fn p256_words(key: &[u8]) -> Result<([u32; 8], [u32; 8])> {
    let (x, y) = parse_p256_public_key(key)?;
    Ok((le_words(&x), le_words(&y)))
}

fn slhdsa_words(key: &[u8]) -> Result<[u32; 8]> {
    // Opaque hash bytes, not an integer: kept in memory order.
    Ok(words_of(&parse_slhdsa128s_public_key(key)?))
}

impl KeyMaterial {
    /// Parses `bytes` as an `algorithm` public key.
    pub fn parse(algorithm: Algorithm, bytes: KeyBytes<'_>) -> Result<Self> {
        match (algorithm, bytes) {
            (Algorithm::P256, KeyBytes::Single(key)) => {
                let (x, y) = p256_words(key)?;
                Ok(Self::P256(P256PublicMaterial { x, y }))
            }
            (Algorithm::Slhdsa, KeyBytes::Single(key)) => Ok(Self::Slhdsa(SlhDsaPublicMaterial {
                slhdsa: slhdsa_words(key)?,
            })),
            (Algorithm::Mldsa, KeyBytes::Single(key)) => Ok(Self::Mldsa(MlDsa44PublicMaterial {
                mldsa: parse_mldsa44_public_key(key)?,
            })),
            (Algorithm::Rsa2048, KeyBytes::Single(key)) => {
                Ok(Self::Rsa2048(Rsa2048PublicMaterial {
                    modulus: parse_rsa_public_key(key)?,
                }))
            }
            (Algorithm::Rsa3072, KeyBytes::Single(key)) => {
                Ok(Self::Rsa3072(Rsa3072PublicMaterial {
                    modulus: parse_rsa_public_key(key)?,
                }))
            }
            (Algorithm::Rsa4096, KeyBytes::Single(key)) => {
                Ok(Self::Rsa4096(Rsa4096PublicMaterial {
                    modulus: parse_rsa_public_key(key)?,
                }))
            }
            (Algorithm::HybridP256Slhdsa, KeyBytes::Hybrid { ec, pq }) => {
                let (x, y) = p256_words(ec)?;
                Ok(Self::HybridP256Slhdsa(HybridP256SlhDsaPublicMaterial {
                    x,
                    y,
                    slhdsa: slhdsa_words(pq)?,
                }))
            }
            (Algorithm::HybridP256Mldsa, KeyBytes::Hybrid { ec, pq }) => {
                let (x, y) = p256_words(ec)?;
                Ok(Self::HybridP256Mldsa(HybridP256MlDsa44PublicMaterial {
                    x,
                    y,
                    mldsa: parse_mldsa44_public_key(pq)?,
                }))
            }
            (Algorithm::HybridP256Slhdsa | Algorithm::HybridP256Mldsa, KeyBytes::Single(_)) => {
                bail!("{algorithm:?} is a hybrid algorithm and needs both an EC and a PQ key")
            }
            (
                Algorithm::P256
                | Algorithm::Slhdsa
                | Algorithm::Mldsa
                | Algorithm::Rsa2048
                | Algorithm::Rsa3072
                | Algorithm::Rsa4096,
                KeyBytes::Hybrid { .. },
            ) => {
                bail!("{algorithm:?} takes a single key, not an EC + PQ pair")
            }
        }
    }

    /// The firmware's SHA2-256 fingerprint of this key.
    pub fn fingerprint_sha256(&self) -> [u8; 32] {
        match self {
            Self::P256(m) => m.fingerprint_sha256(),
            Self::Slhdsa(m) => m.fingerprint_sha256(),
            Self::Rsa2048(m) => m.fingerprint_sha256(),
            Self::Rsa3072(m) => m.fingerprint_sha256(),
            Self::Rsa4096(m) => m.fingerprint_sha256(),
            Self::HybridP256Slhdsa(m) => m.fingerprint_sha256(),
            Self::Mldsa(m) => m.fingerprint_sha256(),
            Self::HybridP256Mldsa(m) => m.fingerprint_sha256(),
        }
    }
}

/// A synthetic PKCS#1 `RSAPublicKey` with an `N`-byte modulus whose top bit
/// is set (so DER sign-pads it) and public exponent `e`. Test fixture only.
#[cfg(test)]
pub(crate) fn rsa_pkcs1_der<const N: usize>(e: &[u8]) -> Vec<u8> {
    let modulus: Vec<u8> = (0..N).map(|i| 0x80 | i as u8).collect();
    let mut n_int = alloc::vec![DER_INTEGER, 0x82, ((N + 1) >> 8) as u8, (N + 1) as u8, 0x00];
    n_int.extend_from_slice(&modulus);
    let mut e_int = alloc::vec![DER_INTEGER, e.len() as u8];
    e_int.extend_from_slice(e);
    let body_len = n_int.len() + e_int.len();
    let mut der = alloc::vec![DER_SEQUENCE, 0x82, (body_len >> 8) as u8, body_len as u8];
    der.extend(n_int);
    der.extend(e_int);
    der
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test P-256 public key (SPKI PEM).
    const P256_SPKI_PEM: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEBYAk4OZX3K0yh4j6950NlUpCQlwZ
M97unt4Q7HG36ecljO7J3mFVWaraKzXTjM7oGqPNkKpVQg7CIcHZ6MRsaA==
-----END PUBLIC KEY-----
";

    /// Test SLH-DSA-SHA2-128s public key, as raw PEM and
    /// as SPKI PEM (the same key).
    const SLHDSA_RAW_PEM: &str = "-----BEGIN RAW:SPHINCS+_SHA2_128s_simple PUBLIC KEY-----
szRCBKbhiZP2Hu/mtVAvQTdyraaLL9+cqDB6gKhS88M=
-----END RAW:SPHINCS+_SHA2_128s_simple PUBLIC KEY-----
";
    const SLHDSA_SPKI_PEM: &str = "-----BEGIN PUBLIC KEY-----
MDAwCwYJYIZIAWUDBAMjAyEAszRCBKbhiZP2Hu/mtVAvQTdyraaLL9+cqDB6gKhS
88M=
-----END PUBLIC KEY-----
";

    /// Wraps a PKCS#1 key in an SPKI envelope with the `rsaEncryption` AlgorithmIdentifier.
    fn rsa_spki_der(pkcs1: &[u8]) -> Vec<u8> {
        let mut alg = vec![DER_SEQUENCE, RSA_SPKI_ALGORITHM_ID.len() as u8];
        alg.extend_from_slice(&RSA_SPKI_ALGORITHM_ID);
        let bits_len = pkcs1.len() + 1;
        let mut bits = vec![
            DER_BIT_STRING,
            0x82,
            (bits_len >> 8) as u8,
            bits_len as u8,
            0x00,
        ];
        bits.extend_from_slice(pkcs1);
        let body_len = alg.len() + bits.len();
        let mut der = vec![DER_SEQUENCE, 0x82, (body_len >> 8) as u8, body_len as u8];
        der.extend_from_slice(&alg);
        der.extend(bits);
        der
    }

    #[test]
    fn test_hex_conversion() {
        let data = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let hex_str = to_hex(&data);
        assert_eq!(hex_str, "0123456789abcdef");
        assert_eq!(from_hex(&hex_str).unwrap(), data);
        assert_eq!(from_hex("0x0123456789abcdef").unwrap(), data);
    }

    #[test]
    fn test_decode_hex_or_base64() {
        assert_eq!(
            decode_hex_or_base64("AQIDBAU=").unwrap(),
            vec![1, 2, 3, 4, 5]
        );
        assert_eq!(
            decode_hex_or_base64("0102030405").unwrap(),
            vec![1, 2, 3, 4, 5]
        );
        assert!(decode_hex_or_base64("not valid!!").is_none());
    }

    #[test]
    fn test_le_words_packs_least_significant_word_first() {
        let be: [u8; 32] = core::array::from_fn(|i| i as u8);
        let words = le_words(&be);
        // The least significant 32 bits of the integer are its last four BE bytes.
        assert_eq!(words[0], 0x1c1d_1e1f);
        assert_eq!(words[7], 0x0001_0203);
        // Round-trips through the byte form used on the SIGC wire.
        assert_eq!(words_of(&le_bytes(&be)), words);
    }

    #[test]
    fn test_p256_key_parsing() {
        let mut raw_64 = vec![0x11u8; 32];
        raw_64.extend_from_slice(&[0x22u8; 32]);
        let (x, y) = parse_p256_public_key(&raw_64).unwrap();
        assert_eq!(x, [0x11u8; 32]);
        assert_eq!(y, [0x22u8; 32]);

        let mut raw_65 = vec![0x04u8];
        raw_65.extend_from_slice(&raw_64);
        assert_eq!(parse_p256_public_key(&raw_65).unwrap(), (x, y));

        // A real SPKI PEM: x starts 0x0580 24e0 (see the DER dump of the same key).
        let (x, _) = parse_p256_public_key(P256_SPKI_PEM.as_bytes()).unwrap();
        assert_eq!(x[..4], [0x05, 0x80, 0x24, 0xe0]);

        // Trailing bytes after an otherwise valid SPKI DER are rejected.
        let mut spki_with_trailer = decode_pem(P256_SPKI_PEM.as_bytes()).unwrap();
        spki_with_trailer.push(0x00);
        assert!(parse_p256_public_key(&spki_with_trailer).is_err());

        // Arbitrary bytes containing 0x04 (such as a private key blob) are rejected.
        let mut stray_04 = vec![0x30, 0x50, 0x04];
        stray_04.extend_from_slice(&raw_64);
        assert!(parse_p256_public_key(&stray_04).is_err());

        // An SPKI with a 65-byte uncompressed point for another curve (secp256k1) is rejected.
        let mut wrong_curve = vec![
            0x30, 0x56, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a, 0x03, 0x42, 0x00,
        ];
        wrong_curve.extend_from_slice(&raw_65);
        assert!(parse_p256_public_key(&wrong_curve).is_err());

        assert!(parse_p256_public_key(&[0u8; 8]).is_err());
    }

    #[test]
    fn test_mldsa44_key_parsing() {
        let raw_pk = vec![0x55u8; MLDSA44_PUBLIC_KEY_LEN];
        assert_eq!(parse_mldsa44_public_key(&raw_pk).unwrap()[0], 0x55);

        // Real SPKI shape: SEQUENCE { SEQUENCE { OID id-ml-dsa-44 }, BIT STRING { 0x00, key } }.
        let mut spki = vec![0x30, 0x82, 0x05, 0x32];
        spki.extend_from_slice(&[
            0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11,
        ]);
        spki.extend_from_slice(&[0x03, 0x82, 0x05, 0x21, 0x00]);
        spki.extend_from_slice(&raw_pk);
        assert_eq!(parse_mldsa44_public_key(&spki).unwrap(), raw_pk[..]);

        assert!(parse_mldsa44_public_key(&[0u8; 16]).is_err());
    }

    #[test]
    fn test_slhdsa_key_parsing_accepts_every_shipped_shape() {
        let from_raw_pem = parse_slhdsa128s_public_key(SLHDSA_RAW_PEM.as_bytes()).unwrap();
        let from_spki_pem = parse_slhdsa128s_public_key(SLHDSA_SPKI_PEM.as_bytes()).unwrap();
        assert_eq!(from_raw_pem, from_spki_pem);
        assert_eq!(from_raw_pem[..3], [0xb3, 0x34, 0x42]);
        assert_eq!(
            parse_slhdsa128s_public_key(&from_raw_pem).unwrap(),
            from_raw_pem
        );

        assert!(parse_slhdsa128s_public_key(&[0u8; 16]).is_err());
    }

    #[test]
    fn test_rsa_key_parsing() {
        let pkcs1 = rsa_pkcs1_der::<384>(&RSA_PUBLIC_EXPONENT_F4);
        let n = parse_rsa_public_key::<384>(&pkcs1).unwrap();
        assert_eq!(n[0], 0x80);
        assert_eq!(n[383], 0x80 | 0x7f);

        // Trailing bytes after outer SEQUENCE must be rejected.
        let mut pkcs1_outer_trailer = pkcs1.clone();
        pkcs1_outer_trailer.push(0x00);
        assert!(parse_rsa_public_key::<384>(&pkcs1_outer_trailer).is_err());

        // Trailing bytes inside SEQUENCE after exponent must be rejected.
        let mut pkcs1_inner_trailer = pkcs1.clone();
        pkcs1_inner_trailer.extend_from_slice(&[0x02, 0x01, 0x00]);
        let inner_len = pkcs1_inner_trailer.len() - 4;
        pkcs1_inner_trailer[2] = (inner_len >> 8) as u8;
        pkcs1_inner_trailer[3] = inner_len as u8;
        assert!(parse_rsa_public_key::<384>(&pkcs1_inner_trailer).is_err());

        // The same key wrapped in SPKI, and as PEM, parses identically.
        let spki = rsa_spki_der(&pkcs1);
        assert_eq!(parse_rsa_public_key::<384>(&spki).unwrap(), n);
        let pem = alloc::format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(&spki)
        );
        assert_eq!(parse_rsa_public_key::<384>(pem.as_bytes()).unwrap(), n);

        // Wrong size for the requested arm, and an exponent the firmware cannot use.
        assert!(parse_rsa_public_key::<256>(&pkcs1).is_err());
        let e3 = rsa_pkcs1_der::<384>(&[0x03]);
        let err = parse_rsa_public_key::<384>(&e3).unwrap_err().to_string();
        assert!(err.contains("65537"), "{err}");

        // SPKI with a non-rsaEncryption AlgorithmIdentifier must be rejected.
        let mut wrong_alg_spki = vec![
            DER_SEQUENCE,
            0x82,
            0x00,
            0x00,
            DER_SEQUENCE,
            0x02,
            0x05,
            0x00,
        ];
        let bits_len = pkcs1.len() + 1;
        wrong_alg_spki.extend_from_slice(&[
            DER_BIT_STRING,
            0x82,
            (bits_len >> 8) as u8,
            bits_len as u8,
            0x00,
        ]);
        wrong_alg_spki.extend_from_slice(&pkcs1);
        let body_len = wrong_alg_spki.len() - 4;
        wrong_alg_spki[2] = (body_len >> 8) as u8;
        wrong_alg_spki[3] = body_len as u8;
        assert!(parse_rsa_public_key::<384>(&wrong_alg_spki).is_err());

        // Negative DER integer (top bit set without 0x00 sign pad) and redundant 0x00 must fail.
        assert!(der_unsigned(&[]).is_none());
        assert!(der_unsigned(&[0x80, 0x01]).is_none());
        assert!(der_unsigned(&[0x00, 0x01]).is_none());
        assert_eq!(der_unsigned(&[0x00, 0x80]), Some(&[0x80][..]));
    }

    #[test]
    fn test_der_next_rejects_non_minimal_lengths() {
        // Long-form encoding for length < 128 (`0x81 0x05`).
        assert!(der_next(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5], &mut 0).is_none());
        // Leading zero octet in long-form length (`0x82 0x00 0x80`).
        let mut leading_zero = vec![0x04, 0x82, 0x00, 0x80];
        leading_zero.resize(4 + 0x80, 0xaa);
        assert!(der_next(&leading_zero, &mut 0).is_none());
        // Minimal short-form length works.
        assert_eq!(
            der_next(&[0x04, 0x02, 0xaa, 0xbb], &mut 0),
            Some((0x04, &[0xaa, 0xbb][..]))
        );
        // Minimal long-form length 128 (`0x81 0x80`) works.
        let mut min_128 = vec![0x04, 0x81, 0x80];
        min_128.resize(3 + 0x80, 0xcc);
        assert_eq!(
            der_next(&min_128, &mut 0).map(|(t, v)| (t, v.len())),
            Some((0x04, 0x80))
        );
    }

    #[test]
    fn test_p256_signature_parsing() {
        let mut raw_sig = vec![0x33u8; 32];
        raw_sig.extend_from_slice(&[0x44u8; 32]);
        let (r, s) = parse_p256_signature(&raw_sig).unwrap();
        assert_eq!(r, [0x33u8; 32]);
        assert_eq!(s, [0x44u8; 32]);
    }

    #[test]
    fn test_der_signature_parsing() {
        // SEQUENCE { INTEGER 0x01, INTEGER 0x02 }, left-padded to 32 bytes each.
        let der = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        let (r, s) = parse_p256_signature(&der).unwrap();
        assert_eq!(r[31], 0x01);
        assert_eq!(s[31], 0x02);
        assert_eq!(r[..31], [0u8; 31]);

        // A 33-byte sign-padded INTEGER is accepted and the pad dropped.
        let mut padded = vec![0x30, 0x26, 0x02, 0x21, 0x00];
        padded.extend_from_slice(&[0xff; 32]);
        padded.extend_from_slice(&[0x02, 0x01, 0x02]);
        assert_eq!(parse_p256_signature(&padded).unwrap().0, [0xff; 32]);
    }

    #[test]
    fn test_malformed_der_signature_is_rejected_not_panic() {
        // An INTEGER whose declared length runs off the end of the buffer.
        assert!(parse_p256_signature(&[0x30, 0x06, 0x02, 0x7f, 0, 0, 0, 0]).is_err());
        // A second INTEGER whose length octet is missing entirely.
        assert!(parse_p256_signature(&[0x30, 0x04, 0x02, 0x01, 0x01, 0x02]).is_err());
        // Not a SEQUENCE at all.
        assert!(parse_p256_signature(&[0x02, 0x01, 0x01]).is_err());
        // A long-form length with an absurd octet count.
        assert!(parse_p256_signature(&[0x30, 0x85, 1, 1, 1, 1, 1]).is_err());
    }

    #[test]
    fn test_mldsa44_signature_parsing() {
        let raw_sig = vec![0x66u8; MLDSA44_SIGNATURE_LEN];
        assert_eq!(parse_mldsa44_signature(&raw_sig).unwrap()[0], 0x66);
        assert!(parse_mldsa44_signature(&[0u8; 16]).is_err());
    }

    #[test]
    fn test_key_material_matches_firmware_fingerprint() {
        // P-256: the fingerprint covers the little-endian words the device sees.
        let x: [u8; 32] = core::array::from_fn(|i| i as u8);
        let y: [u8; 32] = core::array::from_fn(|i| 0x40 + i as u8);
        let mut raw = x.to_vec();
        raw.extend_from_slice(&y);
        let km = KeyMaterial::parse(Algorithm::P256, KeyBytes::Single(&raw)).unwrap();
        let expected = P256PublicMaterial {
            x: le_words(&x),
            y: le_words(&y),
        };
        assert_eq!(km, KeyMaterial::P256(expected));

        // RSA: modulus kept big-endian to match V1 ImageDescriptor bytes on flash.
        let pkcs1 = rsa_pkcs1_der::<256>(&RSA_PUBLIC_EXPONENT_F4);
        let km = KeyMaterial::parse(Algorithm::Rsa2048, KeyBytes::Single(&pkcs1)).unwrap();
        let modulus = parse_rsa_public_key::<256>(&pkcs1).unwrap();
        assert_eq!(
            km.fingerprint_sha256(),
            Rsa2048PublicMaterial { modulus }.fingerprint_sha256()
        );
        let mut reversed = modulus;
        reversed.reverse();
        assert_ne!(
            km.fingerprint_sha256(),
            Rsa2048PublicMaterial { modulus: reversed }.fingerprint_sha256()
        );

        // Hybrid: EC + PQ parts feed one digest.
        let pq = [0x33u8; MLDSA44_PUBLIC_KEY_LEN];
        let km = KeyMaterial::parse(
            Algorithm::HybridP256Mldsa,
            KeyBytes::Hybrid { ec: &raw, pq: &pq },
        )
        .unwrap();
        assert_eq!(
            km.fingerprint_sha256(),
            HybridP256MlDsa44PublicMaterial {
                x: le_words(&x),
                y: le_words(&y),
                mldsa: pq,
            }
            .fingerprint_sha256()
        );
    }

    #[test]
    fn test_key_material_rejects_wrong_arity() {
        let raw = [0x11u8; P256_PUBLIC_KEY_LEN];
        assert!(KeyMaterial::parse(Algorithm::HybridP256Mldsa, KeyBytes::Single(&raw)).is_err());
        assert!(
            KeyMaterial::parse(Algorithm::P256, KeyBytes::Hybrid { ec: &raw, pq: &raw }).is_err()
        );
    }

    #[test]
    fn test_mldsa44_private_seed_parsing() {
        let seed: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));

        // 1. Raw 32-byte seed:
        assert_eq!(&*parse_mldsa44_private_seed(&seed).unwrap(), &seed);

        // 2. Hex-encoded seed:
        let hex_seed = to_hex(&seed);
        assert_eq!(
            &*parse_mldsa44_private_seed(hex_seed.as_bytes()).unwrap(),
            &seed
        );

        // 3. PKCS#8 DER with OCTET STRING (0x04, 0x20):
        let mut pkcs8_octet = vec![0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09];
        pkcs8_octet.extend_from_slice(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11]);
        pkcs8_octet.extend_from_slice(&[0x04, 0x22, 0x04, 0x20]);
        pkcs8_octet.extend_from_slice(&seed);
        assert_eq!(&*parse_mldsa44_private_seed(&pkcs8_octet).unwrap(), &seed);

        // 4. RFC 9881 PKCS#8 DER with context-specific [0] primitive (0x80, 0x20):
        let mut pkcs8_rfc9881 = vec![0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09];
        pkcs8_rfc9881.extend_from_slice(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11]);
        pkcs8_rfc9881.extend_from_slice(&[0x04, 0x22, 0x80, 0x20]);
        pkcs8_rfc9881.extend_from_slice(&seed);
        assert_eq!(&*parse_mldsa44_private_seed(&pkcs8_rfc9881).unwrap(), &seed);

        // 5. PEM-armoured RFC 9881 PKCS#8:
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(&pkcs8_rfc9881)
        );
        assert_eq!(&*parse_mldsa44_private_seed(pem.as_bytes()).unwrap(), &seed);

        // 6. RFC 9881 `both` CHOICE: SEQUENCE { OCTET STRING(32), OCTET STRING(2560) }:
        let mut both_seq_body = vec![0x04, 0x20];
        both_seq_body.extend_from_slice(&seed);
        both_seq_body.extend_from_slice(&[0x04, 0x82, 0x0a, 0x00]);
        both_seq_body.extend_from_slice(&[0xABu8; MLDSA44_EXPANDED_PRIVATE_KEY_LEN]);
        let mut both_priv_val = vec![
            0x30,
            0x82,
            (both_seq_body.len() >> 8) as u8,
            both_seq_body.len() as u8,
        ];
        both_priv_val.extend_from_slice(&both_seq_body);
        let mut both_pki_body = vec![0x02, 0x01, 0x00, 0x30, 0x0b];
        both_pki_body.extend_from_slice(&MLDSA44_OID_DER);
        both_pki_body.extend_from_slice(&[
            0x04,
            0x82,
            (both_priv_val.len() >> 8) as u8,
            both_priv_val.len() as u8,
        ]);
        both_pki_body.extend_from_slice(&both_priv_val);
        let mut pkcs8_both = vec![
            0x30,
            0x82,
            (both_pki_body.len() >> 8) as u8,
            both_pki_body.len() as u8,
        ];
        pkcs8_both.extend_from_slice(&both_pki_body);
        assert_eq!(&*parse_mldsa44_private_seed(&pkcs8_both).unwrap(), &seed);

        // 7. Trailing bytes after valid ML-DSA-44 PKCS#8 must be rejected:
        let mut pkcs8_trailing = pkcs8_rfc9881.clone();
        pkcs8_trailing.push(0x00);
        assert!(parse_mldsa44_private_seed(&pkcs8_trailing).is_err());

        // 8. ML-DSA-44 SPKI public key whose random bytes contain 0x04 0x20 and 0x80 0x20
        //    must be rejected (never confused with a private seed):
        let mut spki_pk_bytes = vec![0x33u8; MLDSA44_PUBLIC_KEY_LEN];
        spki_pk_bytes[10] = 0x04;
        spki_pk_bytes[11] = 0x20;
        spki_pk_bytes[100] = 0x80;
        spki_pk_bytes[101] = 0x20;
        let mut mldsa_spki = vec![0x30, 0x82, 0x05, 0x32, 0x30, 0x0b];
        mldsa_spki.extend_from_slice(&MLDSA44_OID_DER);
        mldsa_spki.extend_from_slice(&[0x03, 0x82, 0x05, 0x21, 0x00]);
        mldsa_spki.extend_from_slice(&spki_pk_bytes);
        assert!(parse_mldsa44_private_seed(&mldsa_spki).is_err());
        let spki_pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(&mldsa_spki)
        );
        assert!(parse_mldsa44_private_seed(spki_pem.as_bytes()).is_err());

        // 9. Expanded-only ML-DSA-44 PKCS#8 private key (2560-byte OCTET STRING containing
        //    0x04 0x20 and 0x80 0x20) must be rejected (both inner-wrapped and direct):
        let mut expanded_payload = vec![0x42u8; MLDSA44_EXPANDED_PRIVATE_KEY_LEN];
        expanded_payload[100] = 0x04;
        expanded_payload[101] = 0x20;
        expanded_payload[200] = 0x80;
        expanded_payload[201] = 0x20;
        let mut inner_exp = vec![0x04, 0x82, 0x0a, 0x00];
        inner_exp.extend_from_slice(&expanded_payload);
        for priv_contents in [expanded_payload.as_slice(), inner_exp.as_slice()] {
            let mut pki_body = vec![0x02, 0x01, 0x00, 0x30, 0x0b];
            pki_body.extend_from_slice(&MLDSA44_OID_DER);
            pki_body.extend_from_slice(&[
                0x04,
                0x82,
                (priv_contents.len() >> 8) as u8,
                priv_contents.len() as u8,
            ]);
            pki_body.extend_from_slice(priv_contents);
            let mut pkcs8_exp = vec![
                0x30,
                0x82,
                (pki_body.len() >> 8) as u8,
                pki_body.len() as u8,
            ];
            pkcs8_exp.extend_from_slice(&pki_body);
            assert!(parse_mldsa44_private_seed(&pkcs8_exp).is_err());
        }

        // 10. Invalid / truncated input and non-DER 2560-byte expanded key blobs are rejected:
        assert!(parse_mldsa44_private_seed(&[0x80, 0x20, 0x01, 0x02]).is_err());
        assert!(parse_mldsa44_private_seed(&expanded_payload).is_err());

        // 11. RFC 5958 v2 PKCS#8 with optional [1] IMPLICIT PublicKey: matching succeeds, mismatch fails.
        let mut derived_pk = [0u8; MLDSA44_PUBLIC_KEY_LEN];
        mldsa44_pub_from_seed(&seed, &mut derived_pk).unwrap();
        let build_v2 = |pk_bytes: &[u8]| {
            let mut body = vec![0x02, 0x01, 0x01, 0x30, 0x0b];
            body.extend_from_slice(&MLDSA44_OID_DER);
            body.extend_from_slice(&[0x04, 0x22, 0x80, 0x20]);
            body.extend_from_slice(&seed);
            let pk_field_len = 1 + pk_bytes.len();
            body.extend_from_slice(&[
                DER_CTX_PRIM_1,
                0x82,
                (pk_field_len >> 8) as u8,
                pk_field_len as u8,
                0x00,
            ]);
            body.extend_from_slice(pk_bytes);
            let mut out = vec![0x30, 0x82, (body.len() >> 8) as u8, body.len() as u8];
            out.extend_from_slice(&body);
            out
        };
        assert_eq!(
            &*parse_mldsa44_private_seed(&build_v2(&derived_pk)).unwrap(),
            &seed
        );
        let mut wrong_pk = derived_pk;
        wrong_pk[0] ^= 0x01;
        assert!(parse_mldsa44_private_seed(&build_v2(&wrong_pk)).is_err());
    }

    #[test]
    fn test_bssl_mldsa44_golden_vectors_and_roundtrip() {
        // Golden vector from BoringSSL / Wycheproof (`ML-DSA-44`):
        // seed = [0x2a; 32], message = b"Hello world".
        const SEED: [u8; MLDSA44_PRIVATE_SEED_BYTES] = [0x2a; MLDSA44_PRIVATE_SEED_BYTES];
        const MSG: &[u8] = b"Hello world";
        const EXPECTED_PUB_PREFIX: [u8; 32] = [
            0xdb, 0x9a, 0xc6, 0x77, 0x08, 0xf2, 0xba, 0x0f, 0xac, 0x1f, 0x92, 0xbd, 0x80, 0x2f,
            0x9b, 0xe8, 0x9e, 0xca, 0xb9, 0x66, 0xfe, 0xef, 0x59, 0x87, 0x2a, 0x1a, 0x9a, 0xc9,
            0x0b, 0x11, 0x11, 0x17,
        ];
        const EXPECTED_PUB_SUFFIX: [u8; 32] = [
            0x15, 0x5b, 0xe6, 0x1f, 0x07, 0x23, 0xc2, 0x74, 0x38, 0x8a, 0x53, 0x2a, 0xbe, 0x29,
            0xdd, 0x70, 0x23, 0xe3, 0x27, 0x08, 0x5f, 0x4c, 0x9d, 0xda, 0x41, 0x83, 0x9b, 0x7b,
            0x33, 0x57, 0xab, 0x9d,
        ];
        const EXPECTED_MU: [u8; MLDSA44_MU_BYTES] = [
            0x0b, 0xa2, 0xd9, 0x0b, 0xc4, 0xfa, 0x58, 0x77, 0x84, 0x4e, 0x47, 0xf7, 0x56, 0x3e,
            0xef, 0xcc, 0xf6, 0x58, 0xf8, 0x98, 0xea, 0xf4, 0x19, 0x7b, 0x2a, 0x9a, 0x89, 0xd3,
            0xdf, 0x68, 0x39, 0x55, 0xc7, 0x3a, 0x80, 0x89, 0x5a, 0xc0, 0xa5, 0x1c, 0xc9, 0x04,
            0x9d, 0x44, 0xcd, 0xc1, 0xd1, 0xc5, 0x50, 0xef, 0x38, 0x70, 0xc1, 0x12, 0x6a, 0xfd,
            0xb3, 0xd5, 0x2e, 0xe0, 0x57, 0xcb, 0xbc, 0xdd,
        ];
        const EXPECTED_MU_EMPTY: [u8; MLDSA44_MU_BYTES] = [
            0xf2, 0xcf, 0x48, 0xc1, 0x10, 0x35, 0x7b, 0x2b, 0xfa, 0xa3, 0x76, 0x84, 0x68, 0x3f,
            0x57, 0x22, 0x17, 0x64, 0x27, 0xb6, 0xd7, 0x0f, 0x65, 0xb2, 0x8f, 0xa9, 0x1f, 0xc1,
            0xec, 0x20, 0x93, 0x35, 0xd9, 0x56, 0x11, 0xe6, 0x13, 0x69, 0x30, 0xe8, 0x92, 0x24,
            0xd1, 0x4c, 0xf1, 0xe5, 0x43, 0x0b, 0x89, 0xeb, 0x35, 0x94, 0xcf, 0xe0, 0x71, 0x32,
            0x1c, 0x64, 0x98, 0x8e, 0xd0, 0x38, 0xe5, 0x37,
        ];

        let mut pub_key = [0u8; MLDSA44_PUBLIC_KEY_LEN];
        mldsa44_pub_from_seed(&SEED, &mut pub_key).unwrap();
        assert_eq!(pub_key[..32], EXPECTED_PUB_PREFIX);
        assert_eq!(pub_key[MLDSA44_PUBLIC_KEY_LEN - 32..], EXPECTED_PUB_SUFFIX);

        let mut mu = [0u8; MLDSA44_MU_BYTES];
        compute_mldsa44_mu(&pub_key, MSG, &mut mu).unwrap();
        assert_eq!(mu, EXPECTED_MU);

        let mut mu_empty = [0u8; MLDSA44_MU_BYTES];
        compute_mldsa44_mu(&pub_key, &[], &mut mu_empty).unwrap();
        assert_eq!(mu_empty, EXPECTED_MU_EMPTY);

        // Sign raw message and verify via both raw-message and prehashed-mu paths:
        let (derived_pk, sig_msg) = mldsa44_sign_imgd(&SEED, MSG).unwrap();
        assert_eq!(derived_pk, pub_key);
        assert_eq!(mldsa44_verify(&pub_key, &sig_msg, MSG), Ok(true));
        assert_eq!(mldsa44_verify_mu(&pub_key, &sig_msg, &mu), Ok(true));

        // Sign pre-computed mu and verify via both paths:
        let mut sig_mu = [0u8; MLDSA44_SIGNATURE_LEN];
        mldsa44_sign_mu(&SEED, &mu, &mut sig_mu).unwrap();
        assert_eq!(mldsa44_verify(&pub_key, &sig_mu, MSG), Ok(true));
        assert_eq!(mldsa44_verify_mu(&pub_key, &sig_mu, &mu), Ok(true));

        // Empty message roundtrip:
        let (_, sig_empty) = mldsa44_sign_imgd(&SEED, &[]).unwrap();
        assert_eq!(mldsa44_verify(&pub_key, &sig_empty, &[]), Ok(true));
        assert_eq!(mldsa44_verify_mu(&pub_key, &sig_empty, &mu_empty), Ok(true));

        // Tampered signature, message, and public key must fail verification:
        let mut bad_sig = sig_msg;
        bad_sig[0] ^= 0x01;
        assert_eq!(mldsa44_verify(&pub_key, &bad_sig, MSG), Ok(false));
        assert_eq!(mldsa44_verify_mu(&pub_key, &bad_sig, &mu), Ok(false));
        assert_eq!(
            mldsa44_verify(&pub_key, &sig_msg, b"Hello worle"),
            Ok(false)
        );
        let mut bad_pk = pub_key;
        bad_pk[0] ^= 0x01;
        assert_eq!(mldsa44_verify(&bad_pk, &sig_msg, MSG), Ok(false));
    }
}
