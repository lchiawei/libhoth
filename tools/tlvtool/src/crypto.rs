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
// LINT.IfChange(bssl_wire_sizes)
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
// LINT.ThenChange(//tools/tlvtool/src/bssl_wrapper.h)

/// Pair of 32-byte little-endian P-256 field elements (`(x_le, y_le)` or `(r_le, s_le)`).
pub type P256PairLe = ([u8; 32], [u8; 32]);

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
pub(crate) fn split_halves(data: &[u8; 64]) -> ([u8; 32], [u8; 32]) {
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

/// Parses a P-256 public key into its big-endian `(x, y)` coordinates, verifying
/// the point lies on the NIST P-256 curve (not at infinity).
pub fn parse_p256_public_key(data: &[u8]) -> Result<([u8; 32], [u8; 32])> {
    // Bare `X || Y`, with no SEC1 point prefix.
    if let Ok(xy) = <&[u8; P256_PUBLIC_KEY_LEN]>::try_from(data) {
        ensure!(
            crate::bssl::p256_validate_public_key(xy)
                .context("BoringSSL failed while validating P-256 public key")?,
            "P-256 public key point is not on the prime256v1 curve"
        );
        return Ok(split_halves(xy));
    }
    // A bare SEC1 point, binary DER/SPKI wrapping one, or PEM of either.
    let (x, y) =
        raw_or_pem(data, uncompressed_point).context("Unrecognized P-256 public key encoding")?;
    let mut xy = [0u8; P256_PUBLIC_KEY_LEN];
    xy[..32].copy_from_slice(&x);
    xy[32..].copy_from_slice(&y);
    ensure!(
        crate::bssl::p256_validate_public_key(&xy)
            .context("BoringSSL failed while validating P-256 public key")?,
        "P-256 public key point is not on the prime256v1 curve"
    );
    Ok((x, y))
}

/// Parses a P-256 signature from ASN.1 DER or raw 64-byte big-endian `r || s`,
/// returning big-endian `(r, s)` scalars validated in `[1, n - 1]`.
pub fn parse_p256_signature(data: &[u8]) -> Result<([u8; 32], [u8; 32])> {
    if let Ok(rs) = <&[u8; P256_SIGNATURE_LEN]>::try_from(data) {
        // A 64-byte input can be either a raw IEEE P1363 signature (`r || s`)
        // or a 64-byte ASN.1 DER `ECDSA-Sig-Value` (`0x30 0x3e ...`). Try
        // strict DER first when the header matches, and fall back to raw P1363
        // if DER parsing rejects it (since ~1/65536 random `r` values start
        // with `0x30 0x3e`).
        if rs[0] == DER_SEQUENCE
            && rs[1] == 0x3e
            && let Some(parsed) = crate::bssl::p256_parse_der_sig(data)
                .context("BoringSSL failed while parsing DER P-256 signature")?
        {
            return Ok(parsed);
        }
        ensure!(
            crate::bssl::p256_validate_sig_scalars(rs)
                .context("BoringSSL failed while validating P-256 signature scalars")?,
            "P-256 signature scalars r and s must be in [1, n - 1]"
        );
        return Ok(split_halves(rs));
    }
    if data.first() == Some(&DER_SEQUENCE) {
        return crate::bssl::p256_parse_der_sig(data)
            .context("BoringSSL failed while parsing DER P-256 signature")?
            .context("Invalid DER-encoded P-256 signature");
    }
    Err(anyhow!("Expected 64-byte raw or DER P-256 signature"))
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
// NIST P-256 (ECDSA via BoringSSL IEEE P1363)
// -----------------------------------------------------------------------------

fn validate_p256_scalar_be(scalar_be: ZeroizingBytes<32>) -> Result<ZeroizingBytes<32>> {
    let _ = crate::bssl::p256_public_from_private(&scalar_be)?;
    Ok(scalar_be)
}

/// Parses a P-256 private key from:
/// - 32-byte raw big-endian scalar
/// - SEC1 DER (`ECPrivateKey` with `prime256v1` curve OID)
/// - PKCS#8 DER (`PrivateKeyInfo` with `prime256v1` curve OID)
/// - PEM-armoured SEC1 / PKCS#8 / hex private key
pub fn parse_p256_private_key(data: &[u8]) -> Result<ZeroizingBytes<32>> {
    if data.len() == 32 {
        let mut raw = ZeroizingBytes::new([0u8; 32]);
        raw.copy_from_slice(data);
        return validate_p256_scalar_be(raw);
    }
    if let Some(scalar) = crate::bssl::p256_parse_private_key_der(data)
        .context("BoringSSL failed while parsing P-256 private key DER")?
    {
        return Ok(scalar);
    }
    if let Some(decoded) = decode_pem_or_hex_secret(data) {
        if decoded.len() == 32 {
            let mut raw = ZeroizingBytes::new([0u8; 32]);
            raw.copy_from_slice(decoded.as_slice());
            return validate_p256_scalar_be(raw);
        }
        if let Some(scalar) = crate::bssl::p256_parse_private_key_der(decoded.as_slice())
            .context("BoringSSL failed while parsing P-256 private key DER")?
        {
            return Ok(scalar);
        }
    }
    Err(anyhow!(
        "Unrecognized P-256 private key encoding (expected 32-byte scalar, SEC1 DER/PEM, or PKCS#8 DER/PEM)"
    ))
}

/// Derives the OpenPRoT little-endian public key coordinates `(x_le, y_le)` from a
/// 32-byte big-endian private scalar `private_scalar_be`.
pub fn p256_public_from_private(private_scalar_be: &[u8; 32]) -> Result<P256PairLe> {
    crate::bssl::p256_public_from_private(private_scalar_be)
}

/// Signs a 32-byte SHA-256 `hash` using `private_scalar_be` via BoringSSL
/// randomized `ECDSA_sign_p1363`, returning OpenPRoT little-endian signature
/// components `(r_le, s_le)` and public key `(x_le, y_le)`.
pub fn p256_sign(
    private_scalar_be: &[u8; 32],
    hash: &[u8; 32],
) -> Result<(P256PairLe, P256PairLe)> {
    crate::bssl::p256_sign(private_scalar_be, hash)
}

/// Verifies an OpenPRoT little-endian ECDSA P-256 signature `(sig_r_le, sig_s_le)` over
/// a 32-byte SHA-256 `hash` using little-endian public key coordinates `(pub_x_le, pub_y_le)`.
pub fn p256_verify_le(
    pub_x_le: &[u8; 32],
    pub_y_le: &[u8; 32],
    hash: &[u8; 32],
    sig_r_le: &[u8; 32],
    sig_s_le: &[u8; 32],
) -> core::result::Result<bool, BsslBackendError> {
    crate::bssl::p256_verify_le(pub_x_le, pub_y_le, hash, sig_r_le, sig_s_le)
}

// -----------------------------------------------------------------------------
// FIPS 180-4 SHA-2 & FIPS 202 SHA-3 Multi-Slice Digests (via BoringSSL EVP)
// -----------------------------------------------------------------------------

pub fn sha384_slices(slices: &[&[u8]]) -> Result<[u8; 48]> {
    let digest = crate::bssl::hash_slices(openprot_imgdesc::HashAlgorithm::Sha2_384, slices)?;
    digest
        .try_into()
        .map_err(|_| anyhow!("Unexpected SHA-384 digest length"))
}

pub fn sha512_slices(slices: &[&[u8]]) -> Result<[u8; 64]> {
    let digest = crate::bssl::hash_slices(openprot_imgdesc::HashAlgorithm::Sha2_512, slices)?;
    digest
        .try_into()
        .map_err(|_| anyhow!("Unexpected SHA-512 digest length"))
}

/// Computes a multi-slice digest using any supported `HashAlgorithm`.
pub fn hash_slices(alg: openprot_imgdesc::HashAlgorithm, slices: &[&[u8]]) -> Result<Vec<u8>> {
    crate::bssl::hash_slices(alg, slices)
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
        assert_eq!(from_hex("0X0123456789abcdef").unwrap(), data);
        // Repeated hex prefixes must be rejected.
        assert!(from_hex("0x0x0123").is_err());
        assert!(from_hex("0x0X0123").is_err());
    }

    #[test]
    fn test_decode_pem_or_hex_validates_armor() {
        let valid_pem = "-----BEGIN FOO-----\nAQIDBAU=\n-----END FOO-----\n";
        assert_eq!(
            decode_pem_or_hex(valid_pem.as_bytes()).unwrap(),
            vec![1, 2, 3, 4, 5]
        );
        // Mismatched BEGIN/END labels must fail.
        let mismatched = "-----BEGIN FOO-----\nAQIDBAU=\n-----END BAR-----\n";
        assert!(decode_pem_or_hex(mismatched.as_bytes()).is_none());
        // Missing END line must fail.
        let missing_end = "-----BEGIN FOO-----\nAQIDBAU=\n";
        assert!(decode_pem_or_hex(missing_end.as_bytes()).is_none());
        // Extra armor line inside body must fail.
        let extra = "-----BEGIN FOO-----\n-----BEGIN BAR-----\nAQIDBAU=\n-----END FOO-----\n";
        assert!(decode_pem_or_hex(extra.as_bytes()).is_none());
        // PEM-armoured hex (valid hex characters) must be decoded strictly as base64, not hex.
        let pem_hex = "-----BEGIN FOO-----\n01020304\n-----END FOO-----\n";
        assert_eq!(
            decode_pem_or_hex(pem_hex.as_bytes()).unwrap(),
            base64::engine::general_purpose::STANDARD
                .decode("01020304")
                .unwrap()
        );
        let pem_non_b64_hex = "-----BEGIN FOO-----\n010203\n-----END FOO-----\n";
        assert!(decode_pem_or_hex(pem_non_b64_hex.as_bytes()).is_none());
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
        // Valid P-256 generator point G (big-endian).
        let gx =
            from_hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296").unwrap();
        let gy =
            from_hex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5").unwrap();
        let mut raw_64 = gx.clone();
        raw_64.extend_from_slice(&gy);
        let (x, y) = parse_p256_public_key(&raw_64).unwrap();
        assert_eq!(x.as_slice(), gx.as_slice());
        assert_eq!(y.as_slice(), gy.as_slice());

        let mut raw_65 = vec![0x04u8];
        raw_65.extend_from_slice(&raw_64);
        assert_eq!(parse_p256_public_key(&raw_65).unwrap(), (x, y));

        // Off-curve raw 64B and uncompressed 65B points must be rejected.
        let mut off_curve_64 = raw_64.clone();
        off_curve_64[63] ^= 0x01;
        assert!(parse_p256_public_key(&off_curve_64).is_err());
        let mut off_curve_65 = vec![0x04u8];
        off_curve_65.extend_from_slice(&off_curve_64);
        assert!(parse_p256_public_key(&off_curve_65).is_err());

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

        // Wrong SPKI OID (ML-DSA-65: last byte 0x12 instead of 0x11) must be rejected.
        let mut wrong_oid_spki = spki.clone();
        wrong_oid_spki[16] = 0x12;
        assert!(parse_mldsa44_public_key(&wrong_oid_spki).is_err());

        // Unexpected NULL parameter inside AlgorithmIdentifier must be rejected.
        let mut spki_with_null = vec![0x30, 0x82, 0x05, 0x34, 0x30, 0x0d];
        spki_with_null.extend_from_slice(&MLDSA44_OID_DER);
        spki_with_null.extend_from_slice(&[0x05, 0x00]);
        spki_with_null.extend_from_slice(&[0x03, 0x82, 0x05, 0x21, 0x00]);
        spki_with_null.extend_from_slice(&raw_pk);
        assert!(parse_mldsa44_public_key(&spki_with_null).is_err());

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

        // Pure id-slh-dsa-sha2-128s OID (2.16.840.1.101.3.4.3.20) is accepted.
        let mut pure_spki = vec![0x30, 0x30, 0x30, 0x0b];
        pure_spki.extend_from_slice(&SLHDSA128S_OID_DER);
        pure_spki.extend_from_slice(&[0x03, 0x21, 0x00]);
        pure_spki.extend_from_slice(&from_raw_pem);
        assert_eq!(
            parse_slhdsa128s_public_key(&pure_spki).unwrap(),
            from_raw_pem
        );

        // Wrong OID (e.g. SLH-DSA-SHA2-128f: 0x15) must be rejected.
        let mut wrong_oid = pure_spki.clone();
        wrong_oid[14] = 0x15;
        assert!(parse_slhdsa128s_public_key(&wrong_oid).is_err());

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

        // A valid raw 64-byte signature whose random `r` happens to begin with
        // `0x30 0x3e` (~1/65536 probability) must NOT be rejected when DER fails.
        let mut raw_303e = vec![0x30u8; 64];
        raw_303e[1] = 0x3e;
        let (r_303e, s_303e) = parse_p256_signature(&raw_303e).unwrap();
        assert_eq!(r_303e[0], 0x30);
        assert_eq!(r_303e[1], 0x3e);
        assert_eq!(s_303e, [0x30u8; 32]);

        // A genuine 64-byte DER ECDSA-Sig-Value (`0x30 0x3e 0x02 0x1d ... 0x02 0x1d ...`)
        // is still parsed as DER rather than raw 64-byte P1363.
        let mut real_der_64 = vec![0x30, 0x3e, 0x02, 0x1d];
        real_der_64.extend_from_slice(&[0x11u8; 29]);
        real_der_64.extend_from_slice(&[0x02, 0x1d]);
        real_der_64.extend_from_slice(&[0x22u8; 29]);
        assert_eq!(real_der_64.len(), 64);
        let (der_r, der_s) = parse_p256_signature(&real_der_64).unwrap();
        assert_eq!(&der_r[..3], &[0, 0, 0]);
        assert_eq!(&der_r[3..], &[0x11u8; 29]);
        assert_eq!(&der_s[..3], &[0, 0, 0]);
        assert_eq!(&der_s[3..], &[0x22u8; 29]);

        // A 64-byte `[0x30, 0x3e, ...]` buffer that is invalid DER AND has raw `s == 0` fails.
        let mut bad_303e = vec![0x30u8; 32];
        bad_303e[1] = 0x3e;
        bad_303e.extend_from_slice(&[0u8; 32]);
        assert!(parse_p256_signature(&bad_303e).is_err());

        // Valid raw 64-byte signature whose random `r` starts with `0x30` (non-DER length) succeeds.
        let mut raw_leading_30 = vec![0x30u8; 32];
        raw_leading_30.extend_from_slice(&[0x44u8; 32]);
        assert_eq!(
            parse_p256_signature(&raw_leading_30).unwrap(),
            ([0x30u8; 32], [0x44u8; 32])
        );

        // Zero and >= n scalars must be rejected for raw 64-byte signatures.
        let order_n =
            from_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551").unwrap();
        let mut r_zero = vec![0u8; 32];
        r_zero.extend_from_slice(&[0x01u8; 32]);
        assert!(parse_p256_signature(&r_zero).is_err());
        let mut s_zero = vec![0x01u8; 32];
        s_zero.extend_from_slice(&[0u8; 32]);
        assert!(parse_p256_signature(&s_zero).is_err());
        let mut r_eq_n = order_n.clone();
        r_eq_n.extend_from_slice(&[0x01u8; 32]);
        assert!(parse_p256_signature(&r_eq_n).is_err());
        let mut s_eq_n = vec![0x01u8; 32];
        s_eq_n.extend_from_slice(&order_n);
        assert!(parse_p256_signature(&s_eq_n).is_err());
    }

    #[test]
    fn test_der_signature_parsing() {
        // SEQUENCE { INTEGER 0x01, INTEGER 0x02 }, left-padded to 32 bytes each.
        let der = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        let (r, s) = parse_p256_signature(&der).unwrap();
        assert_eq!(r[31], 0x01);
        assert_eq!(s[31], 0x02);
        assert_eq!(r[..31], [0u8; 31]);

        // A valid high-bit 32-byte scalar (n - 1) with DER sign padding is accepted.
        let n_minus_1 =
            from_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550").unwrap();
        let mut padded = vec![0x30, 0x26, 0x02, 0x21, 0x00];
        padded.extend_from_slice(&n_minus_1);
        padded.extend_from_slice(&[0x02, 0x01, 0x02]);
        assert_eq!(
            parse_p256_signature(&padded).unwrap().0.as_slice(),
            n_minus_1.as_slice()
        );

        // DER signatures with r == 0, s == 0, r == n, or s == n must be rejected.
        assert!(parse_p256_signature(&[0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x02]).is_err());
        assert!(parse_p256_signature(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00]).is_err());
        let order_n =
            from_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551").unwrap();
        let mut der_r_eq_n = vec![0x30, 0x26, 0x02, 0x21, 0x00];
        der_r_eq_n.extend_from_slice(&order_n);
        der_r_eq_n.extend_from_slice(&[0x02, 0x01, 0x02]);
        assert!(parse_p256_signature(&der_r_eq_n).is_err());
        let mut der_s_eq_n = vec![0x30, 0x26, 0x02, 0x01, 0x02, 0x02, 0x21, 0x00];
        der_s_eq_n.extend_from_slice(&order_n);
        assert!(parse_p256_signature(&der_s_eq_n).is_err());

        // Empty DER INTEGER value, negative DER INTEGER, and trailing garbage are rejected.
        assert!(parse_p256_signature(&[0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01]).is_err());
        assert!(parse_p256_signature(&[0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01]).is_err());
        assert!(
            parse_p256_signature(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00]).is_err()
        );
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
        // P-256: use NIST P-256 generator point G; fingerprint covers little-endian words.
        let x: [u8; 32] =
            from_hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")
                .unwrap()
                .try_into()
                .unwrap();
        let y: [u8; 32] =
            from_hex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
                .unwrap()
                .try_into()
                .unwrap();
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
    fn test_nist_fips_180_4_and_fips_202_hash_vectors() {
        use openprot_imgdesc::HashAlgorithm;

        let msg_56 = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        let msg_112 = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        let msg_200 = [b'a'; 200];

        // FIPS 180-4 SHA-256 official vectors (including empty and zero slices):
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha2_256, &[]).unwrap()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha2_256, &[b"", b"abc", b""]).unwrap()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        // FIPS 180-4 SHA-384 official vectors:
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha2_384, &[b""]).unwrap()),
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
        );
        assert_eq!(
            to_hex(&sha384_slices(&[b"abc"]).unwrap()),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha2_384, &[msg_56]).unwrap()),
            "3391fdddfc8dc7393707a65b1b4709397cf8b1d162af05abfe8f450de5f36bc6b0455a8520bc4e6f5fe95b1fe3c8452b"
        );
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha2_384, &[msg_112]).unwrap()),
            "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039"
        );
        assert_eq!(
            to_hex(
                &hash_slices(
                    HashAlgorithm::Sha2_384,
                    &[&msg_200[..73], &msg_200[73..140], &msg_200[140..]]
                )
                .unwrap()
            ),
            "0691b6e978614b67d60557b2a2cddd53406508522efa21c624dbbfa8ab6e726d5c586b489c7c09f24109a64c10211d48"
        );

        // FIPS 180-4 SHA-512 official vectors:
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha2_512, &[b""]).unwrap()),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            to_hex(&sha512_slices(&[b"abc"]).unwrap()),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha2_512, &[msg_56]).unwrap()),
            "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c33596fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445"
        );
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha2_512, &[msg_112]).unwrap()),
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        );
        assert_eq!(
            to_hex(
                &hash_slices(
                    HashAlgorithm::Sha2_512,
                    &[&msg_200[..60], &msg_200[60..130], &msg_200[130..]]
                )
                .unwrap()
            ),
            "4b11459c33f52a22ee8236782714c150a3b2c60994e9acee17fe68947a3e6789f31e7668394592da7bef827cddca88c4e6f86e4df7ed1ae6cba71f3e98faee9f"
        );

        // FIPS 202 SHA3-256 official vectors:
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha3_256, &[b""]).unwrap()),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha3_256, &[b"abc"]).unwrap()),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha3_256, &[msg_56]).unwrap()),
            "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376"
        );
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha3_256, &[msg_112]).unwrap()),
            "916f6061fe879741ca6469b43971dfdb28b1a32dc36cb3254e812be27aad1d18"
        );
        assert_eq!(
            to_hex(
                &hash_slices(HashAlgorithm::Sha3_256, &[&msg_200[..100], &msg_200[100..]]).unwrap()
            ),
            "cce34485baf2bf2aca99b94833892a4f52896d3d153f7b840cc4f9fe695f1387"
        );

        // FIPS 202 SHA3-384 official vectors:
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha3_384, &[b""]).unwrap()),
            "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004"
        );
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha3_384, &[b"abc"]).unwrap()),
            "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25"
        );
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha3_384, &[msg_56]).unwrap()),
            "991c665755eb3a4b6bbdfb75c78a492e8c56a22c5c4d7e429bfdbc32b9d4ad5aa04a1f076e62fea19eef51acd0657c22"
        );
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha3_384, &[msg_112]).unwrap()),
            "79407d3b5916b59c3e30b09822974791c313fb9ecc849e406f23592d04f625dc8c709b98b43b3852b337216179aa7fc7"
        );
        assert_eq!(
            to_hex(
                &hash_slices(HashAlgorithm::Sha3_384, &[&msg_200[..90], &msg_200[90..]]).unwrap()
            ),
            "f97756776c1874724c94a8008f7f155553b4bf00fbf8fbeac246624ad59c258a3c0977d9f2543d7cbd75b9ac8fdc0d40"
        );

        // FIPS 202 SHA3-512 official vectors:
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha3_512, &[b""]).unwrap()),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha3_512, &[b"abc"]).unwrap()),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha3_512, &[msg_56]).unwrap()),
            "04a371e84ecfb5b8b77cb48610fca8182dd457ce6f326a0fd3d7ec2f1e91636dee691fbe0c985302ba1b0d8dc78c086346b533b49c030d99a27daf1139d6e75e"
        );
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha3_512, &[msg_112]).unwrap()),
            "afebb2ef542e6579c50cad06d2e578f9f8dd6881d7dc824d26360feebf18a4fa73e3261122948efcfd492e74e82e2189ed0fb440d187f382270cb455f21dd185"
        );
        assert_eq!(
            to_hex(
                &hash_slices(
                    HashAlgorithm::Sha3_512,
                    &[&msg_200[..50], &msg_200[50..150], &msg_200[150..]]
                )
                .unwrap()
            ),
            "eae6c85c6904f11075de9f9d5e1064371d000510fa3d2d79d40cf9be34892fb01859d0a0234e138bcb0ad5c84f6c0dca226a414b0c9a2897cb695f5185fe36ec"
        );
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

    #[test]
    fn test_bssl_p256_vectors_signing_and_private_key_parsing() {
        // NIST P-256 generator G (d = 1) in big-endian:
        let gx_be =
            from_hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296").unwrap();
        let gy_be =
            from_hex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5").unwrap();
        let mut priv_one = [0u8; 32];
        priv_one[31] = 1;
        let (gx_le, gy_le) = p256_public_from_private(&priv_one).unwrap();
        assert_eq!(le_bytes(&gx_le).as_slice(), gx_be.as_slice());
        assert_eq!(le_bytes(&gy_le).as_slice(), gy_be.as_slice());

        // Sign & verify roundtrip (randomized signatures both verify cleanly):
        let mut priv_be = [0u8; 32];
        priv_be[0] = 0x12;
        priv_be[31] = 0x34;
        let hash = [0xCDu8; 32];
        let ((r1, s1), (x1, y1)) = p256_sign(&priv_be, &hash).unwrap();
        let ((r2, s2), (x2, y2)) = p256_sign(&priv_be, &hash).unwrap();
        assert_eq!((x1, y1), (x2, y2));
        assert_eq!(p256_verify_le(&x1, &y1, &hash, &r1, &s1), Ok(true));
        assert_eq!(p256_verify_le(&x2, &y2, &hash, &r2, &s2), Ok(true));

        // Negative verification checks: tampered hash, r, s, zero scalars, and off-curve pubkey:
        let mut bad_hash = hash;
        bad_hash[0] ^= 0x01;
        assert_eq!(p256_verify_le(&x1, &y1, &bad_hash, &r1, &s1), Ok(false));
        let mut bad_r = r1;
        bad_r[0] ^= 0x01;
        assert_eq!(p256_verify_le(&x1, &y1, &hash, &bad_r, &s1), Ok(false));
        assert_eq!(p256_verify_le(&x1, &y1, &hash, &[0u8; 32], &s1), Ok(false));
        assert_eq!(p256_verify_le(&x1, &y1, &hash, &r1, &[0u8; 32]), Ok(false));
        let mut off_curve_y = y1;
        off_curve_y[0] ^= 0x01;
        assert_eq!(
            p256_verify_le(&x1, &off_curve_y, &hash, &r1, &s1),
            Ok(false)
        );

        // Private key parsing:
        // 1. Raw 32-byte scalar:
        assert_eq!(&*parse_p256_private_key(&priv_be).unwrap(), &priv_be);

        // 2. SEC1 ECPrivateKey DER & PEM:
        let mut sec1_der = vec![0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];
        sec1_der.extend_from_slice(&priv_be);
        sec1_der.extend_from_slice(&[
            0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        ]);
        assert_eq!(&*parse_p256_private_key(&sec1_der).unwrap(), &priv_be);
        let sec1_pem = format!(
            "-----BEGIN EC PRIVATE KEY-----\n{}\n-----END EC PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(&sec1_der)
        );
        assert_eq!(
            &*parse_p256_private_key(sec1_pem.as_bytes()).unwrap(),
            &priv_be
        );

        // SEC1 ECPrivateKey with embedded [1] public key: matching G for d=1 succeeds,
        // mismatched embedded public key for priv_be is rejected by EC_KEY_check_key.
        let mut sec1_with_g = vec![0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20];
        sec1_with_g.extend_from_slice(&priv_one);
        sec1_with_g.extend_from_slice(&[
            0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0xa1, 0x44,
            0x03, 0x42, 0x00, 0x04,
        ]);
        sec1_with_g.extend_from_slice(&gx_be);
        sec1_with_g.extend_from_slice(&gy_be);
        assert_eq!(&*parse_p256_private_key(&sec1_with_g).unwrap(), &priv_one);
        let mut sec1_mismatched_pub = sec1_with_g.clone();
        sec1_mismatched_pub[7..39].copy_from_slice(&priv_be);
        assert!(parse_p256_private_key(&sec1_mismatched_pub).is_err());

        // 3. PKCS#8 PrivateKeyInfo DER & PEM wrapping SEC1 ECPrivateKey:
        let mut pkcs8_der = vec![
            0x30, 0x4d, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
            0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x33,
        ];
        pkcs8_der.extend_from_slice(&sec1_der);
        assert_eq!(&*parse_p256_private_key(&pkcs8_der).unwrap(), &priv_be);
        let pkcs8_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(&pkcs8_der)
        );
        assert_eq!(
            &*parse_p256_private_key(pkcs8_pem.as_bytes()).unwrap(),
            &priv_be
        );
        // Trailing bytes after PKCS#8 DER must be rejected.
        let mut pkcs8_trailing = pkcs8_der.clone();
        pkcs8_trailing.push(0x00);
        assert!(parse_p256_private_key(&pkcs8_trailing).is_err());

        // 4. Key-type confusion guards:
        // - Uncompressed SEC1 public key whose X[0] == 0x20 must NOT be accepted as a private key.
        let mut pub_sec1_x20 = vec![0x04u8, 0x20u8];
        pub_sec1_x20.extend_from_slice(&[0x11u8; 63]);
        assert!(parse_p256_private_key(&pub_sec1_x20).is_err());
        // - P-256 PKCS#8 / SEC1 key must NOT be accepted as an ML-DSA-44 private seed.
        assert!(parse_mldsa44_private_seed(&sec1_der).is_err());
        assert!(parse_mldsa44_private_seed(&pkcs8_der).is_err());
        // - ML-DSA-44 PKCS#8 key must NOT be accepted as a P-256 private key.
        let mut mldsa_pkcs8 = vec![0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b];
        mldsa_pkcs8.extend_from_slice(&MLDSA44_OID_DER);
        mldsa_pkcs8.extend_from_slice(&[0x04, 0x22, 0x04, 0x20]);
        mldsa_pkcs8.extend_from_slice(&priv_be);
        assert!(parse_p256_private_key(&mldsa_pkcs8).is_err());

        // 5. Out-of-range scalars (0 and >= n) rejected:
        assert!(parse_p256_private_key(&[0u8; 32]).is_err());
        assert!(parse_p256_private_key(&[0xFFu8; 32]).is_err());
        let order_n =
            from_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551").unwrap();
        assert!(parse_p256_private_key(&order_n).is_err());
    }

    #[test]
    fn test_wycheproof_p256_and_mldsa44_kat_signatures() {
        // External KAT 1: BoringSSL Wycheproof `ecdsa_secp256r1_sha256_p1363_test.json` tcId 154
        // ("edge case modular inverse"), message = b"123400".
        let wx_be: [u8; 32] =
            from_hex("61722eaba731c697c7a9ba4d0afdbb5713d8aa12b0eab601bb33dbaf792c5adc")
                .unwrap()
                .try_into()
                .unwrap();
        let wy_be: [u8; 32] =
            from_hex("272cd993b2b663aba5b3a26c101182ff178684945e83879e71598b95fe647dfc")
                .unwrap()
                .try_into()
                .unwrap();
        let r_be: [u8; 32] =
            from_hex("555555550000000055555555555555553ef7a8e48d07df81a693439654210c70")
                .unwrap()
                .try_into()
                .unwrap();
        let s_be: [u8; 32] =
            from_hex("02f676969f451a8ccafa4c4f09791810e6d632dbd60b1d5540f3284fbe1889b0")
                .unwrap()
                .try_into()
                .unwrap();
        let ec_digest = sha256(b"123400");
        assert_eq!(
            to_hex(&ec_digest),
            "bb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023"
        );
        let (x_le, y_le, r_le, s_le) = (
            le_bytes(&wx_be),
            le_bytes(&wy_be),
            le_bytes(&r_be),
            le_bytes(&s_be),
        );
        assert_eq!(
            p256_verify_le(&x_le, &y_le, &ec_digest, &r_le, &s_le),
            Ok(true)
        );
        let mut bad_s_le = s_le;
        bad_s_le[0] ^= 0x01;
        assert_eq!(
            p256_verify_le(&x_le, &y_le, &ec_digest, &r_le, &bad_s_le),
            Ok(false)
        );

        // External KAT 2: BoringSSL Wycheproof `mldsa_44_verify_test.json` tcId 1 ("baseline"),
        // seed = [0x2a; 32], message = b"Hello world", empty context.
        let mut pk = [0u8; MLDSA44_PUBLIC_KEY_LEN];
        mldsa44_pub_from_seed(&[0x2a; MLDSA44_PRIVATE_SEED_BYTES], &mut pk).unwrap();
        assert_eq!(
            to_hex(&sha256(&pk)),
            "d87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3"
        );
        let sig_hex = concat!(
            "1aa69cb5ed35204534f25f40a17eb0d767f8981f5e7cec46d3bf3252bfc78e09d02ef0c82da6dde973611c849472890106158cb15ffa6ca891615e88",
            "8efa0d2d8a121b75ca440228ad32991be34249620f158ffd6f74d7b03bf919218ce259b500808ec157ead67b56b79e9e6607eafb9227b8a30adbec08",
            "7d35bc1aec2f1a0c4dd126dfcfb9fbf0bd74fb1e092495fa994ab5a7cd1333281aafe834694a6dc11e889c762b5645638e172dfab3060031ebcdc1fd",
            "455d5de6050bf71b074a4dd34af5ebf15487651f0f13e5d3cee231b9b347810bfc418196df9d7231780c09171b9aae732bea27a1649d8c03220f417e",
            "30a016b08ccb1d55c9337b4812e20e04523f5d29a760a01b3a80d76285521206481ee1e44df09a76913ba54ae50c8eb973a3ced73950fbf39c4c0c12",
            "62a216821a442072c10cc82839ac57b898411be9e810f893272a2546ff7d1d920f146210efc2b4528bc98a099a398302d301fc1dea31b3d8ff78246a",
            "66f690ef536b68e02bd7ea23a5378930dde7f1beb51749896a7944e5a40e6fbbb1f76c3fda09e32e0a58062c24cac7ddb8c1d2cbb352a81e336425c5",
            "f551246db45ecd0ab29dac88cdebf51c60bebc2e27c974f56da12c1fec4f5745850429b607f5ed7cd821f2c91fc2dda8c2c8e8ec278d1b2a5bf50ec7",
            "0c5623fc681b4d1dccff96b324cb53ff97470f9de177c2006a89af8f18603a6d4ea2625794695fe79cd30318a1e76307a4c2a353db1e076ad9b609a2",
            "489b94cb6dd821c3af31046bb7a5d43d190e09fce4969fe4e93c8393975e64cb2d9c2294fc427ef5191c40937929b3b0e1b037e6b84cc0299d5af2b5",
            "410118bfd88ef6491af6f21233390ca7a19f1576e6c5a10a673796905562075047896e3a2379f64dfbbc12b9bfe64939c2d05efbc5f6e4b5ca69ce1e",
            "d4b7d25e8c835b0612b33e13ed7a8a7233b4b3d58eead0bc4c841acb65a5ec0ed45e2584c23c2a162392b5789c62358e4038864e20c10e10c67d940c",
            "e78993178dbeb3de1fea1e50e7c29f4d7d938c3bfe50229ea040102f30d5b3a64cb8e13420065d54a1ac50a77383bdff3cae2340ebf15a1557fde897",
            "007c1b67d04f19431ca00cb0f08db87e90e166e0f4ce6fd69c6ecef1b3f70d9eb601b57a7bf931057c2afe2d3567b6bbec7891c664713385122fdd78",
            "9c1d5a8a9cfd491f407c16d0b0c5dfc53a6862208e264b981bf2ddbdd1d7db9729b5265c4c3868a947c982880bc55b786153b89ef3324067b35a928c",
            "51236bcbe9f860ad9eee5644478f894a9fe78d26a5a17d482612f1cb9983b864e6fba84591c0f73b7b27918819d2121d4af640f533e2939d3da0f0aa",
            "6b9df80837a80165ae8b7579715192eb0f6cca78a43d8ad8d7abb56d816e3af2de59b88bfdcf6767abfb043d3ae24223d05001953faa292671c57ade",
            "1fe28988075ab8d14ac98363412bd694c40ae85b1f104afcd0f25aa590f57ba4f5dfdf613bf8594e3f54baadfdf50c0881af2475590758a23b7eee72",
            "5513e4d1ea9f4630159c424a289f18a9879e5e173390f8e630f6ee2a6043d82a1983dc97c7acfea3b0c03e27e865d810d012daeec28dc454f59334ed",
            "f24627d435701d329ff5e68d19bbdca5ef7d5e00204fa947d08f81cb6484cabe60989d2f61fbe70940f7e4f449b3fcb103a89143d74b15d72e7913dc",
            "e9193a0b9c5a7b2a97bde6d7f396ae80b4b566f9f2e7345bc42ce3b002818e19f0f16416b850832cd02279ee8d58a381deaac09b1b4d4613f4d06680",
            "5d2faea6716e015fe361c0526c6e4617a389ffdf930213c1dc0c4c905c3106a7517dce7abea7a9341132f8ad98de3e42f6b75809fff38f6eeafb9739",
            "8e79d50a5622338763c4e45a88ddda7fb87ab7f5cec61109fdc1c5d4a16310275241fc34178028a49fd79581a05c3b6984eecd6cb9bd60a44da72600",
            "f8f2604a4ff4578126194fb2269c8e6e71447445e8e80bf8c6063dbbf29c7ded58abbc0d2eed347bf495b6a9cbe68585a594aa0e65834bfbcccc3f6b",
            "f42fe4ef42d86232c3fb1412dd0b5f8a0489958f5c3b883bf7851337a35b13dd2b6517626ff2d1064cd189beb402497dd6b8893d414dde7d1d51018c",
            "7a83766a2d8a29b80e8f428237732f7ee5ba878163f0aa8af5b60533b4d4621a38fdc54383acb3325b5e876e21483eddcc64c419596e656d1557be31",
            "b530ea66054f79d4f4a755f9ee33c84fed5d552ec5e2eccd061cf4c4b5c3c16a70a7baecccfc208d2430e78621c9ae5b0d080973b4e1df0a1f5c0415",
            "db6d3c85f9ea9041e9a9abdde71d6776a522aa957f708b14a33eda10ebbab93bb8ec2b7a04679f38eb44fc558ee698d3c6937e0e647dce898d7599fe",
            "f6de32ae4d52adc722443610b2126559756aa36f3c79696b99be3d908f780fcbaef33b215693634d63ce2a0777dfbbc899d2be72efdbafbc10aefb26",
            "a1a63cdcfda00235b34db723c91624ee5f939024dfedba0863ad08f648767d41fc7fd6b317c51f4b1b87e21e07d488c9423581f9bbdae43e4d32b37e",
            "8283960524f9a601ab69f5cd7fb01c9a8a5c64fe863519a1e9f3426398f691a96e1748491b4e209fca2ab29481a674621c797614ba16fbfdfd1a4184",
            "e7f84667e720e6bcd9debef32c2b9e891a6e3c0423158f539838d8413e9fc707d5c65b23368b6edc95d9c3f8e20bbb844499311614945606c1487ef4",
            "015d1e260fa8239abaa071be572163132bdb06ef21e31be0f9d4b6747134e4842bedcd3bf53b0d6f054693bc428e9a715d5a32a79e6a3cb8b81faf2c",
            "04087d8816752637a2fe11eacb38341e024848562a29d4585e4ee56552ce9b1fad43b965a37bff8558921790ef0f4ac55bcac4327d1783f5e1e79bf0",
            "1e96934bb4a8f5dd06c83bb70b2377189d622a106100f0cbdd38e34c0565900c616561161b3261859133f83893feb22b0bafc82cf4f0dbafde0648e2",
            "f86260e6e747034e5cb3ece98087fbf74179c6306f0c460b5d609b9b3a66761472ee0b9dabb5dfa872d5c6bc9b33461a27b5427bd8833f874f479ecc",
            "5f0a20304b9a75aacc82420a87af6469daaef53391ae8a25468e717dc47f464fce45a31147c0c4e12ac2f834567e4005b0827d13b3ec80cd8b7a9074",
            "36e6624c6c8ac6a80add35cfa1a28872fb65cb3fa46894d116a052f19b5fe20c7ead10bd24d27ad2b5683f299d1193ec6d9ff3379f3b3e39cb999183",
            "1f194af2041085508da4dcb7b8785cbdc4e04cf4d826d1ef4a11036e4c5803c3aaa7669b4dd3bc12ff888984e9bbdace0e772ab59332b47300334757",
            "677578808e90929697a9cecfd6ed1b303d4250738a97a0aabac6d91e283a4b696f7181828493aec8cdcfe1eaecfc0227484957595badbcbfc8fa0000",
            "00000000000000000000000000000000121f323e",
        );
        let sig: [u8; MLDSA44_SIGNATURE_LEN] = from_hex(sig_hex).unwrap().try_into().unwrap();
        assert_eq!(mldsa44_verify(&pk, &sig, b"Hello world"), Ok(true));
        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        assert_eq!(mldsa44_verify(&pk, &bad_sig, b"Hello world"), Ok(false));
    }
}
