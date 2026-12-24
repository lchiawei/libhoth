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
//! `crypto.proto` stores EC coordinates and scalars **little-endian** on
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
use crypto_tlv::HybridP384MlDsa44PublicMaterial;
use crypto_tlv::HybridP384SlhDsaPublicMaterial;
use crypto_tlv::MlDsa44PublicMaterial;
use crypto_tlv::P256PublicMaterial;
use crypto_tlv::P384PublicMaterial;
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
pub use crate::bssl::compute_mldsa44_mu;
pub use crate::bssl::hash_slices;
pub use crate::bssl::mldsa44_pub_from_seed;
pub use crate::bssl::mldsa44_sign as mldsa44_sign_imgd;
pub use crate::bssl::mldsa44_sign_mu;
pub use crate::bssl::mldsa44_verify;
pub use crate::bssl::mldsa44_verify_mu;
pub use crate::bssl::p256_verify_p1363;
pub use crate::bssl::p384_public_from_private;
pub use crate::bssl::p384_sign;
pub use crate::bssl::p384_verify_le;
pub use crate::bssl::sha384;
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

/// Length of a single P-256 scalar or coordinate (`x`, `y`, `r`, `s`, or `d`), in bytes.
pub const P256_SCALAR_BYTES: usize = 32;

/// Length of a raw P-256 public key (`x || y`), in bytes.
pub const P256_PUBLIC_KEY_LEN: usize = 64;

/// Length of a raw P-256 signature (`r || s`), in bytes.
pub const P256_SIGNATURE_LEN: usize = 64;

/// Length of a P-384 private scalar or coordinate, in bytes.
pub const P384_SCALAR_BYTES: usize = 48;

/// Length of a raw P-384 public key (`x || y`), in bytes.
pub const P384_PUBLIC_KEY_LEN: usize = 96;

/// Length of a raw P-384 signature (`r || s`), in bytes.
pub const P384_SIGNATURE_LEN: usize = 96;
// LINT.ThenChange(//tools/tlvtool/src/bssl_wrapper.h)

/// Pair of 48-byte little-endian P-384 field elements (`(x_le, y_le)` or `(r_le, s_le)`).
pub type P384PairLe = ([u8; P384_SCALAR_BYTES], [u8; P384_SCALAR_BYTES]);

/// Length of an SLH-DSA-SHA2-128s public key (`PK.seed || PK.root`), in bytes.
pub const SLHDSA128S_PUBLIC_KEY_LEN: usize = 32;

/// The only RSA public exponent the firmware supports (F4); it is not carried
/// on the wire, so any other exponent must be rejected at build time.
const RSA_PUBLIC_EXPONENT_F4: [u8; 3] = [0x01, 0x00, 0x01];

/// DER `AlgorithmIdentifier` contents for ECDSA P-256 (`id-ecPublicKey`, `prime256v1`).
const P256_SPKI_ALGORITHM_ID: [u8; 19] = [
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // 1.2.840.10045.2.1
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, // 1.2.840.10045.3.1.7
];

/// DER `AlgorithmIdentifier` contents for ECDSA P-384 (`id-ecPublicKey`, `secp384r1`).
const P384_SPKI_ALGORITHM_ID: [u8; 16] = [
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // 1.2.840.10045.2.1
    0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, // 1.3.132.0.34
];

/// DER-encoded ML-DSA-44 OID (`2.16.840.1.101.3.4.3.17`, RFC 9881).
const MLDSA44_OID_DER: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11,
];

// -----------------------------------------------------------------------------
// Encoding Utilities
// -----------------------------------------------------------------------------

pub fn to_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

pub fn from_hex(s: &str) -> Result<Vec<u8>> {
    let clean = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    Ok(hex::decode(clean)?)
}

/// Decodes `s` as either hex or standard base64.
pub fn decode_hex_or_base64(s: &str) -> Option<Vec<u8>> {
    let clean = s.trim();
    from_hex(clean)
        .ok()
        .or_else(|| base64::engine::general_purpose::STANDARD.decode(clean).ok())
}

/// Strips PEM armour from `data` and decodes the body as hex or base64.
///
/// Returns `None` if `data` is not UTF-8 text or the body does not decode.
fn decode_pem(data: &[u8]) -> Option<Vec<u8>> {
    let text = core::str::from_utf8(data).ok()?;
    let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
    decode_hex_or_base64(&body)
}

fn join_lines_zeroizing(lines: &[&str]) -> ZeroizingVec {
    let mut body_bytes = Vec::with_capacity(lines.iter().map(|l| l.len()).sum());
    for line in lines {
        body_bytes.extend_from_slice(line.as_bytes());
    }
    ZeroizingVec::new(body_bytes)
}

/// Strips PEM armour (requiring matching `BEGIN`/`END` headers and strictly
/// base64-decoding the PEM body) or decodes unarmoured text as hex or standard
/// base64, zeroing both intermediate and returned buffers on drop.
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
        let body = join_lines_zeroizing(inner);
        base64::engine::general_purpose::STANDARD
            .decode(body.as_slice())
            .ok()
            .map(ZeroizingVec::new)
    } else {
        let body = join_lines_zeroizing(&lines);
        let body_str = core::str::from_utf8(body.as_slice()).ok()?;
        decode_hex_or_base64(body_str).map(ZeroizingVec::new)
    }
}

/// Tries `parse` on `data` as given, then on its PEM-decoded body.
fn raw_or_pem<T>(data: &[u8], parse: impl Fn(&[u8]) -> Option<T>) -> Option<T> {
    parse(data).or_else(|| decode_pem(data).as_deref().and_then(parse))
}

/// Reverses a big-endian `N`-byte integer into the little-endian byte order
/// `crypto.proto` mandates for EC coordinates and scalars.
pub fn le_bytes<const N: usize>(be: &[u8; N]) -> [u8; N] {
    let mut le = *be;
    le.reverse();
    le
}

/// Packs a big-endian `N`-byte integer into little-endian `[u32; W]`
/// (`word[0]` holds the least significant 32 bits).
pub fn le_words<const N: usize, const W: usize>(be: &[u8; N]) -> [u32; W] {
    words_of(&le_bytes(be))
}

/// Views `N` bytes as the `W` native TLV words they occupy, in memory order.
fn words_of<const N: usize, const W: usize>(bytes: &[u8; N]) -> [u32; W] {
    const { assert!(N == 4 * W, "N must be exactly 4 * W bytes") };
    core::array::from_fn(|i| u32::from_le_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap()))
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

/// Validates a DER non-negative `INTEGER` value and strips its sign-padding
/// `0x00` octet when the top bit of the magnitude is set.
///
/// Rejects empty values, negative two's-complement encodings (leading bit set),
/// and non-minimal leading zero octets (`[0x00, b, ..]` where `b < 0x80`).
fn der_unsigned(value: &[u8]) -> Option<&[u8]> {
    match value {
        [] => None,
        [first, ..] if *first & 0x80 != 0 => None,
        [0x00, next, ..] if *next < 0x80 => None,
        [0x00, rest @ ..] if !rest.is_empty() => Some(rest),
        _ => Some(value),
    }
}

// -----------------------------------------------------------------------------
// ECDSA (P-256 / P-384) Public Key & Signature Parsing
// -----------------------------------------------------------------------------

/// Splits a `2 * N`-byte `a || b` buffer into its two `N`-byte halves.
pub(crate) fn split_halves<const N: usize, const M: usize>(data: &[u8; M]) -> ([u8; N], [u8; N]) {
    const { assert!(M == 2 * N, "M must be exactly 2 * N bytes") };
    let (a, b) = data.split_at(N);
    (a.try_into().unwrap(), b.try_into().unwrap())
}

/// Extracts an uncompressed SEC1 point (`0x04 || X || Y`) with `N`-byte
/// coordinates from a bare point or a DER X.509 `SubjectPublicKeyInfo` whose
/// `AlgorithmIdentifier` contents equal `algorithm_id`.
fn uncompressed_point<const N: usize>(
    data: &[u8],
    algorithm_id: &[u8],
) -> Option<([u8; N], [u8; N])> {
    let raw = if data.len() == 2 * N + 1 {
        data
    } else {
        let (alg_id, key) = spki_parts(data)?;
        if alg_id != algorithm_id {
            return None;
        }
        key
    };
    let [0x04, rest @ ..] = raw else {
        return None;
    };
    if rest.len() != 2 * N {
        return None;
    }
    let (x, y) = rest.split_at(N);
    Some((x.try_into().ok()?, y.try_into().ok()?))
}

/// Parses a P-256 public key into its big-endian `(x, y)` coordinates.
pub fn parse_p256_public_key(data: &[u8]) -> Result<([u8; 32], [u8; 32])> {
    // Bare `X || Y`, with no SEC1 point prefix.
    if let Ok(xy) = <&[u8; P256_PUBLIC_KEY_LEN]>::try_from(data) {
        return Ok(split_halves(xy));
    }
    // A bare SEC1 point, binary DER/SPKI wrapping one, or PEM of either.
    raw_or_pem(data, |d| uncompressed_point(d, &P256_SPKI_ALGORITHM_ID))
        .context("Unrecognized P-256 public key encoding")
}

/// Parses a P-256 signature into its big-endian `(r, s)` scalars.
pub fn parse_p256_signature(data: &[u8]) -> Result<([u8; 32], [u8; 32])> {
    if let Ok(rs) = <&[u8; P256_SIGNATURE_LEN]>::try_from(data) {
        return Ok(split_halves(rs));
    }
    parse_der_signature(data).context("Expected 64-byte raw or DER P-256 signature")
}

/// Parses a P-384 public key into its big-endian `(x, y)` coordinates.
pub fn parse_p384_public_key(data: &[u8]) -> Result<([u8; 48], [u8; 48])> {
    // Bare `X || Y`, with no SEC1 point prefix.
    if let Ok(xy) = <&[u8; P384_PUBLIC_KEY_LEN]>::try_from(data) {
        return Ok(split_halves(xy));
    }
    // A bare SEC1 point, binary DER/SPKI wrapping one, or PEM of either.
    raw_or_pem(data, |d| uncompressed_point(d, &P384_SPKI_ALGORITHM_ID))
        .context("Unrecognized P-384 public key encoding")
}

/// Parses a P-384 signature into its big-endian `(r, s)` scalars.
pub fn parse_p384_signature(data: &[u8]) -> Result<([u8; 48], [u8; 48])> {
    if let Ok(rs) = <&[u8; P384_SIGNATURE_LEN]>::try_from(data) {
        return Ok(split_halves(rs));
    }
    parse_der_signature(data).context("Expected 96-byte raw or DER P-384 signature")
}

/// Parses a DER `SEQUENCE { INTEGER r, INTEGER s }` ECDSA signature with
/// `N`-byte scalars, rejecting trailing outer or inner bytes and invalid INTEGERs.
fn parse_der_signature<const N: usize>(data: &[u8]) -> Option<([u8; N], [u8; N])> {
    let mut outer_pos = 0;
    let seq = der_expect(data, &mut outer_pos, DER_SEQUENCE)?;
    if outer_pos != data.len() {
        return None;
    }
    let mut pos = 0;
    let r = left_pad(der_unsigned(der_expect(seq, &mut pos, DER_INTEGER)?)?)?;
    let s = left_pad(der_unsigned(der_expect(seq, &mut pos, DER_INTEGER)?)?)?;
    (pos == seq.len()).then_some((r, s))
}

/// Left-pads a big-endian integer of at most `N` bytes to exactly `N`.
fn left_pad<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    if bytes.len() > N {
        return None;
    }
    let mut out = [0u8; N];
    out[N - bytes.len()..].copy_from_slice(bytes);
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

/// The `subjectPublicKey` payload of an X.509 `SubjectPublicKeyInfo`.
fn spki_key(data: &[u8]) -> Option<&[u8]> {
    spki_parts(data).map(|(_, key)| key)
}

/// An `N`-byte opaque public key, either bare or wrapped in DER SPKI.
fn raw_or_spki<const N: usize>(data: &[u8]) -> Option<[u8; N]> {
    data.try_into()
        .ok()
        .or_else(|| spki_key(data)?.try_into().ok())
}

pub fn parse_mldsa44_public_key(data: &[u8]) -> Result<[u8; MLDSA44_PUBLIC_KEY_LEN]> {
    raw_or_pem(data, raw_or_spki).context("Expected 1312-byte raw or SPKI PEM ML-DSA-44 public key")
}

/// Parses an SLH-DSA-SHA2-128s public key from raw bytes, `RAW:SPHINCS+` PEM,
/// or DER/PEM SPKI.
pub fn parse_slhdsa128s_public_key(data: &[u8]) -> Result<[u8; SLHDSA128S_PUBLIC_KEY_LEN]> {
    raw_or_pem(data, raw_or_spki)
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
    let seed = ZeroizingBytes::from_slice(seed_slice)?;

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
    if let Some(seed) = ZeroizingBytes::from_slice(data) {
        return Ok(seed);
    }
    if let Some(decoded) = decode_pem_or_hex_secret(data) {
        if let Some(seed) = ZeroizingBytes::from_slice(decoded.as_slice()) {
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

// -----------------------------------------------------------------------------
// NIST P-384 (ECDSA via BoringSSL IEEE P1363 & Curve/Scalar Validation)
// -----------------------------------------------------------------------------

/// Parses a P-384 public key via [`parse_p384_public_key`] and validates via
/// BoringSSL that the decoded point lies on `secp384r1` and is not at infinity.
pub fn parse_validated_p384_public_key(
    data: &[u8],
) -> Result<([u8; P384_SCALAR_BYTES], [u8; P384_SCALAR_BYTES])> {
    let (x, y) = parse_p384_public_key(data)?;
    let mut xy = [0u8; P384_PUBLIC_KEY_LEN];
    xy[..P384_SCALAR_BYTES].copy_from_slice(&x);
    xy[P384_SCALAR_BYTES..].copy_from_slice(&y);
    ensure!(
        crate::bssl::p384_validate_public_key(&xy)
            .context("BoringSSL failed while validating P-384 public key")?,
        "P-384 public key point is not on the secp384r1 curve"
    );
    Ok((x, y))
}

/// Parses a P-384 signature from ASN.1 DER or raw 96-byte big-endian `r || s`,
/// returning big-endian `(r, s)` scalars validated in `[1, n - 1]` via BoringSSL.
pub fn parse_validated_p384_signature(
    data: &[u8],
) -> Result<([u8; P384_SCALAR_BYTES], [u8; P384_SCALAR_BYTES])> {
    if let Ok(rs) = <&[u8; P384_SIGNATURE_LEN]>::try_from(data) {
        // A 96-byte input can be either a raw IEEE P1363 signature (`r || s`)
        // or a 96-byte ASN.1 DER `ECDSA-Sig-Value` (`0x30 0x5e ...`). Try
        // strict DER first when the header matches, and fall back to raw P1363
        // if DER parsing rejects it.
        if rs[0] == DER_SEQUENCE
            && rs[1] == 0x5e
            && let Some(parsed) = crate::bssl::p384_parse_sig_der(data)
                .context("BoringSSL failed while parsing DER P-384 signature")?
        {
            return Ok(parsed);
        }
        ensure!(
            crate::bssl::p384_validate_sig_scalars(rs)
                .context("BoringSSL failed while validating P-384 signature scalars")?,
            "P-384 signature scalars r and s must be in [1, n - 1]"
        );
        return parse_p384_signature(rs);
    }
    if data.first() == Some(&DER_SEQUENCE) {
        return crate::bssl::p384_parse_sig_der(data)
            .context("BoringSSL failed while parsing DER P-384 signature")?
            .context("Invalid DER-encoded P-384 signature");
    }
    Err(anyhow!("Expected 96-byte raw or DER P-384 signature"))
}

fn validate_p384_scalar_be(
    scalar_be: ZeroizingBytes<P384_SCALAR_BYTES>,
) -> Result<ZeroizingBytes<P384_SCALAR_BYTES>> {
    let _ = crate::bssl::p384_public_from_private(&scalar_be)?;
    Ok(scalar_be)
}

/// Parses a P-384 private key from:
/// - 48-byte raw big-endian scalar
/// - SEC1 DER (`ECPrivateKey` with `secp384r1` curve OID)
/// - PKCS#8 DER (`PrivateKeyInfo` with `secp384r1` curve OID)
/// - PEM-armoured SEC1 / PKCS#8 / hex private key
pub fn parse_p384_private_key(data: &[u8]) -> Result<ZeroizingBytes<P384_SCALAR_BYTES>> {
    if let Some(raw) = ZeroizingBytes::from_slice(data) {
        return validate_p384_scalar_be(raw);
    }
    if let Some(scalar) = crate::bssl::p384_parse_private_key_der(data)
        .context("BoringSSL failed while parsing P-384 private key DER")?
    {
        return Ok(scalar);
    }
    if let Some(decoded) = decode_pem_or_hex_secret(data) {
        if let Some(raw) = ZeroizingBytes::from_slice(decoded.as_slice()) {
            return validate_p384_scalar_be(raw);
        }
        if let Some(scalar) = crate::bssl::p384_parse_private_key_der(decoded.as_slice())
            .context("BoringSSL failed while parsing P-384 private key DER")?
        {
            return Ok(scalar);
        }
    }
    Err(anyhow!(
        "Unrecognized P-384 private key encoding (expected 48-byte scalar, SEC1 DER/PEM, or PKCS#8 DER/PEM)"
    ))
}

// -----------------------------------------------------------------------------
// RSA Public Key Parsing
// -----------------------------------------------------------------------------

/// Parses a PKCS#1 `RSAPublicKey ::= SEQUENCE { modulus, publicExponent }`
/// into big-endian `(n, e)` with DER sign padding removed, rejecting trailing
/// outer or inner bytes and invalid INTEGERs.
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
/// wrapping one, returning big-endian `(n, e)`.
fn rsa_der(data: &[u8]) -> Option<(&[u8], &[u8])> {
    rsa_pkcs1(data).or_else(|| rsa_pkcs1(spki_key(data)?))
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
    P384,
    HybridP384Slhdsa,
    HybridP384Mldsa,
}

impl Algorithm {
    /// Whether keys of this algorithm are supplied as an EC part and a PQ part.
    pub fn is_hybrid(self) -> bool {
        matches!(
            self,
            Self::HybridP256Slhdsa
                | Self::HybridP256Mldsa
                | Self::HybridP384Slhdsa
                | Self::HybridP384Mldsa
        )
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
    P384(P384PublicMaterial),
    HybridP384Slhdsa(HybridP384SlhDsaPublicMaterial),
    HybridP384Mldsa(HybridP384MlDsa44PublicMaterial),
}

/// Builds the little-endian P-256 coordinates of `key`.
fn p256_words(key: &[u8]) -> Result<([u32; 8], [u32; 8])> {
    let (x, y) = parse_p256_public_key(key)?;
    Ok((le_words(&x), le_words(&y)))
}

/// Builds the little-endian P-384 coordinates of `key`.
fn p384_words(key: &[u8]) -> Result<([u32; 12], [u32; 12])> {
    let (x, y) = parse_p384_public_key(key)?;
    Ok((le_words(&x), le_words(&y)))
}

fn slhdsa_words(key: &[u8]) -> Result<[u32; 8]> {
    // Opaque hash bytes, not an integer: kept in memory order.
    Ok(words_of(&parse_slhdsa128s_public_key(key)?))
}

impl KeyMaterial {
    /// Parses `bytes` as an `algorithm` public key.
    pub fn parse(algorithm: Algorithm, bytes: KeyBytes<'_>) -> Result<Self> {
        let (key, pq) = match (algorithm.is_hybrid(), bytes) {
            (false, KeyBytes::Single(key)) => (key, None),
            (true, KeyBytes::Hybrid { ec, pq }) => (ec, Some(pq)),
            (true, KeyBytes::Single(_)) => {
                bail!("{algorithm:?} is a hybrid algorithm and needs both an EC and a PQ key")
            }
            (false, KeyBytes::Hybrid { .. }) => {
                bail!("{algorithm:?} takes a single key, not an EC + PQ pair")
            }
        };
        Ok(match algorithm {
            Algorithm::P256 => {
                let (x, y) = p256_words(key)?;
                Self::P256(P256PublicMaterial { x, y })
            }
            Algorithm::Slhdsa => Self::Slhdsa(SlhDsaPublicMaterial {
                slhdsa: slhdsa_words(key)?,
            }),
            Algorithm::Mldsa => Self::Mldsa(MlDsa44PublicMaterial {
                mldsa: parse_mldsa44_public_key(key)?,
            }),
            Algorithm::Rsa2048 => Self::Rsa2048(Rsa2048PublicMaterial {
                modulus: parse_rsa_public_key(key)?,
            }),
            Algorithm::Rsa3072 => Self::Rsa3072(Rsa3072PublicMaterial {
                modulus: parse_rsa_public_key(key)?,
            }),
            Algorithm::Rsa4096 => Self::Rsa4096(Rsa4096PublicMaterial {
                modulus: parse_rsa_public_key(key)?,
            }),
            Algorithm::HybridP256Slhdsa => {
                let (x, y) = p256_words(key)?;
                Self::HybridP256Slhdsa(HybridP256SlhDsaPublicMaterial {
                    x,
                    y,
                    slhdsa: slhdsa_words(pq.unwrap())?,
                })
            }
            Algorithm::HybridP256Mldsa => {
                let (x, y) = p256_words(key)?;
                Self::HybridP256Mldsa(HybridP256MlDsa44PublicMaterial {
                    x,
                    y,
                    mldsa: parse_mldsa44_public_key(pq.unwrap())?,
                })
            }
            Algorithm::P384 => {
                let (x, y) = p384_words(key)?;
                Self::P384(P384PublicMaterial { x, y })
            }
            Algorithm::HybridP384Slhdsa => {
                let (x, y) = p384_words(key)?;
                Self::HybridP384Slhdsa(HybridP384SlhDsaPublicMaterial {
                    x,
                    y,
                    slhdsa: slhdsa_words(pq.unwrap())?,
                })
            }
            Algorithm::HybridP384Mldsa => {
                let (x, y) = p384_words(key)?;
                Self::HybridP384Mldsa(HybridP384MlDsa44PublicMaterial {
                    x,
                    y,
                    mldsa: parse_mldsa44_public_key(pq.unwrap())?,
                })
            }
        })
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
            Self::P384(m) => m.fingerprint_sha256(),
            Self::HybridP384Slhdsa(m) => m.fingerprint_sha256(),
            Self::HybridP384Mldsa(m) => m.fingerprint_sha256(),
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

    /// Generated test public keys, shared with the CLI tests.
    const P256_SPKI_PEM: &str = include_str!("../testdata/keys/p256.pem");
    const P384_SPKI_PEM: &str = include_str!("../testdata/keys/p384.pem");
    const MLDSA44_SPKI_PEM: &str = include_str!("../testdata/keys/mldsa44.pem");

    /// The same SLH-DSA-SHA2-128s public key, as raw PEM and as SPKI PEM.
    const SLHDSA_RAW_PEM: &str = include_str!("../testdata/keys/slhdsa128s.raw.pem");
    const SLHDSA_SPKI_PEM: &str = include_str!("../testdata/keys/slhdsa128s.pem");

    /// Wraps a PKCS#1 key in an SPKI envelope with a dummy AlgorithmIdentifier.
    fn rsa_spki_der(pkcs1: &[u8]) -> Vec<u8> {
        let alg = [DER_SEQUENCE, 0x02, 0x05, 0x00];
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
        let words: [u32; 8] = le_words(&be);
        // The least significant 32 bits of the integer are its last four BE bytes.
        assert_eq!(words[0], 0x1c1d_1e1f);
        assert_eq!(words[7], 0x0001_0203);
        // Round-trips through the byte form used on the SIGC wire.
        assert_eq!(words_of(&le_bytes(&be)), words);

        // 48-byte (P-384) integers pack into twelve words the same way.
        let be: [u8; 48] = core::array::from_fn(|i| i as u8);
        let words: [u32; 12] = le_words(&be);
        assert_eq!(words[0], 0x2c2d_2e2f);
        assert_eq!(words[11], 0x0001_0203);
    }

    #[test]
    fn test_der_signature_left_pads_to_scalar_size() {
        // SEQUENCE { INTEGER 0x01, INTEGER 0x00ff } (the 0x00 is DER sign padding).
        let der = [0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0xff];
        let (r, s) = parse_der_signature::<48>(&der).unwrap();
        assert_eq!(r[..47], [0u8; 47]);
        assert_eq!(r[47], 0x01);
        assert_eq!(s[..47], [0u8; 47]);
        assert_eq!(s[47], 0xff);
        // A 33-byte scalar fits a 48-byte field but not a 32-byte one.
        let mut long = vec![0x30, 0x26, 0x02, 0x21];
        long.extend_from_slice(&[0x7f; 33]);
        long.extend_from_slice(&[0x02, 0x01, 0x01]);
        assert!(parse_der_signature::<32>(&long).is_none());
        assert!(parse_der_signature::<48>(&long).is_some());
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

        // A real SPKI PEM: x starts 0x07f9 fa50 (see the DER dump of the same key).
        let (x, _) = parse_p256_public_key(P256_SPKI_PEM.as_bytes()).unwrap();
        assert_eq!(x[..4], [0x07, 0xf9, 0xfa, 0x50]);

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

        // A P-384 key is rejected, as PEM and as a 96-byte raw key.
        assert!(parse_p256_public_key(P384_SPKI_PEM.as_bytes()).is_err());
        assert!(parse_p256_public_key(&[0x11u8; P384_PUBLIC_KEY_LEN]).is_err());

        assert!(parse_p256_public_key(&[0u8; 8]).is_err());
    }

    #[test]
    fn test_p384_key_parsing() {
        let mut raw_96 = vec![0x11u8; 48];
        raw_96.extend_from_slice(&[0x22u8; 48]);
        let (x, y) = parse_p384_public_key(&raw_96).unwrap();
        assert_eq!(x, [0x11u8; 48]);
        assert_eq!(y, [0x22u8; 48]);

        let mut raw_97 = vec![0x04u8];
        raw_97.extend_from_slice(&raw_96);
        assert_eq!(parse_p384_public_key(&raw_97).unwrap(), (x, y));

        // A real SPKI PEM: x starts 0x31e7 ff3e (see the DER dump of the same key).
        let (x, _) = parse_p384_public_key(P384_SPKI_PEM.as_bytes()).unwrap();
        assert_eq!(x[..4], [0x31, 0xe7, 0xff, 0x3e]);

        // Trailing bytes after an otherwise valid SPKI DER are rejected.
        let mut spki_with_trailer = decode_pem(P384_SPKI_PEM.as_bytes()).unwrap();
        spki_with_trailer.push(0x00);
        assert!(parse_p384_public_key(&spki_with_trailer).is_err());

        // A P-256 key is rejected, as PEM and as a 64-byte raw key.
        assert!(parse_p384_public_key(P256_SPKI_PEM.as_bytes()).is_err());
        assert!(parse_p384_public_key(&raw_96[..P256_PUBLIC_KEY_LEN]).is_err());

        assert!(parse_p384_public_key(&raw_96[..95]).is_err());
        assert!(parse_p384_public_key(&[0u8; 8]).is_err());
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
        assert_eq!(from_raw_pem[..3], [0x5a, 0x7c, 0x1a]);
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
    fn test_p384_signature_parsing() {
        let mut raw_sig = vec![0x33u8; 48];
        raw_sig.extend_from_slice(&[0x44u8; 48]);
        let (r, s) = parse_p384_signature(&raw_sig).unwrap();
        assert_eq!(r, [0x33u8; 48]);
        assert_eq!(s, [0x44u8; 48]);

        // DER INTEGERs are left-padded to 48 bytes, and a sign pad is dropped.
        let mut der = vec![0x30, 0x36, 0x02, 0x31, 0x00];
        der.extend_from_slice(&[0xff; 48]);
        der.extend_from_slice(&[0x02, 0x01, 0x02]);
        let (r, s) = parse_p384_signature(&der).unwrap();
        assert_eq!(r, [0xff; 48]);
        assert_eq!(s[..47], [0u8; 47]);
        assert_eq!(s[47], 0x02);

        // A 49-byte scalar does not fit.
        let mut long = vec![0x30, 0x36, 0x02, 0x31];
        long.extend_from_slice(&[0x7f; 49]);
        long.extend_from_slice(&[0x02, 0x01, 0x01]);
        assert!(parse_p384_signature(&long).is_err());

        assert!(parse_p384_signature(&raw_sig[..P256_SIGNATURE_LEN]).is_err());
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
        // Trailing bytes after outer SEQUENCE.
        assert!(
            parse_p256_signature(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00]).is_err()
        );
        // Extra trailing element inside SEQUENCE.
        assert!(
            parse_p256_signature(&[
                0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03
            ])
            .is_err()
        );
        // Empty INTEGER.
        assert!(parse_p256_signature(&[0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01]).is_err());
        // Negative two's-complement INTEGER (high bit set without leading 0x00).
        assert!(parse_p256_signature(&[0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01]).is_err());
        // Non-minimal leading zero octet in INTEGER.
        assert!(
            parse_p256_signature(&[0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01]).is_err()
        );

        // Same strict DER rejections for PKCS#1 RSA keys.
        let mut pkcs1_trailing = rsa_pkcs1_der::<256>(&RSA_PUBLIC_EXPONENT_F4);
        pkcs1_trailing.push(0x00);
        assert!(parse_rsa_public_key::<256>(&pkcs1_trailing).is_err());
        assert!(rsa_pkcs1(&[0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x03]).is_none());
        assert!(rsa_pkcs1(&[0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x03]).is_none());
        assert!(rsa_pkcs1(&[0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x03]).is_none());
        assert!(
            rsa_pkcs1(&[
                0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x03, 0x02, 0x01, 0x00
            ])
            .is_none()
        );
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

    /// Expected fingerprints are SHA2-256 over the little-endian `x || y`
    /// (then the ML-DSA-44 key bytes for the hybrid), computed independently.
    #[test]
    fn test_p384_fingerprint_goldens() {
        let fingerprint = |algorithm, bytes| {
            to_hex(
                &KeyMaterial::parse(algorithm, bytes)
                    .unwrap()
                    .fingerprint_sha256(),
            )
        };
        let ec = P384_SPKI_PEM.as_bytes();
        assert_eq!(
            fingerprint(Algorithm::P384, KeyBytes::Single(ec)),
            "3edcc20f3fd178a47c33309250a8fb8c6385c2d1da004c521f6b768489860178"
        );
        let pq = MLDSA44_SPKI_PEM.as_bytes();
        assert_eq!(
            fingerprint(Algorithm::HybridP384Mldsa, KeyBytes::Hybrid { ec, pq }),
            "f9d4d9a2e3020b3b7b797a1a31d982702189ee6168868109346a38d90723b68f"
        );

        // A P-256 key is not a P-384 key.
        let p256 = P256_SPKI_PEM.as_bytes();
        assert!(KeyMaterial::parse(Algorithm::P384, KeyBytes::Single(p256)).is_err());
        assert!(
            KeyMaterial::parse(
                Algorithm::HybridP384Mldsa,
                KeyBytes::Hybrid { ec: p256, pq }
            )
            .is_err()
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

        // 7. Trailing bytes and SPKI public keys must be rejected:
        let mut pkcs8_trailing = pkcs8_rfc9881.clone();
        pkcs8_trailing.push(0x00);
        assert!(parse_mldsa44_private_seed(&pkcs8_trailing).is_err());
        assert!(parse_mldsa44_private_seed(MLDSA44_SPKI_PEM.as_bytes()).is_err());

        // 8. Expanded-only ML-DSA-44 PKCS#8 private key must be rejected:
        let mut expanded_payload = vec![0x42u8; MLDSA44_EXPANDED_PRIVATE_KEY_LEN];
        expanded_payload[100] = 0x04;
        expanded_payload[101] = 0x20;
        let mut pki_body = vec![0x02, 0x01, 0x00, 0x30, 0x0b];
        pki_body.extend_from_slice(&MLDSA44_OID_DER);
        pki_body.extend_from_slice(&[
            0x04,
            0x82,
            (expanded_payload.len() >> 8) as u8,
            expanded_payload.len() as u8,
        ]);
        pki_body.extend_from_slice(&expanded_payload);
        let mut pkcs8_exp = vec![
            0x30,
            0x82,
            (pki_body.len() >> 8) as u8,
            pki_body.len() as u8,
        ];
        pkcs8_exp.extend_from_slice(&pki_body);
        assert!(parse_mldsa44_private_seed(&pkcs8_exp).is_err());

        // 9. RFC 5958 v2 PKCS#8 with optional [1] IMPLICIT PublicKey: matching succeeds, mismatch fails.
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

        // 10. Non-minimal DER length encodings must be rejected.
        assert!(der_next(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5], &mut 0).is_none());
        let mut leading_zero = vec![0x04, 0x82, 0x00, 0x80];
        leading_zero.resize(4 + 0x80, 0xaa);
        assert!(der_next(&leading_zero, &mut 0).is_none());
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

        let mut pub_key = [0u8; MLDSA44_PUBLIC_KEY_LEN];
        mldsa44_pub_from_seed(&SEED, &mut pub_key).unwrap();
        assert_eq!(pub_key[..32], EXPECTED_PUB_PREFIX);
        assert_eq!(pub_key[MLDSA44_PUBLIC_KEY_LEN - 32..], EXPECTED_PUB_SUFFIX);

        let mut mu = [0u8; MLDSA44_MU_BYTES];
        compute_mldsa44_mu(&pub_key, MSG, &mut mu).unwrap();
        assert_eq!(mu, EXPECTED_MU);

        let (derived_pk, sig_msg) = mldsa44_sign_imgd(&SEED, MSG).unwrap();
        assert_eq!(derived_pk, pub_key);
        assert_eq!(mldsa44_verify(&pub_key, &sig_msg, MSG), Ok(true));
        assert_eq!(mldsa44_verify_mu(&pub_key, &sig_msg, &mu), Ok(true));

        let mut sig_mu = [0u8; MLDSA44_SIGNATURE_LEN];
        mldsa44_sign_mu(&SEED, &mu, &mut sig_mu).unwrap();
        assert_eq!(mldsa44_verify(&pub_key, &sig_mu, MSG), Ok(true));
        assert_eq!(mldsa44_verify_mu(&pub_key, &sig_mu, &mu), Ok(true));

        let (_, sig_empty) = mldsa44_sign_imgd(&SEED, &[]).unwrap();
        assert_eq!(mldsa44_verify(&pub_key, &sig_empty, &[]), Ok(true));

        let mut bad_sig = sig_msg;
        bad_sig[0] ^= 0x01;
        assert_eq!(mldsa44_verify(&pub_key, &bad_sig, MSG), Ok(false));
        assert_eq!(mldsa44_verify_mu(&pub_key, &bad_sig, &mu), Ok(false));
        assert_eq!(
            mldsa44_verify(&pub_key, &sig_msg, b"Hello worle"),
            Ok(false)
        );
    }

    #[test]
    fn test_wycheproof_mldsa44_kat_signature() {
        // BoringSSL Wycheproof `mldsa_44_verify_test.json` tcId 1 ("baseline"),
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

    #[test]
    fn test_nist_fips_180_4_and_fips_202_hash_vectors() {
        use openprot_imgdesc::HashAlgorithm;

        let msg_56 = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        let msg_112 = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        let msg_200 = [b'a'; 200];

        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha2_256, &[]).unwrap()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha2_256, &[b"", b"abc", b""]).unwrap()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        assert_eq!(
            to_hex(&sha384(b"").unwrap()),
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
        );
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha2_384, &[b"abc"]).unwrap()),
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

        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha2_512, &[b"abc"]).unwrap()),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha3_256, &[b"abc"]).unwrap()),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha3_384, &[b"abc"]).unwrap()),
            "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25"
        );
        assert_eq!(
            to_hex(&hash_slices(HashAlgorithm::Sha3_512, &[b"abc"]).unwrap()),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
    }

    #[test]
    fn test_bssl_p384_vectors_signing_validation_and_private_key_parsing() {
        // NIST P-384 generator G (d = 1) and order n (big-endian):
        let gx_be = from_hex(
            "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
        )
        .unwrap();
        let gy_be = from_hex(
            "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
        )
        .unwrap();
        let order_n = from_hex(
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
        )
        .unwrap();
        let n_minus_1 = from_hex(
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52972",
        )
        .unwrap();

        let mut priv_one = [0u8; 48];
        priv_one[47] = 1;
        let (gx_le, gy_le) = p384_public_from_private(&priv_one).unwrap();
        assert_eq!(le_bytes(&gx_le).as_slice(), gx_be.as_slice());
        assert_eq!(le_bytes(&gy_le).as_slice(), gy_be.as_slice());

        // Validated public key parsing accepts G and real SPKI PEM, rejects off-curve and P-256:
        let mut raw_96 = gx_be.clone();
        raw_96.extend_from_slice(&gy_be);
        assert_eq!(
            parse_validated_p384_public_key(&raw_96).unwrap(),
            (
                gx_be.as_slice().try_into().unwrap(),
                gy_be.as_slice().try_into().unwrap()
            )
        );
        assert!(parse_validated_p384_public_key(P384_SPKI_PEM.as_bytes()).is_ok());
        assert!(parse_validated_p384_public_key(P256_SPKI_PEM.as_bytes()).is_err());
        let mut off_curve = raw_96.clone();
        off_curve[95] ^= 0x01;
        assert!(parse_validated_p384_public_key(&off_curve).is_err());

        // Validated signature parsing (raw 96B, 96B 0x30 0x5e DER vs raw, DER with sign pad, range):
        let mut raw_sig = vec![0x33u8; 48];
        raw_sig.extend_from_slice(&[0x44u8; 48]);
        assert_eq!(
            parse_validated_p384_signature(&raw_sig).unwrap(),
            ([0x33u8; 48], [0x44u8; 48])
        );
        let mut raw_305e = vec![0x30u8; 96];
        raw_305e[1] = 0x5e;
        let (r_305e, s_305e) = parse_validated_p384_signature(&raw_305e).unwrap();
        assert_eq!(r_305e[0], 0x30);
        assert_eq!(r_305e[1], 0x5e);
        assert_eq!(s_305e, [0x30u8; 48]);

        let mut real_der_96 = vec![0x30, 0x5e, 0x02, 0x2d];
        real_der_96.extend_from_slice(&[0x11u8; 45]);
        real_der_96.extend_from_slice(&[0x02, 0x2d]);
        real_der_96.extend_from_slice(&[0x22u8; 45]);
        assert_eq!(real_der_96.len(), 96);
        let (der_r, der_s) = parse_validated_p384_signature(&real_der_96).unwrap();
        assert_eq!(&der_r[..3], &[0, 0, 0]);
        assert_eq!(&der_r[3..], &[0x11u8; 45]);
        assert_eq!(&der_s[..3], &[0, 0, 0]);
        assert_eq!(&der_s[3..], &[0x22u8; 45]);

        let mut der_n_minus_1 = vec![0x30, 0x36, 0x02, 0x31, 0x00];
        der_n_minus_1.extend_from_slice(&n_minus_1);
        der_n_minus_1.extend_from_slice(&[0x02, 0x01, 0x02]);
        assert_eq!(
            parse_validated_p384_signature(&der_n_minus_1)
                .unwrap()
                .0
                .as_slice(),
            n_minus_1.as_slice()
        );
        let mut der_r_eq_n = vec![0x30, 0x36, 0x02, 0x31, 0x00];
        der_r_eq_n.extend_from_slice(&order_n);
        der_r_eq_n.extend_from_slice(&[0x02, 0x01, 0x02]);
        assert!(parse_validated_p384_signature(&der_r_eq_n).is_err());
        let mut raw_r_eq_n = order_n.clone();
        raw_r_eq_n.extend_from_slice(&[0x01u8; 48]);
        assert!(parse_validated_p384_signature(&raw_r_eq_n).is_err());
        assert!(parse_validated_p384_signature(&[0u8; 96]).is_err());
        assert!(
            parse_validated_p384_signature(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00])
                .is_err()
        );

        // Sign & verify roundtrip:
        let mut priv_be = [0u8; 48];
        priv_be[0] = 0x12;
        priv_be[47] = 0x34;
        let digest = sha384(b"OpenPRoT P-384 test message").unwrap();
        let ((r1, s1), (x1, y1)) = p384_sign(&priv_be, &digest).unwrap();
        let ((r2, s2), (x2, y2)) = p384_sign(&priv_be, &digest).unwrap();
        assert_eq!((x1, y1), (x2, y2));
        assert_eq!(p384_verify_le(&x1, &y1, &digest, &r1, &s1), Ok(true));
        assert_eq!(p384_verify_le(&x2, &y2, &digest, &r2, &s2), Ok(true));

        let mut bad_digest = digest;
        bad_digest[0] ^= 0x01;
        assert_eq!(p384_verify_le(&x1, &y1, &bad_digest, &r1, &s1), Ok(false));
        let mut bad_r = r1;
        bad_r[0] ^= 0x01;
        assert_eq!(p384_verify_le(&x1, &y1, &digest, &bad_r, &s1), Ok(false));
        assert_eq!(
            p384_verify_le(&x1, &y1, &digest, &[0u8; 48], &s1),
            Ok(false)
        );
        let mut off_y = y1;
        off_y[0] ^= 0x01;
        assert_eq!(p384_verify_le(&x1, &off_y, &digest, &r1, &s1), Ok(false));

        // Private key parsing: raw 48B, SEC1 DER/PEM, SEC1 with embedded pubkey, PKCS#8 DER/PEM:
        assert_eq!(&*parse_p384_private_key(&priv_be).unwrap(), &priv_be);

        let mut sec1_der = vec![0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
        sec1_der.extend_from_slice(&priv_be);
        sec1_der.extend_from_slice(&[0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]);
        assert_eq!(&*parse_p384_private_key(&sec1_der).unwrap(), &priv_be);
        let sec1_pem = format!(
            "-----BEGIN EC PRIVATE KEY-----\n{}\n-----END EC PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(&sec1_der)
        );
        assert_eq!(
            &*parse_p384_private_key(sec1_pem.as_bytes()).unwrap(),
            &priv_be
        );

        let mut sec1_with_g = vec![0x30, 0x81, 0xa4, 0x02, 0x01, 0x01, 0x04, 0x30];
        sec1_with_g.extend_from_slice(&priv_one);
        sec1_with_g.extend_from_slice(&[
            0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0xa1, 0x64, 0x03, 0x62, 0x00,
            0x04,
        ]);
        sec1_with_g.extend_from_slice(&gx_be);
        sec1_with_g.extend_from_slice(&gy_be);
        assert_eq!(&*parse_p384_private_key(&sec1_with_g).unwrap(), &priv_one);
        let mut sec1_bad_pub = sec1_with_g.clone();
        sec1_bad_pub[8..56].copy_from_slice(&priv_be);
        assert!(parse_p384_private_key(&sec1_bad_pub).is_err());

        let mut pkcs8_der = vec![
            0x30, 0x57, 0x02, 0x01, 0x00, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
            0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x04, 0x40,
        ];
        pkcs8_der.extend_from_slice(&sec1_der);
        assert_eq!(&*parse_p384_private_key(&pkcs8_der).unwrap(), &priv_be);
        let pkcs8_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(&pkcs8_der)
        );
        assert_eq!(
            &*parse_p384_private_key(pkcs8_pem.as_bytes()).unwrap(),
            &priv_be
        );
        let mut pkcs8_trailing = pkcs8_der.clone();
        pkcs8_trailing.push(0x00);
        assert!(parse_p384_private_key(&pkcs8_trailing).is_err());

        // Reject P-256 SEC1, ML-DSA-44 PKCS#8, out-of-range scalars:
        let mut p256_sec1 = vec![0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];
        p256_sec1.extend_from_slice(&[0x11u8; 32]);
        p256_sec1.extend_from_slice(&[
            0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        ]);
        assert!(parse_p384_private_key(&p256_sec1).is_err());
        assert!(parse_mldsa44_private_seed(&sec1_der).is_err());
        assert!(parse_mldsa44_private_seed(&pkcs8_der).is_err());
        assert!(parse_p384_private_key(&[0u8; 48]).is_err());
        assert!(parse_p384_private_key(&[0xFFu8; 48]).is_err());
        assert!(parse_p384_private_key(&order_n).is_err());
    }

    #[test]
    fn test_wycheproof_p384_kat_signature() {
        // BoringSSL Wycheproof `ecdsa_secp384r1_sha384_p1363_test.json` tcId 1,
        // message = b"123400".
        let wx_be: [u8; 48] = from_hex(
            "2da57dda1089276a543f9ffdac0bff0d976cad71eb7280e7d9bfd9fee4bdb2f20f47ff888274389772d98cc5752138aa",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let wy_be: [u8; 48] = from_hex(
            "4b6d054d69dcf3e25ec49df870715e34883b1836197d76f8ad962e78f6571bbc7407b0d6091f9e4d88f014274406174f",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let r_be: [u8; 48] = from_hex(
            "12b30abef6b5476fe6b612ae557c0425661e26b44b1bfe19daf2ca28e3113083ba8e4ae4cc45a0320abd3394f1c548d7",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let s_be: [u8; 48] = from_hex(
            "1840da9fc1d2f8f8900cf485d5413b8c2574ee3a8d4ca03995ca30240e09513805bf6209b58ac7aa9cff54eecd82b9f1",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let ec_digest = sha384(b"123400").unwrap();
        let (x_le, y_le, r_le, s_le) = (
            le_bytes(&wx_be),
            le_bytes(&wy_be),
            le_bytes(&r_be),
            le_bytes(&s_be),
        );
        assert_eq!(
            p384_verify_le(&x_le, &y_le, &ec_digest, &r_le, &s_le),
            Ok(true)
        );
        let mut bad_s_le = s_le;
        bad_s_le[0] ^= 0x01;
        assert_eq!(
            p384_verify_le(&x_le, &y_le, &ec_digest, &r_le, &bad_s_le),
            Ok(false)
        );
    }

    #[test]
    fn test_rfc6979_p256_kat_signature() {
        // RFC 6979 Section A.2.5 (ECDSA P-256, SHA-256, message = b"sample").
        let x_be: [u8; 32] =
            from_hex("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6")
                .unwrap()
                .try_into()
                .unwrap();
        let y_be: [u8; 32] =
            from_hex("7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299")
                .unwrap()
                .try_into()
                .unwrap();
        let r_be: [u8; 32] =
            from_hex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716")
                .unwrap()
                .try_into()
                .unwrap();
        let s_be: [u8; 32] =
            from_hex("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8")
                .unwrap()
                .try_into()
                .unwrap();
        let digest = sha256(b"sample");
        let (x_le, y_le, r_le, s_le) = (
            le_bytes(&x_be),
            le_bytes(&y_be),
            le_bytes(&r_be),
            le_bytes(&s_be),
        );

        assert_eq!(
            p256_verify_p1363(&x_le, &y_le, &digest, &r_le, &s_le),
            Ok(true)
        );

        let mut bad_digest = digest;
        bad_digest[0] ^= 0x01;
        assert_eq!(
            p256_verify_p1363(&x_le, &y_le, &bad_digest, &r_le, &s_le),
            Ok(false)
        );
        let mut bad_r = r_le;
        bad_r[0] ^= 0x01;
        assert_eq!(
            p256_verify_p1363(&x_le, &y_le, &digest, &bad_r, &s_le),
            Ok(false)
        );
        let mut bad_s = s_le;
        bad_s[0] ^= 0x01;
        assert_eq!(
            p256_verify_p1363(&x_le, &y_le, &digest, &r_le, &bad_s),
            Ok(false)
        );
        // Out-of-range scalars (0 and group order n) and off-curve points must fail cleanly.
        let p256_order_be: [u8; 32] =
            from_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")
                .unwrap()
                .try_into()
                .unwrap();
        let order_le = le_bytes(&p256_order_be);
        assert_eq!(
            p256_verify_p1363(&x_le, &y_le, &digest, &[0u8; 32], &s_le),
            Ok(false)
        );
        assert_eq!(
            p256_verify_p1363(&x_le, &y_le, &digest, &r_le, &[0u8; 32]),
            Ok(false)
        );
        assert_eq!(
            p256_verify_p1363(&x_le, &y_le, &digest, &order_le, &s_le),
            Ok(false)
        );
        assert_eq!(
            p256_verify_p1363(&x_le, &y_le, &digest, &r_le, &order_le),
            Ok(false)
        );
        let mut off_y = y_le;
        off_y[0] ^= 0x01;
        assert_eq!(
            p256_verify_p1363(&x_le, &off_y, &digest, &r_le, &s_le),
            Ok(false)
        );
    }
}
