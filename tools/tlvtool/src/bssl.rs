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

//! Safe Rust FFI bindings over the lightweight BoringSSL C wrapper
//! (`tools/tlvtool/src/bssl_wrapper.c`).
//!
//! All FFI functions exchange flat byte buffers and fixed-width `i32` status/alg
//! values only (no C enum or BoringSSL struct ABI coupling). At the ECDSA P-384
//! boundary, this module converts between OpenPRoT little-endian wire order and
//! BoringSSL standard big-endian order.

use crate::crypto::MLDSA44_MU_BYTES;
use crate::crypto::MLDSA44_PRIVATE_SEED_BYTES;
use crate::crypto::MLDSA44_PUBLIC_KEY_LEN;
use crate::crypto::MLDSA44_SIGNATURE_LEN;
use crate::crypto::P256_PUBLIC_KEY_LEN;
use crate::crypto::P256_SCALAR_BYTES;
use crate::crypto::P256_SIGNATURE_LEN;
use crate::crypto::P384_PUBLIC_KEY_LEN;
use crate::crypto::P384_SCALAR_BYTES;
use crate::crypto::P384_SIGNATURE_LEN;
use crate::crypto::P384PairLe;
use crate::crypto::le_bytes;
use crate::crypto::split_halves;
use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use anyhow::Result;
use anyhow::anyhow;
use core::ops::Deref;
use core::ops::DerefMut;
use core::sync::atomic::Ordering;
use core::sync::atomic::compiler_fence;
use openprot_imgdesc::HashAlgorithm;

// LINT.IfChange(bssl_hash_algs)
const HASH_ALG_SHA2_256: i32 = 1;
const HASH_ALG_SHA2_384: i32 = 2;
const HASH_ALG_SHA2_512: i32 = 3;
const HASH_ALG_SHA3_256: i32 = 4;
const HASH_ALG_SHA3_384: i32 = 5;
const HASH_ALG_SHA3_512: i32 = 6;
// LINT.ThenChange(//tools/tlvtool/src/bssl_wrapper.h)

// LINT.IfChange(bssl_status)
const BSSL_STATUS_ERR: i32 = -1;
const BSSL_STATUS_INVALID: i32 = 0;
const BSSL_STATUS_OK: i32 = 1;
// LINT.ThenChange(//tools/tlvtool/src/bssl_wrapper.h)

const _: () = {
    assert!(MLDSA44_PRIVATE_SEED_BYTES == 32);
    assert!(MLDSA44_PUBLIC_KEY_LEN == 1312);
    assert!(MLDSA44_SIGNATURE_LEN == 2420);
    assert!(MLDSA44_MU_BYTES == 64);
    assert!(P256_SCALAR_BYTES == 32);
    assert!(P256_PUBLIC_KEY_LEN == 2 * P256_SCALAR_BYTES);
    assert!(P256_SIGNATURE_LEN == 2 * P256_SCALAR_BYTES);
    assert!(P384_SCALAR_BYTES == 48);
    assert!(P384_PUBLIC_KEY_LEN == 2 * P384_SCALAR_BYTES);
    assert!(P384_SIGNATURE_LEN == 2 * P384_SCALAR_BYTES);
    assert!(BSSL_STATUS_ERR != BSSL_STATUS_INVALID);
    assert!(BSSL_STATUS_INVALID != BSSL_STATUS_OK);
    assert!(BSSL_STATUS_ERR != BSSL_STATUS_OK);
};

/// Error returned when the BoringSSL C wrapper reports an internal backend
/// failure (`TLVTOOL_BSSL_ERR = -1`) rather than an invalid signature or input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BsslBackendError;

impl core::fmt::Display for BsslBackendError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("BoringSSL backend internal error")
    }
}

impl core::error::Error for BsslBackendError {}

fn zeroize_slice(buf: &mut [u8]) {
    for byte in buf {
        // SAFETY: `byte` is a valid, uniquely borrowed mutable reference to a `u8`.
        unsafe {
            core::ptr::write_volatile(byte, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Heap-boxed fixed-size secret byte buffer that zeroes its contents on drop
/// using volatile writes and a compiler fence.
///
/// Storing the secret inside `Box<[u8; N]>` ensures moving `ZeroizingBytes`
/// across stack frames transfers only a pointer rather than leaving unzeroed
/// secret copies on abandoned stack slots.
pub struct ZeroizingBytes<const N: usize>(Box<[u8; N]>);

impl<const N: usize> ZeroizingBytes<N> {
    /// Allocates a zero-initialized heap-boxed secret buffer.
    pub fn zeroed() -> Self {
        Self(Box::new([0u8; N]))
    }

    /// Copies `src` directly into a heap-boxed secret buffer if `src.len() == N`.
    pub fn from_slice(src: &[u8]) -> Option<Self> {
        if src.len() != N {
            return None;
        }
        let mut buf = Self::zeroed();
        buf.copy_from_slice(src);
        Some(buf)
    }
}

impl<const N: usize> core::fmt::Debug for ZeroizingBytes<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ZeroizingBytes([REDACTED])")
    }
}

impl<const N: usize> Deref for ZeroizingBytes<N> {
    type Target = [u8; N];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<const N: usize> DerefMut for ZeroizingBytes<N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<const N: usize> Drop for ZeroizingBytes<N> {
    fn drop(&mut self) {
        zeroize_slice(self.0.as_mut_slice());
    }
}

/// Heap-allocated secret byte buffer that zeroes its full allocated capacity
/// (`0..capacity`) on drop using volatile writes and a compiler fence.
pub struct ZeroizingVec(Vec<u8>);

impl ZeroizingVec {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl core::fmt::Debug for ZeroizingVec {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ZeroizingVec([REDACTED; {}])", self.0.len())
    }
}

impl Deref for ZeroizingVec {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for ZeroizingVec {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl AsRef<[u8]> for ZeroizingVec {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for ZeroizingVec {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
        for slot in self.0.spare_capacity_mut() {
            // SAFETY: `self.0` exclusively owns all `len..capacity` bytes before deallocation.
            unsafe {
                core::ptr::write_volatile(slot.as_mut_ptr(), 0);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

unsafe extern "C" {
    fn tlvtool_bssl_mldsa44_pub_from_seed(seed: *const u8, out_pk: *mut u8) -> i32;
    fn tlvtool_bssl_mldsa44_compute_mu(
        pk: *const u8,
        msg: *const u8,
        msg_len: usize,
        out_mu: *mut u8,
    ) -> i32;
    fn tlvtool_bssl_mldsa44_sign_mu(seed: *const u8, mu: *const u8, out_sig: *mut u8) -> i32;
    fn tlvtool_bssl_mldsa44_sign(
        seed: *const u8,
        msg: *const u8,
        msg_len: usize,
        out_pk: *mut u8,
        out_sig: *mut u8,
    ) -> i32;
    fn tlvtool_bssl_mldsa44_verify_mu(pk: *const u8, sig: *const u8, mu: *const u8) -> i32;
    fn tlvtool_bssl_mldsa44_verify(
        pk: *const u8,
        sig: *const u8,
        msg: *const u8,
        msg_len: usize,
    ) -> i32;

    fn tlvtool_bssl_p256_verify_p1363(
        pub_xy_be: *const u8,
        digest: *const u8,
        sig_rs_be: *const u8,
    ) -> i32;
    fn tlvtool_bssl_p384_public_from_private(priv_be: *const u8, out_pub_xy_be: *mut u8) -> i32;
    fn tlvtool_bssl_p384_sign_p1363(
        priv_be: *const u8,
        digest: *const u8,
        out_sig_rs_be: *mut u8,
        out_pub_xy_be: *mut u8,
    ) -> i32;
    fn tlvtool_bssl_p384_verify_p1363(
        pub_xy_be: *const u8,
        digest: *const u8,
        sig_rs_be: *const u8,
    ) -> i32;
    fn tlvtool_bssl_p384_validate_public_key(pub_xy_be: *const u8) -> i32;
    fn tlvtool_bssl_p384_validate_sig_scalars(sig_rs_be: *const u8) -> i32;
    fn tlvtool_bssl_p384_parse_private_key_der(
        der: *const u8,
        der_len: usize,
        out_priv_be: *mut u8,
    ) -> i32;
    fn tlvtool_bssl_p384_parse_sig_der(
        der: *const u8,
        der_len: usize,
        out_sig_rs_be: *mut u8,
    ) -> i32;

    fn tlvtool_bssl_hash_slices(
        alg: i32,
        slices: *const *const u8,
        lens: *const usize,
        num_slices: usize,
        out_digest: *mut u8,
        out_len: usize,
    ) -> i32;
}

/// Returns a C-safe `(ptr, len)` pair where empty slices map to `(NULL, 0)` so
/// Rust's non-null dangling slice pointer is never passed across FFI.
fn slice_ptr_len(slice: &[u8]) -> (*const u8, usize) {
    if slice.is_empty() {
        (core::ptr::null(), 0)
    } else {
        (slice.as_ptr(), slice.len())
    }
}

/// Splits a 96-byte big-endian `A || B` buffer into OpenPRoT little-endian `(a_le, b_le)`.
fn pair_be_to_le(buf: &[u8; P384_PUBLIC_KEY_LEN]) -> P384PairLe {
    let (a_be, b_be) = split_halves::<P384_SCALAR_BYTES, P384_PUBLIC_KEY_LEN>(buf);
    (le_bytes(&a_be), le_bytes(&b_be))
}

/// Concatenates OpenPRoT little-endian `(a_le, b_le)` into `TWO_N`-byte big-endian `A || B`.
fn pair_le_to_be<const N: usize, const TWO_N: usize>(
    a_le: &[u8; N],
    b_le: &[u8; N],
) -> [u8; TWO_N] {
    const { assert!(TWO_N == 2 * N) };
    let mut out = [0u8; TWO_N];
    out[..N].copy_from_slice(&le_bytes(a_le));
    out[N..].copy_from_slice(&le_bytes(b_le));
    out
}

/// Derives an encoded 1312-byte ML-DSA-44 public key from a 32-byte private `seed`.
pub fn mldsa44_pub_from_seed(
    seed: &[u8; MLDSA44_PRIVATE_SEED_BYTES],
    out_pk: &mut [u8; MLDSA44_PUBLIC_KEY_LEN],
) -> Result<()> {
    // SAFETY: `seed` (32 bytes) and `out_pk` (1312 bytes) are valid, non-aliasing buffers
    // matching the C wrapper contract.
    let rc = unsafe { tlvtool_bssl_mldsa44_pub_from_seed(seed.as_ptr(), out_pk.as_mut_ptr()) };
    if rc == BSSL_STATUS_OK {
        Ok(())
    } else {
        Err(anyhow!("BoringSSL ML-DSA-44 public key derivation failed"))
    }
}

/// Computes the 64-byte FIPS 204 Pure ML-DSA-44 message representative `mu`
/// (empty context) over `msg` under `pk`.
pub fn compute_mldsa44_mu(
    pk: &[u8; MLDSA44_PUBLIC_KEY_LEN],
    msg: &[u8],
    out_mu: &mut [u8; MLDSA44_MU_BYTES],
) -> Result<()> {
    let (msg_ptr, msg_len) = slice_ptr_len(msg);
    // SAFETY: `pk` (1312 bytes) and `out_mu` (64 bytes) are valid buffers; `msg_ptr` is
    // valid for `msg_len` bytes (or null when `msg_len == 0`).
    let rc = unsafe {
        tlvtool_bssl_mldsa44_compute_mu(pk.as_ptr(), msg_ptr, msg_len, out_mu.as_mut_ptr())
    };
    if rc == BSSL_STATUS_OK {
        Ok(())
    } else {
        Err(anyhow!("BoringSSL ML-DSA-44 prehash mu computation failed"))
    }
}

/// Signs a pre-computed 64-byte ML-DSA-44 message representative `mu` with a
/// 32-byte private `seed` using BoringSSL's randomized ML-DSA-44 signer.
pub fn mldsa44_sign_mu(
    seed: &[u8; MLDSA44_PRIVATE_SEED_BYTES],
    mu: &[u8; MLDSA44_MU_BYTES],
    out_sig: &mut [u8; MLDSA44_SIGNATURE_LEN],
) -> Result<()> {
    // SAFETY: `seed` (32 bytes), `mu` (64 bytes), and `out_sig` (2420 bytes) are valid,
    // non-aliasing buffers matching the C wrapper contract.
    let rc =
        unsafe { tlvtool_bssl_mldsa44_sign_mu(seed.as_ptr(), mu.as_ptr(), out_sig.as_mut_ptr()) };
    if rc == BSSL_STATUS_OK {
        Ok(())
    } else {
        Err(anyhow!("BoringSSL ML-DSA-44 mu signing failed"))
    }
}

/// Signs raw message bytes with a 32-byte ML-DSA-44 private `seed` using
/// BoringSSL's randomized FIPS 204 Pure ML-DSA-44 signer (empty context),
/// returning `(public_key, signature)`.
pub fn mldsa44_sign(
    seed: &[u8; MLDSA44_PRIVATE_SEED_BYTES],
    msg: &[u8],
) -> Result<([u8; MLDSA44_PUBLIC_KEY_LEN], [u8; MLDSA44_SIGNATURE_LEN])> {
    let mut pk = [0u8; MLDSA44_PUBLIC_KEY_LEN];
    let mut sig = [0u8; MLDSA44_SIGNATURE_LEN];
    let (msg_ptr, msg_len) = slice_ptr_len(msg);
    // SAFETY: `seed` (32B), `pk` (1312B), and `sig` (2420B) are valid, non-aliasing buffers;
    // `msg_ptr` is valid for `msg_len` bytes (or null when `msg_len == 0`).
    let rc = unsafe {
        tlvtool_bssl_mldsa44_sign(
            seed.as_ptr(),
            msg_ptr,
            msg_len,
            pk.as_mut_ptr(),
            sig.as_mut_ptr(),
        )
    };
    if rc == BSSL_STATUS_OK {
        Ok((pk, sig))
    } else {
        Err(anyhow!("BoringSSL ML-DSA-44 signing failed"))
    }
}

fn map_verify_status(rc: i32) -> core::result::Result<bool, BsslBackendError> {
    match rc {
        BSSL_STATUS_OK => Ok(true),
        BSSL_STATUS_INVALID => Ok(false),
        _ => Err(BsslBackendError),
    }
}

/// Verifies an encoded 2420-byte ML-DSA-44 `sig` over a pre-computed 64-byte
/// `mu` against an encoded 1312-byte `pk`.
pub fn mldsa44_verify_mu(
    pk: &[u8; MLDSA44_PUBLIC_KEY_LEN],
    sig: &[u8; MLDSA44_SIGNATURE_LEN],
    mu: &[u8; MLDSA44_MU_BYTES],
) -> core::result::Result<bool, BsslBackendError> {
    // SAFETY: `pk` (1312B), `sig` (2420B), and `mu` (64B) are valid buffers matching the
    // C wrapper contract.
    let rc = unsafe { tlvtool_bssl_mldsa44_verify_mu(pk.as_ptr(), sig.as_ptr(), mu.as_ptr()) };
    map_verify_status(rc)
}

/// Verifies an encoded 2420-byte ML-DSA-44 `sig` over raw `msg` bytes
/// (empty context) against an encoded 1312-byte `pk`.
pub fn mldsa44_verify(
    pk: &[u8; MLDSA44_PUBLIC_KEY_LEN],
    sig: &[u8; MLDSA44_SIGNATURE_LEN],
    msg: &[u8],
) -> core::result::Result<bool, BsslBackendError> {
    let (msg_ptr, msg_len) = slice_ptr_len(msg);
    // SAFETY: `pk` (1312B) and `sig` (2420B) are valid buffers; `msg_ptr` is valid for
    // `msg_len` bytes (or null when `msg_len == 0`).
    let rc = unsafe { tlvtool_bssl_mldsa44_verify(pk.as_ptr(), sig.as_ptr(), msg_ptr, msg_len) };
    map_verify_status(rc)
}

/// Derives the OpenPRoT little-endian P-384 public key coordinates `(x_le, y_le)`
/// from a 48-byte big-endian private scalar `private_scalar_be`.
pub fn p384_public_from_private(private_scalar_be: &[u8; P384_SCALAR_BYTES]) -> Result<P384PairLe> {
    let mut pub_xy_be = [0u8; P384_PUBLIC_KEY_LEN];
    // SAFETY: `private_scalar_be` (48B) and `pub_xy_be` (96B) are valid, non-aliasing buffers.
    let rc = unsafe {
        tlvtool_bssl_p384_public_from_private(private_scalar_be.as_ptr(), pub_xy_be.as_mut_ptr())
    };
    if rc == BSSL_STATUS_OK {
        Ok(pair_be_to_le(&pub_xy_be))
    } else if rc == BSSL_STATUS_INVALID {
        Err(anyhow!("P-384 private key scalar out of range [1, n-1]"))
    } else {
        Err(anyhow!(BsslBackendError))
    }
}

/// Signs a 48-byte SHA-384 `digest` using `private_scalar_be` via BoringSSL
/// randomized `ECDSA_sign_p1363`, returning OpenPRoT little-endian signature
/// components `(r_le, s_le)` and public key `(x_le, y_le)`.
pub fn p384_sign(
    private_scalar_be: &[u8; P384_SCALAR_BYTES],
    digest: &[u8; 48],
) -> Result<(P384PairLe, P384PairLe)> {
    let mut sig_rs_be = [0u8; P384_SIGNATURE_LEN];
    let mut pub_xy_be = [0u8; P384_PUBLIC_KEY_LEN];
    // SAFETY: `private_scalar_be` (48B), `digest` (48B), `sig_rs_be` (96B), and `pub_xy_be`
    // (96B) are valid, non-aliasing buffers.
    let rc = unsafe {
        tlvtool_bssl_p384_sign_p1363(
            private_scalar_be.as_ptr(),
            digest.as_ptr(),
            sig_rs_be.as_mut_ptr(),
            pub_xy_be.as_mut_ptr(),
        )
    };
    if rc == BSSL_STATUS_OK {
        Ok((pair_be_to_le(&sig_rs_be), pair_be_to_le(&pub_xy_be)))
    } else {
        Err(anyhow!("BoringSSL ECDSA P-384 signing failed"))
    }
}

/// Verifies an OpenPRoT little-endian ECDSA P-256 signature `(sig_r_le, sig_s_le)`
/// over a 32-byte SHA-256 `digest_sha256` using little-endian public key coordinates
/// `(pub_x_le, pub_y_le)`.
pub fn p256_verify_p1363(
    pub_x_le: &[u8; P256_SCALAR_BYTES],
    pub_y_le: &[u8; P256_SCALAR_BYTES],
    digest_sha256: &[u8; 32],
    sig_r_le: &[u8; P256_SCALAR_BYTES],
    sig_s_le: &[u8; P256_SCALAR_BYTES],
) -> core::result::Result<bool, BsslBackendError> {
    let pub_xy_be = pair_le_to_be::<P256_SCALAR_BYTES, P256_PUBLIC_KEY_LEN>(pub_x_le, pub_y_le);
    let sig_rs_be = pair_le_to_be::<P256_SCALAR_BYTES, P256_SIGNATURE_LEN>(sig_r_le, sig_s_le);
    // SAFETY: `pub_xy_be` (64B), `digest_sha256` (32B), and `sig_rs_be` (64B) are valid buffers.
    let rc = unsafe {
        tlvtool_bssl_p256_verify_p1363(
            pub_xy_be.as_ptr(),
            digest_sha256.as_ptr(),
            sig_rs_be.as_ptr(),
        )
    };
    map_verify_status(rc)
}

/// Verifies an OpenPRoT little-endian ECDSA P-384 signature `(sig_r_le, sig_s_le)`
/// over a 48-byte SHA-384 `digest` using little-endian public key coordinates
/// `(pub_x_le, pub_y_le)`.
pub fn p384_verify_le(
    pub_x_le: &[u8; P384_SCALAR_BYTES],
    pub_y_le: &[u8; P384_SCALAR_BYTES],
    digest: &[u8; 48],
    sig_r_le: &[u8; P384_SCALAR_BYTES],
    sig_s_le: &[u8; P384_SCALAR_BYTES],
) -> core::result::Result<bool, BsslBackendError> {
    let pub_xy_be = pair_le_to_be::<P384_SCALAR_BYTES, P384_PUBLIC_KEY_LEN>(pub_x_le, pub_y_le);
    let sig_rs_be = pair_le_to_be::<P384_SCALAR_BYTES, P384_SIGNATURE_LEN>(sig_r_le, sig_s_le);
    // SAFETY: `pub_xy_be` (96B), `digest` (48B), and `sig_rs_be` (96B) are valid buffers.
    let rc = unsafe {
        tlvtool_bssl_p384_verify_p1363(pub_xy_be.as_ptr(), digest.as_ptr(), sig_rs_be.as_ptr())
    };
    map_verify_status(rc)
}

pub(crate) fn p384_validate_public_key(
    pub_xy_be: &[u8; P384_PUBLIC_KEY_LEN],
) -> core::result::Result<bool, BsslBackendError> {
    // SAFETY: `pub_xy_be` is a valid 96-byte buffer.
    let rc = unsafe { tlvtool_bssl_p384_validate_public_key(pub_xy_be.as_ptr()) };
    map_verify_status(rc)
}

pub(crate) fn p384_validate_sig_scalars(
    sig_rs_be: &[u8; P384_SIGNATURE_LEN],
) -> core::result::Result<bool, BsslBackendError> {
    // SAFETY: `sig_rs_be` is a valid 96-byte buffer.
    let rc = unsafe { tlvtool_bssl_p384_validate_sig_scalars(sig_rs_be.as_ptr()) };
    map_verify_status(rc)
}

pub(crate) fn p384_parse_private_key_der(
    der: &[u8],
) -> core::result::Result<Option<ZeroizingBytes<P384_SCALAR_BYTES>>, BsslBackendError> {
    if der.is_empty() {
        return Ok(None);
    }
    let mut out = ZeroizingBytes::zeroed();
    // SAFETY: `der` is non-empty and valid for `der.len()` bytes; `out` is 48 valid bytes.
    let rc = unsafe {
        tlvtool_bssl_p384_parse_private_key_der(der.as_ptr(), der.len(), out.as_mut_ptr())
    };
    match rc {
        BSSL_STATUS_OK => Ok(Some(out)),
        BSSL_STATUS_INVALID => Ok(None),
        _ => Err(BsslBackendError),
    }
}

type P384PairBe = ([u8; P384_SCALAR_BYTES], [u8; P384_SCALAR_BYTES]);

pub(crate) fn p384_parse_sig_der(
    der: &[u8],
) -> core::result::Result<Option<P384PairBe>, BsslBackendError> {
    if der.is_empty() {
        return Ok(None);
    }
    let mut rs_be = [0u8; P384_SIGNATURE_LEN];
    // SAFETY: `der` is non-empty and valid for `der.len()` bytes; `rs_be` is 96 valid bytes.
    let rc =
        unsafe { tlvtool_bssl_p384_parse_sig_der(der.as_ptr(), der.len(), rs_be.as_mut_ptr()) };
    match rc {
        BSSL_STATUS_OK => Ok(Some(split_halves::<P384_SCALAR_BYTES, P384_SIGNATURE_LEN>(
            &rs_be,
        ))),
        BSSL_STATUS_INVALID => Ok(None),
        _ => Err(BsslBackendError),
    }
}

/// Computes a multi-slice digest using any supported `HashAlgorithm`.
pub fn hash_slices(alg: HashAlgorithm, slices: &[&[u8]]) -> Result<Vec<u8>> {
    let (alg_id, out_len) = match alg {
        HashAlgorithm::Sha2_256 => (HASH_ALG_SHA2_256, 32usize),
        HashAlgorithm::Sha2_384 => (HASH_ALG_SHA2_384, 48usize),
        HashAlgorithm::Sha2_512 => (HASH_ALG_SHA2_512, 64usize),
        HashAlgorithm::Sha3_256 => (HASH_ALG_SHA3_256, 32usize),
        HashAlgorithm::Sha3_384 => (HASH_ALG_SHA3_384, 48usize),
        HashAlgorithm::Sha3_512 => (HASH_ALG_SHA3_512, 64usize),
    };

    let (ptrs, lens): (Vec<*const u8>, Vec<usize>) =
        slices.iter().map(|s| slice_ptr_len(s)).unzip();

    let mut out = vec![0u8; out_len];
    let (ptrs_ptr, lens_ptr) = if slices.is_empty() {
        (core::ptr::null(), core::ptr::null())
    } else {
        (ptrs.as_ptr(), lens.as_ptr())
    };

    // SAFETY: `ptrs_ptr` and `lens_ptr` are valid for `slices.len()` entries (or null when
    // empty), each non-empty `ptrs[i]` points to `lens[i]` valid bytes for the duration of
    // this call, and `out` has exact length `out_len`.
    let rc = unsafe {
        tlvtool_bssl_hash_slices(
            alg_id,
            ptrs_ptr,
            lens_ptr,
            slices.len(),
            out.as_mut_ptr(),
            out_len,
        )
    };
    if rc == BSSL_STATUS_OK {
        Ok(out)
    } else {
        Err(anyhow!("BoringSSL digest computation failed for {alg:?}"))
    }
}

/// Computes a 48-byte `SHA2-384` digest over `data`.
pub fn sha384(data: &[u8]) -> Result<[u8; 48]> {
    let digest = hash_slices(HashAlgorithm::Sha2_384, &[data])?;
    digest
        .try_into()
        .map_err(|_| anyhow!("Unexpected SHA-384 digest length"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_map_verify_status_codes() {
        assert_eq!(map_verify_status(BSSL_STATUS_OK), Ok(true));
        assert_eq!(map_verify_status(BSSL_STATUS_INVALID), Ok(false));
        assert_eq!(map_verify_status(BSSL_STATUS_ERR), Err(BsslBackendError));
        assert_eq!(map_verify_status(-99), Err(BsslBackendError));
    }

    #[test]
    fn test_mldsa44_malformed_public_key_and_signature_rejected() {
        // Under FIPS 204, ML-DSA-44 public key encoding (`rho || 10-bit t1`, 1312 bytes) is
        // bijective over all 1312-byte arrays (`floor((q - 1) / 2^13) == 1023 == 2^10 - 1`),
        // so `compute_mldsa44_mu` succeeds deterministically while verification against a bogus
        // public key or malformed signature (e.g., all-0xFF hint/z bounds violation) must return
        // `Ok(false)`, never `Err(BsslBackendError)`.
        let all_ff_pk = [0xFFu8; MLDSA44_PUBLIC_KEY_LEN];
        let all_zero_pk = [0x00u8; MLDSA44_PUBLIC_KEY_LEN];
        let malformed_sig = [0xFFu8; MLDSA44_SIGNATURE_LEN];
        let zero_sig = [0x00u8; MLDSA44_SIGNATURE_LEN];

        let mut mu = [0u8; MLDSA44_MU_BYTES];
        compute_mldsa44_mu(&all_ff_pk, b"msg", &mut mu).unwrap();
        assert_eq!(
            mldsa44_verify(&all_ff_pk, &malformed_sig, b"msg"),
            Ok(false)
        );
        assert_eq!(
            mldsa44_verify_mu(&all_ff_pk, &malformed_sig, &mu),
            Ok(false)
        );
        assert_eq!(mldsa44_verify(&all_zero_pk, &zero_sig, b"msg"), Ok(false));

        // Real signature verified under wrong/bogus public key must also return Ok(false).
        let (real_pk, real_sig) =
            mldsa44_sign(&[0x2Au8; MLDSA44_PRIVATE_SEED_BYTES], b"msg").unwrap();
        assert_eq!(mldsa44_verify(&all_ff_pk, &real_sig, b"msg"), Ok(false));
        assert_eq!(mldsa44_verify(&real_pk, &malformed_sig, b"msg"), Ok(false));
    }

    #[test]
    fn test_zeroizing_bytes_and_vec_hygiene() {
        // Heap-boxed ZeroizingBytes stays pointer-sized so moves do not copy secrets on stack.
        assert_eq!(size_of::<ZeroizingBytes<48>>(), size_of::<usize>());
        assert!(ZeroizingBytes::<48>::from_slice(&[1u8; 47]).is_none());

        let zb = ZeroizingBytes::<4>::from_slice(&[1, 2, 3, 4]).unwrap();
        assert_eq!(&*zb, &[1, 2, 3, 4]);
        assert_eq!(alloc::format!("{zb:?}"), "ZeroizingBytes([REDACTED])");
        drop(zb);

        // ZeroizingVec wipes both active length and spare capacity on drop.
        let mut v = Vec::with_capacity(64);
        v.extend_from_slice(&[0x5Au8; 32]);
        v.truncate(8);
        let zv = ZeroizingVec::new(v);
        assert_eq!(alloc::format!("{zv:?}"), "ZeroizingVec([REDACTED; 8])");
        drop(zv);
    }
}
