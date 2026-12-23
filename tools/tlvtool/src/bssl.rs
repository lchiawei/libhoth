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
//! All FFI functions exchange flat byte buffers only (no BoringSSL struct ABI
//! coupling). At the ECDSA P-256 boundary, this module converts between
//! OpenPRoT little-endian wire order and BoringSSL standard big-endian order.

use crate::crypto::MLDSA44_MU_BYTES;
use crate::crypto::MLDSA44_PRIVATE_SEED_BYTES;
use crate::crypto::MLDSA44_PUBLIC_KEY_LEN;
use crate::crypto::MLDSA44_SIGNATURE_LEN;
use crate::crypto::P256_PUBLIC_KEY_LEN;
use crate::crypto::P256_SIGNATURE_LEN;
use crate::crypto::P256PairLe;
use alloc::vec;
use alloc::vec::Vec;
use anyhow::Result;
use anyhow::anyhow;
use core::ffi::c_int;
use core::ops::Deref;
use core::ops::DerefMut;
use core::sync::atomic::Ordering;
use core::sync::atomic::compiler_fence;
use openprot_imgdesc::HashAlgorithm;

// LINT.IfChange(bssl_hash_algs)
const HASH_ALG_SHA2_256: c_int = 1;
const HASH_ALG_SHA2_384: c_int = 2;
const HASH_ALG_SHA2_512: c_int = 3;
const HASH_ALG_SHA3_256: c_int = 4;
const HASH_ALG_SHA3_384: c_int = 5;
const HASH_ALG_SHA3_512: c_int = 6;
// LINT.ThenChange(//tools/tlvtool/src/bssl_wrapper.h)

// LINT.IfChange(bssl_status)
const BSSL_STATUS_ERR: c_int = -1;
const BSSL_STATUS_INVALID: c_int = 0;
const BSSL_STATUS_OK: c_int = 1;
// LINT.ThenChange(//tools/tlvtool/src/bssl_wrapper.h)

const _: () = {
    assert!(BSSL_STATUS_ERR == -1);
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

/// Fixed-size secret byte buffer that zeroes its contents on drop using
/// volatile writes and a compiler fence.
pub struct ZeroizingBytes<const N: usize>([u8; N]);

impl<const N: usize> ZeroizingBytes<N> {
    pub fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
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
        zeroize_slice(&mut self.0);
    }
}

/// Heap-allocated secret byte buffer that zeroes its contents on drop using
/// volatile writes and a compiler fence.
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
    }
}

unsafe extern "C" {
    fn tlvtool_bssl_mldsa44_pub_from_seed(seed: *const u8, out_pk: *mut u8) -> c_int;
    fn tlvtool_bssl_mldsa44_compute_mu(
        pk: *const u8,
        msg: *const u8,
        msg_len: usize,
        out_mu: *mut u8,
    ) -> c_int;
    fn tlvtool_bssl_mldsa44_sign_mu(seed: *const u8, mu: *const u8, out_sig: *mut u8) -> c_int;
    fn tlvtool_bssl_mldsa44_sign(
        seed: *const u8,
        msg: *const u8,
        msg_len: usize,
        out_pk: *mut u8,
        out_sig: *mut u8,
    ) -> c_int;
    fn tlvtool_bssl_mldsa44_verify_mu(pk: *const u8, sig: *const u8, mu: *const u8) -> c_int;
    fn tlvtool_bssl_mldsa44_verify(
        pk: *const u8,
        sig: *const u8,
        msg: *const u8,
        msg_len: usize,
    ) -> c_int;

    fn tlvtool_bssl_p256_public_from_private(priv_be: *const u8, out_pub_xy_be: *mut u8) -> c_int;
    fn tlvtool_bssl_p256_sign_p1363(
        priv_be: *const u8,
        digest: *const u8,
        out_sig_rs_be: *mut u8,
        out_pub_xy_be: *mut u8,
    ) -> c_int;
    fn tlvtool_bssl_p256_verify_p1363(
        pub_xy_be: *const u8,
        digest: *const u8,
        sig_rs_be: *const u8,
    ) -> c_int;
    fn tlvtool_bssl_p256_validate_public_key(pub_xy_be: *const u8) -> c_int;
    fn tlvtool_bssl_p256_validate_sig_scalars(sig_rs_be: *const u8) -> c_int;
    fn tlvtool_bssl_p256_parse_private_key_der(
        der: *const u8,
        der_len: usize,
        out_priv_be: *mut u8,
    ) -> c_int;
    fn tlvtool_bssl_p256_parse_der_sig(
        der: *const u8,
        der_len: usize,
        out_sig_rs_be: *mut u8,
    ) -> c_int;

    fn tlvtool_bssl_hash_slices(
        alg: c_int,
        slices: *const *const u8,
        lens: *const usize,
        num_slices: usize,
        out_digest: *mut u8,
        out_len: usize,
    ) -> c_int;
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

/// Splits a 64-byte big-endian `A || B` buffer into OpenPRoT little-endian `(a_le, b_le)`.
fn pair_be_to_le(buf: &[u8; 64]) -> ([u8; 32], [u8; 32]) {
    let mut a_le = [0u8; 32];
    let mut b_le = [0u8; 32];
    for (dst, &src) in a_le.iter_mut().zip(buf.iter().take(32).rev()) {
        *dst = src;
    }
    for (dst, &src) in b_le.iter_mut().zip(buf.iter().skip(32).rev()) {
        *dst = src;
    }
    (a_le, b_le)
}

/// Concatenates OpenPRoT little-endian `(a_le, b_le)` into big-endian `A || B`.
fn pair_le_to_be(a_le: &[u8; 32], b_le: &[u8; 32]) -> [u8; 64] {
    let mut out = [0u8; 64];
    for (dst, &src) in out.iter_mut().take(32).zip(a_le.iter().rev()) {
        *dst = src;
    }
    for (dst, &src) in out.iter_mut().skip(32).zip(b_le.iter().rev()) {
        *dst = src;
    }
    out
}

pub(crate) fn mldsa44_pub_from_seed(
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

pub(crate) fn compute_mldsa44_mu(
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

pub(crate) fn mldsa44_sign_mu(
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

pub(crate) fn mldsa44_sign(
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

fn map_verify_status(rc: c_int) -> core::result::Result<bool, BsslBackendError> {
    match rc {
        BSSL_STATUS_OK => Ok(true),
        BSSL_STATUS_INVALID => Ok(false),
        _ => Err(BsslBackendError),
    }
}

pub(crate) fn mldsa44_verify_mu(
    pk: &[u8; MLDSA44_PUBLIC_KEY_LEN],
    sig: &[u8; MLDSA44_SIGNATURE_LEN],
    mu: &[u8; MLDSA44_MU_BYTES],
) -> core::result::Result<bool, BsslBackendError> {
    // SAFETY: `pk` (1312B), `sig` (2420B), and `mu` (64B) are valid buffers matching the
    // C wrapper contract.
    let rc = unsafe { tlvtool_bssl_mldsa44_verify_mu(pk.as_ptr(), sig.as_ptr(), mu.as_ptr()) };
    map_verify_status(rc)
}

pub(crate) fn mldsa44_verify(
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

pub(crate) fn p256_public_from_private(private_scalar_be: &[u8; 32]) -> Result<P256PairLe> {
    let mut pub_xy_be = [0u8; P256_PUBLIC_KEY_LEN];
    // SAFETY: `private_scalar_be` (32B) and `pub_xy_be` (64B) are valid, non-aliasing buffers.
    let rc = unsafe {
        tlvtool_bssl_p256_public_from_private(private_scalar_be.as_ptr(), pub_xy_be.as_mut_ptr())
    };
    if rc == BSSL_STATUS_OK {
        Ok(pair_be_to_le(&pub_xy_be))
    } else if rc == BSSL_STATUS_INVALID {
        Err(anyhow!("P-256 private key scalar out of range [1, n-1]"))
    } else {
        Err(anyhow!(BsslBackendError))
    }
}

pub(crate) fn p256_sign(
    private_scalar_be: &[u8; 32],
    digest: &[u8; 32],
) -> Result<(P256PairLe, P256PairLe)> {
    let mut sig_rs_be = [0u8; P256_SIGNATURE_LEN];
    let mut pub_xy_be = [0u8; P256_PUBLIC_KEY_LEN];
    // SAFETY: `private_scalar_be` (32B), `digest` (32B), `sig_rs_be` (64B), and `pub_xy_be`
    // (64B) are valid, non-aliasing buffers.
    let rc = unsafe {
        tlvtool_bssl_p256_sign_p1363(
            private_scalar_be.as_ptr(),
            digest.as_ptr(),
            sig_rs_be.as_mut_ptr(),
            pub_xy_be.as_mut_ptr(),
        )
    };
    if rc == BSSL_STATUS_OK {
        Ok((pair_be_to_le(&sig_rs_be), pair_be_to_le(&pub_xy_be)))
    } else {
        Err(anyhow!("BoringSSL ECDSA P-256 signing failed"))
    }
}

pub(crate) fn p256_verify_le(
    pub_x_le: &[u8; 32],
    pub_y_le: &[u8; 32],
    digest: &[u8; 32],
    sig_r_le: &[u8; 32],
    sig_s_le: &[u8; 32],
) -> core::result::Result<bool, BsslBackendError> {
    let pub_xy_be = pair_le_to_be(pub_x_le, pub_y_le);
    let sig_rs_be = pair_le_to_be(sig_r_le, sig_s_le);
    // SAFETY: `pub_xy_be` (64B), `digest` (32B), and `sig_rs_be` (64B) are valid buffers.
    let rc = unsafe {
        tlvtool_bssl_p256_verify_p1363(pub_xy_be.as_ptr(), digest.as_ptr(), sig_rs_be.as_ptr())
    };
    map_verify_status(rc)
}

pub(crate) fn p256_validate_public_key(
    pub_xy_be: &[u8; P256_PUBLIC_KEY_LEN],
) -> core::result::Result<bool, BsslBackendError> {
    // SAFETY: `pub_xy_be` is a valid 64-byte buffer.
    let rc = unsafe { tlvtool_bssl_p256_validate_public_key(pub_xy_be.as_ptr()) };
    map_verify_status(rc)
}

pub(crate) fn p256_validate_sig_scalars(
    sig_rs_be: &[u8; P256_SIGNATURE_LEN],
) -> core::result::Result<bool, BsslBackendError> {
    // SAFETY: `sig_rs_be` is a valid 64-byte buffer.
    let rc = unsafe { tlvtool_bssl_p256_validate_sig_scalars(sig_rs_be.as_ptr()) };
    map_verify_status(rc)
}

pub(crate) fn p256_parse_private_key_der(
    der: &[u8],
) -> core::result::Result<Option<ZeroizingBytes<32>>, BsslBackendError> {
    if der.is_empty() {
        return Ok(None);
    }
    let mut out = ZeroizingBytes::new([0u8; 32]);
    // SAFETY: `der` is non-empty and valid for `der.len()` bytes; `out` is 32 valid bytes.
    let rc = unsafe {
        tlvtool_bssl_p256_parse_private_key_der(der.as_ptr(), der.len(), out.as_mut_ptr())
    };
    match rc {
        BSSL_STATUS_OK => Ok(Some(out)),
        BSSL_STATUS_INVALID => Ok(None),
        _ => Err(BsslBackendError),
    }
}

type P256PairBe = ([u8; 32], [u8; 32]);

pub(crate) fn p256_parse_der_sig(
    der: &[u8],
) -> core::result::Result<Option<P256PairBe>, BsslBackendError> {
    if der.is_empty() {
        return Ok(None);
    }
    let mut rs_be = [0u8; P256_SIGNATURE_LEN];
    // SAFETY: `der` is non-empty and valid for `der.len()` bytes; `rs_be` is 64 valid bytes.
    let rc =
        unsafe { tlvtool_bssl_p256_parse_der_sig(der.as_ptr(), der.len(), rs_be.as_mut_ptr()) };
    match rc {
        BSSL_STATUS_OK => Ok(Some(crate::crypto::split_halves(&rs_be))),
        BSSL_STATUS_INVALID => Ok(None),
        _ => Err(BsslBackendError),
    }
}

pub(crate) fn hash_slices(alg: HashAlgorithm, slices: &[&[u8]]) -> Result<Vec<u8>> {
    let (alg_id, out_len) = match alg {
        HashAlgorithm::Sha2_256 => (HASH_ALG_SHA2_256, 32usize),
        HashAlgorithm::Sha2_384 => (HASH_ALG_SHA2_384, 48usize),
        HashAlgorithm::Sha2_512 => (HASH_ALG_SHA2_512, 64usize),
        HashAlgorithm::Sha3_256 => (HASH_ALG_SHA3_256, 32usize),
        HashAlgorithm::Sha3_384 => (HASH_ALG_SHA3_384, 48usize),
        HashAlgorithm::Sha3_512 => (HASH_ALG_SHA3_512, 64usize),
    };

    let mut ptrs: Vec<*const u8> = Vec::with_capacity(slices.len());
    let mut lens: Vec<usize> = Vec::with_capacity(slices.len());
    for &slice in slices {
        let (ptr, len) = slice_ptr_len(slice);
        ptrs.push(ptr);
        lens.push(len);
    }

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
}
