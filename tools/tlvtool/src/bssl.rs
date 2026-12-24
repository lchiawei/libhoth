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
//! values only (no C enum or BoringSSL struct ABI coupling).

use crate::crypto::MLDSA44_MU_BYTES;
use crate::crypto::MLDSA44_PRIVATE_SEED_BYTES;
use crate::crypto::MLDSA44_PUBLIC_KEY_LEN;
use crate::crypto::MLDSA44_SIGNATURE_LEN;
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
    fn tlvtool_bssl_mldsa44_sign(
        seed: *const u8,
        msg: *const u8,
        msg_len: usize,
        out_pk: *mut u8,
        out_sig: *mut u8,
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
