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

use alloc::vec;
use alloc::vec::Vec;
use anyhow::Result;
use anyhow::anyhow;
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

unsafe extern "C" {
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
