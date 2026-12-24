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

#ifndef TOOLS_TLVTOOL_SRC_BSSL_WRAPPER_H_
#define TOOLS_TLVTOOL_SRC_BSSL_WRAPPER_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Fixed wire sizes for ML-DSA-44 and ECDSA P-256 / P-384 primitives.
// LINT.IfChange(bssl_wire_sizes)
#define TLVTOOL_BSSL_MLDSA44_SEED_BYTES 32u
#define TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES 1312u
#define TLVTOOL_BSSL_MLDSA44_SIGNATURE_BYTES 2420u
#define TLVTOOL_BSSL_MLDSA44_MU_BYTES 64u

#define TLVTOOL_BSSL_P256_SCALAR_BYTES 32u
#define TLVTOOL_BSSL_P256_PUBLIC_KEY_BYTES 64u
#define TLVTOOL_BSSL_P256_SIGNATURE_BYTES 64u

#define TLVTOOL_BSSL_P384_SCALAR_BYTES 48u
#define TLVTOOL_BSSL_P384_PUBLIC_KEY_BYTES 96u
#define TLVTOOL_BSSL_P384_SIGNATURE_BYTES 96u
#define TLVTOOL_BSSL_SHA256_BYTES 32u
#define TLVTOOL_BSSL_SHA384_BYTES 48u
#define TLVTOOL_BSSL_SHA512_BYTES 64u
// LINT.ThenChange(//tools/tlvtool/src/crypto.rs)

// Hash algorithm discriminants passed as explicit `int32_t` values to
// `tlvtool_bssl_hash_slices`.
// LINT.IfChange(bssl_hash_algs)
enum tlvtool_bssl_hash_alg {
  TLVTOOL_BSSL_HASH_SHA2_256 = 1,
  TLVTOOL_BSSL_HASH_SHA2_384 = 2,
  TLVTOOL_BSSL_HASH_SHA2_512 = 3,
  TLVTOOL_BSSL_HASH_SHA3_256 = 4,
  TLVTOOL_BSSL_HASH_SHA3_384 = 5,
  TLVTOOL_BSSL_HASH_SHA3_512 = 6,
};
// LINT.ThenChange(//tools/tlvtool/src/bssl.rs)

// Status codes returned as explicit `int32_t` values by `tlvtool_bssl_*`
// functions. Functions distinguish internal backend errors
// (TLVTOOL_BSSL_ERR = -1, e.g. null pointers, allocation failure, or
// BoringSSL API failure) from invalid signatures or rejected inputs
// (TLVTOOL_BSSL_INVALID = 0) and success (TLVTOOL_BSSL_OK = 1).
// All functions with `out_*` buffers cleanse non-NULL outputs on any error.
// LINT.IfChange(bssl_status)
enum tlvtool_bssl_status {
  TLVTOOL_BSSL_ERR = -1,
  TLVTOOL_BSSL_INVALID = 0,
  TLVTOOL_BSSL_OK = 1,
};
// LINT.ThenChange(//tools/tlvtool/src/bssl.rs)

// Derives the encoded 1312-byte ML-DSA-44 public key from a 32-byte seed.
// Output buffer must not alias input buffer.
int32_t tlvtool_bssl_mldsa44_pub_from_seed(
    const uint8_t seed[TLVTOOL_BSSL_MLDSA44_SEED_BYTES],
    uint8_t out_pk[TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES]);

// Computes the 64-byte FIPS 204 Pure ML-DSA-44 message representative `mu`
// (empty context) for `msg` under the encoded 1312-byte public key `pk`.
// Output buffer must not alias input buffers.
int32_t tlvtool_bssl_mldsa44_compute_mu(
    const uint8_t pk[TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES], const uint8_t* msg,
    size_t msg_len, uint8_t out_mu[TLVTOOL_BSSL_MLDSA44_MU_BYTES]);

// Signs a pre-computed 64-byte ML-DSA-44 message representative `mu` using the
// randomized BoringSSL algorithm with a 32-byte private `seed`.
// Output buffer must not alias input buffers.
int32_t tlvtool_bssl_mldsa44_sign_mu(
    const uint8_t seed[TLVTOOL_BSSL_MLDSA44_SEED_BYTES],
    const uint8_t mu[TLVTOOL_BSSL_MLDSA44_MU_BYTES],
    uint8_t out_sig[TLVTOOL_BSSL_MLDSA44_SIGNATURE_BYTES]);

// Derives the public key from `seed` and signs raw `msg` (empty context) using
// the randomized BoringSSL ML-DSA-44 algorithm.
// Output buffers must not alias each other or any input buffer.
int32_t tlvtool_bssl_mldsa44_sign(
    const uint8_t seed[TLVTOOL_BSSL_MLDSA44_SEED_BYTES], const uint8_t* msg,
    size_t msg_len, uint8_t out_pk[TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES],
    uint8_t out_sig[TLVTOOL_BSSL_MLDSA44_SIGNATURE_BYTES]);

// Verifies an encoded 2420-byte ML-DSA-44 `sig` over a 64-byte `mu` against
// the encoded 1312-byte public key `pk`.
// Returns TLVTOOL_BSSL_OK (1) if valid, TLVTOOL_BSSL_INVALID (0) if invalid
// or key cannot be parsed, and TLVTOOL_BSSL_ERR (-1) on internal error.
int32_t tlvtool_bssl_mldsa44_verify_mu(
    const uint8_t pk[TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES],
    const uint8_t sig[TLVTOOL_BSSL_MLDSA44_SIGNATURE_BYTES],
    const uint8_t mu[TLVTOOL_BSSL_MLDSA44_MU_BYTES]);

// Verifies an encoded 2420-byte ML-DSA-44 `sig` over raw `msg` (empty context)
// against the encoded 1312-byte public key `pk`.
// Returns TLVTOOL_BSSL_OK (1) if valid, TLVTOOL_BSSL_INVALID (0) if invalid
// or key cannot be parsed, and TLVTOOL_BSSL_ERR (-1) on internal error.
int32_t tlvtool_bssl_mldsa44_verify(
    const uint8_t pk[TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES],
    const uint8_t sig[TLVTOOL_BSSL_MLDSA44_SIGNATURE_BYTES], const uint8_t* msg,
    size_t msg_len);

// Derives big-endian P-384 public coordinates `X || Y` from a 48-byte
// big-endian private scalar in `[1, n - 1]`.
// Output buffer must not alias input buffer.
int32_t tlvtool_bssl_p384_public_from_private(
    const uint8_t priv_be[TLVTOOL_BSSL_P384_SCALAR_BYTES],
    uint8_t out_pub_xy_be[TLVTOOL_BSSL_P384_PUBLIC_KEY_BYTES]);

// Signs a 48-byte SHA-384 digest with a big-endian P-384 private scalar using
// randomized `ECDSA_sign_p1363`, writing big-endian `r || s` to `out_sig_rs_be`
// and big-endian `X || Y` to `out_pub_xy_be`.
// Output buffers must not alias each other or any input buffer.
int32_t tlvtool_bssl_p384_sign_p1363(
    const uint8_t priv_be[TLVTOOL_BSSL_P384_SCALAR_BYTES],
    const uint8_t digest[TLVTOOL_BSSL_SHA384_BYTES],
    uint8_t out_sig_rs_be[TLVTOOL_BSSL_P384_SIGNATURE_BYTES],
    uint8_t out_pub_xy_be[TLVTOOL_BSSL_P384_PUBLIC_KEY_BYTES]);

// Verifies a 64-byte big-endian IEEE P1363 signature `r || s` over a 32-byte
// SHA-256 `digest` against big-endian P-256 public key coordinates `X || Y`.
// Returns TLVTOOL_BSSL_OK (1) if valid, TLVTOOL_BSSL_INVALID (0) if invalid
// or key is invalid, and TLVTOOL_BSSL_ERR (-1) on internal error.
int32_t tlvtool_bssl_p256_verify_p1363(
    const uint8_t pub_xy_be[TLVTOOL_BSSL_P256_PUBLIC_KEY_BYTES],
    const uint8_t digest[TLVTOOL_BSSL_SHA256_BYTES],
    const uint8_t sig_rs_be[TLVTOOL_BSSL_P256_SIGNATURE_BYTES]);

// Verifies a 96-byte big-endian IEEE P1363 signature `r || s` over a 48-byte
// SHA-384 `digest` against big-endian P-384 public key coordinates `X || Y`.
// Returns TLVTOOL_BSSL_OK (1) if valid, TLVTOOL_BSSL_INVALID (0) if invalid
// or key is invalid, and TLVTOOL_BSSL_ERR (-1) on internal error.
int32_t tlvtool_bssl_p384_verify_p1363(
    const uint8_t pub_xy_be[TLVTOOL_BSSL_P384_PUBLIC_KEY_BYTES],
    const uint8_t digest[TLVTOOL_BSSL_SHA384_BYTES],
    const uint8_t sig_rs_be[TLVTOOL_BSSL_P384_SIGNATURE_BYTES]);

// Validates that 96-byte big-endian coordinates `X || Y` encode a valid point
// on the P-384 (`secp384r1`) curve (not at infinity).
// Returns TLVTOOL_BSSL_OK (1) if valid, TLVTOOL_BSSL_INVALID (0) if off-curve
// or at infinity, and TLVTOOL_BSSL_ERR (-1) on internal error.
int32_t tlvtool_bssl_p384_validate_public_key(
    const uint8_t pub_xy_be[TLVTOOL_BSSL_P384_PUBLIC_KEY_BYTES]);

// Validates that 96-byte big-endian signature scalars `r || s` satisfy
// `1 <= r < n` and `1 <= s < n` for the P-384 (`secp384r1`) group order `n`.
// Returns TLVTOOL_BSSL_OK (1) if valid, TLVTOOL_BSSL_INVALID (0) if out of
// range, and TLVTOOL_BSSL_ERR (-1) on internal error.
int32_t tlvtool_bssl_p384_validate_sig_scalars(
    const uint8_t sig_rs_be[TLVTOOL_BSSL_P384_SIGNATURE_BYTES]);

// Parses a DER-encoded SEC1 `ECPrivateKey` or PKCS#8 `PrivateKeyInfo` P-384
// private key (requiring `secp384r1` and zero trailing bytes) and writes the
// validated 48-byte big-endian private scalar to `out_priv_be`.
// `der` and `out_priv_be` must not alias.
int32_t tlvtool_bssl_p384_parse_private_key_der(
    const uint8_t* der, size_t der_len,
    uint8_t out_priv_be[TLVTOOL_BSSL_P384_SCALAR_BYTES]);

// Parses a DER-encoded `ECDSA-Sig-Value` (`SEQUENCE { INTEGER r, INTEGER s }`)
// with zero trailing bytes, validates `1 <= r < n` and `1 <= s < n` against
// the P-384 group order, and writes 96-byte big-endian `r || s` to
// `out_sig_rs_be`. `der` and `out_sig_rs_be` must not alias.
int32_t tlvtool_bssl_p384_parse_sig_der(
    const uint8_t* der, size_t der_len,
    uint8_t out_sig_rs_be[TLVTOOL_BSSL_P384_SIGNATURE_BYTES]);

// Hashes `num_slices` byte buffers using the algorithm selected by `alg` and
// writes the digest into `out_digest` (which must have exact length `out_len`
// matching the digest size of `alg`).
int32_t tlvtool_bssl_hash_slices(int32_t alg, const uint8_t* const* slices,
                                 const size_t* lens, size_t num_slices,
                                 uint8_t* out_digest, size_t out_len);

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // TOOLS_TLVTOOL_SRC_BSSL_WRAPPER_H_
