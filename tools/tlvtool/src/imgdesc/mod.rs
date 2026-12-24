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

//! `ImageDescriptor` 2.0 (`IMGD` / `IMGC`) host tooling modules.

pub(crate) mod builder;
pub(crate) mod composer;
pub(crate) mod config;
pub(crate) mod verifier;

pub use builder::ImgDescBuilder;
pub use builder::ImgDescSignAlg;
pub use builder::LocalSoftwareSigner;
pub use builder::PreparedImgDesc;
pub use builder::SignedImgDesc;
pub use builder::SignedImgDescBuilder;
pub use builder::SignerError;
pub use builder::UnsignedImgDesc;
pub use builder::build_detached_sigc_proto;
pub use builder::build_detached_sigc_proto_for_alg;
pub use builder::build_measurement_protos;
pub use builder::build_public_key_proto;
pub use builder::build_sigc_proto;
pub use builder::build_signature_proto;
pub use builder::digest_byte_len;
pub use builder::parse_hash_algorithm;
pub use composer::compose_flash_image;
pub use composer::stamp_descriptor_into_image;

pub use config::ImgDescConfig;
pub use config::MeasurementConfig;
pub use config::NumberOrHex;
pub use config::PayloadVersionConfig;
pub use config::PublicKeyConfig;
pub use config::RegionConfig;
pub use config::RegionFlagsConfig;
pub use config::SignatureContainerConfig;
pub use config::SignatureDataConfig;
pub use config::TargetWatchdogConfig;
pub use config::export_imgdesc_json_config;
pub use config::parse_image_domain;
pub use config::parse_key_domain;
pub use verifier::HostCrypto;
pub use verifier::HostDescriptorVerifier;
pub use verifier::HostStructureValidator;
pub use verifier::KrrTrustMode;
pub use verifier::SliceRegionHasher;
pub use verifier::VerificationReport;
pub use verifier::VerifiedKrr;
pub use verifier::VerifyOptions;
pub use verifier::parse_and_verify_krr;
pub use verifier::parse_and_verify_krr_with_pin;
pub use verifier::scan_flash_for_imgdesc;
pub use verifier::try_extract_imgc_or_imgd_at;
pub use verifier::verify_imgdesc_bytes;

use crate::bssl::BsslBackendError;
use alloc::format;
use alloc::string::String;
use openprot_imgdesc::ValidationError;

/// Structured error returned by public `tlvtool::imgdesc` APIs.
#[derive(Debug, thiserror::Error)]
pub enum ImgDescError {
    #[error("descriptor validation failed: {0:?}")]
    Validation(ValidationError),
    #[error("signature verification failed: {0:?}")]
    SignatureVerificationFailed(ValidationError),
    #[error(transparent)]
    Signer(#[from] SignerError),
    #[error(transparent)]
    Crypto(#[from] BsslBackendError),
    #[error(
        "target descriptor region at 0x{start:08x}..0x{end:08x} is not erased (0xFF) and overwrite is disabled"
    )]
    RegionNotErased { start: usize, end: usize },
    #[error("{0}")]
    InvalidConfig(String),
    #[error("{0}")]
    Composer(String),
    #[error("{0}")]
    Krr(String),
    #[error("{0}")]
    Protobuf(String),
    #[error("{0}")]
    Tlv(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Convenience result alias for public `tlvtool::imgdesc` APIs.
pub type ImgDescResult<T> = std::result::Result<T, ImgDescError>;

/// Runs `f` on a 4-byte-aligned view of `bytes`, borrowing directly when already
/// 4-byte aligned and copying into an aligned `Vec<u32>` otherwise.
pub(crate) fn with_aligned_tlv_bytes<T>(
    bytes: &[u8],
    f: impl FnOnce(&[u8]) -> ImgDescResult<T>,
) -> ImgDescResult<T> {
    if !bytes.len().is_multiple_of(4) {
        return Err(ImgDescError::Tlv(format!(
            "Malformed TLV container: length ({} bytes) is not 4-byte aligned",
            bytes.len()
        )));
    }
    if (bytes.as_ptr() as usize).is_multiple_of(4) {
        return f(bytes);
    }
    let words: alloc::vec::Vec<u32> = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(u32::from_le_bytes)
        .collect();
    f(zerocopy::IntoBytes::as_bytes(words.as_slice()))
}
