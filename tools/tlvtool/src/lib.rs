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

//! A library and tool to create, inspect, and manage OpenPRoT TLV records.

extern crate alloc;

mod bssl;
pub mod builder;
pub mod cli;
pub mod crypto;
pub mod imgdesc;
pub mod inspect;
pub mod signature;

pub use builder::RecordBuilder;
pub use builder::UnsignedRecord;
pub use crypto::Algorithm;
pub use crypto::KeyBytes;
pub use imgdesc::HostCrypto;
pub use imgdesc::HostDescriptorVerifier;
pub use imgdesc::HostStructureValidator;
pub use imgdesc::ImgDescBuilder;
pub use imgdesc::ImgDescConfig;
pub use imgdesc::LocalSoftwareSigner;
pub use imgdesc::PreparedImgDesc;
pub use imgdesc::SignedImgDesc;
pub use imgdesc::SignedImgDescBuilder;
pub use imgdesc::SliceRegionHasher;
pub use imgdesc::UnsignedImgDesc;
pub use imgdesc::VerificationReport;
pub use imgdesc::VerifyOptions;
pub use imgdesc::verify_imgdesc_bytes;
pub use inspect::inspect_file;
pub use inspect::inspect_words;
pub use openprot_imgdesc::DescriptorSigner;
pub use openprot_imgdesc::DescriptorSource;
pub use openprot_imgdesc::SliceSource;
pub use signature::HybridMaterial;
pub use signature::HybridSignatureFiles;
pub use signature::SignedRecord;
pub use signature::SignedRecordBuilder;
