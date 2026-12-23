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

pub mod config;
pub mod verifier;

pub use config::ImgDescConfig;
pub use config::export_imgdesc_json_config;
pub use verifier::HostCrypto;
pub use verifier::HostDescriptorVerifier;
pub use verifier::HostStructureValidator;
pub use verifier::SliceRegionHasher;
pub use verifier::parse_and_verify_krr;
pub use verifier::parse_and_verify_krr_with_pin;
