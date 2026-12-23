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

//! Instantiates every core `#![no_std]` validation and streaming entry point in
//! `openprot_imgdesc` under release optimization so `imgdesc_no_panic_test` can
//! assert zero `core::panicking` symbol references in compiled object files.

#![no_std]

use crypto_tlv::SignatureContainer;
use imgdesc_opt::AuthorizedSigc;
use imgdesc_opt::ByteSpan;
use imgdesc_opt::DescriptorSource;
use imgdesc_opt::DescriptorVerifier;
use imgdesc_opt::HashAlgorithm;
use imgdesc_opt::ImgDescCrypto;
use imgdesc_opt::MAX_FIRMWARE_IMGD_WORDS;
use imgdesc_opt::MAX_PKEY_WORDS;
use imgdesc_opt::MAX_STREAMED_SIGCS;
use imgdesc_opt::MeasurementScope;
use imgdesc_opt::RegionHasher;
use imgdesc_opt::SIGC_WORK_WORDS;
use imgdesc_opt::SigcSpan;
use imgdesc_opt::SliceSource;
use imgdesc_opt::StructureValidator;
use imgdesc_opt::ValidationError;
use imgdesc_opt::ValidationOptions;
use imgdesc_opt::VerifiedSigcInfo;
use imgdesc_opt::compute_imgd_digest;
use imgdesc_opt::extract_ascii_name;
use imgdesc_opt::parse_and_validate_imgd_with_options;
use imgdesc_opt::parse_and_validate_krr_root;
use imgdesc_opt::parse_and_validate_sigc;
use imgdesc_opt::read_pkey_from_span;
use imgdesc_opt::stream_and_validate_imgc;
use imgdesc_opt::verify_all_measurements;
use imgdesc_opt::verify_descriptor_streaming;
use imgdesc_opt::verify_imgd_sigc_with_crypto;
use imgdesc_opt::verify_krr_authorized_spans_streaming;
use imgdesc_opt::verify_self_consistent_sigcs_streaming;
use imgdesc_opt::verify_sigc_with_crypto;
use imgdesc_opt::write_protected_spans;
use imgdesc_tlv::ImageDescriptor;
use key_rotation_tlv::Descriptor as KeyRotationRecord;
use openprot_tlv::TlvItem;
use openprot_tlv::TlvQuery;

struct ProbeValidator(ValidationOptions);
impl StructureValidator for ProbeValidator {
    fn validation_options(&self) -> ValidationOptions {
        self.0
    }
}

struct ProbeCrypto;
impl ImgDescCrypto for ProbeCrypto {
    fn ecdsa_p256_verify(
        &self,
        _pub_key_x: &[u8; 32],
        _pub_key_y: &[u8; 32],
        _message: &[u8],
        _sig_r: &[u8; 32],
        _sig_s: &[u8; 32],
    ) -> Result<bool, ValidationError> {
        Ok(true)
    }

    fn mldsa44_verify(
        &self,
        _pub_key: &[u8; 1312],
        _signature: &[u8; 2420],
        _message: &[u8],
    ) -> Result<bool, ValidationError> {
        Ok(true)
    }
}

struct ProbeVerifier<'a>(Option<&'a TlvItem<'a, KeyRotationRecord>>);
impl DescriptorVerifier for ProbeVerifier<'_> {
    fn verify_signature_container(
        &self,
        imgd: &TlvItem<'_, ImageDescriptor>,
        sigc: &TlvItem<'_, SignatureContainer>,
    ) -> Result<(), ValidationError> {
        verify_imgd_sigc_with_crypto(&ProbeCrypto, imgd, sigc)
    }

    fn verify_streamed_signatures<S: DescriptorSource + ?Sized>(
        &self,
        source: &S,
        imgd: &TlvItem<'_, ImageDescriptor>,
        sigc_spans: &[SigcSpan],
        work_buf: &mut [u32],
    ) -> Result<VerifiedSigcInfo, ValidationError> {
        if let Some(krot) = self.0 {
            let mut auth = [AuthorizedSigc::default(); MAX_STREAMED_SIGCS];
            verify_krr_authorized_spans_streaming(
                source, self, krot, imgd, sigc_spans, work_buf, &mut auth,
            )
        } else {
            verify_self_consistent_sigcs_streaming(source, self, imgd, sigc_spans, work_buf)
        }
    }
}

struct ProbeHasher;
impl RegionHasher for ProbeHasher {
    fn verify_measurement_group<I>(
        &self,
        _group: u32,
        _alg: HashAlgorithm,
        _expected_digest: &[u8],
        spans: I,
    ) -> Result<(), ValidationError>
    where
        I: Iterator<Item = ByteSpan>,
    {
        let mut acc = 0u32;
        for s in spans {
            acc = acc.wrapping_add(s.offset ^ s.size);
        }
        core::hint::black_box(acc);
        Ok(())
    }
}

#[inline(never)]
pub fn imgdesc_no_panic_probe(bytes: &[u8], krr_bytes: &[u8]) -> u32 {
    let mut acc = 0u32;
    let opts = ValidationOptions::earlgrey_for_flash(0x1_0000, 0x40_0000);
    let validator = ProbeValidator(opts);

    if let Ok(name) = extract_ascii_name(&[b'A'; 8]) {
        acc = acc.wrapping_add(name.len() as u32);
    }
    if let Ok(imgd) = parse_and_validate_imgd_with_options(bytes, &opts, None) {
        acc = acc.wrapping_add(u32::from(compute_imgd_digest(&imgd)[0]));
        for span in write_protected_spans(&imgd) {
            acc = acc.wrapping_add(span.offset ^ span.size);
        }
        let _ = verify_all_measurements(&imgd, &ProbeHasher, MeasurementScope::All);
        let _ = verify_all_measurements(&imgd, &ProbeHasher, MeasurementScope::BootImmediateOnly);
    }
    if let Ok(sigc) = parse_and_validate_sigc(bytes) {
        let _ = verify_sigc_with_crypto(&ProbeCrypto, bytes, &sigc);
    }
    let krot_root = parse_and_validate_krr_root(krr_bytes);
    let krot_item = krot_root
        .as_ref()
        .ok()
        .and_then(|r| r.cast::<KeyRotationRecord>());

    let source = SliceSource(bytes);
    let mut imgd_buf = [0u32; MAX_FIRMWARE_IMGD_WORDS];
    let mut work_buf = [0u32; SIGC_WORK_WORDS];
    let mut spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
    if let Ok((imgd, n)) = stream_and_validate_imgc(
        &source,
        0,
        &validator,
        &mut imgd_buf,
        &mut work_buf,
        &mut spans,
    ) {
        if let Some(first) = spans.first() {
            let mut pk_buf = [0u32; MAX_PKEY_WORDS];
            let _ = read_pkey_from_span(&source, first, &mut pk_buf);
        }
        acc = acc.wrapping_add(n as u32);
        let _ = compute_imgd_digest(&imgd);
    }

    let verifier = ProbeVerifier(krot_item.as_ref());
    if let Ok((_, n, info)) = verify_descriptor_streaming(
        &source,
        0,
        &validator,
        &verifier,
        Some((&ProbeHasher, MeasurementScope::All)),
        &mut imgd_buf,
        &mut work_buf,
        &mut spans,
    ) {
        acc = acc.wrapping_add(n as u32 ^ info.imgd_digest[0] as u32);
    }

    acc
}
