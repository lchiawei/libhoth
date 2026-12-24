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
//! assert zero panic symbol references in compiled object files.

#![no_std]

use core::hint::black_box;
use crypto_tlv::KeyDomain;
use crypto_tlv::SignatureContainer;
use imgdesc_tlv::ImageDescriptor;
use imgdesc_tlv::ImageDescriptorExt;
use imgdesc_tlv::ImageDomain;
use key_rotation_tlv::Descriptor as KeyRotationRecord;
use openprot_imgdesc::AuthorizedSigc;
use openprot_imgdesc::ByteSpan;
use openprot_imgdesc::DescriptorSource;
use openprot_imgdesc::DescriptorVerifier;
use openprot_imgdesc::HashAlgorithm;
use openprot_imgdesc::ImgDescCrypto;
use openprot_imgdesc::MAX_FIRMWARE_IMGD_WORDS;
use openprot_imgdesc::MAX_STREAMED_SIGCS;
use openprot_imgdesc::MeasurementScope;
use openprot_imgdesc::RegionHasher;
use openprot_imgdesc::SIGC_WORK_WORDS;
use openprot_imgdesc::SigcSpan;
use openprot_imgdesc::SliceSource;
use openprot_imgdesc::StructureValidator;
use openprot_imgdesc::ValidationError;
use openprot_imgdesc::ValidationOptions;
use openprot_imgdesc::VerifiedSigcInfo;
use openprot_imgdesc::compute_imgd_digest;
use openprot_imgdesc::constant_time_eq_48;
use openprot_imgdesc::extract_ascii_name;
use openprot_imgdesc::key_domain_allowed;
use openprot_imgdesc::parse_and_validate_imgd_with_options;
use openprot_imgdesc::parse_and_validate_krr_root;
use openprot_imgdesc::parse_and_validate_sigc;
use openprot_imgdesc::parse_single_root_words;
use openprot_imgdesc::peek_streamed_imgd_words;
use openprot_imgdesc::pkey_material_bytes;
use openprot_imgdesc::read_pkey_from_span;
use openprot_imgdesc::stream_and_validate_imgc;
use openprot_imgdesc::verify_all_measurements;
use openprot_imgdesc::verify_descriptor_streaming;
use openprot_imgdesc::verify_imgd_sigc_with_crypto;
use openprot_imgdesc::verify_imgd_sigc_with_domain;
use openprot_imgdesc::verify_krr_authorized_spans_streaming;
use openprot_imgdesc::verify_self_consistent_sigcs_streaming;
use openprot_imgdesc::verify_sigc_with_crypto;
use openprot_imgdesc::write_protected_spans;
use openprot_tlv::TlvItem;
use openprot_tlv::TlvQuery;

struct ProbeValidator(ValidationOptions);
impl StructureValidator for ProbeValidator {
    #[inline(never)]
    fn validation_options(&self) -> ValidationOptions {
        black_box(self.0)
    }
}

struct ProbeCrypto {
    mode: u8,
}
impl ImgDescCrypto for ProbeCrypto {
    #[inline(never)]
    fn ecdsa_p384_verify(
        &self,
        pub_key_x: &[u8; 48],
        pub_key_y: &[u8; 48],
        message: &[u8],
        sig_r: &[u8; 48],
        sig_s: &[u8; 48],
    ) -> Result<bool, ValidationError> {
        let mix = pub_key_x[0]
            ^ pub_key_y[0]
            ^ sig_r[0]
            ^ sig_s[0]
            ^ message.first().copied().unwrap_or(0);
        match black_box(self.mode ^ mix) & 0x3 {
            0 => Ok(true),
            1 => Ok(false),
            2 => Err(ValidationError::CryptoBackendError(black_box(1))),
            _ => Err(ValidationError::UnsupportedCryptoAlgorithm),
        }
    }

    #[inline(never)]
    fn mldsa44_verify(
        &self,
        pub_key: &[u8; 1312],
        signature: &[u8; 2420],
        message: &[u8],
    ) -> Result<bool, ValidationError> {
        let mix = pub_key[0] ^ signature[0] ^ message.first().copied().unwrap_or(0);
        match (black_box(self.mode ^ mix) >> 2) & 0x3 {
            0 => Ok(true),
            1 => Ok(false),
            2 => Err(ValidationError::CryptoBackendError(black_box(2))),
            _ => Err(ValidationError::UnsupportedCryptoAlgorithm),
        }
    }

    #[inline(never)]
    fn sha384(&self, message: &[u8]) -> Result<[u8; 48], ValidationError> {
        match (black_box(self.mode) >> 4) & 0x3 {
            0 => {
                let mut out = [0u8; 48];
                if let Some(&first) = message.first() {
                    out[0] = first;
                }
                Ok(black_box(out))
            }
            1 => Err(ValidationError::UnsupportedCryptoAlgorithm),
            _ => Err(ValidationError::CryptoBackendError(black_box(3))),
        }
    }
}

struct ProbeVerifier<'a> {
    krot: Option<&'a TlvItem<'a, KeyRotationRecord>>,
    crypto: ProbeCrypto,
}
impl DescriptorVerifier for ProbeVerifier<'_> {
    #[inline(never)]
    fn verify_signature_container(
        &self,
        imgd: &TlvItem<'_, ImageDescriptor>,
        sigc: &TlvItem<'_, SignatureContainer>,
    ) -> Result<(), ValidationError> {
        verify_imgd_sigc_with_crypto(&self.crypto, imgd, sigc)
    }

    #[inline(never)]
    fn verify_streamed_signatures<S: DescriptorSource + ?Sized>(
        &self,
        source: &S,
        imgd: &TlvItem<'_, ImageDescriptor>,
        sigc_spans: &[SigcSpan],
        expected_key_domain: Option<KeyDomain>,
        work_buf: &mut [u32],
    ) -> Result<VerifiedSigcInfo, ValidationError> {
        if let Some(krot) = self.krot {
            let mut auth = [AuthorizedSigc::default(); MAX_STREAMED_SIGCS];
            verify_krr_authorized_spans_streaming(
                source,
                self,
                &self.crypto,
                krot,
                imgd,
                expected_key_domain,
                sigc_spans,
                work_buf,
                &mut auth,
            )
        } else {
            verify_self_consistent_sigcs_streaming(
                source,
                self,
                imgd,
                expected_key_domain,
                sigc_spans,
                work_buf,
            )
        }
    }
}

struct ProbeHasher {
    mode: u8,
}
impl RegionHasher for ProbeHasher {
    #[inline(never)]
    fn verify_measurement_group<I>(
        &self,
        group: u32,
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
        black_box(acc);
        match (black_box(self.mode) >> 6) & 0x3 {
            0 => Ok(()),
            1 => Err(ValidationError::RegionHashMismatch { group }),
            _ => Err(ValidationError::FlashReadError),
        }
    }
}

#[inline(never)]
pub fn imgdesc_no_panic_probe(bytes: &[u8], krr_bytes: &[u8], mode: u8) -> u32 {
    let mut acc = 0u32;
    let expected_key_domain = match (black_box(mode) >> 1) & 0x3 {
        0 => None,
        1 => Some(KeyDomain::PAYLOAD_PROD),
        2 => Some(KeyDomain::BIOS_PROD),
        _ => Some(KeyDomain::ROTR),
    };
    let opts = ValidationOptions::earlgrey_for_flash(0x1_0000, 0x40_0000)
        .with_expected_key_domain(expected_key_domain);
    let validator = ProbeValidator(opts);
    let crypto = ProbeCrypto { mode };
    let hasher = ProbeHasher { mode };

    if key_domain_allowed(
        KeyDomain::PAYLOAD_PROD,
        ImageDomain::PROD,
        expected_key_domain,
    ) {
        acc = acc.wrapping_add(1);
    }

    if let Ok(name) = extract_ascii_name(&[b'A'; 8]) {
        acc = acc.wrapping_add(name.len() as u32);
    }
    if let Ok(imgd) = parse_and_validate_imgd_with_options(bytes, &opts, None) {
        acc = acc.wrapping_add(u32::from(compute_imgd_digest(&imgd)[0]));
        if let Some(twch) = imgd.target_watchdog() {
            acc = acc.wrapping_add(twch.data.watchdog_timeout_seconds);
        }
        for span in write_protected_spans(&imgd) {
            acc = acc.wrapping_add(span.offset ^ span.size);
        }
        if let Ok(n) = verify_all_measurements(&imgd, &hasher, MeasurementScope::All) {
            acc = acc.wrapping_add(n as u32);
        }
        if let Ok(n) = verify_all_measurements(&imgd, &hasher, MeasurementScope::BootImmediateOnly)
        {
            acc = acc.wrapping_add(n as u32);
        }
        if let Ok(n) = verify_all_measurements(&imgd, &hasher, MeasurementScope::DeferredOnly) {
            acc = acc.wrapping_add(n as u32);
        }
    }
    if let Ok(sigc) = parse_and_validate_sigc(bytes) {
        let _ = black_box(verify_sigc_with_crypto(&crypto, bytes, &sigc));
        if let Ok(imgd) = parse_and_validate_imgd_with_options(bytes, &opts, None) {
            let _ = black_box(verify_imgd_sigc_with_domain(
                &crypto,
                &imgd,
                &sigc,
                expected_key_domain,
            ));
        }
    }
    if constant_time_eq_48(&[1u8; 48], &[2u8; 48]) {
        acc = acc.wrapping_add(1);
    }
    let krot_root = parse_and_validate_krr_root(krr_bytes);
    let krot_item = krot_root
        .as_ref()
        .ok()
        .and_then(|r| r.cast::<KeyRotationRecord>());

    let source = SliceSource(bytes);
    if let Ok(imgd_words) = peek_streamed_imgd_words(&source, 0) {
        acc = acc.wrapping_add(imgd_words as u32);
    }
    let mut imgd_buf = [0u32; MAX_FIRMWARE_IMGD_WORDS];
    let mut work_buf = [0u32; SIGC_WORK_WORDS];
    let mut spans = [SigcSpan::default(); MAX_STREAMED_SIGCS];
    if let Ok(root) = parse_single_root_words(&imgd_buf) {
        acc = acc.wrapping_add(root.container.header.tag);
    }
    if let Ok((imgd, n)) = stream_and_validate_imgc(
        &source,
        0,
        &validator,
        &mut imgd_buf,
        &mut work_buf,
        &mut spans,
    ) {
        if let Some(first) = spans.first()
            && let Ok(pkey) = read_pkey_from_span(&source, first, &mut work_buf)
            && let Some(km) = crypto_tlv::PublicKeyExt::key_material(&pkey)
        {
            acc = acc.wrapping_add(pkey_material_bytes(&km).len() as u32);
        }
        acc = acc.wrapping_add(n as u32);
        let _ = compute_imgd_digest(&imgd);
    }

    let verifier = ProbeVerifier {
        krot: krot_item.as_ref(),
        crypto: ProbeCrypto { mode },
    };
    if let Ok((_, n, info)) = verify_descriptor_streaming(
        &source,
        0,
        &validator,
        &verifier,
        Some((&hasher, MeasurementScope::All)),
        &mut imgd_buf,
        &mut work_buf,
        &mut spans,
    ) {
        acc = acc.wrapping_add(
            n as u32 ^ info.imgd_digest[0] as u32 ^ info.verified_measurement_groups as u32,
        );
    }

    acc
}
