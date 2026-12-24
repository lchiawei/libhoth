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

//! Command line interface definitions and handlers.

use crate::builder::RecordBuilder;
use crate::builder::parse_digest32;
use crate::crypto::parse_mldsa44_public_key;
use crate::crypto::to_hex;
use crate::imgdesc::ImgDescBuilder;
use crate::imgdesc::config::NumberOrHex;
use crate::inspect::inspect_file;
use crate::signature::HybridSignatureFiles;
use crate::signature::SignedRecordBuilder;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use argh::FromArgs;
use std::path::Path;

#[derive(FromArgs, Debug, Clone, PartialEq, Eq)]
#[argh(subcommand, name = "krr")]
/// Key Rotation Record commands.
pub struct KrrArgs {
    #[argh(subcommand)]
    pub command: KrrCommands,
}

#[derive(FromArgs, Debug, Clone, PartialEq, Eq)]
#[argh(subcommand)]
pub enum KrrCommands {
    Build(BuildArgs),
    Sign(SignArgs),
}

#[derive(FromArgs, Debug, Clone, PartialEq, Eq)]
#[argh(subcommand, name = "build")]
/// Build an unsigned Key Rotation record from a JSON configuration file.
pub struct BuildArgs {
    /// path to the JSON configuration file.
    #[argh(positional)]
    pub config: String,

    /// output file path (.unsigned). If omitted, prints human-readable record inspection to stdout.
    #[argh(option, short = 'o')]
    pub out: Option<String>,

    /// allow keys from test domains to be included in the record.
    #[argh(switch)]
    pub allow_test_keys: bool,
}

#[derive(FromArgs, Debug, Clone, PartialEq, Eq)]
#[argh(subcommand, name = "inspect")]
/// Inspect and print a human-readable representation of a binary record.
pub struct InspectArgs {
    /// path to the binary record file.
    #[argh(positional)]
    pub file: String,
}

#[derive(FromArgs, Debug, Clone, PartialEq, Eq)]
#[argh(subcommand, name = "sign")]
/// Attach offline signatures to a frozen unsigned Key Rotation record.
pub struct SignArgs {
    /// path to the unsigned record file (.unsigned).
    #[argh(positional)]
    pub record: String,

    /// output file path (.signed). If omitted, prints human-readable record inspection to stdout.
    #[argh(option, short = 'o')]
    pub out: Option<String>,

    /// path to EC (P-256) public key file (SPKI/SEC1 in DER, PEM, hex, or base64, or raw 64-byte big-endian X || Y).
    #[argh(option)]
    pub ec_public_key: String,

    /// path to ML-DSA-44 public key file (raw, SPKI, PEM, hex, or base64).
    #[argh(option)]
    pub mldsa_public_key: String,

    /// path to EC (P-256) signature file (DER or raw 64-byte big-endian r || s).
    #[argh(option)]
    pub ec_signature: String,

    /// path to ML-DSA-44 signature file (raw, PEM, hex, or base64).
    #[argh(option)]
    pub mldsa_signature: String,

    /// expected SHA2-256 hash of the target RoT OTP key material (hex string).
    #[argh(option)]
    pub expected_otp_fingerprint: Option<String>,
}

pub fn handle_krr(args: KrrArgs) -> Result<String> {
    match args.command {
        KrrCommands::Build(build_args) => handle_build(build_args),
        KrrCommands::Sign(sig_args) => handle_sign(sig_args),
    }
}

pub fn handle_build(args: BuildArgs) -> Result<String> {
    let unsigned = RecordBuilder::from_json_file(&args.config)
        .context("Failed to load build config")?
        .allow_test_keys(args.allow_test_keys)
        .build_unsigned()
        .context("Failed to build record")?;

    match args.out.as_deref() {
        Some(path) => {
            std::fs::write(path, unsigned.as_bytes())
                .with_context(|| format!("Failed to write {path}"))?;
            Ok(format!(
                "Key rotation record successfully written to {path}"
            ))
        }
        None => inspect_file(unsigned.as_bytes()).context("Failed to inspect built record"),
    }
}

pub fn handle_inspect(args: InspectArgs) -> Result<String> {
    let record_bytes =
        std::fs::read(&args.file).with_context(|| format!("Failed to read {}", args.file))?;
    inspect_file(&record_bytes).with_context(|| format!("Failed to inspect {}", args.file))
}

pub fn handle_sign(args: SignArgs) -> Result<String> {
    let mut builder = SignedRecordBuilder::from_unsigned_file(&args.record)
        .context("Failed to load unsigned record")?;

    if let Some(hex) = &args.expected_otp_fingerprint {
        builder = builder.expect_otp_fingerprint(parse_digest32("Expected OTP fingerprint", hex)?);
    }

    let signed = builder
        // Key rotation records are only ever countersigned by the RoT rotation
        // authority, so the signing key domain is fixed rather than selectable.
        .add_hybrid_signature_files(
            crypto_rust_proto::KeyDomain::Rotr,
            HybridSignatureFiles {
                ec_public_key: Path::new(&args.ec_public_key),
                mldsa_public_key: Path::new(&args.mldsa_public_key),
                ec_signature: Path::new(&args.ec_signature),
                mldsa_signature: Path::new(&args.mldsa_signature),
            },
        )
        .context("Failed to attach hybrid signature")?
        .build()
        .context("Failed to sign record")?;

    let report = match args.out.as_deref() {
        Some(path) => {
            std::fs::write(path, signed.as_bytes())
                .with_context(|| format!("Failed to write {path}"))?;
            format!("Signed key rotation record successfully written to {path}")
        }
        None => inspect_file(signed.as_bytes()).context("Failed to inspect built record")?,
    };
    let fingerprint = signed
        .otp_fingerprint()
        .map(|fp| format!("\n  Target RoT OTP FP  : {}", fp))
        .unwrap_or_default();

    Ok(format!(
        "{}\n  Unsigned Body Size : {} bytes\n  Total Signed Size  : {} bytes{}",
        report,
        signed.unsigned_size(),
        signed.signed_size(),
        fingerprint,
    ))
}

#[derive(FromArgs, Debug, Clone, PartialEq, Eq)]
#[argh(subcommand, name = "imgdesc")]
/// ImageDescriptor 2.0 (IMGD / IMGC) commands.
pub struct ImgDescArgs {
    #[argh(subcommand)]
    pub command: ImgDescCommands,
}

#[derive(FromArgs, Debug, Clone, PartialEq, Eq)]
#[argh(subcommand)]
pub enum ImgDescCommands {
    Prepare(ImgDescPrepareArgs),
}

#[derive(FromArgs, Debug, Clone, PartialEq, Eq)]
#[argh(subcommand, name = "prepare")]
/// Build an unsigned ImageDescriptor (IMGD), optional composed image, SHA-256/SHA-384 digests, and 64-byte ML-DSA mu.
pub struct ImgDescPrepareArgs {
    /// path to the JSON layout configuration file.
    #[argh(positional)]
    pub config: String,

    /// output unsigned descriptor file path (.unsigned).
    #[argh(option, short = 'o')]
    pub out: Option<String>,

    /// optional base flash image file path to compose regions into.
    #[argh(option)]
    pub image: Option<String>,

    /// optional output path for the composed flash image (with 0xFF in descriptor region).
    #[argh(option)]
    pub out_image: Option<String>,

    /// optional output path for the 32-byte SHA-256(IMGD) digest.
    #[argh(option)]
    pub out_digest: Option<String>,

    /// optional output path for the 48-byte SHA-384(IMGD) digest (for offline ECDSA P-384 signing or SHA-384 IDDG).
    #[argh(option)]
    pub out_sha384_digest: Option<String>,

    /// optional path to ML-DSA-44 public key file to compute 64-byte FIPS 204 Pure ML-DSA-44 mu over raw IMGD bytes.
    #[argh(option)]
    pub mldsa_public_key: Option<String>,

    /// optional output path for the 64-byte ML-DSA-44 mu message representative.
    #[argh(option)]
    pub out_mldsa_mu: Option<String>,

    /// optional primary descriptor offset alignment in bytes (default 0x10000 = 64 KiB).
    #[argh(option)]
    pub descriptor_alignment: Option<String>,

    /// optional region offset and size alignment in bytes (default 0x1000 = 4 KiB).
    #[argh(option)]
    pub region_alignment: Option<String>,

    /// optional write_protect region alignment in bytes (default 0x10000 = 64 KiB).
    #[argh(option)]
    pub write_protect_alignment: Option<String>,

    /// optional maximum IMGD byte size limit (unconstrained by default; e.g. 2048 for Earl Grey).
    #[argh(option)]
    pub max_imgd_size: Option<String>,

    /// allow non-ASCII 8-byte values in image_vendor, image_family, and region names.
    #[argh(switch)]
    pub allow_non_ascii_names: bool,
}

pub fn handle_imgdesc(args: ImgDescArgs) -> Result<String> {
    match args.command {
        ImgDescCommands::Prepare(prep_args) => handle_imgdesc_prepare(prep_args),
    }
}

fn parse_alignment_arg(flag: &str, raw: &str) -> Result<u32> {
    let val = NumberOrHex::parse_str(raw).with_context(|| format!("Invalid {flag}"))?;
    ensure!(
        val >= 4 && val.is_power_of_two(),
        "Invalid {flag}: {raw} (must be a power of two >= 4 bytes)"
    );
    Ok(val)
}

fn apply_cli_validation_overrides(
    mut builder: ImgDescBuilder,
    descriptor_alignment: Option<&str>,
    region_alignment: Option<&str>,
    write_protect_alignment: Option<&str>,
    max_imgd_size: Option<&str>,
    allow_non_ascii_names: bool,
) -> Result<ImgDescBuilder> {
    if let Some(s) = descriptor_alignment {
        builder = builder.descriptor_alignment(parse_alignment_arg("--descriptor-alignment", s)?);
    }
    if let Some(s) = region_alignment {
        builder = builder.region_alignment(parse_alignment_arg("--region-alignment", s)?);
    }
    if let Some(s) = write_protect_alignment {
        builder =
            builder.write_protect_alignment(parse_alignment_arg("--write-protect-alignment", s)?);
    }
    if let Some(s) = max_imgd_size {
        builder =
            builder.max_imgd_size(NumberOrHex::parse_str(s).context("Invalid --max-imgd-size")?);
    }
    if allow_non_ascii_names {
        builder = builder.allow_non_ascii_names(true);
    }
    Ok(builder)
}

pub fn handle_imgdesc_prepare(args: ImgDescPrepareArgs) -> Result<String> {
    ensure!(
        !(args.mldsa_public_key.is_some() && args.out_mldsa_mu.is_none()),
        "--mldsa-public-key requires --out-mldsa-mu"
    );
    let mldsa_pk = if args.out_mldsa_mu.is_some() {
        let pk_path = args
            .mldsa_public_key
            .as_deref()
            .context("--out-mldsa-mu requires --mldsa-public-key")?;
        let pk_raw = std::fs::read(pk_path)
            .with_context(|| format!("Failed to read ML-DSA public key {pk_path}"))?;
        Some(parse_mldsa44_public_key(&pk_raw)?)
    } else {
        None
    };

    let base_image = match &args.image {
        Some(p) => Some(std::fs::read(p).with_context(|| format!("Failed to read image {p}"))?),
        None => None,
    };
    let builder = apply_cli_validation_overrides(
        ImgDescBuilder::from_file(&args.config).context("Failed to load imgdesc config")?,
        args.descriptor_alignment.as_deref(),
        args.region_alignment.as_deref(),
        args.write_protect_alignment.as_deref(),
        args.max_imgd_size.as_deref(),
        args.allow_non_ascii_names,
    )?;
    let prepared = builder
        .skip_prebuilt_signatures(true)
        .prepare(base_image.as_deref(), args.out_image.is_some())
        .context("Failed to prepare unsigned ImageDescriptor")?;

    let composed_to_write = if args.out_image.is_some() {
        Some(
            prepared
                .composed_image
                .as_ref()
                .context("No composed image available")?,
        )
    } else {
        None
    };
    let mldsa_mu = match &mldsa_pk {
        Some(pk) => Some(prepared.unsigned.mldsa44_mu(pk)?),
        None => None,
    };

    if let (Some(out_img_path), Some(img)) = (&args.out_image, composed_to_write) {
        std::fs::write(out_img_path, img)
            .with_context(|| format!("Failed to write composed image to {out_img_path}"))?;
    }

    if let Some(digest_path) = &args.out_digest {
        std::fs::write(digest_path, prepared.unsigned.imgd_digest())
            .with_context(|| format!("Failed to write SHA-256(IMGD) digest to {digest_path}"))?;
    }

    if let Some(sha384_path) = &args.out_sha384_digest {
        std::fs::write(sha384_path, prepared.unsigned.imgd_sha384())
            .with_context(|| format!("Failed to write SHA-384(IMGD) digest to {sha384_path}"))?;
    }

    if let (Some(mu_path), Some(mu)) = (&args.out_mldsa_mu, &mldsa_mu) {
        std::fs::write(mu_path, mu)
            .with_context(|| format!("Failed to write ML-DSA mu to {mu_path}"))?;
    }

    match args.out.as_deref() {
        Some(path) => {
            std::fs::write(path, prepared.unsigned.as_bytes())
                .with_context(|| format!("Failed to write {path}"))?;
            Ok(format!(
                "Unsigned ImageDescriptor (IMGD) written to {path} ({} bytes)\n  SHA-256(IMGD): {}\n  SHA-384(IMGD): {}",
                prepared.unsigned.as_bytes().len(),
                to_hex(prepared.unsigned.imgd_digest()),
                to_hex(prepared.unsigned.imgd_sha384())
            ))
        }
        None => inspect_file(prepared.unsigned.as_bytes())
            .context("Failed to inspect prepared ImageDescriptor"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_argh_subcommand_dispatch() {
        use argh::FromArgs;

        let krr_build = KrrArgs::from_args(&["krr"], &["build", "config.json", "-o", "out.bin"])
            .expect("Failed to parse 'krr build'");
        match krr_build.command {
            KrrCommands::Build(b_args) => {
                assert_eq!(b_args.config, "config.json");
                assert_eq!(b_args.out.as_deref(), Some("out.bin"));
            }
            _ => panic!("Expected Krr Build subcommand"),
        }

        let krr_sign = KrrArgs::from_args(
            &["krr"],
            &[
                "sign",
                "in.unsigned",
                "-o",
                "out.signed",
                "--ec-public-key",
                "ec.pub",
                "--mldsa-public-key",
                "mldsa.pub",
                "--ec-signature",
                "ec.sig",
                "--mldsa-signature",
                "mldsa.sig",
            ],
        )
        .expect("Failed to parse 'krr sign'");
        match krr_sign.command {
            KrrCommands::Sign(sig_args) => {
                assert_eq!(sig_args.record, "in.unsigned");
                assert_eq!(sig_args.out.as_deref(), Some("out.signed"));
                assert_eq!(sig_args.ec_public_key, "ec.pub");
                assert_eq!(sig_args.mldsa_public_key, "mldsa.pub");
                assert_eq!(sig_args.ec_signature, "ec.sig");
                assert_eq!(sig_args.mldsa_signature, "mldsa.sig");
            }
            _ => panic!("Expected Krr Sign subcommand"),
        }

        let inspect = InspectArgs::from_args(&["inspect"], &["record.bin"])
            .expect("Failed to parse 'inspect'");
        assert_eq!(inspect.file, "record.bin");

        let imgdesc_prep = ImgDescArgs::from_args(
            &["imgdesc"],
            &[
                "prepare",
                "layout.json",
                "-o",
                "imgd.unsigned",
                "--out-digest",
                "imgd.sha256",
                "--out-sha384-digest",
                "imgd.sha384",
            ],
        )
        .expect("Failed to parse 'imgdesc prepare'");
        let ImgDescCommands::Prepare(p) = imgdesc_prep.command;
        assert_eq!(p.config, "layout.json");
        assert_eq!(p.out.as_deref(), Some("imgd.unsigned"));
        assert_eq!(p.out_digest.as_deref(), Some("imgd.sha256"));
        assert_eq!(p.out_sha384_digest.as_deref(), Some("imgd.sha384"));
    }

    #[test]
    fn test_handle_imgdesc_prepare_validates_mldsa_key_before_writing_outputs() {
        use std::sync::atomic::AtomicU64;
        use std::sync::atomic::Ordering;

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::var_os("TEST_TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(format!(
                "tlvtool_cli_prep_{}_{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
        std::fs::create_dir_all(&dir).unwrap();

        let cfg_path = dir.join("layout.json");
        std::fs::write(
            &cfg_path,
            r#"{
                "descriptor_offset": "0x00010000",
                "flash_size": "0x00020000",
                "version": {
                    "security_version": 1,
                    "image_vendor": "GOOGLE",
                    "image_family": "TESTFAM",
                    "image_domain": "PROD"
                },
                "regions": [
                    {
                        "name": "IMGDESC",
                        "offset": "0x00010000",
                        "size": "0x00010000",
                        "flags": { "write_protect": true }
                    }
                ]
            }"#,
        )
        .unwrap();

        let bad_pk_path = dir.join("bad_mldsa.pub");
        std::fs::write(&bad_pk_path, b"not-a-valid-mldsa-public-key").unwrap();

        let out_desc = dir.join("out.unsigned");
        let out_img = dir.join("out.bin");
        let out_sha256 = dir.join("out.sha256");
        let out_sha384 = dir.join("out.sha384");
        let out_mu = dir.join("out.mu");

        for mldsa_pk in [None, Some(bad_pk_path.to_string_lossy().into_owned())] {
            let err = handle_imgdesc_prepare(ImgDescPrepareArgs {
                config: cfg_path.to_string_lossy().into_owned(),
                out: Some(out_desc.to_string_lossy().into_owned()),
                image: None,
                out_image: Some(out_img.to_string_lossy().into_owned()),
                out_digest: Some(out_sha256.to_string_lossy().into_owned()),
                out_sha384_digest: Some(out_sha384.to_string_lossy().into_owned()),
                mldsa_public_key: mldsa_pk,
                out_mldsa_mu: Some(out_mu.to_string_lossy().into_owned()),
                descriptor_alignment: None,
                region_alignment: None,
                write_protect_alignment: None,
                max_imgd_size: None,
                allow_non_ascii_names: false,
            })
            .unwrap_err();
            assert!(
                !format!("{err:#}").is_empty(),
                "expected non-empty error for invalid/missing mldsa key"
            );
            for path in [&out_desc, &out_img, &out_sha256, &out_sha384, &out_mu] {
                assert!(
                    !path.exists(),
                    "partial output file must not be created on error: {}",
                    path.display()
                );
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
