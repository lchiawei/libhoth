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

use crate::bssl::ZeroizingVec;
use crate::builder::RecordBuilder;
use crate::builder::parse_digest32;
use crate::builder::parse_key_domain;
use crate::crypto::parse_mldsa44_public_key;
use crate::crypto::to_hex;
use crate::imgdesc::ImgDescBuilder;
use crate::imgdesc::LocalSoftwareSigner;
use crate::imgdesc::SignedImgDescBuilder;
use crate::imgdesc::SliceRegionHasher;
use crate::imgdesc::VerifyOptions;
use crate::imgdesc::build_detached_sigc_proto;
use crate::imgdesc::builder::MAX_IMGC_SIZE_BYTES;
use crate::imgdesc::composer::stamp_descriptor_into_image;
use crate::imgdesc::config::NumberOrHex;
use crate::imgdesc::export_imgdesc_json_config;
use crate::imgdesc::scan_flash_for_imgdesc;
use crate::imgdesc::try_extract_imgc_or_imgd_at;
use crate::imgdesc::verify_imgdesc_bytes;
use crate::inspect::inspect_file;
use crate::signature::HybridSignatureFiles;
use crate::signature::SignedRecordBuilder;
use anyhow::Context;
use anyhow::Result;
use anyhow::anyhow;
use anyhow::bail;
use anyhow::ensure;
use argh::FromArgs;
use openprot_imgdesc::DescriptorSigner;
use openprot_imgdesc::MeasurementScope;
use openprot_imgdesc::ValidationOptions;
use openprot_imgdesc::verify_all_measurements;
use openprot_tlv::TlvData;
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

    /// optional byte offset into the file where the TLV container begins (hex 0x... or decimal).
    #[argh(option)]
    pub offset: Option<String>,

    /// scan 4 KiB flash sector boundaries to locate an ImageDescriptor (IMGC / IMGD).
    #[argh(switch)]
    pub scan_flash: bool,

    /// output format: "text" (default) or "json" (reconstructable ImageDescriptor JSON config).
    #[argh(option)]
    pub format: Option<String>,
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
    ensure!(
        !(args.offset.is_some() && args.scan_flash),
        "--offset and --scan-flash cannot be used together"
    );
    let file_bytes =
        std::fs::read(&args.file).with_context(|| format!("Failed to read {}", args.file))?;
    let target_bytes: &[u8] = if let Some(off_str) = &args.offset {
        let off = usize::try_from(NumberOrHex::parse_str(off_str).context("Invalid --offset")?)
            .context("--offset exceeds platform address space")?;
        let tail = file_bytes
            .get(off..)
            .with_context(|| format!("Offset 0x{off:x} exceeds length of {}", args.file))?;
        try_extract_imgc_or_imgd_at(tail).unwrap_or(tail)
    } else if args.scan_flash {
        let (_, found) = scan_flash_for_imgdesc(&file_bytes)?;
        found
    } else {
        &file_bytes
    };

    match args.format.as_deref().unwrap_or("text") {
        "text" => {
            inspect_file(target_bytes).with_context(|| format!("Failed to inspect {}", args.file))
        }
        "json" => {
            let cfg = export_imgdesc_json_config(target_bytes)
                .with_context(|| format!("Failed to export JSON config from {}", args.file))?;
            serde_json::to_string_pretty(&cfg).context("Failed to serialize JSON config")
        }
        other => bail!("Unsupported --format '{other}'; expected 'text' or 'json'"),
    }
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
    Sign(ImgDescSignArgs),
    Attach(ImgDescAttachArgs),
    Build(Box<ImgDescBuildArgs>),
    Verify(ImgDescVerifyArgs),
}

#[derive(FromArgs, Debug, Clone, PartialEq, Eq)]
#[argh(subcommand, name = "prepare")]
/// Build an unsigned ImageDescriptor (IMGD), optional composed image, and 32-byte SHA-256(IMGD) / 64-byte ML-DSA mu.
pub struct ImgDescPrepareArgs {
    /// path to the layout configuration file (.json or .pb).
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

#[derive(FromArgs, Debug, Clone, PartialEq, Eq)]
#[argh(subcommand, name = "sign")]
/// Sign an unsigned ImageDescriptor (IMGD) and emit an IMGC or detached SIGC.
pub struct ImgDescSignArgs {
    /// path to the unsigned (or previously signed) descriptor file (.unsigned / .signed).
    #[argh(positional)]
    pub record: String,

    /// output signed ImageDescriptorContainer (IMGC) file path (.signed).
    #[argh(option, short = 'o')]
    pub out: Option<String>,

    /// optional output path for a detached SignatureContainer (SIGC) binary.
    #[argh(option)]
    pub out_sigc: Option<String>,

    /// optional path to EC (P-256) private key file (raw 32-byte scalar, SEC1, or PKCS#8 DER/PEM).
    #[argh(option)]
    pub ec_private_key: Option<String>,

    /// optional path to ML-DSA-44 private key seed file (raw 32-byte seed, PEM/hex, or PKCS#8).
    #[argh(option)]
    pub mldsa_private_key: Option<String>,

    /// optional key domain (prod, dev, test, bios_prod, bios_dev, rotr). Defaults to IMGD.VERS.image_domain.
    #[argh(option)]
    pub key_domain: Option<String>,

    /// optional flash image file to stamp the signed IMGC into.
    #[argh(option)]
    pub image: Option<String>,

    /// optional output path for the stamped flash image.
    #[argh(option)]
    pub out_image: Option<String>,

    /// allow modifying --image in place when --out-image is omitted.
    #[argh(switch)]
    pub in_place: bool,

    /// overwrite non-0xFF bytes in the target descriptor region of the flash image.
    #[argh(switch)]
    pub overwrite_descriptor: bool,

    /// skip cryptographic verification and domain checking of the generated SIGC container.
    #[argh(switch)]
    pub skip_verify: bool,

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

    /// allow SubImgDescriptor identifiers in addition to primary ImageDescriptor.
    #[argh(switch)]
    pub allow_sub_image_descriptor: bool,
}

#[derive(FromArgs, Debug, Clone, PartialEq, Eq)]
#[argh(subcommand, name = "attach")]
/// Attach external signatures or detached SIGC files to an unsigned IMGD (or existing IMGC) via TlvBuilder::add_copy.
pub struct ImgDescAttachArgs {
    /// path to the unsigned (or previously signed) descriptor file (.unsigned / .signed).
    #[argh(positional)]
    pub record: String,

    /// output signed ImageDescriptorContainer (IMGC) file path (.signed).
    #[argh(option, short = 'o')]
    pub out: Option<String>,

    /// optional path to EC (P-256) public key file (SPKI/SEC1 in DER, PEM, hex, or base64, or raw 64-byte big-endian X || Y).
    #[argh(option)]
    pub ec_public_key: Option<String>,

    /// optional path to EC (P-256) signature file (DER or raw 64-byte big-endian r || s).
    #[argh(option)]
    pub ec_signature: Option<String>,

    /// optional path to ML-DSA-44 public key file (raw, SPKI, PEM, hex, or base64).
    #[argh(option)]
    pub mldsa_public_key: Option<String>,

    /// optional path to ML-DSA-44 signature file (raw, PEM, hex, or base64).
    #[argh(option)]
    pub mldsa_signature: Option<String>,

    /// optional path(s) to detached SignatureContainer (SIGC) binary files.
    #[argh(option)]
    pub sigc: Vec<String>,

    /// optional key domain (prod, dev, test, bios_prod, bios_dev, rotr). Defaults to IMGD.VERS.image_domain.
    #[argh(option)]
    pub key_domain: Option<String>,

    /// optional flash image file to stamp the signed IMGC into.
    #[argh(option)]
    pub image: Option<String>,

    /// optional output path for the stamped flash image.
    #[argh(option)]
    pub out_image: Option<String>,

    /// allow modifying --image in place when --out-image is omitted.
    #[argh(switch)]
    pub in_place: bool,

    /// overwrite non-0xFF bytes in the target descriptor region of the flash image.
    #[argh(switch)]
    pub overwrite_descriptor: bool,

    /// skip cryptographic verification and domain checking of attached SIGC containers.
    #[argh(switch)]
    pub skip_verify: bool,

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

    /// allow SubImgDescriptor identifiers in addition to primary ImageDescriptor.
    #[argh(switch)]
    pub allow_sub_image_descriptor: bool,
}

#[derive(FromArgs, Debug, Clone, PartialEq, Eq)]
#[argh(subcommand, name = "build")]
/// Build an ImageDescriptor (IMGD) or signed ImageDescriptorContainer (IMGC) and optionally stamp into a flash image.
pub struct ImgDescBuildArgs {
    /// path to the layout configuration file (.json or .pb).
    #[argh(positional)]
    pub config: String,

    /// output descriptor file path.
    #[argh(option, short = 'o')]
    pub out: Option<String>,

    /// optional base flash image file path.
    #[argh(option)]
    pub image: Option<String>,

    /// optional output path for the stamped flash image.
    #[argh(option)]
    pub out_image: Option<String>,

    /// optional output path for the standalone descriptor.
    #[argh(option)]
    pub out_descriptor: Option<String>,

    /// overwrite non-0xFF bytes in the target descriptor region of the flash image.
    #[argh(switch)]
    pub overwrite_descriptor: bool,

    /// skip cryptographic verification and domain checking of attached SIGC containers.
    #[argh(switch)]
    pub skip_verify: bool,

    /// optional path to EC (P-256) private key file for local signing.
    #[argh(option)]
    pub ec_private_key: Option<String>,

    /// optional path to ML-DSA-44 private seed file for local signing.
    #[argh(option)]
    pub mldsa_private_key: Option<String>,

    /// optional path to EC (P-256) public key file for detached attachment (SPKI/SEC1 in DER, PEM, hex, or base64, or raw 64-byte big-endian X || Y).
    #[argh(option)]
    pub ec_public_key: Option<String>,

    /// optional path to EC (P-256) signature file for detached attachment (DER or raw 64-byte big-endian r || s).
    #[argh(option)]
    pub ec_signature: Option<String>,

    /// optional path to ML-DSA-44 public key file for detached signature attachment (raw, SPKI, PEM, hex, or base64).
    #[argh(option)]
    pub mldsa_public_key: Option<String>,

    /// optional path to ML-DSA-44 signature file for detached signature attachment (raw, PEM, hex, or base64).
    #[argh(option)]
    pub mldsa_signature: Option<String>,

    /// optional path(s) to detached SignatureContainer (SIGC) binary files.
    #[argh(option)]
    pub sigc: Vec<String>,

    /// optional key domain (prod, dev, test, bios_prod, bios_dev, rotr). Defaults to IMGD.VERS.image_domain.
    #[argh(option)]
    pub key_domain: Option<String>,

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

#[derive(FromArgs, Debug, Clone, PartialEq, Eq)]
#[argh(subcommand, name = "verify")]
/// Verify an ImageDescriptorContainer (IMGC) or full flash image structurally, cryptographically, and against region hashes / KRR.
pub struct ImgDescVerifyArgs {
    /// path to the signed IMGC file or full flash image binary.
    #[argh(positional)]
    pub file: String,

    /// optional path to the flash image file (when <file> is a standalone IMGC).
    #[argh(option)]
    pub image: Option<String>,

    /// optional byte offset of the descriptor inside <file> (hex 0x... or decimal).
    #[argh(option)]
    pub offset: Option<String>,

    /// optional path to a Key Rotation Record (KRSD / KRSL / KROT) to authorize signing keys or pin digest.
    /// Note: KRSD requires KeyDomain::ROTR signatures (use --expected-rotr-fingerprint to pin a trusted ROTR key);
    /// KRSL's hardware KMAC256 seal is NOT verified on host.
    #[argh(option)]
    pub krr: Option<String>,

    /// optional expected SHA2-256 hex fingerprint of the ROTR signing key in a KRSD file.
    #[argh(option)]
    pub expected_rotr_fingerprint: Option<String>,

    /// optional total flash size in bytes (hex 0x... or decimal) for region bounds checking.
    #[argh(option)]
    pub flash_size: Option<String>,

    /// verify only boot-critical measurement groups (!measure_deferred).
    #[argh(switch)]
    pub boot_only: bool,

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

    /// allow SubImgDescriptor identifiers in addition to primary ImageDescriptor.
    #[argh(switch)]
    pub allow_sub_image_descriptor: bool,
}

pub fn handle_imgdesc(args: ImgDescArgs) -> Result<String> {
    match args.command {
        ImgDescCommands::Prepare(prep_args) => handle_imgdesc_prepare(prep_args),
        ImgDescCommands::Sign(sign_args) => handle_imgdesc_sign(sign_args),
        ImgDescCommands::Attach(attach_args) => handle_imgdesc_attach(attach_args),
        ImgDescCommands::Build(build_args) => handle_imgdesc_build(*build_args),
        ImgDescCommands::Verify(verify_args) => handle_imgdesc_verify(verify_args),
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

    if let Some(out_img_path) = &args.out_image {
        let img = prepared
            .composed_image
            .as_ref()
            .context("No composed image available")?;
        std::fs::write(out_img_path, img)
            .with_context(|| format!("Failed to write composed image to {out_img_path}"))?;
    }

    if let Some(digest_path) = &args.out_digest {
        std::fs::write(digest_path, prepared.unsigned.imgd_digest())
            .with_context(|| format!("Failed to write SHA-256(IMGD) digest to {digest_path}"))?;
    }

    if let Some(mu_path) = &args.out_mldsa_mu {
        let pk_path = args
            .mldsa_public_key
            .as_deref()
            .context("--out-mldsa-mu requires --mldsa-public-key")?;
        let pk_raw = std::fs::read(pk_path)
            .with_context(|| format!("Failed to read ML-DSA public key {pk_path}"))?;
        let pk = parse_mldsa44_public_key(&pk_raw)?;
        let mu = prepared.unsigned.mldsa44_mu(&pk)?;
        std::fs::write(mu_path, mu)
            .with_context(|| format!("Failed to write ML-DSA mu to {mu_path}"))?;
    }

    match args.out.as_deref() {
        Some(path) => {
            std::fs::write(path, prepared.unsigned.as_bytes())
                .with_context(|| format!("Failed to write {path}"))?;
            Ok(format!(
                "Unsigned ImageDescriptor (IMGD) written to {path} ({} bytes)\n  SHA-256(IMGD): {}",
                prepared.unsigned.as_bytes().len(),
                to_hex(prepared.unsigned.imgd_digest())
            ))
        }
        None => inspect_file(prepared.unsigned.as_bytes())
            .context("Failed to inspect prepared ImageDescriptor"),
    }
}

fn read_opt_file(label: &str, path: Option<&str>) -> Result<Option<Vec<u8>>> {
    match path {
        Some(p) => {
            Ok(Some(std::fs::read(p).with_context(|| {
                format!("Failed to read {label} from {p}")
            })?))
        }
        None => Ok(None),
    }
}

fn read_opt_secret_file(label: &str, path: Option<&str>) -> Result<Option<ZeroizingVec>> {
    Ok(read_opt_file(label, path)?.map(ZeroizingVec::new))
}

fn verify_imgd_measurements_against_image(imgd_bytes: &[u8], image: &[u8]) -> Result<()> {
    let data = TlvData::overlay_bytes(imgd_bytes)
        .map_err(|_| anyhow!("Validated IMGD has invalid alignment"))?;
    let imgd = data
        .iter::<proto::imgdesc::ImageDescriptor>()
        .next()
        .context("Validated IMGD is missing root header")?;
    let hasher = SliceRegionHasher(image);
    verify_all_measurements(&imgd, &hasher, MeasurementScope::All).map_err(|e| {
        anyhow!(
            "Target --image does not match IMGD measurements (pass --skip-verify to bypass): {e:?}"
        )
    })
}

fn stamp_descriptor_cli(
    image: &mut [u8],
    descriptor_offset: u32,
    descriptor_bytes: &[u8],
    overwrite: bool,
) -> Result<()> {
    stamp_descriptor_into_image(image, descriptor_offset, descriptor_bytes, overwrite).map_err(
        |e| {
            let msg = format!("{e:#}");
            if !overwrite && msg.contains("not erased (0xFF)") {
                anyhow!("{msg}; pass --overwrite-descriptor to overwrite an existing descriptor")
            } else {
                e
            }
        },
    )
}

fn build_validation_options(
    descriptor_alignment: Option<&str>,
    region_alignment: Option<&str>,
    write_protect_alignment: Option<&str>,
    max_imgd_size: Option<&str>,
    allow_non_ascii_names: bool,
    allow_sub_image_descriptor: bool,
) -> Result<ValidationOptions> {
    let mut validation = ValidationOptions::default();
    if let Some(s) = descriptor_alignment {
        validation.descriptor_alignment = parse_alignment_arg("--descriptor-alignment", s)?;
    }
    if let Some(s) = region_alignment {
        validation.region_alignment = parse_alignment_arg("--region-alignment", s)?;
    }
    if let Some(s) = write_protect_alignment {
        validation.write_protect_alignment = parse_alignment_arg("--write-protect-alignment", s)?;
    }
    if let Some(s) = max_imgd_size {
        validation.max_imgd_bytes = Some(
            usize::try_from(NumberOrHex::parse_str(s).context("Invalid --max-imgd-size")?)
                .context("--max-imgd-size exceeds platform address space")?,
        );
    }
    if allow_non_ascii_names {
        validation.require_ascii_names = false;
    }
    if allow_sub_image_descriptor {
        validation.allow_sub_image_descriptor = true;
    }
    Ok(validation)
}

pub fn handle_imgdesc_sign(args: ImgDescSignArgs) -> Result<String> {
    ensure!(
        !(args.in_place && args.out_image.is_some()),
        "--in-place and --out-image cannot be used together"
    );
    ensure!(
        args.out_image.is_none() || args.image.is_some(),
        "--out-image requires --image"
    );
    if args.image.is_some() {
        ensure!(
            args.out_image.is_some() || args.in_place,
            "Refusing to overwrite --image in place; pass --out-image <path> or --in-place"
        );
    }
    let img_bytes = match &args.image {
        Some(img_path) => Some(
            std::fs::read(img_path).with_context(|| format!("Failed to read image {img_path}"))?,
        ),
        None => None,
    };
    let builder = SignedImgDescBuilder::from_file(&args.record)
        .with_context(|| format!("Failed to load descriptor {}", args.record))?;
    let mut validation = build_validation_options(
        args.descriptor_alignment.as_deref(),
        args.region_alignment.as_deref(),
        args.write_protect_alignment.as_deref(),
        args.max_imgd_size.as_deref(),
        args.allow_non_ascii_names,
        args.allow_sub_image_descriptor,
    )?;
    let flash_size = img_bytes
        .as_ref()
        .map(|b| u32::try_from(b.len()).context("Flash image size exceeds u32::MAX"))
        .transpose()?;
    validation = validation.with_offsets(Some(builder.unsigned().descriptor_offset()), flash_size);

    let key_domain = match &args.key_domain {
        Some(d) => parse_key_domain(d)?,
        None => builder.unsigned().default_key_domain()?,
    };
    let ec_priv = read_opt_secret_file("EC private key", args.ec_private_key.as_deref())?;
    let mldsa_priv = read_opt_secret_file("ML-DSA private key", args.mldsa_private_key.as_deref())?;

    let signer =
        LocalSoftwareSigner::from_key_bytes(key_domain, ec_priv.as_deref(), mldsa_priv.as_deref())?;

    let mut sigc_buf = vec![0u8; MAX_IMGC_SIZE_BYTES];
    let sigc_len =
        DescriptorSigner::sign_descriptor(&signer, builder.unsigned().as_bytes(), &mut sigc_buf)
            .map_err(|e| anyhow!("DescriptorSigner failed: {e}"))?;
    let sigc_bytes = sigc_buf
        .get(..sigc_len)
        .context("DescriptorSigner returned byte length exceeding output buffer")?;

    let unsigned_bytes_for_meas = builder.unsigned().as_bytes().to_vec();
    let signed = builder
        .skip_signature_verification(args.skip_verify)
        .add_raw_sigc_bytes(sigc_bytes)?
        .build_with_options(&validation)
        .map_err(|e| {
            if !args.skip_verify {
                anyhow!("{e:#} (pass --skip-verify to bypass signature verification)")
            } else {
                e
            }
        })?;

    // Validate target image measurements and perform in-memory stamping BEFORE writing
    // any output files so a stamping/hash failure leaves zero partial files on disk.
    let stamped_image = match (&args.image, img_bytes) {
        (Some(img_path), Some(mut img)) => {
            if !args.skip_verify {
                verify_imgd_measurements_against_image(&unsigned_bytes_for_meas, &img)?;
            }
            stamp_descriptor_cli(
                &mut img,
                signed.descriptor_offset(),
                signed.as_bytes(),
                args.overwrite_descriptor,
            )?;
            let out_img_path = args.out_image.as_deref().unwrap_or(img_path);
            Some((out_img_path.to_string(), img))
        }
        _ => None,
    };

    if let Some(sigc_path) = &args.out_sigc {
        std::fs::write(sigc_path, sigc_bytes)
            .with_context(|| format!("Failed to write detached SIGC to {sigc_path}"))?;
        if args.out.is_none() && stamped_image.is_none() {
            return Ok(format!(
                "Detached SignatureContainer (SIGC) written to {sigc_path} ({sigc_len} bytes)"
            ));
        }
    }

    if let Some((out_img_path, img)) = stamped_image {
        std::fs::write(&out_img_path, &img)
            .with_context(|| format!("Failed to write stamped image to {out_img_path}"))?;
    }

    match args.out.as_deref() {
        Some(path) => {
            std::fs::write(path, signed.as_bytes())
                .with_context(|| format!("Failed to write {path}"))?;
            Ok(format!(
                "Signed ImageDescriptorContainer (IMGC) written to {path} ({} bytes)\n  Unsigned IMGD Size: {} bytes\n  SHA-256(IMGD)     : {}",
                signed.signed_size(),
                signed.unsigned_size(),
                to_hex(signed.imgd_digest())
            ))
        }
        None => inspect_file(signed.as_bytes()).context("Failed to inspect signed IMGC"),
    }
}

pub fn handle_imgdesc_attach(args: ImgDescAttachArgs) -> Result<String> {
    ensure!(
        !(args.in_place && args.out_image.is_some()),
        "--in-place and --out-image cannot be used together"
    );
    ensure!(
        args.out_image.is_none() || args.image.is_some(),
        "--out-image requires --image"
    );
    if args.image.is_some() {
        ensure!(
            args.out_image.is_some() || args.in_place,
            "Refusing to overwrite --image in place; pass --out-image <path> or --in-place"
        );
    }
    let img_bytes = match &args.image {
        Some(img_path) => Some(
            std::fs::read(img_path).with_context(|| format!("Failed to read image {img_path}"))?,
        ),
        None => None,
    };
    let mut builder = SignedImgDescBuilder::from_file(&args.record)
        .with_context(|| format!("Failed to load descriptor {}", args.record))?;
    let mut validation = build_validation_options(
        args.descriptor_alignment.as_deref(),
        args.region_alignment.as_deref(),
        args.write_protect_alignment.as_deref(),
        args.max_imgd_size.as_deref(),
        args.allow_non_ascii_names,
        args.allow_sub_image_descriptor,
    )?;
    let flash_size = img_bytes
        .as_ref()
        .map(|b| u32::try_from(b.len()).context("Flash image size exceeds u32::MAX"))
        .transpose()?;
    validation = validation.with_offsets(Some(builder.unsigned().descriptor_offset()), flash_size);

    let key_domain = match &args.key_domain {
        Some(d) => parse_key_domain(d)?,
        None => builder.unsigned().default_key_domain()?,
    };

    let ec_pub = read_opt_file("EC public key", args.ec_public_key.as_deref())?;
    let ec_sig = read_opt_file("EC signature", args.ec_signature.as_deref())?;
    let mldsa_pub = read_opt_file("ML-DSA public key", args.mldsa_public_key.as_deref())?;
    let mldsa_sig = read_opt_file("ML-DSA signature", args.mldsa_signature.as_deref())?;

    if ec_pub.is_some() || ec_sig.is_some() || mldsa_pub.is_some() || mldsa_sig.is_some() {
        let sigc_proto = build_detached_sigc_proto(
            key_domain,
            ec_pub.as_deref(),
            ec_sig.as_deref(),
            mldsa_pub.as_deref(),
            mldsa_sig.as_deref(),
        )?;
        builder = builder.add_signature_container(sigc_proto);
    }

    for sigc_path in &args.sigc {
        let sigc_bytes = std::fs::read(sigc_path)
            .with_context(|| format!("Failed to read detached SIGC {sigc_path}"))?;
        builder = builder.add_raw_sigc_bytes(&sigc_bytes)?;
    }

    let unsigned_bytes_for_meas = builder.unsigned().as_bytes().to_vec();
    let signed = builder
        .skip_signature_verification(args.skip_verify)
        .build_with_options(&validation)
        .map_err(|e| {
            if !args.skip_verify {
                anyhow!("{e:#} (pass --skip-verify to bypass signature verification)")
            } else {
                e
            }
        })?;

    // Validate target image measurements and perform in-memory stamping BEFORE writing
    // any output files so a stamping/hash failure leaves zero partial files on disk.
    let stamped_image = match (&args.image, img_bytes) {
        (Some(img_path), Some(mut img)) => {
            if !args.skip_verify {
                verify_imgd_measurements_against_image(&unsigned_bytes_for_meas, &img)?;
            }
            stamp_descriptor_cli(
                &mut img,
                signed.descriptor_offset(),
                signed.as_bytes(),
                args.overwrite_descriptor,
            )?;
            let out_img_path = args.out_image.as_deref().unwrap_or(img_path);
            Some((out_img_path.to_string(), img))
        }
        _ => None,
    };

    if let Some((out_img_path, img)) = stamped_image {
        std::fs::write(&out_img_path, &img)
            .with_context(|| format!("Failed to write stamped image to {out_img_path}"))?;
    }

    match args.out.as_deref() {
        Some(path) => {
            std::fs::write(path, signed.as_bytes())
                .with_context(|| format!("Failed to write {path}"))?;
            Ok(format!(
                "Signed ImageDescriptorContainer (IMGC) written to {path} ({} bytes)\n  Unsigned IMGD Size: {} bytes\n  SHA-256(IMGD)     : {}",
                signed.signed_size(),
                signed.unsigned_size(),
                to_hex(signed.imgd_digest())
            ))
        }
        None => inspect_file(signed.as_bytes()).context("Failed to inspect signed IMGC"),
    }
}

pub fn handle_imgdesc_build(args: ImgDescBuildArgs) -> Result<String> {
    ensure!(
        !(args.image.is_some()
            && args.out_descriptor.is_some()
            && args.out.is_some()
            && args.out_image.is_none()),
        "Ambiguous output flags: use --out-image <path> for the stamped flash image and -o / --out-descriptor for the descriptor"
    );
    let base_image = match &args.image {
        Some(p) => Some(std::fs::read(p).with_context(|| format!("Failed to read image {p}"))?),
        None => None,
    };
    let want_image = args.out_image.is_some() || args.image.is_some();
    let builder = apply_cli_validation_overrides(
        ImgDescBuilder::from_file(&args.config).context("Failed to load imgdesc config")?,
        args.descriptor_alignment.as_deref(),
        args.region_alignment.as_deref(),
        args.write_protect_alignment.as_deref(),
        args.max_imgd_size.as_deref(),
        args.allow_non_ascii_names,
    )?;
    let mut prepared = builder
        .skip_signature_verification(args.skip_verify)
        .prepare(base_image.as_deref(), want_image)
        .context("Failed to build ImageDescriptor")?;

    let ec_priv = read_opt_secret_file("EC private key", args.ec_private_key.as_deref())?;
    let mldsa_priv = read_opt_secret_file("ML-DSA private key", args.mldsa_private_key.as_deref())?;
    let ec_pub = read_opt_file("EC public key", args.ec_public_key.as_deref())?;
    let ec_sig = read_opt_file("EC signature", args.ec_signature.as_deref())?;
    let mldsa_pub = read_opt_file("ML-DSA public key", args.mldsa_public_key.as_deref())?;
    let mldsa_sig = read_opt_file("ML-DSA signature", args.mldsa_signature.as_deref())?;

    let has_cli_sigs = ec_priv.is_some()
        || mldsa_priv.is_some()
        || ec_pub.is_some()
        || ec_sig.is_some()
        || mldsa_pub.is_some()
        || mldsa_sig.is_some()
        || !args.sigc.is_empty();

    let desc_bytes: Vec<u8> = if has_cli_sigs {
        let mut sb = match &prepared.prebuilt_signed {
            Some(pre) => SignedImgDescBuilder::from_bytes(pre.as_bytes())?,
            None => SignedImgDescBuilder::new(prepared.unsigned.clone()),
        };
        let key_domain = match &args.key_domain {
            Some(d) => parse_key_domain(d)?,
            None => sb.unsigned().default_key_domain()?,
        };
        if ec_priv.is_some() || mldsa_priv.is_some() {
            let signer = LocalSoftwareSigner::from_key_bytes(
                key_domain,
                ec_priv.as_deref(),
                mldsa_priv.as_deref(),
            )?;
            sb = sb.add_signature_with_signer(&signer)?;
        }
        if ec_pub.is_some() || ec_sig.is_some() || mldsa_pub.is_some() || mldsa_sig.is_some() {
            let sigc_proto = build_detached_sigc_proto(
                key_domain,
                ec_pub.as_deref(),
                ec_sig.as_deref(),
                mldsa_pub.as_deref(),
                mldsa_sig.as_deref(),
            )?;
            sb = sb.add_signature_container(sigc_proto);
        }
        for sigc_path in &args.sigc {
            let sigc_bytes = std::fs::read(sigc_path)
                .with_context(|| format!("Failed to read detached SIGC {sigc_path}"))?;
            sb = sb.add_raw_sigc_bytes(&sigc_bytes)?;
        }
        let mut build_opts = prepared.config.validation_options();
        if build_opts.flash_size.is_none()
            && let Some(img) = &prepared.composed_image
        {
            build_opts.flash_size =
                Some(u32::try_from(img.len()).context("Flash image size exceeds u32::MAX")?);
        }
        sb.skip_signature_verification(args.skip_verify)
            .build_with_options(&build_opts)
            .map_err(|e| {
                if !args.skip_verify {
                    anyhow!("{e:#} (pass --skip-verify to bypass signature verification)")
                } else {
                    e
                }
            })?
            .to_bytes()
    } else if let Some(signed) = &prepared.prebuilt_signed {
        signed.as_bytes().to_vec()
    } else {
        prepared.unsigned.as_bytes().to_vec()
    };

    if args.out_image.is_some()
        && let Some(img) = &mut prepared.composed_image
    {
        stamp_descriptor_cli(
            img,
            prepared.unsigned.descriptor_offset(),
            &desc_bytes,
            args.overwrite_descriptor,
        )?;
    }

    if let Some(out_desc_path) = &args.out_descriptor {
        std::fs::write(out_desc_path, &desc_bytes)
            .with_context(|| format!("Failed to write descriptor to {out_desc_path}"))?;
    }

    if let Some(out_img_path) = &args.out_image {
        let img = prepared
            .composed_image
            .as_ref()
            .context("No flash image available to write to --out-image")?;
        std::fs::write(out_img_path, img)
            .with_context(|| format!("Failed to write flash image to {out_img_path}"))?;
    }

    match args.out.as_deref() {
        Some(path) => {
            std::fs::write(path, &desc_bytes).with_context(|| format!("Failed to write {path}"))?;
            Ok(format!(
                "ImageDescriptor successfully written to {path} ({} bytes)\n  SHA-256(IMGD): {}",
                desc_bytes.len(),
                to_hex(prepared.unsigned.imgd_digest())
            ))
        }
        None => inspect_file(&desc_bytes).context("Failed to inspect built ImageDescriptor"),
    }
}

pub fn handle_imgdesc_verify(args: ImgDescVerifyArgs) -> Result<String> {
    let file_bytes =
        std::fs::read(&args.file).with_context(|| format!("Failed to read {}", args.file))?;
    let image_bytes = read_opt_file("flash image", args.image.as_deref())?;
    let krr_bytes = read_opt_file("KRR", args.krr.as_deref())?;
    let expected_rotr_fingerprint = match &args.expected_rotr_fingerprint {
        Some(hex) => Some(parse_digest32("Expected ROTR fingerprint", hex)?),
        None => None,
    };
    let offset = match &args.offset {
        Some(s) => Some(NumberOrHex::parse_str(s).context("Invalid --offset")?),
        None => None,
    };
    let flash_size = match &args.flash_size {
        Some(s) => Some(NumberOrHex::parse_str(s).context("Invalid --flash-size")?),
        None => None,
    };

    let validation = build_validation_options(
        args.descriptor_alignment.as_deref(),
        args.region_alignment.as_deref(),
        args.write_protect_alignment.as_deref(),
        args.max_imgd_size.as_deref(),
        args.allow_non_ascii_names,
        args.allow_sub_image_descriptor,
    )?;

    let report = verify_imgdesc_bytes(&VerifyOptions {
        file_bytes: &file_bytes,
        image_bytes: image_bytes.as_deref(),
        krr_bytes: krr_bytes.as_deref(),
        expected_rotr_fingerprint,
        offset,
        flash_size,
        boot_only: args.boot_only,
        validation,
    })?;
    Ok(report.to_string())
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
    }
}
