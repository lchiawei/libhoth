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
use crate::crypto::parse_mldsa44_public_key;
use crate::crypto::to_hex;
use crate::imgdesc::ImgDescBuilder;
use crate::imgdesc::ImgDescError;
use crate::imgdesc::ImgDescSignAlg;
use crate::imgdesc::LocalSoftwareSigner;
use crate::imgdesc::SignedImgDescBuilder;
use crate::imgdesc::SliceRegionHasher;
use crate::imgdesc::VerifyOptions;
use crate::imgdesc::build_detached_sigc_proto_for_alg;
use crate::imgdesc::builder::MAX_IMGC_SIZE_BYTES;
use crate::imgdesc::composer::stamp_descriptor_into_image;
use crate::imgdesc::config::NumberOrHex;
use crate::imgdesc::export_imgdesc_json_config;
use crate::imgdesc::parse_key_domain;
use crate::imgdesc::scan_flash_for_imgdesc;
use crate::imgdesc::try_extract_imgc_or_imgd_at;
use crate::imgdesc::verify_imgdesc_bytes;
use crate::imgdesc::with_aligned_tlv_bytes;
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

#[derive(FromArgs, Debug, Clone, PartialEq, Eq)]
#[argh(subcommand, name = "sign")]
/// Sign an unsigned ImageDescriptor (IMGD) with M4P3 (P-384 + ML-DSA-44) or ML44 and emit an IMGC or detached SIGC.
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

    /// optional signature algorithm: "m4p3" (Hybrid P-384 + ML-DSA-44) or "ml44" (Pure ML-DSA-44). Inferred from key flags when omitted.
    #[argh(option)]
    pub alg: Option<String>,

    /// optional path to EC (P-384) private key file (raw 48-byte big-endian scalar, SEC1, or PKCS#8 DER/PEM).
    #[argh(option)]
    pub ec_private_key: Option<String>,

    /// optional path to ML-DSA-44 private key seed file (raw 32-byte seed, PEM/hex, or PKCS#8).
    #[argh(option)]
    pub mldsa_private_key: Option<String>,

    /// optional key domain (prod, dev, test, bios_prod, bios_dev, rotr, authz_cmd). Defaults to IMGD.VERS.image_domain.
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

    /// skip cryptographic signature verification and key-domain checks of the generated SIGC container (IMGD structure and --image measurement checks still run).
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
/// Attach external M4P3 (P-384 + ML-DSA-44) / ML44 signatures or detached SIGC files to an unsigned IMGD (or existing IMGC).
pub struct ImgDescAttachArgs {
    /// path to the unsigned (or previously signed) descriptor file (.unsigned / .signed).
    #[argh(positional)]
    pub record: String,

    /// output signed ImageDescriptorContainer (IMGC) file path (.signed).
    #[argh(option, short = 'o')]
    pub out: Option<String>,

    /// optional signature algorithm: "m4p3" (Hybrid P-384 + ML-DSA-44) or "ml44" (Pure ML-DSA-44). Inferred from key flags when omitted.
    #[argh(option)]
    pub alg: Option<String>,

    /// optional path to EC (P-384) public key file (SPKI/SEC1 in DER, PEM, hex, or base64, or raw 96-byte big-endian X || Y).
    #[argh(option)]
    pub ec_public_key: Option<String>,

    /// optional path to EC (P-384) signature file (DER or raw 96-byte big-endian r || s).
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

    /// optional key domain (prod, dev, test, bios_prod, bios_dev, rotr, authz_cmd). Defaults to IMGD.VERS.image_domain.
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

    /// skip cryptographic signature verification and key-domain checks of attached SIGC containers (IMGD structure and --image measurement checks still run).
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
    /// path to the JSON layout configuration file.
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

    /// skip cryptographic signature verification and key-domain checks of attached SIGC containers (IMGD structure and measurement checks still run).
    #[argh(switch)]
    pub skip_verify: bool,

    /// optional signature algorithm: "m4p3" (Hybrid P-384 + ML-DSA-44) or "ml44" (Pure ML-DSA-44). Inferred from key flags when omitted.
    #[argh(option)]
    pub alg: Option<String>,

    /// optional path to EC (P-384) private key file for local signing (raw 48-byte big-endian scalar, SEC1, or PKCS#8 DER/PEM).
    #[argh(option)]
    pub ec_private_key: Option<String>,

    /// optional path to ML-DSA-44 private seed file for local signing (raw 32-byte seed, PEM/hex, or PKCS#8).
    #[argh(option)]
    pub mldsa_private_key: Option<String>,

    /// optional path to EC (P-384) public key file for detached attachment (SPKI/SEC1 in DER, PEM, hex, or base64, or raw 96-byte big-endian X || Y).
    #[argh(option)]
    pub ec_public_key: Option<String>,

    /// optional path to EC (P-384) signature file for detached attachment (DER or raw 96-byte big-endian r || s).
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

    /// optional key domain (prod, dev, test, bios_prod, bios_dev, rotr, authz_cmd). Defaults to IMGD.VERS.image_domain.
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
    with_aligned_tlv_bytes(imgd_bytes, |aligned| {
        let data = TlvData::overlay_bytes(aligned)
            .map_err(|_| ImgDescError::Tlv("Validated IMGD has invalid alignment".to_string()))?;
        let imgd = data
            .iter::<proto::imgdesc::ImageDescriptor>()
            .next()
            .ok_or_else(|| {
                ImgDescError::Tlv("Validated IMGD is missing root header".to_string())
            })?;
        let hasher = SliceRegionHasher(image);
        let _ = verify_all_measurements(&imgd, &hasher, MeasurementScope::All)
            .map_err(ImgDescError::Validation)?;
        Ok(())
    })
    .context("Target --image does not match IMGD measurements")
}

fn stamp_descriptor_cli(
    image: &mut [u8],
    descriptor_offset: u32,
    descriptor_bytes: &[u8],
    overwrite: bool,
) -> Result<()> {
    stamp_descriptor_into_image(image, descriptor_offset, descriptor_bytes, overwrite).map_err(
        |e| match e {
            ImgDescError::RegionNotErased { .. } if !overwrite => {
                anyhow!("{e}; pass --overwrite-descriptor to overwrite an existing descriptor")
            }
            other => other.into(),
        },
    )
}

fn map_build_signature_error(err: ImgDescError, skip_verify: bool) -> anyhow::Error {
    match err {
        ImgDescError::SignatureVerificationFailed(inner) if !skip_verify => {
            anyhow!(
                "{} (pass --skip-verify to bypass signature verification)",
                ImgDescError::SignatureVerificationFailed(inner)
            )
        }
        other => other.into(),
    }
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

struct SignedImgDescCliCommon<'a> {
    record: &'a str,
    out: Option<&'a str>,
    alg: Option<&'a str>,
    key_domain: Option<&'a str>,
    image: Option<&'a str>,
    out_image: Option<&'a str>,
    in_place: bool,
    overwrite_descriptor: bool,
    skip_verify: bool,
    descriptor_alignment: Option<&'a str>,
    region_alignment: Option<&'a str>,
    write_protect_alignment: Option<&'a str>,
    max_imgd_size: Option<&'a str>,
    allow_non_ascii_names: bool,
    allow_sub_image_descriptor: bool,
}

struct PreparedSignedImgDescContext {
    alg: Option<ImgDescSignAlg>,
    img_bytes: Option<Vec<u8>>,
    builder: SignedImgDescBuilder,
    validation: ValidationOptions,
    key_domain: crypto_rust_proto::KeyDomain,
}

fn prepare_signed_imgdesc_context(
    common: &SignedImgDescCliCommon<'_>,
) -> Result<PreparedSignedImgDescContext> {
    ensure!(
        !(common.in_place && common.out_image.is_some()),
        "--in-place and --out-image cannot be used together"
    );
    ensure!(
        common.out_image.is_none() || common.image.is_some(),
        "--out-image requires --image"
    );
    ensure!(
        !common.overwrite_descriptor || common.out_image.is_some() || common.in_place,
        "--overwrite-descriptor requires --out-image or --in-place"
    );
    if common.image.is_some() {
        ensure!(
            common.out_image.is_some() || common.in_place,
            "Refusing to overwrite --image in place; pass --out-image <path> or --in-place"
        );
    }
    let alg = common.alg.map(ImgDescSignAlg::parse_str).transpose()?;
    let img_bytes = match common.image {
        Some(img_path) => Some(
            std::fs::read(img_path).with_context(|| format!("Failed to read image {img_path}"))?,
        ),
        None => None,
    };
    let builder = SignedImgDescBuilder::from_file(common.record)
        .with_context(|| format!("Failed to load descriptor {}", common.record))?;
    let mut validation = build_validation_options(
        common.descriptor_alignment,
        common.region_alignment,
        common.write_protect_alignment,
        common.max_imgd_size,
        common.allow_non_ascii_names,
        common.allow_sub_image_descriptor,
    )?;
    let flash_size = img_bytes
        .as_ref()
        .map(|b| u32::try_from(b.len()).context("Flash image size exceeds u32::MAX"))
        .transpose()?;
    validation = validation.with_offsets(Some(builder.unsigned().descriptor_offset()), flash_size);

    let key_domain = match common.key_domain {
        Some(d) => parse_key_domain(d)?,
        None => builder.unsigned().default_key_domain()?,
    };
    Ok(PreparedSignedImgDescContext {
        alg,
        img_bytes,
        builder,
        validation,
        key_domain,
    })
}

fn finalize_and_write_signed_imgdesc(
    common: &SignedImgDescCliCommon<'_>,
    builder: SignedImgDescBuilder,
    validation: &ValidationOptions,
    img_bytes: Option<Vec<u8>>,
    detached_sigc: Option<(&str, &[u8])>,
) -> Result<String> {
    let unsigned_bytes_for_meas = builder.unsigned().as_bytes().to_vec();
    let signed = builder
        .skip_signature_verification(common.skip_verify)
        .build_with_options(validation)
        .map_err(|e| map_build_signature_error(e, common.skip_verify))?;

    // Always verify target image measurements and perform in-memory stamping BEFORE writing
    // any output files so a stamping/hash failure leaves zero partial files on disk (even
    // when --skip-verify bypasses signature verification).
    let stamped_image = match (common.image, img_bytes) {
        (Some(img_path), Some(mut img)) => {
            verify_imgd_measurements_against_image(&unsigned_bytes_for_meas, &img)?;
            stamp_descriptor_cli(
                &mut img,
                signed.descriptor_offset(),
                signed.as_bytes(),
                common.overwrite_descriptor,
            )?;
            let out_img_path = common.out_image.unwrap_or(img_path);
            Some((out_img_path.to_string(), img))
        }
        _ => None,
    };

    if let Some((sigc_path, sigc_bytes)) = detached_sigc {
        std::fs::write(sigc_path, sigc_bytes)
            .with_context(|| format!("Failed to write detached SIGC to {sigc_path}"))?;
        if common.out.is_none() && stamped_image.is_none() {
            return Ok(format!(
                "Detached SignatureContainer (SIGC) written to {sigc_path} ({} bytes)",
                sigc_bytes.len()
            ));
        }
    }

    if let Some((out_img_path, img)) = stamped_image {
        std::fs::write(&out_img_path, &img)
            .with_context(|| format!("Failed to write stamped image to {out_img_path}"))?;
    }

    match common.out {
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

pub fn handle_imgdesc_sign(args: ImgDescSignArgs) -> Result<String> {
    let common = SignedImgDescCliCommon {
        record: &args.record,
        out: args.out.as_deref(),
        alg: args.alg.as_deref(),
        key_domain: args.key_domain.as_deref(),
        image: args.image.as_deref(),
        out_image: args.out_image.as_deref(),
        in_place: args.in_place,
        overwrite_descriptor: args.overwrite_descriptor,
        skip_verify: args.skip_verify,
        descriptor_alignment: args.descriptor_alignment.as_deref(),
        region_alignment: args.region_alignment.as_deref(),
        write_protect_alignment: args.write_protect_alignment.as_deref(),
        max_imgd_size: args.max_imgd_size.as_deref(),
        allow_non_ascii_names: args.allow_non_ascii_names,
        allow_sub_image_descriptor: args.allow_sub_image_descriptor,
    };
    let ctx = prepare_signed_imgdesc_context(&common)?;

    let ec_priv = read_opt_secret_file("EC P-384 private key", args.ec_private_key.as_deref())?;
    let mldsa_priv =
        read_opt_secret_file("ML-DSA-44 private key", args.mldsa_private_key.as_deref())?;
    let signer = LocalSoftwareSigner::from_key_bytes_for_alg(
        ctx.key_domain,
        ctx.alg,
        ec_priv.as_deref(),
        mldsa_priv.as_deref(),
    )?;

    let mut sigc_buf = vec![0u8; MAX_IMGC_SIZE_BYTES];
    let sigc_len = DescriptorSigner::sign_descriptor(
        &signer,
        ctx.builder.unsigned().as_bytes(),
        &mut sigc_buf,
    )
    .map_err(|e| anyhow!("DescriptorSigner failed: {e}"))?;
    let sigc_bytes = sigc_buf
        .get(..sigc_len)
        .context("DescriptorSigner returned byte length exceeding output buffer")?;

    let builder = ctx.builder.add_raw_sigc_bytes(sigc_bytes)?;
    let detached = args.out_sigc.as_deref().map(|p| (p, sigc_bytes));
    finalize_and_write_signed_imgdesc(&common, builder, &ctx.validation, ctx.img_bytes, detached)
}

pub fn handle_imgdesc_attach(args: ImgDescAttachArgs) -> Result<String> {
    let common = SignedImgDescCliCommon {
        record: &args.record,
        out: args.out.as_deref(),
        alg: args.alg.as_deref(),
        key_domain: args.key_domain.as_deref(),
        image: args.image.as_deref(),
        out_image: args.out_image.as_deref(),
        in_place: args.in_place,
        overwrite_descriptor: args.overwrite_descriptor,
        skip_verify: args.skip_verify,
        descriptor_alignment: args.descriptor_alignment.as_deref(),
        region_alignment: args.region_alignment.as_deref(),
        write_protect_alignment: args.write_protect_alignment.as_deref(),
        max_imgd_size: args.max_imgd_size.as_deref(),
        allow_non_ascii_names: args.allow_non_ascii_names,
        allow_sub_image_descriptor: args.allow_sub_image_descriptor,
    };
    let mut ctx = prepare_signed_imgdesc_context(&common)?;

    let ec_pub = read_opt_file("EC P-384 public key", args.ec_public_key.as_deref())?;
    let ec_sig = read_opt_file("EC P-384 signature", args.ec_signature.as_deref())?;
    let mldsa_pub = read_opt_file("ML-DSA-44 public key", args.mldsa_public_key.as_deref())?;
    let mldsa_sig = read_opt_file("ML-DSA-44 signature", args.mldsa_signature.as_deref())?;

    let has_detached_parts =
        ec_pub.is_some() || ec_sig.is_some() || mldsa_pub.is_some() || mldsa_sig.is_some();
    if has_detached_parts || ctx.alg.is_some() {
        ensure!(
            has_detached_parts,
            "--alg requires detached key and signature options (cannot be used with --sigc alone)"
        );
        let sigc_proto = build_detached_sigc_proto_for_alg(
            ctx.key_domain,
            ctx.alg,
            ec_pub.as_deref(),
            ec_sig.as_deref(),
            mldsa_pub.as_deref(),
            mldsa_sig.as_deref(),
        )?;
        ctx.builder = ctx.builder.add_signature_container(sigc_proto);
    }

    for sigc_path in &args.sigc {
        let sigc_bytes = std::fs::read(sigc_path)
            .with_context(|| format!("Failed to read detached SIGC {sigc_path}"))?;
        ctx.builder = ctx.builder.add_raw_sigc_bytes(&sigc_bytes)?;
    }

    finalize_and_write_signed_imgdesc(&common, ctx.builder, &ctx.validation, ctx.img_bytes, None)
}

pub fn handle_imgdesc_build(args: ImgDescBuildArgs) -> Result<String> {
    ensure!(
        args.image.is_none() || args.out_image.is_some(),
        "--image requires --out-image (use 'imgdesc prepare' to compute digests from --image without writing a stamped flash image)"
    );
    ensure!(
        !args.overwrite_descriptor || args.out_image.is_some(),
        "--overwrite-descriptor requires --out-image"
    );
    let alg = args
        .alg
        .as_deref()
        .map(ImgDescSignAlg::parse_str)
        .transpose()?;
    let base_image = match &args.image {
        Some(p) => Some(std::fs::read(p).with_context(|| format!("Failed to read image {p}"))?),
        None => None,
    };
    let want_image = args.out_image.is_some();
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
        .map_err(|e| map_build_signature_error(e, args.skip_verify))
        .context("Failed to build ImageDescriptor")?;

    let ec_priv = read_opt_secret_file("EC P-384 private key", args.ec_private_key.as_deref())?;
    let mldsa_priv =
        read_opt_secret_file("ML-DSA-44 private key", args.mldsa_private_key.as_deref())?;
    let ec_pub = read_opt_file("EC P-384 public key", args.ec_public_key.as_deref())?;
    let ec_sig = read_opt_file("EC P-384 signature", args.ec_signature.as_deref())?;
    let mldsa_pub = read_opt_file("ML-DSA-44 public key", args.mldsa_public_key.as_deref())?;
    let mldsa_sig = read_opt_file("ML-DSA-44 signature", args.mldsa_signature.as_deref())?;

    let has_local_keys = ec_priv.is_some() || mldsa_priv.is_some();
    let has_detached_parts =
        ec_pub.is_some() || ec_sig.is_some() || mldsa_pub.is_some() || mldsa_sig.is_some();
    if alg.is_some() {
        ensure!(
            has_local_keys || has_detached_parts,
            "--alg requires local signing keys or detached key and signature options"
        );
    }

    let has_cli_sigs = has_local_keys || has_detached_parts || !args.sigc.is_empty();

    let desc_bytes: Vec<u8> = if has_cli_sigs {
        let mut sb = match &prepared.prebuilt_signed {
            Some(pre) => SignedImgDescBuilder::from_bytes(pre.as_bytes())?,
            None => SignedImgDescBuilder::new(prepared.unsigned.clone()),
        };
        let key_domain = match &args.key_domain {
            Some(d) => parse_key_domain(d)?,
            None => sb.unsigned().default_key_domain()?,
        };
        if has_local_keys {
            let signer = LocalSoftwareSigner::from_key_bytes_for_alg(
                key_domain,
                alg,
                ec_priv.as_deref(),
                mldsa_priv.as_deref(),
            )?;
            sb = sb.add_signature_with_signer(&signer)?;
        }
        if has_detached_parts {
            let sigc_proto = build_detached_sigc_proto_for_alg(
                key_domain,
                alg,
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
        let build_opts = prepared
            .config
            .validation_options_for_image(prepared.composed_image.as_deref())?;
        sb.skip_signature_verification(args.skip_verify)
            .build_with_options(&build_opts)
            .map_err(|e| map_build_signature_error(e, args.skip_verify))?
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

        let inspect = InspectArgs::from_args(
            &["inspect"],
            &["record.bin", "--scan-flash", "--format", "json"],
        )
        .expect("Failed to parse 'inspect'");
        assert_eq!(inspect.file, "record.bin");
        assert!(inspect.scan_flash);
        assert_eq!(inspect.format.as_deref(), Some("json"));

        let imgdesc_build = ImgDescArgs::from_args(
            &["imgdesc"],
            &["build", "layout.json", "--alg", "m4p3", "-o", "imgc.signed"],
        )
        .expect("Failed to parse 'imgdesc build'");
        match imgdesc_build.command {
            ImgDescCommands::Build(b) => {
                assert_eq!(b.config, "layout.json");
                assert_eq!(b.alg.as_deref(), Some("m4p3"));
                assert_eq!(b.out.as_deref(), Some("imgc.signed"));
            }
            _ => panic!("Expected ImgDesc Build subcommand"),
        }

        let imgdesc_verify =
            ImgDescArgs::from_args(&["imgdesc"], &["verify", "flash.bin", "--boot-only"])
                .expect("Failed to parse 'imgdesc verify'");
        match imgdesc_verify.command {
            ImgDescCommands::Verify(v) => {
                assert_eq!(v.file, "flash.bin");
                assert!(v.boot_only);
            }
            _ => panic!("Expected ImgDesc Verify subcommand"),
        }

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
        match imgdesc_prep.command {
            ImgDescCommands::Prepare(p) => {
                assert_eq!(p.config, "layout.json");
                assert_eq!(p.out.as_deref(), Some("imgd.unsigned"));
                assert_eq!(p.out_digest.as_deref(), Some("imgd.sha256"));
                assert_eq!(p.out_sha384_digest.as_deref(), Some("imgd.sha384"));
            }
            _ => panic!("Expected ImgDesc Prepare subcommand"),
        }

        let imgdesc_sign = ImgDescArgs::from_args(
            &["imgdesc"],
            &[
                "sign",
                "imgd.unsigned",
                "--alg",
                "m4p3",
                "--ec-private-key",
                "p384.pem",
                "--mldsa-private-key",
                "mldsa.seed",
                "-o",
                "imgc.signed",
            ],
        )
        .expect("Failed to parse 'imgdesc sign'");
        match imgdesc_sign.command {
            ImgDescCommands::Sign(s) => {
                assert_eq!(s.alg.as_deref(), Some("m4p3"));
                assert_eq!(s.ec_private_key.as_deref(), Some("p384.pem"));
                assert_eq!(s.mldsa_private_key.as_deref(), Some("mldsa.seed"));
            }
            _ => panic!("Expected ImgDesc Sign subcommand"),
        }

        let imgdesc_attach = ImgDescArgs::from_args(
            &["imgdesc"],
            &[
                "attach",
                "imgd.unsigned",
                "--alg",
                "ml44",
                "--mldsa-public-key",
                "mldsa.pub",
                "--mldsa-signature",
                "mldsa.sig",
            ],
        )
        .expect("Failed to parse 'imgdesc attach'");
        match imgdesc_attach.command {
            ImgDescCommands::Attach(a) => {
                assert_eq!(a.alg.as_deref(), Some("ml44"));
                assert_eq!(a.mldsa_public_key.as_deref(), Some("mldsa.pub"));
                assert_eq!(a.mldsa_signature.as_deref(), Some("mldsa.sig"));
            }
            _ => panic!("Expected ImgDesc Attach subcommand"),
        }
    }

    #[test]
    fn test_cli_flag_guards_for_build_image_and_overwrite_descriptor() {
        let build_err = handle_imgdesc_build(ImgDescBuildArgs {
            config: "unused.json".into(),
            out: Some("desc.bin".into()),
            image: Some("base.bin".into()),
            out_image: None,
            out_descriptor: None,
            overwrite_descriptor: false,
            skip_verify: false,
            alg: None,
            ec_private_key: None,
            mldsa_private_key: None,
            ec_public_key: None,
            ec_signature: None,
            mldsa_public_key: None,
            mldsa_signature: None,
            sigc: vec![],
            key_domain: None,
            descriptor_alignment: None,
            region_alignment: None,
            write_protect_alignment: None,
            max_imgd_size: None,
            allow_non_ascii_names: false,
        })
        .unwrap_err()
        .to_string();
        assert!(
            build_err.contains("--image requires --out-image"),
            "{build_err}"
        );

        let overwrite_build_err = handle_imgdesc_build(ImgDescBuildArgs {
            config: "unused.json".into(),
            out: Some("desc.bin".into()),
            image: None,
            out_image: None,
            out_descriptor: None,
            overwrite_descriptor: true,
            skip_verify: false,
            alg: None,
            ec_private_key: None,
            mldsa_private_key: None,
            ec_public_key: None,
            ec_signature: None,
            mldsa_public_key: None,
            mldsa_signature: None,
            sigc: vec![],
            key_domain: None,
            descriptor_alignment: None,
            region_alignment: None,
            write_protect_alignment: None,
            max_imgd_size: None,
            allow_non_ascii_names: false,
        })
        .unwrap_err()
        .to_string();
        assert!(
            overwrite_build_err.contains("--overwrite-descriptor requires --out-image"),
            "{overwrite_build_err}"
        );

        let overwrite_sign_err = handle_imgdesc_sign(ImgDescSignArgs {
            record: "unused.imgd".into(),
            out: Some("desc.imgc".into()),
            out_sigc: None,
            alg: None,
            ec_private_key: None,
            mldsa_private_key: None,
            key_domain: None,
            image: None,
            out_image: None,
            in_place: false,
            overwrite_descriptor: true,
            skip_verify: false,
            descriptor_alignment: None,
            region_alignment: None,
            write_protect_alignment: None,
            max_imgd_size: None,
            allow_non_ascii_names: false,
            allow_sub_image_descriptor: false,
        })
        .unwrap_err()
        .to_string();
        assert!(
            overwrite_sign_err
                .contains("--overwrite-descriptor requires --out-image or --in-place"),
            "{overwrite_sign_err}"
        );
    }

    #[test]
    fn test_skip_verify_hint_only_on_signature_verification_failure() {
        use openprot_imgdesc::ValidationError;

        let sig_err = map_build_signature_error(
            ImgDescError::SignatureVerificationFailed(ValidationError::InvalidMldsaSignature),
            false,
        );
        assert!(
            sig_err
                .to_string()
                .contains("(pass --skip-verify to bypass signature verification)"),
            "{sig_err}"
        );

        let sig_err_skipped = map_build_signature_error(
            ImgDescError::SignatureVerificationFailed(ValidationError::InvalidMldsaSignature),
            true,
        );
        assert!(
            !sig_err_skipped.to_string().contains("--skip-verify"),
            "{sig_err_skipped}"
        );

        for structural in [
            ValidationError::UnalignedRegion { index: 0 },
            ValidationError::DescriptorTooLarge,
            ValidationError::InvalidIdentifier,
        ] {
            let err = map_build_signature_error(ImgDescError::Validation(structural), false);
            assert!(
                !err.to_string().contains("--skip-verify"),
                "structural error {structural:?} must not suggest --skip-verify: {err}"
            );
        }

        // End-to-end CLI build/sign checks: structural failure omits --skip-verify hint,
        // while tampered signature verification failure includes it.
        use crate::crypto::MLDSA44_PUBLIC_KEY_LEN;
        use crate::crypto::MLDSA44_SIGNATURE_LEN;
        use std::sync::atomic::AtomicU64;
        use std::sync::atomic::Ordering;

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::var_os("TEST_TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(format!(
                "tlvtool_cli_hint_{}_{}",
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

        let mldsa_seed = [0x33u8; 32];
        let mut mldsa_pk = [0u8; MLDSA44_PUBLIC_KEY_LEN];
        crate::crypto::mldsa44_pub_from_seed(&mldsa_seed, &mut mldsa_pk).unwrap();
        let pk_path = dir.join("mldsa.pub");
        let bad_sig_path = dir.join("mldsa.bad.sig");
        std::fs::write(&pk_path, mldsa_pk).unwrap();
        std::fs::write(&bad_sig_path, [0x11u8; MLDSA44_SIGNATURE_LEN]).unwrap();

        let bad_sig_err = format!(
            "{:#}",
            handle_imgdesc_build(ImgDescBuildArgs {
                config: cfg_path.to_string_lossy().into_owned(),
                out: Some(dir.join("out.imgc").to_string_lossy().into_owned()),
                image: None,
                out_image: None,
                out_descriptor: None,
                overwrite_descriptor: false,
                skip_verify: false,
                alg: Some("ml44".into()),
                ec_private_key: None,
                mldsa_private_key: None,
                ec_public_key: None,
                ec_signature: None,
                mldsa_public_key: Some(pk_path.to_string_lossy().into_owned()),
                mldsa_signature: Some(bad_sig_path.to_string_lossy().into_owned()),
                sigc: vec![],
                key_domain: None,
                descriptor_alignment: None,
                region_alignment: None,
                write_protect_alignment: None,
                max_imgd_size: None,
                allow_non_ascii_names: false,
            })
            .unwrap_err()
        );
        assert!(
            bad_sig_err.contains("(pass --skip-verify to bypass signature verification)"),
            "signature failure must include --skip-verify hint: {bad_sig_err}"
        );

        let structural_build_err = format!(
            "{:#}",
            handle_imgdesc_build(ImgDescBuildArgs {
                config: cfg_path.to_string_lossy().into_owned(),
                out: Some(dir.join("out2.imgc").to_string_lossy().into_owned()),
                image: None,
                out_image: None,
                out_descriptor: None,
                overwrite_descriptor: false,
                skip_verify: false,
                alg: None,
                ec_private_key: None,
                mldsa_private_key: None,
                ec_public_key: None,
                ec_signature: None,
                mldsa_public_key: None,
                mldsa_signature: None,
                sigc: vec![],
                key_domain: None,
                descriptor_alignment: None,
                region_alignment: None,
                write_protect_alignment: None,
                max_imgd_size: Some("64".into()),
                allow_non_ascii_names: false,
            })
            .unwrap_err()
        );
        assert!(
            structural_build_err.contains("DescriptorTooLarge"),
            "expected DescriptorTooLarge: {structural_build_err}"
        );
        assert!(
            !structural_build_err.contains("--skip-verify"),
            "structural build failure must omit --skip-verify hint: {structural_build_err}"
        );

        // Also check finalize_and_write_signed_imgdesc via handle_imgdesc_sign on SubImgDescriptor
        // without --allow-sub-image-descriptor (InvalidIdentifier structural error):
        let sub_prep = ImgDescBuilder::from_json_str(
            r#"{
                "identifier": "SubImgDescriptor",
                "descriptor_offset": "0x00001004",
                "flash_size": "0x00003000",
                "version": {
                    "security_version": 1,
                    "image_vendor": "GOOGLE",
                    "image_family": "SUBFAM",
                    "image_domain": "PROD"
                },
                "regions": [
                    {
                        "name": "SUB_DESC",
                        "offset": "0x00001000",
                        "size": "0x00002000",
                        "flags": {}
                    }
                ]
            }"#,
            None,
        )
        .unwrap()
        .prepare(None, false)
        .unwrap();
        let sub_path = dir.join("sub.unsigned");
        let seed_path = dir.join("mldsa.seed");
        std::fs::write(&sub_path, sub_prep.unsigned.as_bytes()).unwrap();
        std::fs::write(&seed_path, mldsa_seed).unwrap();
        let structural_sign_err = format!(
            "{:#}",
            handle_imgdesc_sign(ImgDescSignArgs {
                record: sub_path.to_string_lossy().into_owned(),
                out: Some(dir.join("sub.signed").to_string_lossy().into_owned()),
                out_sigc: None,
                alg: Some("ml44".into()),
                ec_private_key: None,
                mldsa_private_key: Some(seed_path.to_string_lossy().into_owned()),
                key_domain: None,
                image: None,
                out_image: None,
                in_place: false,
                overwrite_descriptor: false,
                skip_verify: false,
                descriptor_alignment: None,
                region_alignment: None,
                write_protect_alignment: None,
                max_imgd_size: None,
                allow_non_ascii_names: false,
                allow_sub_image_descriptor: false,
            })
            .unwrap_err()
        );
        assert!(
            structural_sign_err.contains("InvalidIdentifier"),
            "expected InvalidIdentifier: {structural_sign_err}"
        );
        assert!(
            !structural_sign_err.contains("--skip-verify"),
            "structural sign failure must omit --skip-verify hint: {structural_sign_err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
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
