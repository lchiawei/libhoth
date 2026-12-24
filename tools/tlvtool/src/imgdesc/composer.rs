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

//! Flash image composition, region file splicing, `0xFF` descriptor region initialization,
//! and `IMGC` stamping.

use crate::imgdesc::ImgDescError;
use crate::imgdesc::ImgDescResult;
use crate::imgdesc::config::ImgDescConfig;
use crate::imgdesc::config::RegionConfig;
use crate::imgdesc::with_aligned_tlv_bytes;
use alloc::format;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use openprot_imgdesc::DEFAULT_LOCKDOWN_ALIGNMENT;
use openprot_imgdesc::REGION_ALIGNMENT;
use openprot_imgdesc::ValidationOptions;
use openprot_imgdesc::parse_single_root;
use openprot_imgdesc::validate_imgd_structure_with_options;
use openprot_tlv::TlvHeader;
use openprot_tlv::TlvObject;
use openprot_tlv::TlvQuery;
use proto::imgdesc::ImageDescriptorContainerExt;
use proto::imgdesc::ImageDescriptorExt;
use std::path::Path;
use std::path::PathBuf;
use zerocopy::FromBytes;

const CR51_IMGDSC_MAGIC: &[u8; 8] = b"_IMGDSC_";
/// Byte offset of `descriptor_offset` (`u32` LE) inside the legacy CR51
/// `struct image_descriptor` header (`host/protocol/payload_info.h`).
const CR51_DESCRIPTOR_OFFSET_OFFSET: usize = 12;
/// Byte offset of `descriptor_area_size` (`u32` LE) inside the legacy CR51
/// `struct image_descriptor` header (`host/protocol/payload_info.h`).
const CR51_DESCRIPTOR_AREA_SIZE_OFFSET: usize = 16;

/// Resolves `rel_or_abs` against `base_dir` when `rel_or_abs` is relative and `base_dir` is
/// non-empty (without silently falling back to CWD if the file is missing under `base_dir`).
pub(crate) fn resolve_region_path(base_dir: Option<&Path>, rel_or_abs: &str) -> PathBuf {
    let p = Path::new(rel_or_abs);
    if p.is_absolute() {
        return p.to_path_buf();
    }
    if let Some(dir) = base_dir
        && !dir.as_os_str().is_empty()
    {
        return dir.join(p);
    }
    p.to_path_buf()
}

/// Computes the required flash image buffer length from `config` and an optional base image.
pub(crate) fn compute_target_image_len(
    config: &ImgDescConfig,
    base_image: Option<&[u8]>,
) -> ImgDescResult<usize> {
    let mut max_region_end: u32 = 0;
    for (idx, r) in config.regions.iter().enumerate() {
        if r.size.0 == 0 {
            return Err(ImgDescError::Composer(format!(
                "Region #{idx} ('{}') has zero size",
                r.name
            )));
        }
        let end = r.offset.0.checked_add(r.size.0).ok_or_else(|| {
            ImgDescError::Composer(format!(
                "Region #{idx} ('{}') offset (0x{:08x}) + size (0x{:08x}) overflows u32",
                r.name, r.offset.0, r.size.0
            ))
        })?;
        max_region_end = max_region_end.max(end);
    }

    match (config.flash_size, base_image) {
        (Some(fs), Some(base)) => {
            let target = fs.0 as usize;
            if base.len() > target {
                return Err(ImgDescError::Composer(format!(
                    "Base image length ({} bytes) exceeds target flash size ({target} bytes)",
                    base.len()
                )));
            }
            if max_region_end > fs.0 {
                return Err(ImgDescError::Composer(format!(
                    "Region end (0x{max_region_end:08x}) exceeds configured flash size (0x{:08x})",
                    fs.0
                )));
            }
            Ok(target)
        }
        (Some(fs), None) => {
            if max_region_end > fs.0 {
                return Err(ImgDescError::Composer(format!(
                    "Region end (0x{max_region_end:08x}) exceeds configured flash size (0x{:08x})",
                    fs.0
                )));
            }
            Ok(fs.0 as usize)
        }
        (None, Some(base)) => {
            if (max_region_end as usize) > base.len() {
                return Err(ImgDescError::Composer(format!(
                    "Region end (0x{max_region_end:08x}) exceeds base image length (0x{:x})",
                    base.len()
                )));
            }
            Ok(base.len())
        }
        (None, None) => Ok(max_region_end as usize),
    }
}

/// Composes a flash image buffer (`0xFF`-erased by default) by starting from `base_image`
/// (if provided) and splicing any `regions[*].file` payloads at their declared `offset` and `size`.
pub fn compose_flash_image(
    config: &ImgDescConfig,
    base_dir: Option<&Path>,
    base_image: Option<&[u8]>,
) -> ImgDescResult<Vec<u8>> {
    let total_len = compute_target_image_len(config, base_image)?;
    let mut image = vec![0xFFu8; total_len];

    if let Some(base) = base_image {
        let dest = image.get_mut(..base.len()).ok_or_else(|| {
            ImgDescError::Composer(format!(
                "Base image length ({} bytes) exceeds target flash size ({} bytes)",
                base.len(),
                total_len
            ))
        })?;
        dest.copy_from_slice(base);
    }

    for (idx, reg) in config.regions.iter().enumerate() {
        if reg.size.0 == 0 {
            return Err(ImgDescError::Composer(format!(
                "Region #{idx} ('{}') has zero size",
                reg.name
            )));
        }
        let end_u32 = reg.offset.0.checked_add(reg.size.0).ok_or_else(|| {
            ImgDescError::Composer(format!(
                "Region #{idx} ('{}') offset (0x{:08x}) + size (0x{:08x}) overflows u32",
                reg.name, reg.offset.0, reg.size.0
            ))
        })?;
        let start = reg.offset.0 as usize;
        let size = reg.size.0 as usize;
        let end = end_u32 as usize;
        if end > image.len() {
            return Err(ImgDescError::Composer(format!(
                "Region #{idx} ('{}') [0x{start:x}..0x{end:x}] exceeds image size (0x{:x})",
                reg.name,
                image.len()
            )));
        }

        if let Some(file_str) = &reg.file {
            let file_path = resolve_region_path(base_dir, file_str);
            let file_bytes = std::fs::read(&file_path)?;
            if file_bytes.len() > size {
                return Err(ImgDescError::Composer(format!(
                    "File '{}' ({} bytes) exceeds region '{}' size ({} bytes)",
                    file_path.display(),
                    file_bytes.len(),
                    reg.name,
                    size
                )));
            }
            let data_end = start.checked_add(file_bytes.len()).ok_or_else(|| {
                ImgDescError::Composer("Region file end offset overflows".to_string())
            })?;
            let dst = image.get_mut(start..data_end).ok_or_else(|| {
                ImgDescError::Composer("Region file destination exceeds image buffer".to_string())
            })?;
            dst.copy_from_slice(&file_bytes);
            if let Some(pad) = image.get_mut(data_end..end) {
                pad.fill(0xFF);
            }
        }
    }

    Ok(image)
}

/// Reads the byte slice for a single `RegionConfig` from `composed_image` when available
/// (avoiding disk TOCTOU re-reads of `reg.file`), or from `reg.file` otherwise.
pub(crate) fn read_region_bytes(
    reg: &RegionConfig,
    base_dir: Option<&Path>,
    composed_image: Option<&[u8]>,
) -> ImgDescResult<Vec<u8>> {
    if reg.size.0 == 0 {
        return Err(ImgDescError::Composer(format!(
            "Region '{}' has zero size",
            reg.name
        )));
    }
    let end_u32 = reg.offset.0.checked_add(reg.size.0).ok_or_else(|| {
        ImgDescError::Composer(format!(
            "Region '{}' offset (0x{:08x}) + size (0x{:08x}) overflows u32",
            reg.name, reg.offset.0, reg.size.0
        ))
    })?;
    let start = reg.offset.0 as usize;
    let size = reg.size.0 as usize;
    let end = end_u32 as usize;

    // Prefer slicing the already-composed in-memory image to avoid re-reading `reg.file` from disk.
    if let Some(img) = composed_image {
        let slice = img.get(start..end).ok_or_else(|| {
            ImgDescError::Composer(format!(
                "Region '{}' [0x{start:x}..0x{end:x}] exceeds image buffer length (0x{:x})",
                reg.name,
                img.len()
            ))
        })?;
        return Ok(slice.to_vec());
    }

    if let Some(file_str) = &reg.file {
        let file_path = resolve_region_path(base_dir, file_str);
        let file_bytes = std::fs::read(&file_path)?;
        if file_bytes.len() > size {
            return Err(ImgDescError::Composer(format!(
                "File '{}' ({} bytes) exceeds region '{}' size ({} bytes)",
                file_path.display(),
                file_bytes.len(),
                reg.name,
                size
            )));
        }
        let mut buf = vec![0xFFu8; size];
        let dst = buf.get_mut(..file_bytes.len()).ok_or_else(|| {
            ImgDescError::Composer("Region buffer shorter than file length".to_string())
        })?;
        dst.copy_from_slice(&file_bytes);
        return Ok(buf);
    }

    Err(ImgDescError::Composer(format!(
        "Measured region '{}' has no 'file' in config and no base flash image was provided",
        reg.name
    )))
}

fn read_le_u32_at(buf: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let bytes = buf.get(offset..end)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

/// Checks that `[start, end)` does not overlap any legacy CR51 `_IMGDSC_` descriptor
/// area (validating `descriptor_offset == off` at `off + 12..16` before trusting
/// `descriptor_area_size` at `off + 16..20`, and falling back to 64 KiB
/// `DEFAULT_LOCKDOWN_ALIGNMENT`) or contain `_IMGDSC_` magic bytes directly.
fn ensure_no_cr51_overlap(image: &[u8], start: usize, end: usize) -> ImgDescResult<()> {
    let dest = image
        .get(start..end)
        .ok_or_else(|| ImgDescError::Composer("Descriptor span out of bounds".to_string()))?;
    if dest
        .windows(CR51_IMGDSC_MAGIC.len())
        .any(|w| w == CR51_IMGDSC_MAGIC)
    {
        return Err(ImgDescError::Composer(format!(
            "Refusing to stamp descriptor at 0x{start:08x}..0x{end:08x}: destination overlaps legacy CR51 '_IMGDSC_' header"
        )));
    }

    let sector = REGION_ALIGNMENT as usize;
    let fallback_area = DEFAULT_LOCKDOWN_ALIGNMENT as usize;
    let mut off = 0usize;
    while off < image.len() {
        let magic_end = off
            .checked_add(CR51_IMGDSC_MAGIC.len())
            .ok_or_else(|| ImgDescError::Composer("CR51 magic offset overflow".to_string()))?;
        if image.get(off..magic_end) == Some(CR51_IMGDSC_MAGIC.as_slice()) {
            let remaining = image.len() - off;
            let offset_matches = off
                .checked_add(CR51_DESCRIPTOR_OFFSET_OFFSET)
                .and_then(|pos| read_le_u32_at(image, pos))
                .is_some_and(|hdr_off| hdr_off as usize == off);
            let area_size = if offset_matches {
                off.checked_add(CR51_DESCRIPTOR_AREA_SIZE_OFFSET)
                    .and_then(|pos| read_le_u32_at(image, pos))
                    .map(|v| v as usize)
                    .filter(|&sz| sz > 0 && sz <= remaining)
                    .map(|sz| sz.max(sector))
                    .unwrap_or_else(|| fallback_area.min(remaining))
            } else {
                fallback_area.min(remaining)
            };
            let cr51_end = off.saturating_add(area_size).min(image.len());
            if off < end && start < cr51_end {
                return Err(ImgDescError::Composer(format!(
                    "Refusing to stamp descriptor at 0x{start:08x}..0x{end:08x}: overlaps legacy CR51 '_IMGDSC_' area at 0x{off:08x}..0x{cr51_end:08x}"
                )));
            }
        }
        off = match off.checked_add(sector) {
            Some(next) => next,
            None => break,
        };
    }
    Ok(())
}

/// Structurally validates `descriptor_bytes` (`IMGC` or `IMGD`) against `descriptor_offset`
/// and `flash_size` (catching overlapping regions and malformed descriptors before stamping),
/// and returns the containing unmeasured, non-persistent `REGN` span `(reg_start, reg_end)`.
fn ensure_fits_unmeasured_region(
    descriptor_offset: u32,
    descriptor_bytes: &[u8],
    flash_size: u32,
) -> ImgDescResult<(usize, usize)> {
    if descriptor_bytes.is_empty() || !descriptor_bytes.len().is_multiple_of(4) {
        return Err(ImgDescError::Tlv(format!(
            "Descriptor bytes must be non-empty and 4-byte aligned (got {} bytes)",
            descriptor_bytes.len()
        )));
    }
    let desc_len_u32 = u32::try_from(descriptor_bytes.len())
        .map_err(|_| ImgDescError::Composer("Descriptor length exceeds u32::MAX".to_string()))?;

    with_aligned_tlv_bytes(descriptor_bytes, |aligned| {
        let root = parse_single_root(aligned).map_err(ImgDescError::Validation)?;
        let (imgd, imgc_len) =
            if let Some(imgc) = root.cast::<proto::imgdesc::ImageDescriptorContainer>() {
                let imgd = imgc.descriptor().ok_or_else(|| {
                    ImgDescError::Tlv("IMGC is missing inner ImageDescriptor (IMGD)".to_string())
                })?;
                (imgd, Some(desc_len_u32))
            } else if let Some(imgd) = root.cast::<proto::imgdesc::ImageDescriptor>() {
                (imgd, None)
            } else {
                return Err(ImgDescError::Tlv(
                    "Descriptor bytes must have an 'IMGC' or 'IMGD' root container".to_string(),
                ));
            };

        if imgd.data.descriptor_offset != descriptor_offset {
            return Err(ImgDescError::Composer(format!(
                "Stamp offset (0x{descriptor_offset:08x}) does not match IMGD.descriptor_offset (0x{:08x})",
                imgd.data.descriptor_offset
            )));
        }

        let opts =
            ValidationOptions::permissive().with_offsets(Some(descriptor_offset), Some(flash_size));
        validate_imgd_structure_with_options(&imgd, &opts, imgc_len)
            .map_err(ImgDescError::Validation)?;

        let desc_end = descriptor_offset.checked_add(desc_len_u32).ok_or_else(|| {
            ImgDescError::Composer(
                "descriptor_offset + descriptor_bytes.len() overflows u32".to_string(),
            )
        })?;

        for reg in imgd.region() {
            if reg.data.flags.measure() || reg.data.flags.persistent() {
                continue;
            }
            let Some(reg_end) = reg.data.offset.checked_add(reg.data.size) else {
                continue;
            };
            if reg.data.offset <= descriptor_offset && desc_end <= reg_end {
                return Ok((reg.data.offset as usize, reg_end as usize));
            }
        }
        Err(ImgDescError::Composer(format!(
            "Descriptor span [0x{descriptor_offset:08x}..0x{desc_end:08x}] ({} bytes) does not fit inside any unmeasured non-persistent REGN of the descriptor",
            descriptor_bytes.len()
        )))
    })
}

/// Inspects an existing `IMGC` or `IMGD` header at `image[start..]` and returns its
/// total byte length clamped inside `reg_end` (or `0` if none is present).
fn existing_descriptor_end(image: &[u8], start: usize, reg_end: usize) -> usize {
    let Some(hdr_end) = start.checked_add(size_of::<TlvHeader>()) else {
        return 0;
    };
    let Some(hdr_bytes) = image.get(start..hdr_end) else {
        return 0;
    };
    let Ok(hdr) = TlvHeader::read_from_bytes(hdr_bytes) else {
        return 0;
    };
    if hdr.reserved != 0
        || hdr.flags.into_bits() != 0
        || hdr.word_len == 0
        || (hdr.tag != proto::imgdesc::ImageDescriptorContainer::TAG
            && hdr.tag != proto::imgdesc::ImageDescriptor::TAG)
    {
        return 0;
    }
    let old_len = size_of::<TlvHeader>().saturating_add(usize::from(hdr.word_len) * 4);
    start.saturating_add(old_len).min(reg_end)
}

/// Stamps `descriptor_bytes` (`IMGC` or `IMGD`) into `image` at `descriptor_offset`.
///
/// Enforces:
/// 1. `[descriptor_offset, descriptor_offset + descriptor_bytes.len())` fits within `image`.
/// 2. `descriptor_bytes` passes structural `IMGD` validation (`validate_imgd_structure_with_options`,
///    preventing overlapping measured/unmeasured regions), matches `descriptor_offset`, and fits
///    completely inside an unmeasured, non-persistent `REGN`.
/// 3. The span never overlaps a legacy CR51 `_IMGDSC_` area (even when `overwrite` is `true`).
/// 4. Unless `overwrite` is `true`, the destination slice in `image` is currently erased (`0xFF`).
///    When `overwrite` replaces a longer existing `IMGC`/`IMGD` with a shorter one, trailing bytes
///    up to the old descriptor end (clamped within the descriptor `REGN`) are erased back to `0xFF`.
pub fn stamp_descriptor_into_image(
    image: &mut [u8],
    descriptor_offset: u32,
    descriptor_bytes: &[u8],
    overwrite: bool,
) -> ImgDescResult<()> {
    let start = descriptor_offset as usize;
    let end = start.checked_add(descriptor_bytes.len()).ok_or_else(|| {
        ImgDescError::Composer("descriptor_offset + descriptor_bytes.len() overflows".to_string())
    })?;
    let image_len = image.len();
    if end > image_len {
        return Err(ImgDescError::Composer(format!(
            "Descriptor span [0x{start:x}..0x{end:x}] ({} bytes) exceeds flash image size (0x{image_len:x})",
            descriptor_bytes.len(),
        )));
    }
    let flash_size = u32::try_from(image_len).map_err(|_| {
        ImgDescError::InvalidConfig("Flash image size exceeds u32::MAX (4 GiB)".to_string())
    })?;

    let (_, reg_end) =
        ensure_fits_unmeasured_region(descriptor_offset, descriptor_bytes, flash_size)?;
    let prev_end = if overwrite {
        existing_descriptor_end(image, start, reg_end)
    } else {
        0
    };
    ensure_no_cr51_overlap(image, start, end.max(prev_end))?;

    let dest = image.get_mut(start..end).ok_or_else(|| {
        ImgDescError::Composer("Descriptor span exceeds flash image buffer".to_string())
    })?;

    if !overwrite && dest.iter().any(|&b| b != 0xFF) {
        return Err(ImgDescError::RegionNotErased { start, end });
    }

    dest.copy_from_slice(descriptor_bytes);
    if overwrite
        && prev_end > end
        && let Some(stale) = image.get_mut(end..prev_end)
    {
        stale.fill(0xFF);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::imgdesc::config::NumberOrHex;
    use crate::imgdesc::config::PayloadVersionConfig;
    use crate::imgdesc::config::RegionConfig;
    use crate::imgdesc::config::RegionFlagsConfig;
    use openprot_imgdesc::IMG_DESCRIPTOR_MAGIC;
    use openprot_tlv::TlvBuilder;
    use openprot_tlv::TlvData;

    fn sample_config() -> ImgDescConfig {
        ImgDescConfig {
            identifier: "ImageDescriptor".into(),
            descriptor_offset: NumberOrHex(0x0001_0000),
            flash_size: Some(NumberOrHex(0x0002_0000)),
            descriptor_alignment: None,
            region_alignment: None,
            write_protect_alignment: None,
            max_imgd_size: None,
            allow_non_ascii_names: false,
            version: PayloadVersionConfig {
                security_version: 1,
                image_vendor: "GOOGLE".into(),
                image_family: "TESTFAM".into(),
                image_domain: "PROD".into(),
                image_timestamp: 100,
                image_version: None,
            },
            regions: vec![RegionConfig {
                name: "IMGDESC".into(),
                offset: NumberOrHex(0x0001_0000),
                size: NumberOrHex(0x0001_0000),
                measurement_group: 0,
                version: 1,
                flags: RegionFlagsConfig {
                    write_protect: true,
                    ..Default::default()
                },
                file: None,
            }],
            measurements: vec![],
            public_keys: vec![],
            target_watchdog: None,
            signatures: vec![],
        }
    }

    #[test]
    fn test_compute_target_image_len_and_resolve_path() {
        let mut cfg = sample_config();
        assert_eq!(compute_target_image_len(&cfg, None).unwrap(), 0x2_0000);
        assert!(compute_target_image_len(&cfg, Some(&vec![0u8; 0x3_0000])).is_err());

        let composed = compose_flash_image(&cfg, None, None).unwrap();
        assert_eq!(composed.len(), 0x2_0000);
        assert!(composed.iter().all(|&b| b == 0xFF));

        cfg.regions[0].size = NumberOrHex(0);
        assert!(compute_target_image_len(&cfg, None).is_err());

        cfg.regions[0].offset = NumberOrHex(u32::MAX - 0x100);
        cfg.regions[0].size = NumberOrHex(0x200);
        assert!(compute_target_image_len(&cfg, None).is_err());

        assert_eq!(
            resolve_region_path(Some(Path::new("/tmp/base")), "part.bin"),
            PathBuf::from("/tmp/base/part.bin")
        );
        assert_eq!(
            resolve_region_path(Some(Path::new("/tmp/base")), "/abs/part.bin"),
            PathBuf::from("/abs/part.bin")
        );
    }

    fn build_valid_imgd(desc_offset: u32) -> Vec<u8> {
        let mut buf = vec![0u32; 256];
        let (imgd_data, mut imgd) =
            TlvBuilder::new::<proto::imgdesc::ImageDescriptor>(&mut buf).unwrap();
        imgd_data.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd_data.descriptor_offset = desc_offset;
        let vers = imgd.add::<proto::imgdesc::PayloadVersion>().unwrap();
        vers.security_version = 1;
        vers.image_vendor.name = *b"GOOGLE\0\0";
        vers.image_family.name = *b"TESTFAM\0";
        vers.image_domain = proto::imgdesc::ImageDomain::PROD;
        let reg = imgd.add::<proto::imgdesc::Region>().unwrap();
        reg.name = *b"IMGDESC\0";
        reg.offset = desc_offset;
        reg.size = 0x0001_0000;
        reg.version = 1;
        reg.flags = proto::imgdesc::RegionFlags::new().with_write_protect(true);
        imgd.finish().into_bytes(&buf).unwrap().to_vec()
    }

    fn wrap_imgc_with_sigcs(imgd_bytes: &[u8], sigc_count: usize) -> Vec<u8> {
        let imgd_tlv = TlvData::overlay_bytes(imgd_bytes).unwrap();
        let imgd_item = imgd_tlv
            .iter::<proto::imgdesc::ImageDescriptor>()
            .next()
            .unwrap();
        let mut buf = vec![0u32; 4096];
        let (_, mut imgc) =
            TlvBuilder::new::<proto::imgdesc::ImageDescriptorContainer>(&mut buf).unwrap();
        imgc.add_copy(&imgd_item).unwrap();
        for i in 0..sigc_count {
            imgc.add_in::<proto::crypto::SignatureContainer, _>(|_, sigc| {
                sigc.add_in::<proto::crypto::PublicKey, _>(|pk, pkey| {
                    pk.key_domain = proto::crypto::KeyDomain::PAYLOAD_PROD;
                    let mat = pkey.add::<proto::crypto::MlDsa44PublicMaterial>()?;
                    mat.mldsa = [0x10u8 + i as u8; 1312];
                    Ok(())
                })?;
                sigc.add_in::<proto::crypto::Signature, _>(|_, sign| {
                    let sig = sign.add::<proto::crypto::MlDsa44Signature>()?;
                    sig.mldsa = [0x20u8 + i as u8; 2420];
                    Ok(())
                })?;
                Ok(())
            })
            .unwrap();
        }
        imgc.finish().into_bytes(&buf).unwrap().to_vec()
    }

    #[test]
    fn test_stamp_descriptor_enforces_cr51_erased_trailing_wipe_and_overlap_guards() {
        let imgd_bytes = build_valid_imgd(0x0001_0000);
        let long_imgc = wrap_imgc_with_sigcs(&imgd_bytes, 2);
        let short_imgc = wrap_imgc_with_sigcs(&imgd_bytes, 1);
        assert!(long_imgc.len() > short_imgc.len());

        let mut image = vec![0xFFu8; 0x2_0000];
        // Also exercise unaligned 1-byte-shifted input slice.
        let mut unaligned = vec![0x5Au8];
        unaligned.extend_from_slice(&long_imgc);
        stamp_descriptor_into_image(&mut image, 0x0001_0000, &unaligned[1..], false).unwrap();
        assert_eq!(&image[0x1_0000..0x1_0000 + long_imgc.len()], &long_imgc);

        // Stamping again without overwrite fails; overwrite with shorter IMGC erases trailing bytes to 0xFF.
        assert!(stamp_descriptor_into_image(&mut image, 0x0001_0000, &short_imgc, false).is_err());
        stamp_descriptor_into_image(&mut image, 0x0001_0000, &short_imgc, true).unwrap();
        assert_eq!(&image[0x1_0000..0x1_0000 + short_imgc.len()], &short_imgc);
        assert!(
            image[0x1_0000 + short_imgc.len()..0x1_0000 + long_imgc.len()]
                .iter()
                .all(|&b| b == 0xFF),
            "stale trailing bytes from longer IMGC must be erased to 0xFF"
        );

        // CR51 header at offset 0 with matching descriptor_offset == 0 and 128 KiB area blocks stamping at 64 KiB.
        let mut cr51_img = vec![0xFFu8; 0x2_0000];
        cr51_img[..8].copy_from_slice(b"_IMGDSC_");
        cr51_img[12..16].copy_from_slice(&0u32.to_le_bytes());
        cr51_img[16..20].copy_from_slice(&0x0002_0000u32.to_le_bytes());
        assert!(
            stamp_descriptor_into_image(&mut cr51_img, 0x0001_0000, &imgd_bytes, true).is_err()
        );

        // Coincidental "_IMGDSC_" with mismatched descriptor_offset != 0 falls back to 64 KiB
        // (does NOT trust bogus 128 KiB area_size), so stamping at 64 KiB succeeds.
        cr51_img[12..16].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        stamp_descriptor_into_image(&mut cr51_img, 0x0001_0000, &imgd_bytes, false).unwrap();

        // Malformed IMGD with overlapping measured and unmeasured regions must be rejected.
        let mut bad_buf = vec![0u32; 256];
        let (bad_data, mut bad_imgd) =
            TlvBuilder::new::<proto::imgdesc::ImageDescriptor>(&mut bad_buf).unwrap();
        bad_data.identifier = *IMG_DESCRIPTOR_MAGIC;
        bad_data.descriptor_offset = 0x0001_0000;
        let vers = bad_imgd.add::<proto::imgdesc::PayloadVersion>().unwrap();
        vers.security_version = 1;
        vers.image_vendor.name = *b"GOOGLE\0\0";
        vers.image_family.name = *b"TESTFAM\0";
        vers.image_domain = proto::imgdesc::ImageDomain::PROD;
        let r0 = bad_imgd.add::<proto::imgdesc::Region>().unwrap();
        r0.name = *b"IMGDESC\0";
        r0.offset = 0x0001_0000;
        r0.size = 0x0001_0000;
        r0.version = 1;
        let r1 = bad_imgd.add::<proto::imgdesc::Region>().unwrap();
        r1.name = *b"OVERLAP\0";
        r1.offset = 0x0001_0000;
        r1.size = 0x0001_0000;
        r1.measurement_group = 1;
        r1.version = 1;
        r1.flags = proto::imgdesc::RegionFlags::new().with_measure(true);
        bad_imgd
            .add_in::<proto::imgdesc::Measurement, _>(|m, mb| {
                m.measurement_group = 1;
                let d = mb.add::<proto::crypto::Sha2_256Digest>()?;
                d.data = [0x11u8; 32];
                Ok(())
            })
            .unwrap();
        let bad_bytes = bad_imgd.finish().into_bytes(&bad_buf).unwrap().to_vec();
        let mut clean_img = vec![0xFFu8; 0x2_0000];
        assert!(
            stamp_descriptor_into_image(&mut clean_img, 0x0001_0000, &bad_bytes, false).is_err()
        );
    }

    #[test]
    fn test_stamp_descriptor_wipe_tail_blocks_cr51_overlap() {
        // Build a valid IMGD whose unmeasured IMGDESC region covers 0x1_0000..0x3_0000.
        let mut buf = vec![0u32; 256];
        let (imgd_data, mut imgd) =
            TlvBuilder::new::<proto::imgdesc::ImageDescriptor>(&mut buf).unwrap();
        imgd_data.identifier = *IMG_DESCRIPTOR_MAGIC;
        imgd_data.descriptor_offset = 0x0001_0000;
        let vers = imgd.add::<proto::imgdesc::PayloadVersion>().unwrap();
        vers.security_version = 1;
        vers.image_vendor.name = *b"GOOGLE\0\0";
        vers.image_family.name = *b"TESTFAM\0";
        vers.image_domain = proto::imgdesc::ImageDomain::PROD;
        let reg = imgd.add::<proto::imgdesc::Region>().unwrap();
        reg.name = *b"IMGDESC\0";
        reg.offset = 0x0001_0000;
        reg.size = 0x0002_0000;
        reg.version = 1;
        reg.flags = proto::imgdesc::RegionFlags::new().with_write_protect(true);
        let imgd_bytes = imgd.finish().into_bytes(&buf).unwrap().to_vec();
        let short_imgc = wrap_imgc_with_sigcs(&imgd_bytes, 1);

        let mut image = vec![0xFFu8; 0x3_0000];
        // Existing IMGC header at 0x1_0000 whose declared word_len reaches into 0x2_0000..0x3_0000
        // (prev_end = 0x1_0000 + 8 + 0x4800 * 4 = 0x2_2008).
        image[0x1_0000..0x1_0004]
            .copy_from_slice(&proto::imgdesc::ImageDescriptorContainer::TAG.to_le_bytes());
        image[0x1_0004..0x1_0006].copy_from_slice(&0x4800u16.to_le_bytes());
        image[0x1_0006..0x1_0008].copy_from_slice(&0u16.to_le_bytes());

        // Legacy CR51 _IMGDSC_ header at 64 KiB boundary 0x2_0000 inside [end, reg_end).
        image[0x2_0000..0x2_0008].copy_from_slice(b"_IMGDSC_");
        image[0x2_0000 + 12..0x2_0000 + 16].copy_from_slice(&0x0002_0000u32.to_le_bytes());
        image[0x2_0000 + 16..0x2_0000 + 20].copy_from_slice(&0x0001_0000u32.to_le_bytes());

        // Overwriting must reject the wipe-tail overlap and leave the CR51 header intact.
        let err = stamp_descriptor_into_image(&mut image, 0x0001_0000, &short_imgc, true)
            .expect_err("wipe-tail overlapping CR51 area must be rejected");
        assert!(matches!(err, ImgDescError::Composer(_)), "{err:?}");
        assert_eq!(&image[0x2_0000..0x2_0008], b"_IMGDSC_");
        assert_eq!(
            &image[0x1_0000..0x1_0004],
            &proto::imgdesc::ImageDescriptorContainer::TAG.to_le_bytes()
        );
    }
}
