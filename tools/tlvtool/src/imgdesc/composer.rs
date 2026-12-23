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

use crate::imgdesc::config::ImgDescConfig;
use crate::imgdesc::config::RegionConfig;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use anyhow::Context;
use anyhow::Result;
use anyhow::bail;
use anyhow::ensure;
use openprot_imgdesc::DEFAULT_LOCKDOWN_ALIGNMENT;
use openprot_imgdesc::REGION_ALIGNMENT;
use openprot_imgdesc::parse_single_root;
use openprot_tlv::TlvQuery;
use proto::imgdesc::ImageDescriptorContainerExt;
use proto::imgdesc::ImageDescriptorExt;
use std::path::Path;
use std::path::PathBuf;
use zerocopy::IntoBytes;

const CR51_IMGDSC_MAGIC: &[u8; 8] = b"_IMGDSC_";
/// Byte offset of `descriptor_area_size` (`u32` LE) inside the legacy CR51
/// `struct image_descriptor` header (`host/protocol/payload_info.h`).
const CR51_DESCRIPTOR_AREA_SIZE_OFFSET: usize = 16;

/// Resolves `rel_or_abs` against `base_dir` when `rel_or_abs` is relative and `base_dir` is
/// non-empty (without silently falling back to CWD if the file is missing under `base_dir`).
pub fn resolve_region_path(base_dir: Option<&Path>, rel_or_abs: &str) -> PathBuf {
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
pub fn compute_target_image_len(
    config: &ImgDescConfig,
    base_image: Option<&[u8]>,
) -> Result<usize> {
    let mut max_region_end: u32 = 0;
    for (idx, r) in config.regions.iter().enumerate() {
        ensure!(r.size.0 > 0, "Region #{idx} ('{}') has zero size", r.name);
        let end = r.offset.0.checked_add(r.size.0).with_context(|| {
            format!(
                "Region #{idx} ('{}') offset (0x{:08x}) + size (0x{:08x}) overflows u32",
                r.name, r.offset.0, r.size.0
            )
        })?;
        max_region_end = max_region_end.max(end);
    }

    match (config.flash_size, base_image) {
        (Some(fs), Some(base)) => {
            let target = fs.0 as usize;
            ensure!(
                base.len() <= target,
                "Base image length ({} bytes) exceeds target flash size ({target} bytes)",
                base.len()
            );
            ensure!(
                max_region_end <= fs.0,
                "Region end (0x{max_region_end:08x}) exceeds configured flash size (0x{:08x})",
                fs.0
            );
            Ok(target)
        }
        (Some(fs), None) => {
            ensure!(
                max_region_end <= fs.0,
                "Region end (0x{max_region_end:08x}) exceeds configured flash size (0x{:08x})",
                fs.0
            );
            Ok(fs.0 as usize)
        }
        (None, Some(base)) => {
            ensure!(
                (max_region_end as usize) <= base.len(),
                "Region end (0x{max_region_end:08x}) exceeds base image length (0x{:x})",
                base.len()
            );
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
) -> Result<Vec<u8>> {
    let total_len = compute_target_image_len(config, base_image)?;
    let mut image = vec![0xFFu8; total_len];

    if let Some(base) = base_image {
        let dest = image.get_mut(..base.len()).with_context(|| {
            format!(
                "Base image length ({} bytes) exceeds target flash size ({} bytes)",
                base.len(),
                total_len
            )
        })?;
        dest.copy_from_slice(base);
    }

    for (idx, reg) in config.regions.iter().enumerate() {
        ensure!(
            reg.size.0 > 0,
            "Region #{idx} ('{}') has zero size",
            reg.name
        );
        let end_u32 = reg.offset.0.checked_add(reg.size.0).with_context(|| {
            format!(
                "Region #{idx} ('{}') offset (0x{:08x}) + size (0x{:08x}) overflows u32",
                reg.name, reg.offset.0, reg.size.0
            )
        })?;
        let start = reg.offset.0 as usize;
        let size = reg.size.0 as usize;
        let end = end_u32 as usize;
        ensure!(
            end <= image.len(),
            "Region #{idx} ('{}') [0x{start:x}..0x{end:x}] exceeds image size (0x{:x})",
            reg.name,
            image.len()
        );

        if let Some(file_str) = &reg.file {
            let file_path = resolve_region_path(base_dir, file_str);
            let file_bytes = std::fs::read(&file_path).with_context(|| {
                format!(
                    "Failed to read file '{}' for region '{}'",
                    file_path.display(),
                    reg.name
                )
            })?;
            ensure!(
                file_bytes.len() <= size,
                "File '{}' ({} bytes) exceeds region '{}' size ({} bytes)",
                file_path.display(),
                file_bytes.len(),
                reg.name,
                size
            );
            let data_end = start
                .checked_add(file_bytes.len())
                .context("Region file end offset overflows")?;
            let dst = image
                .get_mut(start..data_end)
                .context("Region file destination exceeds image buffer")?;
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
pub fn read_region_bytes(
    reg: &RegionConfig,
    base_dir: Option<&Path>,
    composed_image: Option<&[u8]>,
) -> Result<Vec<u8>> {
    ensure!(reg.size.0 > 0, "Region '{}' has zero size", reg.name);
    let end_u32 = reg.offset.0.checked_add(reg.size.0).with_context(|| {
        format!(
            "Region '{}' offset (0x{:08x}) + size (0x{:08x}) overflows u32",
            reg.name, reg.offset.0, reg.size.0
        )
    })?;
    let start = reg.offset.0 as usize;
    let size = reg.size.0 as usize;
    let end = end_u32 as usize;

    // Prefer slicing the already-composed in-memory image to avoid re-reading `reg.file` from disk.
    if let Some(img) = composed_image {
        let slice = img.get(start..end).with_context(|| {
            format!(
                "Region '{}' [0x{start:x}..0x{end:x}] exceeds image buffer length (0x{:x})",
                reg.name,
                img.len()
            )
        })?;
        return Ok(slice.to_vec());
    }

    if let Some(file_str) = &reg.file {
        let file_path = resolve_region_path(base_dir, file_str);
        let file_bytes = std::fs::read(&file_path).with_context(|| {
            format!(
                "Failed to read file '{}' for region '{}'",
                file_path.display(),
                reg.name
            )
        })?;
        ensure!(
            file_bytes.len() <= size,
            "File '{}' ({} bytes) exceeds region '{}' size ({} bytes)",
            file_path.display(),
            file_bytes.len(),
            reg.name,
            size
        );
        let mut buf = vec![0xFFu8; size];
        let dst = buf
            .get_mut(..file_bytes.len())
            .context("Region buffer shorter than file length")?;
        dst.copy_from_slice(&file_bytes);
        return Ok(buf);
    }

    bail!(
        "Measured region '{}' has no 'file' in config and no base flash image was provided",
        reg.name
    )
}

/// Checks that `[start, end)` does not overlap any legacy CR51 `_IMGDSC_` descriptor
/// area (reading `descriptor_area_size` from header offset `16..20` when sane, falling
/// back to 64 KiB `DEFAULT_LOCKDOWN_ALIGNMENT`) or contain `_IMGDSC_` magic bytes directly.
fn ensure_no_cr51_overlap(image: &[u8], start: usize, end: usize) -> Result<()> {
    let dest = image
        .get(start..end)
        .context("Descriptor span out of bounds")?;
    if dest
        .windows(CR51_IMGDSC_MAGIC.len())
        .any(|w| w == CR51_IMGDSC_MAGIC)
    {
        bail!(
            "Refusing to stamp descriptor at 0x{start:08x}..0x{end:08x}: destination overlaps legacy CR51 '_IMGDSC_' header"
        );
    }

    let sector = REGION_ALIGNMENT as usize;
    let fallback_area = DEFAULT_LOCKDOWN_ALIGNMENT as usize;
    let mut off = 0usize;
    while off < image.len() {
        if image.get(off..off + CR51_IMGDSC_MAGIC.len()) == Some(CR51_IMGDSC_MAGIC.as_slice()) {
            let remaining = image.len() - off;
            let area_size = image
                .get(
                    off + CR51_DESCRIPTOR_AREA_SIZE_OFFSET
                        ..off + CR51_DESCRIPTOR_AREA_SIZE_OFFSET + 4,
                )
                .and_then(|b| <[u8; 4]>::try_from(b).ok())
                .map(u32::from_le_bytes)
                .map(|v| v as usize)
                .filter(|&sz| sz > 0 && sz <= remaining)
                .map(|sz| sz.max(sector))
                .unwrap_or_else(|| fallback_area.min(remaining));
            let cr51_end = off.saturating_add(area_size).min(image.len());
            if off < end && start < cr51_end {
                bail!(
                    "Refusing to stamp descriptor at 0x{start:08x}..0x{end:08x}: overlaps legacy CR51 '_IMGDSC_' area at 0x{off:08x}..0x{cr51_end:08x}"
                );
            }
        }
        off = match off.checked_add(sector) {
            Some(next) => next,
            None => break,
        };
    }
    Ok(())
}

/// Verifies that `descriptor_bytes` is a valid `IMGC` or `IMGD` container whose
/// `IMGD.descriptor_offset` matches `descriptor_offset` and whose span
/// `[descriptor_offset, descriptor_offset + descriptor_bytes.len())` fits completely
/// inside an unmeasured, non-persistent `REGN` of the descriptor.
fn ensure_fits_unmeasured_region(descriptor_offset: u32, descriptor_bytes: &[u8]) -> Result<()> {
    ensure!(
        !descriptor_bytes.is_empty() && descriptor_bytes.len().is_multiple_of(4),
        "Descriptor bytes must be non-empty and 4-byte aligned (got {} bytes)",
        descriptor_bytes.len()
    );
    // Copy into an aligned word buffer so unaligned caller slices still parse safely.
    let aligned_words: Vec<u32> = descriptor_bytes
        .as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(u32::from_le_bytes)
        .collect();
    let root = parse_single_root(aligned_words.as_bytes())
        .map_err(|e| anyhow::anyhow!("Invalid TLV container in descriptor bytes: {e:?}"))?;
    let imgd = if let Some(imgc) = root.cast::<proto::imgdesc::ImageDescriptorContainer>() {
        imgc.descriptor()
            .context("IMGC is missing inner ImageDescriptor (IMGD)")?
    } else if let Some(imgd) = root.cast::<proto::imgdesc::ImageDescriptor>() {
        imgd
    } else {
        bail!("Descriptor bytes must have an 'IMGC' or 'IMGD' root container");
    };

    ensure!(
        imgd.data.descriptor_offset == descriptor_offset,
        "Stamp offset (0x{descriptor_offset:08x}) does not match IMGD.descriptor_offset (0x{:08x})",
        imgd.data.descriptor_offset
    );

    let desc_end = descriptor_offset
        .checked_add(
            u32::try_from(descriptor_bytes.len()).context("Descriptor length exceeds u32::MAX")?,
        )
        .context("descriptor_offset + descriptor_bytes.len() overflows u32")?;

    let mut found = false;
    for reg in imgd.region() {
        if reg.data.flags.measure() || reg.data.flags.persistent() {
            continue;
        }
        let Some(reg_end) = reg.data.offset.checked_add(reg.data.size) else {
            continue;
        };
        if reg.data.offset <= descriptor_offset && desc_end <= reg_end {
            found = true;
            break;
        }
    }
    ensure!(
        found,
        "Descriptor span [0x{descriptor_offset:08x}..0x{desc_end:08x}] ({} bytes) does not fit inside any unmeasured non-persistent REGN of the descriptor",
        descriptor_bytes.len()
    );
    Ok(())
}

/// Stamps `descriptor_bytes` (`IMGC` or `IMGD`) into `image` at `descriptor_offset`.
///
/// Enforces:
/// 1. `[descriptor_offset, descriptor_offset + descriptor_bytes.len())` fits within `image`.
/// 2. `descriptor_bytes` is a valid `IMGC`/`IMGD` whose `IMGD.descriptor_offset` equals
///    `descriptor_offset` and whose span fits completely inside an unmeasured, non-persistent
///    `REGN` of the descriptor.
/// 3. The span never overlaps a legacy CR51 `_IMGDSC_` area (even when `overwrite` is `true`).
/// 4. Unless `overwrite` is `true`, the destination slice in `image` is currently erased (`0xFF`).
pub fn stamp_descriptor_into_image(
    image: &mut [u8],
    descriptor_offset: u32,
    descriptor_bytes: &[u8],
    overwrite: bool,
) -> Result<()> {
    let start = descriptor_offset as usize;
    let end = start
        .checked_add(descriptor_bytes.len())
        .context("descriptor_offset + descriptor_bytes.len() overflows")?;
    let image_len = image.len();
    ensure!(
        end <= image_len,
        "Descriptor span [0x{start:x}..0x{end:x}] ({} bytes) exceeds flash image size (0x{image_len:x})",
        descriptor_bytes.len(),
    );

    ensure_fits_unmeasured_region(descriptor_offset, descriptor_bytes)?;
    ensure_no_cr51_overlap(image, start, end)?;

    let dest = image
        .get_mut(start..end)
        .context("Descriptor span exceeds flash image buffer")?;

    if !overwrite && dest.iter().any(|&b| b != 0xFF) {
        bail!(
            "Target descriptor region at 0x{start:08x}..0x{end:08x} is not erased (0xFF) and overwrite is disabled"
        );
    }

    dest.copy_from_slice(descriptor_bytes);
    Ok(())
}
