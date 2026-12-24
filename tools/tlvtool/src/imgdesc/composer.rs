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
use alloc::format;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use std::path::Path;
use std::path::PathBuf;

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::imgdesc::config::NumberOrHex;
    use crate::imgdesc::config::PayloadVersionConfig;
    use crate::imgdesc::config::RegionConfig;
    use crate::imgdesc::config::RegionFlagsConfig;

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
}
