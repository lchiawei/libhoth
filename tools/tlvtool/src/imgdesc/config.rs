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

//! JSON configuration schema and TLV-to-JSON exporter for `tlvtool imgdesc` (`layout.json`).

use crate::imgdesc::ImgDescError;
use crate::imgdesc::ImgDescResult;
use alloc::format;
use serde::Deserialize;
use serde::Deserializer;
use serde::Serialize;
use serde::Serializer;
use serde::de;

/// A `u32` value that can be written in JSON as either an integer (`65536`) or a hex/decimal
/// string (`"0x00010000"`, `"65536"`), and serializes back to `"0x{:08x}"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NumberOrHex(pub u32);

impl NumberOrHex {
    pub fn parse_str(s: &str) -> ImgDescResult<u32> {
        let trimmed = s.trim();
        let val = if let Some(hex_part) = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
        {
            u32::from_str_radix(&hex_part.replace('_', ""), 16)
                .map_err(|e| ImgDescError::InvalidConfig(format!("invalid hex u32 '{s}': {e}")))?
        } else {
            trimmed
                .replace('_', "")
                .parse::<u32>()
                .map_err(|e| ImgDescError::InvalidConfig(format!("invalid u32 '{s}': {e}")))?
        };
        Ok(val)
    }
}

impl From<u32> for NumberOrHex {
    fn from(v: u32) -> Self {
        Self(v)
    }
}

impl Serialize for NumberOrHex {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("0x{:08x}", self.0))
    }
}

impl<'de> Deserialize<'de> for NumberOrHex {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = NumberOrHex;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a u32 integer or hex/decimal string (e.g. \"0x00010000\" or 65536)")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> core::result::Result<Self::Value, E> {
                u32::try_from(v)
                    .map(NumberOrHex)
                    .map_err(|_| E::custom(format!("u32 out of range: {v}")))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> core::result::Result<Self::Value, E> {
                u32::try_from(v)
                    .map(NumberOrHex)
                    .map_err(|_| E::custom(format!("u32 out of range: {v}")))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> core::result::Result<Self::Value, E> {
                NumberOrHex::parse_str(v)
                    .map(NumberOrHex)
                    .map_err(|e| E::custom(format!("invalid u32 '{v}': {e}")))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// Parses an `ImageDomain` string (`"PROD"`, `"DEV"`, `"TEST"`, case-insensitive).
pub fn parse_image_domain(s: &str) -> ImgDescResult<imgdesc_rust_proto::ImageDomain> {
    match s.trim().to_ascii_uppercase().as_str() {
        "PROD" | "IMAGE_DOMAIN_PROD" => Ok(imgdesc_rust_proto::ImageDomain::Prod),
        "DEV" | "DEV_" | "IMAGE_DOMAIN_DEV" => Ok(imgdesc_rust_proto::ImageDomain::Dev),
        "TEST" | "IMAGE_DOMAIN_TEST" => Ok(imgdesc_rust_proto::ImageDomain::Test),
        _ => Err(ImgDescError::InvalidConfig(format!(
            "Unknown image_domain '{s}'. Valid values: PROD, DEV, TEST"
        ))),
    }
}

/// Parses a `KeyDomain` string for `imgdesc` (`prod`, `dev`, `test`, `bios_prod`, `bios_dev`,
/// `rotr`, `authz_cmd` / `acmd`, case-insensitive).
pub fn parse_key_domain(s: &str) -> ImgDescResult<crypto_rust_proto::KeyDomain> {
    match s.trim().to_ascii_lowercase().as_str() {
        "prod" | "payload_prod" => Ok(crypto_rust_proto::KeyDomain::PayloadProd),
        "dev" | "payload_dev" => Ok(crypto_rust_proto::KeyDomain::PayloadDev),
        "test" | "payload_test" => Ok(crypto_rust_proto::KeyDomain::PayloadTest),
        "bios_prod" => Ok(crypto_rust_proto::KeyDomain::BiosProd),
        "bios_dev" => Ok(crypto_rust_proto::KeyDomain::BiosDev),
        "rotr" => Ok(crypto_rust_proto::KeyDomain::Rotr),
        "authz_cmd" | "acmd" => Ok(crypto_rust_proto::KeyDomain::AuthzCmd),
        _ => Err(ImgDescError::InvalidConfig(format!(
            "Unknown key domain '{s}'. Valid domains: prod, dev, test, bios_prod, bios_dev, rotr, authz_cmd"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_number_or_hex_parsing() {
        assert_eq!(NumberOrHex::parse_str("0x00010000").unwrap(), 0x10000);
        assert_eq!(NumberOrHex::parse_str("0X1000").unwrap(), 0x1000);
        assert_eq!(NumberOrHex::parse_str("65536").unwrap(), 65536);
        assert_eq!(NumberOrHex::parse_str("0x0001_0000").unwrap(), 0x10000);
        assert!(NumberOrHex::parse_str("not_a_num").is_err());

        let parsed: NumberOrHex = serde_json::from_str("\"0x00010000\"").unwrap();
        assert_eq!(parsed.0, 0x10000);
        assert_eq!(serde_json::to_string(&parsed).unwrap(), "\"0x00010000\"");
        let parsed_int: NumberOrHex = serde_json::from_str("65536").unwrap();
        assert_eq!(parsed_int.0, 0x10000);
    }

    #[test]
    fn test_parse_domains() {
        assert_eq!(
            parse_image_domain("PROD").unwrap(),
            imgdesc_rust_proto::ImageDomain::Prod
        );
        assert_eq!(
            parse_image_domain("DEV").unwrap(),
            imgdesc_rust_proto::ImageDomain::Dev
        );
        assert!(parse_image_domain("UNKNOWN").is_err());

        assert_eq!(
            parse_key_domain("authz_cmd").unwrap(),
            crypto_rust_proto::KeyDomain::AuthzCmd
        );
        assert_eq!(
            parse_key_domain("AUTHZ_CMD").unwrap(),
            crypto_rust_proto::KeyDomain::AuthzCmd
        );
        assert_eq!(
            parse_key_domain("ACMD").unwrap(),
            crypto_rust_proto::KeyDomain::AuthzCmd
        );
        assert!(parse_key_domain("unknown").is_err());
    }
}
