//! Device discovery metadata and mDNS TXT record conversion.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// The mDNS service type advertised by VectorBeam devices.
pub const MDNS_SERVICE_TYPE: &str = "_vectorbeam._udp.local.";

/// The role a device plays in a VectorBeam session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceRole {
    /// A device that sends audio or video.
    Sender,
    /// A device that receives audio or video.
    Receiver,
}

/// A video codec supported by a device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VideoCodec {
    /// H.264 / AVC video.
    H264,
    /// H.265 / HEVC video.
    Hevc,
    /// AV1 video.
    Av1,
}

/// An audio codec supported by a device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AudioCodec {
    /// Opus audio.
    Opus,
    /// Uncompressed pulse-code modulation audio.
    Pcm,
}

/// A chroma subsampling format supported by a device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChromaSubsampling {
    /// 4:2:0 chroma subsampling.
    Yuv420,
    /// 4:4:4 chroma sampling.
    Yuv444,
}

/// Display and codec capabilities advertised by a device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayCapabilities {
    /// Maximum supported display width in pixels.
    pub max_width: u16,
    /// Maximum supported display height in pixels.
    pub max_height: u16,
    /// Maximum supported frame rate.
    pub max_fps: u16,
    /// Whether high dynamic range output is supported.
    pub hdr: bool,
    /// Whether 4:4:4 chroma is supported.
    pub chroma_444: bool,
    /// Supported video codecs.
    pub codecs: Vec<VideoCodec>,
}

/// Identity, network endpoint, and capabilities of a discovered device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// Stable device identifier.
    pub id: String,
    /// Human-readable device name.
    pub name: String,
    /// The device's role in a session.
    pub role: DeviceRole,
    /// Protocol version supported by the device.
    pub protocol_version: u16,
    /// UDP port used by the device.
    pub port: u16,
    /// Fingerprint of the device's public key.
    pub pubkey_fingerprint: String,
    /// Display and codec capabilities.
    pub capabilities: DisplayCapabilities,
}

impl DeviceInfo {
    /// Converts this device's metadata to mDNS TXT key-value records.
    pub fn to_txt_records(&self) -> Vec<(String, String)> {
        let codecs = self
            .capabilities
            .codecs
            .iter()
            .map(|codec| match codec {
                VideoCodec::H264 => "h264",
                VideoCodec::Hevc => "hevc",
                VideoCodec::Av1 => "av1",
            })
            .collect::<Vec<_>>()
            .join(",");

        vec![
            ("id".into(), self.id.clone()),
            ("name".into(), self.name.clone()),
            (
                "role".into(),
                match &self.role {
                    DeviceRole::Sender => "sender",
                    DeviceRole::Receiver => "receiver",
                }
                .into(),
            ),
            ("protocol_version".into(), self.protocol_version.to_string()),
            ("port".into(), self.port.to_string()),
            ("pubkey_fingerprint".into(), self.pubkey_fingerprint.clone()),
            ("max_width".into(), self.capabilities.max_width.to_string()),
            (
                "max_height".into(),
                self.capabilities.max_height.to_string(),
            ),
            ("max_fps".into(), self.capabilities.max_fps.to_string()),
            ("hdr".into(), self.capabilities.hdr.to_string()),
            (
                "chroma_444".into(),
                self.capabilities.chroma_444.to_string(),
            ),
            ("codecs".into(), codecs),
        ]
    }

    /// Constructs device metadata from mDNS TXT key-value records.
    ///
    /// Returns [`crate::error::Error::InvalidPacket`] when a required field is
    /// missing, duplicated, or contains an invalid value.
    pub fn from_txt_records(records: &[(String, String)]) -> crate::error::Result<Self> {
        let mut fields = HashMap::with_capacity(records.len());
        for (key, value) in records {
            if fields.insert(key.as_str(), value.as_str()).is_some() {
                return Err(crate::error::Error::InvalidPacket(format!(
                    "duplicate TXT record: {key}"
                )));
            }
        }

        fn required<'a>(
            fields: &HashMap<&'a str, &'a str>,
            key: &str,
        ) -> crate::error::Result<&'a str> {
            fields.get(key).copied().ok_or_else(|| {
                crate::error::Error::InvalidPacket(format!("missing TXT field: {key}"))
            })
        }

        fn parse<T: std::str::FromStr>(
            fields: &HashMap<&str, &str>,
            key: &str,
        ) -> crate::error::Result<T> {
            required(fields, key)?.parse().map_err(|_| {
                crate::error::Error::InvalidPacket(format!("invalid TXT field: {key}"))
            })
        }

        let role = match required(&fields, "role")? {
            "sender" => DeviceRole::Sender,
            "receiver" => DeviceRole::Receiver,
            _ => {
                return Err(crate::error::Error::InvalidPacket(
                    "invalid TXT field: role".into(),
                ));
            }
        };
        let codecs = required(&fields, "codecs")?
            .split(',')
            .filter(|value| !value.is_empty())
            .map(|value| match value {
                "h264" => Ok(VideoCodec::H264),
                "hevc" => Ok(VideoCodec::Hevc),
                "av1" => Ok(VideoCodec::Av1),
                _ => Err(crate::error::Error::InvalidPacket(
                    "invalid TXT field: codecs".into(),
                )),
            })
            .collect::<crate::error::Result<Vec<_>>>()?;

        Ok(Self {
            id: required(&fields, "id")?.to_owned(),
            name: required(&fields, "name")?.to_owned(),
            role,
            protocol_version: parse(&fields, "protocol_version")?,
            port: parse(&fields, "port")?,
            pubkey_fingerprint: required(&fields, "pubkey_fingerprint")?.to_owned(),
            capabilities: DisplayCapabilities {
                max_width: parse(&fields, "max_width")?,
                max_height: parse(&fields, "max_height")?,
                max_fps: parse(&fields, "max_fps")?,
                hdr: parse(&fields, "hdr")?,
                chroma_444: parse(&fields, "chroma_444")?,
                codecs,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_device() -> DeviceInfo {
        DeviceInfo {
            id: "device-123".into(),
            name: "Living Room Display".into(),
            role: DeviceRole::Receiver,
            protocol_version: 1,
            port: 4242,
            pubkey_fingerprint: "abc123".into(),
            capabilities: DisplayCapabilities {
                max_width: 3840,
                max_height: 2160,
                max_fps: 60,
                hdr: true,
                chroma_444: false,
                codecs: vec![VideoCodec::H264, VideoCodec::Hevc, VideoCodec::Av1],
            },
        }
    }

    #[test]
    fn txt_records_round_trip() {
        let device = sample_device();
        let records = device.to_txt_records();
        assert_eq!(DeviceInfo::from_txt_records(&records).unwrap(), device);
    }

    #[test]
    fn missing_txt_field_is_rejected() {
        let mut records = sample_device().to_txt_records();
        records.retain(|(key, _)| key != "name");
        assert!(matches!(
            DeviceInfo::from_txt_records(&records),
            Err(crate::error::Error::InvalidPacket(message)) if message.contains("missing")
        ));
    }

    #[test]
    fn invalid_txt_field_is_rejected() {
        let mut records = sample_device().to_txt_records();
        records
            .iter_mut()
            .find(|(key, _)| key == "max_width")
            .unwrap()
            .1 = "wide".into();
        assert!(matches!(
            DeviceInfo::from_txt_records(&records),
            Err(crate::error::Error::InvalidPacket(message)) if message.contains("invalid")
        ));
    }
}
