//! In-process framebuffer tiles and RFB bind checks.
//!
//! PNG bytes are zlib-compressed with the existing `flate2`
//! dependency. Nothing here starts a display server.

use std::io::Write;
use std::path::Path;

use flate2::write::ZlibEncoder;
use flate2::Compression;

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n'];
/// Dirty-tile side used by the control-plane surface registry.
pub const DEFAULT_TILE: u32 = 32;

/// One changed rectangle, already encoded as an RGBA PNG.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirtyTile {
    /// Left edge in framebuffer pixels.
    pub x: u32,
    /// Top edge in framebuffer pixels.
    pub y: u32,
    /// Tile width after border clipping.
    pub w: u32,
    /// Tile height after border clipping.
    pub h: u32,
    /// PNG bytes for this rectangle only.
    pub png: Vec<u8>,
}

/// How an RFB listener authenticates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RfbSecurity {
    /// Refused. A shared netns must not offer open auth.
    None,
    /// Per-session token.
    VncAuth,
}

/// Loopback RFB listener parameters. Validation does not bind a socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RfbBindConfig {
    /// Bind address. Only loopback is accepted.
    pub host: String,
    /// Per-session secret. Empty is refused.
    pub token: String,
    /// Auth mode.
    pub security: RfbSecurity,
}

impl RfbBindConfig {
    /// Fail closed on a public bind, an empty token, or open auth.
    pub fn validate(&self) -> Result<(), String> {
        if self.security == RfbSecurity::None {
            return Err("rfb security type none is refused".to_string());
        }
        if self.token.is_empty() {
            return Err("rfb session token must not be empty".to_string());
        }
        match self.host.as_str() {
            "127.0.0.1" | "::1" => Ok(()),
            _ => Err(format!(
                "rfb bind {} must be loopback (127.0.0.1 or ::1)",
                self.host
            )),
        }
    }
}

/// RFB `FramebufferUpdate` header: type 0, one pad byte, rectangle count.
pub fn rfb_framebuffer_update_header(rect_count: u16) -> [u8; 4] {
    let count = rect_count.to_be_bytes();
    [0, 0, count[0], count[1]]
}

/// One headless compositor launch line. `available` is a PATH probe only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayLaunch {
    /// Backend name (`wayland`, `xdummy`, `xvnc`, or `unavailable`).
    pub name: String,
    /// Argv that would start it. Never executed by the probe.
    pub argv: Vec<String>,
    /// Extra environment.
    pub env: Vec<(String, String)>,
    /// True when the named binary is on `PATH`.
    pub available: bool,
}

/// Host display readiness. Missing binaries are not an error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayProbe {
    /// `linux`, `macos`, or `windows`.
    pub platform: String,
    /// Candidate backends.
    pub backends: Vec<DisplayLaunch>,
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + data.len());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut signed = Vec::with_capacity(4 + data.len());
    signed.extend_from_slice(kind);
    signed.extend_from_slice(data);
    out.extend_from_slice(&crc32(&signed).to_be_bytes());
    out
}

fn checked_rgba_len(width: u32, height: u32) -> Result<usize, String> {
    if !(1..=4096).contains(&width) || !(1..=4096).contains(&height) {
        return Err(format!(
            "framebuffer {width}x{height} out of range (1..=4096)"
        ));
    }
    usize::try_from(width)
        .ok()
        .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| format!("framebuffer {width}x{height} overflows"))
}

/// Encode tightly packed RGBA8 as a single PNG.
pub fn encode_rgba_png(rgba: &[u8], width: u32, height: u32) -> Result<Vec<u8>, String> {
    let expect = checked_rgba_len(width, height)?;
    if rgba.len() != expect {
        return Err(format!("rgba length {} != {width}*{height}*4", rgba.len()));
    }
    let stride = (width as usize)
        .checked_mul(4)
        .ok_or_else(|| format!("framebuffer stride overflows for width {width}"))?;
    let mut raw = Vec::with_capacity((stride + 1) * height as usize);
    for row in 0..height as usize {
        raw.push(0);
        let start = row * stride;
        raw.extend_from_slice(&rgba[start..start + stride]);
    }
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder
        .write_all(&raw)
        .map_err(|err| format!("png zlib: {err}"))?;
    let compressed = encoder
        .finish()
        .map_err(|err| format!("png zlib finish: {err}"))?;
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    let mut png = Vec::new();
    png.extend_from_slice(&PNG_SIGNATURE);
    png.extend_from_slice(&png_chunk(b"IHDR", &ihdr));
    png.extend_from_slice(&png_chunk(b"IDAT", &compressed));
    png.extend_from_slice(&png_chunk(b"IEND", &[]));
    Ok(png)
}

fn tile_changed(prev: &[u8], next: &[u8], width: u32, x: u32, y: u32, w: u32, h: u32) -> bool {
    let stride = width as usize * 4;
    for row in 0..h as usize {
        let start = (y as usize + row) * stride + x as usize * 4;
        let end = start + w as usize * 4;
        if prev[start..end] != next[start..end] {
            return true;
        }
    }
    false
}

fn crop(next: &[u8], width: u32, x: u32, y: u32, w: u32, h: u32) -> Vec<u8> {
    let stride = width as usize * 4;
    let mut out = Vec::with_capacity(w as usize * h as usize * 4);
    for row in 0..h as usize {
        let start = (y as usize + row) * stride + x as usize * 4;
        out.extend_from_slice(&next[start..start + w as usize * 4]);
    }
    out
}

/// Changed tiles between two tightly packed RGBA frames.
///
/// `prev == None` marks every tile dirty. Identical buffers return
/// an empty vec so an idle frame costs no bytes.
pub fn diff_dirty_tiles(
    prev: Option<&[u8]>,
    next: &[u8],
    width: u32,
    height: u32,
    tile_size: u32,
) -> Result<Vec<DirtyTile>, String> {
    let expect = checked_rgba_len(width, height)?;
    if next.len() != expect {
        return Err(format!("rgba length {} != {width}*{height}*4", next.len()));
    }
    if tile_size == 0 || tile_size > 4096 {
        return Err(format!("tile size {tile_size} out of range"));
    }
    if let Some(prev) = prev {
        if prev.len() != next.len() {
            return Err("framebuffer size changed".to_string());
        }
        if prev == next {
            return Ok(Vec::new());
        }
    }
    let mut tiles = Vec::new();
    let mut y = 0;
    while y < height {
        let h = tile_size.min(height - y);
        let mut x = 0;
        while x < width {
            let w = tile_size.min(width - x);
            let changed = match prev {
                None => true,
                Some(prev) => tile_changed(prev, next, width, x, y, w, h),
            };
            if changed {
                let rgba = crop(next, width, x, y, w, h);
                let png = encode_rgba_png(&rgba, w, h)?;
                tiles.push(DirtyTile { x, y, w, h, png });
            }
            x += w;
        }
        y += h;
    }
    Ok(tiles)
}

fn binary_on_path(name: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| Path::new(&dir).join(name).is_file())
}

/// Describe headless display backends without launching them.
pub fn probe_headless_display() -> Result<DisplayProbe, String> {
    #[cfg(target_os = "linux")]
    {
        Ok(DisplayProbe {
            platform: "linux".to_string(),
            backends: vec![
                DisplayLaunch {
                    name: "wayland".to_string(),
                    argv: vec!["weston".to_string()],
                    env: vec![("WLR_BACKENDS".to_string(), "headless".to_string())],
                    available: binary_on_path("weston"),
                },
                DisplayLaunch {
                    name: "xdummy".to_string(),
                    argv: vec!["Xdummy".to_string()],
                    env: Vec::new(),
                    available: binary_on_path("Xdummy"),
                },
                DisplayLaunch {
                    name: "xvnc".to_string(),
                    argv: vec!["Xvnc".to_string()],
                    env: Vec::new(),
                    available: binary_on_path("Xvnc"),
                },
            ],
        })
    }
    #[cfg(target_os = "macos")]
    {
        Ok(DisplayProbe {
            platform: "macos".to_string(),
            backends: vec![DisplayLaunch {
                name: "unavailable".to_string(),
                argv: Vec::new(),
                env: Vec::new(),
                available: false,
            }],
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Ok(DisplayProbe {
            platform: "windows".to_string(),
            backends: vec![DisplayLaunch {
                name: "unavailable".to_string(),
                argv: Vec::new(),
                env: Vec::new(),
                available: false,
            }],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::ZlibDecoder;
    use std::io::Read;

    fn inflate_idat(png: &[u8]) -> Vec<u8> {
        assert!(png.starts_with(&PNG_SIGNATURE));
        let mut offset = 8;
        while offset + 8 <= png.len() {
            let len = u32::from_be_bytes(png[offset..offset + 4].try_into().unwrap()) as usize;
            let kind = &png[offset + 4..offset + 8];
            let data = &png[offset + 8..offset + 8 + len];
            if kind == b"IDAT" {
                let mut decoder = ZlibDecoder::new(data);
                let mut raw = Vec::new();
                decoder.read_to_end(&mut raw).unwrap();
                return raw;
            }
            offset += 12 + len;
        }
        panic!("missing IDAT");
    }

    #[test]
    fn png_round_trips_a_red_pixel() {
        let png = encode_rgba_png(&[255, 0, 0, 255], 1, 1).unwrap();
        assert!(png.starts_with(&PNG_SIGNATURE));
        let ihdr_at = png.windows(4).position(|w| w == b"IHDR").unwrap();
        assert_eq!(png[ihdr_at + 4 + 8], 8);
        assert_eq!(png[ihdr_at + 4 + 9], 6);
        let raw = inflate_idat(&png);
        assert_eq!(raw, vec![0, 255, 0, 0, 255]);
        assert!(png.windows(4).any(|w| w == b"IEND"));
    }

    #[test]
    fn identical_frames_emit_no_tiles() {
        let frame = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let tiles = diff_dirty_tiles(Some(&frame), &frame, 2, 2, 2).unwrap();
        assert!(tiles.is_empty());
    }

    #[test]
    fn one_pixel_change_emits_one_clipped_tile() {
        let frame = vec![0u8; 4 * 4 * 4];
        let mut next = frame.clone();
        next[(3 * 4 + 3) * 4] = 255;
        let tiles = diff_dirty_tiles(Some(&frame), &next, 4, 4, 2).unwrap();
        assert_eq!(tiles.len(), 1);
        let last = &tiles[0];
        assert_eq!((last.x, last.y, last.w, last.h), (2, 2, 2, 2));
        assert!(last.png.starts_with(&PNG_SIGNATURE));
    }

    #[test]
    fn rfb_bind_rejects_open_listeners_and_empty_tokens() {
        let open = RfbBindConfig {
            host: "0.0.0.0".to_string(),
            token: "secret".to_string(),
            security: RfbSecurity::VncAuth,
        };
        assert!(open.validate().unwrap_err().contains("loopback"));
        let none = RfbBindConfig {
            host: "127.0.0.1".to_string(),
            token: "secret".to_string(),
            security: RfbSecurity::None,
        };
        assert!(none.validate().unwrap_err().contains("none"));
        let empty = RfbBindConfig {
            host: "::1".to_string(),
            token: String::new(),
            security: RfbSecurity::VncAuth,
        };
        assert!(empty.validate().unwrap_err().contains("token"));
        let ok = RfbBindConfig {
            host: "127.0.0.1".to_string(),
            token: "secret".to_string(),
            security: RfbSecurity::VncAuth,
        };
        assert!(ok.validate().is_ok());
        assert_eq!(rfb_framebuffer_update_header(2), [0, 0, 0, 2]);
    }

    #[test]
    fn headless_probe_is_ok_without_a_display_server() {
        let probe = probe_headless_display().unwrap();
        assert!(!probe.platform.is_empty());
        assert!(!probe.backends.is_empty());
    }
}
