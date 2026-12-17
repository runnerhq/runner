//! Append-only write-ahead log for the cache index.
//!
//! Frames are `u32` length, payload, `u32` CRC-32 (ISO-HDLC). A torn
//! or corrupt tail stops replay; every earlier valid frame is kept.

use std::path::{Path, PathBuf};

const CRC_TABLE: [u32; 256] = crc_table();

const fn crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if crc & 1 == 1 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        let index = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = CRC_TABLE[index] ^ (crc >> 8);
    }
    !crc
}

/// One durable cache mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Record {
    Commit(EntryRecord),
    CasPut(EntryRecord),
    Evict {
        id: u64,
    },
    Clear {
        all: bool,
        accessed_before: Option<u64>,
    },
}

/// Fields needed to rebuild one index row after a crash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EntryRecord {
    pub id: u64,
    pub scope: String,
    pub key: String,
    pub version: String,
    pub file: String,
    pub size: u64,
    pub created_unix_secs: u64,
    pub accessed_unix_secs: u64,
    pub hits: u64,
    pub sha256: Option<String>,
    pub recipe: Option<String>,
}

impl Record {
    fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        match self {
            Self::Commit(entry) => {
                buf.push(1);
                entry.encode(&mut buf);
            }
            Self::CasPut(entry) => {
                buf.push(2);
                entry.encode(&mut buf);
            }
            Self::Evict { id } => {
                buf.push(3);
                buf.extend_from_slice(&id.to_le_bytes());
            }
            Self::Clear {
                all,
                accessed_before,
            } => {
                buf.push(4);
                buf.push(u8::from(*all));
                match accessed_before {
                    Some(cutoff) => {
                        buf.push(1);
                        buf.extend_from_slice(&cutoff.to_le_bytes());
                    }
                    None => buf.push(0),
                }
            }
        }
        buf
    }

    fn decode(payload: &[u8]) -> Option<Self> {
        if payload.is_empty() {
            return None;
        }
        let mut cur = Cursor { buf: payload, i: 1 };
        match payload[0] {
            1 => Some(Self::Commit(EntryRecord::decode(&mut cur)?)),
            2 => Some(Self::CasPut(EntryRecord::decode(&mut cur)?)),
            3 => Some(Self::Evict { id: cur.u64()? }),
            4 => {
                let all = cur.u8()? == 1;
                let accessed_before = match cur.u8()? {
                    0 => None,
                    1 => Some(cur.u64()?),
                    _ => return None,
                };
                if cur.i != cur.buf.len() {
                    return None;
                }
                Some(Self::Clear {
                    all,
                    accessed_before,
                })
            }
            _ => None,
        }
    }
}

impl EntryRecord {
    fn encode(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.id.to_le_bytes());
        push_str(buf, &self.scope);
        push_str(buf, &self.key);
        push_str(buf, &self.version);
        push_str(buf, &self.file);
        buf.extend_from_slice(&self.size.to_le_bytes());
        buf.extend_from_slice(&self.created_unix_secs.to_le_bytes());
        buf.extend_from_slice(&self.accessed_unix_secs.to_le_bytes());
        buf.extend_from_slice(&self.hits.to_le_bytes());
        push_opt_str(buf, self.sha256.as_deref());
        push_opt_str(buf, self.recipe.as_deref());
    }

    fn decode(cur: &mut Cursor<'_>) -> Option<Self> {
        let entry = Self {
            id: cur.u64()?,
            scope: cur.str()?,
            key: cur.str()?,
            version: cur.str()?,
            file: cur.str()?,
            size: cur.u64()?,
            created_unix_secs: cur.u64()?,
            accessed_unix_secs: cur.u64()?,
            hits: cur.u64()?,
            sha256: cur.opt_str()?,
            recipe: cur.opt_str()?,
        };
        Some(entry)
    }
}

fn push_str(buf: &mut Vec<u8>, value: &str) {
    let len = u32::try_from(value.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(&value.as_bytes()[..len as usize]);
}

fn push_opt_str(buf: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(text) => {
            buf.push(1);
            push_str(buf, text);
        }
        None => buf.push(0),
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
    i: usize,
}

impl Cursor<'_> {
    fn u8(&mut self) -> Option<u8> {
        let byte = *self.buf.get(self.i)?;
        self.i += 1;
        Some(byte)
    }

    fn u32(&mut self) -> Option<u32> {
        let bytes = self.buf.get(self.i..self.i + 4)?;
        self.i += 4;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        let bytes = self.buf.get(self.i..self.i + 8)?;
        self.i += 8;
        Some(u64::from_le_bytes(bytes.try_into().ok()?))
    }

    fn str(&mut self) -> Option<String> {
        let len = self.u32()? as usize;
        let bytes = self.buf.get(self.i..self.i + len)?;
        self.i += len;
        String::from_utf8(bytes.to_vec()).ok()
    }

    fn opt_str(&mut self) -> Option<Option<String>> {
        match self.u8()? {
            0 => Some(None),
            1 => Some(Some(self.str()?)),
            _ => None,
        }
    }
}

/// `wal/log` inside a cache directory.
#[derive(Debug, Clone)]
pub(crate) struct Wal {
    path: PathBuf,
}

impl Wal {
    pub(crate) fn open(dir: &Path) -> Self {
        Self {
            path: dir.join("wal").join("log"),
        }
    }

    /// Append one frame and `sync_all` the log fd.
    pub(crate) fn append(&self, record: &Record) -> Result<(), String> {
        let payload = record.encode();
        let len = u32::try_from(payload.len()).map_err(|_| "wal record exceeds u32".to_string())?;
        let mut frame = Vec::with_capacity(payload.len() + 8);
        frame.extend_from_slice(&len.to_le_bytes());
        frame.extend_from_slice(&payload);
        frame.extend_from_slice(&crc32(&payload).to_le_bytes());
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| format!("cannot create wal dir: {err}"))?;
        }
        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .truncate(false)
                .open(&self.path)
                .map_err(|err| format!("cannot open wal: {err}"))?;
            file.write_all(&frame)
                .map_err(|err| format!("cannot append wal: {err}"))?;
            file.sync_all()
                .map_err(|err| format!("cannot sync wal: {err}"))?;
        }
        Ok(())
    }

    /// Valid prefix. A short header, truncated body, bad CRC, or
    /// undecodable payload ends the scan without dropping earlier frames.
    pub(crate) fn replay(&self) -> Result<Vec<Record>, String> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(format!("cannot read wal: {err}")),
        };
        Ok(decode_prefix(&bytes))
    }

    /// Truncate the log after a durable index snapshot.
    pub(crate) fn reset(&self) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| format!("cannot create wal dir: {err}"))?;
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.path)
            .map_err(|err| format!("cannot reset wal: {err}"))?;
        file.sync_all()
            .map_err(|err| format!("cannot sync wal: {err}"))?;
        Ok(())
    }
}

fn decode_prefix(bytes: &[u8]) -> Vec<Record> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let len = u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap_or([0; 4])) as usize;
        let body_at = i + 4;
        let crc_at = body_at + len;
        let next = crc_at + 4;
        if next > bytes.len() {
            break;
        }
        let payload = &bytes[body_at..crc_at];
        let crc = u32::from_le_bytes(bytes[crc_at..next].try_into().unwrap_or([0; 4]));
        if crc != crc32(payload) {
            break;
        }
        let Some(record) = Record::decode(payload) else {
            break;
        };
        out.push(record);
        i = next;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(id: u64, key: &str) -> EntryRecord {
        EntryRecord {
            id,
            scope: "acme/app".to_string(),
            key: key.to_string(),
            version: "v1".to_string(),
            file: format!("file-{id}"),
            size: 10,
            created_unix_secs: 1,
            accessed_unix_secs: 2,
            hits: 0,
            sha256: Some("ab".repeat(32)),
            recipe: None,
        }
    }

    #[test]
    fn three_records_replay_in_order() {
        let dir = crate::test_support::TempDir::new("wal-round").unwrap();
        let wal = Wal::open(dir.path());
        assert!(wal.replay().unwrap().is_empty());
        let records = [
            Record::Commit(sample(1, "a")),
            Record::CasPut(sample(2, "b")),
            Record::Evict { id: 1 },
            Record::Clear {
                all: false,
                accessed_before: Some(50),
            },
        ];
        for record in &records {
            wal.append(record).unwrap();
        }
        assert_eq!(wal.replay().unwrap(), records);
    }

    #[test]
    fn torn_tail_and_bad_crc_keep_the_valid_prefix() {
        let dir = crate::test_support::TempDir::new("wal-torn").unwrap();
        let wal = Wal::open(dir.path());
        let records = [
            Record::Commit(sample(1, "a")),
            Record::Commit(sample(2, "b")),
            Record::Evict { id: 9 },
        ];
        for record in &records {
            wal.append(record).unwrap();
        }
        let intact = std::fs::read(&wal.path).unwrap();

        let mut short = intact.clone();
        short.extend_from_slice(&100u32.to_le_bytes());
        short.extend_from_slice(&[1, 2, 3]);
        std::fs::write(&wal.path, &short).unwrap();
        assert_eq!(wal.replay().unwrap(), records);

        let mut bad_crc = intact;
        bad_crc.extend_from_slice(&1u32.to_le_bytes());
        bad_crc.push(1);
        bad_crc.extend_from_slice(&0u32.to_le_bytes());
        std::fs::write(&wal.path, bad_crc).unwrap();
        assert_eq!(wal.replay().unwrap(), records);
    }
}
