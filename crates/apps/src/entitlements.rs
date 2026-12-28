//! Reads entitlements straight from a Mach-O code signature.

use std::fs::File;
use std::io;
use std::path::Path;

use plist::Dictionary;

use crate::macho::{self, MACHO_64_MAGIC, be32, corrupt, le32, read_at};

const LC_CODE_SIGNATURE: u32 = 0x1d;
const SIGNATURE_MAGIC: u32 = 0xfade_0cc0;
const ENTITLEMENTS_MAGIC: u32 = 0xfade_7171;

/// The entitlements of an executable; empty for scripts and for unsigned or unentitled programs.
pub fn read(executable: &Path) -> io::Result<Dictionary> {
    let mut file = File::open(executable)?;
    let Some(start) = macho::start(&mut file)? else { return Ok(Dictionary::new()) };
    match signature(&mut file, start)? {
        Some(offset) => entitlements(&mut file, start + u64::from(offset)),
        None => Ok(Dictionary::new()),
    }
}

/// The offset of the code signature within the slice.
fn signature(file: &mut File, start: u64) -> io::Result<Option<u32>> {
    let header = read_at(file, start, 32)?;
    if le32(&header, 0)? != MACHO_64_MAGIC {
        return Err(corrupt());
    }
    let (count, size) = (le32(&header, 16)?, le32(&header, 20)?);
    let commands = read_at(file, start + 32, size)?;
    let mut at = 0;
    for _ in 0..count {
        if le32(&commands, at)? == LC_CODE_SIGNATURE {
            return le32(&commands, at + 8).map(Some);
        }
        at += le32(&commands, at + 4)?.max(8) as usize;
    }
    Ok(None)
}

fn entitlements(file: &mut File, signature: u64) -> io::Result<Dictionary> {
    let header = read_at(file, signature, 12)?;
    if be32(&header, 0)? != SIGNATURE_MAGIC {
        return Err(corrupt());
    }
    let count = be32(&header, 8)?;
    let index = read_at(file, signature + 12, count.checked_mul(8).ok_or_else(corrupt)?)?;
    for i in 0..count as usize {
        let blob = signature + u64::from(be32(&index, i * 8 + 4)?);
        let header = read_at(file, blob, 8)?;
        if be32(&header, 0)? == ENTITLEMENTS_MAGIC {
            let size = be32(&header, 4)?.checked_sub(8).ok_or_else(corrupt)?;
            let xml = read_at(file, blob + 8, size)?;
            return plist::from_bytes(&xml).map_err(io::Error::other);
        }
    }
    Ok(Dictionary::new())
}
