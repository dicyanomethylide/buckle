//! Reads the few parts of Mach-O files that buckle needs. Only 64-bit files; others can't run.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use crate::invalid;

const FAT_MAGIC: u32 = 0xcafe_babe;
pub const MACHO_64_MAGIC: u32 = 0xfeed_facf;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const LC_SYMTAB: u32 = 0x2;
const LC_DYSYMTAB: u32 = 0xb;
const MH_EXECUTE: u32 = 2;
/// Far above any real table; stops a corrupt size from exhausting memory.
const MAX_SIZE: u32 = 256 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Program,
    Library,
}

pub struct Binary {
    pub kind: Kind,
    /// The functions it takes from libraries whose names start as asked for.
    pub imports: Vec<String>,
}

/// `None` if the file isn't Mach-O. Names have a leading underscore.
pub fn read(path: &Path, prefix: &str) -> io::Result<Option<Binary>> {
    let mut file = File::open(path)?;
    let Some(start) = start(&mut file)? else { return Ok(None) };
    let header = read_at(&mut file, start, 32)?;
    let kind = if le32(&header, 12)? == MH_EXECUTE { Kind::Program } else { Kind::Library };
    let commands = read_at(&mut file, start + 32, le32(&header, 20)?)?;
    let (mut symbols, mut undefined) = (None, None);
    let mut at = 0;
    for _ in 0..le32(&header, 16)? {
        let word = |i: usize| le32(&commands, at + i * 4);
        match word(0)? {
            LC_SYMTAB => symbols = Some((word(2)?, word(4)?, word(5)?)),
            LC_DYSYMTAB => undefined = Some((word(6)?, word(7)?)),
            _ => {}
        }
        at += word(1)?.max(8) as usize;
    }
    let mut imports = Vec::new();
    if let (Some((table, names, size)), Some((first, count))) = (symbols, undefined)
        && count > 0
    {
        let table = start + u64::from(table) + u64::from(first) * 16;
        let entries = read_at(&mut file, table, count.checked_mul(16).ok_or_else(corrupt)?)?;
        let names = read_at(&mut file, start + u64::from(names), size)?;
        for entry in entries.as_chunks::<16>().0 {
            let name = names.get(le32(entry, 0)? as usize..).ok_or_else(corrupt)?;
            if name.starts_with(prefix.as_bytes()) {
                let name = name.split(|&byte| byte == 0).next().unwrap_or_default();
                imports.push(String::from_utf8_lossy(name).into_owned());
            }
        }
    }
    Ok(Some(Binary { kind, imports }))
}

/// Where the program for this Mac starts within the file; `None` if the file isn't Mach-O.
pub fn start(file: &mut File) -> io::Result<Option<u64>> {
    let mut magic = [0; 4];
    match file.read_exact(&mut magic) {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        result => result?,
    }
    Ok(if u32::from_be_bytes(magic) == FAT_MAGIC {
        Some(arm64_slice(file)?)
    } else {
        (u32::from_le_bytes(magic) == MACHO_64_MAGIC).then_some(0)
    })
}

/// The offset of the arm64 slice, or of the first one if there is none.
fn arm64_slice(file: &mut File) -> io::Result<u64> {
    let count = be32(&read_at(file, 4, 4)?, 0)?;
    let table = read_at(file, 8, count.checked_mul(20).ok_or_else(corrupt)?)?;
    let mut first = None;
    for i in 0..count as usize {
        let offset = u64::from(be32(&table, i * 20 + 8)?);
        if be32(&table, i * 20)? == CPU_TYPE_ARM64 {
            return Ok(offset);
        }
        first.get_or_insert(offset);
    }
    first.ok_or_else(corrupt)
}

pub fn read_at(file: &mut File, offset: u64, size: u32) -> io::Result<Vec<u8>> {
    if size > MAX_SIZE {
        return Err(corrupt());
    }
    let mut bytes = vec![0; size as usize];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub fn be32(bytes: &[u8], at: usize) -> io::Result<u32> {
    word(bytes, at).map(u32::from_be_bytes)
}

pub fn le32(bytes: &[u8], at: usize) -> io::Result<u32> {
    word(bytes, at).map(u32::from_le_bytes)
}

fn word(bytes: &[u8], at: usize) -> io::Result<[u8; 4]> {
    let slice = bytes.get(at..at + 4).ok_or_else(corrupt)?;
    Ok(slice.try_into().expect("four bytes"))
}

pub fn corrupt() -> io::Error {
    invalid("damaged program")
}
