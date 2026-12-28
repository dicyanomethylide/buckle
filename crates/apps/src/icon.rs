use std::fs;
use std::path::Path;

use crate::App;

/// Pixel sizes that look sharp at up to 64 points, best first: 128, 256, 64@2x, 128@2x, 512.
const TYPES: [&[u8; 4]; 5] = [b"ic07", b"ic08", b"ic12", b"ic13", b"ic09"];

impl App {
    /// The app's icon as PNG data. `None` if it has none, or only in a format besides PNG.
    pub fn icon(&self) -> Option<Vec<u8>> {
        let contents = self.path.join("Contents");
        let name =
            crate::info_plist(&contents).ok()?.get("CFBundleIconFile")?.as_string()?.to_owned();
        // The name is untrusted, and must stay inside the bundle.
        let name = Path::new(&name).file_name()?;
        let mut file = contents.join("Resources").join(name);
        if file.extension().is_none_or(|e| e != "icns") {
            file.as_mut_os_string().push(".icns");
        }
        png(&fs::read(file).ok()?)
    }
}

/// Finds a PNG in an `icns` file: a magic number, then entries of type, total length and data.
fn png(icns: &[u8]) -> Option<Vec<u8>> {
    let mut rest = icns.strip_prefix(b"icns")?.get(4..)?;
    let mut entries = Vec::new();
    while let Some((header, _)) = rest.split_at_checked(8) {
        let length = u32::from_be_bytes(header[4..].try_into().ok()?) as usize;
        let Some(data) = rest.get(8..length) else { break };
        entries.push((&header[..4], data));
        rest = &rest[length..];
    }
    TYPES.iter().find_map(|kind| {
        let (_, data) = entries.iter().find(|(k, d)| k == kind && d.starts_with(b"\x89PNG"))?;
        Some(data.to_vec())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_a_png_and_survives_damage() {
        let entry = |kind: &[u8], data: &[u8]| {
            [kind, &(data.len() as u32 + 8).to_be_bytes(), data].concat()
        };
        let file = |entries: &[Vec<u8>]| [b"icns\0\0\0\0".to_vec(), entries.concat()].concat();
        let (small, large) = (b"\x89PNG small".as_slice(), b"\x89PNG large".as_slice());
        let good = file(&[entry(b"ic09", large), entry(b"TOC ", b"xx"), entry(b"ic07", small)]);
        assert_eq!(png(&good).as_deref(), Some(small));
        assert_eq!(
            png(&file(&[entry(b"ic07", b"jpeg 2000"), entry(b"ic09", large)])).as_deref(),
            Some(large)
        );
        for length in 0..good.len() {
            png(&good[..length]);
        }
        let lying = file(&[
            [b"ic07".as_slice(), &[0; 4]].concat(),
            [b"ic07".as_slice(), &[255; 4]].concat(),
        ]);
        assert_eq!(png(&lying), None);
    }
}
