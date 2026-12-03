//! VMware VMDK images (piece D1), read through the `vmdk-core` crate (your choice): monolithic
//! and split sparse, streamOptimized, flat extents named by a descriptor, and snapshot chains
//! down to their base. Reads give the virtual disk's bytes; grains never written read as zeros
//! (or as the parent's in a chain).

use af_core::bytes::{ByteSource, Locator, MapBack};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{Arc, Mutex};

pub struct VmdkImage {
    reader: Mutex<::vmdk::VmdkChainReader>,
    len: u64,
    locator: Locator,
}

/// Whether a file starts like a VMDK: a sparse extent (`KDMV`), an ESXi COW disk (`COWD`) or a
/// text descriptor.
pub fn is_vmdk(head: &[u8]) -> bool {
    head.starts_with(b"KDMV")
        || head.starts_with(b"COWD")
        || head.starts_with(b"# Disk DescriptorFile")
}

impl VmdkImage {
    /// Opens the VMDK at `path` (a descriptor or a sparse file); its extents and parents are
    /// found beside it.
    pub fn open(path: &Path, locator: Locator) -> io::Result<Self> {
        let reader = ::vmdk::VmdkChainReader::open(path).map_err(io::Error::other)?;
        Ok(Self {
            len: reader.virtual_disk_size(),
            reader: Mutex::new(reader),
            locator,
        })
    }
}

impl ByteSource for VmdkImage {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.len {
            return Ok(0);
        }
        let want = buf
            .len()
            .min(usize::try_from(self.len - offset).unwrap_or(usize::MAX));
        let mut r = self
            .reader
            .lock()
            .map_err(|_| io::Error::other("VMDK reader poisoned"))?;
        r.seek(SeekFrom::Start(offset))?;
        let mut got = 0;
        while got < want {
            match r.read(&mut buf[got..want])? {
                0 => break,
                n => got += n,
            }
        }
        Ok(got)
    }

    fn locator(&self) -> &Locator {
        &self.locator
    }

    fn parent(&self) -> Option<&Arc<dyn ByteSource>> {
        None
    }

    fn map_back(&self, offset: u64) -> MapBack {
        if offset < self.len {
            MapBack::Root
        } else {
            MapBack::OutOfRange
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    /// Each VMDK kind `qemu-img` makes from the generated FAT32 stick (`cargo xtask fixtures`)
    /// reads byte for byte like it. Skips without `qemu-img` or the fixture.
    #[test]
    fn every_vmdk_kind_reads_like_the_raw_disk() {
        let raw = std::path::PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
            .join("af-stage3/fixtures/fat32.img");
        let qemu = Command::new("qemu-img").arg("--version").output();
        if !raw.is_file() || qemu.is_err() {
            return;
        }
        let want = crate::ewf::sha256_of(
            &crate::raw::RawImage::open(
                std::slice::from_ref(&raw),
                Locator::root("source.image", "raw"),
            )
            .unwrap(),
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        for kind in [
            "monolithicSparse",
            "streamOptimized",
            "twoGbMaxExtentSparse",
            "twoGbMaxExtentFlat",
            "monolithicFlat",
        ] {
            let out = dir.path().join(format!("{kind}.vmdk"));
            let ok = Command::new("qemu-img")
                .args(["convert", "-f", "raw", "-O", "vmdk", "-o"])
                .arg(format!("subformat={kind}"))
                .arg(&raw)
                .arg(&out)
                .status()
                .unwrap();
            assert!(ok.success(), "{kind}");
            let mut head = [0u8; 64];
            std::fs::File::open(&out)
                .unwrap()
                .read_exact(&mut head)
                .unwrap();
            assert!(is_vmdk(&head), "{kind}");
            let img = VmdkImage::open(&out, Locator::root("source.image", kind)).unwrap();
            assert_eq!(crate::ewf::sha256_of(&img).unwrap(), want, "{kind}");
        }
    }
}
