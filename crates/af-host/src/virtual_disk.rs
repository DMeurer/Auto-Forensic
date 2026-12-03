//! Virtual disk images read through their family crates (your choice), as the disk the guest
//! saw: VMware VMDK (piece D1, `vmdk-core`: monolithic and split sparse, streamOptimized, flat
//! extents named by a descriptor, snapshot chains down to their base) and Hyper-V VHDX (D2,
//! `vhdx-core`: fixed and dynamic, a dirty log replayed in memory). Blocks never written read as
//! zeros. Both are recognised by their first bytes, not their extension.

use af_core::bytes::{ByteSource, Locator, MapBack};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{Arc, Mutex};

trait ReadSeek: Read + Seek + Send {}
impl<T: Read + Seek + Send> ReadSeek for T {}

/// A virtual disk: its crate's reader behind a lock, for reads at offsets.
pub struct VirtualDisk {
    reader: Mutex<Box<dyn ReadSeek>>,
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

/// Whether a file starts like a VHDX (its file type identifier).
pub fn is_vhdx(head: &[u8]) -> bool {
    head.starts_with(b"vhdxfile")
}

/// Whether a file starts like a dynamic VHD (a copy of its footer, `conectix`), which af doesn't
/// read yet (your choice: VHDX only for now). A fixed VHD is the raw disk with a footer at its
/// end, and reads as raw.
pub fn is_dynamic_vhd(head: &[u8]) -> bool {
    head.starts_with(b"conectix")
}

impl VirtualDisk {
    /// Opens the VMDK at `path` (a descriptor or a sparse file); its extents and parents are
    /// found beside it.
    pub fn open_vmdk(path: &Path, locator: Locator) -> io::Result<Self> {
        let r = ::vmdk::VmdkChainReader::open(path).map_err(io::Error::other)?;
        Ok(Self::new(r.virtual_disk_size(), Box::new(r), locator))
    }

    /// Opens the VHDX at `path`. A differencing VHDX is an error: its parent isn't read yet.
    pub fn open_vhdx(path: &Path, locator: Locator) -> io::Result<Self> {
        let r = ::vhdx::VhdxReader::open(path).map_err(|e| match e {
            ::vhdx::VhdxError::DifferencingNotSupported => io::Error::new(
                io::ErrorKind::Unsupported,
                "differencing VHDX: reading through its parent isn't supported yet",
            ),
            e => io::Error::other(e),
        })?;
        Ok(Self::new(r.virtual_disk_size(), Box::new(r), locator))
    }

    fn new(len: u64, reader: Box<dyn ReadSeek>, locator: Locator) -> Self {
        Self {
            reader: Mutex::new(reader),
            len,
            locator,
        }
    }
}

impl ByteSource for VirtualDisk {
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
            .map_err(|_| io::Error::other("virtual disk reader poisoned"))?;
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
            let img = VirtualDisk::open_vmdk(&out, Locator::root("source.image", kind)).unwrap();
            assert_eq!(crate::ewf::sha256_of(&img).unwrap(), want, "{kind}");
        }
    }

    /// A fixed and a dynamic VHDX made by `qemu-img` from the FAT32 fixture read like it.
    #[test]
    fn vhdx_reads_like_the_raw_disk() {
        let raw = std::path::PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
            .join("af-stage3/fixtures/fat32.img");
        if !raw.is_file() || Command::new("qemu-img").arg("--version").output().is_err() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        for subformat in ["fixed", "dynamic"] {
            let out = dir.path().join(format!("{subformat}.vhdx"));
            let ok = Command::new("qemu-img")
                .args(["convert", "-f", "raw", "-O", "vhdx", "-o"])
                .arg(format!("subformat={subformat}"))
                .arg(&raw)
                .arg(&out)
                .status()
                .unwrap();
            assert!(ok.success(), "{subformat}");
            let mut head = [0u8; 8];
            std::fs::File::open(&out)
                .unwrap()
                .read_exact(&mut head)
                .unwrap();
            assert!(is_vhdx(&head), "{subformat}");
            let img =
                VirtualDisk::open_vhdx(&out, Locator::root("source.image", subformat)).unwrap();
            // qemu-img rounds the virtual size up to whole blocks: compare the fixture's length.
            let mut a = vec![0u8; usize::try_from(img.len()).unwrap()];
            img.read_exact_at(0, &mut a).unwrap();
            let fixture = std::fs::read(&raw).unwrap();
            assert_eq!(&a[..fixture.len()], &fixture[..], "{subformat}");
            assert!(a[fixture.len()..].iter().all(|&b| b == 0), "{subformat}");
        }
    }

    /// A dynamic VHD is refused with a reason (your choice: VHDX only for now); a fixed VHD
    /// reads as raw, its data first and its footer after.
    #[test]
    fn dynamic_vhd_is_refused_and_fixed_vhd_reads_as_raw() {
        let raw = std::path::PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
            .join("af-stage3/fixtures/fat32.img");
        if !raw.is_file() || Command::new("qemu-img").arg("--version").output().is_err() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let fixture = std::fs::read(&raw).unwrap();
        for subformat in ["dynamic", "fixed"] {
            let out = dir.path().join(format!("{subformat}.vhd"));
            let ok = Command::new("qemu-img")
                .args(["convert", "-f", "raw", "-O", "vpc", "-o"])
                .arg(format!("subformat={subformat},force_size=on"))
                .arg(&raw)
                .arg(&out)
                .status()
                .unwrap();
            assert!(ok.success(), "{subformat}");
            let img = crate::ewf::open_image(&[out], Locator::root("source.image", subformat));
            match subformat {
                "dynamic" => assert_eq!(img.err().unwrap().kind(), io::ErrorKind::Unsupported),
                _ => {
                    let img = img.unwrap();
                    let mut a = vec![0u8; fixture.len()];
                    img.read_exact_at(0, &mut a).unwrap();
                    assert_eq!(a, fixture);
                }
            }
        }
    }
}
