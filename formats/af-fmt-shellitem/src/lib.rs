//! Windows shell items from bytes (piece U12), after libfwsi's documentation: what a shellbag
//! value or a shortcut's ID list names, one item at a time. Each item starts with its size
//! (u16) and its class byte:
//!
//! - `0x1F` root folder: a GUID (This PC, Desktop, Downloads, ...), or in Windows 10's "users
//!   property view" layouts a drive (`D:\`) or a property store;
//! - `0x20`..`0x2F` volume: a drive letter; `0x2E` a folder GUID below This PC;
//! - `0x30`..`0x3F` file entry: name, size, modified time and attributes, and in its `BEEF0004`
//!   extension block the created and accessed times, the MFT reference and the long name;
//! - `0x40`..`0x4F` network location; `0x01` control panel category; `0x71` control panel item;
//! - `0x74` delegate folder ("Users Files"): a file entry wrapped in `CFSF`;
//! - `0x00` variable: a property store whose display name names it.
//!
//! FAT-style times stay raw (DOS date and time words, local time in an unknown zone).

/// What an item is, as SBECmd groups them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    RootFolder,
    /// A drive in Windows 10's users property view layout (`D:\`).
    UsersPropertyDrive,
    /// Another users property view item (search results, settings pages).
    UsersPropertyView,
    Volume,
    Directory,
    File,
    Network,
    ControlPanelCategory,
    ControlPanelItem,
    /// A delegate item (`CFSF`), such as a folder under "Users Files".
    Delegate,
    Variable,
    Other(u8),
}

/// One shell item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub class: Class,
    /// The name a path shows: a long file name, a drive, a known folder's name, or a GUID.
    pub name: String,
    /// The GUID of a root folder or control panel item, lowercase in braces.
    pub guid: Option<String>,
    /// File entries: the size the entry stores (folders have 0).
    pub size: Option<u32>,
    /// File entries: DOS (date, time) words, local time, as stored; (0, 0) is none.
    pub modified: Option<(u16, u16)>,
    pub created: Option<(u16, u16)>,
    pub accessed: Option<(u16, u16)>,
    /// File entries on NTFS: the MFT entry and sequence number (`BEEF0004` version 7 on).
    pub mft: Option<(u64, u16)>,
    /// How many extension blocks (`0xBEEFxxxx`) the item carries.
    pub extension_blocks: usize,
}

/// Reads one shell item, its size field included.
pub fn item(data: &[u8]) -> Result<Item, String> {
    let b = Bytes(data);
    let size = usize::from(b.u16(0)?);
    let data = b.get(0, size.max(3).min(data.len()))?;
    let b = Bytes(data);
    let class = b.u8(2)?;
    let mut it = Item {
        class: Class::Other(class),
        name: String::new(),
        guid: None,
        size: None,
        modified: None,
        created: None,
        accessed: None,
        mft: None,
        extension_blocks: extension_blocks(data),
    };
    match class {
        0x1F if b.u32(6).ok() == Some(0xF5A6_B710) => {
            it.class = Class::UsersPropertyDrive;
            it.name = ascii(b.get(13, data.len().saturating_sub(13))?);
        }
        0x1F if b
            .u16(4)
            .ok()
            .is_some_and(|s| usize::from(s) + 4 <= data.len())
            && b.u32(6).ok() == Some(0x23A3_DFD5) =>
        {
            it.class = Class::UsersPropertyView;
            it.name = property_name(data).unwrap_or_default();
        }
        0x1F => {
            let g = guid(b.get(4, 16)?);
            it.class = Class::RootFolder;
            it.name = known(&g).map_or_else(|| g.clone(), str::to_string);
            it.guid = Some(g);
        }
        // A folder GUID below This PC (Desktop, Downloads, Documents): a sort byte, then it.
        0x2E => {
            let g = guid(b.get(4, 16)?);
            it.class = Class::RootFolder;
            it.name = known(&g).map_or_else(|| g.clone(), str::to_string);
            it.guid = Some(g);
        }
        0x20..=0x2F => {
            it.class = Class::Volume;
            it.name = ascii(b.get(3, data.len().saturating_sub(3))?)
                .trim_end_matches('\\')
                .to_string();
        }
        0x30..=0x3F => {
            file_entry(data, &mut it)?;
        }
        0x40..=0x4F => {
            it.class = Class::Network;
            it.name = ascii(b.get(5, data.len().saturating_sub(5))?);
        }
        0x01 if b.u32(4).ok() == Some(0x39DE_2184) => {
            it.class = Class::ControlPanelCategory;
            let id = b.u32(8)?;
            it.name = CATEGORIES
                .get(id as usize)
                .map_or_else(|| format!("category {id}"), |c| (*c).to_string());
        }
        0x71 => {
            let g = guid(b.get(14, 16)?);
            it.class = Class::ControlPanelItem;
            it.name = known(&g).map_or_else(|| g.clone(), str::to_string);
            it.guid = Some(g);
        }
        0x74 if b.get(6, 4).ok() == Some(b"CFSF") => {
            // The wrapped file entry starts after the signature, with its own size.
            file_entry(b.get(10, data.len() - 10)?, &mut it)?;
            it.class = Class::Delegate;
            if let Some(long) = long_name(data) {
                it.name = long;
            }
        }
        0x00 => {
            it.class = Class::Variable;
            it.name = property_name(data).unwrap_or_default();
        }
        _ => {}
    }
    Ok(it)
}

/// The items of an ID list (a shortcut's `LinkTargetIDList`), up to its terminating zero size.
pub fn list(data: &[u8]) -> Vec<Result<Item, String>> {
    let mut out = vec![];
    let mut at = 0;
    while let Ok(size) = Bytes(data).u16(at) {
        if size < 3 {
            break;
        }
        out.push(item(&data[at..]));
        at += usize::from(size);
    }
    out
}

/// A file entry (classes `0x30` to `0x3F`): its primary fields, then `BEEF0004` if present.
fn file_entry(data: &[u8], it: &mut Item) -> Result<(), String> {
    let b = Bytes(data);
    let class = b.u8(2)?;
    it.class = if class & 0x01 != 0 {
        Class::Directory
    } else {
        Class::File
    };
    it.size = Some(b.u32(4)?);
    it.modified = Some((b.u16(8)?, b.u16(10)?));
    // The primary name: UTF-16 when the class says so, else the ANSI code page.
    let rest = b.get(14, data.len().saturating_sub(14))?;
    it.name = if class & 0x04 != 0 {
        utf16z(rest)
    } else {
        ascii(rest)
    };
    if let Some(at) = find(data, &0xBEEF_0004u32.to_le_bytes()).and_then(|s| s.checked_sub(4)) {
        let e = Bytes(&data[at..]);
        let version = e.u16(2)?;
        it.created = Some((e.u16(8)?, e.u16(10)?));
        it.accessed = Some((e.u16(12)?, e.u16(14)?));
        if version >= 7 {
            let r = e.u64(20)?;
            let (entry, seq) = (r & 0xFFFF_FFFF_FFFF, (r >> 48) as u16);
            // On exFAT and FAT these bytes are no MFT reference: sequence 0 with an entry.
            if seq != 0 || entry == 0 {
                it.mft = Some((entry, seq));
            }
        }
        if let Some(long) = long_name(data) {
            it.name = long;
        }
    }
    Ok(())
}

/// The long name in a `BEEF0004` block: its offset depends on the block's version.
fn long_name(data: &[u8]) -> Option<String> {
    let at = find(data, &0xBEEF_0004u32.to_le_bytes())?.checked_sub(4)?;
    let e = Bytes(&data[at..]);
    let version = e.u16(2).ok()?;
    let start = match version {
        9.. => 46,
        8 => 42,
        7 => 38,
        3..=6 => 20,
        _ => return None,
    };
    let size = usize::from(e.u16(0).ok()?);
    Some(utf16z(e.get(start, size.checked_sub(start)?).ok()?)).filter(|n| !n.is_empty())
}

/// The display name (`System.ItemNameDisplay`, property 10 of `B725F130-...`) in a property
/// store the item holds.
fn property_name(data: &[u8]) -> Option<String> {
    const FMTID: [u8; 16] = [
        0x30, 0xF1, 0x25, 0xB7, 0xEF, 0x47, 0x1A, 0x10, 0xA5, 0xF1, 0x02, 0x60, 0x8C, 0x9E, 0xEB,
        0xAC,
    ];
    let mut sig = b"1SPS".to_vec();
    sig.extend(FMTID);
    let at = find(data, &sig)?;
    let b = Bytes(data);
    let mut v = at + sig.len();
    loop {
        let size = b.u32(v).ok()? as usize;
        if size == 0 {
            return None;
        }
        // Value: size, ID, a reserved byte, then the typed value (VT_LPWSTR is 0x1F).
        if b.u32(v + 4).ok()? == 10 && b.u32(v + 9).ok()? == 0x1F {
            let chars = b.u32(v + 13).ok()? as usize;
            return Some(utf16z(b.get(v + 17, chars.checked_mul(2)?).ok()?));
        }
        v = v.checked_add(size)?;
    }
}

/// Extension blocks carry a `0xBEEFxxxx` signature 4 bytes into their header.
fn extension_blocks(data: &[u8]) -> usize {
    data.windows(4)
        .filter(|w| w[2] == 0xEF && w[3] == 0xBE)
        .count()
}

fn find(data: &[u8], what: &[u8]) -> Option<usize> {
    data.windows(what.len()).position(|w| w == what)
}

/// A GUID as stored (little-endian first three fields), lowercase in braces.
pub fn guid(g: &[u8]) -> String {
    let hex = |r: &[u8]| r.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let le = |r: &[u8]| {
        r.iter()
            .rev()
            .map(|x| format!("{x:02x}"))
            .collect::<String>()
    };
    format!(
        "{{{}-{}-{}-{}-{}}}",
        le(&g[0..4]),
        le(&g[4..6]),
        le(&g[6..8]),
        hex(&g[8..10]),
        hex(&g[10..16])
    )
}

/// Names of shell folders, known folders and control panel items by GUID, as SBECmd and
/// JLECmd show them.
pub fn known(guid: &str) -> Option<&'static str> {
    let g = guid.trim_matches(['{', '}']).to_ascii_lowercase();
    KNOWN.iter().find(|(k, _)| *k == g).map(|(_, n)| *n)
}

/// shortcut(AF-40): only the folders seen on the course images and common ones; SBECmd's table is
/// larger (third-party folders such as Box Sync), so an unknown GUID shows as itself.
const KNOWN: &[(&str, &str)] = &[
    ("20d04fe0-3aea-1069-a2d8-08002b30309d", "This PC"),
    ("b4bfcc3a-db2c-424c-b029-7fe99a87c641", "Desktop"),
    (
        "754ac886-df64-4cba-86b5-f7fbf4fbcef5",
        "ThisPCDesktopFolder",
    ),
    ("a8cdff1c-4878-43be-b5fd-f8091c1c60d0", "Documents"),
    ("d3162b92-9365-467a-956b-92703aca08af", "Documents"),
    ("fdd39ad0-238f-46af-adb4-6c85480369c7", "Personal"),
    ("374de290-123f-4565-9164-39c4925e467b", "Downloads"),
    ("088e3905-0323-4b02-9826-5d99428e115f", "Downloads"),
    ("3dfdf296-dbec-4fb4-81d1-6a3438bcf4de", "Music"),
    ("1cf1260c-4dd0-4ebb-811f-33c572699fde", "Music"),
    ("4bd8d571-6d19-48d3-be97-422220080e43", "My Music"),
    ("24ad3ad4-a569-4530-98e1-ab02f9417aa8", "Pictures"),
    ("3add1653-eb32-4cb0-bbd7-dfa0abb5acca", "Pictures"),
    ("33e28130-4e1e-4676-835a-98395c3bc3bb", "My Pictures"),
    ("f86fa3ab-70d2-4fc7-9c99-fcbf05467f3a", "Videos"),
    ("a0953c92-50dc-43bf-be83-3742fed03c9c", "Videos"),
    ("18989b1d-99b5-455b-841c-ab7c74e4ddfc", "My Video"),
    ("26ee0668-a00a-44d7-9371-beb064c98683", "ControlPanelHome"),
    ("21ec2020-3aea-1069-a2dd-08002b30309d", "Control Panel"),
    ("679f85cb-0220-4080-b29b-5540cc05aab6", "Quick Access"),
    ("f874310e-b6b7-47dc-bc84-b9e6b38f5903", "Home"),
    (
        "f02c1a0d-be21-4350-88b0-7367fc96ef3c",
        "Computers and Devices",
    ),
    ("208d2c60-3aea-1069-a2d7-08002b30309d", "My Network Places"),
    ("018d5c66-4533-4307-9b53-224de2ed1fe6", "OneDrive"),
    (
        "59031a47-3f72-44a7-89c5-5595fe6b30ee",
        "Shared Documents Folder (Users Files)",
    ),
    ("645ff040-5081-101b-9f08-00aa002f954e", "Recycle Bin"),
    ("031e4825-7b94-4dc3-b131-e946b44c8dd5", "Libraries"),
    ("04731b67-d933-450a-90e6-4acd2e9408fe", "CLSID_SearchFolder"),
    ("d9ef8727-cac2-4e60-809e-86f80a666c91", "Secure Startup"),
    (
        "7007acc7-3202-11d1-aad2-00805fc1270e",
        "Network Connections",
    ),
    ("bb06c0e4-d293-4f75-8a90-cb05b6477eee", "System"),
    ("025a5937-a6be-4686-a844-36fe4bec8b6d", "Power Options"),
];

/// Control panel categories by number (Windows 7 on).
const CATEGORIES: [&str; 12] = [
    "All Control Panel Items",
    "Appearance and Personalization",
    "Hardware and Sound",
    "Network and Internet",
    "Sound, Speech and Audio Devices",
    "System and Security",
    "Clock, Language, and Region",
    "Ease of Access",
    "Programs",
    "User Accounts",
    "Security Center",
    "Mobile PC",
];

/// Up to the first NUL, read as Latin-1 (shortcut(AF-39): the system's ANSI code page differs in
/// 0x80 to 0x9F; read it from the image when a non-ASCII 8.3 name turns up).
fn ascii(b: &[u8]) -> String {
    b.iter()
        .take_while(|&&c| c != 0)
        .map(|&c| char::from(c))
        .collect()
}

/// UTF-16LE up to the first NUL.
fn utf16z(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

/// Bounds-checked little-endian reads.
#[derive(Clone, Copy)]
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn get(self, at: usize, len: usize) -> Result<&'a [u8], String> {
        self.0
            .get(at..at.checked_add(len).ok_or("offset overflow")?)
            .ok_or_else(|| format!("shell item ends before byte {}", at + len))
    }
    fn u8(self, at: usize) -> Result<u8, String> {
        Ok(self.get(at, 1)?[0])
    }
    fn u16(self, at: usize) -> Result<u16, String> {
        Ok(u16::from_le_bytes(
            self.get(at, 2)?.try_into().expect("2 bytes"),
        ))
    }
    fn u32(self, at: usize) -> Result<u32, String> {
        Ok(u32::from_le_bytes(
            self.get(at, 4)?.try_into().expect("4 bytes"),
        ))
    }
    fn u64(self, at: usize) -> Result<u64, String> {
        Ok(u64::from_le_bytes(
            self.get(at, 8)?.try_into().expect("8 bytes"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Items from the exam image's and LoneWolf's shellbags.
    #[test]
    fn items_from_the_course_images() {
        let name = |h: &str| {
            let i = item(&hex(h)).unwrap();
            (i.class, i.name)
        };
        assert_eq!(
            name("14001f50e04fd020ea3a6910a2d808002b30309d0000"),
            (Class::RootFolder, "This PC".into())
        );
        assert_eq!(
            name("19002f453a5c000000000000000000000000000000000000000000"),
            (Class::Volume, "E:".into())
        );
        assert_eq!(
            name("0c0001008421de39050000000000"),
            (Class::ControlPanelCategory, "System and Security".into())
        );
        assert_eq!(
            name("1e007180000000000000000000002787efd9c2ca604e809e86f80a666c910000"),
            (Class::ControlPanelItem, "Secure Startup".into())
        );
        assert_eq!(
            name(
                "55001f002f0010b7a6f519002f443a5c00000000000000000000000000000000000000000000\
                 000000000000000000000000000000741a595e96dfd3488d671733bcee28ba772cfbf52f0e16\
                 4aa3813e560c68bc830000"
            ),
            (Class::UsersPropertyDrive, "D:\\".into())
        );
        // LoneWolf's C:\Users: an NTFS folder with its MFT reference and long name.
        let users = item(&hex(
            "78003100000000007b4c914c1100557365727300640009000400efbe3d4ba6457b4c914c2e00000089\
             0500000000010000000000000000003a0000000000c380230055007300650072007300000040007300\
             680065006c006c00330032002e0064006c006c002c002d0032003100380031003300000014000000",
        ))
        .unwrap();
        assert_eq!(
            (users.class, users.name.as_str(), users.mft),
            (Class::Directory, "Users", Some((1417, 1)))
        );
        assert_eq!(users.modified, Some((0x4c7b, 0x4c91)));
        // A delegate folder under "Users Files".
        let dropbox = item(&hex(
            "820074001c004346534616003100000000007c4cce00100044726f70626f78000000741a595e96dfd3\
             488d671733bcee28bac5cdfadf9f6756418947c5c76bc0b67f400009000400efbe7c4cce007c4cce00\
             2e000000d020020000000300000000000000000000000000000074392300440072006f00700062006f\
             007800000042000000",
        ))
        .unwrap();
        assert_eq!(
            (dropbox.class, dropbox.name.as_str(), dropbox.mft),
            (Class::Delegate, "Dropbox", Some((139_472, 3)))
        );
    }

    /// LoneWolf: `This PC\Downloads` (class 0x2E), and `F:\Programs\Imager_Lite_3.1.1` on an
    /// exFAT stick, whose `BEEF0004` holds no MFT reference (SBECmd prints its bytes as one).
    #[test]
    fn folders_below_this_pc_and_exfat_folders() {
        let downloads = item(&hex(
            "3a002e8005398e082303024b98265d99428e115f260001002600efbe11000000f07734a3acc5d301e3\
             37a85a2ac6d301e337a85a2ac6d30114000000",
        ))
        .unwrap();
        assert_eq!(
            (downloads.class, downloads.name.as_str()),
            (Class::RootFolder, "Downloads")
        );
        let imager = item(&hex(
            "7400310000000000624c58861000496d616765725f4c6974655f332e312e3100540009000400efbe62\
             4c5886624c57862e000000000ce6111a000000000000000000000000000000000060a62f0149006d00\
             61006700650072005f004c006900740065005f0033002e0031002e003100000020000000",
        ))
        .unwrap();
        assert_eq!(
            (imager.name.as_str(), imager.mft),
            ("Imager_Lite_3.1.1", None)
        );
    }

    #[test]
    fn short_or_empty_bytes_are_errors_not_panics() {
        assert!(item(&[]).is_err());
        assert!(item(&[0x14, 0, 0x1F]).is_err());
        assert!(list(&[0, 0]).is_empty());
    }
}
