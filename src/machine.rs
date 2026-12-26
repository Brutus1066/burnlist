//! The computer being looked at: its folders, variables and clock. Tests make one of these from
//! a temporary folder, for any of the three systems.

use std::collections::BTreeMap;
use std::fs::{self, Metadata};
use std::io::{ErrorKind, Read as _, Seek, SeekFrom};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Os {
    Linux,
    Mac,
    Windows,
}

impl Os {
    pub fn here() -> Self {
        if cfg!(windows) {
            Os::Windows
        } else if cfg!(target_os = "macos") {
            Os::Mac
        } else {
            Os::Linux
        }
    }
}

pub struct Machine {
    pub os: Os,
    pub home: PathBuf,
    /// Empty when another home folder is looked at: these variables belong to this one.
    pub vars: BTreeMap<String, String>,
    /// Seconds since 1970.
    pub now: i64,
}

/// What came of reading a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Read {
    Missing,
    Text(String),
    /// Only the end of a long file, and a note that says so.
    End(String, String),
    /// It is there but was not read, and why.
    Skipped(String),
}

/// Settings files are small. A bigger one is something else.
const LARGEST: u64 = 8 * 1024 * 1024;

impl Machine {
    pub fn here() -> Result<Self, String> {
        let home = std::env::home_dir().filter(|h| h.is_dir()).ok_or("could not find your home folder; name it with --home")?;
        let vars = std::env::vars_os().filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?))).collect();
        Ok(Self { os: Os::here(), home, vars, now: now() })
    }

    /// Another home folder, such as a mounted disk or a backup.
    pub fn at(home: PathBuf) -> Self {
        // Its system can be another one than this: go by the folders in it.
        let os = if home.join("AppData").is_dir() {
            Os::Windows
        } else if home.join("Library").join("Preferences").is_dir() {
            Os::Mac
        } else {
            Os::Linux
        };
        Self { os, home, vars: BTreeMap::new(), now: now() }
    }

    pub fn var(&self, name: &str) -> Option<&str> {
        // Windows does not tell upper and lower case apart in names.
        let found = if self.os == Os::Windows {
            self.vars.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v)
        } else {
            self.vars.get(name)
        };
        found.map(String::as_str).filter(|v| !v.is_empty())
    }

    pub fn var_path(&self, name: &str) -> Option<PathBuf> {
        self.var(name).map(|v| self.untilde(v))
    }

    pub fn untilde(&self, text: &str) -> PathBuf {
        match text.strip_prefix("~/").or_else(|| text.strip_prefix("~\\")) {
            Some(rest) => self.home.join(rest),
            None => PathBuf::from(text),
        }
    }

    /// `a/b` below the home folder.
    pub fn at_home(&self, path: &str) -> PathBuf {
        join(&self.home, path)
    }

    /// `%APPDATA%` on Windows.
    pub fn roaming(&self, path: &str) -> PathBuf {
        join(&self.var_path("APPDATA").unwrap_or_else(|| self.at_home("AppData/Roaming")), path)
    }

    /// `%LOCALAPPDATA%` on Windows.
    pub fn local(&self, path: &str) -> PathBuf {
        join(&self.var_path("LOCALAPPDATA").unwrap_or_else(|| self.at_home("AppData/Local")), path)
    }

    /// `~/.config` or where XDG_CONFIG_HOME says.
    pub fn config(&self, path: &str) -> PathBuf {
        join(&self.var_path("XDG_CONFIG_HOME").unwrap_or_else(|| self.at_home(".config")), path)
    }

    pub fn data(&self, path: &str) -> PathBuf {
        join(&self.var_path("XDG_DATA_HOME").unwrap_or_else(|| self.at_home(".local/share")), path)
    }

    /// `~/Library/Application Support` on a Mac.
    pub fn support(&self, path: &str) -> PathBuf {
        join(&self.at_home("Library/Application Support"), path)
    }

    /// Where a program that follows each system's custom keeps its settings.
    pub fn app(&self, path: &str) -> PathBuf {
        match self.os {
            Os::Linux => self.config(path),
            Os::Mac => self.support(path),
            Os::Windows => self.roaming(path),
        }
    }

    /// The path as shown: `~` for the home folder.
    pub fn show(&self, path: &Path) -> String {
        let text = match path.strip_prefix(&self.home) {
            Ok(rest) if rest.as_os_str().is_empty() => "~".to_string(),
            Ok(rest) => format!("~{}{}", std::path::MAIN_SEPARATOR, rest.display()),
            Err(_) => path.display().to_string(),
        };
        clean(&text)
    }
}

pub fn join(base: &Path, path: &str) -> PathBuf {
    path.split('/').filter(|p| !p.is_empty()).fold(base.to_path_buf(), |at, part| at.join(part))
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// Names come from files and folders that anyone may have made: without control characters
/// and invisible ones, they cannot redraw the terminal or hide a part of themselves.
pub fn clean(text: &str) -> String {
    text.chars().map(|c| if c.is_control() || is_hidden(c) { '\u{fffd}' } else { c }).collect()
}

fn is_hidden(c: char) -> bool {
    matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
}

/// Files kept online by OneDrive, iCloud and others: reading one would download it.
pub fn is_online_only(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // OFFLINE, RECALL_ON_OPEN, RECALL_ON_DATA_ACCESS
        meta.file_attributes() & (0x1000 | 0x4_0000 | 0x40_0000) != 0
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt;
        // SF_DATALESS
        meta.st_flags() & 0x4000_0000 != 0
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = meta;
        false
    }
}

pub fn read(path: &Path) -> Read {
    read_up_to(path, LARGEST, false)
}

/// The last part of a file that may be long, such as a shell history.
pub fn read_end(path: &Path, most: u64) -> Read {
    read_up_to(path, most, true)
}

fn read_up_to(path: &Path, most: u64, is_end_enough: bool) -> Read {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => return Read::Missing,
        Err(e) => return Read::Skipped(reason(&e)),
    };
    // Opening a pipe would wait for ever.
    if !meta.is_file() {
        return if meta.is_dir() { Read::Missing } else { Read::Skipped("not an ordinary file".into()) };
    }
    if is_online_only(&meta) {
        return Read::Skipped("kept online only, so not downloaded".into());
    }
    if meta.len() > most && !is_end_enough {
        return Read::Skipped(format!("too big for a settings file ({} MB)", meta.len() / 1024 / 1024));
    }
    let bytes = || -> std::io::Result<Vec<u8>> {
        let mut file = fs::File::open(path)?;
        if meta.len() > most {
            file.seek(SeekFrom::Start(meta.len() - most))?;
        }
        let mut bytes = Vec::new();
        // It can grow while it is read.
        file.take(most).read_to_end(&mut bytes)?;
        Ok(bytes)
    };
    match bytes() {
        Ok(b) if meta.len() > most => Read::End(decode(b), format!("only the last {} MB were read", (most / 1024 / 1024).max(1))),
        Ok(b) => Read::Text(decode(b)),
        Err(e) => Read::Skipped(reason(&e)),
    }
}

pub fn reason(e: &std::io::Error) -> String {
    match e.kind() {
        ErrorKind::PermissionDenied => "no permission to read it".into(),
        ErrorKind::NotFound => "it went away while reading".into(),
        _ if e.raw_os_error() == Some(32) && cfg!(windows) => "in use by another program".into(),
        _ => clean(&e.to_string()),
    }
}

/// UTF-8, or the UTF-16 that Windows PowerShell writes with `>`.
pub fn decode(bytes: Vec<u8>) -> String {
    let wide = |pair: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = bytes[2..].as_chunks::<2>().0.iter().map(|c| pair(*c)).collect();
        String::from_utf16_lossy(&units)
    };
    match bytes.as_slice() {
        [0xff, 0xfe, ..] => wide(u16::from_le_bytes),
        [0xfe, 0xff, ..] => wide(u16::from_be_bytes),
        [0xef, 0xbb, 0xbf, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        // Without a second copy: a log can be large.
        _ => String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_utf16_and_byte_order_marks() {
        let wide: Vec<u8> = [0xff, 0xfe].into_iter().chain("A=é".encode_utf16().flat_map(u16::to_le_bytes)).collect();
        assert_eq!(decode(wide.to_vec()), "A=é");
        assert_eq!(decode(b"\xef\xbb\xbfA=1".to_vec()), "A=1");
        assert_eq!(decode([0xff, 0xfe].to_vec()), "");
    }

    #[test]
    fn names_cannot_carry_terminal_codes() {
        assert_eq!(clean("a\x1b[2Jb\u{202e}c"), "a\u{fffd}[2Jb\u{fffd}c");
    }

    #[test]
    fn a_file_that_is_too_big_is_reported_not_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        fs::write(&path, "0123456789").unwrap();
        assert!(matches!(read_up_to(&path, 4, false), Read::Skipped(_)));
        assert_eq!(read_up_to(&path, 4, true), Read::End("6789".into(), "only the last 1 MB were read".into()));
        assert_eq!(read(&dir.path().join("no")), Read::Missing);
        assert_eq!(read(&path.join("below-a-file")), Read::Missing);
    }
}
