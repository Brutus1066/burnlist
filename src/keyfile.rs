//! Private key files: what they are and whether a passphrase protects them.

use crate::scan::Guard;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use sha2::{Digest, Sha256};

pub struct KeyFile {
    /// "ssh-ed25519 SHA256:..." when the file says so.
    pub label: String,
    pub guard: Guard,
    /// What tells this key from another. For OpenSSH keys that is the public half, so that
    /// adding a passphrase does not make it look like a new key.
    pub identity: String,
    pub is_hardware: bool,
    pub is_ssh: bool,
}

/// Reads the first private key in a text.
pub fn read(text: &str) -> Option<KeyFile> {
    if text.starts_with("PuTTY-User-Key-File-") {
        return putty(text);
    }
    // Certificates and parameters often stand in front of it.
    let (start, kind) = text.match_indices("-----BEGIN ").find_map(|(at, _)| {
        let kind = text[at + 11..].split("-----").next()?;
        (kind.ends_with("PRIVATE KEY") || kind.ends_with("PRIVATE KEY BLOCK")).then_some((at, kind))
    })?;
    let after = text.get(start + 11 + kind.len() + 5..)?;
    let body = after.split("-----END").next()?;
    // Also when the line breaks are written as \n in a variable.
    let body = body.replace("\\n", "\n").replace("\\r", "");
    let is_locked = kind.contains("ENCRYPTED") || body.contains("4,ENCRYPTED");
    let data: String = body.lines().map(str::trim).filter(|l| !l.contains(':')).collect();
    if data.len() < 40 {
        return None;
    }
    if kind == "OPENSSH PRIVATE KEY" {
        return openssh(&data);
    }
    let guard = if is_locked { Guard::Passphrase } else { Guard::Plain };
    let label = if is_locked { "encrypted private key" } else { "private key" };
    Some(KeyFile {
        label: label.into(),
        guard,
        identity: data,
        is_hardware: false,
        is_ssh: kind.starts_with("RSA") || kind.starts_with("EC"),
    })
}

fn decode(data: &str) -> Option<Vec<u8>> {
    STANDARD.decode(data).or_else(|_| STANDARD_NO_PAD.decode(data.trim_end_matches('='))).ok()
}

/// The format of openssh's PROTOCOL.key: a cipher name, then the public key in the clear.
fn openssh(data: &str) -> Option<KeyFile> {
    let bytes = decode(data)?;
    let mut rest = bytes.strip_prefix(b"openssh-key-v1\0")?;
    let cipher = field(&mut rest)?;
    let _kdf = field(&mut rest)?;
    let _options = field(&mut rest)?;
    let _count = rest.split_off(..4)?;
    let public = field(&mut rest)?;
    let kind = public_kind(public)?;
    Some(KeyFile {
        label: format!("{kind} {}", fingerprint(public)),
        guard: if cipher == b"none" { Guard::Plain } else { Guard::Passphrase },
        identity: STANDARD.encode(public),
        is_hardware: kind.starts_with("sk-"),
        is_ssh: true,
    })
}

fn putty(text: &str) -> Option<KeyFile> {
    let value = |name: &str| text.lines().find_map(|l| l.strip_prefix(name)).map(str::trim);
    let count: usize = value("Public-Lines:")?.parse().ok()?;
    let public: String =
        text.lines().skip_while(|l| !l.starts_with("Public-Lines:")).skip(1).take(count.min(1000)).map(str::trim).collect();
    let bytes = decode(&public)?;
    let kind = public_kind(&bytes)?;
    Some(KeyFile {
        label: format!("{kind} {}", fingerprint(&bytes)),
        guard: if value("Encryption:")? == "none" { Guard::Plain } else { Guard::Passphrase },
        identity: STANDARD.encode(&bytes),
        is_hardware: false,
        is_ssh: true,
    })
}

/// A length in four bytes, then that many bytes.
fn field<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = u32::from_be_bytes(rest.split_off(..4)?.try_into().ok()?) as usize;
    rest.split_off(..length)
}

fn public_kind(public: &[u8]) -> Option<String> {
    let mut rest = public;
    let kind = std::str::from_utf8(field(&mut rest)?).ok()?;
    (kind.len() < 60 && kind.is_ascii()).then(|| kind.to_string())
}

/// As ssh-keygen -l shows it.
fn fingerprint(public: &[u8]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(public)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &[u8]) -> Vec<u8> {
        [&(s.len() as u32).to_be_bytes(), s].concat()
    }

    fn sample(cipher: &[u8], kind: &[u8]) -> String {
        let public = [text(kind), text(&[7; 32])].concat();
        let all = [
            b"openssh-key-v1\0".to_vec(),
            text(cipher),
            text(b"none"),
            text(b""),
            1u32.to_be_bytes().to_vec(),
            text(&public),
            text(&[9; 64]),
        ]
        .concat();
        // Split, so that no whole key header stands in this file.
        format!("-----BEGIN OPENSSH {}\n{}\n-----END OPENSSH PRIVATE KEY-----\n", "PRIVATE KEY-----", STANDARD.encode(all))
    }

    #[test]
    fn tells_a_passphrase_and_keeps_the_identity() {
        let open = read(&sample(b"none", b"ssh-ed25519")).unwrap();
        let locked = read(&sample(b"aes256-ctr", b"ssh-ed25519")).unwrap();
        assert_eq!((open.guard, locked.guard), (Guard::Plain, Guard::Passphrase));
        assert_eq!(open.identity, locked.identity);
        assert!(open.label.starts_with("ssh-ed25519 SHA256:"));
        assert!(read(&sample(b"none", b"sk-ssh-ed25519@openssh.com")).unwrap().is_hardware);
    }

    #[test]
    fn broken_files_are_not_keys() {
        let good = sample(b"none", b"ssh-ed25519");
        for end in 0..good.len() {
            let _ = read(&good[..end]);
        }
        assert!(read("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----").is_none());
        assert!(read("nothing").is_none());
    }
}
