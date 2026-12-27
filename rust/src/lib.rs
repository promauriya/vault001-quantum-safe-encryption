//! Vault001: quantum-resistant file encryption. Format: see SPEC.md
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use subtle::ConstantTimeEq;

const MAGIC: &[u8; 8] = b"VAULT001";
const INFO: &[u8] = b"vault.mjs v1";
const KEY_PREFIX: &str = "vault-key-1:";
const TAG: usize = 16;
const CHUNK: usize = 1_048_576;
const HEADER: usize = 72;

#[derive(Debug)]
pub enum Error {
    InvalidKey,
    NotVault,
    WrongKey,
    Altered,
    TooLarge,
    Exists(String),
    Io(io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::InvalidKey => f.write_str("This is not a valid key."),
            Error::NotVault => f.write_str("This is not a Vault001 file."),
            Error::WrongKey => f.write_str("Wrong key, or the file is damaged."),
            Error::Altered => f.write_str("The file was damaged or altered."),
            Error::TooLarge => f.write_str("The file is too large."),
            Error::Exists(p) => write!(f, "{p} already exists."),
            Error::Io(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}
type Result<T> = std::result::Result<T, Error>;

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|e| Error::Io(io::Error::new(io::ErrorKind::Other, e.to_string())))?;
    Ok(b)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Returns a new random key as text. Store it safely: it cannot be recovered.
pub fn generate_key() -> Result<String> {
    Ok(format!("{KEY_PREFIX}{}", hex(&random::<32>()?)))
}

fn parse_key(text: &str) -> Result<[u8; 32]> {
    let h = text.trim().strip_prefix(KEY_PREFIX).ok_or(Error::InvalidKey)?;
    if h.len() != 64 || !h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(Error::InvalidKey);
    }
    let mut raw = [0u8; 32];
    for (i, out) in raw.iter_mut().enumerate() {
        *out = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).map_err(|_| Error::InvalidKey)?;
    }
    Ok(raw)
}

fn derive(master: &[u8], salt: &[u8]) -> (Aes256Gcm, [u8; 32]) {
    let mut out = [0u8; 64];
    hkdf::Hkdf::<sha2::Sha512>::new(Some(salt), master)
        .expand(INFO, &mut out)
        .expect("64 bytes is a valid HKDF-SHA-512 length");
    let aead = Aes256Gcm::new_from_slice(&out[..32]).expect("32-byte key");
    (aead, out[32..].try_into().expect("32 bytes"))
}

fn nonce(index: u64, last: bool) -> Result<[u8; 12]> {
    let index = u32::try_from(index).map_err(|_| Error::TooLarge)?;
    let mut n = [0u8; 12];
    n[7..11].copy_from_slice(&index.to_be_bytes());
    n[11] = last as u8;
    Ok(n)
}

fn read(input: &mut dyn Read, size: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(size);
    input.take(size as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

// Empty input still produces one (empty) block, marked as the last.
fn each_block(
    input: &mut dyn Read,
    size: usize,
    mut f: impl FnMut(&[u8], u64, bool) -> Result<()>,
) -> Result<()> {
    let mut current = read(input, size)?;
    let mut index = 0;
    loop {
        let next = if current.len() == size { read(input, size)? } else { Vec::new() };
        f(&current, index, next.is_empty())?;
        if next.is_empty() {
            return Ok(());
        }
        current = next;
        index += 1;
    }
}

fn encrypt_stream(key: &str, input: &mut dyn Read, output: &mut dyn Write) -> Result<()> {
    let master = parse_key(key)?;
    let salt = random::<32>()?;
    let (aead, check) = derive(&master, &salt);
    let header = [&MAGIC[..], &salt, &check].concat();
    output.write_all(&header)?;
    each_block(input, CHUNK, |block, i, last| {
        let n = nonce(i, last)?;
        let data = aead
            .encrypt(Nonce::from_slice(&n), Payload { msg: block, aad: &header })
            .map_err(|_| Error::TooLarge)?;
        Ok(output.write_all(&data)?)
    })
}

fn decrypt_stream(key: &str, input: &mut dyn Read, output: &mut dyn Write) -> Result<()> {
    let master = parse_key(key)?;
    let header = read(input, HEADER)?;
    if header.len() < HEADER || &header[..8] != MAGIC {
        return Err(Error::NotVault);
    }
    let (aead, check) = derive(&master, &header[8..40]);
    if !bool::from(check.ct_eq(&header[40..])) {
        return Err(Error::WrongKey);
    }
    each_block(input, CHUNK + TAG, |block, i, last| {
        let n = nonce(i, last)?;
        let plain = aead
            .decrypt(Nonce::from_slice(&n), Payload { msg: block, aad: &header })
            .map_err(|_| Error::Altered)?;
        Ok(output.write_all(&plain)?)
    })
}

/// Encrypts data held in memory.
pub fn encrypt(key: &str, mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    encrypt_stream(key, &mut data, &mut out)?;
    Ok(out)
}

/// Decrypts data held in memory. Fails if the key is wrong or the data was altered.
pub fn decrypt(key: &str, mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    decrypt_stream(key, &mut data, &mut out)?;
    Ok(out)
}

/// Creates a new file that only the current user can read (on Unix).
pub fn create_private(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

type Job = fn(&str, &mut dyn Read, &mut dyn Write) -> Result<()>;

// The output gets its real name only after everything has succeeded.
fn on_files(run: Job, key: &str, input: &Path, output: &Path) -> Result<()> {
    if output.exists() {
        return Err(Error::Exists(output.display().to_string()));
    }
    let mut src = File::open(input)?;
    let mut name = output.as_os_str().to_owned();
    name.push(format!(".{}.tmp", hex(&random::<6>()?)));
    let temp = Path::new(&name);
    let mut dst = create_private(temp)?;
    let result = run(key, &mut src, &mut dst).and_then(|_| Ok(dst.sync_all()?));
    drop(dst);
    let result = result.and_then(|_| Ok(fs::rename(temp, output)?));
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

/// Encrypts a file of any size in constant memory. Never overwrites.
pub fn encrypt_file(key: &str, input: &Path, output: &Path) -> Result<()> {
    on_files(encrypt_stream, key, input, output)
}

/// Decrypts a file. The output appears only if every check passes.
pub fn decrypt_file(key: &str, input: &Path, output: &Path) -> Result<()> {
    on_files(decrypt_stream, key, input, output)
}
