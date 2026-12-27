<div align="center">
<a href="https://moond4rk.com">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/moonD4rk/keychainbreaker/main/assets/brand/mark-dark.svg">
  <img src="https://raw.githubusercontent.com/moonD4rk/keychainbreaker/main/assets/brand/mark.svg" alt="keychainbreaker logo" width="128" height="128">
</picture>
</a>

# keychainbreaker

**A Rust library and CLI that read and decrypt macOS Keychain files, on any platform.**

[crates.io](https://crates.io/crates/keychainbreaker) · [Docs](https://docs.rs/keychainbreaker) · [Go version](https://github.com/moonD4rk/keychainbreaker/tree/go)

[![CI](https://github.com/moonD4rk/keychainbreaker/actions/workflows/ci.yml/badge.svg)](https://github.com/moonD4rk/keychainbreaker/actions/workflows/ci.yml) [![crates.io](https://img.shields.io/crates/v/keychainbreaker.svg)](https://crates.io/crates/keychainbreaker) [![docs.rs](https://img.shields.io/docsrs/keychainbreaker)](https://docs.rs/keychainbreaker) [![codecov](https://codecov.io/gh/moonD4rk/keychainbreaker/branch/main/graph/badge.svg)](https://codecov.io/gh/moonD4rk/keychainbreaker) [![dependency status](https://deps.rs/repo/github/moonD4rk/keychainbreaker/status.svg)](https://deps.rs/repo/github/moonD4rk/keychainbreaker) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE) [![MSRV](https://img.shields.io/badge/MSRV-1.100-blue.svg)](https://blog.rust-lang.org/)

<img src="https://raw.githubusercontent.com/moonD4rk/keychainbreaker/main/assets/readme/demo.png" alt="keychainbreaker dump exporting a keychain to JSON" width="724">

</div>

> [!NOTE]
> **Not released yet.** This branch holds the Rust version, which will ship as 0.4.0; until then, `cargo install --git https://github.com/moonD4rk/keychainbreaker keychainbreaker-cli` builds it. crates.io has an older 0.3.1 with a different API. Homebrew and the [releases](https://github.com/moonD4rk/keychainbreaker/releases) have v0.3.1 of the Go version, whose source is on the [`go`](https://github.com/moonD4rk/keychainbreaker/tree/go) branch.

A Rust library and CLI that read and decrypt macOS Keychain files (`login.keychain-db`). It parses the file itself, so it runs on Linux, macOS and Windows with no macOS APIs and no `unsafe`, and extracts:

- **Generic passwords**: app credentials such as Chrome Safe Storage or Wi-Fi passwords
- **Internet passwords**: website, server and file share credentials
- **Private keys** (PKCS#8) and **X.509 certificates**

| Crate | Purpose |
| --- | --- |
| [`keychainbreaker`](crates/keychainbreaker/) | The library |
| [`keychainbreaker-cli`](crates/keychainbreaker-cli/) | The `keychainbreaker` binary: `dump`, `hash` and `version` |

## CLI

```bash
brew install moond4rk/tap/keychainbreaker
cargo install keychainbreaker-cli
```

Binaries are on [GitHub Releases](https://github.com/moonD4rk/keychainbreaker/releases). Every command reads `~/Library/Keychains/login.keychain-db` unless `-f` names another file, and `-v` prints diagnostics to stderr.

### dump

Exports every record to JSON. Each password appears as `password`, `hex_password` and `base64_password`, since a secret need not be valid text.

```
  -f, --file <PATH>          Keychain file [default: ~/Library/Keychains/login.keychain-db]
  -o, --output <PATH>        Output file, or "-" for stdout [default: keychain_dump.json]
  -p, --password <PASSWORD>  Keychain password; other local users can see it, prefer --password-stdin or the prompt
      --password-stdin       Read the keychain password from stdin
  -k, --key <KEY>            Hex-encoded 24-byte master key, used instead of the password
      --entropy <PATH>       Entropy file for a macOS 26.4+ login keychain [default: auto from /var/db/SystemKeys]
```

```bash
keychainbreaker dump                                                    # prompts for the password
keychainbreaker dump -f login.keychain-db --password-stdin < password.txt
keychainbreaker dump --key <48-char-hex> -o - | jq '.generic_passwords[].service'
sudo keychainbreaker dump                                               # macOS 26.4+, see below
```

A wrong password still exports the metadata of every record. The output file is created with mode `0600` and replaced in one step; under `sudo` it is handed back to the invoking user.

### hash

```bash
keychainbreaker hash # $keychain$*<salt>*<iv>*<ciphertext>, for hashcat (mode 23100) and John the Ripper
```

No password is needed, but the hash of an entropy-protected macOS 26.4+ login keychain cannot be cracked.

## Library

```bash
cargo add keychainbreaker
```

```rust
use keychainbreaker::Keychain;

let path = Keychain::default_path().ok_or("no home directory")?;
let mut keychain = Keychain::open(path)?; // or Keychain::from_bytes(bytes)
keychain.unlock_with_password("macos-login-password")?;
for item in keychain.generic_passwords()? {
    let service = item.service.as_deref().unwrap_or_default();
    let password = item.password.as_deref().unwrap_or_default();
    println!("{service} {}", String::from_utf8_lossy(password));
}
```

### Unlock

```rust
keychain.unlock_with_password(password)?;           // PBKDF2-HMAC-SHA1 of the password
keychain.unlock_with_entropy(password, &entropy)?;  // macOS 26.4+: the password plus the keychain's entropy file
keychain.unlock_with_key(&master_key)?;             // the 24-byte master key itself
```

Each returns `Error::WrongKey` for a wrong credential and leaves the keychain as it was, so another one can be tried.

### Read

```rust
let generic = keychain.generic_passwords()?;   // application passwords
let internet = keychain.internet_passwords()?; // website, server and file share passwords
let keys = keychain.private_keys()?;           // PKCS#8 private keys
let certs = keychain.certificates()?;          // DER-encoded X.509 certificates
let hash = keychain.password_hash()?;          // needs no unlock
```

Records carry their metadata even while the keychain is locked; passwords and private key data stay `None` until an unlock succeeds. An attribute a record does not have is `None` too, and `Debug` output never shows a secret. A `Keychain` is `Send` and `Sync`. The record types are documented on [docs.rs](https://docs.rs/keychainbreaker).

Diagnostics go through the [`log`](https://docs.rs/log) crate: `debug` for progress, `warn` for records that were skipped or not decrypted, with the details as key-values.

## macOS 26.4 and Later

Since macOS 26.4 a login keychain can also be protected by an entropy file, so the password alone no longer unlocks it. Each keychain has its own file, `/var/db/SystemKeys/<SALT>`, named by its salt in uppercase hex (`security show-keychain-info -s` prints it). The file holds 32 random bytes, and the master key becomes `PBKDF2(HMAC-SHA256(entropy, password), salt)`.

The directory is readable only by root, and only while [SIP is disabled](https://developer.apple.com/documentation/security/disabling-and-enabling-system-integrity-protection). Copy the file along with the keychain: Apple's [TN3137](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains) warns that a backup without it may be useless, and that its name, location and format are not an API.

```bash
sudo keychainbreaker dump                          # tries the password alone, then reads the entropy file
sudo cat /var/db/SystemKeys/<SALT> > entropy.plist # or copy the file out once...
keychainbreaker dump --entropy entropy.plist       # ...and run unprivileged
```

```rust
let data = std::fs::read(keychain.entropy_path())?; // /var/db/SystemKeys/<SALT>; needs root and SIP off
let entropy = keychainbreaker::decode_entropy(&data)?;
keychain.unlock_with_entropy(password, &entropy)?;
```

A master key captured from `securityd` ([lldb steps](https://github.com/moonD4rk/keychainbreaker/issues/18#issuecomment-4940156777)) also works, through `--key` or `unlock_with_key`, without the password or the entropy file. The keychain's blob version, `0x200`, is unrelated: it marks partition support and dates to OS X 10.11.4.

## How It Works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/moonD4rk/keychainbreaker/main/assets/readme/how-it-works-dark.svg">
  <img src="https://raw.githubusercontent.com/moonD4rk/keychainbreaker/main/assets/readme/how-it-works.svg" alt="Password, master key, database key, record keys, plaintext" width="900">
</picture>

1. **Master key**: PBKDF2-HMAC-SHA1 of the password, or on macOS 26.4+ of `HMAC-SHA256(entropy, password)`
2. **Database key**: decrypted from the keychain's metadata blob with the master key
3. **Record keys**: unwrapped with the database key (RFC 3217 Triple-DES key wrap), as are private keys
4. **Passwords**: decrypted with their record keys, 3DES-CBC

Table schemas are read from the file itself rather than hard-coded. [RFC 001](https://github.com/moonD4rk/keychainbreaker/blob/go/rfcs/001-keychain-encryption.md) on the `go` branch describes the format in full.

## Compatibility

- Supported: `.keychain` and `.keychain-db` files from OS X 10.6 through macOS 27, on any host OS
- Not supported: `keychain-2.db` (iCloud Keychain) and Secure Enclave protected keys
- Rust: edition 2024, MSRV 1.100

## Building from Source

```bash
git clone https://github.com/moonD4rk/keychainbreaker
cd keychainbreaker

cargo build --workspace                            # build library + CLI
cargo test  --workspace --all-features             # run the test suite
cargo install --path crates/keychainbreaker-cli    # install the `keychainbreaker` binary
```

## Ethics and Authorization

This tool is for authorized security testing, digital forensics, and credential recovery on systems you own or have explicit permission to access. Using it against systems you do not own is illegal in most jurisdictions and is not what this project is for.

## License

[Apache-2.0](LICENSE)
