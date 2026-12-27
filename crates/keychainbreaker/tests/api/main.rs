//! Tests of the public API against the keychains in `tests/data`, whose records are known.

#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests assert on known fixtures"
)]

mod keychain;
mod records;
mod robustness;
#[path = "../../src/testing.rs"]
mod testing;
mod unlock;

use keychainbreaker::{Keychain, MASTER_KEY_LEN};

/// Blob version 0x100.
const FIXTURE_PATH: &str = "tests/data/test.keychain-db";
/// Blob version 0x200, with items deleted between others.
const DELETED_PATH: &str = "tests/data/deleted.keychain-db";
/// Blob version 0x200, a private key and its certificate but no password.
const SIGNING_PATH: &str = "tests/data/signing.keychain-db";
const PASSWORD: &str = "keychainbreaker-test";
/// What PBKDF2-HMAC-SHA1 derives from [`PASSWORD`].
const MASTER_KEY_HEX: &str = "4557eb716bbf20200945109cf3b884af9aca72e890e47c07";
/// The password every record of the fixture holds.
const SECRET: &[u8] = b"password#123";

fn fixture() -> Vec<u8> {
    std::fs::read(FIXTURE_PATH).unwrap()
}

fn master_key() -> [u8; MASTER_KEY_LEN] {
    let mut key = [0; MASTER_KEY_LEN];
    hex::decode_to_slice(MASTER_KEY_HEX, &mut key).unwrap();
    key
}

fn open() -> Keychain {
    Keychain::open(FIXTURE_PATH).unwrap()
}

fn unlocked() -> Keychain {
    let mut keychain = open();
    keychain.unlock_with_password(PASSWORD).unwrap();
    keychain
}
