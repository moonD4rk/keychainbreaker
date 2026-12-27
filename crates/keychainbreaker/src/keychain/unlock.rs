//! Unlocking: the master key, the database key and the per-record keys.

use std::collections::HashMap;

use zeroize::{Zeroize as _, Zeroizing};

use super::Keychain;
use crate::crypto::{
    IV_LEN, KEY_LEN, Key, decrypt_cbc, derive_master_key, mix_entropy, unwrap_key, verify_blob,
};
use crate::error::{Error, Reason, Result};
use crate::parse::{KeyBlobHeader, Record, SSGP_LABEL_LEN, TableId};

/// The length of a keychain master key, a three-key 3DES key.
pub const MASTER_KEY_LEN: usize = KEY_LEN;

/// Record keys by the SSGP label (`ssgp` and 16 bytes) of the records they decrypt.
pub(super) type RecordKeys = HashMap<[u8; SSGP_LABEL_LEN], Key>;

/// The keys a successful unlock recovered, wiped when dropped.
pub(super) struct Secrets {
    pub(super) db_key: Key,
    pub(super) record_keys: RecordKeys,
}

impl Drop for Secrets {
    fn drop(&mut self) {
        self.db_key.zeroize();
        for key in self.record_keys.values_mut() {
            key.zeroize();
        }
    }
}

impl Keychain {
    /// Unlocks the keychain with its password, from which PBKDF2-HMAC-SHA1 derives the master
    /// key.
    ///
    /// macOS 26.4 and later also protect the login keychain with an entropy file of its own, so
    /// the password alone no longer derives the master key and this returns
    /// [`Error::WrongKey`]: use [`Keychain::unlock_with_entropy`] for such a keychain.
    ///
    /// # Errors
    ///
    /// [`Error::WrongKey`] for a wrong password. A failed attempt leaves the keychain as it was,
    /// so another credential can be tried.
    pub fn unlock_with_password(&mut self, password: impl AsRef<[u8]>) -> Result<()> {
        let master_key = derive_master_key(password.as_ref(), &self.db_blob.salt);
        self.unlock(&master_key)
    }

    /// Unlocks a login keychain that macOS 26.4 and later protect with an entropy file in
    /// addition to the password: the master key derives from `HMAC-SHA256(entropy, password)`
    /// rather than the password alone.
    ///
    /// `entropy` is the raw secret stored at [`Keychain::entropy_path`];
    /// [`decode_entropy`](crate::decode_entropy) reads it from that file's contents.
    ///
    /// # Errors
    ///
    /// [`Error::WrongKey`] for a wrong password or entropy, [`Error::InvalidEntropy`] for empty
    /// entropy. A failed attempt leaves the keychain as it was.
    pub fn unlock_with_entropy(
        &mut self,
        password: impl AsRef<[u8]>,
        entropy: &[u8],
    ) -> Result<()> {
        if entropy.is_empty() {
            return Err(Error::invalid_entropy("entropy is empty"));
        }
        let passphrase = mix_entropy(entropy, password.as_ref())?;
        let master_key = derive_master_key(passphrase.as_slice(), &self.db_blob.salt);
        self.unlock(&master_key)
    }

    /// Unlocks the keychain with its master key, which needs neither the password nor an entropy
    /// file.
    ///
    /// ```
    /// use keychainbreaker::Keychain;
    ///
    /// let mut keychain = Keychain::open("tests/data/test.keychain-db")?;
    /// let mut key = [0; keychainbreaker::MASTER_KEY_LEN];
    /// hex::decode_to_slice("4557eb716bbf20200945109cf3b884af9aca72e890e47c07", &mut key)
    ///     .expect("valid hex");
    /// keychain.unlock_with_key(&key)?;
    /// assert!(keychain.is_unlocked());
    /// # Ok::<(), keychainbreaker::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::WrongKey`] for a wrong key. A failed attempt leaves the keychain as it was, so
    /// another key can be tried.
    pub fn unlock_with_key(&mut self, key: &[u8; MASTER_KEY_LEN]) -> Result<()> {
        self.unlock(key)
    }

    /// Whether an unlock has succeeded.
    pub const fn is_unlocked(&self) -> bool {
        self.secrets.is_some()
    }

    fn unlock(&mut self, master_key: &Key) -> Result<()> {
        let db_key = self.decrypt_db_key(master_key)?;
        let record_keys = self.recover_record_keys(&db_key)?;
        log::debug!(record_keys = record_keys.len(); "unlocked");
        self.secrets = Some(Secrets {
            db_key: *db_key,
            record_keys,
        });
        Ok(())
    }

    /// Proves the master key by the blob's signature, as securityd does: one wrong key in 256
    /// decrypts to valid padding.
    fn decrypt_db_key(&self, master_key: &Key) -> Result<Zeroizing<Key>> {
        let blob = self.db_blob_bytes();
        let encrypted = self.db_blob.ciphertext(blob)?;
        let signed = self.db_blob.signed_parts(blob)?;
        let plain = decrypt_cbc(master_key, &self.db_blob.iv, encrypted)
            .map(Zeroizing::new)
            .map_err(|_| Error::WrongKey)?;
        let (db_key, rest) = plain.split_first_chunk().ok_or(Error::WrongKey)?;
        let signing_key = rest.first_chunk().ok_or(Error::WrongKey)?;
        verify_blob(
            self.db_blob.version,
            signing_key,
            signed,
            &self.db_blob.signature,
        )
        .then(|| Zeroizing::new(*db_key))
        .ok_or(Error::WrongKey)
    }

    /// Unwraps the per-record keys in the SymmetricKey table, indexed by the SSGP label they
    /// serve.
    fn recover_record_keys(&self, db_key: &Key) -> Result<RecordKeys> {
        let records = self
            .table_records(TableId::SYMMETRIC_KEY)
            .ok()
            .flatten()
            .ok_or_else(|| Reason::from("no SymmetricKey table"))?;
        let total = records.len();
        let keys: RecordKeys = records
            .filter_map(|record| {
                let wrapped = WrappedKey::parse(&record.ok()?).ok()?;
                let key = unwrap_key(wrapped.ciphertext, &wrapped.iv, db_key).ok()?;
                Some((*wrapped.label, key))
            })
            .collect();
        log::debug!(keys = keys.len(), records = total; "recovered record keys");
        Ok(keys)
    }
}

/// A record key as the SymmetricKey table stores it.
struct WrappedKey<'a> {
    /// The SSGP label of the records the key decrypts.
    label: &'a [u8; SSGP_LABEL_LEN],
    ciphertext: &'a [u8],
    iv: [u8; IV_LEN],
}

impl<'a> WrappedKey<'a> {
    fn parse(record: &Record<'a>) -> Result<Self, Reason> {
        let header = KeyBlobHeader::parse(record.payload)?;
        let label = header
            .ssgp_label(record.payload)
            .ok_or("key is not filed under an SSGP label")?;
        Ok(Self {
            label,
            ciphertext: header.ciphertext(record.payload)?,
            iv: header.iv,
        })
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        reason = "tests assert on known fixtures"
    )]

    use std::assert_matches;

    use super::*;

    const TEST: &[u8] = include_bytes!("../../tests/data/test.keychain-db");
    const SIGNING: &[u8] = include_bytes!("../../tests/data/signing.keychain-db");

    /// Unlocks a copy of `keychain` after `change` has edited its database blob.
    fn unlock_changed(keychain: &[u8], change: impl FnOnce(&mut [u8])) -> Result<()> {
        let mut bytes = keychain.to_vec();
        let blob = Keychain::from_bytes(keychain)?.db_blob_offset;
        change(&mut bytes[blob..]);
        Keychain::from_bytes(bytes)?.unlock_with_password("keychainbreaker-test")
    }

    #[test]
    fn an_altered_blob_is_refused() {
        for keychain in [TEST, SIGNING] {
            unlock_changed(keychain, |_| {}).unwrap();
            // The idle timeout is signed but not encrypted.
            let altered = unlock_changed(keychain, |blob| blob[36] ^= 1);
            assert_matches!(altered, Err(Error::WrongKey));
        }
    }

    #[test]
    fn a_blob_shorter_than_its_header_is_malformed() {
        let shortened = unlock_changed(TEST, |blob| {
            blob[8..12].fill(0); // start of the wrapped database key
            blob[12..16].copy_from_slice(&48_u32.to_be_bytes()); // total length
        });
        assert_matches!(shortened, Err(Error::ParseFailed(_)));
    }
}
