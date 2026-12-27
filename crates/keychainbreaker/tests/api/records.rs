use std::collections::BTreeMap;

use keychainbreaker::{
    CertificateEncoding, CertificateType, GenericPassword, InternetPassword, KeyClass, KeyType,
    Keychain,
};
use rsa::pkcs8::{DecodePrivateKey, EncodePublicKey};
use rsa::traits::PublicKeyParts;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{DELETED_PATH, PASSWORD, SECRET, SIGNING_PATH, open, unlocked};

/// The generic passwords of the fixture, sorted by service and without their timestamps.
fn want_generic_passwords(password: Option<&[u8]>) -> Vec<GenericPassword> {
    let mut hack = GenericPassword::default();
    hack.service = Some("HackBrowserData".into());
    hack.account = Some("admin".into());
    hack.password = password.map(<[u8]>::to_vec);
    hack.description = Some(String::new());
    hack.comment = Some(String::new());
    hack.print_name = Some("HackBrowserData".into());

    let mut site = GenericPassword::default();
    site.service = Some("moond4rk.com".into());
    site.account = Some("admin".into());
    site.password = password.map(<[u8]>::to_vec);
    site.description = Some("application password".into());
    site.comment = Some("test generic password".into());
    site.creator = Some("mD4k".into());
    site.item_type = Some("note".into());
    site.print_name = Some("moond4rk.com".into());

    vec![hack, site]
}

/// The internet passwords of the fixture, sorted by port and without their timestamps.
fn want_internet_passwords() -> Vec<InternetPassword> {
    let mut https = InternetPassword::default();
    https.server = Some("moond4rk.com".into());
    https.account = Some("admin".into());
    https.password = Some(SECRET.to_vec());
    https.security_domain = Some("moond4rk.com".into());
    https.protocol = Some("htps".into());
    https.auth_type = Some("dflt".into());
    https.port = Some(443);
    https.path = Some("/login".into());
    https.description = Some("Internet password".into());
    https.comment = Some("test internet password".into());
    https.creator = Some("mD4k".into());
    https.item_type = Some("note".into());
    https.print_name = Some("moond4rk.com".into());

    let mut smb = InternetPassword::default();
    smb.server = Some("moond4rk.com".into());
    smb.account = Some("admin".into());
    smb.password = Some(SECRET.to_vec());
    smb.security_domain = Some(String::new());
    smb.protocol = Some("smb ".into());
    smb.auth_type = Some("dflt".into());
    smb.port = Some(445);
    smb.path = Some(String::new());
    smb.description = Some(String::new());
    smb.comment = Some(String::new());
    smb.print_name = Some("moond4rk.com".into());

    vec![https, smb]
}

/// Sorts the records and clears their timestamps, once checked, so the rest compares exactly.
fn generic_without_times(mut passwords: Vec<GenericPassword>) -> Vec<GenericPassword> {
    passwords.sort_by(|a, b| a.service.cmp(&b.service));
    for item in &mut passwords {
        assert!(item.created.take().is_some(), "{:?}", item.service);
        assert!(item.modified.take().is_some(), "{:?}", item.service);
    }
    passwords
}

fn internet_without_times(mut passwords: Vec<InternetPassword>) -> Vec<InternetPassword> {
    passwords.sort_by_key(|item| item.port);
    for item in &mut passwords {
        assert!(item.created.take().is_some(), "{:?}", item.protocol);
        assert!(item.modified.take().is_some(), "{:?}", item.protocol);
    }
    passwords
}

#[test]
fn generic_passwords() {
    let passwords = unlocked().generic_passwords().unwrap();
    assert_eq!(
        generic_without_times(passwords),
        want_generic_passwords(Some(SECRET))
    );
}

#[test]
fn internet_passwords() {
    let passwords = unlocked().internet_passwords().unwrap();
    assert_eq!(internet_without_times(passwords), want_internet_passwords());
}

#[test]
fn records_behind_deleted_ones() {
    let mut keychain = Keychain::open(DELETED_PATH).unwrap();
    keychain.unlock_with_password(PASSWORD).unwrap();

    let generic = keychain.generic_passwords().unwrap().into_iter();
    let internet = keychain.internet_passwords().unwrap().into_iter();
    let passwords: BTreeMap<_, _> = generic
        .map(|item| (item.service, item.password))
        .chain(internet.map(|item| (item.server, item.password)))
        .map(|(name, password)| (name.unwrap(), password.unwrap()))
        .collect();
    let want = [
        ("host-2.example.com", "web-2"),
        ("host-3.example.com", "web-3"),
        ("item-1", "password-1"),
        ("item-4", "password-4"),
        ("item-5", "password-5"),
    ];
    assert_eq!(
        passwords,
        BTreeMap::from(want.map(|(name, password)| (name.into(), password.into())))
    );
}

#[test]
fn private_key_of_a_keychain_without_passwords() {
    let mut keychain = Keychain::open(SIGNING_PATH).unwrap();
    assert!(keychain.unlock_with_password("wrong-password").is_err());
    keychain.unlock_with_password(PASSWORD).unwrap();

    let keys = keychain.private_keys().unwrap();
    let certs = keychain.certificates().unwrap();
    assert_eq!((keys.len(), certs.len()), (1, 1));
    let key = rsa::PrivateKey::from_pkcs8_der(keys[0].data.as_deref().unwrap()).unwrap();
    let (_, cert) = X509Certificate::from_der(&certs[0].data).unwrap();
    assert_eq!(
        key.to_public_key().to_public_key_der().unwrap().as_bytes(),
        cert.public_key().raw,
        "the key must belong to the certificate"
    );
}

#[test]
fn private_keys() {
    let keys = unlocked().private_keys().unwrap();
    assert_eq!(keys.len(), 1);
    let key = &keys[0];
    assert_eq!(key.print_name.as_deref(), Some("93B7C5C0"));
    assert_eq!(key.label.as_ref().unwrap().len(), 20);
    assert_eq!(key.key_class, Some(KeyClass::PRIVATE));
    assert_eq!(key.key_type, Some(KeyType::RSA));
    assert_eq!(key.key_size, Some(2048));

    let parsed = rsa::PrivateKey::from_pkcs8_der(key.data.as_deref().unwrap()).unwrap();
    assert_eq!(parsed.n().bit_width(), 2048);
    parsed.validate().unwrap();
}

#[test]
fn certificates_need_no_unlock() {
    let certs = open().certificates().unwrap();
    assert_eq!(certs.len(), 1);
    let cert = &certs[0];
    assert_eq!(cert.print_name.as_deref(), Some("keychainbreaker-test"));
    assert_eq!(cert.cert_type, Some(CertificateType::X509_V1));
    assert_eq!(cert.encoding, Some(CertificateEncoding::DER));

    let (_, parsed) = X509Certificate::from_der(&cert.data).unwrap();
    let common_name = parsed.subject().iter_common_name().next().unwrap();
    assert_eq!(common_name.as_str().unwrap(), "keychainbreaker-test");
    assert_eq!(cert.subject.as_deref(), Some(parsed.subject().as_raw()));
    assert_eq!(cert.issuer.as_deref(), Some(parsed.issuer().as_raw()));
    assert_eq!(cert.serial.as_deref(), Some(parsed.raw_serial()));
}

#[test]
fn locked_keychain_returns_metadata() {
    let keychain = open();

    let generic = keychain.generic_passwords().unwrap();
    assert_eq!(generic_without_times(generic), want_generic_passwords(None));

    let internet = keychain.internet_passwords().unwrap();
    assert_eq!(internet.len(), 2);
    for item in internet {
        assert_eq!(item.password, None);
        assert_eq!(item.auth_type.as_deref(), Some("dflt"));
    }

    let keys = keychain.private_keys().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].data, None);
    assert_eq!(keys[0].label.as_ref().unwrap().len(), 20);
}

#[test]
fn debug_output_hides_secrets() {
    let keychain = unlocked();
    let shown = format!(
        "{:?} {:?} {:?}",
        keychain.generic_passwords().unwrap(),
        keychain.internet_passwords().unwrap(),
        keychain.private_keys().unwrap()
    );
    assert!(shown.contains("password: Some([REDACTED])"), "{shown}");
    assert!(shown.contains("data: Some([REDACTED])"), "{shown}");
    assert!(!shown.contains("password#123"), "{shown}");
}
