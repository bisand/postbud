//! Address handling.
//!
//! Deliberately shallow: this is not an RFC 5321 validator, and pretending
//! otherwise would be worse than useless. It rejects the shapes that are
//! certainly wrong (no `@`, empty parts, whitespace, a domain without a
//! dot) and leaves the real verdict to the receiving MTA, which is the
//! only party that actually knows.

/// Normalize for storage and comparison: trim, and lowercase the domain.
///
/// The local part is left alone. It is case-sensitive per the RFC, and
/// while practically every provider treats it case-insensitively, silently
/// rewriting the part of the address the recipient chose is not our call.
/// Suppression lookups lowercase both sides in SQL instead.
pub fn normalize(raw: &str) -> Result<String, AddressError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AddressError::Empty);
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(AddressError::Whitespace);
    }
    // Split on the LAST '@': quoted local parts may legally contain one.
    let (local, domain) = trimmed.rsplit_once('@').ok_or(AddressError::NoAt)?;
    if local.is_empty() || domain.is_empty() {
        return Err(AddressError::EmptyPart);
    }
    if !domain.contains('.') {
        return Err(AddressError::BareDomain);
    }
    Ok(format!("{local}@{}", domain.to_ascii_lowercase()))
}

/// The domain part, lowercased. Input is assumed to have passed
/// [`normalize`]; anything else yields `None`.
pub fn domain(address: &str) -> Option<String> {
    address
        .rsplit_once('@')
        .map(|(_, d)| d.to_ascii_lowercase())
        .filter(|d| !d.is_empty())
}

/// The envelope sender to hand the relay for a message from `mail_from`.
///
/// A DSN comes back to the ENVELOPE sender, never to the `From:` header,
/// and a mail library will derive the envelope from `From:` unless it is
/// told otherwise. That default is quietly wrong for us: the `From:`
/// address is the one a person replies to, so it is usually aliased to a
/// human mailbox, and every bounce then lands in somebody's inbox instead
/// of the ingest pipe. Nothing breaks visibly. The mail still arrives, to
/// the wrong reader, and the suppression list simply never learns
/// anything.
///
/// The mailbox keeps the SENDER's domain on purpose. SPF is evaluated
/// against the envelope domain, so an envelope in the same domain leaves
/// alignment exactly as it was; one shared bounce domain across tenants
/// would have to be authorized and aligned on its own, and would put every
/// tenant's return path behind one name.
///
/// `None` when no sensible address can be formed — a caller that asked for
/// this and got nothing has a bug to surface, not a default to fall back
/// on.
pub fn bounce_sender(mail_from: &str, mailbox: &str) -> Option<String> {
    let mailbox = mailbox.trim();
    if mailbox.is_empty() || mailbox.chars().any(|c| c == '@' || c.is_whitespace()) {
        return None;
    }
    Some(format!("{mailbox}@{}", domain(mail_from)?))
}

/// The key the suppression list hashes addresses under.
///
/// HMAC-SHA256 rather than a plain digest: an e-mail address is guessable,
/// so an unkeyed hash in a database backup is a dictionary attack away
/// from the address. The key lives in the environment (`ADDRESS_HASH_KEY`,
/// out of band like every other secret), never in Postgres. Losing it
/// loses the list: every hash would have to be thrown away.
#[derive(Clone)]
pub struct AddressKey(Vec<u8>);

impl AddressKey {
    /// At least 32 bytes; `openssl rand -hex 32` makes one.
    pub fn new(key: &[u8]) -> Result<Self, &'static str> {
        if key.len() < 32 {
            return Err("ADDRESS_HASH_KEY must be at least 32 bytes");
        }
        Ok(Self(key.to_vec()))
    }

    pub fn from_env() -> Result<Self, String> {
        let key = std::env::var("ADDRESS_HASH_KEY").map_err(|_| {
            "ADDRESS_HASH_KEY is required (the suppression list stores addresses as keyed \
             hashes); generate one with `openssl rand -hex 32`"
                .to_string()
        })?;
        Self::new(key.trim().as_bytes()).map_err(str::to_string)
    }

    /// The address's fingerprint. Case-insensitive throughout, as the
    /// plain-text lookup it replaces was: practically every provider
    /// treats the local part that way, and a suppression that misses on
    /// case is a send to a dead mailbox.
    pub fn hash(&self, address: &str) -> [u8; 32] {
        hmac_sha256(&self.0, address.trim().to_lowercase().as_bytes())
    }
}

impl std::fmt::Debug for AddressKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AddressKey(..)")
    }
}

/// RFC 2104, over the sha2 the workspace already carries.
fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let pad = |byte: u8| block.map(|b| b ^ byte);
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(msg)
        .finalize();
    Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressError {
    Empty,
    Whitespace,
    NoAt,
    EmptyPart,
    BareDomain,
}

impl std::fmt::Display for AddressError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let msg = match self {
            AddressError::Empty => "address is empty",
            AddressError::Whitespace => "address contains whitespace",
            AddressError::NoAt => "address has no '@'",
            AddressError::EmptyPart => "address has an empty local part or domain",
            AddressError::BareDomain => "domain has no dot",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for AddressError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_is_lowercased_and_local_part_is_not() {
        assert_eq!(
            normalize(" Ola.Nordmann@Example.NO ").unwrap(),
            "Ola.Nordmann@example.no"
        );
    }

    #[test]
    fn obvious_nonsense_is_rejected() {
        assert_eq!(normalize(""), Err(AddressError::Empty));
        assert_eq!(normalize("nobody"), Err(AddressError::NoAt));
        assert_eq!(normalize("@example.no"), Err(AddressError::EmptyPart));
        assert_eq!(normalize("nobody@"), Err(AddressError::EmptyPart));
        assert_eq!(normalize("nobody@localhost"), Err(AddressError::BareDomain));
        assert_eq!(normalize("a b@example.no"), Err(AddressError::Whitespace));
    }

    /// A quoted local part may contain '@', so the split has to be on the
    /// last one. Splitting on the first would send this to the domain
    /// "b@example.no", which does not exist.
    #[test]
    fn splits_on_the_last_at() {
        assert_eq!(
            normalize("\"a@b\"@example.no").unwrap(),
            "\"a@b\"@example.no"
        );
        assert_eq!(domain("\"a@b\"@example.no").as_deref(), Some("example.no"));
    }
}

#[cfg(test)]
mod bounce_tests {
    use super::*;

    /// The domain must follow the sender, because SPF is checked against
    /// the envelope domain and alignment must not move.
    #[test]
    fn the_bounce_sender_keeps_the_senders_domain() {
        assert_eq!(
            bounce_sender("no-reply@mail.example.com", "bounces").as_deref(),
            Some("bounces@mail.example.com")
        );
        assert_eq!(
            bounce_sender("Invoices@Example.COM", "bounces").as_deref(),
            Some("bounces@example.com")
        );
    }

    #[test]
    fn a_mailbox_may_be_named_anything_sane() {
        assert_eq!(
            bounce_sender("x@example.com", "  return-path  ").as_deref(),
            Some("return-path@example.com")
        );
    }

    /// Refused rather than mangled: a mailbox carrying its own `@` would
    /// build a nonsense address, and an empty one would build `@domain`.
    #[test]
    fn a_mailbox_that_is_not_a_local_part_yields_nothing() {
        assert_eq!(bounce_sender("x@example.com", ""), None);
        assert_eq!(bounce_sender("x@example.com", "   "), None);
        assert_eq!(
            bounce_sender("x@example.com", "bounces@other.example"),
            None
        );
        assert_eq!(bounce_sender("x@example.com", "two words"), None);
    }

    #[test]
    fn a_sender_without_a_domain_yields_nothing() {
        assert_eq!(bounce_sender("not-an-address", "bounces"), None);
        assert_eq!(bounce_sender("", "bounces"), None);
    }
}

#[cfg(test)]
mod hash_tests {
    use super::*;

    /// RFC 4231 test case 2 and 6 (short key, key longer than a block).
    #[test]
    fn hmac_matches_the_rfc_vectors() {
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex(&hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn the_hash_ignores_case_and_surrounding_space_and_depends_on_the_key() {
        let key = AddressKey::new(&[7; 32]).unwrap();
        assert_eq!(key.hash("Ola@Example.no"), key.hash(" ola@example.NO "));
        assert_ne!(key.hash("ola@example.no"), key.hash("kari@example.no"));
        let other = AddressKey::new(&[8; 32]).unwrap();
        assert_ne!(key.hash("ola@example.no"), other.hash("ola@example.no"));
    }

    #[test]
    fn a_short_key_is_refused() {
        assert!(AddressKey::new(b"too short").is_err());
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
