//! The relay's recipient tables, answered from the sending-domain registry.
//!
//! Postfix asks three questions of every recipient it might accept, and
//! for a registered domain each has the same answer on every installation:
//!
//!   `domains`     is this one of ours?             (virtual_mailbox_domains)
//!   `mailboxes`   is this the bounce mailbox?      (virtual_mailbox_maps)
//!   `aliases`     abuse@/postmaster@/no-reply@ ->  (virtual_alias_maps)
//!                 the operator's mailbox
//!
//! They were three hand-edited files that had to agree with the registry
//! and did not follow it; this answers them from the registry itself, over
//! Postfix's `socketmap` protocol. Pure: the server and the cache live in
//! `postbud-relay::relaymaps`.
//!
//! Anything installation-specific -- an extra alias, a domain that
//! receives but never sends -- stays in a static table listed BEFORE this
//! map in main.cf. This answers only what follows from registration.

/// Local parts forwarded to the operator on every registered domain.
/// abuse@ and postmaster@ are RFC 2142 and expected by the big receivers'
/// feedback programmes; no-reply@ because people reply to it anyway, and a
/// reply to transactional mail is somebody who needs a human.
pub const OPERATOR_ALIASES: &[&str] = &["abuse", "postmaster", "no-reply"];

/// What one lookup answers. Rendered by [`Reply::encode`].
#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    Ok(String),
    NotFound,
    /// Postfix turns this into a 4xx: the sender retries. The only safe
    /// answer while the registry has never been read -- NOTFOUND would be
    /// a 5xx, and a rejected bounce is a suppression postbud never learns.
    Temp(String),
    /// A malformed request or a map name this does not serve: a config
    /// error, and Postfix logs it as one.
    Perm(String),
}

impl Reply {
    pub fn encode(&self) -> Vec<u8> {
        let body = match self {
            Reply::Ok(v) => format!("OK {v}"),
            Reply::NotFound => "NOTFOUND ".into(),
            Reply::Temp(r) => format!("TEMP {r}"),
            Reply::Perm(r) => format!("PERM {r}"),
        };
        netstring(body.as_bytes())
    }
}

pub fn netstring(payload: &[u8]) -> Vec<u8> {
    let mut out = format!("{}:", payload.len()).into_bytes();
    out.extend_from_slice(payload);
    out.push(b',');
    out
}

/// Postfix's own limit on a socketmap request is far below this.
pub const MAX_REQUEST: usize = 4096;

/// Split one complete netstring off the front of `buf`.
///
/// `Ok(None)` = not complete yet, read more. `Err` = it can never become a
/// valid netstring, and the connection should be dropped.
pub fn take_netstring(buf: &mut Vec<u8>) -> Result<Option<Vec<u8>>, &'static str> {
    let Some(colon) = buf.iter().position(|&b| b == b':') else {
        if buf.len() > 5 || !buf.iter().all(u8::is_ascii_digit) {
            return Err("bad netstring length");
        }
        return Ok(None);
    };
    let len: usize = std::str::from_utf8(&buf[..colon])
        .ok()
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .ok_or("bad netstring length")?;
    if len > MAX_REQUEST {
        return Err("netstring too long");
    }
    let end = colon + 1 + len;
    if buf.len() <= end {
        return Ok(None);
    }
    if buf[end] != b',' {
        return Err("netstring missing terminator");
    }
    let payload = buf[colon + 1..end].to_vec();
    buf.drain(..=end);
    Ok(Some(payload))
}

/// The registry as the relay needs it. `domains` is lowercase.
pub struct Registry<'a> {
    pub domains: &'a [String],
    /// `None` when BOUNCE_MAILBOX is set empty: no bounce mailbox exists.
    pub bounce_mailbox: Option<&'a str>,
    pub operator: &'a str,
}

/// Answer one request payload, `"<map> <key>"`.
pub fn answer(request: &[u8], registry: Option<&Registry>) -> Reply {
    let Some((map, key)) = std::str::from_utf8(request)
        .ok()
        .and_then(|r| r.split_once(' '))
    else {
        return Reply::Perm("malformed request".into());
    };
    if !matches!(map, "domains" | "mailboxes" | "aliases") {
        return Reply::Perm(format!("no map named {map}"));
    }
    let Some(reg) = registry else {
        return Reply::Temp("sending-domain registry not loaded yet".into());
    };
    let key = key.to_ascii_lowercase();
    let ours = |d: &str| reg.domains.iter().any(|x| x == d);

    match map {
        "domains" if ours(&key) => Reply::Ok(key),
        "mailboxes" | "aliases" => {
            // Postfix also asks `@domain` (catch-all) and, for aliases, a
            // bare local part; neither splits into two non-empty halves.
            let Some((local, domain)) = key.rsplit_once('@').filter(|(l, _)| !l.is_empty()) else {
                return Reply::NotFound;
            };
            if !ours(domain) {
                return Reply::NotFound;
            }
            match map {
                "mailboxes" if Some(local) == reg.bounce_mailbox => Reply::Ok("OK".into()),
                "aliases" if OPERATOR_ALIASES.contains(&local) => {
                    Reply::Ok(reg.operator.to_string())
                }
                _ => Reply::NotFound,
            }
        }
        _ => Reply::NotFound,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg<'a>(domains: &'a [String]) -> Registry<'a> {
        Registry {
            domains,
            bounce_mailbox: Some("bounces"),
            operator: "ops@operator.example",
        }
    }

    fn ask(req: &str) -> Reply {
        let domains = vec!["example.com".to_string()];
        answer(req.as_bytes(), Some(&reg(&domains)))
    }

    #[test]
    fn registered_domain_and_its_addresses_are_ours() {
        assert_eq!(ask("domains example.com"), Reply::Ok("example.com".into()));
        assert_eq!(ask("domains EXAMPLE.com"), Reply::Ok("example.com".into()));
        assert_eq!(ask("mailboxes bounces@example.com"), Reply::Ok("OK".into()));
        for local in OPERATOR_ALIASES {
            assert_eq!(
                ask(&format!("aliases {local}@example.com")),
                Reply::Ok("ops@operator.example".into())
            );
        }
    }

    #[test]
    fn everything_else_is_not_found() {
        assert_eq!(ask("domains sub.example.com"), Reply::NotFound);
        assert_eq!(ask("domains other.example"), Reply::NotFound);
        assert_eq!(ask("mailboxes bounces@other.example"), Reply::NotFound);
        assert_eq!(ask("mailboxes someone@example.com"), Reply::NotFound);
        assert_eq!(ask("mailboxes @example.com"), Reply::NotFound);
        assert_eq!(ask("aliases abuse@other.example"), Reply::NotFound);
        assert_eq!(ask("aliases abuse"), Reply::NotFound);
        assert_eq!(ask("aliases bounces@example.com"), Reply::NotFound);
    }

    #[test]
    fn no_bounce_mailbox_means_no_mailbox_matches() {
        let domains = vec!["example.com".to_string()];
        let r = Registry {
            bounce_mailbox: None,
            ..reg(&domains)
        };
        assert_eq!(
            answer(b"mailboxes bounces@example.com", Some(&r)),
            Reply::NotFound
        );
    }

    #[test]
    fn unloaded_registry_is_temporary_never_not_found() {
        assert!(matches!(
            answer(b"mailboxes bounces@example.com", None),
            Reply::Temp(_)
        ));
        assert!(matches!(answer(b"bogus x", None), Reply::Perm(_)));
        assert!(matches!(ask("nospace"), Reply::Perm(_)));
    }

    #[test]
    fn netstrings_round_trip_and_reject_garbage() {
        assert_eq!(Reply::NotFound.encode(), b"9:NOTFOUND ,");
        assert_eq!(Reply::Ok("x".into()).encode(), b"4:OK x,");

        let mut buf = b"19:domains example.com,7:domains".to_vec();
        assert_eq!(
            take_netstring(&mut buf).unwrap().unwrap(),
            b"domains example.com"
        );
        assert_eq!(take_netstring(&mut buf).unwrap(), None);
        assert_eq!(buf, b"7:domains");

        assert!(take_netstring(&mut b"3:abcX".to_vec()).is_err());
        assert!(take_netstring(&mut b"x:".to_vec()).is_err());
        assert!(take_netstring(&mut b"99999:".to_vec()).is_err());
        assert!(take_netstring(&mut b"123456".to_vec()).is_err());
        assert_eq!(take_netstring(&mut b"12".to_vec()).unwrap(), None);
    }
}
