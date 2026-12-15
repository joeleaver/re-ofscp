//! Privacy lists naming upgraded guests (docs/decisions/0040, *What a
//! refused write answers*).
//!
//! `PrivacySettings.allow_list` and `deny_list` take any actor without a
//! check, so an owner may save a list naming a local guest that has since
//! been claimed or merged. Such a write would be refused for good (the
//! guest is gone), so before writing, each local guest a list names that
//! has a tombstone is replaced by the account it became, deny winning where
//! an account would land on both lists, as the re-keying step does
//! (`upgrade/steps_accounts.rs`). An upgrade never lifts a denial.

use re_ofscp_types::{Actor, Authority};

use super::store::PrivacyChanges;
use crate::accounts::GUEST_PREFIX;
use crate::db::{Db, DbError};
use crate::upgrade::tombstone;

/// `changes` with every upgraded local guest in its lists replaced by its
/// target. A change to either list then sets both, as the pair resolved
/// from what it changes and `seen`'s other list.
pub async fn resolve(
    db: &Db,
    changes: &PrivacyChanges,
    seen_allow: &[Actor],
    seen_deny: &[Actor],
) -> Result<PrivacyChanges, DbError> {
    if changes.allow.is_none() && changes.deny.is_none() {
        return Ok(changes.clone());
    }
    let allow = changes.allow.as_deref().unwrap_or(seen_allow);
    let deny = changes.deny.as_deref().unwrap_or(seen_deny);
    let local = db.local();
    let guests: Vec<String> = allow
        .iter()
        .chain(deny)
        .filter(|a| is_local_guest(a, local))
        .map(|a| a.handle().to_owned())
        .collect();
    if guests.is_empty() {
        return Ok(changes.clone());
    }
    let mut targets: Vec<(String, Actor)> = Vec::new();
    for t in tombstone::find_many(db, &guests).await? {
        let target = Actor::new(&t.target, local.clone())
            .map_err(|_| DbError::Decode(format!("tombstone of {}: bad target", t.guest)))?;
        targets.push((t.guest, target));
    }
    let (allow, deny) = replace_upgraded(allow, deny, local, &targets);
    let mut out = changes.clone();
    out.allow = Some(allow);
    out.deny = Some(deny);
    Ok(out)
}

/// Whether `a` is a guest of the provider `local`.
fn is_local_guest(a: &Actor, local: &Authority) -> bool {
    a.is_local_to(local) && a.handle().starts_with(GUEST_PREFIX)
}

/// `allow` and `deny` with each local guest named in `targets` (by handle)
/// replaced by its target, each actor once per list, and an actor on both
/// lists left only on `deny`.
fn replace_upgraded(
    allow: &[Actor],
    deny: &[Actor],
    local: &Authority,
    targets: &[(String, Actor)],
) -> (Vec<Actor>, Vec<Actor>) {
    let map = |list: &[Actor]| {
        let mut out: Vec<Actor> = Vec::with_capacity(list.len());
        for a in list {
            let a = targets
                .iter()
                .find(|(g, _)| is_local_guest(a, local) && a.handle() == g)
                .map_or_else(|| a.clone(), |(_, t)| t.clone());
            if !out.contains(&a) {
                out.push(a);
            }
        }
        out
    };
    let deny = map(deny);
    let allow = map(allow)
        .into_iter()
        .filter(|a| !deny.contains(a))
        .collect();
    (allow, deny)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local() -> Authority {
        Authority::parse_canonical("p.example").unwrap_or_else(|e| panic!("{e}"))
    }

    fn a(s: &str) -> Actor {
        Actor::parse_canonical(s).unwrap_or_else(|e| panic!("{e}"))
    }

    fn targets() -> Vec<(String, Actor)> {
        vec![("guest_1".to_owned(), a("ada@p.example"))]
    }

    #[test]
    fn an_upgraded_guest_becomes_its_target() {
        let (allow, deny) = replace_upgraded(
            &[a("guest_1@p.example"), a("bob@q.example")],
            &[],
            &local(),
            &targets(),
        );
        assert_eq!(allow, [a("ada@p.example"), a("bob@q.example")]);
        assert!(deny.is_empty());
    }

    #[test]
    fn the_target_is_named_once() {
        let (allow, _) = replace_upgraded(
            &[a("ada@p.example"), a("guest_1@p.example")],
            &[],
            &local(),
            &targets(),
        );
        assert_eq!(allow, [a("ada@p.example")]);
    }

    #[test]
    fn a_deny_wins_over_an_allow() {
        // Allowed the guest, denied the target.
        let (allow, deny) = replace_upgraded(
            &[a("guest_1@p.example")],
            &[a("ada@p.example")],
            &local(),
            &targets(),
        );
        assert!(allow.is_empty());
        assert_eq!(deny, [a("ada@p.example")]);
        // Denied the guest, allowed the target.
        let (allow, deny) = replace_upgraded(
            &[a("ada@p.example")],
            &[a("guest_1@p.example")],
            &local(),
            &targets(),
        );
        assert!(allow.is_empty());
        assert_eq!(deny, [a("ada@p.example")]);
    }

    #[test]
    fn a_remote_guest_of_the_same_handle_is_left_as_it_is() {
        let (allow, _) = replace_upgraded(&[a("guest_1@q.example")], &[], &local(), &targets());
        assert_eq!(allow, [a("guest_1@q.example")]);
    }
}
