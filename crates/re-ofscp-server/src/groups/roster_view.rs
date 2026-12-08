//! What a non-member is shown of a group's member list (§5.7: "for
//! `public`/`discoverable` groups providers MAY expose it to non-members.
//! Members who have hidden their membership (§6) MAY be omitted").
//! docs/decisions/0020, default 2.
//!
//! - A member sees every member, whatever the tier.
//! - A signed non-member of a `public` or `discoverable` group sees the
//!   owner and each member whose `membershipVisibility` (§6.1, §6.6)
//!   admits them, judged by [`MembershipPrivacy`]. The owner is always
//!   shown: the group object names them to anyone who can read it (§5.2).
//! - Anyone else is refused (`403`), and an unsigned request never gets
//!   this far (`401`, §5.7: not an anonymous-reader route).
//!
//! Members left out are left out *before* the page is cut, so a page is
//! full whenever enough shown members remain, and cursors (positions in
//! the stable `(joinedAt, user)` order) neither skip nor repeat a shown
//! member. A member's visibility is judged lazily, a page's worth at a
//! time, so a page costs lookups in proportion to the members it walks,
//! not to the group.

use std::future::Future;

use futures_util::future::BoxFuture;
use re_ofscp_types::Actor;
use re_ofscp_types::groups::Tier;
use re_ofscp_types::wire::{Member, Page, Paged};

use super::access::Standing;
use super::model::StoredGroup;
use super::ops::GroupError;
use super::paging::{self, Direction, PageQuery, SortKey};
use crate::db::DbError;

/// Whose memberships a viewer may see (§6.1 `membershipVisibility`, with
/// its allow and deny lists). Implemented by the profiles
/// (`profiles::memberships`), which hold the settings.
pub trait MembershipPrivacy: Send + Sync {
    /// For each of `members`, in order, whether `viewer` may see that they
    /// belong to a group.
    fn shown<'a>(
        &'a self,
        members: &'a [Actor],
        viewer: &'a Actor,
    ) -> BoxFuture<'a, Result<Vec<bool>, DbError>>;

    /// For each of `viewers`, in order, whether they may see that `member`
    /// belongs to a group.
    fn shown_to<'a>(
        &'a self,
        member: &'a Actor,
        viewers: &'a [Actor],
    ) -> BoxFuture<'a, Result<Vec<bool>, DbError>>;
}

/// How much of a group's member list someone sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listing {
    /// Every member: a member's (or the owner's) view.
    Everyone,
    /// The owner and the members whose visibility admits the viewer: a
    /// non-member's view of a `public` or `discoverable` group.
    Shown,
    /// Nothing: `403`.
    Refused,
}

impl Listing {
    /// What someone of `standing` sees of `group`'s members (§5.7).
    pub fn of(standing: &Standing, group: &StoredGroup) -> Self {
        if standing.is_member() {
            Self::Everyone
        } else if matches!(group.tier, Tier::Public | Tier::Discoverable) {
            Self::Shown
        } else {
            Self::Refused
        }
    }
}

/// Which of `items` `viewer` is shown: `owner` always, the rest as
/// `privacy` says.
async fn shown_flags(
    items: &[(SortKey, Member)],
    owner: &Actor,
    viewer: &Actor,
    privacy: &dyn MembershipPrivacy,
) -> Result<Vec<bool>, DbError> {
    let others: Vec<Actor> = items
        .iter()
        .map(|(_, m)| &m.user)
        .filter(|u| *u != owner)
        .cloned()
        .collect();
    let mut verdicts = privacy.shown(&others, viewer).await?.into_iter();
    items
        .iter()
        .map(|(_, m)| {
            if m.user == *owner {
                Ok(true)
            } else {
                verdicts
                    .next()
                    .ok_or_else(|| DbError::Decode("membership privacy answered short".to_owned()))
            }
        })
        .collect()
}

/// Page `query` of the member list `scope` for the non-member `viewer`,
/// from `items` in any order: only the members `viewer` is shown are paged
/// (module docs). A cursor not issued for `scope` is `400`.
pub(super) async fn page_shown(
    scope: &str,
    items: Vec<(SortKey, Member)>,
    query: &PageQuery,
    owner: &Actor,
    viewer: &Actor,
    privacy: &dyn MembershipPrivacy,
) -> Result<Paged<Member>, GroupError> {
    let after = paging::after(scope, query)?;
    let judge = |chunk: Vec<(SortKey, Member)>| async move {
        let flags = shown_flags(&chunk, owner, viewer, privacy).await?;
        Ok::<_, DbError>(
            chunk
                .into_iter()
                .zip(flags)
                .filter_map(|(item, shown)| shown.then_some(item))
                .collect::<Vec<_>>(),
        )
    };
    let cut = cut_filtered(items, after.as_ref(), query.direction, query.limit, judge).await?;
    Ok(Paged {
        items: cut.items,
        page: Page {
            next_cursor: cut.next.map(|k| paging::encode_cursor(scope, &k)),
            prev_cursor: cut.prev.map(|k| paging::encode_cursor(scope, &k)),
        },
    })
}

/// [`paging::cut`] over the items `keep` lets through: it is handed the
/// candidates a chunk at a time, nearest the cursor first, and returns the
/// ones to keep, in order. The page holds the first `limit` kept items
/// beyond the cursor; `next` is set when another kept item follows, and
/// `prev` when a kept item lies at or before the cursor.
async fn cut_filtered<T, F, Fut>(
    mut items: Vec<(SortKey, T)>,
    after: Option<&SortKey>,
    direction: Direction,
    limit: usize,
    keep: F,
) -> Result<paging::Cut<T>, DbError>
where
    F: Fn(Vec<(SortKey, T)>) -> Fut,
    Fut: Future<Output = Result<Vec<(SortKey, T)>, DbError>>,
{
    items.sort_by(|a, b| a.0.cmp(&b.0));
    if direction == Direction::Backward {
        items.reverse();
    }
    let beyond = |k: &SortKey| match (direction, after) {
        (_, None) => true,
        (Direction::Forward, Some(c)) => k > c,
        (Direction::Backward, Some(c)) => k < c,
    };
    let skipped = items.iter().take_while(|(k, _)| !beyond(k)).count();
    let rest = items.split_off(skipped);
    let mut before = items;

    // The page, and whether a kept item follows it.
    let mut page: Vec<(SortKey, T)> = Vec::with_capacity(limit);
    let mut more = false;
    let mut rest = rest.into_iter();
    while !more {
        let chunk: Vec<(SortKey, T)> = rest.by_ref().take(limit + 1 - page.len()).collect();
        if chunk.is_empty() {
            break;
        }
        for item in keep(chunk).await? {
            if page.len() < limit {
                page.push(item);
            } else {
                more = true;
                break;
            }
        }
    }

    // Whether a kept item lies before the page: walked back from the
    // cursor, so it usually stops at once.
    let mut earlier = false;
    if !page.is_empty() {
        while !before.is_empty() && !earlier {
            let from = before.len().saturating_sub(limit + 1);
            let chunk = before.split_off(from);
            earlier = !keep(chunk).await?.is_empty();
        }
    }

    let next = page.last().filter(|_| more).map(|(k, _)| k.clone());
    let prev = page.first().filter(|_| earlier).map(|(k, _)| k.clone());
    Ok(paging::Cut {
        items: page.into_iter().map(|(_, t)| t).collect(),
        next,
        prev,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(at: i64, id: &str) -> SortKey {
        SortKey {
            at,
            id: id.to_owned(),
        }
    }

    /// Ten items at 10, 20, … 100; those whose time is a multiple of 30
    /// are hidden.
    fn list() -> Vec<(SortKey, i64)> {
        (1..=10).rev().map(|i| (key(i * 10, "x"), i * 10)).collect()
    }

    async fn keep_unhidden(chunk: Vec<(SortKey, i64)>) -> Result<Vec<(SortKey, i64)>, DbError> {
        Ok(chunk.into_iter().filter(|(_, t)| t % 30 != 0).collect())
    }

    async fn cut(after: Option<SortKey>, dir: Direction, limit: usize) -> paging::Cut<i64> {
        cut_filtered(list(), after.as_ref(), dir, limit, keep_unhidden)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn hidden_items_are_skipped_and_pages_stay_full() {
        // Shown, forward: 10 20 40 50 70 80 100.
        let p = cut(None, Direction::Forward, 3).await;
        assert_eq!(p.items, [10, 20, 40]);
        assert_eq!(p.prev, None);
        assert_eq!(p.next, Some(key(40, "x")));
        let p = cut(p.next, Direction::Forward, 3).await;
        assert_eq!(p.items, [50, 70, 80]);
        assert_eq!(p.prev, Some(key(50, "x")));
        assert_eq!(p.next, Some(key(80, "x")));
        let p = cut(p.next, Direction::Forward, 3).await;
        assert_eq!(p.items, [100]);
        assert_eq!(p.next, None);
        assert_eq!(p.prev, Some(key(100, "x")));
    }

    #[tokio::test]
    async fn backward_and_prev_cursors_see_only_kept_items() {
        let p = cut(None, Direction::Backward, 2).await;
        assert_eq!(p.items, [100, 80]);
        assert_eq!(p.prev, None);
        // Walking back from 80: the next kept are 70 and 50.
        let p = cut(p.next, Direction::Backward, 2).await;
        assert_eq!(p.items, [70, 50]);
        // A cursor right after a hidden run: 30 is hidden, so before 40
        // (forward) only 10 and 20 are kept, and prev is set.
        let p = cut(Some(key(30, "x")), Direction::Forward, 1).await;
        assert_eq!(p.items, [40]);
        assert_eq!(p.prev, Some(key(40, "x")));
        // Nothing kept before the cursor: no prev.
        let only_hidden_before = cut_filtered(
            vec![(key(30, "x"), 30), (key(40, "x"), 40)],
            Some(&key(30, "x")),
            Direction::Forward,
            5,
            keep_unhidden,
        )
        .await
        .unwrap();
        assert_eq!(only_hidden_before.items, [40]);
        assert_eq!(only_hidden_before.prev, None);
    }

    #[tokio::test]
    async fn a_hidden_last_item_does_not_announce_more() {
        // Forward from 80 with room for one: 100 is shown, 90 hidden.
        let p = cut(Some(key(80, "x")), Direction::Forward, 1).await;
        assert_eq!(p.items, [100]);
        assert_eq!(p.next, None);
        // Forward from 50 with room for two: 70 and 80; 90 (hidden) and
        // then 100 follow, so there is more.
        let p = cut(Some(key(50, "x")), Direction::Forward, 2).await;
        assert_eq!(p.items, [70, 80]);
        assert_eq!(p.next, Some(key(80, "x")));
        // Forward from 70 with room for one: 80, then only hidden 90 and
        // shown 100: more.
        let p = cut(Some(key(70, "x")), Direction::Forward, 1).await;
        assert_eq!(p.items, [80]);
        assert_eq!(p.next, Some(key(80, "x")));
    }

    #[tokio::test]
    async fn everything_hidden_is_an_empty_page() {
        let none = |c: Vec<(SortKey, i64)>| async move {
            drop(c);
            Ok::<Vec<(SortKey, i64)>, DbError>(Vec::new())
        };
        let p = cut_filtered(list(), None, Direction::Forward, 3, none)
            .await
            .unwrap();
        assert!(p.items.is_empty());
        assert_eq!((p.next, p.prev), (None, None));
    }
}
