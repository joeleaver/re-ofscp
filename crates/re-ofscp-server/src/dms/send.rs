//! `POST /api/federation/dms/{dmId}/messages` (§7.4 *Sending*, §8.3,
//! §6.9; docs/decisions/0036).
//!
//! The checks run in the spec's order, and the first that fails answers:
//!
//! 1. the head of the body: `clientMessageId`, and `to` or the derived
//!    recipient (`400`, which also refuses a DM to oneself and a `dmId`
//!    not derived from the author and the recipient: inbox poisoning);
//! 2. the duplicate lookup: a `clientMessageId` the author already used in
//!    the conversation answers `200` with that message;
//! 3. the rest of the body: content, reply and attachments (`400`);
//! 4. the federation policy, which the signature layer already applied
//!    to a remote author (`403` `federation_denied`, before everything
//!    here);
//! 5. blocks and consent (`403` `dm_refused` or `dm_request_pending`).
//!
//! The message is then stored in the recipient's inbox (the DM log), and
//! with the log's lock still held, before `dm.message` goes out, the
//! recipient's entry is recorded and, when it is new or its consent
//! changed, `dm.conversation` sent to them (§6.9); a local author's own
//! pointer is recorded and `dm.conversation` sent to them too. A DM
//! delivered as an accepted conversation's is offered to Web Push
//! (`push.rs`, §10.3); a message request never is.

use futures_util::future::BoxFuture;
use ofscp_core::wire::{DmMessageCreate, MessageCreate, MessageType, ReferenceKind};
use ofscp_core::{Actor, DmId};
use serde_json::Value;

use super::gate::Verdict;
use super::store::{Consent, Entry};
use super::{DmError, Dms};
use crate::messages::model::StoredMessage;
use crate::messages::validate::{self, MAX_CLIENT_MESSAGE_ID_BYTES};
use crate::messages::{AfterWrite, Created, Draft, MessageError, Parent, Scope, ScopedLog};

/// The `400` of a `dmId` not derived from the author and the recipient.
const NOT_DERIVED: &str = "the dmId is not the conversation of the author and the recipient";
/// The `400` of a recipient this provider does not hold.
const NO_RECIPIENT: &str =
    "no user of this provider takes part in this conversation with the author";

fn invalid(msg: impl Into<String>) -> DmError {
    DmError::Invalid(msg.into())
}

/// What step 1 reads of the body.
struct Head {
    client_message_id: String,
    to: Option<Actor>,
}

/// Step 1's look at the body: a JSON object with a `clientMessageId`
/// (required for a DM) and, if present, a canonical actor in `to`. Any
/// `type` is ignored (§7.4): a DM is always a `message`.
fn head(body: &Value) -> Result<Head, DmError> {
    let Some(obj) = body.as_object() else {
        return Err(invalid("the body must be a JSON object"));
    };
    let client_message_id = match obj.get("clientMessageId") {
        Some(Value::String(s)) if !s.is_empty() && s.len() <= MAX_CLIENT_MESSAGE_ID_BYTES => {
            s.clone()
        }
        _ => {
            return Err(invalid(format!(
                "clientMessageId must be a non-empty string of at most \
                 {MAX_CLIENT_MESSAGE_ID_BYTES} bytes"
            )));
        }
    };
    let to = match obj.get("to") {
        None => None,
        Some(Value::String(s)) => Some(
            Actor::parse_canonical(s)
                .map_err(|_| invalid("`to` must be a canonical actor (handle@domain)"))?,
        ),
        Some(_) => return Err(invalid("`to` must be a canonical actor (handle@domain)")),
    };
    Ok(Head {
        client_message_id,
        to,
    })
}

impl Dms {
    /// Deliver `body` from `author` into conversation `raw` (module docs):
    /// [`Created::New`] (`201`) or the earlier message with the same
    /// `clientMessageId` ([`Created::Existing`], `200`).
    pub async fn send(&self, author: &Actor, raw: &str, body: Value) -> Result<Created, DmError> {
        // 1. The head, and the recipient.
        let head = head(&body)?;
        let dm_id = DmId::parse(raw).map_err(|_| invalid(NOT_DERIVED))?;
        let recipient = self.recipient(author, &dm_id, head.to.as_ref()).await?;
        let _turn = self.locks.lock(dm_id.as_str()).await;
        let scope = Scope::dm(dm_id.clone());
        let guarded = super::guarded(author, &recipient);
        let log = self.messages.in_scope_guarded(&scope, &guarded);
        // 2. The duplicate lookup.
        if let Some(m) = log.duplicate(author, &head.client_message_id).await? {
            self.repair(author, &recipient, &dm_id, &m).await;
            return Ok(Created::Existing(m));
        }
        // 3. The rest of the body.
        let req: DmMessageCreate = serde_json::from_value(body)
            .map_err(|e| invalid(format!("the body does not match the schema: {e}")))?;
        let parent = self.parent(&log, &req, author, &recipient).await?;
        let attachments = validate::attachments(
            self.messages.uploads(),
            author,
            author.is_local_to(&self.home),
            req.attachments.as_deref().unwrap_or_default(),
        )
        .await
        .map_err(MessageError::from)?;
        let create = MessageCreate {
            client_message_id: Some(head.client_message_id.clone()),
            kind: None,
            content: req.content.clone(),
            attachments: None,
            reference: None,
            tags: None,
            mentions: req.mentions.clone(),
            title: None,
            summary: None,
            cover: None,
            metadata: None,
        };
        let mut doc = validate::new_doc(&MessageType::Message, &create, attachments)
            .map_err(MessageError::from)?;
        if let Some(Parent::Foreign { .. }) = &parent {
            doc.reference = req.reference.clone();
        }
        // 4. The federation policy: applied to a remote author with the
        //    signature (`signing`), and a local one needs none.
        // 5. Blocks and consent.
        let consent = match self.may_deliver(author, &dm_id, &recipient).await? {
            Verdict::Deliver(c) => c,
            Verdict::Refused => return Err(DmError::Refused),
            Verdict::Pending => return Err(DmError::RequestPending),
        };
        let draft = Draft {
            actor: author,
            kind: &MessageType::Message,
            client_message_id: Some(&head.client_message_id),
            parent,
            doc: &doc,
        };
        let delivery = Delivery {
            dms: self,
            author,
            recipient: &recipient,
            dm_id: &dm_id,
            consent,
        };
        Ok(log.create_then(&draft, None, &delivery).await?)
    }

    /// The local user a DM from `author` in `dm_id` is for (§7.4
    /// *Sending*): `to` when named, which must be an active local user
    /// (not a guest, for a remote author) other than the author, with whom
    /// the author derives `dm_id`; otherwise the local user derivation
    /// finds. `400` for anything else.
    async fn recipient(
        &self,
        author: &Actor,
        dm_id: &DmId,
        to: Option<&Actor>,
    ) -> Result<Actor, DmError> {
        let recipient = match to {
            Some(to) => {
                if to == author {
                    return Err(invalid("a DM cannot be sent to its author"));
                }
                if DmId::derive(author, to) != *dm_id {
                    return Err(invalid(NOT_DERIVED));
                }
                to.clone()
            }
            None => self
                .participant(author, dm_id)
                .await?
                .ok_or_else(|| invalid(NO_RECIPIENT))?,
        };
        if !self.takes_dms(&recipient, author).await? {
            return Err(invalid(match to {
                Some(_) => "`to` is not a user of this provider",
                None => NO_RECIPIENT,
            }));
        }
        if self.store.pair(dm_id).await?.is_none() {
            self.store.put_pair(dm_id, author, &recipient).await?;
        }
        Ok(recipient)
    }

    /// Whether `user` is an active local account that `author` may DM:
    /// a guest only from a local author (§4.8).
    pub(super) async fn takes_dms(&self, user: &Actor, author: &Actor) -> Result<bool, DmError> {
        if !user.is_local_to(&self.home) {
            return Ok(false);
        }
        let remote_author = !author.is_local_to(&self.home);
        Ok(self
            .accounts
            .find_user(user.handle())
            .await?
            .is_some_and(|u| u.is_active() && !(remote_author && u.is_guest())))
    }

    /// The parent a DM's `reference` names (§7.4 *Replies*): a message of
    /// this conversation held here when `reference.provider` is absent or
    /// this provider; otherwise a message the other participant's provider
    /// holds, which must be one of the participants' home providers, and
    /// is not looked up.
    async fn parent(
        &self,
        log: &ScopedLog<'_>,
        req: &DmMessageCreate,
        author: &Actor,
        recipient: &Actor,
    ) -> Result<Option<Parent>, DmError> {
        let Some(reference) = &req.reference else {
            return Ok(None);
        };
        if reference.kind != ReferenceKind::Reply {
            return Err(invalid("reference.type must be \"reply\""));
        }
        match &reference.provider {
            Some(p) if *p != self.home => {
                if p == author.domain() || p == recipient.domain() {
                    Ok(Some(Parent::Foreign {
                        provider: p.clone(),
                        id: reference.id.clone(),
                    }))
                } else {
                    Err(invalid(
                        "reference.provider must be the home provider of a participant",
                    ))
                }
            }
            _ => match log.message(reference.id.as_str()).await {
                Ok(m) => Ok(Some(Parent::InLog(Box::new(m)))),
                Err(MessageError::NotFound(_)) => Err(invalid(
                    "reference.id is not a message in this conversation",
                )),
                Err(e) => Err(e.into()),
            },
        }
    }

    /// Record what a delivery of `message` changes (module docs), at
    /// `consent` as the gate decided it, and offer the push of an
    /// accepted conversation's delivery as `push` says, once the
    /// recipient's entry is written: the push needs only that write, so a
    /// failure on the author's pointer after it still pushes, and a
    /// retry's repair (which finds the delivery recorded) need not.
    async fn delivered(
        &self,
        author: &Actor,
        recipient: &Actor,
        dm_id: &DmId,
        consent: Consent,
        message: &StoredMessage,
        push: PushWhen,
    ) -> Result<(), DmError> {
        let at = self.now_micros();
        let (before, after) = self
            .update_entry(recipient, dm_id, author, consent, |e| {
                // Never back to an older message: a repaired record of a
                // message the entry already passed leaves it where it is.
                if e.received.is_none() || e.received_seq < message.seq {
                    e.received = Some((message.id.clone(), at));
                    e.received_seq = message.seq;
                }
                // A change committed since the gate decided stands: a
                // decline is never reversed here, an acceptance never
                // undone.
                e.consent = match (e.consent, consent) {
                    (Consent::Declined, _) => Consent::Declined,
                    (Consent::Accepted, _) | (_, Consent::Accepted) => Consent::Accepted,
                    _ => Consent::Request,
                };
                e.updated_at = e.updated_at.max(at);
            })
            .await?;
        // Whether this write is the one that recorded `message`: the
        // entry's compare-and-set lets only one of two concurrent writes
        // do so.
        let names = |e: &Entry| e.received.as_ref().is_some_and(|(id, _)| *id == message.id);
        let recorded = names(&after) && !before.as_ref().is_some_and(names);
        let changed = before.is_none_or(|b| !b.listed() || b.consent != after.consent);
        if changed {
            self.announce(&after).await;
        }
        // Never for a message request (§10.3, §6.9); the push re-reads
        // the conversation's state before it is sent.
        if consent == Consent::Accepted && (push == PushWhen::Written || recorded) {
            self.offer_push(recipient, dm_id, message);
        }
        if author.is_local_to(&self.home) {
            let sent = message.to_wire();
            let (_, mine) = self
                .update_entry(author, dm_id, recipient, Consent::Accepted, |e| {
                    e.pointer = true;
                    e.sent = Some((sent.clone(), at));
                    // Writing to someone is consent (§6.9).
                    e.consent = Consent::Accepted;
                    e.updated_at = e.updated_at.max(at);
                })
                .await?;
            self.announce(&mine).await;
        }
        Ok(())
    }

    /// A retried send found its message already stored: record the
    /// delivery if recording it failed the first time (the recipient's
    /// entry has neither it nor a later message), and offer the push the
    /// first attempt could not. Not when the recipient
    /// refuses the author now (blocked, or declined, since the first
    /// delivery): the message stays readable, but the conversation is not
    /// listed or announced for an author the recipient refuses.
    async fn repair(&self, author: &Actor, recipient: &Actor, dm_id: &DmId, m: &StoredMessage) {
        match self.recorded(recipient, dm_id, m).await {
            Ok(true) => return,
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(dm_id = %dm_id, error = %e, "checking a DM delivery failed");
                return;
            }
        }
        // The message was delivered: as an accepted conversation's if the
        // gate would deliver it so now, otherwise as a request (past the
        // limit only because of this very message).
        let consent = match self.may_deliver(author, dm_id, recipient).await {
            Ok(Verdict::Deliver(c)) => c,
            Ok(Verdict::Pending) => Consent::Request,
            Ok(Verdict::Refused) => return,
            Err(e) => {
                tracing::warn!(dm_id = %dm_id, error = %e, "checking a DM delivery failed");
                return;
            }
        };
        // The first attempt recorded nothing, so it pushed nothing: push
        // now, under the same rules as a first delivery. Only the retry
        // whose write records it pushes, so concurrent retries push once.
        if let Err(e) = self
            .delivered(author, recipient, dm_id, consent, m, PushWhen::Recorded)
            .await
        {
            tracing::warn!(dm_id = %dm_id, error = %e, "recording a DM delivery failed");
        }
    }

    /// Whether `recipient`'s entry for `dm_id` records `m`'s delivery: it
    /// names `m`, or a message after it in the log (whose delivery
    /// recorded the conversation since). The entry keeps the log position
    /// of the message it names, so this holds even when the log no longer
    /// has that message. An entry written before positions were kept is
    /// compared through the log; if the message it names is gone there,
    /// it counts as recorded: what it names may be later than `m`, and a
    /// repair must never move the entry back.
    async fn recorded(
        &self,
        recipient: &Actor,
        dm_id: &DmId,
        m: &StoredMessage,
    ) -> Result<bool, DmError> {
        let Some(entry) = self.store.entry(recipient, dm_id).await? else {
            return Ok(false);
        };
        let Some((id, _)) = &entry.received else {
            return Ok(false);
        };
        if *id == m.id {
            return Ok(true);
        }
        if entry.received_seq > 0 {
            return Ok(entry.received_seq >= m.seq);
        }
        let scope = Scope::dm(dm_id.clone());
        let held = self
            .messages
            .store()
            .message(scope.log_key(), id.as_str())
            .await?;
        Ok(held.is_none_or(|r| r.seq > m.seq))
    }
}

/// When [`Dms::delivered`] offers the push of an accepted delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PushWhen {
    /// Once the recipient's entry is written: a first delivery.
    Written,
    /// Only if this write recorded the message there: a repair, which
    /// another retry may have beaten to it.
    Recorded,
}

/// The [`AfterWrite`] of a DM delivery: [`Dms::delivered`].
struct Delivery<'a> {
    dms: &'a Dms,
    author: &'a Actor,
    recipient: &'a Actor,
    dm_id: &'a DmId,
    consent: Consent,
}

impl AfterWrite for Delivery<'_> {
    fn written<'a>(&'a self, message: &'a StoredMessage) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let d = self;
            // The message is stored and goes out either way. If the
            // recipient's entry could not be written, nothing was pushed,
            // and a retry of the send records it and pushes
            // ([`Dms::repair`]).
            if let Err(e) = d
                .dms
                .delivered(
                    d.author,
                    d.recipient,
                    d.dm_id,
                    d.consent,
                    message,
                    PushWhen::Written,
                )
                .await
            {
                tracing::warn!(dm_id = %d.dm_id, error = %e, "recording a DM delivery failed");
            }
        })
    }
}
