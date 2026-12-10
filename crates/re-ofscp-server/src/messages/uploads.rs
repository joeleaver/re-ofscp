//! What messages need from media uploads (§5.8): whether an attachment is
//! one this provider hosts, its stored record, and the references
//! (`UploadUse` rows) that keep an upload from being swept while a message
//! or reaction holds it (docs/decisions/0029 *Revocation*).
//!
//! A provider with media configured runs `media::HostedUploads`. One
//! without it runs [`NoUploads`]: it has issued no uploads, so it hosts no
//! attachment. Under §5.8 that refuses every attachment from a local
//! author (local users must upload to this provider) and leaves remote
//! authors' attachments to the checks for attachments it does not host.

use std::future::Future;
use std::pin::Pin;

use ofscp_core::Actor;
use ofscp_core::wire::Attachment;

use crate::db::DbError;
use crate::media::refs::{Claim, Holder};

/// An upload this provider issued.
#[derive(Debug, Clone, PartialEq)]
pub struct HostedUpload {
    /// Who uploaded it.
    pub uploader: Actor,
    /// Its target is this provider (a *local upload*, §5.8 *Target*).
    pub local_target: bool,
    /// It can be referenced: it is live (stored, and not being removed).
    pub complete: bool,
    /// The provider's own record of it, thumbnail included: what a message
    /// stores in place of the client's copy. Its `id` is the upload's id.
    pub attachment: Attachment,
}

/// Boxed future returned by [`Uploads::hosted`].
pub type HostedFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Option<HostedUpload>, DbError>> + Send + 'a>>;

/// Boxed future returned by [`Uploads::claim`]: `None` when an upload is
/// no longer live (removed meanwhile), and nothing may name it.
pub type ClaimFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Option<Claim>, DbError>> + Send + 'a>>;

/// Boxed future returned by [`Uploads::reaction_image`].
pub type ImageFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Option<String>, DbError>> + Send + 'a>>;

/// Boxed future returned by the releases.
pub type DoneFuture<'a> = Pin<Box<dyn Future<Output = Result<(), DbError>> + Send + 'a>>;

/// The provider's uploads.
pub trait Uploads: Send + Sync {
    /// The upload with attachment id `id`, if this provider issued it. A
    /// thumbnail's id names none: a thumbnail is part of its parent.
    fn hosted<'a>(&'a self, id: &'a str) -> HostedFuture<'a>;

    /// The upload a reaction by `author` with image `url` references
    /// (§5.8 *Revocation*): one of this provider's local uploads, live,
    /// uploaded by `author` and served at `url`. `None` for any other
    /// image, which the reaction keeps as a plain URL.
    fn reaction_image<'a>(&'a self, author: &'a Actor, url: &'a str) -> ImageFuture<'a>;

    /// Record that `holder` is about to hold each of the uploads `ids`,
    /// before the holder is written. The writer must then check
    /// [`Claim::fresh`] just before its write, and refuse the write as
    /// naming an unknown upload when this answers `None`.
    fn claim<'a>(&'a self, ids: &'a [String], holder: Holder<'a>) -> ClaimFuture<'a>;

    /// Tell the sweeper that `holder` may have stopped holding some of its
    /// uploads, all but those in `keep`, so it rechecks them at `at` (unix
    /// seconds) or at once if that has passed. A hint only: the sweeper
    /// removes nothing a holder still holds.
    fn release_holder<'a>(
        &'a self,
        holder: Holder<'a>,
        keep: &'a [String],
        at: i64,
    ) -> DoneFuture<'a>;

    /// [`Uploads::release_holder`] for every message and reaction of the
    /// channel log `scope`, deleted with its channel.
    fn release_scope<'a>(&'a self, scope: &'a str, at: i64) -> DoneFuture<'a>;
}

/// A provider that has issued no uploads.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoUploads;

impl Uploads for NoUploads {
    fn hosted<'a>(&'a self, _id: &'a str) -> HostedFuture<'a> {
        Box::pin(async { Ok(None) })
    }

    fn reaction_image<'a>(&'a self, _author: &'a Actor, _url: &'a str) -> ImageFuture<'a> {
        Box::pin(async { Ok(None) })
    }

    fn claim<'a>(&'a self, ids: &'a [String], _holder: Holder<'a>) -> ClaimFuture<'a> {
        // With no uploads there is nothing to claim; a list naming any is
        // refused by the attachment checks before it gets here.
        Box::pin(async move { Ok(ids.is_empty().then(Claim::none)) })
    }

    fn release_holder<'a>(
        &'a self,
        _holder: Holder<'a>,
        _keep: &'a [String],
        _at: i64,
    ) -> DoneFuture<'a> {
        Box::pin(async { Ok(()) })
    }

    fn release_scope<'a>(&'a self, _scope: &'a str, _at: i64) -> DoneFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}

/// The ids of the hosted attachments in `attachments` of a message by an
/// author who `is_local`. Every attachment of a local author's stored
/// message is hosted, and none of a remote author's can be (§5.8 *Checks
/// on attachments in a message*: an upload names its local uploader).
pub fn hosted_ids(attachments: &[Attachment], is_local: bool) -> Vec<String> {
    if !is_local {
        return Vec::new();
    }
    attachments
        .iter()
        .map(|a| a.id.as_str().to_owned())
        .collect()
}
