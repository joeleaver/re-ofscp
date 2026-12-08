//! The known-providers list (spec §8.6, docs/decisions/0030): peers
//! learned from federation and added by admins. Operators add, pin and
//! remove entries; whether the list is shared is deployment configuration,
//! shown here but not switched.

use re_ofscp_types::peers::{KnownProviderView, KnownProvidersView, PeerSource};
use rinch::prelude::*;
use rinch::reactive::Effect;

use super::common::{ErrorAlert, Load, Loading, Pending, SuccessAlert, confirm_dialog, failure};
use super::shell::current_role;
use crate::logic::peers::{add_provider, remove_warning, sharing_text, source_label};
use crate::logic::request;
use crate::logic::roles::{Action, can, unavailable_reason};
use crate::logic::time::display;
use crate::session::Session;

/// Fetch the list into `list`.
async fn load(session: Session, list: Signal<Load<KnownProvidersView>>) {
    match session
        .call::<KnownProvidersView>(request::get_known_providers())
        .await
    {
        Ok(found) => list.set(Load::Ready(found)),
        Err(e) => {
            if let Some(m) = failure(&e) {
                list.set(Load::Failed(m));
            }
        }
    }
}

/// The entries, with a remove button for operators.
#[component]
fn PeerTable(
    peers: Vec<KnownProviderView>,
    pending: Signal<Option<Pending<String>>>,
    pending_error: Signal<Option<String>>,
) -> NodeHandle {
    let session = use_store::<Session>();
    let may_remove = move || can(current_role(session), Action::EditKnownProviders);
    let rows: Vec<NodeHandle> = peers
        .iter()
        .map(|peer| {
            let denied = peer.denied;
            let by = match peer.source {
                PeerSource::Manual if !peer.added_by.is_empty() => {
                    format!(" ({})", peer.added_by)
                }
                _ => String::new(),
            };
            let domain = peer.domain.clone();
            let what = remove_warning(peer);
            rsx! {
                tr {
                    td { class: "mono",
                        {peer.domain.clone()}
                        if denied {
                            Badge { variant: "light", color: "red", style: "margin-left: 6px", "Denied" }
                        }
                    }
                    td { {peer.name.clone()} }
                    td {
                        {source_label(peer.source)}
                        span { class: "hint", {by} }
                    }
                    td { {peer.note.clone()} }
                    td { {display(&peer.added_at)} }
                    td { {display(&peer.last_seen_at)} }
                    td { class: "actions",
                        Button {
                            variant: "light",
                            color: "red",
                            size: "xs",
                            disabled: {move || !may_remove()},
                            onclick: {
                                let domain = domain.clone();
                                let what = what.clone();
                                move || {
                                    pending_error.set(None);
                                    pending.set(Some(Pending {
                                        title: "Remove this provider?".to_owned(),
                                        message: what.clone(),
                                        confirm: "Remove".to_owned(),
                                        action: domain.clone(),
                                    }));
                                }
                            },
                            "Remove"
                        }
                    }
                }
            }
        })
        .collect();
    let body = if rows.is_empty() {
        rsx! {
            Text { size: "sm", color: "dimmed",
                "No known providers yet. They are learned when users of another provider sign requests here, or added below."
            }
        }
    } else {
        rsx! {
            div { class: "table-wrap",
                table { class: "data",
                    thead { tr {
                        th { "Provider" } th { "Name" } th { "Source" } th { "Note" } th { "Added" } th { "Last seen" } th { "" }
                    } }
                    tbody { {rows} }
                }
            }
        }
    };
    rsx! {
        div { class: "panel", {body} }
    }
}

/// The known-providers screen.
#[component]
pub fn KnownProvidersScreen() -> NodeHandle {
    let session = use_store::<Session>();
    let list = Signal::new(Load::<KnownProvidersView>::Loading);
    let notice = Signal::new(None::<String>);
    let domain = Signal::new(String::new());
    let name = Signal::new(String::new());
    let note = Signal::new(String::new());
    let busy = Signal::new(false);
    let error = Signal::new(None::<String>);
    let removing = Signal::new(None::<Pending<String>>);
    let removing_busy = Signal::new(false);
    let removing_error = Signal::new(None::<String>);
    // Each write reloads the list (the effect's first run is the initial
    // load), aborting a load still in flight so that an older answer never
    // replaces a newer one.
    let reload = Signal::new(());
    let mut loading: Option<TaskHandle> = None;
    Effect::new(move || {
        reload.get();
        if let Some(previous) = loading.take() {
            previous.abort();
        }
        loading = Some(spawn_local(load(session, list)));
    });

    let may_edit = move || can(current_role(session), Action::EditKnownProviders);
    let add = move || {
        if busy.get() || !may_edit() {
            return;
        }
        let req = match add_provider(&domain.get(), &name.get(), &note.get()) {
            Ok(req) => req,
            Err(e) => return error.set(Some(e.0)),
        };
        let call = match request::add_known_provider(&req) {
            Ok(call) => call,
            Err(e) => return error.set(Some(e.message())),
        };
        error.set(None);
        notice.set(None);
        busy.set(true);
        spawn_local(async move {
            match session.call::<KnownProviderView>(call).await {
                Ok(peer) => {
                    busy.set(false);
                    domain.set(String::new());
                    name.set(String::new());
                    note.set(String::new());
                    notice.set(Some(format!("{} is on the list.", peer.domain)));
                    reload.set(());
                }
                Err(e) => {
                    if let Some(m) = failure(&e) {
                        busy.set(false);
                        error.set(Some(m));
                    }
                }
            }
        });
    };
    let remove = move |domain: String| {
        removing_busy.set(true);
        spawn_local(async move {
            match session
                .call_empty(request::remove_known_provider(&domain))
                .await
            {
                Ok(()) => {
                    removing_busy.set(false);
                    removing.set(None);
                    notice.set(Some(format!("{domain} is removed.")));
                    reload.set(());
                }
                Err(e) => {
                    if let Some(m) = failure(&e) {
                        removing_busy.set(false);
                        removing_error.set(Some(m));
                    }
                }
            }
        });
    };

    rsx! {
        Stack { gap: "lg",
            Title { order: 2, "Known providers" }
            Text { size: "sm", color: "dimmed",
                "Providers this one has federated with or that an admin added. The discovery feed recommends their discoverable channels. Providers the federation policy denies are kept but never shared or contacted."
            }
            SuccessAlert { message: notice }
            match list.get() {
                Load::Loading => Loading { caption: "Loading the known providers…" },
                Load::Failed(why) => Alert { color: "red", variant: "light", {why} },
                Load::Ready(current) => {
                    let count = format!("{} of at most {} entries.", current.providers.len(), current.capacity);
                    let peers = current.providers.clone();
                    Stack { gap: "lg",
                        div { class: "panel",
                            Group { gap: "sm",
                                Title { order: 4, "Sharing" }
                                if current.shared {
                                    Badge { variant: "filled", color: "blue", "Shared" }
                                } else {
                                    Badge { variant: "light", color: "gray", "Not shared" }
                                }
                            }
                            Text { size: "sm", {sharing_text(current.shared)} }
                            Text { size: "xs", color: "dimmed", {count} }
                        }
                        PeerTable {
                            peers: peers,
                            pending: removing,
                            pending_error: removing_error,
                        }
                    }
                }
            }
            div { class: "panel",
                Title { order: 4, "Add a provider" }
                Text { size: "xs", color: "dimmed",
                    {move || unavailable_reason(current_role(session), Action::EditKnownProviders).unwrap_or_default()}
                }
                Text { size: "xs", color: "dimmed",
                    "Adding a provider learned from federation pins it: admin entries are never evicted when the list is full."
                }
                div { class: "row",
                    div { class: "grow",
                        TextInput {
                            label: "Provider",
                            description: "Its domain, with :port if not 443.",
                            disabled: {move || !may_edit()},
                            value_fn: move || domain.get(),
                            oninput: move |v: String| domain.set(v),
                            spellcheck: false,
                        }
                    }
                    div { class: "grow",
                        TextInput {
                            label: "Name",
                            description: "Optional: shared with the list.",
                            disabled: {move || !may_edit()},
                            value_fn: move || name.get(),
                            oninput: move |v: String| name.set(v),
                        }
                    }
                    div { class: "grow",
                        TextInput {
                            label: "Note",
                            description: "Optional: why (shown here and in the audit log, never shared).",
                            disabled: {move || !may_edit()},
                            value_fn: move || note.get(),
                            oninput: move |v: String| note.set(v),
                            onsubmit: add,
                        }
                    }
                    Button {
                        loading: {|| busy.get()},
                        disabled: {move || !may_edit()},
                        onclick: add,
                        "Add provider"
                    }
                }
                ErrorAlert { message: error }
            }
            {confirm_dialog(__scope, removing, removing_busy, removing_error, remove)}
        }
    }
}
