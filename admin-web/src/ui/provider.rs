//! The provider's own settings (docs/decisions/0029 *Provider icon*): the
//! icon discovery carries as `provider.icon` (spec §3.1). Everyone sees it;
//! owners upload a new one or remove it.

use re_ofscp_types::provider::ProviderIconState;
use rinch::prelude::*;
use rinch::reactive::Effect;

use super::common::{ErrorAlert, Load, Loading, Pending, SuccessAlert, confirm_dialog, failure};
use super::shell::current_role;
use crate::browser;
use crate::logic::provider::{ICON_EXTENSIONS, check_icon, icon_status, set_notice};
use crate::logic::request;
use crate::logic::roles::{Action, can, unavailable_reason};
use crate::logic::time::display;
use crate::session::Session;

/// Fetch the icon's state into `state`.
async fn load(session: Session, state: Signal<Load<ProviderIconState>>) {
    match session
        .call::<ProviderIconState>(request::get_provider_icon())
        .await
    {
        Ok(found) => state.set(Load::Ready(found)),
        Err(e) => {
            if let Some(m) = failure(&e) {
                state.set(Load::Failed(m));
            }
        }
    }
}

/// The current icon, or that there is none.
#[component]
fn IconPanel(current: ProviderIconState) -> NodeHandle {
    let status = icon_status(&current);
    let shown = current.icon.clone().map(|icon| {
        let set = format!("Set by {} on {}.", icon.set_by, display(&icon.set_at));
        let src = icon.url.clone();
        rsx! {
            Group { gap: "md", align: "center",
                img { class: "provider-icon", src: {src.clone()}, alt: "The provider icon" }
                Stack { gap: "xs",
                    Text { size: "sm", class: "mono", {icon.url.clone()} }
                    Text { size: "xs", color: "dimmed", {set} }
                }
            }
        }
    });
    let limit = current
        .max_bytes
        .map(|max| format!("PNG, JPEG, GIF, WebP or AVIF, at most {max} bytes."));
    rsx! {
        div { class: "panel",
            Title { order: 4, "Icon" }
            Text { size: "sm", {status} }
            {shown}
            Text { size: "xs", color: "dimmed", {limit.unwrap_or_default()} }
        }
    }
}

/// The provider screen.
#[component]
pub fn ProviderScreen() -> NodeHandle {
    let session = use_store::<Session>();
    let state = Signal::new(Load::<ProviderIconState>::Loading);
    let notice = Signal::new(None::<String>);
    let busy = Signal::new(false);
    let error = Signal::new(None::<String>);
    let removing = Signal::new(None::<Pending<()>>);
    let removing_busy = Signal::new(false);
    let removing_error = Signal::new(None::<String>);
    // Each change reloads (the effect's first run is the initial load),
    // aborting a load still in flight so an older answer never replaces a
    // newer one.
    let reload = Signal::new(());
    let mut loading: Option<TaskHandle> = None;
    Effect::new(move || {
        reload.get();
        if let Some(previous) = loading.take() {
            previous.abort();
        }
        loading = Some(spawn_local(load(session, state)));
    });

    let ready = move || match state.get() {
        Load::Ready(current) => Some(current),
        _ => None,
    };
    let may_set = move || can(current_role(session), Action::SetProviderIcon);
    let media = move || ready().is_some_and(|s| s.media);
    let has_icon = move || ready().is_some_and(|s| s.icon.is_some());

    let upload = move || {
        if busy.get() || !may_set() {
            return;
        }
        let Some(current) = ready() else { return };
        // Opened here, in the click: a browser opens a picker only then.
        let picked = browser::pick_file(&ICON_EXTENSIONS);
        error.set(None);
        notice.set(None);
        spawn_local(async move {
            let Some(file) = picked.await else { return };
            let mime = match check_icon(file.name(), file.size(), &current) {
                Ok(mime) => mime,
                Err(e) => return error.set(Some(e.0)),
            };
            busy.set(true);
            let bytes = match file.bytes().await {
                Ok(bytes) => bytes,
                Err(e) => {
                    busy.set(false);
                    return error.set(Some(format!("The file couldn't be read: {e}.")));
                }
            };
            match session
                .call::<ProviderIconState>(request::set_provider_icon(mime, bytes))
                .await
            {
                Ok(now) => {
                    busy.set(false);
                    reload.set(());
                    notice.set(Some(set_notice(&now)));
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
    let ask_remove = move || {
        removing_error.set(None);
        removing.set(Some(Pending {
            title: "Remove the icon?".to_owned(),
            message: "Discovery will no longer carry an icon, and its image will be deleted."
                .to_owned(),
            confirm: "Remove".to_owned(),
            action: (),
        }));
    };
    let remove = move |()| {
        removing_busy.set(true);
        spawn_local(async move {
            match session.call_empty(request::remove_provider_icon()).await {
                Ok(()) => {
                    removing_busy.set(false);
                    removing.set(None);
                    notice.set(Some("The icon is removed.".to_owned()));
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
            Title { order: 2, "Provider" }
            Text { size: "sm", color: "dimmed",
                "How this provider presents itself to clients and other providers. Discovery (/.well-known/ofscp-provider) carries the icon set here."
            }
            SuccessAlert { message: notice }
            match state.get() {
                Load::Loading => Loading { caption: "Loading the provider settings…" },
                Load::Failed(why) => Alert { color: "red", variant: "light", {why} },
                Load::Ready(current) => IconPanel { current: current },
            }
            div { class: "panel",
                Title { order: 4, "Change the icon" }
                Text { size: "xs", color: "dimmed",
                    {move || unavailable_reason(current_role(session), Action::SetProviderIcon).unwrap_or_default()}
                }
                Text { size: "xs", color: "dimmed",
                    "Clients and providers may keep the old icon for up to five minutes after a change."
                }
                Group { gap: "sm",
                    Button {
                        loading: {|| busy.get()},
                        disabled: {move || !may_set() || !media()},
                        onclick: upload,
                        "Upload an image…"
                    }
                    Button {
                        variant: "light",
                        color: "red",
                        disabled: {move || !may_set() || !has_icon() || busy.get()},
                        onclick: ask_remove,
                        "Remove the icon"
                    }
                }
                ErrorAlert { message: error }
            }
            {confirm_dialog(__scope, removing, removing_busy, removing_error, remove)}
        }
    }
}
