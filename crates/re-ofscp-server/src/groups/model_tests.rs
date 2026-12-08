use std::num::NonZeroU32;

use re_ofscp_types::wire::Patch;

use super::*;

fn stored() -> StoredGroup {
    let f = new_group(GroupCreateRequest {
        name: "Dev Guild".into(),
        ..Default::default()
    })
    .unwrap();
    StoredGroup {
        id: "grp_x".into(),
        owner: Actor::parse_canonical("alice@providera.com").unwrap(),
        name: f.name,
        avatar: f.avatar,
        tier: f.tier,
        join_policy: f.join_policy,
        revision: 0,
        doc: f.doc,
        created_at: "2026-01-01T12:00:00Z".into(),
        updated_at: "2026-01-01T12:00:00Z".into(),
        owner_display_name: None,
        owner_joined_at: None,
        owner_since: None,
        transfer: None,
    }
}

#[test]
fn defaults_are_private_and_invite_with_effective_permissions() {
    let g = stored().to_wire();
    assert_eq!(g.tier, Tier::Private);
    assert_eq!(g.join_policy, JoinPolicy::Invite);
    assert_eq!(g.permissions["post"], vec!["admin", "member"]);
    assert_eq!(g.permissions["manage"], vec!["admin"]);
    assert!(g.description.is_none());
}

#[test]
fn patches_change_only_what_they_name() {
    let g = stored();
    assert_eq!(patch_group(&g, &GroupUpdateRequest::default()), Ok(None));
    let same = GroupUpdateRequest {
        name: Some("Dev Guild".into()),
        ..Default::default()
    };
    assert_eq!(patch_group(&g, &same), Ok(None));
    let p = GroupUpdateRequest {
        tier: Some(Tier::Public),
        description: Some("d".into()),
        ..Default::default()
    };
    let next = patch_group(&g, &p).unwrap().unwrap();
    assert_eq!(next.tier, Tier::Public);
    assert_eq!(next.name, "Dev Guild");
    assert_eq!(next.join_policy, JoinPolicy::Invite);
    assert_eq!(next.doc.description.as_deref(), Some("d"));
    let blank = GroupUpdateRequest {
        name: Some(" ".into()),
        ..Default::default()
    };
    assert!(patch_group(&g, &blank).is_err());
}

#[test]
fn a_channel_type_is_immutable() {
    let (kind, f) = new_channel(
        ChannelCreateRequest {
            name: Some("general".into()),
            kind: ChannelType::Text,
            tier: None,
            topic: None,
            tags: None,
            permissions: None,
            call_limit: None,
            metadata: None,
        },
        false,
    )
    .unwrap();
    assert_eq!(f.tier, DEFAULT_CHANNEL_TIER);
    let c = StoredChannel {
        id: "chn_x".into(),
        group_id: "grp_x".into(),
        kind,
        tier: f.tier,
        revision: 0,
        doc: f.doc,
        call_limit: None,
        created_at: String::new(),
        updated_at: String::new(),
    };
    let same = ChannelUpdateRequest {
        kind: Some(ChannelType::Text),
        ..Default::default()
    };
    assert_eq!(patch_channel(&c, &same, false), Ok(None));
    let other = ChannelUpdateRequest {
        kind: Some(ChannelType::Call),
        ..Default::default()
    };
    assert!(patch_channel(&c, &other, false).is_err());
    assert_eq!(c.to_wire().call, None, "a text channel has no summary");
    for call_limit in [Patch::Clear, Patch::Set(NonZeroU32::MIN)] {
        let limit = ChannelUpdateRequest {
            call_limit,
            ..Default::default()
        };
        let refused = Err(Invalid(TEXT_CALL_LIMIT.to_owned()));
        assert_eq!(patch_channel(&c, &limit, false), refused);
    }
}

#[test]
fn a_call_channel_is_refused_and_a_stored_one_reads_as_inactive() {
    let req = ChannelCreateRequest {
        name: None,
        kind: ChannelType::Call,
        tier: None,
        topic: None,
        tags: None,
        permissions: None,
        call_limit: None,
        metadata: None,
    };
    assert_eq!(new_channel(req, false), Err(Invalid(NO_CALLS.to_owned())));
    let stored = StoredChannel {
        id: "chn_v".into(),
        group_id: "grp_x".into(),
        kind: ChannelType::Call,
        tier: Tier::Private,
        revision: 0,
        doc: ChannelDoc::default(),
        call_limit: None,
        created_at: String::new(),
        updated_at: String::new(),
    };
    assert_eq!(stored.to_wire().call, Some(CallSummary::inactive()));
    let limit = ChannelUpdateRequest {
        call_limit: Patch::Set(NonZeroU32::MIN),
        ..Default::default()
    };
    let refused = Err(Invalid(NO_CALL_LIMIT.to_owned()));
    assert_eq!(patch_channel(&stored, &limit, false), refused);
    let text_with_limit = ChannelCreateRequest {
        name: None,
        kind: ChannelType::Text,
        tier: None,
        topic: None,
        tags: None,
        permissions: None,
        call_limit: Some(NonZeroU32::MIN),
        metadata: None,
    };
    let refused = Err(Invalid(TEXT_CALL_LIMIT.to_owned()));
    assert_eq!(new_channel(text_with_limit, false), refused);
}

fn call_request(call_limit: Option<NonZeroU32>) -> ChannelCreateRequest {
    ChannelCreateRequest {
        name: Some("voice".into()),
        kind: ChannelType::Call,
        tier: None,
        topic: None,
        tags: None,
        permissions: None,
        call_limit,
        metadata: None,
    }
}

#[test]
fn a_provider_that_hosts_calls_creates_and_limits_call_channels() {
    let four = NonZeroU32::new(4).unwrap();
    let (kind, f) = new_channel(call_request(Some(four)), true).unwrap();
    assert_eq!((kind, f.call_limit), (ChannelType::Call, Some(four)));
    let c = StoredChannel {
        id: "chn_c".into(),
        group_id: "grp_x".into(),
        kind,
        tier: f.tier,
        revision: 0,
        doc: f.doc,
        call_limit: f.call_limit,
        created_at: String::new(),
        updated_at: String::new(),
    };
    assert_eq!(c.to_wire().call_limit, Some(four));
    let clear = ChannelUpdateRequest {
        call_limit: Patch::Clear,
        ..Default::default()
    };
    let cleared = patch_channel(&c, &clear, true).unwrap().unwrap();
    assert_eq!(cleared.call_limit, None);
    let same = ChannelUpdateRequest {
        call_limit: Patch::Set(four),
        ..Default::default()
    };
    assert_eq!(patch_channel(&c, &same, true), Ok(None));
    let set = ChannelUpdateRequest {
        call_limit: Patch::Set(NonZeroU32::MIN),
        ..Default::default()
    };
    let next = patch_channel(&c, &set, true).unwrap().unwrap();
    assert_eq!(next.call_limit, Some(NonZeroU32::MIN));
    // Hosting calls changes nothing for a text channel (§5.5).
    let text = ChannelCreateRequest {
        kind: ChannelType::Text,
        ..call_request(Some(four))
    };
    let refused = Err(Invalid(TEXT_CALL_LIMIT.to_owned()));
    assert_eq!(new_channel(text, true), refused);
}

#[test]
fn a_group_avatar_is_https_and_returned_only_if_https() {
    let bad = GroupCreateRequest {
        name: "g".into(),
        avatar: Some("http://a.example/x.png".into()),
        ..Default::default()
    };
    assert!(new_group(bad).is_err());
    let mut g = stored();
    g.avatar = Some("http://old.example/x.png".into());
    assert_eq!(g.to_wire().avatar, None);
    // An unrelated edit clears the stored non-`https` value (§5.5 SHOULD).
    let rename = GroupUpdateRequest {
        name: Some("New".into()),
        ..Default::default()
    };
    let f = patch_group(&g, &rename).unwrap().unwrap();
    assert_eq!(f.avatar, None);
    assert!(f.changes_avatar(&g));
    assert_eq!(f.new_avatar(Some(&g)), None);
    g.avatar = Some("https://a.example/x.png".into());
    assert_eq!(
        g.to_wire().avatar.as_deref(),
        Some("https://a.example/x.png")
    );
}

#[test]
fn a_group_avatar_sent_back_unchanged_is_no_change() {
    let mut g = stored();
    g.avatar = Some("https://a.example/x.png".into());
    let same = GroupUpdateRequest {
        avatar: Patch::Set("https://a.example/x.png".into()),
        ..Default::default()
    };
    assert_eq!(patch_group(&g, &same).unwrap(), None);
    let other = GroupUpdateRequest {
        avatar: Patch::Set("https://a.example/y.png".into()),
        ..Default::default()
    };
    let f = patch_group(&g, &other).unwrap().unwrap();
    assert_eq!(f.new_avatar(Some(&g)), Some("https://a.example/y.png"));
    let clear = GroupUpdateRequest {
        avatar: Patch::Clear,
        ..Default::default()
    };
    let f = patch_group(&g, &clear).unwrap().unwrap();
    assert_eq!((f.avatar.as_deref(), f.new_avatar(Some(&g))), (None, None));
    let plain = GroupUpdateRequest {
        avatar: Patch::Set("ftp://a.example/y.png".into()),
        ..Default::default()
    };
    assert!(patch_group(&g, &plain).is_err());
}
