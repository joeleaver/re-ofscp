//! A user's DM settings (§6.9; docs/decisions/0030, *DM consent*): who may
//! DM them directly, and what happens to everyone else. The DM gate reads
//! them through [`super::DmPreferencesSource`]; `GET|PUT
//! /api/me/dm-settings` carry them as ofscp-core's [`DmSettings`] and
//! [`DmSettingsUpdate`].
//!
//! The values are ofscp-core's closed enumerations, [`SetDmAllow`] and
//! [`SetDmOthers`]: a stored or enforced setting is always one the spec
//! lists, so the gate never meets a value it does not know.

use ofscp_core::wire::{DmSettings, DmSettingsUpdate, SetDmAllow, SetDmOthers};

/// A user's DM settings, as this provider stores and enforces them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmPreferences {
    /// Who may DM the user directly.
    pub allow: SetDmAllow,
    /// What happens to everyone else.
    pub others: SetDmOthers,
}

impl Default for DmPreferences {
    /// `sharedGroups` and `requests`, the defaults §6.9 recommends: a
    /// well-formed DM is never refused unless its recipient chose that,
    /// and a stranger's first message arrives as a request.
    fn default() -> Self {
        Self {
            allow: SetDmAllow::SharedGroups,
            others: SetDmOthers::Requests,
        }
    }
}

impl DmPreferences {
    /// The `dm-settings.json` body: these settings, with no extension
    /// data (none is kept).
    pub fn to_wire(self) -> DmSettings {
        DmSettings {
            allow: self.allow.into(),
            others: self.others.into(),
            metadata: Vec::new(),
        }
    }
}

impl From<DmSettingsUpdate> for DmPreferences {
    /// The settings a `PUT` sets. Its `metadata`, if any, is not kept.
    fn from(update: DmSettingsUpdate) -> Self {
        Self {
            allow: update.allow,
            others: update.others,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_never_refuse() {
        assert_eq!(
            serde_json::to_value(DmPreferences::default().to_wire()).unwrap(),
            serde_json::json!({"allow": "sharedGroups", "others": "requests", "metadata": []})
        );
    }

    #[test]
    fn every_value_reaches_the_wire_unchanged() {
        for allow in SetDmAllow::ALL {
            for others in SetDmOthers::ALL {
                let wire = DmPreferences { allow, others }.to_wire();
                assert_eq!(wire.allow.as_str(), allow.as_str());
                assert_eq!(wire.others.as_str(), others.as_str());
            }
        }
    }
}
