//! `DB_QUERY_BUDGET_MS`: the database's per-query wall-clock budget, which
//! bounds how late a write the provider gave up on can still be applied
//! (docs/decisions/0032, *Writes that land late*).
//!
//! The budget is the database's own setting (rhypedb's query governor:
//! `RHYPEDB_MAX_QUERY_MS`, 30 s by default, `0` or `RHYPEDB_QUERY_GOVERNOR=off`
//! for none). rhypedb does not report it: not over the binary protocol,
//! not in its HTTP `/status` or `/health`, not through an admin endpoint.
//! So the provider is told it, and must be: there is no default, because a
//! guessed budget is how the guarantee would silently stop holding. A
//! budget past [`MAX_DB_QUERY_BUDGET`], or none at all, refuses to start.

use std::time::Duration;

use super::ConfigError;
use crate::upgrade::MAX_DB_QUERY_BUDGET;

/// The variable.
pub const NAME: &str = "DB_QUERY_BUDGET_MS";

/// Read [`NAME`] through `get`: the database's per-query budget, at most
/// [`MAX_DB_QUERY_BUDGET`].
pub(super) fn from_lookup(get: &impl Fn(&str) -> Option<String>) -> Result<Duration, ConfigError> {
    let raw = get(NAME).ok_or(ConfigError::Missing(NAME))?;
    let ms = raw
        .trim()
        .parse::<u64>()
        .map_err(|_| ConfigError::Invalid {
            name: NAME,
            reason: "must be the database's RHYPEDB_MAX_QUERY_MS, a whole number of milliseconds \
                 (30000 for rhypedb's default)"
                .to_owned(),
        })?;
    let max = MAX_DB_QUERY_BUDGET.as_millis();
    if ms == 0 {
        return Err(ConfigError::Invalid {
            name: NAME,
            reason: format!(
                "0 says the database's queries have no time limit, so a write the provider gave \
                 up on could be applied at any time, after a guest upgrade's last pass; give the \
                 database a budget (RHYPEDB_MAX_QUERY_MS) of at most {max} ms"
            ),
        });
    }
    if u128::from(ms) > max {
        return Err(ConfigError::Invalid {
            name: NAME,
            reason: format!(
                "{ms} ms is longer than {max} ms, the most a guest upgrade's final pass allows \
                 for a write to be applied late; lower the database's RHYPEDB_MAX_QUERY_MS"
            ),
        });
    }
    Ok(Duration::from_millis(ms))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(v: Option<&str>) -> Result<Duration, ConfigError> {
        from_lookup(&|k| (k == NAME).then(|| v.map(str::to_owned)).flatten())
    }

    #[test]
    fn a_budget_within_the_margin_is_taken() {
        assert_eq!(read(Some("30000")).unwrap(), Duration::from_secs(30));
        assert_eq!(read(Some(" 1 ")).unwrap(), Duration::from_millis(1));
        let max = MAX_DB_QUERY_BUDGET.as_millis().to_string();
        assert_eq!(read(Some(&max)).unwrap(), MAX_DB_QUERY_BUDGET);
    }

    #[test]
    fn a_budget_past_the_margin_is_refused() {
        let over = (MAX_DB_QUERY_BUDGET.as_millis() + 1).to_string();
        assert!(matches!(
            read(Some(&over)),
            Err(ConfigError::Invalid { name: NAME, .. })
        ));
    }

    #[test]
    fn an_unlimited_budget_is_refused() {
        let err = read(Some("0")).unwrap_err();
        assert!(matches!(err, ConfigError::Invalid { name: NAME, .. }));
        assert!(err.to_string().contains("no time limit"), "{err}");
    }

    #[test]
    fn the_budget_is_required_and_a_number() {
        assert!(matches!(read(None), Err(ConfigError::Missing(NAME))));
        for bad in ["", "30s", "-1", "unlimited"] {
            assert!(
                matches!(
                    read(Some(bad)),
                    Err(ConfigError::Invalid { name: NAME, .. })
                ),
                "{bad:?}"
            );
        }
    }
}
