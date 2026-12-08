//! The contact state machine (§6.7; docs/decisions/0028, the table under
//! *Local endpoints*), as a pure function of what one party does and what
//! the pair's row says from that party's side. The local endpoints and the
//! federation route both go through it, so the two cannot disagree; the
//! caller persists the [`Step`] with a compare-and-set and decides again
//! if the row changed meanwhile.

/// What the acting party does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Ask the other party (`POST /api/me/contacts`, federation `request`).
    Request,
    /// Accept the other party's request (`…/accept`, federation `accept`).
    Accept,
    /// Cancel, decline or remove (`DELETE`, federation `remove`).
    Remove,
}

/// The pair's row, as the acting party sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    /// Pending, and the acting party sent the request.
    Outgoing,
    /// Pending, and the other party sent it.
    Incoming,
    /// Accepted.
    Accepted,
}

/// What to do to the row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Create a `pending` row with the acting party as requester (`201` on
    /// the local endpoint).
    Create,
    /// Leave the row as it is (`200`): a repeated request, or a request
    /// meeting an accepted row, which is never downgraded (spec Q108–Q111).
    Keep,
    /// Make the pending row `accepted` (`200`). For a request this is a
    /// crossed request: both have asked, so both have consented.
    Accept,
    /// Delete the row, if there is one (`204`, idempotent).
    Delete,
    /// Nothing to accept (`404`): no row, the acting party's own request,
    /// or an accepted row. Nothing changes (§6.7 MUST; security
    /// requirement 4).
    NotFound,
}

/// What `action` does to a row seen as `view` (`None`: no row).
pub fn decide(action: Action, view: Option<View>) -> Step {
    match (action, view) {
        (Action::Request, None) => Step::Create,
        (Action::Request, Some(View::Outgoing | View::Accepted)) => Step::Keep,
        (Action::Request | Action::Accept, Some(View::Incoming)) => Step::Accept,
        (Action::Accept, None | Some(View::Outgoing | View::Accepted)) => Step::NotFound,
        (Action::Remove, _) => Step::Delete,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every row of decision 0028's table, and the federation route's
    /// (which acts for `from` exactly as the local endpoint acts for the
    /// caller).
    #[test]
    fn every_row_of_the_table() {
        use Action::*;
        let rows = [
            // POST /api/me/contacts, federation `request`
            (Request, None, Step::Create),
            (Request, Some(View::Outgoing), Step::Keep),
            (Request, Some(View::Incoming), Step::Accept),
            (Request, Some(View::Accepted), Step::Keep),
            // …/accept, federation `accept`: only an incoming request.
            (Accept, Some(View::Incoming), Step::Accept),
            (Accept, None, Step::NotFound),
            (Accept, Some(View::Outgoing), Step::NotFound),
            (Accept, Some(View::Accepted), Step::NotFound),
            // DELETE, federation `remove`: always.
            (Remove, None, Step::Delete),
            (Remove, Some(View::Outgoing), Step::Delete),
            (Remove, Some(View::Incoming), Step::Delete),
            (Remove, Some(View::Accepted), Step::Delete),
        ];
        for (action, view, want) in rows {
            assert_eq!(decide(action, view), want, "{action:?} on {view:?}");
        }
    }

    /// Requirement 4: a party can never accept their own request, whatever
    /// order things arrive in.
    #[test]
    fn nobody_accepts_their_own_request() {
        assert_eq!(decide(Action::Accept, Some(View::Outgoing)), Step::NotFound);
        // Asking again after one's own request does not accept it either.
        assert_eq!(decide(Action::Request, Some(View::Outgoing)), Step::Keep);
    }
}
