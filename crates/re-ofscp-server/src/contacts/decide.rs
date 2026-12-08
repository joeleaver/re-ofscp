//! The contact state machine (§6.7; docs/decisions/0030, the table under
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

/// Where the other party of the pair is, from the acting party's
/// provider: it decides whether the acting party may accept their own
/// outgoing request (§6.7 lifecycle step 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counterparty {
    /// A user this provider hosts: it holds both sides, so an acceptance
    /// is always the other user's own call.
    Hosted,
    /// A user of another provider, which holds their side. The acting
    /// party's client may record an acceptance that provider reported
    /// (§6.7 *Delivery* item 3) by accepting its own `outgoing` request.
    Remote,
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
    /// Nothing to accept (`404`): no row, an accepted row, or the acting
    /// party's own request when the other party is hosted here. Nothing
    /// changes (§6.7 MUST; security requirement 4).
    NotFound,
}

/// What `action` does to a row seen as `view` (`None`: no row), with the
/// other party where `counterparty` says.
///
/// The federation route acts for `from` towards `to`, a user hosted here,
/// so its `accept` always meets [`Counterparty::Hosted`] and only an
/// `incoming` row (`to`'s outgoing request) is accepted: requirement 4.
/// Only a local user's own `…/accept` naming a remote user meets
/// [`Counterparty::Remote`], which promotes their `outgoing` request too
/// (§6.7 lifecycle step 2 and step 7): the remote side's consent lives at
/// the remote provider, which reported it to the user's client.
pub fn decide(action: Action, view: Option<View>, counterparty: Counterparty) -> Step {
    match (action, view) {
        (Action::Request, None) => Step::Create,
        (Action::Request, Some(View::Outgoing | View::Accepted)) => Step::Keep,
        (Action::Request | Action::Accept, Some(View::Incoming)) => Step::Accept,
        (Action::Accept, Some(View::Outgoing)) => match counterparty {
            Counterparty::Remote => Step::Accept,
            Counterparty::Hosted => Step::NotFound,
        },
        (Action::Accept, None | Some(View::Accepted)) => Step::NotFound,
        (Action::Remove, _) => Step::Delete,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every row of decision 0030's table, and the federation route's
    /// (which acts for `from` exactly as the local endpoint acts for the
    /// caller, towards a hosted `to`).
    #[test]
    fn every_row_of_the_table() {
        use Action::*;
        use Counterparty::*;
        let rows = [
            // POST /api/me/contacts, federation `request`: either side.
            (Request, None, Step::Create),
            (Request, Some(View::Outgoing), Step::Keep),
            (Request, Some(View::Incoming), Step::Accept),
            (Request, Some(View::Accepted), Step::Keep),
            // …/accept, federation `accept`: an incoming request, and an
            // outgoing one only towards a remote user (lost-conn/ofscp#64).
            (Accept, Some(View::Incoming), Step::Accept),
            (Accept, None, Step::NotFound),
            (Accept, Some(View::Accepted), Step::NotFound),
            // DELETE, federation `remove`: always.
            (Remove, None, Step::Delete),
            (Remove, Some(View::Outgoing), Step::Delete),
            (Remove, Some(View::Incoming), Step::Delete),
            (Remove, Some(View::Accepted), Step::Delete),
        ];
        for (action, view, want) in rows {
            for counterparty in [Hosted, Remote] {
                assert_eq!(
                    decide(action, view, counterparty),
                    want,
                    "{action:?} on {view:?} ({counterparty:?})"
                );
            }
        }
        assert_eq!(decide(Accept, Some(View::Outgoing), Remote), Step::Accept);
        assert_eq!(decide(Accept, Some(View::Outgoing), Hosted), Step::NotFound);
    }

    /// Requirement 4: a party can never accept their own request towards a
    /// user hosted here (every federation `accept`, and the local endpoint
    /// between two local users), whatever order things arrive in.
    #[test]
    fn nobody_accepts_their_own_request_to_a_hosted_user() {
        let hosted = Counterparty::Hosted;
        assert_eq!(
            decide(Action::Accept, Some(View::Outgoing), hosted),
            Step::NotFound
        );
        // Asking again after one's own request does not accept it either,
        // towards anyone.
        for c in [Counterparty::Hosted, Counterparty::Remote] {
            assert_eq!(decide(Action::Request, Some(View::Outgoing), c), Step::Keep);
        }
    }
}
