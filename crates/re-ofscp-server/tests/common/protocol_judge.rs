//! What must hold once a run's operations have all ended (design section 4,
//! I1 to I10, as far as the stored state and the answers show them), and
//! I8: a fresh transfer and a fresh removal then succeed.

use std::collections::BTreeSet;

use re_ofscp_server::groups::store::GroupStore;

use super::protocol::{Answer, Log, Op, Record, Scene, Turn, Who, World, perform};

/// One actor's row as stored.
#[derive(Debug, Clone)]
pub struct Row {
    pub status: String,
    pub role: String,
    pub active: bool,
    pub joined_at: Option<i64>,
    pub version: Option<String>,
}

/// The run's group and rows, as stored.
#[derive(Debug, Clone)]
pub struct Snapshot {
    /// The owner, the owner's `joinedAt`, the revision; `None` once the
    /// group is gone (or being deleted).
    pub group: Option<(Who, Option<i64>, i64)>,
    pub rows: [Option<Row>; 3],
}

impl Snapshot {
    pub async fn read(store: &GroupStore, scene: &Scene) -> Result<Self, String> {
        let group = match store.group(&scene.gid).await {
            Ok(g) => g,
            Err(e) => return Err(format!("reading the group failed: {e}")),
        };
        let group = match group {
            None => None,
            Some(g) => {
                let owner = scene
                    .who(&g.owner)
                    .ok_or_else(|| format!("the group is owned by a stranger, {}", g.owner))?;
                Some((owner, g.owner_joined_at, g.revision))
            }
        };
        let mut rows = [None, None, None];
        for (i, w) in Who::ALL.into_iter().enumerate() {
            let read = store.member_row(&scene.gid, scene.actor(w)).await;
            let read = read.map_err(|e| format!("reading a row failed: {e}"))?;
            rows[i] = read.map(|r| Row {
                joined_at: re_ofscp_server::timefmt::unix(&r.joined_at),
                status: r.status,
                role: r.role,
                active: r.active,
                version: r.version,
            });
        }
        Ok(Self { group, rows })
    }

    pub fn row(&self, w: Who) -> Option<&Row> {
        self.rows[w as usize].as_ref()
    }

    /// Whether `w` belongs to the group: its owner, or an active row.
    pub fn belongs(&self, w: Who) -> bool {
        self.group.is_some_and(|(o, ..)| o == w) || self.row(w).is_some_and(|r| r.active)
    }
}

impl std::fmt::Display for Snapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.group {
            None => write!(f, "group gone;")?,
            Some((o, j, r)) => write!(f, "owner {o:?} joined {j:?} rev {r};")?,
        }
        for w in Who::ALL {
            match self.row(w) {
                None => write!(f, " {w:?}: none")?,
                Some(r) => {
                    let v = r
                        .version
                        .as_deref()
                        .map_or("null", |v| &v[..v.len().min(2)]);
                    write!(f, " {w:?}: {} {} {:?} {v}", r.status, r.role, r.joined_at)?;
                }
            }
        }
        Ok(())
    }
}

fn may_have(r: &Record) -> bool {
    r.answer.may_have_acted()
}

/// Judge the state `log`'s operations left (all ended, their tasks
/// flushed, every late statement landed).
pub async fn judge(world: &World, scene: &Scene, log: &Log) -> Result<Snapshot, String> {
    let s = Snapshot::read(&world.env.state.groups.store, scene).await?;
    judge_snapshot(scene, log, &s).map_err(|why| format!("{why} [{s}]"))?;
    Ok(s)
}

fn judge_snapshot(scene: &Scene, log: &Log, s: &Snapshot) -> Result<(), String> {
    let recs = &log.records;
    if let Some(r) = recs.iter().find(|r| matches!(r.answer, Answer::Bad(_))) {
        return Err(format!("{} answered {}", r.op, r.answer));
    }
    // Who may have owned the group: its first owner and the target of
    // every transfer that took effect or may have.
    let mut owners: BTreeSet<Who> = BTreeSet::from([scene.first_owner()]);
    for r in recs.iter().filter(|r| may_have(r)) {
        if let Op::T(_, y) = r.op {
            owners.insert(y);
        }
    }
    let Some((owner, owner_joined, _)) = s.group else {
        let deleted = recs
            .iter()
            .any(|r| may_have(r) && matches!(r.op, Op::D(x) if owners.contains(&x)));
        if !deleted {
            return Err(
                "the group is gone, and no delete by one who may have owned it acted".into(),
            );
        }
        return Ok(());
    };
    if let Some(r) = recs
        .iter()
        .find(|r| matches!(r.op, Op::D(_)) && r.answer == Answer::Ok)
    {
        return Err(format!("{} answered success, and the group lives", r.op));
    }
    if !owners.contains(&owner) {
        return Err(format!(
            "{owner:?} owns the group, and no transfer to them acted"
        ));
    }
    let transfers: Vec<&Record> = recs
        .iter()
        .filter(|r| may_have(r) && matches!(r.op, Op::T(..)))
        .collect();
    if let [t] = transfers.as_slice()
        && t.answer == Answer::Ok
        && t.op.concerned()[1] != owner
    {
        return Err(format!(
            "{} answered success, and {owner:?} owns the group",
            t.op
        ));
    }
    // I2, I4: an owner by transfer keeps an active row, the one whose
    // joinedAt the group took.
    if owner != scene.creator() {
        let row = s.row(owner);
        let kept = row.is_some_and(|r| r.active && r.joined_at == owner_joined);
        if !kept {
            return Err(format!(
                "{owner:?} owns by transfer without the active row it took"
            ));
        }
    }
    // I3: whoever may have owned it, and was never removed, still belongs.
    for &w in owners.iter().filter(|&&w| w != owner) {
        let removed = recs
            .iter()
            .any(|r| may_have(r) && r.op.removes() == Some(w));
        if !removed && !s.belongs(w) {
            return Err(format!(
                "{w:?} may have owned the group, was never removed, and is out"
            ));
        }
    }
    // I6, I10: a removal that answered success sticks, unless a join of
    // that actor ran after it began.
    for r in recs.iter().filter(|r| r.answer == Answer::Ok) {
        let Some(w) = r.op.removes() else { continue };
        let rejoined = recs.iter().any(|j| j.op == Op::J(w) && j.ended > r.began);
        if s.belongs(w) && !rejoined {
            return Err(format!("{} answered success, and {w:?} belongs", r.op));
        }
    }
    // Roles change only by an edit, by handing the group on (`admin`), or
    // anew by a join (`member`).
    for w in Who::ALL.into_iter().filter(|&w| w != owner) {
        let Some(row) = s.row(w).filter(|r| r.active) else {
            continue;
        };
        let edited = recs
            .iter()
            .any(|r| may_have(r) && matches!(r.op, Op::E(_, y) if y == w));
        let joined = recs.iter().any(|r| r.op == Op::J(w));
        let fits = scene.first_role(w) == Some(row.role.as_str())
            || row.role == "admin" && (edited || owners.contains(&w))
            || row.role == "member" && joined;
        if !fits {
            return Err(format!(
                "{w:?} has the role {}, which nothing gave",
                row.role
            ));
        }
    }
    Ok(())
}

/// I8: from the state left, a transfer to a member and then a removal of
/// the former owner each succeed. A group left with no member first has
/// the sweeper run and C (or another who does not own it) join.
///
/// `turn` is the run's ([`Turn`]), and these steps are its last: the
/// sweeper's step takes the database to itself, and the rest share it.
/// Other runs' writes go on meanwhile (never their sweeps), and on a
/// database this busy a write can stay contended past its repeats and
/// answer `409` ("retry", design section 5a.4): each step is retried on
/// `409` alone, [`RETRIES`] times, and anything else fails at once.
pub async fn unstuck(
    world: &World,
    scene: &std::sync::Arc<Scene>,
    turn: Turn<'_>,
) -> Result<(), String> {
    let mut turn = turn;
    let groups = world.groups();
    let store = &world.env.state.groups.store;
    let s = Snapshot::read(store, scene).await?;
    let Some((owner, ..)) = s.group else {
        return Ok(());
    };
    let members = |s: &Snapshot| {
        Who::ALL
            .into_iter()
            .find(|&w| w != owner && s.row(w).is_some_and(|r| r.active))
    };
    let member = match members(&s) {
        Some(m) => m,
        None => {
            // A turn is let go before the next is taken: a run holds one
            // at a time.
            turn = match turn {
                Turn::Shared(shared) => {
                    drop(shared);
                    world.turn([Op::Sweep]).await
                }
                alone => alone,
            };
            let sweep = retried(&groups, scene, Op::Sweep).await;
            drop(turn);
            turn = world.turn([]).await;
            let joiner = [Who::C, Who::B, Who::A]
                .into_iter()
                .find(|&w| w != owner)
                .unwrap_or(Who::C);
            let joined = retried(&groups, scene, Op::J(joiner)).await;
            if sweep != Answer::Ok || joined != Answer::Ok {
                return Err(format!("I8: alone, Sweep={sweep}, J({joiner:?})={joined}"));
            }
            joiner
        }
    };
    let t = retried(&groups, scene, Op::T(owner, member)).await;
    let k = match t {
        Answer::Ok => retried(&groups, scene, Op::K(member, owner)).await,
        _ => Answer::Refused(0),
    };
    groups.flush().await;
    if t != Answer::Ok || k != Answer::Ok {
        let after = Snapshot::read(store, scene).await?;
        return Err(format!(
            "I8: alone, T({owner:?},{member:?})={t}, K({member:?},{owner:?})={k} [{s}] -> [{after}]"
        ));
    }
    drop(turn);
    Ok(())
}

/// How many times an I8 step is retried on `409`.
pub const RETRIES: u32 = 8;

/// `op`, again while it answers `409`, with a growing pause.
async fn retried(
    groups: &std::sync::Arc<re_ofscp_server::groups::Groups>,
    scene: &std::sync::Arc<Scene>,
    op: Op,
) -> Answer {
    let mut answer = perform(groups.clone(), scene.clone(), op).await;
    for n in 1..=RETRIES {
        if answer != Answer::Refused(409) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20 * u64::from(n))).await;
        answer = perform(groups.clone(), scene.clone(), op).await;
    }
    answer
}
