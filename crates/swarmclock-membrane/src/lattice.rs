//! The label lattice (gis-v1, "Label Domains", "Security Lattice", "Actor-Class Confidentiality Ceiling").
//!
//! Confidentiality runs low to high restriction, `C0 <= C1 <= C2 <= C3`. Integrity runs low to high trust, `T0 <= T1 <= T2 <= T3`.
//! "Integrity join: `join_i(a, b) = min(a, b)`"; "Confidentiality join: `join_c(a, b) = max(a, b)`"; "Meet uses opposite extrema".
//!
//! Two things fail closed, in opposite directions, as the Nest's text already does (`nest-ceiling.mjs` `rank` and `readerRank`):
//! a DATUM whose label cannot be read is `C3_PRIVATE` and `T0_UNTRUSTED` ("the absence of a confidentiality label is a refusal, not
//! a value"); a READER whose level cannot be read is `C0_PUBLIC`.

/// Confidentiality, low to high restriction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Conf {
    C0Public = 0,
    C1Hive = 1,
    C2Branch = 2,
    C3Private = 3,
}

/// Integrity, low to high trust.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Integ {
    T0Untrusted = 0,
    T1Observed = 1,
    T2Verified = 2,
    T3Core = 3,
}

impl Conf {
    pub const ALL: [Conf; 4] = [Conf::C0Public, Conf::C1Hive, Conf::C2Branch, Conf::C3Private];

    pub fn name(self) -> &'static str {
        ["C0_PUBLIC", "C1_HIVE", "C2_BRANCH", "C3_PRIVATE"][self as usize]
    }

    pub fn rank(self) -> u8 {
        self as u8
    }

    pub fn from_rank(r: u8) -> Option<Conf> {
        Conf::ALL.get(r as usize).copied()
    }

    /// The spec's full name, or its two-character head ("C2"). Nothing else is a label.
    pub fn parse(s: &str) -> Option<Conf> {
        Conf::ALL.iter().copied().find(|c| s == c.name() || s == &c.name()[..2])
    }

    /// A DATUM's label: unreadable is `C3_PRIVATE`.
    pub fn of_datum(s: &str) -> Conf {
        Conf::parse(s).unwrap_or(Conf::C3Private)
    }

    /// A READER's level: unreadable is `C0_PUBLIC`.
    pub fn of_reader(s: &str) -> Conf {
        Conf::parse(s).unwrap_or(Conf::C0Public)
    }

    /// join_c: the higher restriction.
    pub fn join(self, other: Conf) -> Conf {
        self.max(other)
    }

    /// meet_c: the lower restriction.
    pub fn meet(self, other: Conf) -> Conf {
        self.min(other)
    }
}

impl Integ {
    pub const ALL: [Integ; 4] = [Integ::T0Untrusted, Integ::T1Observed, Integ::T2Verified, Integ::T3Core];

    pub fn name(self) -> &'static str {
        ["T0_UNTRUSTED", "T1_OBSERVED", "T2_VERIFIED", "T3_CORE"][self as usize]
    }

    pub fn rank(self) -> u8 {
        self as u8
    }

    pub fn parse(s: &str) -> Option<Integ> {
        Integ::ALL.iter().copied().find(|t| s == t.name() || s == &t.name()[..2])
    }

    /// A DATUM's label: unreadable is `T0_UNTRUSTED`.
    pub fn of_datum(s: &str) -> Integ {
        Integ::parse(s).unwrap_or(Integ::T0Untrusted)
    }

    /// join_i: the lower trust.
    pub fn join(self, other: Integ) -> Integ {
        self.min(other)
    }

    /// meet_i: the higher trust.
    pub fn meet(self, other: Integ) -> Integ {
        self.max(other)
    }
}

/// "All transferable objects MUST carry both labels."
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Labels {
    pub c: Conf,
    pub t: Integ,
}

impl Labels {
    pub const fn new(c: Conf, t: Integ) -> Labels {
        Labels { c, t }
    }

    /// What a datum with no readable label is: the most restricted, the least trusted.
    pub const CLOSED: Labels = Labels { c: Conf::C3Private, t: Integ::T0Untrusted };

    /// "Merged outputs MUST use join results": the highest restriction and the lowest trust of the two.
    pub fn join(self, other: Labels) -> Labels {
        Labels { c: self.c.join(other.c), t: self.t.join(other.t) }
    }

    pub fn meet(self, other: Labels) -> Labels {
        Labels { c: self.c.meet(other.c), t: self.t.meet(other.t) }
    }
}

/// "Observation delta labels derive from all upstream inputs (join closure)": the label of anything made from `inputs`.
/// Made from nothing that carries a label, it is [`Labels::CLOSED`].
pub fn derive(inputs: &[Labels]) -> Labels {
    let mut it = inputs.iter().copied();
    match it.next() {
        None => Labels::CLOSED,
        Some(first) => it.fold(first, Labels::join),
    }
}

/// The actor classes of gis-v1's ceiling ("Confidentiality clearance is additionally bounded by actor class, independent of seat
/// trust tier").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Actor {
    /// "a human identity attested by an enrolled Antimirror device credential ... never an agent key operating on a human's behalf"
    VerifiedHuman,
    /// "Agent and claw seats cap at `C2_BRANCH`. No seat assignment, lease, or delegation may raise" it.
    Agent,
    /// "Declared (unattested) human members cap at `C1_HIVE`."
    DeclaredHuman,
    /// "Unknown actors cap at `C0_PUBLIC`."
    Unknown,
}

impl Actor {
    pub fn ceiling(self) -> Conf {
        match self {
            Actor::VerifiedHuman => Conf::C3Private,
            Actor::Agent => Conf::C2Branch,
            Actor::DeclaredHuman => Conf::C1Hive,
            Actor::Unknown => Conf::C0Public,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Actor::VerifiedHuman => "verified_human",
            Actor::Agent => "agent",
            Actor::DeclaredHuman => "declared_human",
            Actor::Unknown => "unknown",
        }
    }

    /// Anything that is not one of the three named classes is `Unknown`.
    pub fn parse(s: &str) -> Actor {
        match s {
            "verified_human" => Actor::VerifiedHuman,
            "agent" | "claw" => Actor::Agent,
            "declared_human" => Actor::DeclaredHuman,
            _ => Actor::Unknown,
        }
    }

    /// What this actor may read at most, given the clearance a seat or a grant names: the lower of the two. "a `T3_CORE` agent
    /// seat still reads at most `C2_BRANCH`."
    pub fn clearance(self, granted: Conf) -> Conf {
        granted.meet(self.ceiling())
    }
}

// ---- KNOWLEDGE CONTAGION IS COMPARTMENTS (Nov 20 2026) -------------------------------------------------------------------------
//
//
// A level says how far down a datum may go; a compartment says whose it is. A label is a level pair and a set of compartments (a key's,
// a seat's, a team's, a branch's). What is made from two branches is in both: the join is the union. A sink holds compartments, and a
// datum crosses whole only when its level is within the sink's clearance AND every compartment it is in is one the sink holds.

use std::collections::BTreeSet;

/// A set of compartment names, kept sorted: the same set is the same text on every writer.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Compartments(BTreeSet<String>);

impl Compartments {
    /// In no compartment.
    pub const fn new() -> Compartments {
        Compartments(BTreeSet::new())
    }

    pub fn of<I, S>(names: I) -> Compartments
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Compartments(names.into_iter().map(Into::into).collect())
    }

    pub fn insert(&mut self, name: impl Into<String>) {
        self.0.insert(name.into());
    }

    pub fn contains(&self, name: &str) -> bool {
        self.0.contains(name)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// The names, sorted.
    pub fn names(&self) -> Vec<&str> {
        self.0.iter().map(String::as_str).collect()
    }

    /// What is made from both is in both: the union.
    pub fn join(&self, other: &Compartments) -> Compartments {
        Compartments(self.0.union(&other.0).cloned().collect())
    }

    /// The intersection.
    pub fn meet(&self, other: &Compartments) -> Compartments {
        Compartments(self.0.intersection(&other.0).cloned().collect())
    }

    /// The names of `self` that `other` does not hold.
    pub fn minus(&self, other: &Compartments) -> Compartments {
        Compartments(self.0.difference(&other.0).cloned().collect())
    }

    pub fn is_subset(&self, other: &Compartments) -> bool {
        self.0.is_subset(&other.0)
    }
}

/// What a sink holds: every compartment (the verified human at `C3_PRIVATE` alone), or the named ones.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Holds {
    All,
    Named(Compartments),
}

impl Holds {
    /// Holds no compartment.
    pub const fn none() -> Holds {
        Holds::Named(Compartments::new())
    }

    /// What a sink of this actor class at this clearance holds, at most: `All` stands only for a verified human whose clearance is
    /// `C3_PRIVATE`; for anyone else it holds nothing (fails closed, as a reader that cannot be read is C0). Like
    /// [`Actor::clearance`], no grant raises an actor past its class.
    pub fn bounded(&self, actor: Actor, clearance: Conf) -> Holds {
        match self {
            Holds::All if actor == Actor::VerifiedHuman && clearance == Conf::C3Private => Holds::All,
            Holds::All => Holds::none(),
            named => named.clone(),
        }
    }

    pub fn holds(&self, name: &str) -> bool {
        match self {
            Holds::All => true,
            Holds::Named(c) => c.contains(name),
        }
    }

    /// The compartments of `c` this sink does not hold.
    pub fn lacking(&self, c: &Compartments) -> Compartments {
        match self {
            Holds::All => Compartments::new(),
            Holds::Named(held) => c.minus(held),
        }
    }
}

/// A label and the compartments its datum is in.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Marked {
    pub labels: Labels,
    pub compartments: Compartments,
}

impl Marked {
    pub fn new(labels: Labels, compartments: Compartments) -> Marked {
        Marked { labels, compartments }
    }

    /// The levels joined as [`Labels::join`], the compartments united.
    pub fn join(&self, other: &Marked) -> Marked {
        Marked { labels: self.labels.join(other.labels), compartments: self.compartments.join(&other.compartments) }
    }
}

/// The marked label of anything made from `inputs`: the join of all, in every compartment any input was in. Made from nothing it is
/// [`Labels::CLOSED`] in no compartment.
pub fn derive_marked(inputs: &[Marked]) -> Marked {
    let mut it = inputs.iter();
    match it.next() {
        None => Marked::new(Labels::CLOSED, Compartments::new()),
        Some(first) => it.fold(first.clone(), |acc, m| acc.join(m)),
    }
}
