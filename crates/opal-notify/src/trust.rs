//! The spam filter: who is in your network, which strangers look like spam,
//! and the lookups both need. The rules, limits and the nspam model are
//! Nevermore's (`nm-trust`); this keeps what they need in Opal's database,
//! since Opal stores no events.
//!
//! Nothing is deleted: a filtered notification is set aside with a reason.
//! Lookups use their own connections, so what they fetch can't crowd out
//! (or be taken for) notifications.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use nm_trust::nspam::{Classifier, NoteInput};
use nm_trust::spam::{self, Duplicates};
use nm_trust::wot::{Hop, MAX_FOLLOWS_COUNTED, Score};
use nostr_sdk::prelude::*;
use opal_core::config::NotificationsConfig;
use serde::Serialize;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::engine::{CONNECT_WAIT, ask_until_eose, client_builder, fetch_each};
use crate::store::{NotifyStore, TrustList};

/// A public key's bytes.
pub(crate) type Key = [u8; 32];

/// The rank "only from my network" asks of people you don't follow.
const NETWORK_RANK: u8 = 5;
/// Read your whole network again this often.
const NETWORK_EVERY_SECS: u64 = 12 * 3600;
/// Authors per request: relays refuse long filters, and the answers (whole
/// contact lists) are held in memory together.
const AUTHORS_PER_REQ: usize = 50;
const LIST_TIMEOUT: Duration = Duration::from_secs(20);
/// Scores settle at this many notes; below it an author is scored again.
const SETTLED_NOTES: usize = 5;
const NOTES_SCORED: usize = 10;
const RESCORE_COOLDOWN: Duration = Duration::from_secs(600);
/// Even a settled score is looked at again after this long.
const SCORE_FRESH_SECS: u64 = 7 * 86_400;
const SCORE_KEEP_SECS: u64 = 30 * 86_400;
/// Together well under the time a popup is held for a score.
const SCORE_CONNECT: Duration = Duration::from_secs(2);
const SCORE_FETCH: Duration = Duration::from_secs(4);
/// Authors looked up in one go.
const SCORE_BATCH: usize = 10;

/// The filter's settings, as the running engine takes them.
#[derive(Debug, Clone, PartialEq)]
pub struct FilterSettings {
    pub enabled: bool,
    pub network_only: bool,
    threshold: f32,
    safelist: HashSet<Key>,
}

impl From<&NotificationsConfig> for FilterSettings {
    fn from(c: &NotificationsConfig) -> Self {
        // A config edited by hand can hold anything; 0 would filter everyone.
        let threshold = if (0.5..=1.0).contains(&c.nspam_threshold) {
            c.nspam_threshold as f32
        } else {
            nm_trust::nspam::SPAM_THRESHOLD
        };
        Self {
            enabled: c.spam_filter,
            network_only: c.network_only,
            threshold,
            safelist: c
                .safelist
                .iter()
                .filter_map(|p| PublicKey::parse(p).ok())
                .map(|pk| pk.to_bytes())
                .collect(),
        }
    }
}

/// Why a notification was set aside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Muted or reported by several people you follow.
    Flagged,
    /// Posting the same text again and again.
    Flooding,
    Hashtags,
    /// nspam scored their recent notes as spam.
    Spam,
    /// "Only from my network" is on and they aren't in it.
    Network,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Flagged => "flagged",
            Self::Flooding => "flooding",
            Self::Hashtags => "hashtags",
            Self::Spam => "spam",
            Self::Network => "network",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Judged {
    Show,
    Filter(Reason),
    /// Nothing against them yet, but nspam hasn't seen them.
    Unscored,
}

/// An author's nspam score and how many notes it was based on.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Scored {
    pub score: f32,
    pub notes: usize,
    pub at: u64,
}

/// What the panel shows about the filter.
#[derive(Debug, Clone, Default, Serialize)]
pub struct FilterStatus {
    pub enabled: bool,
    pub follows: usize,
    /// People your follows follow, that you don't.
    pub network: usize,
    /// Your network has been read, so "only from my network" applies.
    pub network_ready: bool,
}

/// Your follows and theirs, from the saved lists. Scores match
/// `nm_trust::wot::Graph`, which can only be built from whole events.
#[derive(Default)]
pub(crate) struct Graph {
    me: Key,
    follows: HashSet<Key>,
    followed_by: HashMap<Key, u32>,
    flagged_by: HashMap<Key, u32>,
    /// Your own follow list was looked up. Until then nobody is a stranger.
    known: bool,
    network_ready: bool,
}

impl Graph {
    /// Count one of your follows' contact lists.
    fn add_follows(&mut self, author: &Key, keys: &[Key]) {
        if self.follows.contains(author) {
            for k in keys.iter().collect::<HashSet<_>>() {
                *self.followed_by.entry(*k).or_default() += 1;
            }
        }
    }

    /// Count a follow's mutes or reports. `seen`: a mute and a report by the
    /// same person count once.
    fn add_flags(&mut self, author: &Key, keys: &[Key], seen: &mut HashSet<(Key, Key)>) {
        if self.follows.contains(author) {
            for k in keys {
                if seen.insert((*author, *k)) {
                    *self.flagged_by.entry(*k).or_default() += 1;
                }
            }
        }
    }

    pub fn load(store: &NotifyStore, me: &PublicKey) -> Self {
        let account = me.to_hex();
        let refreshed = store.trust_refreshed(&account).unwrap_or(None);
        let mut g = Self {
            me: me.to_bytes(),
            follows: own_follows(store, me),
            known: refreshed.is_some(),
            ..Default::default()
        };
        g.network_ready = !g.follows.is_empty() && refreshed.is_some_and(|at| at > 0);
        let contacts = Kind::ContactList.as_u16();
        let _ = store.each_trust_list(&account, contacts, |a, _, keys| g.add_follows(&a, keys));
        let mut seen = HashSet::new();
        for kind in [Kind::MuteList, Kind::Reporting] {
            let _ = store.each_trust_list(&account, kind.as_u16(), |a, _, keys| {
                g.add_flags(&a, keys, &mut seen);
            });
        }
        g
    }

    fn score(&self, k: &Key) -> Score {
        let flagged_by = self.flagged_by.get(k).copied().unwrap_or(0);
        let followed_by = self.followed_by.get(k).copied().unwrap_or(0);
        let (hop, rank) = if *k == self.me {
            (Hop::Me, 100)
        } else if self.follows.contains(k) {
            (Hop::Follow, 100)
        } else if followed_by == 0 {
            (Hop::Unknown, 0)
        } else {
            let base = 100.0 * (1.0 - (-(followed_by as f64) / 4.0).exp());
            let rank = (base - 15.0 * flagged_by as f64).clamp(0.0, 99.0);
            (Hop::FollowOfFollow, rank.round() as u8)
        };
        Score {
            hop,
            rank,
            followed_by,
            flagged_by,
        }
    }
}

/// The people on your saved contact list.
fn own_follows(store: &NotifyStore, me: &PublicKey) -> HashSet<Key> {
    let mut mine = HashSet::new();
    let me_key = me.to_bytes();
    let _ = store.each_trust_list(&me.to_hex(), Kind::ContactList.as_u16(), |a, _, keys| {
        if a == me_key {
            mine = keys.iter().copied().collect();
        }
    });
    mine
}

/// Reading a network takes a lot of memory for a moment, which the C
/// allocator would otherwise keep for as long as opald runs.
fn give_back_memory() {
    #[cfg(target_env = "gnu")]
    // SAFETY: malloc_trim may be called at any time, from any thread.
    unsafe {
        libc::malloc_trim(0);
    }
}

/// Everything the engine knows when it judges a notification.
#[derive(Default)]
pub(crate) struct Trust {
    pub graph: Graph,
    duplicates: Duplicates,
    scores: HashMap<Key, Scored>,
    /// Being looked up now, and when each was last looked up.
    pending: HashSet<Key>,
    checked: HashMap<Key, Instant>,
}

impl Trust {
    pub fn load(store: &NotifyStore, me: &PublicKey, now: u64) -> Self {
        Self {
            graph: Graph::load(store, me),
            scores: store
                .scores(now.saturating_sub(SCORE_KEEP_SECS))
                .unwrap_or_default()
                .into_iter()
                .collect(),
            ..Default::default()
        }
    }

    /// What a reply or mention gives away by itself.
    pub fn signal(&mut self, ev: &Event) -> Option<Reason> {
        self.duplicates.observe(ev);
        if self.duplicates.is_flooding(&ev.pubkey) {
            Some(Reason::Flooding)
        } else if spam::too_many_hashtags(ev) {
            Some(Reason::Hashtags)
        } else {
            None
        }
    }

    /// `text`: a reply or mention. What someone wrote says nothing about
    /// their reactions, zaps and messages, so those only get the rules about
    /// who they are.
    pub fn judge(
        &self,
        author: &Key,
        text: bool,
        signal: Option<&str>,
        s: &FilterSettings,
    ) -> Judged {
        if !s.enabled || !self.graph.known || s.safelist.contains(author) {
            return Judged::Show;
        }
        let score = self.graph.score(author);
        if matches!(score.hop, Hop::Me | Hop::Follow) {
            return Judged::Show;
        }
        if score.flagged_by >= spam::REPORT_LIMIT {
            return Judged::Filter(Reason::Flagged);
        }
        let mut unscored = false;
        if text {
            for r in [Reason::Flooding, Reason::Hashtags] {
                if signal == Some(r.as_str()) {
                    return Judged::Filter(r);
                }
            }
            match self.scores.get(author) {
                Some(n) if n.score >= s.threshold => return Judged::Filter(Reason::Spam),
                Some(_) => {}
                None => unscored = true,
            }
        }
        if s.network_only && self.graph.network_ready && score.rank < NETWORK_RANK {
            return Judged::Filter(Reason::Network);
        }
        if unscored {
            Judged::Unscored
        } else {
            Judged::Show
        }
    }

    /// Whether to look this author up now; true marks them as being looked up.
    pub fn wants_score(&mut self, author: &Key, now: u64) -> bool {
        let settled = self.scores.get(author).is_some_and(|s| {
            s.notes >= SETTLED_NOTES && now.saturating_sub(s.at) < SCORE_FRESH_SECS
        });
        let recent = self
            .checked
            .get(author)
            .is_some_and(|t| t.elapsed() < RESCORE_COOLDOWN);
        !settled && !recent && self.pending.insert(*author)
    }

    /// A stranger who was scored before.
    pub fn is_scored_stranger(&self, author: &Key, s: &FilterSettings) -> bool {
        s.enabled
            && self.graph.known
            && !s.safelist.contains(author)
            && !matches!(self.graph.score(author).hop, Hop::Me | Hop::Follow)
            && self.scores.contains_key(author)
    }

    pub fn is_pending(&self, author: &Key) -> bool {
        self.pending.contains(author)
    }

    pub fn scored(&mut self, author: Key, score: Option<Scored>) {
        self.pending.remove(&author);
        if self.checked.len() > 20_000 {
            self.checked.clear();
        }
        self.checked.insert(author, Instant::now());
        if let Some(s) = score {
            self.scores.insert(author, s);
        }
    }

    pub fn status(&self, enabled: bool) -> FilterStatus {
        let g = &self.graph;
        FilterStatus {
            enabled,
            follows: g.follows.len(),
            network: g
                .followed_by
                .keys()
                .filter(|k| **k != g.me && !g.follows.contains(*k))
                .count(),
            network_ready: g.network_ready,
        }
    }
}

/// What the lookups report back to the engine.
pub(crate) enum Found {
    Graph(Graph),
    Scores(Vec<(Key, Option<Scored>)>),
}

pub(crate) struct ScoreJob {
    pub author: PublicKey,
    /// The note that raised the question, in case relays have no others.
    pub note: Option<Event>,
}

/// A task that ends with its owner, and its connections with it.
struct Task(JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The filter's background lookups; dropping it stops them.
pub(crate) struct Lookups {
    me: PublicKey,
    store: NotifyStore,
    relays: Vec<RelayUrl>,
    found: mpsc::UnboundedSender<Found>,
    /// A popup may be waiting for these.
    urgent: mpsc::UnboundedSender<ScoreJob>,
    /// Notifications already listed.
    backlog: mpsc::UnboundedSender<ScoreJob>,
    network: Option<Task>,
    _scorers: [Task; 2],
}

impl Lookups {
    pub fn start(
        me: PublicKey,
        store: NotifyStore,
        relays: Vec<RelayUrl>,
        found: mpsc::UnboundedSender<Found>,
    ) -> Self {
        let scorer = || {
            let (tx, rx) = mpsc::unbounded_channel();
            let task = tokio::spawn(scorer(relays.clone(), rx, found.clone()));
            (tx, Task(task))
        };
        let (urgent, a) = scorer();
        let (backlog, b) = scorer();
        let mut l = Self {
            me,
            store,
            relays,
            found,
            urgent,
            backlog,
            network: None,
            _scorers: [a, b],
        };
        l.refresh_network();
        l
    }

    /// Look for a newer follow list, and at your network when it's due.
    pub fn refresh_network(&mut self) {
        if self.network.as_ref().is_some_and(|t| !t.0.is_finished()) {
            return;
        }
        self.network = Some(Task(tokio::spawn(refresh_network(
            self.me,
            self.store.clone(),
            self.relays.clone(),
            self.found.clone(),
        ))));
    }

    pub fn score(&self, job: ScoreJob, urgent: bool) {
        let _ = if urgent { &self.urgent } else { &self.backlog }.send(job);
    }
}

fn to_list(ev: &Event) -> TrustList {
    TrustList {
        author: ev.pubkey.to_bytes(),
        kind: ev.kind.as_u16(),
        created_at: ev.created_at.as_secs(),
        keys: ev.tags.public_keys().map(|pk| pk.to_bytes()).collect(),
    }
}

async fn refresh_network(
    me: PublicKey,
    store: NotifyStore,
    relays: Vec<RelayUrl>,
    found: mpsc::UnboundedSender<Found>,
) {
    let account = me.to_hex();
    let client = client_builder().build();
    let mine = Filter::new().author(me).kind(Kind::ContactList).limit(1);
    // Offline (at login, say): keep trying, there's nothing to go by yet.
    let answers = loop {
        let answers = fetch_each(&client, me, &relays, &mine).await;
        if !answers.is_empty() {
            break answers;
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    };
    let known = matches!(store.trust_refreshed(&account), Ok(Some(_)));
    let before = own_follows(&store, &me);
    if let Some(ev) = answers
        .iter()
        .flat_map(|(_, evs)| evs)
        .filter(|e| e.kind == Kind::ContactList)
        .max_by_key(|e| e.created_at)
    {
        let _ = store.put_trust_lists(&account, &[to_list(ev)]);
    }
    let _ = store.set_trust_refreshed(&account, 0);
    let follows = own_follows(&store, &me);
    let changed = follows != before;
    if changed || !known {
        let graph = Graph::load(&store, &me);
        if found.send(Found::Graph(graph)).is_err() {
            return;
        }
    }
    let last = store.trust_refreshed(&account).ok().flatten().unwrap_or(0);
    let now = Timestamp::now().as_secs();
    if follows.is_empty() || (!changed && now.saturating_sub(last) < NETWORK_EVERY_SECS) {
        return;
    }

    let gone: Vec<Key> = before.difference(&follows).copied().collect();
    let _ = store.drop_trust_lists(&account, &gone);
    if read_network(&client, &store, &account, &relays, &follows, last).await {
        let _ = store.set_trust_refreshed(&account, now);
    }
    drop(client);
    let _ = found.send(Found::Graph(Graph::load(&store, &me)));
    give_back_memory();
}

/// Your follows' contact lists, public mutes and reports. People already
/// saved are only asked about for what's newer; the rest are asked for from
/// one relay after another until found, so the same large lists don't come
/// from every relay. True if it got through to enough of them to go by.
async fn read_network(
    client: &Client,
    store: &NotifyStore,
    account: &str,
    relays: &[RelayUrl],
    follows: &HashSet<Key>,
    last: u64,
) -> bool {
    let contacts = Kind::ContactList.as_u16();
    let saved = || store.trust_authors(account, contacts).unwrap_or_default();
    // In a fixed order, so a very long follow list is cut the same way.
    let mut wanted: Vec<Key> = follows.iter().copied().collect();
    wanted.sort_unstable();
    wanted.truncate(MAX_FOLLOWS_COUNTED);

    let have = saved();
    let (known, mut missing): (Vec<Key>, Vec<Key>) =
        wanted.iter().partition(|k| have.contains(*k) && last > 0);
    // Overlap a day: events reach relays late.
    let since = Timestamp::from(last.saturating_sub(86_400));
    let updates = relays
        .iter()
        .map(|r| read_lists(client, store, account, r, &known, Some(since)));
    let updated = futures::future::join_all(updates).await;
    let mut finished = 0;
    for (relay, updated) in relays.iter().zip(updated) {
        // A relay that just stopped answering isn't asked for more.
        let ok = updated && read_lists(client, store, account, relay, &missing, None).await;
        finished += usize::from(ok);
        let have = saved();
        missing.retain(|k| !have.contains(k));
    }
    let have = saved();
    let found = wanted.iter().filter(|k| have.contains(*k)).count();
    found > 0 && finished > 0 && (finished == relays.len() || found * 2 >= wanted.len())
}

/// One relay's lists for these authors. False if it stopped answering.
async fn read_lists(
    client: &Client,
    store: &NotifyStore,
    account: &str,
    relay: &RelayUrl,
    authors: &[Key],
    since: Option<Timestamp>,
) -> bool {
    for chunk in authors.chunks(AUTHORS_PER_REQ) {
        let asked: HashSet<PublicKey> = chunk
            .iter()
            .filter_map(|k| PublicKey::from_slice(k).ok())
            .collect();
        let mut base = Filter::new().authors(asked.iter().copied());
        if let Some(at) = since {
            base = base.since(at);
        }
        let mut events = Vec::new();
        for filter in [
            base.clone().kinds([Kind::ContactList, Kind::MuteList]),
            base.kind(Kind::Reporting).limit(500),
        ] {
            let asked = ask_until_eose(client, relay, filter);
            match tokio::time::timeout(CONNECT_WAIT + LIST_TIMEOUT, asked).await {
                Ok(Some(evs)) => events.extend(evs),
                _ => return false,
            }
        }
        save_lists(store, account, &asked, &events);
    }
    true
}

fn save_lists(store: &NotifyStore, account: &str, asked: &HashSet<PublicKey>, events: &[Event]) {
    // Only what was asked for, dated plausibly, and checked: these come
    // straight off the connection.
    let latest = Timestamp::now().as_secs() + 600;
    let valid = events.iter().filter(|e| {
        asked.contains(&e.pubkey) && e.created_at.as_secs() <= latest && e.verify().is_ok()
    });
    let mut newest: HashMap<(Key, u16), TrustList> = HashMap::new();
    let mut reports: HashMap<Key, (u64, HashSet<Key>)> = HashMap::new();
    for e in valid {
        match e.kind {
            Kind::ContactList | Kind::MuteList => {
                let mut l = to_list(e);
                l.keys.truncate(MAX_FOLLOWS_COUNTED);
                let slot = newest.entry((l.author, l.kind));
                match slot {
                    std::collections::hash_map::Entry::Occupied(mut o) => {
                        if o.get().created_at < l.created_at {
                            o.insert(l);
                        }
                    }
                    std::collections::hash_map::Entry::Vacant(v) => {
                        v.insert(l);
                    }
                }
            }
            Kind::Reporting => {
                let r = reports.entry(e.pubkey.to_bytes()).or_default();
                r.0 = r.0.max(e.created_at.as_secs());
                r.1.extend(e.tags.public_keys().map(|pk| pk.to_bytes()));
            }
            _ => {}
        }
    }
    let mut lists: Vec<TrustList> = newest.into_values().collect();
    if !reports.is_empty() {
        // Reports are separate events: add to the ones saved.
        let kind = Kind::Reporting.as_u16();
        let _ = store.each_trust_list(account, kind, |author, at, keys| {
            if let Some(r) = reports.get_mut(&author) {
                r.0 = r.0.max(at);
                r.1.extend(keys);
            }
        });
        lists.extend(
            reports
                .into_iter()
                .map(|(author, (created_at, keys))| TrustList {
                    author,
                    kind,
                    created_at,
                    keys: keys.into_iter().take(MAX_FOLLOWS_COUNTED).collect(),
                }),
        );
    }
    let _ = store.put_trust_lists(account, &lists);
}

/// Scores authors from their latest notes, a few at a time.
async fn scorer(
    relays: Vec<RelayUrl>,
    mut jobs: mpsc::UnboundedReceiver<ScoreJob>,
    found: mpsc::UnboundedSender<Found>,
) {
    // Connected only while there's work.
    let mut client: Option<Client> = None;
    loop {
        let first = if client.is_some() {
            match tokio::time::timeout(Duration::from_secs(60), jobs.recv()).await {
                Ok(j) => j,
                Err(_) => {
                    client = None;
                    continue;
                }
            }
        } else {
            jobs.recv().await
        };
        let Some(first) = first else { return };
        let mut batch = vec![first];
        while batch.len() < SCORE_BATCH
            && let Ok(j) = jobs.try_recv()
        {
            batch.push(j);
        }
        if client.is_none() {
            let c = client_builder().build();
            for r in &relays {
                let _ = c.add_relay(r).await;
            }
            c.connect().and_wait(SCORE_CONNECT).await;
            client = Some(c);
        }
        let Some(c) = &client else { continue };
        let scores = score_batch(c, &relays, batch).await;
        if found.send(Found::Scores(scores)).is_err() {
            return;
        }
    }
}

async fn score_batch(
    client: &Client,
    relays: &[RelayUrl],
    batch: Vec<ScoreJob>,
) -> Vec<(Key, Option<Scored>)> {
    let filters: Vec<Filter> = batch
        .iter()
        .map(|j| {
            Filter::new()
                .author(j.author)
                .kinds([Kind::TextNote, Kind::Comment])
                .limit(NOTES_SCORED)
        })
        .collect();
    let targets: Vec<(RelayUrl, Vec<Filter>)> = relays
        .iter()
        .map(|r| (r.clone(), filters.clone()))
        .collect();
    // The SDK checks signatures and drops repeats.
    let fetched: Vec<Event> = match client.fetch_events(targets).timeout(SCORE_FETCH).await {
        Ok(evs) => evs.into_iter().collect(),
        Err(_) => vec![],
    };
    let at = Timestamp::now().as_secs();
    let inputs: Vec<(Key, Vec<NoteInput>)> = batch
        .into_iter()
        .map(|j| {
            let mut notes: HashMap<EventId, &Event> = fetched
                .iter()
                .filter(|e| {
                    e.pubkey == j.author && matches!(e.kind, Kind::TextNote | Kind::Comment)
                })
                .map(|e| (e.id, e))
                .collect();
            if let Some(n) = &j.note {
                notes.insert(n.id, n);
            }
            let mut notes: Vec<&Event> = notes.into_values().collect();
            notes.sort_by_key(|e| std::cmp::Reverse((e.created_at, e.id)));
            let notes = notes.into_iter().take(NOTES_SCORED).map(|e| NoteInput {
                content: e.content.clone(),
                tags: e.tags.iter().map(|t| t.as_slice().to_vec()).collect(),
                created_at: e.created_at.as_secs() as i64,
            });
            (j.author.to_bytes(), notes.collect())
        })
        .collect();
    let authors: Vec<Key> = inputs.iter().map(|(k, _)| *k).collect();
    tokio::task::spawn_blocking(move || {
        let model = Classifier::bundled();
        inputs
            .into_iter()
            .map(|(k, notes)| {
                let score = model.and_then(|m| m.raw_score(&notes));
                let scored = score.map(|score| Scored {
                    score,
                    notes: notes.len(),
                    at,
                });
                (k, scored)
            })
            .collect()
    })
    .await
    .unwrap_or_else(|_| authors.into_iter().map(|k| (k, None)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nm_trust::verdict::{Facts, Policy, Verdict, judge};

    fn settings(network_only: bool) -> FilterSettings {
        FilterSettings::from(&NotificationsConfig {
            network_only,
            ..Default::default()
        })
    }

    fn list_event(owner: &Keys, kind: Kind, who: &[PublicKey]) -> Event {
        EventBuilder::new(kind, "")
            .tags(who.iter().map(|p| Tag::public_key(*p)))
            .finalize(owner)
            .unwrap()
    }

    fn trust(graph: Graph) -> Trust {
        Trust {
            graph,
            ..Default::default()
        }
    }

    /// Opal's graph is built from saved keys instead of events: it has to
    /// score people exactly as Nevermore's does.
    #[test]
    fn scores_match_nevermore() {
        let me = Keys::generate();
        let follows: Vec<Keys> = (0..8).map(|_| Keys::generate()).collect();
        let others: Vec<PublicKey> = (0..8).map(|_| Keys::generate().public_key()).collect();
        let mine = list_event(
            &me,
            Kind::ContactList,
            &follows.iter().map(|k| k.public_key()).collect::<Vec<_>>(),
        );
        let mut theirs = vec![];
        let mut flags = vec![];
        for (i, f) in follows.iter().enumerate() {
            // others[n] is followed by n of them and flagged by a few.
            theirs.push(list_event(f, Kind::ContactList, &others[i + 1..]));
            flags.push(list_event(f, Kind::MuteList, &others[..i / 2]));
            flags.push(list_event(f, Kind::Reporting, &others[..i / 3]));
        }
        let mut want = nm_trust::wot::Graph::build(me.public_key(), Some(&mine), &theirs);
        want.add_flags(&flags);
        let lists: Vec<TrustList> = std::iter::once(&mine)
            .chain(&theirs)
            .chain(&flags)
            .map(to_list)
            .collect();
        let store = NotifyStore::new(opal_core::db::Db::open_in_memory().unwrap()).unwrap();
        let account = me.public_key().to_hex();
        store.put_trust_lists(&account, &lists).unwrap();
        let got = Graph::load(&store, &me.public_key());
        let stranger = Keys::generate().public_key();
        for pk in others
            .iter()
            .chain([&me.public_key(), &follows[0].public_key(), &stranger])
        {
            let (g, w) = (got.score(&pk.to_bytes()), want.score(pk));
            assert_eq!((g.hop, g.rank, g.flagged_by), (w.hop, w.rank, w.flagged_by));
        }
    }

    /// Same verdicts, in the same order of precedence, as Nevermore's.
    #[test]
    fn verdicts_match_nevermore() {
        let them = Keys::generate();
        let k = them.public_key().to_bytes();
        let plain = EventBuilder::new(Kind::TextNote, "hi")
            .finalize(&them)
            .unwrap();
        let tagged = EventBuilder::new(Kind::TextNote, "hi")
            .tags((0..9).map(|i| Tag::hashtag(format!("t{i}"))))
            .finalize(&them)
            .unwrap();
        for bits in 0..64u32 {
            let on = |b: u32| bits & (1 << b) != 0;
            let mut g = Graph {
                known: true,
                network_ready: true,
                ..Default::default()
            };
            if on(0) {
                g.follows.insert(k);
            }
            if on(1) {
                g.flagged_by.insert(k, 5);
            }
            if on(2) {
                g.followed_by.insert(k, 40);
            }
            let mut t = trust(g);
            let (flooding, hashtags, spammy) = (on(3), on(4), on(5));
            let score = if spammy { 0.95 } else { 0.2 };
            t.scores.insert(
                k,
                Scored {
                    score,
                    notes: 10,
                    at: 0,
                },
            );
            let signal = if flooding {
                Some("flooding")
            } else {
                hashtags.then_some("hashtags")
            };
            let got = t.judge(&k, true, signal, &settings(true));
            let want = judge(
                &Facts {
                    event: if hashtags { &tagged } else { &plain },
                    score: t.graph.score(&k),
                    safelisted: false,
                    muted: false,
                    flooding,
                    parent_created_at: None,
                    nspam_flag: spammy,
                    pow_pass: false,
                },
                Policy {
                    min_rank: NETWORK_RANK,
                    network_rule: true,
                },
            );
            use nm_trust::verdict::Reason as R;
            let want = match want {
                Verdict::Show => Judged::Show,
                Verdict::Collapse(R::Flagged(_)) => Judged::Filter(Reason::Flagged),
                Verdict::Collapse(R::Flooding) => Judged::Filter(Reason::Flooding),
                Verdict::Collapse(R::TooManyHashtags) => Judged::Filter(Reason::Hashtags),
                Verdict::Collapse(R::LikelySpam) => Judged::Filter(Reason::Spam),
                Verdict::Collapse(R::LowTrust) => Judged::Filter(Reason::Network),
                v => panic!("unexpected {v:?}"),
            };
            assert_eq!(got, want, "case {bits:06b}");
        }
    }

    #[test]
    fn off_unknown_and_safelisted_are_shown() {
        let k = [7u8; 32];
        let mut t = trust(Graph {
            known: true,
            network_ready: true,
            ..Default::default()
        });
        let s = settings(true);
        assert_eq!(
            t.judge(&k, false, None, &s),
            Judged::Filter(Reason::Network)
        );
        assert_eq!(t.judge(&k, true, None, &settings(false)), Judged::Unscored);
        assert_eq!(
            t.judge(&k, false, Some("flooding"), &settings(false)),
            Judged::Show,
            "text rules don't apply to reactions, zaps and DMs"
        );
        let mut off = s.clone();
        off.enabled = false;
        assert_eq!(t.judge(&k, true, Some("flooding"), &off), Judged::Show);
        let mut safe = s.clone();
        safe.safelist.insert(k);
        assert_eq!(t.judge(&k, true, Some("flooding"), &safe), Judged::Show);
        // Your network isn't read yet: nobody is outside it.
        t.graph.network_ready = false;
        assert_eq!(t.judge(&k, false, None, &s), Judged::Show);
        // Not even your own follows are known.
        t.graph.known = false;
        assert_eq!(t.judge(&k, true, Some("flooding"), &s), Judged::Show);
    }

    #[test]
    fn a_bad_threshold_falls_back() {
        for bad in [0.0, -1.0, 2.0, f64::NAN] {
            let c = NotificationsConfig {
                nspam_threshold: bad,
                ..Default::default()
            };
            assert_eq!(FilterSettings::from(&c).threshold, 0.9);
        }
    }

    #[test]
    fn scores_are_looked_up_again_until_settled() {
        let k = [1u8; 32];
        let mut t = Trust::default();
        assert!(t.wants_score(&k, 100));
        assert!(!t.wants_score(&k, 100), "already being looked up");
        t.scored(
            k,
            Some(Scored {
                score: 0.1,
                notes: 1,
                at: 100,
            }),
        );
        assert!(!t.wants_score(&k, 100), "just looked up");
        t.checked.clear();
        assert!(t.wants_score(&k, 100), "one note isn't enough");
        t.scored(
            k,
            Some(Scored {
                score: 0.1,
                notes: 5,
                at: 100,
            }),
        );
        t.checked.clear();
        assert!(!t.wants_score(&k, 100));
        assert!(t.wants_score(&k, 100 + SCORE_FRESH_SECS));
    }
}
