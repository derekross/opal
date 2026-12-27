//! The spam filter: who is in your network, which strangers look like spam,
//! and the lookups both need. The rules, limits and the nspam model are
//! Nevermore's (`nm-trust`); this keeps what they need in Opal's database,
//! since Opal stores no events.
//!
//! Nothing is deleted: a filtered notification is set aside with a reason.
//! Lookups use their own connections, so what they fetch can't crowd out
//! (or be taken for) notifications.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nm_trust::nspam::{Classifier, NoteInput};
use nm_trust::spam::{self, Duplicates};
use nm_trust::wot::{Hop, MAX_FOLLOWS_COUNTED, Score};
use nostr_sdk::prelude::*;
use opal_core::config::NotificationsConfig;
use serde::Serialize;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::engine::{CONNECT_WAIT, ask_until_eose, fetch_each, relay_limits};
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

// Relays and strangers decide how much they send, so everything kept from
// them has a bound of its own.

/// Events one relay may send for one request about [`AUTHORS_PER_REQ`]
/// people's lists or reports; past that it counts as not answering.
const MOST_LIST_EVENTS: usize = 1000;
/// The same for the notes of a [`SCORE_BATCH`].
const MOST_NOTE_EVENTS: usize = 2 * SCORE_BATCH * NOTES_SCORED;
/// Authors waiting to be scored, in each queue.
const SCORE_QUEUE: usize = 64;
/// How much of a note's text, and of its tags, is scored (bytes).
const NOTE_PART_MAX: usize = 32 * 1024;
/// The longest message a lookup takes from a relay. Relays rarely accept
/// events a quarter of this size.
const MESSAGE_MAX: u32 = 2 * 1024 * 1024;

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

    /// Someone you follow or marked "Not spam": never filtered, whatever the
    /// settings are.
    pub fn is_trusted(&self, author: &Key, s: &FilterSettings) -> bool {
        s.safelist.contains(author)
            || (self.graph.known && matches!(self.graph.score(author).hop, Hop::Me | Hop::Follow))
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

    /// There was no room to look them up after all.
    pub fn not_looked_up(&mut self, author: &Key) {
        self.pending.remove(author);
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

struct ScoreJob {
    author: PublicKey,
    /// The note that raised the question, in case relays have no others.
    note: Option<(NoteKey, NoteInput)>,
}

/// Sorts an author's notes by age.
type NoteKey = (Timestamp, EventId);

/// What the model needs of a note, cut to [`NOTE_PART_MAX`].
fn note_input(e: &Event) -> (NoteKey, NoteInput) {
    let mut end = e.content.len().min(NOTE_PART_MAX);
    while !e.content.is_char_boundary(end) {
        end -= 1;
    }
    let mut room = NOTE_PART_MAX;
    let tags = e.tags.iter().map(|t| t.as_slice()).take_while(|t| {
        // The strings themselves take memory too, even empty ones.
        let size: usize = t.iter().map(|s| s.len() + size_of::<String>()).sum();
        let fits = size <= room;
        room = room.saturating_sub(size);
        fits
    });
    let note = NoteInput {
        content: e.content[..end].to_string(),
        tags: tags.map(<[String]>::to_vec).collect(),
        created_at: e.created_at.as_secs() as i64,
    };
    ((e.created_at, e.id), note)
}

/// Each author's latest [`NOTES_SCORED`] notes.
struct Notes(HashMap<PublicKey, BTreeMap<NoteKey, NoteInput>>);

impl Notes {
    fn add(&mut self, author: &PublicKey, (key, note): (NoteKey, NoteInput)) {
        if let Some(notes) = self.0.get_mut(author) {
            notes.insert(key, note);
            if notes.len() > NOTES_SCORED {
                notes.pop_first();
            }
        }
    }

    /// Take a relay's word for nothing: only notes by the authors asked for,
    /// that would be among their latest, and that they signed.
    fn receive(&mut self, e: &Event) {
        let Some(notes) = self.0.get(&e.pubkey) else {
            return;
        };
        let key = (e.created_at, e.id);
        let old = notes.len() >= NOTES_SCORED && notes.keys().next().is_some_and(|k| key < *k);
        if !old
            && !notes.contains_key(&key)
            && matches!(e.kind, Kind::TextNote | Kind::Comment)
            && e.verify().is_ok()
        {
            self.add(&e.pubkey, note_input(e));
        }
    }
}

/// Lookups take no huge messages.
fn lookup_client() -> Client {
    let mut limits = relay_limits();
    limits.messages.max_size = Some(MESSAGE_MAX);
    Client::builder().relay_limits(limits).build()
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
    urgent: mpsc::Sender<ScoreJob>,
    /// Notifications already listed.
    backlog: mpsc::Sender<ScoreJob>,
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
            let (tx, rx) = mpsc::channel(SCORE_QUEUE);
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

    /// Queue an author, ahead of the backlog when there's a note a popup may
    /// be waiting for. False if the queue is full: nothing was copied, and
    /// no score will come.
    pub fn score(&self, author: PublicKey, note: Option<&Event>) -> bool {
        let queue = if note.is_some() {
            &self.urgent
        } else {
            &self.backlog
        };
        let Ok(slot) = queue.try_reserve() else {
            return false;
        };
        slot.send(ScoreJob {
            author,
            note: note.map(note_input),
        });
        true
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
    let client = lookup_client();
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
        let mut lists = Lists::of(chunk);
        let mut base = Filter::new().authors(lists.asked.iter().copied());
        if let Some(at) = since {
            base = base.since(at);
        }
        for filter in [
            base.clone().kinds([Kind::ContactList, Kind::MuteList]),
            base.kind(Kind::Reporting).limit(500),
        ] {
            let done = ask_until_eose(
                client,
                relay,
                vec![filter],
                MOST_LIST_EVENTS,
                CONNECT_WAIT + LIST_TIMEOUT,
                |e| lists.receive(&e),
            );
            if !done.await {
                return false;
            }
        }
        lists.save(store, account);
    }
    true
}

/// What a relay sent about some people, reduced to keys as it arrives: at
/// most one contact list, one mute list and one set of reports each, of
/// [`MAX_FOLLOWS_COUNTED`] keys.
struct Lists {
    asked: HashSet<PublicKey>,
    /// Anything dated later is made up.
    latest: u64,
    newest: HashMap<(Key, u16), TrustList>,
    reports: HashMap<Key, (u64, HashSet<Key>)>,
}

impl Lists {
    fn of(authors: &[Key]) -> Self {
        Self {
            asked: authors
                .iter()
                .filter_map(|k| PublicKey::from_slice(k).ok())
                .collect(),
            latest: Timestamp::now().as_secs() + 600,
            newest: HashMap::new(),
            reports: HashMap::new(),
        }
    }

    /// Only what was asked for, dated plausibly, and checked: these come
    /// straight off the connection.
    fn receive(&mut self, e: &Event) {
        let at = e.created_at.as_secs();
        if !self.asked.contains(&e.pubkey) || at > self.latest {
            return;
        }
        let author = e.pubkey.to_bytes();
        let keys = e.tags.public_keys().map(|pk| pk.to_bytes());
        match e.kind {
            Kind::ContactList | Kind::MuteList => {
                let slot = (author, e.kind.as_u16());
                let newer = self.newest.get(&slot).is_none_or(|l| l.created_at < at);
                if newer && e.verify().is_ok() {
                    let list = TrustList {
                        author,
                        kind: slot.1,
                        created_at: at,
                        keys: keys.take(MAX_FOLLOWS_COUNTED).collect(),
                    };
                    self.newest.insert(slot, list);
                }
            }
            Kind::Reporting if e.verify().is_ok() => {
                let r = self.reports.entry(author).or_default();
                r.0 = r.0.max(at);
                let room = MAX_FOLLOWS_COUNTED.saturating_sub(r.1.len());
                r.1.extend(keys.take(room));
            }
            _ => {}
        }
    }

    fn save(self, store: &NotifyStore, account: &str) {
        let mut reports = self.reports;
        let mut lists: Vec<TrustList> = self.newest.into_values().collect();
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
}

/// Scores authors from their latest notes, a few at a time.
async fn scorer(
    relays: Vec<RelayUrl>,
    mut jobs: mpsc::Receiver<ScoreJob>,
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
            let c = lookup_client();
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
    let order: Vec<PublicKey> = batch.iter().map(|j| j.author).collect();
    let mut notes = Notes(order.iter().map(|a| (*a, BTreeMap::new())).collect());
    for j in batch {
        if let Some(n) = j.note {
            notes.add(&j.author, n);
        }
    }
    // One set for all relays: more of them doesn't mean more kept.
    let notes = Mutex::new(notes);
    let asks = relays.iter().map(|url| {
        let (filters, notes) = (filters.clone(), &notes);
        async move {
            // One that's down is left to reconnect by itself; the scores
            // that others can give don't wait for it.
            if matches!(client.relay(url).await, Ok(Some(r)) if r.status().is_connected()) {
                ask_until_eose(client, url, filters, MOST_NOTE_EVENTS, SCORE_FETCH, |e| {
                    if let Ok(mut n) = notes.lock() {
                        n.receive(&e);
                    }
                })
                .await;
            }
        }
    });
    futures::future::join_all(asks).await;
    let mut notes = notes.into_inner().unwrap_or_else(|e| e.into_inner());
    let at = Timestamp::now().as_secs();
    let inputs: Vec<(Key, Vec<NoteInput>)> = order
        .iter()
        .map(|a| {
            // Newest first.
            let latest = notes.0.remove(a).unwrap_or_default();
            (a.to_bytes(), latest.into_values().rev().collect())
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

    /// A relay that answers a REQ with `event` over and over, and no EOSE.
    async fn endless_relay(event: Event) -> RelayUrl {
        use futures::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let event: serde_json::Value = serde_json::from_str(&event.as_json()).unwrap();
                tokio::spawn(async move {
                    let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
                    while let Some(Ok(msg)) = ws.next().await {
                        let Message::Text(text) = msg else { continue };
                        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
                        if v[0] != "REQ" {
                            continue;
                        }
                        let answer = serde_json::json!(["EVENT", v[1], event]).to_string();
                        while ws.send(Message::text(answer.clone())).await.is_ok() {}
                    }
                });
            }
        });
        RelayUrl::parse(&url).unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_relay_that_never_stops_sending_is_cut_off() {
        let them = Keys::generate();
        let ev = list_event(&them, Kind::ContactList, &[Keys::generate().public_key()]);
        let url = endless_relay(ev).await;
        let mut kept = 0;
        let started = Instant::now();
        let done = ask_until_eose(
            &lookup_client(),
            &url,
            vec![Filter::new().author(them.public_key())],
            25,
            Duration::from_secs(60),
            |_| kept += 1,
        )
        .await;
        assert!(!done, "it never finished its answer");
        assert_eq!(kept, 25);
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "not the timeout"
        );
    }

    #[test]
    fn lists_keep_a_bounded_part_of_what_a_relay_sends() {
        let (them, other) = (Keys::generate(), Keys::generate());
        let key = them.public_key().to_bytes();
        let mut lists = Lists::of(&[key]);
        let many: Vec<PublicKey> = (0..MAX_FOLLOWS_COUNTED + 10)
            .map(|i| {
                let mut b = [0u8; 32];
                b[..8].copy_from_slice(&(i as u64).to_be_bytes());
                PublicKey::from_byte_array(b)
            })
            .collect();
        let at = |kind, secs: u64, who: &[PublicKey]| {
            EventBuilder::new(kind, "")
                .tags(who.iter().map(|p| Tag::public_key(*p)))
                .custom_created_at(Timestamp::from(secs))
                .finalize(&them)
                .unwrap()
        };
        lists.receive(&list_event(&other, Kind::ContactList, &many));
        assert!(lists.newest.is_empty(), "nobody asked for theirs");
        lists.receive(&at(Kind::ContactList, 2000, &many));
        lists.receive(&at(Kind::ContactList, 1000, &many[..1]));
        lists.receive(&at(Kind::Reporting, 1000, &many[..4000]));
        lists.receive(&at(Kind::Reporting, 1001, &many[4000..]));
        assert_eq!(lists.newest.len(), 1);
        let slot = (key, Kind::ContactList.as_u16());
        assert_eq!(lists.newest[&slot].keys.len(), MAX_FOLLOWS_COUNTED);
        assert_eq!(lists.reports[&key].1.len(), MAX_FOLLOWS_COUNTED);
        let mut forged = at(Kind::ContactList, 3000, &many[..1]);
        forged.content = "changed".into();
        lists.receive(&forged);
        assert_eq!(lists.newest[&slot].created_at, 2000);
    }

    #[test]
    fn notes_are_cut_and_only_the_latest_kept() {
        let them = Keys::generate();
        let pk = them.public_key();
        let mut notes = Notes(HashMap::from([(pk, BTreeMap::new())]));
        // Oldest last, so the later ones have to be turned away.
        for i in (0..NOTES_SCORED as u64 + 5).rev() {
            let ev = EventBuilder::new(Kind::TextNote, "é".repeat(NOTE_PART_MAX))
                .tags((0..2000).map(|i| Tag::hashtag(format!("tag{i}"))))
                .custom_created_at(Timestamp::from(1000 + i))
                .finalize(&them)
                .unwrap();
            notes.receive(&ev);
            notes.receive(&ev);
        }
        let kept = &notes.0[&pk];
        assert_eq!(kept.len(), NOTES_SCORED);
        assert_eq!(kept.keys().next().unwrap().0.as_secs(), 1005);
        for n in kept.values() {
            assert!(n.content.len() <= NOTE_PART_MAX && !n.tags.is_empty());
            let tags: usize = n.tags.iter().flatten().map(|s| s.len() + 24).sum();
            assert!(tags <= NOTE_PART_MAX);
        }
    }

    #[tokio::test]
    async fn a_full_queue_turns_jobs_away() {
        let me = Keys::generate();
        let (urgent, mut jobs) = mpsc::channel(SCORE_QUEUE);
        let (backlog, _waiting) = mpsc::channel(SCORE_QUEUE);
        let idle = || Task(tokio::spawn(async {}));
        let l = Lookups {
            me: me.public_key(),
            store: NotifyStore::new(opal_core::db::Db::open_in_memory().unwrap()).unwrap(),
            relays: vec![],
            found: mpsc::unbounded_channel().0,
            urgent,
            backlog,
            network: None,
            _scorers: [idle(), idle()],
        };
        let note = EventBuilder::new(Kind::TextNote, "hi")
            .finalize(&me)
            .unwrap();
        for _ in 0..SCORE_QUEUE {
            assert!(l.score(me.public_key(), Some(&note)));
        }
        assert!(!l.score(me.public_key(), Some(&note)));
        assert!(l.score(me.public_key(), None), "the backlog has its own");
        jobs.recv().await.unwrap();
        assert!(l.score(me.public_key(), Some(&note)), "there's room again");

        // Turned away isn't looked up: they may be asked about again.
        let k = me.public_key().to_bytes();
        let mut t = Trust::default();
        assert!(t.wants_score(&k, 100));
        t.not_looked_up(&k);
        assert!(!t.is_pending(&k) && t.wants_score(&k, 100));
    }
}
