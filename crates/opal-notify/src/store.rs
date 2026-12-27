//! Notification tables: the feed, read markers, the notes they refer to, a
//! small profile cache, and gift wraps waiting for an unlock.

use std::collections::HashSet;

use opal_core::Result;
use opal_core::accounts::Profile;
use opal_core::db::Db;
use opal_core::text::no_invisible;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use crate::classify::{NotifType, Notification};
use crate::trust::{Key, Scored};

const MIGRATIONS: &[&str] = &[
    r#"
    CREATE TABLE notifications (
        id          TEXT NOT NULL,
        account     TEXT NOT NULL,
        type        TEXT NOT NULL,
        kind        INTEGER NOT NULL,
        author      TEXT NOT NULL,
        created_at  INTEGER NOT NULL,
        detail      TEXT NOT NULL,
        ref_id      TEXT,
        sats        INTEGER,
        media       TEXT,
        relay       TEXT,
        received_at INTEGER NOT NULL,
        PRIMARY KEY (account, id)
    );
    CREATE INDEX notifications_feed ON notifications(account, created_at DESC);
    CREATE TABLE notify_state (
        account   TEXT PRIMARY KEY,
        last_read INTEGER NOT NULL DEFAULT 0,
        last_seen INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE ref_events (
        id      TEXT PRIMARY KEY,
        author  TEXT NOT NULL,
        kind    INTEGER NOT NULL,
        content TEXT NOT NULL
    );
    CREATE TABLE profile_cache (
        pubkey       TEXT PRIMARY KEY,
        name         TEXT,
        display_name TEXT,
        picture      TEXT,
        nip05        TEXT,
        fetched_at   INTEGER NOT NULL
    );
    CREATE TABLE pending_wraps (
        id          TEXT NOT NULL,
        account     TEXT NOT NULL,
        event_json  TEXT NOT NULL,
        received_at INTEGER NOT NULL,
        PRIMARY KEY (account, id)
    );
"#,
    // The spam filter. `signal` is what the event itself gave away when it
    // arrived; `filtered` is the verdict (a reason, `checking`, or NULL).
    // `trust_lists` holds your contact list and your follows' lists as
    // concatenated 32-byte keys.
    r#"
    ALTER TABLE notifications ADD COLUMN signal TEXT;
    ALTER TABLE notifications ADD COLUMN filtered TEXT;
    CREATE TABLE trust_lists (
        account    TEXT NOT NULL,
        author     BLOB NOT NULL,
        kind       INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        keys       BLOB NOT NULL,
        PRIMARY KEY (account, author, kind)
    );
    CREATE TABLE trust_state (
        account      TEXT PRIMARY KEY,
        refreshed_at INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE nspam_scores (
        author    BLOB PRIMARY KEY,
        score     REAL NOT NULL,
        notes     INTEGER NOT NULL,
        scored_at INTEGER NOT NULL
    );
"#,
    // Which limit a row counts toward: `kept` is 1 for what was listed when it
    // arrived, and stays 1 when a setting filters it later. How older rows
    // arrived isn't recorded; no more than 200 can have arrived filtered, so
    // any past that were filtered by a setting.
    r#"
    ALTER TABLE notifications ADD COLUMN kept INTEGER NOT NULL DEFAULT 1;
    UPDATE notifications SET kept = 0 WHERE filtered IS NOT NULL AND (
        SELECT COUNT(*) FROM notifications m
        WHERE m.account = notifications.account AND m.filtered IS NOT NULL
          AND m.created_at > notifications.created_at) < 200;
"#,
    // That was a guess, and a wrong one lets spam push out something that was
    // listed before a setting filtered it. 2 is "stored before this was
    // recorded": outside both limits, see `insert_judged`.
    "UPDATE notifications SET kept = 2;",
];

/// Keep this many notifications per account, whether or not a filter setting
/// hides some of them now: changing it back has to bring them back. What was
/// stored before arrival was recorded (`kept` = 2) goes once this many newer
/// ones have arrived unfiltered since; spam never pushes it out.
const KEEP: i64 = 500;
/// And this many that arrived filtered, counted apart so spam can't push out
/// the rest.
const KEEP_FILTERED: i64 = 200;
/// `filtered` while a stranger's score is being looked up: listed nowhere yet.
pub(crate) const CHECKING: &str = "checking";
/// Gift wraps waiting for an unlock: at most this many, this big.
const MAX_PENDING_WRAPS: i64 = 1000;
const MAX_WRAP_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct StoredNotification {
    #[serde(flatten)]
    pub n: Notification,
    pub unread: bool,
    pub author_name: Option<String>,
    pub author_picture: Option<String>,
    /// Text of the note this refers to (your note that was liked, …).
    pub context: Option<String>,
    pub ref_author: Option<String>,
    pub ref_kind: Option<u16>,
    /// Why the spam filter set it aside (see [`crate::trust::Reason`]).
    pub filtered: Option<String>,
}

/// A stored notification as the spam filter sees it.
pub(crate) struct Judgeable {
    pub id: String,
    pub ntype: NotifType,
    pub author: String,
    pub signal: Option<String>,
    pub filtered: Option<String>,
    /// Not one that arrived filtered.
    pub kept: bool,
}

/// A new verdict on a stored notification.
pub(crate) struct Verdict {
    pub id: String,
    pub filtered: Option<&'static str>,
    /// Count it with the ones that were never filtered from now on.
    pub keep: bool,
}

/// One author's contact list, mute list or reports.
pub(crate) struct TrustList {
    pub author: Key,
    pub kind: u16,
    pub created_at: u64,
    pub keys: Vec<Key>,
}

/// Which notifications a query is about.
#[derive(Clone, Copy)]
enum Which {
    Shown = 0,
    Filtered = 1,
    Any = 2,
}

fn blob_key(b: &[u8]) -> Option<Key> {
    b.try_into().ok()
}

#[derive(Clone)]
pub struct NotifyStore {
    db: Db,
}

impl NotifyStore {
    pub fn new(db: Db) -> Result<Self> {
        db.migrate("notify", MIGRATIONS)?;
        Ok(Self { db })
    }

    /// Returns `true` if it wasn't stored before.
    pub fn insert(&self, account: &str, n: &Notification, now: u64) -> Result<bool> {
        self.insert_judged(account, n, now, None, None)
    }

    /// [`Self::insert`] with what the spam filter made of it.
    pub(crate) fn insert_judged(
        &self,
        account: &str,
        n: &Notification,
        now: u64,
        signal: Option<&str>,
        filtered: Option<&str>,
    ) -> Result<bool> {
        let inserted = self.db.with(|c| {
            c.execute(
                "INSERT OR IGNORE INTO notifications
                   (id, account, type, kind, author, created_at, detail, ref_id, sats, media, relay, received_at, signal, filtered, kept)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?14 IS NULL)",
                params![
                    n.id,
                    account,
                    n.ntype.as_str(),
                    n.kind,
                    n.author,
                    n.created_at as i64,
                    n.detail,
                    n.ref_id,
                    n.sats.map(|s| s as i64),
                    n.media,
                    n.relay,
                    now as i64,
                    signal,
                    filtered
                ],
            )
        })? == 1;
        if inserted {
            self.db.with(|c| {
                c.execute(
                    "DELETE FROM notifications WHERE account = ?1 AND kept = 1 AND id NOT IN (
                       SELECT id FROM notifications WHERE account = ?1 AND kept = 1
                       ORDER BY created_at DESC LIMIT ?2)",
                    params![account, KEEP],
                )?;
                // Compares with nothing, so deletes nothing, until there are
                // that many.
                c.execute(
                    "DELETE FROM notifications WHERE account = ?1 AND kept = 2 AND created_at < (
                       SELECT created_at FROM notifications WHERE account = ?1 AND kept = 1
                       ORDER BY created_at DESC LIMIT 1 OFFSET ?2)",
                    params![account, KEEP - 1],
                )?;
                c.execute(
                    "DELETE FROM notifications WHERE account = ?1 AND kept = 0 AND filtered IS NOT ?3 AND id NOT IN (
                       SELECT id FROM notifications WHERE account = ?1 AND kept = 0 AND filtered IS NOT ?3
                       ORDER BY created_at DESC LIMIT ?2)",
                    params![account, KEEP_FILTERED, CHECKING],
                )
            })?;
        }
        Ok(inserted)
    }

    /// Newest first, without the ones the spam filter set aside.
    pub fn list(
        &self,
        account: &str,
        limit: u32,
        before: Option<u64>,
    ) -> Result<Vec<StoredNotification>> {
        let limit = if limit == 0 { 100 } else { limit.min(500) };
        self.query(account, limit, before, Which::Shown)
    }

    /// The ones the spam filter set aside, newest first.
    pub fn list_filtered(
        &self,
        account: &str,
        limit: u32,
        before: Option<u64>,
    ) -> Result<Vec<StoredNotification>> {
        let limit = if limit == 0 { 100 } else { limit.min(500) };
        self.query(account, limit, before, Which::Filtered)
    }

    fn query(
        &self,
        account: &str,
        limit: u32,
        before: Option<u64>,
        which: Which,
    ) -> Result<Vec<StoredNotification>> {
        let last_read = self.last_read(account)?;
        self.db.with(|c| {
            let mut stmt = c.prepare(
                "SELECT n.id, n.type, n.kind, n.author, n.created_at, n.detail, n.ref_id, n.sats,
                        n.media, n.relay, n.received_at,
                        COALESCE(p.display_name, p.name), p.picture,
                        r.content, r.author, r.kind, n.filtered
                 FROM notifications n
                 LEFT JOIN profile_cache p ON p.pubkey = n.author
                 LEFT JOIN ref_events r ON r.id = n.ref_id
                 WHERE n.account = ?1 AND (?2 IS NULL OR n.created_at < ?2)
                   AND CASE ?4 WHEN 0 THEN n.filtered IS NULL
                               WHEN 1 THEN n.filtered != ?5
                               ELSE 1 END
                 ORDER BY n.created_at DESC LIMIT ?3",
            )?;
            let args = params![
                account,
                before.map(|b| b as i64),
                limit,
                which as i64,
                CHECKING
            ];
            let rows = stmt.query_map(args, |r| {
                let ntype: String = r.get(1)?;
                let created_at = r.get::<_, i64>(4)? as u64;
                let received_at = r.get::<_, i64>(10)? as u64;
                let filtered: Option<String> = r.get(16)?;
                Ok(StoredNotification {
                    n: Notification {
                        id: r.get(0)?,
                        ntype: NotifType::parse(&ntype).unwrap_or(NotifType::Mention),
                        kind: r.get(2)?,
                        author: r.get(3)?,
                        created_at,
                        detail: no_invisible(&r.get::<_, String>(5)?),
                        ref_id: r.get(6)?,
                        sats: r.get::<_, Option<i64>>(7)?.map(|s| s as u64),
                        media: r.get(8)?,
                        relay: r.get(9)?,
                    },
                    // DMs use a randomized timestamp; unread goes by arrival.
                    unread: filtered.is_none()
                        && if ntype == "dm" {
                            received_at > last_read
                        } else {
                            created_at > last_read
                        },
                    filtered,
                    // A profile name and a note's text are someone else's
                    // bytes: the panel shows them as plain text, which stops
                    // markup but not a bidi override, so the invisible
                    // characters come out here rather than at every reader.
                    author_name: r.get::<_, Option<String>>(11)?.map(|s| no_invisible(&s)),
                    author_picture: r.get(12)?,
                    context: r.get::<_, Option<String>>(13)?.map(|s| no_invisible(&s)),
                    ref_author: r.get(14)?,
                    ref_kind: r.get(15)?,
                })
            })?;
            rows.collect()
        })
    }

    pub fn get(&self, account: &str, id: &str) -> Result<Option<StoredNotification>> {
        // Small table; reuse the list query's joins.
        Ok(self
            .query(account, u32::MAX, None, Which::Any)?
            .into_iter()
            .find(|n| n.n.id == id))
    }

    pub fn unread_count(&self, account: &str) -> Result<u64> {
        let last_read = self.last_read(account)? as i64;
        self.db.with(|c| {
            c.query_row(
                "SELECT COUNT(*) FROM notifications WHERE account = ?1 AND filtered IS NULL AND
                   ((type = 'dm' AND received_at > ?2) OR (type != 'dm' AND created_at > ?2))",
                params![account, last_read],
                |r| r.get::<_, i64>(0).map(|n| n as u64),
            )
        })
    }

    /// How many the spam filter has set aside.
    pub fn filtered_count(&self, account: &str) -> Result<u64> {
        self.db.with(|c| {
            c.query_row(
                "SELECT COUNT(*) FROM notifications WHERE account = ?1 AND filtered != ?2",
                params![account, CHECKING],
                |r| r.get::<_, i64>(0).map(|n| n as u64),
            )
        })
    }

    pub(crate) fn judgeable(&self, account: &str) -> Result<Vec<Judgeable>> {
        self.db.with(|c| {
            c.prepare(
                "SELECT id, type, author, signal, filtered, kept FROM notifications
                 WHERE account = ?1 ORDER BY created_at DESC",
            )?
            .query_map([account], |r| {
                Ok(Judgeable {
                    id: r.get(0)?,
                    ntype: NotifType::parse(&r.get::<_, String>(1)?).unwrap_or(NotifType::Mention),
                    author: r.get(2)?,
                    signal: r.get(3)?,
                    filtered: r.get(4)?,
                    kept: r.get(5)?,
                })
            })?
            .collect()
        })
    }

    /// Save new verdicts. One that was still being checked and is now shown
    /// counts as having arrived unfiltered.
    pub(crate) fn set_filtered(&self, account: &str, verdicts: &[Verdict]) -> Result<()> {
        self.db.with(|c| {
            let tx = c.unchecked_transaction()?;
            for v in verdicts {
                tx.execute(
                    "UPDATE notifications SET filtered = ?3,
                       kept = CASE WHEN kept = 0 AND (?4 OR (filtered IS ?5 AND ?3 IS NULL))
                              THEN 1 ELSE kept END
                     WHERE account = ?1 AND id = ?2",
                    params![account, v.id, v.filtered, v.keep, CHECKING],
                )?;
            }
            tx.commit()
        })
    }

    /// Mark every reply and mention of this author; true if any wasn't yet.
    pub(crate) fn set_signal(&self, account: &str, author: &str, signal: &str) -> Result<bool> {
        self.db.with(|c| {
            c.execute(
                "UPDATE notifications SET signal = ?3 WHERE account = ?1 AND author = ?2
                   AND type IN ('reply', 'mention') AND signal IS NOT ?3",
                params![account, author, signal],
            )
            .map(|n| n > 0)
        })
    }

    /// Save lists, each replacing an older one by the same author.
    pub(crate) fn put_trust_lists(&self, account: &str, lists: &[TrustList]) -> Result<()> {
        self.db.with(|c| {
            let tx = c.unchecked_transaction()?;
            for l in lists {
                tx.execute(
                    "INSERT INTO trust_lists (account, author, kind, created_at, keys)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(account, author, kind) DO UPDATE
                       SET created_at = excluded.created_at, keys = excluded.keys
                       WHERE excluded.created_at >= created_at",
                    params![
                        account,
                        &l.author[..],
                        l.kind,
                        l.created_at as i64,
                        l.keys.as_flattened()
                    ],
                )?;
            }
            tx.commit()
        })
    }

    /// Hand each saved list of this kind to `f`, one at a time: together
    /// they are tens of megabytes.
    pub(crate) fn each_trust_list(
        &self,
        account: &str,
        kind: u16,
        mut f: impl FnMut(Key, u64, &[Key]),
    ) -> Result<()> {
        self.db.with(|c| {
            let mut stmt = c.prepare(
                "SELECT author, created_at, keys FROM trust_lists WHERE account = ?1 AND kind = ?2",
            )?;
            let mut rows = stmt.query(params![account, kind])?;
            while let Some(r) = rows.next()? {
                let Some(author) = blob_key(r.get_ref(0)?.as_blob()?) else {
                    continue;
                };
                let at = r.get::<_, i64>(1)? as u64;
                f(author, at, r.get_ref(2)?.as_blob()?.as_chunks::<32>().0);
            }
            Ok(())
        })
    }

    /// Whose contact lists are saved.
    pub(crate) fn trust_authors(&self, account: &str, kind: u16) -> Result<HashSet<Key>> {
        self.db.with(|c| {
            c.prepare("SELECT author FROM trust_lists WHERE account = ?1 AND kind = ?2")?
                .query_map(params![account, kind], |r| r.get::<_, Vec<u8>>(0))?
                .filter_map(|a| a.map(|a| blob_key(&a)).transpose())
                .collect()
        })
    }

    /// Forget the lists of people you no longer follow.
    pub(crate) fn drop_trust_lists(&self, account: &str, authors: &[Key]) -> Result<()> {
        self.db.with(|c| {
            let tx = c.unchecked_transaction()?;
            for a in authors {
                tx.execute(
                    "DELETE FROM trust_lists WHERE account = ?1 AND author = ?2",
                    params![account, &a[..]],
                )?;
            }
            tx.commit()
        })
    }

    /// When your network was last read in full; `None` if you're new here,
    /// `Some(0)` if only your own follow list is known.
    pub(crate) fn trust_refreshed(&self, account: &str) -> Result<Option<u64>> {
        self.db.with(|c| {
            c.query_row(
                "SELECT refreshed_at FROM trust_state WHERE account = ?1",
                [account],
                |r| r.get::<_, i64>(0).map(|n| n as u64),
            )
            .optional()
        })
    }

    pub(crate) fn set_trust_refreshed(&self, account: &str, at: u64) -> Result<()> {
        self.db.with(|c| {
            c.execute(
                "INSERT INTO trust_state (account, refreshed_at) VALUES (?1, ?2)
                 ON CONFLICT(account) DO UPDATE
                   SET refreshed_at = MAX(refreshed_at, excluded.refreshed_at)",
                params![account, at as i64],
            )
            .map(|_| ())
        })
    }

    pub(crate) fn put_score(&self, author: &Key, s: &Scored) -> Result<()> {
        self.db.with(|c| {
            c.execute(
                "INSERT OR REPLACE INTO nspam_scores (author, score, notes, scored_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![&author[..], s.score, s.notes as i64, s.at as i64],
            )
            .map(|_| ())
        })
    }

    /// Every score newer than `since`; older ones are deleted.
    pub(crate) fn scores(&self, since: u64) -> Result<Vec<(Key, Scored)>> {
        self.db.with(|c| {
            c.execute(
                "DELETE FROM nspam_scores WHERE scored_at < ?1",
                [since as i64],
            )?;
            c.prepare("SELECT author, score, notes, scored_at FROM nspam_scores")?
                .query_map([], |r| {
                    Ok((
                        blob_key(&r.get::<_, Vec<u8>>(0)?).unwrap_or_default(),
                        Scored {
                            score: r.get(1)?,
                            notes: r.get::<_, i64>(2)? as usize,
                            at: r.get::<_, i64>(3)? as u64,
                        },
                    ))
                })?
                .collect()
        })
    }

    pub fn last_read(&self, account: &str) -> Result<u64> {
        self.state(account).map(|s| s.0)
    }

    pub fn last_seen(&self, account: &str) -> Result<u64> {
        self.state(account).map(|s| s.1)
    }

    fn state(&self, account: &str) -> Result<(u64, u64)> {
        self.db.with(|c| {
            c.query_row(
                "SELECT last_read, last_seen FROM notify_state WHERE account = ?1",
                [account],
                |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)),
            )
            .optional()
            .map(|o| o.unwrap_or((0, 0)))
        })
    }

    pub fn mark_read(&self, account: &str, at: u64) -> Result<()> {
        self.db.with(|c| {
            c.execute(
                "INSERT INTO notify_state (account, last_read) VALUES (?1, ?2)
                 ON CONFLICT(account) DO UPDATE SET last_read = MAX(last_read, excluded.last_read)",
                params![account, at as i64],
            )
            .map(|_| ())
        })
    }

    pub fn set_last_seen(&self, account: &str, at: u64) -> Result<()> {
        self.db.with(|c| {
            c.execute(
                "INSERT INTO notify_state (account, last_seen) VALUES (?1, ?2)
                 ON CONFLICT(account) DO UPDATE SET last_seen = MAX(last_seen, excluded.last_seen)",
                params![account, at as i64],
            )
            .map(|_| ())
        })
    }

    pub fn clear(&self, account: &str) -> Result<()> {
        self.db.with(|c| {
            c.execute("DELETE FROM notifications WHERE account = ?1", [account])
                .map(|_| ())
        })
    }

    /// Remove notifications from authors that are now muted.
    pub fn remove_authors(&self, account: &str, authors: &[String]) -> Result<usize> {
        let mut removed = 0;
        for a in authors {
            removed += self.db.with(|c| {
                c.execute(
                    "DELETE FROM notifications WHERE account = ?1 AND author = ?2",
                    params![account, a],
                )
            })?;
        }
        Ok(removed)
    }

    pub fn put_ref_event(&self, id: &str, author: &str, kind: u16, content: &str) -> Result<()> {
        let content: String = content.chars().take(500).collect();
        self.db.with(|c| {
            c.execute(
                "INSERT OR REPLACE INTO ref_events (id, author, kind, content) VALUES (?1, ?2, ?3, ?4)",
                params![id, author, kind, content],
            )
            .map(|_| ())
        })
    }

    pub fn has_ref_event(&self, id: &str) -> Result<bool> {
        self.db.with(|c| {
            c.query_row("SELECT 1 FROM ref_events WHERE id = ?1", [id], |_| Ok(()))
                .optional()
                .map(|o| o.is_some())
        })
    }

    pub fn put_profile(&self, pubkey: &str, p: &Profile, at: u64) -> Result<()> {
        self.db.with(|c| {
            c.execute(
                "INSERT OR REPLACE INTO profile_cache (pubkey, name, display_name, picture, nip05, fetched_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![pubkey, p.name, p.display_name, p.picture, p.nip05, at as i64],
            )
            .map(|_| ())
        })
    }

    pub fn profile(&self, pubkey: &str) -> Result<Option<(Profile, u64)>> {
        self.db.with(|c| {
            c.query_row(
                "SELECT name, display_name, picture, nip05, fetched_at FROM profile_cache WHERE pubkey = ?1",
                [pubkey],
                |r| {
                    Ok((
                        Profile {
                            name: r.get(0)?,
                            display_name: r.get(1)?,
                            picture: r.get(2)?,
                            nip05: r.get(3)?,
                            about: None,
                        },
                        r.get::<_, i64>(4)? as u64,
                    ))
                },
            )
            .optional()
        })
    }

    /// Keep a gift wrap for when the key is available. Anyone can send
    /// these, so size and count are capped (oldest dropped).
    pub fn add_pending_wrap(&self, account: &str, id: &str, json: &str, now: u64) -> Result<()> {
        if json.len() > MAX_WRAP_BYTES {
            return Ok(());
        }
        self.db.with(|c| {
            c.execute(
                "INSERT OR IGNORE INTO pending_wraps (id, account, event_json, received_at) VALUES (?1, ?2, ?3, ?4)",
                params![id, account, json, now as i64],
            )?;
            c.execute(
                "DELETE FROM pending_wraps WHERE account = ?1 AND id NOT IN (
                   SELECT id FROM pending_wraps WHERE account = ?1
                   ORDER BY received_at DESC LIMIT ?2)",
                params![account, MAX_PENDING_WRAPS],
            )
            .map(|_| ())
        })
    }

    /// Drop cached profiles and referenced notes no notification needs.
    pub fn prune_orphans(&self, me: &str) -> Result<()> {
        self.db.with(|c| {
            c.execute(
                "DELETE FROM ref_events WHERE id NOT IN (SELECT ref_id FROM notifications WHERE ref_id IS NOT NULL)",
                [],
            )?;
            c.execute(
                "DELETE FROM profile_cache WHERE pubkey != ?1 AND pubkey NOT IN (SELECT author FROM notifications)",
                [me],
            )
            .map(|_| ())
        })
    }

    /// Take (and delete) the gift wraps that arrived while locked.
    pub fn take_pending_wraps(&self, account: &str) -> Result<Vec<(String, u64)>> {
        self.db.with(|c| {
            let rows: Vec<(String, u64)> = {
                let mut stmt = c.prepare(
                    "SELECT event_json, received_at FROM pending_wraps WHERE account = ?1 ORDER BY received_at",
                )?;
                stmt.query_map([account], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))?
                    .collect::<rusqlite::Result<_>>()?
            };
            c.execute("DELETE FROM pending_wraps WHERE account = ?1", [account])?;
            Ok(rows)
        })
    }

    /// Record when a DM arrived (unread for DMs goes by arrival time).
    pub fn set_received_at(&self, account: &str, id: &str, at: u64) -> Result<()> {
        self.db.with(|c| {
            c.execute(
                "UPDATE notifications SET received_at = ?3 WHERE account = ?1 AND id = ?2",
                params![account, id, at as i64],
            )
            .map(|_| ())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(id: &str, t: NotifType, created: u64) -> Notification {
        Notification {
            id: id.into(),
            ntype: t,
            kind: 1,
            author: "a".repeat(64),
            created_at: created,
            detail: "hi".into(),
            ref_id: Some("r".repeat(64)),
            sats: None,
            media: None,
            relay: None,
        }
    }

    #[test]
    fn feed_unread_and_context() {
        let s = NotifyStore::new(Db::open_in_memory().unwrap()).unwrap();
        assert!(s.insert("me", &n("1", NotifType::Reply, 100), 100).unwrap());
        assert!(
            !s.insert("me", &n("1", NotifType::Reply, 100), 100).unwrap(),
            "dedupe"
        );
        s.insert("me", &n("2", NotifType::Reaction, 200), 200)
            .unwrap();
        s.insert("other", &n("3", NotifType::Reply, 300), 300)
            .unwrap();
        assert_eq!(s.unread_count("me").unwrap(), 2);

        s.put_ref_event(&"r".repeat(64), &"b".repeat(64), 1, "my original note")
            .unwrap();
        s.put_profile(
            &"a".repeat(64),
            &Profile {
                name: Some("alice".into()),
                ..Default::default()
            },
            1,
        )
        .unwrap();
        let list = s.list("me", 10, None).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].n.id, "2", "newest first");
        assert_eq!(list[0].context.as_deref(), Some("my original note"));
        assert_eq!(list[0].author_name.as_deref(), Some("alice"));

        s.mark_read("me", 150).unwrap();
        assert_eq!(s.unread_count("me").unwrap(), 1);
        s.mark_read("me", 50).unwrap();
        assert_eq!(
            s.unread_count("me").unwrap(),
            1,
            "read marker never goes back"
        );
        assert_eq!(s.list("me", 10, Some(200)).unwrap().len(), 1, "paging");
    }

    fn verdict(id: String, filtered: Option<&'static str>) -> Verdict {
        Verdict {
            id,
            filtered,
            keep: false,
        }
    }

    #[test]
    fn a_setting_changed_and_changed_back_loses_nothing() {
        let s = NotifyStore::new(Db::open_in_memory().unwrap()).unwrap();
        let all: Vec<String> = (0..450).map(|i| format!("old{i}")).collect();
        for (i, id) in all.iter().enumerate() {
            s.insert("me", &n(id, NotifType::Reply, i as u64), 1)
                .unwrap();
        }
        let set = |to| {
            let v: Vec<_> = all.iter().map(|id| verdict(id.clone(), to)).collect();
            s.set_filtered("me", &v).unwrap();
        };
        set(Some("network"));
        // More spam than its own limit, and something ordinary.
        for i in 0..300 {
            let spam = n(&format!("spam{i}"), NotifType::Reply, 1000 + i);
            s.insert_judged("me", &spam, 1, None, Some("spam")).unwrap();
        }
        s.insert("me", &n("new", NotifType::Reply, 2000), 1)
            .unwrap();
        assert_eq!(s.filtered_count("me").unwrap(), 450 + 200);

        set(None);
        s.insert("me", &n("newer", NotifType::Reply, 2001), 1)
            .unwrap();
        assert_eq!(s.list("me", 500, None).unwrap().len(), 452);
        assert_eq!(s.filtered_count("me").unwrap(), 200);
    }

    #[test]
    fn both_limits_hold_whatever_the_verdicts() {
        let s = NotifyStore::new(Db::open_in_memory().unwrap()).unwrap();
        for i in 0..600 {
            s.insert("me", &n(&format!("a{i}"), NotifType::Reply, i), 1)
                .unwrap();
            let spam = n(&format!("s{i}"), NotifType::Reply, i);
            s.insert_judged("me", &spam, 1, None, Some("spam")).unwrap();
        }
        let flipped: Vec<_> = s
            .judgeable("me")
            .unwrap()
            .into_iter()
            .map(|r| verdict(r.id, r.filtered.is_none().then_some("network")))
            .collect();
        assert_eq!(flipped.len(), 700);
        s.set_filtered("me", &flipped).unwrap();
        s.insert("me", &n("last", NotifType::Reply, 9999), 1)
            .unwrap();
        assert_eq!(s.judgeable("me").unwrap().len(), 700);
    }

    #[test]
    fn a_checked_or_trusted_notification_counts_as_kept() {
        let s = NotifyStore::new(Db::open_in_memory().unwrap()).unwrap();
        for id in ["shown", "spam"] {
            let c = n(id, NotifType::Reply, 1);
            s.insert_judged("me", &c, 1, None, Some(CHECKING)).unwrap();
        }
        let kept = |id: &str| {
            let rows = s.judgeable("me").unwrap();
            rows.iter().find(|r| r.id == id).unwrap().kept
        };
        assert!(!kept("shown"));
        s.set_filtered(
            "me",
            &[
                verdict("shown".into(), None),
                verdict("spam".into(), Some("spam")),
            ],
        )
        .unwrap();
        assert!(kept("shown"));
        // Shown only because a setting changed: still counted as spam.
        s.set_filtered("me", &[verdict("spam".into(), None)])
            .unwrap();
        assert!(!kept("spam"));
        s.set_filtered(
            "me",
            &[Verdict {
                keep: true,
                ..verdict("spam".into(), None)
            }],
        )
        .unwrap();
        assert!(kept("spam"));
    }

    /// A store upgraded from schema `version`, holding 500 notifications
    /// (`a0`..) of which a setting has filtered the newest 150, and 50 that
    /// arrived as spam (`s0`..).
    fn upgraded_from(version: usize) -> NotifyStore {
        let db = Db::open_in_memory().unwrap();
        db.migrate("notify", &MIGRATIONS[..2]).unwrap();
        db.with(|c| {
            let rows = (0..500)
                .map(|i| (format!("a{i}"), i, (i >= 350).then_some("network")))
                .chain((0..50).map(|i| (format!("s{i}"), i, Some("spam"))));
            for (id, at, filtered) in rows {
                c.execute(
                    "INSERT INTO notifications
                       (id, account, type, kind, author, created_at, detail, received_at, filtered)
                     VALUES (?1, 'me', 'reply', 1, 'x', ?2, '', 1, ?3)",
                    params![id, at, filtered],
                )?;
            }
            Ok(())
        })
        .unwrap();
        db.migrate("notify", &MIGRATIONS[..version]).unwrap();
        NotifyStore::new(db).unwrap()
    }

    #[test]
    fn upgrading_loses_nothing_to_later_spam() {
        // 2 is up to v0.3.17, 3 is v0.3.18.
        for version in [2, 3] {
            let s = upgraded_from(version);
            for i in 0..600 {
                let spam = n(&format!("new{i}"), NotifType::Reply, 1000 + i);
                s.insert_judged("me", &spam, 1, None, Some("spam")).unwrap();
            }
            // The setting is changed back.
            let back: Vec<_> = (350..500).map(|i| verdict(format!("a{i}"), None)).collect();
            s.set_filtered("me", &back).unwrap();
            s.insert("me", &n("after", NotifType::Reply, 5000), 1)
                .unwrap();
            assert_eq!(s.list("me", 500, None).unwrap().len(), 500);
            let rows = s.judgeable("me").unwrap();
            let shown = |r: &&Judgeable| r.id.starts_with('a') && r.filtered.is_none();
            assert_eq!(rows.iter().filter(shown).count(), 501, "from {version}");
            assert_eq!(rows.len(), 501 + 50 + 200);
        }
    }

    #[test]
    fn what_was_there_before_the_upgrade_ages_out() {
        let s = upgraded_from(3);
        let old = |s: &NotifyStore| {
            let rows = s.judgeable("me").unwrap();
            rows.iter().filter(|r| !r.id.starts_with("new")).count()
        };
        for i in 0..499 {
            s.insert("me", &n(&format!("new{i}"), NotifType::Reply, 1000 + i), 1)
                .unwrap();
        }
        assert_eq!(old(&s), 550);
        s.insert("me", &n("new499", NotifType::Reply, 2000), 1)
            .unwrap();
        assert_eq!(old(&s), 0);
        assert_eq!(s.judgeable("me").unwrap().len(), 500);
    }

    #[test]
    fn dms_are_unread_by_arrival() {
        let s = NotifyStore::new(Db::open_in_memory().unwrap()).unwrap();
        // Gift wrap timestamps are randomized into the past.
        s.insert("me", &n("dm", NotifType::Dm, 10), 500).unwrap();
        s.mark_read("me", 400).unwrap();
        assert_eq!(s.unread_count("me").unwrap(), 1);
    }

    #[test]
    fn list_takes_the_invisible_characters_out() {
        let s = NotifyStore::new(Db::open_in_memory().unwrap()).unwrap();
        // The reply text, the name shown for it, and the text of the note the
        // row is about are all someone else's bytes on their way to the panel.
        let mut reply = n("2", NotifType::Reply, 200);
        reply.detail = "hi\u{202E}there".into();
        s.insert("me", &reply, 200).unwrap();
        s.put_ref_event(
            &"r".repeat(64),
            &"b".repeat(64),
            1,
            "my\u{2066}\u{200B} note",
        )
        .unwrap();
        s.put_profile(
            &"a".repeat(64),
            &Profile {
                display_name: Some("ali\u{200F}ce\u{00AD}".into()),
                ..Default::default()
            },
            1,
        )
        .unwrap();
        let list = s.list("me", 10, None).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].n.detail, "hithere");
        assert_eq!(list[0].author_name.as_deref(), Some("alice"));
        assert_eq!(list[0].context.as_deref(), Some("my note"));
    }

    #[test]
    fn pending_wraps_are_taken_once() {
        let s = NotifyStore::new(Db::open_in_memory().unwrap()).unwrap();
        s.add_pending_wrap("me", "w1", "{}", 1).unwrap();
        s.add_pending_wrap("me", "w1", "{}", 1).unwrap();
        assert_eq!(s.take_pending_wraps("me").unwrap().len(), 1);
        assert!(s.take_pending_wraps("me").unwrap().is_empty());
    }
}
