//! The engine against a local relay.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::broadcast;

use nostr_sdk::prelude::*;
use opal_core::config::NotificationsConfig;
use opal_core::db::Db;
use opal_core::keystore::SecretStore;
use opal_core::vault::Vault;
use opal_notify::{NotifType, NotifyEngine, NotifyEvent, NotifyParams, NotifyStore};

async fn publish(client: &Client, ev: Event) {
    client.send_event(&ev).await.unwrap();
}

fn tagged(keys: &Keys, kind: Kind, content: &str, me: &PublicKey, extra: Vec<Tag>) -> Event {
    EventBuilder::new(kind, content)
        .tag(Tag::public_key(*me))
        .tags(extra)
        .finalize(keys)
        .unwrap()
}

async fn wait_for(store: &NotifyStore, me: &str, n: usize) -> Vec<opal_notify::StoredNotification> {
    for _ in 0..50 {
        let list = store.list(me, 100, None).unwrap();
        if list.len() >= n {
            return list;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    store.list(me, 100, None).unwrap()
}

#[tokio::test]
async fn notifications_end_to_end() {
    let relay = MockRelay::run().await.unwrap();
    let url = relay.url().await;
    let publisher = Client::default();
    publisher.add_relay(&url).await.unwrap();
    publisher.connect().and_wait(Duration::from_secs(3)).await;

    let me_keys = Keys::generate();
    let me = me_keys.public_key();
    let alice = Keys::generate();
    let muted_public = Keys::generate();
    let muted_private = Keys::generate();

    // Relay list (read) and a mute list with one public and one private entry.
    publish(
        &publisher,
        EventBuilder::new(Kind::RelayList, "")
            .tag(Tag::parse(["r", url.as_str()]).unwrap())
            .finalize(&me_keys)
            .unwrap(),
    )
    .await;
    let private = serde_json::to_string(&vec![vec![
        "p".to_string(),
        muted_private.public_key().to_hex(),
    ]])
    .unwrap();
    let private = nip44::encrypt(me_keys.secret_key(), &me, private, nip44::Version::V2).unwrap();
    publish(
        &publisher,
        EventBuilder::new(Kind::MuteList, private)
            .tag(Tag::public_key(muted_public.public_key()))
            .finalize(&me_keys)
            .unwrap(),
    )
    .await;

    // The key is local and unlocked, so private mutes and DMs work.
    let vault = Arc::new(Vault::with_log_n(SecretStore::memory(), 4));
    vault.add_account(me_keys.clone(), "pw").await.unwrap();
    vault.unlock("pw").await.unwrap();

    let store = NotifyStore::new(Db::open_in_memory().unwrap()).unwrap();
    let cfg = NotificationsConfig {
        bootstrap_relays: vec![url.to_string()],
        ..Default::default()
    };
    let engine = NotifyEngine::start(NotifyParams {
        account: me,
        config: cfg,
        store: store.clone(),
        vault: Some(vault.clone()),
    });
    let mut events = engine.subscribe();
    // Wait until it's subscribed.
    loop {
        if let Ok(NotifyEvent::Status { status }) = events.recv().await {
            assert_eq!(status.read_relays, vec![url.to_string()]);
            assert_eq!(status.muted, 2, "public + private mutes");
            break;
        }
    }

    let note = EventBuilder::new(Kind::TextNote, "my note")
        .finalize(&me_keys)
        .unwrap();
    publish(&publisher, note.clone()).await;
    let reply_tags = vec![Tag::parse(["e", &note.id.to_hex(), "", "reply"]).unwrap()];
    publish(
        &publisher,
        tagged(&alice, Kind::TextNote, "great note!", &me, reply_tags),
    )
    .await;
    publish(
        &publisher,
        tagged(&alice, Kind::Reaction, "🔥", &me, vec![Tag::event(note.id)]),
    )
    .await;
    publish(
        &publisher,
        tagged(&muted_public, Kind::TextNote, "spam", &me, vec![]),
    )
    .await;
    publish(
        &publisher,
        tagged(&muted_private, Kind::TextNote, "spam 2", &me, vec![]),
    )
    .await;
    publish(
        &publisher,
        tagged(&me_keys, Kind::TextNote, "self mention", &me, vec![]),
    )
    .await;

    let list = wait_for(&store, &me.to_hex(), 2).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let list = if list.len() < 2 {
        list
    } else {
        store.list(&me.to_hex(), 100, None).unwrap()
    };
    let types: Vec<_> = list.iter().map(|n| n.n.ntype).collect();
    assert_eq!(list.len(), 2, "muted and own events are dropped: {types:?}");
    assert!(types.contains(&NotifType::Reply) && types.contains(&NotifType::Reaction));

    // The referenced note is fetched for context.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let list = store.list(&me.to_hex(), 100, None).unwrap();
    assert!(
        list.iter().any(|n| n.context.as_deref() == Some("my note")),
        "context backfilled"
    );

    // A DM that arrives while locked is kept, then shows up on unlock.
    vault.lock().await;
    let rumor = EventBuilder::new(Kind::PrivateDirectMessage, "hello there")
        .tag(Tag::public_key(me))
        .finalize_unsigned(alice.public_key());
    let wrap = GiftWrapBuilder::new(me, rumor).finalize(&alice).unwrap();
    publish(&publisher, wrap).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(
        store.list(&me.to_hex(), 100, None).unwrap().len(),
        2,
        "not yet readable"
    );
    vault.unlock("pw").await.unwrap();
    let list = wait_for(&store, &me.to_hex(), 3).await;
    let dm = list
        .iter()
        .find(|n| n.n.ntype == NotifType::Dm)
        .expect("dm after unlock");
    assert_eq!(dm.n.author, alice.public_key().to_hex());
    assert_eq!(dm.n.detail, "", "no previews unless enabled");

    // Everything above arrived after the engine started, so it's all unread.
    assert_eq!(store.unread_count(&me.to_hex()).unwrap(), 3);
    engine.stop().await;
}

#[tokio::test]
async fn private_mutes_survive_a_restart_while_locked() {
    let relay = MockRelay::run().await.unwrap();
    let url = relay.url().await;
    let publisher = Client::default();
    publisher.add_relay(&url).await.unwrap();
    publisher.connect().and_wait(Duration::from_secs(3)).await;

    let me_keys = Keys::generate();
    let me = me_keys.public_key();
    let muted = Keys::generate();
    let alice = Keys::generate();

    // Only private entries, like most clients write them.
    let private =
        serde_json::to_string(&vec![vec!["p".to_string(), muted.public_key().to_hex()]]).unwrap();
    let private = nip44::encrypt(me_keys.secret_key(), &me, private, nip44::Version::V2).unwrap();
    publish(
        &publisher,
        EventBuilder::new(Kind::MuteList, private)
            .finalize(&me_keys)
            .unwrap(),
    )
    .await;

    let vault = Arc::new(Vault::with_log_n(SecretStore::memory(), 4));
    vault.add_account(me_keys.clone(), "pw").await.unwrap();
    let cfg = NotificationsConfig {
        bootstrap_relays: vec![url.to_string()],
        ..Default::default()
    };
    let start = |store: &NotifyStore| {
        NotifyEngine::start(NotifyParams {
            account: me,
            config: cfg.clone(),
            store: store.clone(),
            vault: Some(vault.clone()),
        })
    };
    async fn muted_count(engine: &NotifyEngine) -> usize {
        let mut events = engine.subscribe();
        loop {
            if let Ok(NotifyEvent::Status { status }) = events.recv().await {
                return status.muted;
            }
        }
    }

    // Locked and never decrypted: nothing to go on yet.
    let store = NotifyStore::new(Db::open_in_memory().unwrap()).unwrap();
    let engine = start(&store);
    assert_eq!(muted_count(&engine).await, 0);
    engine.stop().await;

    // Unlocked once: decrypted and cached.
    vault.unlock("pw").await.unwrap();
    let engine = start(&store);
    assert_eq!(muted_count(&engine).await, 1);
    engine.stop().await;

    // Restarted while locked: the cache still applies.
    vault.lock().await;
    let engine = start(&store);
    assert_eq!(muted_count(&engine).await, 1, "cached private mutes apply");
    publish(
        &publisher,
        tagged(&muted, Kind::TextNote, "spam", &me, vec![]),
    )
    .await;
    publish(
        &publisher,
        tagged(&alice, Kind::TextNote, "hi", &me, vec![]),
    )
    .await;
    let list = wait_for(&store, &me.to_hex(), 1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let list = if list.is_empty() {
        list
    } else {
        store.list(&me.to_hex(), 100, None).unwrap()
    };
    assert_eq!(list.len(), 1, "only alice gets through");
    assert_eq!(list[0].n.author, alice.public_key().to_hex());
    engine.stop().await;

    // Removing the account drops its cache.
    vault.unlock("pw").await.unwrap();
    vault.remove_account(&me).await.unwrap();
    assert!(
        vault
            .store()
            .get(opal_core::keystore::ItemKind::MuteCache, &me.to_hex())
            .await
            .unwrap()
            .is_none()
    );
}

async fn newest_mute_list(client: &Client, me: PublicKey) -> Event {
    client
        .fetch_events(Filter::new().author(me).kind(Kind::MuteList))
        .timeout(Duration::from_secs(3))
        .await
        .unwrap()
        .into_iter()
        .max_by_key(|e| e.created_at)
        .unwrap()
}

fn private_tags(keys: &Keys, ev: &Event) -> Vec<Vec<String>> {
    if ev.content.is_empty() {
        return vec![];
    }
    let plain = nip44::decrypt(keys.secret_key(), &keys.public_key(), &ev.content).unwrap();
    serde_json::from_str(&plain).unwrap()
}

#[tokio::test]
async fn muting_from_opal_keeps_the_rest_of_the_list() {
    let relay = MockRelay::run().await.unwrap();
    let url = relay.url().await;
    let publisher = Client::default();
    publisher.add_relay(&url).await.unwrap();
    publisher.connect().and_wait(Duration::from_secs(3)).await;

    let me_keys = Keys::generate();
    let me = me_keys.public_key();
    let public_one = Keys::generate().public_key();
    let private_one = Keys::generate().public_key();
    let target = Keys::generate();

    publish(
        &publisher,
        EventBuilder::new(Kind::RelayList, "")
            .tag(Tag::parse(["r", url.as_str()]).unwrap())
            .finalize(&me_keys)
            .unwrap(),
    )
    .await;
    // Written by another client: a public entry, a hashtag, a private entry.
    let private = serde_json::to_string(&vec![
        vec!["p".to_string(), private_one.to_hex()],
        vec!["word".to_string(), "gm".to_string()],
    ])
    .unwrap();
    let private = nip44::encrypt(me_keys.secret_key(), &me, private, nip44::Version::V2).unwrap();
    let original = EventBuilder::new(Kind::MuteList, private)
        .tag(Tag::public_key(public_one))
        .tag(Tag::hashtag("spam"))
        .finalize(&me_keys)
        .unwrap();
    publish(&publisher, original.clone()).await;

    let vault = Arc::new(Vault::with_log_n(SecretStore::memory(), 4));
    vault.add_account(me_keys.clone(), "pw").await.unwrap();
    let store = NotifyStore::new(Db::open_in_memory().unwrap()).unwrap();
    let engine = NotifyEngine::start(NotifyParams {
        account: me,
        config: NotificationsConfig {
            bootstrap_relays: vec![url.to_string()],
            ..Default::default()
        },
        store: store.clone(),
        vault: Some(vault.clone()),
    });
    let mut events = engine.subscribe();
    while !matches!(events.recv().await, Ok(NotifyEvent::Status { .. })) {}
    let handle = engine.handle();

    // Locked: asks for the passphrase and publishes nothing.
    assert_eq!(
        handle.set_muted(target.public_key(), true).await,
        Err(opal_notify::MUTE_NEEDS_UNLOCK.to_string())
    );

    // A note from the target is already stored; muting removes it.
    vault.unlock("pw").await.unwrap();
    publish(
        &publisher,
        tagged(&target, Kind::TextNote, "noise", &me, vec![]),
    )
    .await;
    assert_eq!(wait_for(&store, &me.to_hex(), 1).await.len(), 1);

    handle.set_muted(target.public_key(), true).await.unwrap();
    let ev = newest_mute_list(&publisher, me).await;
    assert!(ev.created_at > original.created_at);
    assert_eq!(ev.tags, original.tags, "public part untouched");
    let private = private_tags(&me_keys, &ev);
    assert!(private.contains(&vec!["p".to_string(), private_one.to_hex()]));
    assert!(private.contains(&vec!["word".to_string(), "gm".to_string()]));
    assert!(
        private.contains(&vec!["p".to_string(), target.public_key().to_hex()]),
        "the new mute is private"
    );
    assert!(store.list(&me.to_hex(), 100, None).unwrap().is_empty());
    let mutes = handle.mutes().await;
    assert_eq!(
        mutes[0].pubkey,
        target.public_key().to_hex(),
        "newest first: {mutes:?}"
    );
    assert!(
        mutes
            .iter()
            .any(|e| e.pubkey == target.public_key().to_hex() && e.private)
    );
    assert!(
        mutes
            .iter()
            .any(|e| e.pubkey == public_one.to_hex() && !e.private)
    );

    // Unmuting removes it from either part, and only it.
    handle.set_muted(public_one, false).await.unwrap();
    handle.set_muted(target.public_key(), false).await.unwrap();
    let ev = newest_mute_list(&publisher, me).await;
    assert_eq!(ev.tags.len(), 1, "only the hashtag is left: {:?}", ev.tags);
    assert_eq!(
        private_tags(&me_keys, &ev),
        vec![
            vec!["p".to_string(), private_one.to_hex()],
            vec!["word".to_string(), "gm".to_string()],
        ]
    );

    // A list Opal can't read is never overwritten.
    let unreadable = EventBuilder::new(Kind::MuteList, "not encrypted")
        .custom_created_at(Timestamp::from(ev.created_at.as_secs() + 10))
        .finalize(&me_keys)
        .unwrap();
    publish(&publisher, unreadable.clone()).await;
    assert!(handle.set_muted(target.public_key(), true).await.is_err());
    assert_eq!(newest_mute_list(&publisher, me).await.id, unreadable.id);
    engine.stop().await;
}

#[tokio::test]
async fn muting_with_no_relay_answering_publishes_nothing() {
    let me_keys = Keys::generate();
    let vault = Arc::new(Vault::with_log_n(SecretStore::memory(), 4));
    vault.add_account(me_keys.clone(), "pw").await.unwrap();
    vault.unlock("pw").await.unwrap();
    let engine = NotifyEngine::start(NotifyParams {
        account: me_keys.public_key(),
        config: NotificationsConfig {
            // Nothing listens here, so the fetch comes back empty.
            bootstrap_relays: vec!["ws://127.0.0.1:9".to_string()],
            ..Default::default()
        },
        store: NotifyStore::new(Db::open_in_memory().unwrap()).unwrap(),
        vault: Some(vault),
    });
    let r = engine
        .handle()
        .set_muted(Keys::generate().public_key(), true)
        .await;
    assert!(
        r.as_ref().is_err_and(|e| e.contains("couldn't confirm")),
        "{r:?}"
    );
    engine.stop().await;
}

/// An engine for `me` with `bootstrap` as its only bootstrap relay, unlocked.
async fn unlocked_engine(me_keys: &Keys, bootstrap: &str) -> NotifyEngine {
    let vault = Arc::new(Vault::with_log_n(SecretStore::memory(), 4));
    vault.add_account(me_keys.clone(), "pw").await.unwrap();
    vault.unlock("pw").await.unwrap();
    let engine = NotifyEngine::start(NotifyParams {
        account: me_keys.public_key(),
        config: NotificationsConfig {
            bootstrap_relays: vec![bootstrap.to_string()],
            ..Default::default()
        },
        store: NotifyStore::new(Db::open_in_memory().unwrap()).unwrap(),
        vault: Some(vault),
    });
    let mut events = engine.subscribe();
    while !matches!(events.recv().await, Ok(NotifyEvent::Status { .. })) {}
    engine
}

async fn connected(url: &RelayUrl) -> Client {
    let c = Client::default();
    c.add_relay(url).await.unwrap();
    c.connect().and_wait(Duration::from_secs(3)).await;
    c
}

fn private_list(keys: &Keys, entries: &[PublicKey], at: u64) -> Event {
    let tags: Vec<Vec<String>> = entries
        .iter()
        .map(|p| vec!["p".to_string(), p.to_hex()])
        .collect();
    let content = nip44::encrypt(
        keys.secret_key(),
        &keys.public_key(),
        serde_json::to_string(&tags).unwrap(),
        nip44::Version::V2,
    )
    .unwrap();
    EventBuilder::new(Kind::MuteList, content)
        .custom_created_at(Timestamp::from(at))
        .finalize(keys)
        .unwrap()
}

#[tokio::test]
async fn muting_builds_on_the_list_your_write_relays_have() {
    // Bootstrap holds your relay list and an old copy of your mutes; the
    // current list lives only on your write relay.
    let boot = MockRelay::run().await.unwrap();
    let boot_url = boot.url().await;
    let outbox = MockRelay::run().await.unwrap();
    let outbox_url = outbox.url().await;
    let me_keys = Keys::generate();
    let me = me_keys.public_key();
    let old_one = Keys::generate().public_key();
    let new_one = Keys::generate().public_key();
    let target = Keys::generate().public_key();
    let now = Timestamp::now().as_secs();

    let b = connected(&boot_url).await;
    publish(
        &b,
        EventBuilder::new(Kind::RelayList, "")
            .tag(Tag::parse(["r", outbox_url.as_str(), "write"]).unwrap())
            .finalize(&me_keys)
            .unwrap(),
    )
    .await;
    publish(&b, private_list(&me_keys, &[old_one], now - 100)).await;
    let o = connected(&outbox_url).await;
    publish(&o, private_list(&me_keys, &[old_one, new_one], now - 10)).await;

    let engine = unlocked_engine(&me_keys, boot_url.as_str()).await;
    engine.handle().set_muted(target, true).await.unwrap();
    let ev = newest_mute_list(&o, me).await;
    let private = private_tags(&me_keys, &ev);
    for pk in [old_one, new_one, target] {
        assert!(
            private.contains(&vec!["p".to_string(), pk.to_hex()]),
            "{pk} kept: {private:?}"
        );
    }
    engine.stop().await;
}

#[tokio::test]
async fn muting_with_your_write_relays_down_publishes_nothing() {
    let boot = MockRelay::run().await.unwrap();
    let boot_url = boot.url().await;
    let me_keys = Keys::generate();
    let b = connected(&boot_url).await;
    publish(
        &b,
        EventBuilder::new(Kind::RelayList, "")
            .tag(Tag::parse(["r", "ws://127.0.0.1:9", "write"]).unwrap())
            .finalize(&me_keys)
            .unwrap(),
    )
    .await;
    let old = private_list(&me_keys, &[Keys::generate().public_key()], 1_700_000_000);
    publish(&b, old.clone()).await;

    let engine = unlocked_engine(&me_keys, boot_url.as_str()).await;
    let r = engine
        .handle()
        .set_muted(Keys::generate().public_key(), true)
        .await;
    assert!(
        r.as_ref().is_err_and(|e| e.contains("couldn't confirm")),
        "{r:?}"
    );
    assert_eq!(newest_mute_list(&b, me_keys.public_key()).await.id, old.id);
    engine.stop().await;
}

#[tokio::test]
async fn muting_follows_your_newest_relay_list() {
    // Bootstrap has an old relay list naming an old relay, which still has
    // your old mutes and a newer relay list naming the relay you use now.
    let boot = MockRelay::run().await.unwrap();
    let old = MockRelay::run().await.unwrap();
    let new = MockRelay::run().await.unwrap();
    let (boot_url, old_url, new_url) = (boot.url().await, old.url().await, new.url().await);
    let me_keys = Keys::generate();
    let me = me_keys.public_key();
    let now = Timestamp::now().as_secs();
    let relay_list = |url: &RelayUrl, at: u64| {
        EventBuilder::new(Kind::RelayList, "")
            .tag(Tag::parse(["r", url.as_str()]).unwrap())
            .custom_created_at(Timestamp::from(at))
            .finalize(&me_keys)
            .unwrap()
    };
    let kept = Keys::generate().public_key();
    let target = Keys::generate().public_key();

    publish(&connected(&boot_url).await, relay_list(&old_url, now - 300)).await;
    let o = connected(&old_url).await;
    publish(&o, relay_list(&new_url, now - 200)).await;
    let stale = private_list(&me_keys, &[], now - 150);
    publish(&o, stale.clone()).await;
    let n = connected(&new_url).await;
    publish(&n, relay_list(&new_url, now - 200)).await;
    publish(&n, private_list(&me_keys, &[kept], now - 100)).await;

    let engine = unlocked_engine(&me_keys, boot_url.as_str()).await;
    engine.handle().set_muted(target, true).await.unwrap();
    let ev = newest_mute_list(&n, me).await;
    let private = private_tags(&me_keys, &ev);
    assert!(
        private.contains(&vec!["p".to_string(), kept.to_hex()]),
        "{private:?}"
    );
    assert!(private.contains(&vec!["p".to_string(), target.to_hex()]));
    engine.stop().await;
}

#[tokio::test]
async fn muting_without_a_relay_list_changes_nothing() {
    let boot = MockRelay::run().await.unwrap();
    let boot_url = boot.url().await;
    let me_keys = Keys::generate();
    let engine = unlocked_engine(&me_keys, boot_url.as_str()).await;
    assert_eq!(
        engine
            .handle()
            .set_muted(Keys::generate().public_key(), true)
            .await,
        Err(opal_notify::MUTE_NO_RELAY_LIST.to_string())
    );
    engine.stop().await;
}

/// A relay that takes the REQ and then never finishes it: it hangs up, or
/// sends a CLOSED with no machine-readable prefix.
async fn unfinished_relay(hang_up: bool) -> String {
    use futures::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else {
                    return;
                };
                while let Some(Ok(msg)) = ws.next().await {
                    let Message::Text(text) = msg else { continue };
                    let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
                    if v[0] != "REQ" {
                        continue;
                    }
                    if hang_up {
                        return;
                    }
                    let closed = serde_json::json!(["CLOSED", v[1], "too many subscriptions"]);
                    let _ = ws.send(Message::text(closed.to_string())).await;
                }
            });
        }
    });
    url
}

#[tokio::test]
async fn relays_that_never_finish_answering_dont_count() {
    for hang_up in [true, false] {
        let boot = MockRelay::run().await.unwrap();
        let boot_url = boot.url().await;
        let bad = unfinished_relay(hang_up).await;
        let me_keys = Keys::generate();
        let b = connected(&boot_url).await;
        // Two write relays: the bootstrap one answers, the other never does.
        publish(
            &b,
            EventBuilder::new(Kind::RelayList, "")
                .tag(Tag::parse(["r", boot_url.as_str(), "write"]).unwrap())
                .tag(Tag::parse(["r", bad.as_str(), "write"]).unwrap())
                .finalize(&me_keys)
                .unwrap(),
        )
        .await;
        let old = private_list(&me_keys, &[Keys::generate().public_key()], 1_700_000_000);
        publish(&b, old.clone()).await;

        let engine = unlocked_engine(&me_keys, boot_url.as_str()).await;
        let r = engine
            .handle()
            .set_muted(Keys::generate().public_key(), true)
            .await;
        assert_eq!(
            r,
            Err(opal_notify::MUTE_UNSURE.to_string()),
            "hang_up={hang_up}"
        );
        assert_eq!(newest_mute_list(&b, me_keys.public_key()).await.id, old.id);
        engine.stop().await;
    }
}

#[tokio::test]
async fn unmuting_the_last_private_entry_leaves_nothing_behind() {
    let boot = MockRelay::run().await.unwrap();
    let boot_url = boot.url().await;
    let me_keys = Keys::generate();
    let me = me_keys.public_key();
    let them = Keys::generate().public_key();
    let b = connected(&boot_url).await;
    publish(
        &b,
        EventBuilder::new(Kind::RelayList, "")
            .tag(Tag::parse(["r", boot_url.as_str()]).unwrap())
            .finalize(&me_keys)
            .unwrap(),
    )
    .await;
    publish(
        &b,
        private_list(&me_keys, &[them], Timestamp::now().as_secs() - 60),
    )
    .await;

    let engine = unlocked_engine(&me_keys, boot_url.as_str()).await;
    let handle = engine.handle();
    assert_eq!(handle.mutes().await.len(), 1);
    handle.set_muted(them, false).await.unwrap();
    assert!(newest_mute_list(&b, me).await.content.is_empty());
    assert!(
        handle.mutes().await.is_empty(),
        "{:?}",
        handle.mutes().await
    );
    // Unmuting again changes nothing and says so by not failing.
    handle.set_muted(them, false).await.unwrap();
    engine.stop().await;
}

#[tokio::test]
async fn muting_keeps_a_long_public_list() {
    // Real relays take lists this long; the mock's 64 KB cap doesn't.
    let boot = LocalRelayBuilder::default()
        .max_event_size(1 << 20)
        .max_websocket_message_size(1 << 21)
        .build();
    boot.run().await.unwrap();
    let boot_url = boot.url().await;
    let me_keys = Keys::generate();
    let me = me_keys.public_key();
    let b = connected(&boot_url).await;
    publish(
        &b,
        EventBuilder::new(Kind::RelayList, "")
            .tag(Tag::parse(["r", boot_url.as_str()]).unwrap())
            .finalize(&me_keys)
            .unwrap(),
    )
    .await;
    // More tags than the SDK lets through by default.
    let many: Vec<PublicKey> = (0..2_500).map(|_| Keys::generate().public_key()).collect();
    let out = b
        .send_event(
            &EventBuilder::new(Kind::MuteList, "")
                .tags(many.iter().map(|pk| Tag::public_key(*pk)))
                .custom_created_at(Timestamp::from(Timestamp::now().as_secs() - 60))
                .finalize(&me_keys)
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(!out.success.is_empty(), "relay took it: {:?}", out.failed);

    let engine = unlocked_engine(&me_keys, boot_url.as_str()).await;
    let handle = engine.handle();
    assert_eq!(handle.mutes().await.len(), 2_500, "a long list is read");
    let target = Keys::generate().public_key();
    handle.set_muted(target, true).await.unwrap();

    let mut limits = RelayLimits::default();
    limits.events = limits
        .events
        .set_max_num_tags_per_kind(Kind::MuteList, None);
    let reader = Client::builder().relay_limits(limits).build();
    reader.add_relay(&boot_url).await.unwrap();
    reader.connect().and_wait(Duration::from_secs(3)).await;
    let ev = newest_mute_list(&reader, me).await;
    assert_eq!(ev.tags.len(), 2_500, "every public entry kept");
    assert!(private_tags(&me_keys, &ev).contains(&vec!["p".to_string(), target.to_hex()]));
    engine.stop().await;
}

#[tokio::test]
async fn opals_block_list_changes_without_a_restart() {
    let boot = MockRelay::run().await.unwrap();
    let boot_url = boot.url().await;
    let me_keys = Keys::generate();
    let them = Keys::generate();
    let engine = unlocked_engine(&me_keys, boot_url.as_str()).await;
    let mut events = engine.subscribe();
    let muted = |events: &mut broadcast::Receiver<NotifyEvent>| {
        let mut events = events.resubscribe();
        async move {
            loop {
                if let Ok(NotifyEvent::Status { status }) = events.recv().await {
                    return status.muted;
                }
            }
        }
    };
    let next = muted(&mut events);
    engine
        .handle()
        .set_blocked(vec![them.public_key().to_hex()]);
    assert_eq!(next.await, 1);
    let next = muted(&mut events);
    engine.handle().set_blocked(vec![]);
    assert_eq!(next.await, 0);
    engine.stop().await;
}

#[tokio::test]
async fn muting_works_on_relays_that_require_auth() {
    // Like a Haven outbox: AUTH to read and to write.
    let relay = LocalRelayBuilder::default()
        .nip42(LocalRelayBuilderNip42::read_and_write())
        .build();
    relay.run().await.unwrap();
    let url = relay.url().await;
    let me_keys = Keys::generate();
    let me = me_keys.public_key();
    let mine = Client::builder()
        .authenticator(SignerAuthenticator::new(me_keys.clone()))
        .build();
    mine.add_relay(&url).await.unwrap();
    mine.connect().and_wait(Duration::from_secs(3)).await;
    publish(
        &mine,
        EventBuilder::new(Kind::RelayList, "")
            .tag(Tag::parse(["r", url.as_str()]).unwrap())
            .finalize(&me_keys)
            .unwrap(),
    )
    .await;
    let kept = Keys::generate().public_key();
    publish(
        &mine,
        private_list(&me_keys, &[kept], Timestamp::now().as_secs() - 60),
    )
    .await;

    let engine = unlocked_engine(&me_keys, url.as_str()).await;
    let target = Keys::generate().public_key();
    engine.handle().set_muted(target, true).await.unwrap();
    let private = private_tags(&me_keys, &newest_mute_list(&mine, me).await);
    assert!(
        private.contains(&vec!["p".to_string(), kept.to_hex()]),
        "{private:?}"
    );
    assert!(private.contains(&vec!["p".to_string(), target.to_hex()]));
    engine.stop().await;
}

#[tokio::test]
async fn dms_on_inbox_relays_that_require_auth_arrive_after_unlock() {
    // Like Haven's chat relay: AUTH for everything, gift wraps only to
    // their recipient.
    let relay = LocalRelayBuilder::default()
        .nip42(LocalRelayBuilderNip42::read_and_write())
        .auth_dm(true)
        .build();
    relay.run().await.unwrap();
    let url = relay.url().await;
    let me_keys = Keys::generate();
    let me = me_keys.public_key();
    let alice = Keys::generate();

    // Opal starts locked.
    let vault = Arc::new(Vault::with_log_n(SecretStore::memory(), 4));
    vault.add_account(me_keys.clone(), "pw").await.unwrap();
    let store = NotifyStore::new(Db::open_in_memory().unwrap()).unwrap();
    let engine = NotifyEngine::start(NotifyParams {
        account: me,
        config: NotificationsConfig {
            bootstrap_relays: vec![url.to_string()],
            ..Default::default()
        },
        store: store.clone(),
        vault: Some(vault.clone()),
    });
    let mut events = engine.subscribe();
    while !matches!(events.recv().await, Ok(NotifyEvent::Status { .. })) {}

    let sender = Client::builder()
        .authenticator(SignerAuthenticator::new(alice.clone()))
        .build();
    sender.add_relay(&url).await.unwrap();
    sender.connect().and_wait(Duration::from_secs(3)).await;
    let rumor = EventBuilder::new(Kind::PrivateDirectMessage, "behind auth")
        .tag(Tag::public_key(me))
        .finalize_unsigned(alice.public_key());
    let wrap = GiftWrapBuilder::new(me, rumor).finalize(&alice).unwrap();
    publish(&sender, wrap).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(store.list(&me.to_hex(), 100, None).unwrap().is_empty());

    vault.unlock("pw").await.unwrap();
    let list = wait_for(&store, &me.to_hex(), 1).await;
    assert_eq!(list.len(), 1, "the DM arrives once Opal can AUTH");
    assert_eq!(list[0].n.ntype, NotifType::Dm);
    engine.stop().await;
}

/// Like Haven's chat relay: one AUTH challenge per connection, "CLOSED
/// auth-required:" (with no new challenge) until authenticated, then the
/// stored events. Accepts any well-formed AUTH event for its challenge.
async fn challenge_once_relay(stored: Vec<Event>) -> String {
    use futures::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let stored = Arc::new(stored);
    tokio::spawn(async move {
        let mut n = 0u32;
        while let Ok((tcp, _)) = listener.accept().await {
            n += 1;
            let challenge = format!("challenge-{n}");
            let stored = stored.clone();
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else {
                    return;
                };
                let send = |v: serde_json::Value| Message::text(v.to_string());
                let _ = ws.send(send(serde_json::json!(["AUTH", challenge]))).await;
                let mut authed = false;
                while let Some(Ok(msg)) = ws.next().await {
                    let Message::Text(text) = msg else { continue };
                    let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
                    match v[0].as_str() {
                        Some("AUTH") => {
                            let ev = Event::from_json(v[1].to_string()).unwrap();
                            let ok = ev.verify().is_ok()
                                && ev.kind == Kind::Authentication
                                && ev.tags.iter().any(|t| {
                                    t.as_slice() == ["challenge".to_string(), challenge.clone()]
                                });
                            authed |= ok;
                            let _ = ws
                                .send(send(serde_json::json!(["OK", ev.id.to_hex(), ok, ""])))
                                .await;
                        }
                        Some("REQ") if !authed => {
                            let closed = serde_json::json!([
                                "CLOSED",
                                v[1],
                                "auth-required: this relay only serves its owner"
                            ]);
                            let _ = ws.send(send(closed)).await;
                        }
                        Some("REQ") => {
                            for ev in stored.iter() {
                                let msg = serde_json::json!([
                                    "EVENT",
                                    v[1],
                                    serde_json::from_str::<serde_json::Value>(&ev.as_json())
                                        .unwrap()
                                ]);
                                let _ = ws.send(send(msg)).await;
                            }
                            let _ = ws.send(send(serde_json::json!(["EOSE", v[1]]))).await;
                        }
                        _ => {}
                    }
                }
            });
        }
    });
    url
}

#[tokio::test]
async fn relays_that_challenge_once_deliver_dms_after_unlock() {
    let me_keys = Keys::generate();
    let me = me_keys.public_key();
    let alice = Keys::generate();
    let rumor = EventBuilder::new(Kind::PrivateDirectMessage, "only after auth")
        .tag(Tag::public_key(me))
        .finalize_unsigned(alice.public_key());
    let wrap = GiftWrapBuilder::new(me, rumor).finalize(&alice).unwrap();
    let url = challenge_once_relay(vec![wrap]).await;

    // Starts locked: the first challenge goes unanswered.
    let vault = Arc::new(Vault::with_log_n(SecretStore::memory(), 4));
    vault.add_account(me_keys.clone(), "pw").await.unwrap();
    let store = NotifyStore::new(Db::open_in_memory().unwrap()).unwrap();
    let engine = NotifyEngine::start(NotifyParams {
        account: me,
        config: NotificationsConfig {
            bootstrap_relays: vec![url.clone()],
            ..Default::default()
        },
        store: store.clone(),
        vault: Some(vault.clone()),
    });
    let mut events = engine.subscribe();
    while !matches!(events.recv().await, Ok(NotifyEvent::Status { .. })) {}
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(store.list(&me.to_hex(), 100, None).unwrap().is_empty());

    vault.unlock("pw").await.unwrap();
    let list = wait_for(&store, &me.to_hex(), 1).await;
    assert_eq!(
        list.len(),
        1,
        "a new connection brings a challenge Opal can answer"
    );
    assert_eq!(list[0].n.ntype, NotifType::Dm);
    engine.stop().await;
}

// ── Spam filter ─────────────────────────────────────────────────────────

const AIRDROP: &str = "🚀🚀 FREE AIRDROP!!! Claim 1000 $NOSTR tokens now https://claim-nostr-airdrop.xyz/r?id=8812 💰💰";

struct Filtering {
    _relay: MockRelay,
    url: RelayUrl,
    publisher: Client,
    me: Keys,
    /// Someone `me` follows, and someone they follow.
    friend: Keys,
    friends_friend: Keys,
    store: NotifyStore,
}

impl Filtering {
    async fn new() -> Self {
        let relay = MockRelay::run().await.unwrap();
        let url = relay.url().await;
        let publisher = connected(&url).await;
        let (me, friend, friends_friend) = (Keys::generate(), Keys::generate(), Keys::generate());
        let s = Self {
            _relay: relay,
            url,
            publisher,
            me,
            friend,
            friends_friend,
            store: NotifyStore::new(Db::open_in_memory().unwrap()).unwrap(),
        };
        s.follow(&s.me, &[&s.friend]).await;
        // Enough of a following to rank: 1 of your follows gives 22.
        s.follow(&s.friend, &[&s.friends_friend]).await;
        s
    }

    async fn follow(&self, who: &Keys, whom: &[&Keys]) {
        let ev = EventBuilder::new(Kind::ContactList, "")
            .tags(whom.iter().map(|k| Tag::public_key(k.public_key())))
            .finalize(who)
            .unwrap();
        publish(&self.publisher, ev).await;
    }

    fn config(&self) -> NotificationsConfig {
        NotificationsConfig {
            bootstrap_relays: vec![self.url.to_string()],
            ..Default::default()
        }
    }

    /// Read-only (no key): the filter needs none.
    fn start(&self, config: NotificationsConfig) -> NotifyEngine {
        NotifyEngine::start(NotifyParams {
            account: self.me.public_key(),
            config,
            store: self.store.clone(),
            vault: None,
        })
    }

    async fn ready(&self, engine: &NotifyEngine) {
        for _ in 0..100 {
            let st = engine.status().await;
            if st.synced && st.filter.network_ready {
                assert_eq!((st.filter.follows, st.filter.network), (1, 1));
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the network was never read");
    }

    async fn mention(&self, from: &Keys, text: &str) -> EventId {
        let ev = tagged(from, Kind::TextNote, text, &self.me.public_key(), vec![]);
        let id = ev.id;
        publish(&self.publisher, ev).await;
        id
    }

    fn account(&self) -> String {
        self.me.public_key().to_hex()
    }

    fn shown(&self) -> Vec<String> {
        let l = self.store.list(&self.account(), 100, None).unwrap();
        l.into_iter().map(|n| n.n.id).collect()
    }

    fn filtered(&self) -> Vec<(String, String)> {
        let l = self.store.list_filtered(&self.account(), 100, None);
        l.unwrap()
            .into_iter()
            .map(|n| (n.n.id, n.filtered.unwrap()))
            .collect()
    }
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..120 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out: {what}");
}

/// Ids announced as new (what pops up) so far.
fn announced(events: &mut broadcast::Receiver<NotifyEvent>) -> Vec<String> {
    let mut out = vec![];
    while let Ok(ev) = events.try_recv() {
        if let NotifyEvent::New { notification, .. } = ev {
            out.push(notification.id);
        }
    }
    out
}

#[tokio::test]
async fn spam_is_set_aside_and_never_announced() {
    let f = Filtering::new().await;
    let (spammer, stranger) = (Keys::generate(), Keys::generate());
    // What they posted before, for the model to go by.
    for i in 0..6u64 {
        let at = Timestamp::from(Timestamp::now().as_secs() - 1000 * (i + 1));
        let ev = EventBuilder::new(Kind::TextNote, AIRDROP)
            .tags([
                Tag::event(EventId::from_byte_array([1; 32])),
                Tag::public_key(f.friend.public_key()),
            ])
            .custom_created_at(at)
            .finalize(&spammer)
            .unwrap();
        publish(&f.publisher, ev).await;
    }
    let engine = f.start(f.config());
    f.ready(&engine).await;
    let mut events = engine.subscribe();

    let spam = f.mention(&spammer, AIRDROP).await.to_hex();
    let hello = f.mention(&stranger, "gm").await.to_hex();
    // The same text is fine from someone you follow.
    let friend = f.mention(&f.friend, AIRDROP).await.to_hex();
    until("both strangers judged", || {
        f.shown().len() == 2 && f.filtered().len() == 1
    })
    .await;
    assert_eq!(f.filtered(), vec![(spam.clone(), "spam".to_string())]);
    let new = announced(&mut events);
    assert!(new.contains(&hello) && new.contains(&friend), "{new:?}");
    assert!(!new.contains(&spam));
    assert_eq!(f.store.unread_count(&f.account()).unwrap(), 2);
    assert_eq!(f.store.filtered_count(&f.account()).unwrap(), 1);

    // Off: everything is back. On again: judged again, from saved scores.
    let mut cfg = f.config();
    cfg.spam_filter = false;
    engine.handle().set_filter((&cfg).into());
    until("off shows everything", || f.shown().len() == 3).await;
    assert!(!engine.status().await.filter.enabled);
    engine.handle().set_filter((&f.config()).into());
    until("on filters again", || f.filtered().len() == 1).await;
    // "Not spam" brings them back for good.
    cfg = f.config();
    cfg.safelist = vec![spammer.public_key().to_hex()];
    engine.handle().set_filter((&cfg).into());
    until("not spam", || f.shown().len() == 3).await;
    // (Different text: the same one in the same second is the same event.)
    f.mention(&spammer, &format!("{AIRDROP} again")).await;
    until("not spam from now on", || f.shown().len() == 4).await;
    assert!(
        !announced(&mut events).contains(&spam),
        "moving old ones around never pops up"
    );
    engine.stop().await;
}

#[tokio::test]
async fn only_from_my_network() {
    let f = Filtering::new().await;
    let stranger = Keys::generate();
    let engine = f.start(NotificationsConfig {
        network_only: true,
        ..f.config()
    });
    f.ready(&engine).await;
    let known = f
        .mention(&f.friends_friend, "hello from afar")
        .await
        .to_hex();
    let me = f.me.public_key();
    publish(
        &f.publisher,
        tagged(&stranger, Kind::Reaction, "🔥", &me, vec![]),
    )
    .await;
    until("judged", || f.shown().len() == 1 && f.filtered().len() == 1).await;
    assert_eq!(f.shown(), vec![known]);
    assert_eq!(f.filtered()[0].1, "network");
    engine.stop().await;

    // After a restart the saved network counts from the first moment, even
    // with no relay to read it from again.
    let engine = f.start(NotificationsConfig {
        network_only: true,
        bootstrap_relays: vec!["ws://127.0.0.1:9".into()],
        ..Default::default()
    });
    // Every connection attempt has to time out first.
    for _ in 0..400 {
        if engine.status().await.synced {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let st = engine.status().await;
    assert!(st.synced && st.filter.network_ready);
    assert_eq!((f.shown().len(), f.filtered().len()), (1, 1));
    engine.stop().await;
}

#[tokio::test]
async fn repeating_the_same_text_is_filtered_retroactively() {
    let f = Filtering::new().await;
    let flooder = Keys::generate();
    let engine = f.start(f.config());
    f.ready(&engine).await;
    let text = "an ordinary sentence, long enough to count as a real one, sent over and over";
    for i in 0..6u64 {
        let ev = EventBuilder::new(Kind::TextNote, text)
            .tag(Tag::public_key(f.me.public_key()))
            .custom_created_at(Timestamp::from(Timestamp::now().as_secs() - i))
            .finalize(&flooder)
            .unwrap();
        publish(&f.publisher, ev).await;
    }
    until("all copies", || f.filtered().len() == 6).await;
    assert!(f.filtered().iter().all(|(_, why)| why == "flooding"));
    assert!(f.shown().is_empty());
    engine.stop().await;
}

/// A relay that connects but never answers.
async fn silent_relay() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                use futures::StreamExt;
                if let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await {
                    while let Some(Ok(_)) = ws.next().await {}
                }
            });
        }
    });
    url
}

async fn until_follows_known(engine: &NotifyEngine) {
    for _ in 0..400 {
        let st = engine.status().await;
        if st.synced && st.filter.follows == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(engine.status().await.filter.follows, 1);
}

/// A relay that connects but never answers: the notification is late, not
/// lost.
#[tokio::test]
async fn a_stranger_is_shown_when_a_relay_never_answers() {
    let f = Filtering::new().await;
    let silent = silent_relay().await;
    let engine = f.start(NotificationsConfig {
        bootstrap_relays: vec![f.url.to_string(), silent],
        ..Default::default()
    });
    // Your follows are known (from the other relay), so strangers are judged.
    until_follows_known(&engine).await;
    let mut events = engine.subscribe();
    let id = f.mention(&Keys::generate(), "hello").await.to_hex();
    until("shown anyway", || f.shown() == vec![id.clone()]).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(announced(&mut events), vec![id]);
    engine.stop().await;
}

/// More strangers at once than the filter can look up: the ones there's no
/// room for are shown right away, and nobody's notification is lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_crowd_of_strangers_is_shown_when_scoring_is_full() {
    let f = Filtering::new().await;
    // Connects but never answers, so every lookup takes as long as it can.
    let silent = silent_relay().await;
    let engine = f.start(NotificationsConfig {
        bootstrap_relays: vec![f.url.to_string(), silent],
        ..Default::default()
    });
    until_follows_known(&engine).await;
    let mut events = engine.subscribe();
    let me = f.me.public_key();
    let started = std::time::Instant::now();
    let mut sent = HashSet::new();
    let mut publisher = connected(&f.url).await;
    for i in 0..120 {
        // The relay takes 60 notes a minute from one connection.
        if i % 50 == 49 {
            publisher = connected(&f.url).await;
        }
        let ev = tagged(
            &Keys::generate(),
            Kind::TextNote,
            &format!("hello {i}"),
            &me,
            vec![],
        );
        sent.insert(ev.id.to_hex());
        publish(&publisher, ev).await;
    }
    // At most 64 wait in the queue, and 20 are being looked up.
    until("some shown at once", || {
        f.store.list(&f.account(), 200, None).unwrap().len() >= 30
    })
    .await;
    let first = started.elapsed();
    let mut new = vec![];
    for _ in 0..200 {
        new.extend(announced(&mut events));
        if new.len() >= sent.len() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(new.len(), sent.len(), "each popped up once");
    assert_eq!(new.into_iter().collect::<HashSet<_>>(), sent);
    assert!(first < Duration::from_secs(8), "before the hold ran out");
    assert!(f.filtered().is_empty());
    engine.stop().await;
}
