//! Request handlers for the control socket.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use nostr_sdk::prelude::nip49::KeySecurity;
use nostr_sdk::prelude::{Keys, PublicKey, Timestamp, ToBech32, UnsignedEvent};
use opal_core::config::{Config, Policy};
use opal_core::import::{ImportOptions, parse_secret};
use opal_kit::ipc::Peer;
use opal_signer::kinds;
use opal_signer::permissions::{
    Remember, Rule, SENSITIVE_MAX_REMEMBER, expand_perms, is_sensitive,
};
use opal_signer::protocol::Method;
use opal_signer::store::ActivityQuery;
use opal_signer::{LocalPairing, NostrConnectUri, Op, Outcome, PromptAnswer};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::app::{App, LocalOffer, parse_relays};
use crate::profiles;

/// How long a local app's `app.connect` waits for the user.
const LOCAL_PAIR_TIMEOUT: Duration = Duration::from_secs(300);

/// The error a privileged method gives without the UI session token. The
/// shell and the CLI look for this text and ask for the passphrase.
pub const NEEDS_UI: &str = "sign in with your Opal passphrase first";

/// Methods any process running as the user may call: state the bar gem
/// shows, proving the passphrase, handing a link to the UI, and the
/// paired-app calls that carry their own token. Everything else grants
/// authority or shows content and needs the UI session token, because the
/// socket itself only says the caller is *some* program of yours.
fn open_method(method: &str) -> bool {
    matches!(
        method,
        "ping"
            | "status"
            | "unlock"
            | "lock"
            | "authenticate"
            | "accounts.list"
            | "nostrconnect.parse"
            | "nostrconnect.offer"
            | "app.connect"
            | "app.sign"
            | "app.nip44"
            | "app.status"
            | "kinds.label"
            | "qr.svg"
    )
}

/// Handle one request. `Err` becomes the response's `error` string.
/// `peer` is the process on the other end of the socket.
pub async fn dispatch(app: &Arc<App>, peer: &Peer, method: &str, params: Value) -> Result<Value> {
    // The UI session token rides along as `ui_token`. A valid one marks
    // the connection, which then also gets the full event stream.
    let mut params = params;
    let presented = match &mut params {
        Value::Object(m) => m
            .remove("ui_token")
            .and_then(|v| v.as_str().map(|s| Zeroizing::new(s.to_string()))),
        _ => None,
    };
    if let Some(t) = &presented
        && app.ui_token_ok(t).await
    {
        peer.session.set_privileged(t);
    }
    if !open_method(method) && !app.session_privileged(&peer.session) && app.ui_required().await {
        bail!("{NEEDS_UI}");
    }
    match method {
        "ping" => Ok(json!("pong")),
        "status" => Ok(app.status().await),

        // ── Lock ────────────────────────────────────────────────────────
        "unlock" => {
            let p: Passphrase = parse(params)?;
            app.vault.unlock(&p.passphrase).await?;
            app.touch().await;
            let token = app.issue_ui_token().await;
            peer.session.set_privileged(token.as_str());
            app.emit_state().await;
            Ok(json!({"locked": false, "ui_token": token.as_str()}))
        }
        // Prove the passphrase without unlocking: the UI after a restart,
        // the CLI before a privileged command.
        "authenticate" => {
            let p: Passphrase = parse(params)?;
            app.vault
                .verify_passphrase(&p.passphrase)
                .await
                .map_err(|e| anyhow!("{e}"))?;
            let token = app.issue_ui_token().await;
            peer.session.set_privileged(token.as_str());
            Ok(json!({"ui_token": token.as_str()}))
        }
        "lock" => {
            app.lock("requested").await;
            Ok(json!({"locked": true}))
        }
        "passphrase.change" => {
            #[derive(Deserialize)]
            struct P {
                old: Zeroizing<String>,
                new: Zeroizing<String>,
            }
            let p: P = parse(params)?;
            check_passphrase_strength(&p.new)?;
            app.vault.change_passphrase(&p.old, &p.new).await?;
            Ok(json!({"ok": true}))
        }

        // ── Accounts ────────────────────────────────────────────────────
        "accounts.list" => Ok(app.status().await["accounts"].clone()),
        "accounts.add" => accounts_add(app, &peer, params).await,
        "accounts.remove" => {
            #[derive(Deserialize)]
            struct P {
                pubkey: String,
                passphrase: Option<Zeroizing<String>>,
            }
            let p: P = parse(params)?;
            require_passphrase(app, p.passphrase.as_ref()).await?;
            let pk = PublicKey::parse(&p.pubkey)?;
            for c in app.signer.all_apps().await {
                if c.account == pk.to_hex() {
                    app.signer.remove_app(&c.id).await?;
                }
            }
            app.vault.remove_account(&pk).await?;
            app.accounts.remove(&pk)?;
            crate::modules::reconcile(app).await;
            app.emit_state().await;
            Ok(json!({"ok": true}))
        }
        "accounts.select" => {
            let p: Pk = parse(params)?;
            let pk = p.pubkey()?;
            if app.accounts.get(&pk)?.is_none() {
                bail!("unknown account");
            }
            app.accounts.set_current(&pk)?;
            {
                // Picking a key profile leaves read-only mode (the watched
                // profile stays in the list).
                let mut cfg = app.config.write().await;
                if cfg.identity.mode == opal_core::config::IdentityMode::ReadOnly {
                    cfg.identity.mode = opal_core::config::IdentityMode::Local;
                    cfg.save_to(&app.config_path)?;
                }
            }
            crate::modules::reconcile(app).await;
            app.emit_state().await;
            Ok(json!({"ok": true}))
        }
        "identity.use_watched" => {
            // Switch to the read-only profile that's already saved.
            {
                let mut cfg = app.config.write().await;
                if cfg.identity.npub.is_none()
                    || cfg.identity.mode == opal_core::config::IdentityMode::External
                {
                    bail!("no read-only profile saved");
                }
                cfg.identity.mode = opal_core::config::IdentityMode::ReadOnly;
                cfg.modules.notifications = true;
                cfg.save_to(&app.config_path)?;
            }
            crate::modules::reconcile(app).await;
            app.emit_state().await;
            Ok(json!({"ok": true}))
        }
        "accounts.rename" => {
            #[derive(Deserialize)]
            struct P {
                pubkey: String,
                nickname: Option<String>,
            }
            let p: P = parse(params)?;
            let pk = PublicKey::parse(&p.pubkey)?;
            app.accounts.set_nickname(&pk, p.nickname.as_deref())?;
            app.emit_state().await;
            Ok(json!({"ok": true}))
        }
        "accounts.export" => {
            let p: Pk = parse(params)?;
            let ncryptsec = app.vault.export_ncryptsec(&p.pubkey()?).await?;
            Ok(json!({"ncryptsec": ncryptsec.as_str()}))
        }
        "accounts.refresh_profiles" => {
            let app = app.clone();
            tokio::spawn(async move { profiles::refresh_all(&app).await });
            Ok(json!({"ok": true}))
        }

        // ── Apps ────────────────────────────────────────────────────────
        "apps.list" => Ok(json!(app.signer.all_apps().await)),
        "apps.get" => {
            let p: Id = parse(params)?;
            let info = app
                .signer
                .app_info(&p.id)
                .await
                .ok_or(anyhow!("unknown app"))?;
            let rules = rules_json(app, &p.id)?;
            Ok(json!({"app": info, "rules": rules}))
        }
        "apps.create_bunker" => {
            require_signer(app).await?;
            #[derive(Deserialize, Default)]
            struct P {
                account: Option<String>,
                name: Option<String>,
                relays: Option<Vec<String>>,
                policy: Option<Policy>,
                unused_ttl_secs: Option<u64>,
                passphrase: Option<Zeroizing<String>>,
            }
            let p: P = parse_or_default(params)?;
            let account = account_or_current(app, p.account.as_deref())?;
            let policy = match p.policy {
                Some(pol) => pol,
                None => app.config.read().await.signer.default_policy,
            };
            if policy == Policy::FullTrust {
                require_passphrase(app, p.passphrase.as_ref()).await?;
            }
            let (info, uri) = app
                .signer
                .create_bunker(
                    account,
                    p.name,
                    p.relays.map(|r| parse_relays(&r)),
                    policy,
                    // Unused links stop working after an hour unless asked otherwise.
                    Some(Duration::from_secs(
                        p.unused_ttl_secs.unwrap_or(3600).clamp(60, 7 * 86_400),
                    )),
                )
                .await?;
            Ok(json!({"app": info, "uri": uri}))
        }
        "apps.update" => {
            #[derive(Deserialize)]
            struct P {
                id: String,
                name: Option<String>,
                policy: Option<Policy>,
                relays: Option<Vec<String>>,
                passphrase: Option<Zeroizing<String>>,
            }
            let p: P = parse(params)?;
            if p.policy == Some(Policy::FullTrust) {
                require_passphrase(app, p.passphrase.as_ref()).await?;
            }
            let info = app
                .signer
                .update_app(&p.id, p.name, p.policy, p.relays.map(|r| parse_relays(&r)))
                .await?;
            Ok(json!(info))
        }
        "apps.remove" => {
            let p: Id = parse(params)?;
            Ok(json!({"removed": app.signer.remove_app(&p.id).await?}))
        }
        "apps.set_rule" => {
            #[derive(Deserialize)]
            struct P {
                id: String,
                method: String,
                kind: Option<u16>,
                allow: bool,
                remember: Option<Remember>,
                passphrase: Option<Zeroizing<String>>,
            }
            let p: P = parse(params)?;
            let method = Method::from(p.method.as_str());
            let remember = p.remember.unwrap_or(Remember::Always);
            // Forever takes the passphrase, and for anything sensitive so
            // does more than an hour, as when answering a request.
            if p.allow
                && (remember == Remember::Always
                    || (remember.outlasts(SENSITIVE_MAX_REMEMBER) && is_sensitive(&method, p.kind)))
            {
                require_passphrase(app, p.passphrase.as_ref()).await?;
            }
            let now = Timestamp::now().as_secs();
            let Some(until) = remember.until(now) else {
                bail!("a saved rule needs a duration other than \"once\"");
            };
            store(app)?.put_rule(&Rule {
                app_id: p.id.clone(),
                method,
                kind: p.kind,
                allow: p.allow,
                until,
                created_at: now,
            })?;
            Ok(json!(rules_json(app, &p.id)?))
        }
        "apps.delete_rule" => {
            #[derive(Deserialize)]
            struct P {
                id: String,
                method: String,
                kind: Option<u16>,
            }
            let p: P = parse(params)?;
            store(app)?.delete_rule(&p.id, &Method::from(p.method.as_str()), p.kind)?;
            Ok(json!(rules_json(app, &p.id)?))
        }
        "apps.clear_rules" => {
            let p: Id = parse(params)?;
            store(app)?.clear_rules(&p.id)?;
            Ok(json!([]))
        }

        // ── nostrconnect:// ─────────────────────────────────────────────
        "nostrconnect.parse" => {
            let p: Uri = parse(params)?;
            Ok(describe_nostrconnect(&NostrConnectUri::parse(&p.uri)?))
        }
        "nostrconnect.offer" => {
            require_signer(app).await?;
            // Hand a URI to the UI (used by the xdg handler / CLI).
            let p: Uri = parse(params)?;
            let parsed = NostrConnectUri::parse(&p.uri)?;
            check_relays(&parsed)?;
            let id = parsed.client.to_hex();
            let mut offers = app.offers.lock().await;
            // A link can't replace another app's waiting request, and there
            // can't be a pile of them.
            if offers.iter().any(|(oid, _, _)| *oid == id) {
                bail!("that app is already waiting for your approval");
            }
            if offers.len() >= 5 {
                bail!("too many apps waiting; answer those first");
            }
            let seq = app.next_offer_seq();
            let mut data = describe_nostrconnect(&parsed);
            data["id"] = json!(id);
            data["seq"] = json!(seq);
            offers.push((id, seq, parsed));
            drop(offers);
            app.emit("nostrconnect_offer", data.clone());
            Ok(data)
        }
        "nostrconnect.offers" => {
            let offers = app.offers.lock().await;
            Ok(json!(
                offers
                    .iter()
                    .map(|(id, seq, u)| {
                        let mut d = describe_nostrconnect(u);
                        d["id"] = json!(id);
                        d["seq"] = json!(seq);
                        d
                    })
                    .collect::<Vec<_>>()
            ))
        }
        "nostrconnect.accept" => {
            require_signer(app).await?;
            #[derive(Deserialize)]
            struct P {
                /// Either the URI itself or the id of an offer.
                uri: Option<String>,
                offer_id: Option<String>,
                account: Option<String>,
                policy: Option<Policy>,
                /// `method` or `method:kind` strings to allow from now on.
                #[serde(default)]
                grant: Vec<String>,
                passphrase: Option<Zeroizing<String>>,
            }
            let p: P = parse(params)?;
            let uri = match (&p.uri, &p.offer_id) {
                (Some(u), _) => NostrConnectUri::parse(u)?,
                (None, Some(id)) => {
                    let mut offers = app.offers.lock().await;
                    let pos = offers
                        .iter()
                        .position(|(oid, _, _)| oid == id)
                        .ok_or(anyhow!("that request is gone"))?;
                    offers.remove(pos).2
                }
                (None, None) => bail!("uri or offer_id required"),
            };
            let account = account_or_current(app, p.account.as_deref())?;
            let policy = match p.policy {
                Some(pol) => pol,
                None => app.config.read().await.signer.default_policy,
            };
            if policy == Policy::FullTrust {
                require_passphrase(app, p.passphrase.as_ref()).await?;
            }
            check_relays(&uri)?;
            // Only what the app itself asked for (and never anything sensitive).
            let requested = expand_perms(&uri.perms);
            let grant: Vec<_> = expand_perms(&opal_signer::perms::parse_perms(&p.grant.join(",")))
                .into_iter()
                .filter(|g| requested.contains(g))
                .collect();
            let info = app
                .signer
                .accept_nostrconnect(&uri, account, policy, &grant)
                .await?;
            Ok(json!(info))
        }
        "nostrconnect.reject" => {
            let p: Id = parse(params)?;
            let mut offers = app.offers.lock().await;
            let before = offers.len();
            offers.retain(|(oid, _, _)| *oid != p.id);
            Ok(json!({"removed": offers.len() != before}))
        }

        // ── Prompts ─────────────────────────────────────────────────────
        "prompts.list" => Ok(json!(app.prompts.pending())),
        "prompts.answer" => {
            #[derive(Deserialize)]
            struct P {
                id: String,
                allow: bool,
                #[serde(default = "once")]
                remember: Remember,
                passphrase: Option<Zeroizing<String>>,
            }
            let p: P = parse(params)?;
            // Letting an app do something sensitive for longer than an
            // hour without asking weakens protection, like full trust
            // does, so it takes the passphrase too.
            let confirmed = p.allow
                && p.remember.outlasts(SENSITIVE_MAX_REMEMBER)
                && app.prompts.is_sensitive(&p.id) == Some(true);
            if confirmed {
                require_passphrase(app, p.passphrase.as_ref()).await?;
            }
            let ok = app.prompts.answer(
                &p.id,
                PromptAnswer {
                    allow: p.allow,
                    remember: p.remember,
                    confirmed,
                },
            );
            Ok(json!({"answered": ok}))
        }
        "prompts.dismiss" => {
            let p: Id = parse(params)?;
            Ok(json!({"dismissed": app.prompts.dismiss(&p.id)}))
        }

        // ── Activity ────────────────────────────────────────────────────
        "activity.list" => {
            #[derive(Deserialize, Default)]
            struct P {
                app_id: Option<String>,
                allowed: Option<bool>,
                before_id: Option<i64>,
                limit: Option<u32>,
            }
            let p: P = parse_or_default(params)?;
            let q = ActivityQuery {
                app_id: p.app_id,
                allowed: p.allowed,
                before_id: p.before_id,
                limit: p.limit.unwrap_or(100),
            };
            Ok(json!(store(app)?.activity(&q)?))
        }
        "activity.stats" => {
            let now = Timestamp::now().as_secs();
            let s = store(app)?;
            Ok(json!({
                "day": s.activity_stats(now.saturating_sub(86_400))?,
                "week": s.activity_stats(now.saturating_sub(7 * 86_400))?,
            }))
        }
        "activity.clear" => {
            store(app)?.clear_activity()?;
            Ok(json!({"ok": true}))
        }

        // ── Settings ────────────────────────────────────────────────────
        "config.get" => Ok(json!(*app.config.read().await)),
        "config.set" => {
            // Merge a partial config into the current one, under the write
            // lock so concurrent changes can't overwrite each other.
            let pass = params
                .get("passphrase")
                .and_then(|v| v.as_str())
                .map(|s| Zeroizing::new(s.to_string()));
            let mut patch = params;
            if let Some(o) = patch.as_object_mut() {
                o.remove("passphrase");
            }
            let new = {
                let current = app.config.read().await.clone();
                let mut merged = serde_json::to_value(&current)?;
                merge(&mut merged, patch);
                let new: Config = serde_json::from_value(merged).context("invalid settings")?;
                let s_old = &current.signer;
                let s_new = &new.signer;
                let loosens = (s_old.auto_lock_minutes.is_some()
                    && s_new.auto_lock_minutes.is_none())
                    || s_new.auto_lock_minutes.unwrap_or(u32::MAX)
                        > s_old.auto_lock_minutes.unwrap_or(u32::MAX)
                    || (s_old.lock_on_screen_lock && !s_new.lock_on_screen_lock)
                    || (s_new.default_policy == Policy::FullTrust
                        && s_old.default_policy != Policy::FullTrust);
                if loosens
                    && app
                        .vault
                        .accounts()
                        .await
                        .map(|a| !a.is_empty())
                        .unwrap_or(false)
                {
                    require_passphrase(app, pass.as_ref()).await?;
                }
                let mut guard = app.config.write().await;
                if serde_json::to_value(&*guard)? != serde_json::to_value(&current)? {
                    bail!("settings changed meanwhile; try again");
                }
                new.save_to(&app.config_path)?;
                *guard = new.clone();
                new
            };
            crate::modules::reconcile(app).await;
            app.emit_state().await;
            Ok(json!(new))
        }
        "online.set" => {
            #[derive(Deserialize)]
            struct P {
                online: bool,
            }
            let p: P = parse(params)?;
            app.set_online(p.online).await;
            Ok(json!({"online": p.online}))
        }

        // ── Apps on this computer (Peridot) ─────────────────────────────
        // A local program pairs once (you approve it like any app, and see
        // which executable asked) and gets a token. Each request then goes
        // through the same policy, rules and prompts as a NIP-46 app; the
        // token only says who is asking. The socket is same-user only, so
        // the token and the executable check keep other programs from
        // borrowing a pairing; they don't stop someone who is already you.
        "app.connect" => {
            require_signer(app).await?;
            #[derive(Deserialize)]
            struct P {
                app: String,
                name: String,
                #[serde(default)]
                kinds: Vec<u16>,
                #[serde(default)]
                nip44: bool,
                /// Will encrypt to other keys, to send private messages.
                #[serde(default)]
                dm: bool,
                pubkey: Option<String>,
            }
            let p: P = parse(params)?;
            if !opal_signer::valid_app_key(&p.app) {
                bail!("app must be 1-32 characters of a-z, 0-9 and -");
            }
            let name = opal_signer::server::clean_label(&p.name);
            if name.is_empty() {
                bail!("name required");
            }
            let mut kinds = p.kinds;
            kinds.sort_unstable();
            kinds.dedup();
            if kinds.is_empty() && !p.nip44 && !p.dm {
                bail!("declare at least one kind, nip44 or dm");
            }
            if kinds.len() > opal_signer::local::MAX_KINDS {
                bail!("too many kinds (max {})", opal_signer::local::MAX_KINDS);
            }
            // The token is bound to the caller's unit or executable; with
            // neither there is nothing to bind it to.
            if peer.exe.is_none() && peer.unit.is_none() {
                bail!("{}", opal_signer::local::UNIDENTIFIED);
            }
            let account = account_or_current(app, p.pubkey.as_deref())?;
            if !app.vault.accounts().await?.contains(&account) {
                bail!("unknown account");
            }
            let (tx, rx) = oneshot::channel();
            let id = {
                let mut offers = app.local_offers.lock().await;
                if offers.iter().any(|o| o.app_key == p.app) {
                    bail!("that app is already waiting for your approval");
                }
                if offers.len() + app.offers.lock().await.len() >= 5 {
                    bail!("too many apps waiting; answer those first");
                }
                let offer = LocalOffer {
                    id: opal_signer::server::random_hex(8),
                    seq: app.next_offer_seq(),
                    app_key: p.app,
                    name,
                    account,
                    kinds,
                    nip44: p.nip44,
                    dm: p.dm,
                    peer: peer.clone(),
                    tx,
                };
                let data = offer.describe(app.account_label(&account));
                let id = offer.id.clone();
                offers.push(offer);
                drop(offers);
                app.emit("app_offer", data);
                id
            };
            // If the asker gives up first, the offer goes with it.
            struct Withdraw(Arc<App>, String);
            impl Drop for Withdraw {
                fn drop(&mut self) {
                    let (app, id) = (self.0.clone(), self.1.clone());
                    tokio::spawn(async move {
                        app.take_local_offer(&id).await;
                    });
                }
            }
            let _withdraw = Withdraw(app.clone(), id);
            match tokio::time::timeout(LOCAL_PAIR_TIMEOUT, rx).await {
                Ok(Ok(Ok((info, token)))) => {
                    Ok(json!({"token": token.as_str(), "pubkey": info.account}))
                }
                Ok(Ok(Err(e))) => Err(anyhow!(e)),
                Ok(Err(_)) => Err(anyhow!("declined")),
                Err(_) => Err(anyhow!("timed out")),
            }
        }
        "app.offers" => {
            let offers = app.local_offers.lock().await;
            let mut out = Vec::with_capacity(offers.len());
            for o in offers.iter() {
                out.push(o.describe(app.account_label(&o.account)));
            }
            Ok(json!(out))
        }
        "app.accept" => {
            require_signer(app).await?;
            #[derive(Deserialize)]
            struct P {
                offer_id: String,
                policy: Option<Policy>,
                /// `method` or `method:kind` strings to allow from now on.
                #[serde(default)]
                grant: Vec<String>,
                passphrase: Option<Zeroizing<String>>,
            }
            let p: P = parse(params)?;
            let policy = match p.policy {
                Some(pol) => pol,
                None => app.config.read().await.signer.default_policy,
            };
            if policy == Policy::FullTrust {
                require_passphrase(app, p.passphrase.as_ref()).await?;
            }
            let offer = app
                .take_local_offer(&p.offer_id)
                .await
                .ok_or(anyhow!("that request is gone"))?;
            let grant = expand_perms(&opal_signer::perms::parse_perms(&p.grant.join(",")));
            let pairing = LocalPairing {
                app_key: offer.app_key,
                name: offer.name,
                account: offer.account,
                policy,
                kinds: offer.kinds,
                nip44: offer.nip44,
                dm: offer.dm,
                exe: offer.peer.exe,
                unit: offer.peer.unit,
                grant,
            };
            let result = app.signer.pair_local_app(pairing).await;
            match result {
                Ok((info, token)) => {
                    let _ = offer.tx.send(Ok((info.clone(), token)));
                    Ok(json!(info))
                }
                Err(e) => {
                    let _ = offer.tx.send(Err(e.to_string()));
                    Err(e.into())
                }
            }
        }
        "app.reject" => {
            let p: Id = parse(params)?;
            match app.take_local_offer(&p.id).await {
                Some(offer) => {
                    let _ = offer.tx.send(Err("declined".into()));
                    Ok(json!({"removed": true}))
                }
                None => Ok(json!({"removed": false})),
            }
        }
        "app.sign" => {
            require_signer(app).await?;
            #[derive(Deserialize)]
            struct P {
                token: Zeroizing<String>,
                event: UnsignedEvent,
            }
            let p: P = parse(params)?;
            let paired = local_app(app, peer, &p.token)?;
            match app
                .signer
                .local_request(&paired, Op::SignEvent(p.event))
                .await
                .map_err(|e| anyhow!(e))?
            {
                Outcome::Event(ev) => Ok(json!(ev)),
                _ => bail!("unexpected result"),
            }
        }
        "app.nip44" => {
            require_signer(app).await?;
            #[derive(Deserialize)]
            struct P {
                token: Zeroizing<String>,
                op: String,
                content: String,
                /// The other key; the app's own account when absent.
                pubkey: Option<String>,
            }
            let p: P = parse(params)?;
            let paired = local_app(app, peer, &p.token)?;
            let method = match p.op.as_str() {
                "encrypt" => Method::Nip44Encrypt,
                "decrypt" => Method::Nip44Decrypt,
                _ => bail!("op must be encrypt or decrypt"),
            };
            // The user's own key for an app's private data; another key
            // only to send a private message, and only if it asked for
            // that when it paired (checked in `local_request`).
            let with = match p.pubkey.as_deref() {
                Some(hex) => PublicKey::from_hex(hex).context("bad pubkey")?,
                None => paired.account,
            };
            let op = Op::Cipher {
                method,
                with,
                text: p.content,
            };
            match app
                .signer
                .local_request(&paired, op)
                .await
                .map_err(|e| anyhow!(e))?
            {
                Outcome::Text(out) => Ok(json!({"content": out})),
                _ => bail!("unexpected result"),
            }
        }
        "app.status" => {
            #[derive(Deserialize)]
            struct P {
                token: Zeroizing<String>,
            }
            let p: P = parse(params)?;
            let paired = local_app(app, peer, &p.token)?;
            Ok(json!({
                "pubkey": paired.account.to_hex(),
                "name": paired.name,
                "policy": paired.policy,
            }))
        }

        "qr.svg" => {
            // Render a QR code (e.g. a bunker URI) for the panel.
            #[derive(Deserialize)]
            struct P {
                data: String,
            }
            let p: P = parse(params)?;
            // Returned inline (no file): the URI inside holds a login secret.
            Ok(json!({"data_url": opal_kit::qr::svg_data_url(&p.data)?}))
        }
        "image.thumbnail" => {
            // A profile picture or album art for the panel, as a small PNG
            // from Opal's cache: the shell never loads the URL itself.
            #[derive(Deserialize)]
            struct P {
                url: String,
            }
            let p: P = parse(params)?;
            let path = crate::thumbs::thumbnail(&p.url).await;
            Ok(json!({"path": path.map(|p| p.to_string_lossy().into_owned())}))
        }
        // ── Identity ────────────────────────────────────────────────────
        "identity.resolve" => {
            // npub, nprofile, hex, or a NIP-05 address.
            let p: Input = parse(params)?;
            Ok(json!(opal_core::identity::resolve(&p.input).await?))
        }
        "identity.watch" => {
            // Watch someone (read-only): resolve, save, turn notifications on.
            let p: Input = parse(params)?;
            let r = opal_core::identity::resolve_public(&p.input).await?;
            {
                let mut cfg = app.config.write().await;
                cfg.identity.mode = opal_core::config::IdentityMode::ReadOnly;
                cfg.identity.npub = Some(r.npub.clone());
                cfg.identity.nip05 = r.nip05.clone();
                cfg.modules.notifications = true;
                cfg.save_to(&app.config_path)?;
            }
            crate::modules::reconcile(app).await;
            app.emit_state().await;
            Ok(json!(r))
        }

        "identity.external" => {
            // Sign statuses through a bunker (e.g. Amber). Waits for approval.
            let p: Uri = parse(params)?;
            let (bunker, pk) =
                crate::signers::BunkerSigner::connect(app.vault.store(), &p.uri).await?;
            *app.bunker.lock().await = Some(Arc::new(bunker));
            {
                let mut cfg = app.config.write().await;
                cfg.identity.mode = opal_core::config::IdentityMode::External;
                cfg.identity.bunker_uri = Some(p.uri.trim().to_string());
                cfg.identity.npub = Some(pk.to_bech32()?);
                cfg.identity.nip05 = None;
                cfg.save_to(&app.config_path)?;
            }
            crate::modules::reconcile(app).await;
            app.emit_state().await;
            Ok(json!({"pubkey": pk.to_hex(), "npub": pk.to_bech32()?}))
        }
        "identity.unwatch" => {
            // Stop watching someone (read-only mode) and forget them.
            {
                let mut cfg = app.config.write().await;
                if cfg.identity.mode == opal_core::config::IdentityMode::ReadOnly {
                    cfg.identity.mode = opal_core::config::IdentityMode::Local;
                    // Without a key there's nothing left to show notifications for.
                    if app.vault.accounts().await?.is_empty() {
                        cfg.modules.notifications = false;
                    }
                }
                cfg.identity.npub = None;
                cfg.identity.nip05 = None;
                cfg.save_to(&app.config_path)?;
            }
            crate::modules::reconcile(app).await;
            app.emit_state().await;
            Ok(json!({"ok": true}))
        }
        "identity.local" => {
            {
                let mut cfg = app.config.write().await;
                cfg.identity.mode = opal_core::config::IdentityMode::Local;
                cfg.save_to(&app.config_path)?;
            }
            *app.bunker.lock().await = None;
            crate::modules::reconcile(app).await;
            app.emit_state().await;
            Ok(json!({"ok": true}))
        }

        // ── Status & scrobbles ──────────────────────────────────────────
        "status.get" => {
            let enabled = app.config.read().await.modules.status;
            let guard = app.status.lock().await;
            let (snapshot, account) = match guard.as_ref() {
                Some((engine, _)) => (
                    Some(engine.snapshot().await),
                    Some(engine.account().to_hex()),
                ),
                None => (None, None),
            };
            drop(guard);
            Ok(json!({
                "enabled": enabled,
                "running": snapshot.is_some(),
                "blocked": *app.status_blocked.lock().await,
                "snapshot": snapshot,
                "manual": app.status_store.manual()?,
                "account": account,
            }))
        }
        "status.set" => {
            #[derive(Deserialize)]
            struct P {
                text: String,
                link: Option<String>,
                /// Seconds from now; omit to keep it until cleared.
                expires_in: Option<u64>,
            }
            let p: P = parse(params)?;
            if p.text.trim().is_empty() {
                bail!("write something, or use status.clear");
            }
            if let Some(l) = &p.link
                && !l.is_empty()
                && !l.starts_with("https://")
            {
                bail!("links must start with https://");
            }
            let manual = opal_status::general::Manual {
                text: p.text.chars().take(280).collect(),
                link: p.link.filter(|l| !l.is_empty()),
                expires_at: p.expires_in.map(|s| Timestamp::now().as_secs() + s),
            };
            set_manual(app, Some(manual)).await
        }
        "status.clear" => set_manual(app, None).await,
        "scrobbles.recent" => {
            #[derive(Deserialize, Default)]
            struct P {
                limit: Option<u32>,
            }
            let p: P = parse_or_default(params)?;
            let Some(account) = status_account(app).await else {
                return Ok(json!([]));
            };
            Ok(json!(
                app.status_store.recent(&account, p.limit.unwrap_or(50))?
            ))
        }
        "scrobbles.stats" => {
            let Some(account) = status_account(app).await else {
                return Ok(json!({}));
            };
            let now = Timestamp::now().as_secs();
            let week = now.saturating_sub(7 * 86_400);
            let month = now.saturating_sub(30 * 86_400);
            Ok(json!({
                "today": app.status_store.play_count(&account, now.saturating_sub(86_400))?,
                "week": app.status_store.play_count(&account, week)?,
                "top_week": app.status_store.top_artists(&account, week, 5)?,
                "top_month": app.status_store.top_artists(&account, month, 10)?,
            }))
        }
        "scrobbles.clear" => {
            if let Some(account) = status_account(app).await {
                app.status_store.clear_plays(&account)?;
            }
            Ok(json!({"ok": true}))
        }

        // ── Notifications ───────────────────────────────────────────────
        "notifications.status" => {
            let enabled = app.config.read().await.modules.notifications;
            let guard = app.notify.lock().await;
            let status = match guard.as_ref() {
                Some((engine, _)) => Some(engine.status().await),
                None => None,
            };
            drop(guard);
            let filtered = match &status {
                Some(s) => app.notify_store.filtered_count(&s.account)?,
                None => 0,
            };
            Ok(json!({
                "enabled": enabled,
                "running": status.is_some(),
                "status": status,
                "unread": app.unread_notifications().await,
                "filtered": filtered,
                "default_app": default_app_status(app).await,
                "clients": opal_notify::links::CLIENTS
                    .iter()
                    .map(|(id, label, _)| json!({"value": id, "label": label}))
                    .collect::<Vec<_>>(),
            }))
        }
        "notifications.list" => {
            #[derive(Deserialize, Default)]
            struct P {
                limit: Option<u32>,
                before: Option<u64>,
                /// The ones the spam filter set aside, instead of the rest.
                #[serde(default)]
                filtered: bool,
            }
            let p: P = parse_or_default(params)?;
            let Some(account) = notify_account(app).await else {
                return Ok(json!([]));
            };
            let opener = notify_opener(app).await;
            let limit = p.limit.unwrap_or(100);
            let list = if p.filtered {
                app.notify_store.list_filtered(&account, limit, p.before)?
            } else {
                app.notify_store.list(&account, limit, p.before)?
            };
            Ok(json!(
                list.into_iter()
                    .map(|n| {
                        let url = notification_url(opener, &n);
                        let mut v = serde_json::to_value(&n).unwrap_or_default();
                        v["url"] = json!(url);
                        // For people without a name: an npub, not hex.
                        v["author_npub"] = json!(
                            PublicKey::from_hex(&n.n.author)
                                .ok()
                                .and_then(|pk| pk.to_bech32().ok())
                        );
                        v
                    })
                    .collect::<Vec<_>>()
            ))
        }
        "notifications.mark_read" => {
            if let Some(account) = notify_account(app).await {
                app.notify_store
                    .mark_read(&account, Timestamp::now().as_secs())?;
            }
            app.emit("unread", json!({"count": 0}));
            app.emit_state().await;
            Ok(json!({"ok": true}))
        }
        "notifications.clear" => {
            if let Some(account) = notify_account(app).await {
                app.notify_store.clear(&account)?;
            }
            app.emit_state().await;
            Ok(json!({"ok": true}))
        }
        "notifications.set_default_app" => {
            // Changes the desktop's default app for Nostr links, so only from
            // a signed-in connection (not in `open_method`), and only to an
            // installed app that handles them.
            let p: Id = parse(params)?;
            let picked = crate::handlers::set_default(&p.id).await?;
            let new = {
                let mut guard = app.config.write().await;
                let mut new = guard.clone();
                new.notifications.default_app = picked.id;
                new.notifications.client = opal_notify::links::DEFAULT_APP.into();
                new.save_to(&app.config_path)?;
                *guard = new.clone();
                new
            };
            app.emit_state().await;
            Ok(json!({"config": new, "default_app": default_app_status(app).await}))
        }
        "notifications.open" => {
            let p: Id = parse(params)?;
            let account = notify_account(app)
                .await
                .ok_or(anyhow!("notifications are off"))?;
            let n = app
                .notify_store
                .get(&account, &p.id)?
                .ok_or(anyhow!("no such notification"))?;
            let opener = notify_opener(app).await;
            let url = notification_url(opener, &n).ok_or(anyhow!("nothing to open"))?;
            crate::notify::open_url(&url);
            Ok(json!({"url": url}))
        }
        "notifications.block" => {
            let p: Pk = parse(params)?;
            let hex = p.pubkey()?.to_hex();
            {
                let mut cfg = app.config.write().await;
                if !cfg.notifications.blocked.contains(&hex) {
                    cfg.notifications.blocked.push(hex);
                }
                cfg.save_to(&app.config_path)?;
            }
            crate::modules::reconcile(app).await;
            Ok(json!({"ok": true}))
        }

        // Mute from a notification: a private entry on your NIP-51 list when
        // the key is here (the passphrase unlocks it if needed), Opal's own
        // block list otherwise.
        "notifications.mute" | "notifications.unmute" => {
            #[derive(Deserialize)]
            struct P {
                pubkey: String,
                passphrase: Option<Zeroizing<String>>,
            }
            let p: P = parse(params)?;
            let target = PublicKey::parse(&p.pubkey)?;
            let hex = target.to_hex();
            let mute = method == "notifications.mute";
            let handle = notify_handle(app).await;
            let blocked = app
                .config
                .read()
                .await
                .notifications
                .blocked
                .iter()
                .any(|b| PublicKey::parse(b).is_ok_and(|pk| pk == target));

            // Your Nostr mute list, when the engine has the key. Unmuting
            // always asks it (it reads the current list), unless the person
            // is only on Opal's own list.
            let mut list = "opal";
            let mut why: Option<String> = match &handle {
                None => Some("notifications are off".into()),
                Some(h) if !h.has_key() => {
                    Some("there's no key here to change your Nostr mute list".into())
                }
                Some(_) => None,
            };
            if let Some(handle) = handle.as_ref().filter(|h| h.has_key())
                && (mute || !blocked || handle.mutes().await.iter().any(|e| e.pubkey == hex))
            {
                let mut r = handle.set_muted(target, mute).await;
                if matches!(&r, Err(e) if e == opal_notify::MUTE_NEEDS_UNLOCK)
                    && let Some(pass) = &p.passphrase
                {
                    app.vault.unlock(pass).await?;
                    app.touch().await;
                    app.emit_state().await;
                    r = handle.set_muted(target, mute).await;
                }
                match r {
                    Ok(()) => list = "nostr",
                    // Asks for the passphrase, or may have been saved.
                    Err(e)
                        if !mute
                            || e == opal_notify::MUTE_NEEDS_UNLOCK
                            || e == opal_notify::MUTE_INTERRUPTED =>
                    {
                        return Err(anyhow!("{e}"));
                    }
                    // Nothing was published: muting locally loses nothing.
                    Err(e) => why = Some(e),
                }
            } else if !mute
                && let Some(handle) = &handle
                && handle.mutes().await.iter().any(|e| e.pubkey == hex)
            {
                return Err(anyhow!(
                    "they're on your Nostr mute list, which can only be changed with your key"
                ));
            }

            // Opal's own list: where mutes go otherwise, and where an unmute
            // also takes them off.
            let changed = {
                let mut cfg = app.config.write().await;
                let b = &mut cfg.notifications.blocked;
                let had = b
                    .iter()
                    .any(|x| PublicKey::parse(x).is_ok_and(|pk| pk == target));
                let changed = if mute && list == "opal" && !had {
                    b.push(hex.clone());
                    true
                } else if !mute && had {
                    b.retain(|x| !PublicKey::parse(x).is_ok_and(|pk| pk == target));
                    true
                } else {
                    false
                };
                if changed {
                    cfg.save_to(&app.config_path)?;
                }
                changed
            };
            if changed {
                if mute && let Some(account) = notify_account(app).await {
                    let _ = app.notify_store.remove_authors(&account, &[hex]);
                }
                crate::modules::reconcile(app).await;
            }
            Ok(json!({"ok": true, "list": list, "why": if list == "opal" { why } else { None }}))
        }
        // "Not spam": the filter leaves this person alone from now on (or,
        // with `undo`, judges them again).
        "notifications.not_spam" => {
            #[derive(Deserialize)]
            struct P {
                pubkey: String,
                #[serde(default)]
                undo: bool,
            }
            let p: P = parse(params)?;
            let target = PublicKey::parse(&p.pubkey)?;
            {
                let mut guard = app.config.write().await;
                let mut new = guard.clone();
                let list = &mut new.notifications.safelist;
                list.retain(|x| !PublicKey::parse(x).is_ok_and(|pk| pk == target));
                if !p.undo {
                    list.push(target.to_hex());
                }
                new.save_to(&app.config_path)?;
                *guard = new;
            }
            crate::modules::reconcile(app).await;
            Ok(json!({"ok": true}))
        }
        "notifications.safelist" => {
            let list = app.config.read().await.notifications.safelist.clone();
            Ok(json!(
                list.iter()
                    .rev()
                    .filter_map(|p| PublicKey::parse(p).ok())
                    .map(|pk| person(app, &pk.to_hex()))
                    .collect::<Vec<_>>()
            ))
        }
        "notifications.mutes" => {
            let mut out = Vec::new();
            if let Some(handle) = notify_handle(app).await {
                for e in handle.mutes().await {
                    out.push((e.pubkey, if e.private { "private" } else { "public" }));
                }
            }
            // Opal's own list grows at the end too: newest first.
            for b in app.config.read().await.notifications.blocked.iter().rev() {
                if let Ok(pk) = PublicKey::parse(b) {
                    let hex = pk.to_hex();
                    if !out.iter().any(|(p, _)| *p == hex) {
                        out.push((hex, "opal"));
                    }
                }
            }
            Ok(json!(
                out.into_iter()
                    .map(|(pubkey, list)| {
                        let mut v = person(app, &pubkey);
                        v["list"] = json!(list);
                        v
                    })
                    .collect::<Vec<_>>()
            ))
        }

        "kinds.label" => {
            #[derive(Deserialize)]
            struct P {
                kind: u16,
            }
            let p: P = parse(params)?;
            Ok(json!({"label": kinds::label(p.kind), "nip": kinds::nip_of(p.kind)}))
        }

        other => bail!("unknown method: {other}"),
    }
}

async fn accounts_add(app: &Arc<App>, peer: &Peer, params: Value) -> Result<Value> {
    #[derive(Deserialize)]
    struct P {
        /// nsec, hex, ncryptsec or recovery phrase; omit to generate a key.
        secret: Option<Zeroizing<String>>,
        /// The Opal passphrase (sets it if this is the first account).
        passphrase: Zeroizing<String>,
        nickname: Option<String>,
        ncryptsec_password: Option<Zeroizing<String>>,
        account_index: Option<u32>,
        mnemonic_passphrase: Option<Zeroizing<String>>,
    }
    let p: P = parse(params)?;
    let first = app.vault.accounts().await?.is_empty();
    if first {
        check_passphrase_strength(&p.passphrase)?;
    }
    let imported = p
        .secret
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let (keys, security) = match imported {
        None => (Keys::generate(), KeySecurity::Medium),
        // We can't know how an imported key was handled before.
        Some(secret) => (
            parse_secret(
                secret,
                ImportOptions {
                    ncryptsec_password: p.ncryptsec_password.as_ref().map(|s| s.as_str()),
                    account_index: p.account_index,
                    mnemonic_passphrase: p.mnemonic_passphrase.as_ref().map(|s| s.as_str()),
                },
            )?,
            KeySecurity::Unknown,
        ),
    };
    let pk = app
        .vault
        .add_account_with(keys, &p.passphrase, security)
        .await?;
    app.accounts
        .add(&pk, p.nickname.as_deref(), Timestamp::now().as_secs())?;
    if first && !app.vault.is_unlocked() {
        // Setting up the first account leaves the signer ready to use.
        app.vault.unlock(&p.passphrase).await?;
        app.touch().await;
    }
    let mut r = json!({"pubkey": pk.to_hex(), "npub": pk.to_bech32()?});
    if first {
        // Now that a passphrase exists, anything authorized while there
        // was nothing to protect — shown tokens and privileged
        // connections — loses its authority. The connection that just
        // created the account re-qualifies through the fresh token.
        let token = app.rotate_ui_token();
        peer.session.set_privileged(token.as_str());
        r["ui_token"] = json!(token.as_str());
    }
    crate::modules::reconcile(app).await;
    app.emit_state().await;
    let app2 = app.clone();
    tokio::spawn(async move { profiles::refresh(&app2, &[pk]).await });
    Ok(r)
}

/// nostrconnect relays must be proper TLS relays, not local or plain ones.
fn check_relays(uri: &NostrConnectUri) -> Result<()> {
    for r in &uri.relays {
        let u = url::Url::parse(r.as_str())?;
        let host = u.host_str().unwrap_or_default();
        let local = host == "localhost"
            || host.ends_with(".local")
            || host
                .parse::<std::net::IpAddr>()
                .map(|ip| {
                    ip.is_loopback()
                        || match ip {
                            std::net::IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
                            std::net::IpAddr::V6(v6) => v6.is_unique_local(),
                        }
                })
                .unwrap_or(false);
        if u.scheme() != "wss" || local {
            bail!("the app asked to use {r}; only public wss:// relays are allowed");
        }
    }
    Ok(())
}

async fn require_signer(app: &App) -> Result<()> {
    if app.config.read().await.modules.signer {
        Ok(())
    } else {
        bail!("the signer module is off (turn it on in Settings)")
    }
}

async fn status_account(app: &App) -> Option<String> {
    app.status
        .lock()
        .await
        .as_ref()
        .map(|(engine, _)| engine.account().to_hex())
}

/// Set or clear the manual status (running module, or just saved for later).
async fn set_manual(app: &Arc<App>, m: Option<opal_status::general::Manual>) -> Result<Value> {
    let guard = app.status.lock().await;
    match guard.as_ref() {
        Some((engine, _)) => engine.set_manual(m.clone()).await,
        None => app.status_store.set_manual(m.as_ref())?,
    }
    drop(guard);
    Ok(json!({"manual": m}))
}

async fn notify_account(app: &App) -> Option<String> {
    app.notify
        .lock()
        .await
        .as_ref()
        .map(|(engine, _)| engine.account().to_hex())
}

/// How notification links start, for the current settings.
async fn notify_opener(app: &App) -> opal_notify::links::Opener {
    let cfg = app.config.read().await.notifications.clone();
    crate::handlers::opener(&cfg).await
}

/// The installed Nostr apps and where "Default app" opens, for Settings.
async fn default_app_status(app: &App) -> Value {
    let picked = app.config.read().await.notifications.default_app.clone();
    let snap = crate::handlers::snapshot(&picked).await;
    json!({
        "apps": snap.apps,
        "picked": (!picked.is_empty()).then_some(picked),
        "opens_in": snap.opens_in.map(|(scheme, a)| json!({"id": a.id, "name": a.name, "scheme": scheme})),
    })
}

/// Where clicking a notification goes: the note itself for replies and
/// mentions, the note it is about for reactions, reposts and zaps.
fn notification_url(
    opener: opal_notify::links::Opener,
    n: &opal_notify::StoredNotification,
) -> Option<String> {
    use opal_notify::NotifType;
    let n2 = &n.n;
    match (n2.ntype, &n2.ref_id) {
        (NotifType::Dm, _) => None,
        (NotifType::Reply | NotifType::Mention, _) | (_, None) => opal_notify::links::event_link(
            opener,
            &n2.id,
            Some(&n2.author),
            Some(n2.kind),
            n2.relay.as_deref(),
        ),
        (_, Some(r)) => opal_notify::links::event_link(
            opener,
            r,
            n.ref_author.as_deref(),
            n.ref_kind,
            n2.relay.as_deref(),
        ),
    }
}

/// New passphrases guard every key against offline guessing (the keyring
/// itself has no password), so they must be strong, not just long.
fn check_passphrase_strength(p: &str) -> Result<()> {
    if p.chars().count() < 10 {
        bail!("use a passphrase of at least 10 characters");
    }
    let score = zxcvbn::zxcvbn(p, &[]).score();
    if (score as u8) < 3 {
        bail!("that passphrase is too easy to guess; try a few random words");
    }
    Ok(())
}

/// The paired app behind a token, if the token is good and the caller is
/// the program that paired.
fn local_app(app: &App, peer: &Peer, token: &str) -> Result<opal_signer::LocalAppRecord> {
    let paired = app
        .signer
        .local_app_by_token(token)
        .ok_or(anyhow!("not paired"))?;
    opal_signer::Signer::check_local_peer(&paired, peer.exe.as_deref(), peer.unit.as_deref())
        .map_err(|e| anyhow!(e))?;
    Ok(paired)
}

/// Actions that weaken protection need the Opal passphrase, so another
/// program running as you can't quietly do them through the socket.
async fn require_passphrase(app: &App, given: Option<&Zeroizing<String>>) -> Result<()> {
    match given {
        Some(p) if !p.is_empty() => {
            app.vault
                .verify_passphrase(p)
                .await
                .map_err(|_| anyhow!("wrong passphrase"))?;
            Ok(())
        }
        _ => Err(anyhow!("this change needs your Opal passphrase")),
    }
}

fn account_or_current(app: &App, given: Option<&str>) -> Result<PublicKey> {
    match given {
        Some(s) => Ok(PublicKey::parse(s)?),
        None => app
            .current_account()?
            .ok_or(anyhow!("add an account first")),
    }
}

fn store(app: &App) -> Result<&opal_signer::SignerStore> {
    app.signer.store().ok_or(anyhow!("no signer store"))
}

fn rules_json(app: &App, id: &str) -> Result<Value> {
    let rules = store(app)?.rules(id)?;
    Ok(json!(
        rules
            .into_iter()
            .map(|r| {
                let label = r.kind.map(kinds::label);
                let mut v = serde_json::to_value(&r).unwrap_or_default();
                v["kind_label"] = json!(label);
                v
            })
            .collect::<Vec<_>>()
    ))
}

fn describe_nostrconnect(u: &NostrConnectUri) -> Value {
    let perms: Vec<Value> = expand_perms(&u.perms)
        .into_iter()
        .map(|(m, k)| {
            json!({
                "perm": match k { Some(k) => format!("{m}:{k}"), None => m.to_string() },
                "method": m,
                "kind": k,
                "label": k.map(kinds::label),
            })
        })
        .collect();
    json!({
        "client": u.client.to_hex(),
        "name": u.name,
        "url": u.url,
        "image": u.image,
        "relays": u.relays.iter().map(|r| r.to_string()).collect::<Vec<_>>(),
        "perms": perms,
    })
}

fn merge(base: &mut Value, patch: Value) {
    match (base, patch) {
        (Value::Object(b), Value::Object(p)) => {
            for (k, v) in p {
                merge(b.entry(k).or_insert(Value::Null), v);
            }
        }
        (b, p) => *b = p,
    }
}

fn once() -> Remember {
    Remember::Once
}

#[derive(Deserialize)]
struct Passphrase {
    passphrase: Zeroizing<String>,
}

#[derive(Deserialize)]
struct Id {
    id: String,
}

#[derive(Deserialize)]
struct Input {
    input: String,
}

#[derive(Deserialize)]
struct Uri {
    uri: String,
}

#[derive(Deserialize)]
struct Pk {
    pubkey: String,
}

impl Pk {
    fn pubkey(&self) -> Result<PublicKey> {
        Ok(PublicKey::parse(&self.pubkey)?)
    }
}

/// Someone in a Settings list, with the profile Opal has for them.
fn person(app: &App, pubkey: &str) -> Value {
    let profile = app.notify_store.profile(pubkey).ok().flatten();
    let (name, picture) = profile
        .map(|(p, _)| (p.display_name.or(p.name), p.picture))
        .unwrap_or_default();
    let npub = PublicKey::from_hex(pubkey)
        .ok()
        .and_then(|pk| pk.to_bech32().ok());
    json!({"pubkey": pubkey, "npub": npub, "name": name, "picture": picture})
}

/// The running notification engine's mute handle.
async fn notify_handle(app: &App) -> Option<opal_notify::NotifyHandle> {
    app.notify.lock().await.as_ref().map(|(e, _)| e.handle())
}

fn parse<T: for<'de> Deserialize<'de>>(v: Value) -> Result<T> {
    serde_json::from_value(v).map_err(|e| anyhow!("bad params: {e}"))
}

fn parse_or_default<T: for<'de> Deserialize<'de> + Default>(v: Value) -> Result<T> {
    if v.is_null() {
        Ok(T::default())
    } else {
        parse(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::Options;
    use opal_core::db::Db;
    use opal_core::keystore::SecretStore;
    use opal_signer::PromptEvent;
    use std::path::PathBuf;

    const PW: &str = "pw";

    /// A daemon with one unlocked account, in memory; the signer module on,
    /// no relays.
    async fn test_app() -> (Arc<App>, PublicKey) {
        let mut config = Config::default();
        config.modules.signer = true;
        config.signer.relays = vec![];
        let app = App::new(Options {
            config,
            config_path: PathBuf::from("/nonexistent/opal.toml"),
            db: Db::open_in_memory().unwrap(),
            store: SecretStore::memory(),
            vault_log_n: Some(4),
        })
        .await
        .unwrap();
        let pk = app.vault.add_account(Keys::generate(), PW).await.unwrap();
        app.accounts.add(&pk, Some("Me"), 1).unwrap();
        app.accounts.set_current(&pk).unwrap();
        app.vault.unlock(PW).await.unwrap();
        (app, pk)
    }

    /// With notifications off there's no engine: mutes go to Opal's own
    /// list, and say why.
    #[tokio::test]
    async fn mutes_without_notifications_use_opals_list() {
        let (app, _) = test_app().await;
        let dir = std::env::temp_dir().join(format!("opal-mute-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let app = {
            let mut config = app.config.read().await.clone();
            config.modules.notifications = false;
            let a = App::new(Options {
                config,
                config_path: dir.join("opal.toml"),
                db: Db::open_in_memory().unwrap(),
                store: SecretStore::memory(),
                vault_log_n: Some(4),
            })
            .await
            .unwrap();
            Arc::new(a)
        };
        let them = Keys::generate().public_key();
        let r = call(
            &app,
            &ui(&app).await,
            "notifications.mute",
            json!({"pubkey": them.to_bech32().unwrap()}),
        )
        .await
        .unwrap();
        assert_eq!(r["list"], "opal");
        assert_eq!(r["why"], "notifications are off");
        assert_eq!(
            app.config.read().await.notifications.blocked,
            vec![them.to_hex()]
        );
        let list = call(&app, &ui(&app).await, "notifications.mutes", json!(null))
            .await
            .unwrap();
        assert_eq!(list[0]["pubkey"], them.to_hex());
        assert_eq!(list[0]["list"], "opal");

        // Muting twice doesn't add twice; unmuting takes it off.
        call(
            &app,
            &ui(&app).await,
            "notifications.mute",
            json!({"pubkey": them.to_hex()}),
        )
        .await
        .unwrap();
        assert_eq!(app.config.read().await.notifications.blocked.len(), 1);
        call(
            &app,
            &ui(&app).await,
            "notifications.unmute",
            json!({"pubkey": them.to_hex()}),
        )
        .await
        .unwrap();
        assert!(app.config.read().await.notifications.blocked.is_empty());

        // "Not spam" and its undo, once each however often it's pressed.
        for _ in 0..2 {
            let p = json!({"pubkey": them.to_hex()});
            call(&app, &ui(), "notifications.not_spam", p)
                .await
                .unwrap();
        }
        let list = call(&app, &ui(), "notifications.safelist", json!(null))
            .await
            .unwrap();
        assert_eq!(list.as_array().unwrap().len(), 1);
        assert_eq!(list[0]["pubkey"], them.to_hex());
        let p = json!({"pubkey": them.to_bech32().unwrap(), "undo": true});
        call(&app, &ui(), "notifications.not_spam", p)
            .await
            .unwrap();
        assert!(app.config.read().await.notifications.safelist.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn peer(exe: &str) -> Peer {
        Peer {
            uid: 1000,
            pid: Some(4242),
            exe: Some(PathBuf::from(exe)),
            unit: Some("peridot.service".into()),
            session: Default::default(),
        }
    }

    /// The shell after it showed the UI session token (any process may
    /// reach the socket; only a signed-in connection may do these things).
    async fn ui(app: &Arc<App>) -> Peer {
        let t = app.issue_ui_token().await;
        let p = Peer::default();
        p.session.set_privileged(t.as_str());
        p
    }

    /// The usual case: a service whose executable the sandbox can't read.
    fn unit_peer(unit: &str) -> Peer {
        Peer {
            uid: 1000,
            pid: Some(4242),
            exe: None,
            unit: Some(unit.into()),
            session: Default::default(),
        }
    }

    async fn call(app: &Arc<App>, peer: &Peer, method: &str, params: Value) -> Result<Value> {
        dispatch(app, peer, method, params).await
    }

    fn connect_params() -> Value {
        json!({"app": "peridot", "name": "Peridot", "kinds": [30078, 24242], "nip44": true})
    }

    /// The same app, also asking to send private messages.
    fn connect_params_dm() -> Value {
        let mut p = connect_params();
        p["dm"] = json!(true);
        p
    }

    async fn wait_for_offer(app: &Arc<App>) -> Value {
        for _ in 0..100 {
            let offers = call(app, &ui(&app).await, "app.offers", json!(null))
                .await
                .unwrap();
            if let Some(o) = offers.as_array().and_then(|a| a.first()) {
                return o.clone();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no offer appeared");
    }

    /// Run `app.connect` from `exe` and accept it with `grant`; returns the token.
    async fn pair(app: &Arc<App>, exe: &str, policy: &str, grant: Vec<&str>) -> String {
        pair_with(app, exe, policy, grant, connect_params()).await
    }

    /// `pair` with the app's own `app.connect` params.
    async fn pair_with(
        app: &Arc<App>,
        exe: &str,
        policy: &str,
        grant: Vec<&str>,
        params: Value,
    ) -> String {
        let connect = {
            let (app, peer) = (app.clone(), peer(exe));
            tokio::spawn(async move { call(&app, &peer, "app.connect", params).await })
        };
        let offer = wait_for_offer(app).await;
        assert_eq!(offer["type"], json!("local"));
        assert_eq!(offer["name"], json!("Peridot"));
        assert_eq!(offer["exe"], json!(exe));
        assert_eq!(offer["account_label"], json!("Me"));
        let accepted = call(
            app,
            &ui(&app).await,
            "app.accept",
            json!({"offer_id": offer["id"], "policy": policy, "grant": grant}),
        )
        .await
        .unwrap();
        assert_eq!(accepted["kind"], json!("local"));
        let result = connect.await.unwrap().unwrap();
        assert_eq!(result["pubkey"], accepted["account"]);
        result["token"].as_str().unwrap().to_string()
    }

    fn unsigned(pk: PublicKey, kind: u16) -> Value {
        json!(UnsignedEvent::new(
            pk,
            Timestamp::now(),
            nostr_sdk::prelude::Kind::from(kind),
            vec![],
            "x"
        ))
    }

    #[tokio::test]
    async fn the_bar_gets_the_identity_without_the_bunker_link() {
        let (app, _) = test_app().await;
        let uri = "bunker://0ad0?relay=wss%3A%2F%2Frelay.example.com&secret=c0ffee";
        app.config.write().await.identity.bunker_uri = Some(uri.to_string());

        // Every unprivileged read: the `status` method, the snapshot a
        // `subscribe` gets, and every `state` event.
        let s = call(&app, &Peer::default(), "status", json!(null))
            .await
            .unwrap();
        assert!(
            s["identity"].get("bunker_uri").is_none(),
            "the bunker link carries the secret that pairs it: {s}"
        );
        assert_eq!(
            s["identity"]["mode"],
            json!(app.config.read().await.identity.mode),
            "the bar still labels the profile"
        );

        // And the panel can still read it back after signing in.
        let c = call(&app, &ui(&app).await, "config.get", json!(null))
            .await
            .unwrap();
        assert_eq!(c["identity"]["bunker_uri"], json!(uri));
    }

    #[tokio::test]
    async fn app_connect_accept_then_sign_and_status() {
        let (app, pk) = test_app().await;
        let mut events = app.events.subscribe();
        let exe = "/home/me/.local/bin/peridotd";
        let token = pair(&app, exe, "manual", vec!["sign_event:30078"]).await;
        assert_eq!(token.len(), 64);
        let opened = events.recv().await.unwrap();
        assert_eq!(opened.event, "app_offer");
        assert_eq!(opened.data["type"], json!("local"));

        let signed = call(
            &app,
            &peer(exe),
            "app.sign",
            json!({"token": token, "event": unsigned(pk, 30078)}),
        )
        .await
        .unwrap();
        assert_eq!(signed["pubkey"], json!(pk.to_hex()));
        assert!(signed["sig"].is_string());

        let status = call(&app, &peer(exe), "app.status", json!({"token": token}))
            .await
            .unwrap();
        assert_eq!(status["pubkey"], json!(pk.to_hex()));
        assert_eq!(status["name"], json!("Peridot"));
        assert_eq!(status["policy"], json!("manual"));

        let apps = call(&app, &ui(&app).await, "apps.list", json!(null))
            .await
            .unwrap();
        assert_eq!(apps[0]["kind"], json!("local"));
        assert_eq!(apps[0]["exe"], json!(exe));
        let get = call(
            &app,
            &ui(&app).await,
            "apps.get",
            json!({"id": apps[0]["id"]}),
        )
        .await
        .unwrap();
        assert_eq!(get["rules"].as_array().unwrap().len(), 1);

        let activity = call(&app, &ui(&app).await, "activity.list", json!(null))
            .await
            .unwrap();
        assert_eq!(activity[0]["app_name"], json!("Peridot"));
    }

    #[tokio::test]
    async fn app_sign_refuses_wrong_token_undeclared_kind_and_other_peer() {
        let (app, pk) = test_app().await;
        let exe = "/home/me/.local/bin/peridotd";
        let token = pair(&app, exe, "basic", vec![]).await;
        let sign = |peer: Peer, token: String, kind: u16| {
            let app = app.clone();
            async move {
                call(
                    &app,
                    &peer,
                    "app.sign",
                    json!({"token": token, "event": unsigned(pk, kind)}),
                )
                .await
                .map_err(|e| e.to_string())
            }
        };
        assert_eq!(
            sign(peer(exe), "0".repeat(64), 30078).await.unwrap_err(),
            "not paired"
        );
        assert_eq!(
            sign(peer(exe), token.clone(), 1).await.unwrap_err(),
            "Peridot didn't declare kind 1 when it paired"
        );
        let err = sign(peer("/tmp/evil"), token.clone(), 30078)
            .await
            .unwrap_err();
        assert!(err.starts_with("paired with a different program"), "{err}");
        let err = sign(ui(&app).await, token.clone(), 30078)
            .await
            .unwrap_err();
        assert!(err.starts_with("paired with a different program"), "{err}");
        let err = sign(unit_peer("peridot.service"), token.clone(), 30078)
            .await
            .unwrap_err();
        assert!(err.starts_with("paired with a different program"), "{err}");

        // Encryption goes to its own account unless it asked to send private
        // messages; this pairing didn't.
        let other = Keys::generate().public_key().to_hex();
        let err = call(
            &app,
            &peer(exe),
            "app.nip44",
            json!({"token": token, "op": "encrypt", "content": "x", "pubkey": other}),
        )
        .await
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "Peridot didn't ask to send private messages when it paired"
        );
    }

    #[tokio::test]
    async fn app_nip44_with_dm_encrypts_to_a_peer_but_never_decrypts_one() {
        let (app, pk) = test_app().await;
        let exe = "/home/me/.local/bin/peridotd";
        let token = pair_with(
            &app,
            exe,
            "basic",
            vec!["nip44_encrypt"],
            connect_params_dm(),
        )
        .await;
        let apps = call(&app, &ui(&app).await, "apps.list", json!(null))
            .await
            .unwrap();
        assert_eq!(apps[0]["dm"], json!(true));
        assert_eq!(apps[0]["nip44"], json!(true));
        let nip44 = |op: &str, content: String, pubkey: Option<String>| {
            let (app, token) = (app.clone(), token.clone());
            let mut params = json!({"token": token, "op": op, "content": content});
            if let Some(pk) = pubkey {
                params["pubkey"] = json!(pk);
            }
            async move {
                call(&app, &peer(exe), "app.nip44", params)
                    .await
                    .map_err(|e| e.to_string())
            }
        };

        let recipient = Keys::generate();
        let out = nip44(
            "encrypt",
            "hello".into(),
            Some(recipient.public_key().to_hex()),
        )
        .await
        .unwrap();
        let cipher = out["content"].as_str().unwrap();
        assert_eq!(
            nostr_sdk::prelude::nip44::decrypt(recipient.secret_key(), &pk, cipher).unwrap(),
            "hello"
        );

        let reply = nostr_sdk::prelude::nip44::encrypt(
            recipient.secret_key(),
            &pk,
            "hi back",
            nostr_sdk::prelude::nip44::Version::V2,
        )
        .unwrap();
        assert_eq!(
            nip44("decrypt", reply, Some(recipient.public_key().to_hex()))
                .await
                .unwrap_err(),
            "local apps only decrypt their own data"
        );
        assert_eq!(
            nip44("encrypt", "x".into(), Some("zz".into()))
                .await
                .unwrap_err(),
            "bad pubkey"
        );

        // Naming its own account is the same as leaving it out.
        let own = nip44("encrypt", "mine".into(), Some(pk.to_hex()))
            .await
            .unwrap();
        let own = own["content"].as_str().unwrap().to_string();
        // Decrypting its own data still asks, as before.
        let mut rx = app.prompts.subscribe();
        let answerer = {
            let app = app.clone();
            tokio::spawn(async move {
                while let Ok(ev) = rx.recv().await {
                    if let PromptEvent::Opened { prompt } = ev {
                        assert_eq!(prompt.request.method, Method::Nip44Decrypt);
                        call(
                            &app,
                            &ui(&app).await,
                            "prompts.answer",
                            json!({"id": prompt.id, "allow": true}),
                        )
                        .await
                        .unwrap();
                        return true;
                    }
                }
                false
            })
        };
        let plain = nip44("decrypt", own, None).await.unwrap();
        assert_eq!(plain["content"], json!("mine"));
        assert!(answerer.await.unwrap(), "a prompt was shown");
    }

    #[tokio::test]
    async fn a_service_pairs_by_its_unit_when_its_exe_is_unreadable() {
        let (app, pk) = test_app().await;
        let connect = {
            let (app, peer) = (app.clone(), unit_peer("peridot.service"));
            tokio::spawn(async move { call(&app, &peer, "app.connect", connect_params()).await })
        };
        let offer = wait_for_offer(&app).await;
        assert!(offer["exe"].is_null());
        assert_eq!(offer["unit"], json!("peridot.service"));
        call(
            &app,
            &ui(&app).await,
            "app.accept",
            json!({"offer_id": offer["id"], "policy": "basic", "grant": ["sign_event:30078"]}),
        )
        .await
        .unwrap();
        let token = connect.await.unwrap().unwrap()["token"]
            .as_str()
            .unwrap()
            .to_string();
        let ok = call(
            &app,
            &unit_peer("peridot.service"),
            "app.sign",
            json!({"token": token, "event": unsigned(pk, 30078)}),
        )
        .await;
        assert!(ok.is_ok(), "{ok:?}");
        let err = call(
            &app,
            &unit_peer("evil.service"),
            "app.sign",
            json!({"token": token, "event": unsigned(pk, 30078)}),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("peridot.service"), "{err}");
        let apps = call(&app, &ui(&app).await, "apps.list", json!(null))
            .await
            .unwrap();
        assert_eq!(apps[0]["unit"], json!("peridot.service"));
    }

    #[tokio::test]
    async fn app_reject_yields_declined_and_clears_the_offer() {
        let (app, _) = test_app().await;
        let connect = {
            let (app, peer) = (app.clone(), peer("/x/peridotd"));
            tokio::spawn(async move { call(&app, &peer, "app.connect", connect_params()).await })
        };
        let offer = wait_for_offer(&app).await;
        // The same program can't queue a second request meanwhile.
        let err = call(&app, &peer("/x/peridotd"), "app.connect", connect_params())
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "that app is already waiting for your approval"
        );
        let r = call(
            &app,
            &ui(&app).await,
            "app.reject",
            json!({"id": offer["id"]}),
        )
        .await
        .unwrap();
        assert_eq!(r["removed"], json!(true));
        assert_eq!(connect.await.unwrap().unwrap_err().to_string(), "declined");
        let offers = call(&app, &ui(&app).await, "app.offers", json!(null))
            .await
            .unwrap();
        assert!(offers.as_array().unwrap().is_empty());
        assert!(
            call(&app, &ui(&app).await, "apps.list", json!(null))
                .await
                .unwrap()
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn app_connect_validates_its_params() {
        let (app, _) = test_app().await;
        for (params, msg) in [
            (
                json!({"app": "Peridot", "name": "P", "kinds": [1]}),
                "app must be",
            ),
            (
                json!({"app": "peridot", "name": "  ", "kinds": [1]}),
                "name required",
            ),
            (
                json!({"app": "peridot", "name": "P"}),
                "declare at least one kind",
            ),
            (
                json!({"app": "peridot", "name": "P", "kinds": [1], "pubkey": Keys::generate().public_key().to_hex()}),
                "unknown account",
            ),
        ] {
            let err = call(&app, &peer("/x"), "app.connect", params)
                .await
                .unwrap_err();
            assert!(err.to_string().starts_with(msg), "{err}");
        }
    }

    #[tokio::test]
    async fn revoke_via_apps_remove_makes_status_not_paired() {
        let (app, _) = test_app().await;
        let exe = "/x/peridotd";
        let token = pair(&app, exe, "basic", vec![]).await;
        let apps = call(&app, &ui(&app).await, "apps.list", json!(null))
            .await
            .unwrap();
        let r = call(
            &app,
            &ui(&app).await,
            "apps.remove",
            json!({"id": apps[0]["id"]}),
        )
        .await
        .unwrap();
        assert_eq!(r["removed"], json!(true));
        let err = call(&app, &peer(exe), "app.status", json!({"token": token}))
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "not paired");
    }

    #[tokio::test]
    async fn apps_update_renames_without_a_passphrase_but_needs_the_ui_session() {
        let (app, _) = test_app().await;
        let exe = "/x/peridotd";
        let _token = pair(&app, exe, "basic", vec![]).await;
        // A bunker connection too: a remote app is stored differently from
        // a local one, and both go through this method.
        let remote = call(
            &app,
            &ui(&app).await,
            "apps.create_bunker",
            json!({"name": "Peridot Remote"}),
        )
        .await
        .unwrap();
        let remote_id = remote["app"]["id"].as_str().unwrap().to_string();
        let local_id = call(&app, &ui(&app).await, "apps.list", json!(null))
            .await
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["kind"] == json!("local"))
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // Privileged: a connection that hasn't shown the UI token can't
        // rename, even though a name alone needs no passphrase.
        for id in [local_id.clone(), remote_id.clone()] {
            let err = call(
                &app,
                &Peer::default(),
                "apps.update",
                json!({"id": id, "name": "Nope"}),
            )
            .await
            .unwrap_err()
            .to_string();
            assert_eq!(err, NEEDS_UI, "{id}");
        }

        // A name alone changes the display name and nothing else.
        for id in [local_id.clone(), remote_id.clone()] {
            let before = call(&app, &ui(&app).await, "apps.get", json!({"id": id}))
                .await
                .unwrap()["app"]["policy"]
                .clone();
            let r = call(
                &app,
                &ui(&app).await,
                "apps.update",
                json!({"id": id, "name": "Renamed"}),
            )
            .await
            .unwrap();
            assert_eq!(r["display_name"], json!("Renamed"));
            assert_eq!(r["policy"], before);
        }

        // Full trust still asks for the passphrase.
        let err = call(
            &app,
            &ui(&app).await,
            "apps.update",
            json!({"id": local_id, "policy": "full-trust"}),
        )
        .await
        .unwrap_err()
        .to_string();
        assert_eq!(err, "this change needs your Opal passphrase");
    }

    #[tokio::test]
    async fn sensitive_kind_prompts_through_the_prompt_hub() {
        let (app, pk) = test_app().await;
        let exe = "/x/peridotd";
        let token = pair(&app, exe, "basic", vec![]).await;
        // Answer the Blossom prompt like the overlay would.
        let mut rx = app.prompts.subscribe();
        let answerer = {
            let app = app.clone();
            tokio::spawn(async move {
                while let Ok(ev) = rx.recv().await {
                    if let PromptEvent::Opened { prompt } = ev {
                        assert_eq!(prompt.request.app_name, "Peridot");
                        assert_eq!(prompt.request.kind, Some(24242));
                        call(
                            &app,
                            &ui(&app).await,
                            "prompts.answer",
                            json!({"id": prompt.id, "allow": true}),
                        )
                        .await
                        .unwrap();
                        return true;
                    }
                }
                false
            })
        };
        let signed = call(
            &app,
            &peer(exe),
            "app.sign",
            json!({"token": token, "event": unsigned(pk, 24242)}),
        )
        .await
        .unwrap();
        assert!(signed["sig"].is_string());
        assert!(answerer.await.unwrap(), "a prompt was shown");
        let activity = call(&app, &ui(&app).await, "activity.list", json!(null))
            .await
            .unwrap();
        assert_eq!(activity[0]["source"], json!("user"));
        assert_eq!(activity[0]["kind"], json!(24242));
    }

    #[tokio::test]
    async fn allowing_a_sensitive_kind_past_an_hour_needs_the_passphrase() {
        let (app, pk) = test_app().await;
        let exe = "/x/peridotd";
        let token = pair(&app, exe, "basic", vec![]).await;
        let mut rx = app.prompts.subscribe();
        let answerer = {
            let app = app.clone();
            tokio::spawn(async move {
                let Ok(PromptEvent::Opened { prompt }) = rx.recv().await else {
                    panic!("no prompt");
                };
                assert!(prompt.sensitive);
                let answer = |extra: Value| {
                    let mut p = json!({"id": prompt.id, "allow": true});
                    p.as_object_mut()
                        .unwrap()
                        .extend(extra.as_object().unwrap().clone());
                    p
                };
                // Past an hour: refused without the passphrase or with a
                // wrong one, and the request keeps waiting.
                for remember in ["1d", "1w", "always"] {
                    let err = call(
                        &app,
                        &ui(&app).await,
                        "prompts.answer",
                        answer(json!({"remember": remember})),
                    )
                    .await
                    .unwrap_err();
                    assert_eq!(
                        err.to_string(),
                        "this change needs your Opal passphrase",
                        "{remember}"
                    );
                }
                let err = call(
                    &app,
                    &ui(&app).await,
                    "prompts.answer",
                    answer(json!({"remember": "always", "passphrase": "nope"})),
                )
                .await
                .unwrap_err();
                assert_eq!(err.to_string(), "wrong passphrase");
                assert_eq!(app.prompts.pending().len(), 1, "still waiting");
                let r = call(
                    &app,
                    &ui(&app).await,
                    "prompts.answer",
                    answer(json!({"remember": "always", "passphrase": PW})),
                )
                .await
                .unwrap();
                assert_eq!(r["answered"], json!(true));
            })
        };
        let who = peer(exe);
        let sign = || {
            call(
                &app,
                &who,
                "app.sign",
                json!({"token": token, "event": unsigned(pk, 24242)}),
            )
        };
        sign().await.unwrap();
        answerer.await.unwrap();
        // Saved without an expiry, for that kind only; the next one is
        // signed without asking.
        let apps = call(&app, &ui(&app).await, "apps.list", json!(null))
            .await
            .unwrap();
        let detail = call(
            &app,
            &ui(&app).await,
            "apps.get",
            json!({"id": apps[0]["id"]}),
        )
        .await
        .unwrap();
        let rules = detail["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert_eq!(rules[0]["kind"], json!(24242));
        assert_eq!(rules[0]["allow"], json!(true));
        assert_eq!(rules[0]["until"], Value::Null);
        sign().await.unwrap();
        let activity = call(&app, &ui(&app).await, "activity.list", json!(null))
            .await
            .unwrap();
        assert_eq!(activity[0]["source"], json!("rule"));
    }

    /// Editing an app's rules is no way around the passphrase the request
    /// dialog asks for.
    #[tokio::test]
    async fn saving_a_sensitive_rule_past_an_hour_needs_the_passphrase() {
        let (app, _) = test_app().await;
        pair(&app, "/x/peridotd", "basic", vec![]).await;
        let apps = call(&app, &ui(), "apps.list", json!(null)).await.unwrap();
        let id = apps[0]["id"].clone();
        let set = |method: &str, kind: Option<u16>, extra: Value| {
            let mut p = json!({"id": id, "method": method, "kind": kind, "allow": true});
            p.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let app = app.clone();
            async move { call(&app, &ui(), "apps.set_rule", p).await }
        };
        for remember in ["1d", "1w", "always"] {
            // A sensitive kind, and every kind at once.
            for (method, kind) in [("sign_event", Some(24242)), ("sign_event", None)] {
                let err = set(method, kind, json!({"remember": remember}))
                    .await
                    .unwrap_err();
                assert_eq!(
                    err.to_string(),
                    "this change needs your Opal passphrase",
                    "{method} {kind:?} {remember}"
                );
            }
        }
        let detail = call(&app, &ui(), "apps.get", json!({"id": id}))
            .await
            .unwrap();
        assert_eq!(detail["rules"], json!([]), "nothing was saved");
        set("sign_event", Some(24242), json!({"remember": "1h"}))
            .await
            .unwrap();
        set("sign_event", Some(1), json!({"remember": "1w"}))
            .await
            .unwrap();
        set(
            "sign_event",
            Some(24242),
            json!({"remember": "1w", "passphrase": PW}),
        )
        .await
        .unwrap();
        set(
            "sign_event",
            Some(24242),
            json!({"remember": "1w", "allow": false}),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn short_answers_and_denials_need_no_passphrase() {
        let exe = "/x/peridotd";
        let kind = 24242;
        for answer in [
            json!({"allow": true, "remember": "1h"}),
            json!({"allow": false, "remember": "always"}),
        ] {
            let (app, pk) = test_app().await;
            let token = pair(&app, exe, "basic", vec![]).await;
            let mut rx = app.prompts.subscribe();
            let answerer = {
                let app = app.clone();
                tokio::spawn(async move {
                    let Ok(PromptEvent::Opened { prompt }) = rx.recv().await else {
                        panic!("no prompt");
                    };
                    let mut p = answer;
                    p["id"] = json!(prompt.id);
                    call(&app, &ui(&app).await, "prompts.answer", p)
                        .await
                        .unwrap()
                })
            };
            let _ = call(
                &app,
                &peer(exe),
                "app.sign",
                json!({"token": token, "event": unsigned(pk, kind)}),
            )
            .await;
            assert_eq!(answerer.await.unwrap()["answered"], json!(true));
        }
    }

    #[tokio::test]
    async fn locked_daemon_refuses_local_requests_at_once() {
        let (app, pk) = test_app().await;
        let exe = "/x/peridotd";
        let token = pair(&app, exe, "basic", vec!["sign_event:30078"]).await;
        app.lock("test").await;
        let err = call(
            &app,
            &peer(exe),
            "app.sign",
            json!({"token": token, "event": unsigned(pk, 30078)}),
        )
        .await
        .unwrap_err();
        assert_eq!(err.to_string(), "Opal is locked");
    }

    #[tokio::test]
    async fn default_app_must_be_an_installed_nostr_app() {
        let (app, _) = test_app().await;
        for id in ["not-installed-anywhere.desktop", "", "../../evil.desktop"] {
            let err = call(
                &app,
                &ui(&app).await,
                "notifications.set_default_app",
                json!({"id": id}),
            )
            .await
            .unwrap_err();
            assert_eq!(err.to_string(), "that app doesn't open Nostr links", "{id}");
        }
        let cfg = app.config.read().await.notifications.clone();
        assert!(cfg.default_app.is_empty());
        assert_ne!(cfg.client, opal_notify::links::DEFAULT_APP);
    }

    #[tokio::test]
    async fn privileged_methods_need_the_ui_session() {
        let (app, pk) = test_app().await;
        let stranger = Peer::default();
        for (m, p) in [
            ("prompts.list", json!(null)),
            ("prompts.answer", json!({"id": "x", "allow": true})),
            ("nostrconnect.accept", json!({"uri": "nostrconnect://x"})),
            ("app.accept", json!({"offer_id": "x"})),
            (
                "apps.set_rule",
                json!({"id": "x", "method": "sign_event", "allow": true, "remember": "1h"}),
            ),
            ("apps.list", json!(null)),
            ("activity.list", json!(null)),
            ("config.set", json!({})),
            (
                "notifications.set_default_app",
                json!({"id": "chromium.desktop"}),
            ),
            (
                "notifications.mute",
                json!({"pubkey": "3f770d65d3a764a9c5cb503ae123e62ec7598ad035d836e2a810f3877a745b24"}),
            ),
            (
                "notifications.unmute",
                json!({"pubkey": "3f770d65d3a764a9c5cb503ae123e62ec7598ad035d836e2a810f3877a745b24"}),
            ),
            ("notifications.mutes", json!(null)),
            (
                "notifications.not_spam",
                json!({"pubkey": "3f770d65d3a764a9c5cb503ae123e62ec7598ad035d836e2a810f3877a745b24"}),
            ),
            ("notifications.safelist", json!(null)),
        ] {
            let err = call(&app, &stranger, m, p).await.unwrap_err().to_string();
            assert_eq!(err, NEEDS_UI, "{m}");
        }
        // A wrong or made-up token changes nothing.
        let err = call(
            &app,
            &stranger,
            "apps.list",
            json!({"ui_token": "0".repeat(64)}),
        )
        .await
        .unwrap_err();
        assert_eq!(err.to_string(), NEEDS_UI);
        assert!(!app.session_privileged(&stranger.session));
        // The wrong passphrase gives no token.
        assert!(
            call(
                &app,
                &stranger,
                "authenticate",
                json!({"passphrase": "nope"})
            )
            .await
            .is_err()
        );
        // The right one does, and it works from any connection that shows it.
        let token = call(&app, &stranger, "authenticate", json!({"passphrase": PW}))
            .await
            .unwrap()["ui_token"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(token.len(), 64);
        assert!(
            app.session_privileged(&stranger.session),
            "proving the passphrase signs the connection in"
        );
        let other = Peer::default();
        assert!(
            call(&app, &other, "apps.list", json!({"ui_token": token}))
                .await
                .is_ok()
        );
        assert!(app.session_privileged(&other.session));
        // The open methods never needed it.
        assert!(
            call(&app, &Peer::default(), "status", json!(null))
                .await
                .is_ok()
        );
        assert!(
            call(&app, &Peer::default(), "accounts.list", json!(null))
                .await
                .is_ok()
        );
        let _ = pk;
    }

    #[tokio::test]
    async fn unlock_hands_the_ui_token_to_the_unlocking_connection() {
        let (app, _) = test_app().await;
        app.lock("test").await;
        let shell = Peer::default();
        let r = call(&app, &shell, "unlock", json!({"passphrase": PW}))
            .await
            .unwrap();
        assert_eq!(r["locked"], json!(false));
        assert_eq!(r["ui_token"].as_str().map(str::len), Some(64));
        assert!(app.session_privileged(&shell.session));
        assert!(
            call(&app, &shell, "prompts.list", json!(null))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn nothing_to_protect_yet_means_no_sign_in() {
        let mut config = Config::default();
        config.modules.signer = true;
        config.signer.relays = vec![];
        let app = App::new(Options {
            config,
            config_path: PathBuf::from("/nonexistent/opal.toml"),
            db: Db::open_in_memory().unwrap(),
            store: SecretStore::memory(),
            vault_log_n: Some(4),
        })
        .await
        .unwrap();
        // First-run setup happens before any passphrase exists.
        assert!(
            call(&app, &Peer::default(), "apps.list", json!(null))
                .await
                .is_ok()
        );
        assert!(
            call(&app, &Peer::default(), "config.get", json!(null))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn setup_revokes_authority_granted_before_a_passphrase_existed() {
        let mut config = Config::default();
        config.modules.signer = true;
        config.signer.relays = vec![];
        let app = App::new(Options {
            config,
            config_path: PathBuf::from("/nonexistent/opal.toml"),
            db: Db::open_in_memory().unwrap(),
            store: SecretStore::memory(),
            vault_log_n: Some(4),
        })
        .await
        .unwrap();

        // Before setup there is nothing to protect, so the socket is
        // open and a connection can show the UI token as it pleases.
        let stranger = Peer::default();
        let old = app.issue_ui_token().await.as_str().to_owned();
        stranger.session.set_privileged(&old);
        assert!(app.session_privileged(&stranger.session));
        assert!(
            call(&app, &stranger, "apps.list", json!(null))
                .await
                .is_ok()
        );

        // The first account is created over its own connection.
        let shell = Peer::default();
        let r = call(
            &app,
            &shell,
            "accounts.add",
            json!({"passphrase": "Xk9#mP2$vL8!nQ4&rT7"}),
        )
        .await
        .unwrap();

        // What the stranger held — the shown token and its privileged
        // session — stops working the moment a passphrase exists.
        assert!(!app.ui_token_ok(&old).await);
        assert!(!app.session_privileged(&stranger.session));
        assert_eq!(
            call(&app, &stranger, "apps.list", json!(null))
                .await
                .unwrap_err()
                .to_string(),
            NEEDS_UI
        );

        // The creating connection re-qualifies through the fresh token
        // handed back in the response.
        let fresh = r["ui_token"].as_str().unwrap();
        assert_ne!(fresh, old);
        assert!(app.ui_token_ok(fresh).await);
        assert!(app.session_privileged(&shell.session));
        assert!(call(&app, &shell, "apps.list", json!(null)).await.is_ok());
    }

    #[tokio::test]
    async fn events_are_redacted_until_the_connection_signs_in() {
        use opal_kit::ipc::Service;
        let (app, _) = test_app().await;
        let stranger = Peer::default();
        let ev = |name: &str| opal_core::ipc::IpcEvent {
            event: name.into(),
            data: json!({"secret": 1}),
        };
        assert!(app.filter_event(&stranger, &ev("prompt")).is_none());
        assert!(app.filter_event(&stranger, &ev("notify")).is_none());
        assert!(
            app.filter_event(&stranger, &ev("nostrconnect_offer"))
                .is_none()
        );
        assert!(app.filter_event(&stranger, &ev("signer")).is_none());
        assert!(app.filter_event(&stranger, &ev("state")).is_some());
        assert!(app.filter_event(&stranger, &ev("pending")).is_some());
        assert!(app.filter_event(&stranger, &ev("unread")).is_some());
        stranger
            .session
            .set_privileged(app.issue_ui_token().await.as_str());
        assert!(app.filter_event(&stranger, &ev("prompt")).is_some());
    }

    #[test]
    fn merge_is_deep() {
        let mut base = json!({"modules": {"signer": true, "status": false}, "x": 1});
        merge(&mut base, json!({"modules": {"status": true}}));
        assert_eq!(
            base,
            json!({"modules": {"signer": true, "status": true}, "x": 1})
        );
    }
}
