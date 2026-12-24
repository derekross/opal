import QtQuick
import Quickshell
import Quickshell.Io

// One connection to opald for the whole shell. The bar widget (one per
// monitor) and the approval overlay read state from here and send requests
// through call().
Item {
  id: root

  // Injected by omarchy-shell.
  property var shell: null
  property var manifest: null

  readonly property string pluginId: (manifest && manifest.id) || "derekross.opal"
  readonly property string socketPath: Quickshell.env("XDG_RUNTIME_DIR") + "/opal.sock"

  // Our own record of the link: Socket.connected is also the *requested*
  // state, so it can read true after a failed attempt.
  property bool linked: false
  // opald is up but waiting for the Secret Service collection to be
  // unlocked; it answers nothing else until then (keyring_wait.rs).
  readonly property bool keyringLocked: linked && status.keyring_locked === true
  readonly property bool connected: linked && !keyringLocked
  property bool everConnected: false

  // Daemon state (see opald `status`).
  property var status: ({})
  readonly property bool locked: status.locked !== false
  readonly property bool hasAccounts: status.has_accounts === true
  // The daemon couldn't read the keyring: the accounts it lists come from its
  // own database, and nothing that needs a key can work. Kept separate from
  // "no accounts" so the panel can say which one it is.
  readonly property bool keyringOk: status.keyring_ok !== false
  readonly property var identity: status.identity || ({})
  readonly property bool readOnly: identity.mode === "read-only" && !!identity.npub
  // Something to show: a local key, or an npub being watched.
  readonly property bool configured: hasAccounts || readOnly
  readonly property bool online: status.online !== false
  readonly property var accounts: status.accounts || []
  readonly property var currentAccount: {
    for (var i = 0; i < accounts.length; i++) if (accounts[i].current) return accounts[i]
    return accounts.length > 0 ? accounts[0] : null
  }

  property var apps: []
  property var notifications: []
  property var statusInfo: ({})
  property var plays: []
  property var playStats: ({})
  // Something can sign: a key in Opal, or a connected external signer.
  // Watching someone is read-only, so nothing that writes is offered then.
  // A keyring that can't be read leaves the keys unusable, listed or not.
  readonly property bool canSign: keyringOk && ((identity.mode === "external" && !!identity.npub)
    || (identity.mode !== "read-only" && identity.mode !== "external" && hasAccounts))
  // DMs can only be read with the key of the profile in use stored in Opal
  // (not a read-only profile, not an external signer).
  readonly property bool canReadDms: hasAccounts && !readOnly && identity.mode !== "external"
  readonly property bool signerOn: !status.modules || status.modules.signer !== false
  readonly property bool statusOn: canSign && !!status.modules && status.modules.status === true
  property var notifyStatus: ({})
  readonly property int unread: status.unread_notifications || 0
  readonly property bool notificationsOn: !!status.modules && status.modules.notifications === true
  property var prompts: []
  property var offers: []
  property var activity: []
  property var stats: ({})
  property var config: ({})
  // An app is waiting for an unlock (cleared once unlocked).
  property var unlockRequest: null
  // The UI session token opald hands out when the passphrase is verified
  // (by unlock, or by signing in after the shell restarted). Kept in memory
  // only and sent with every request; without it the daemon answers only
  // the bar's counts, because any program running as you can reach it.
  property string uiToken: ""
  readonly property bool signedIn: uiToken !== ""
  // Unlocked, but this shell hasn't proven the passphrase yet.
  readonly property bool needSignIn: hasAccounts && !locked && !signedIn
  onUiTokenChanged: if (uiToken !== "") refreshAll()
  // The last bunker URI created from the panel, shown until dismissed.
  property var lastBunker: null

  readonly property int attentionCount: (signerOn ? prompts.length + offers.length : 0) + (unlockRequest && locked ? 1 : 0)

  signal message(string text, bool isError)
  signal panelToggleRequested()
  signal tabRequested(string name)

  property int _nextId: 1
  property var _callbacks: ({})

  function call(method, params, done) {
    if (!root.linked) {
      if (done) done("Opal isn't running", null)
      return
    }
    var id = _nextId++
    if (done) _callbacks[id] = done
    var sock = root.sock
    if (!sock || !root.linked) {
      if (done) done("Opal isn't connected yet", null)
      return
    }
    var p = params === undefined ? null : params
    if (root.uiToken !== "" && (p === null || (typeof p === "object" && !Array.isArray(p)))) {
      p = Object.assign({}, p || {})
      if (p.ui_token === undefined) p.ui_token = root.uiToken
    }
    sock.write(JSON.stringify({ id: id, method: method, params: p }) + "\n")
    sock.flush()
  }

  // Prove the passphrase without unlocking (the shell restarted while Opal
  // was unlocked, say). unlock() hands the token out too.
  function signIn(passphrase, done) {
    call("authenticate", { passphrase: passphrase }, function(err, r) {
      if (!err && r && r.ui_token) root.uiToken = r.ui_token
      if (done) done(err)
    })
  }

  // A change the daemon only makes with the Opal passphrase (full trust,
  // turning auto-lock off, removing an account…). The panel shows a card
  // asking for it, then retries with it.
  property var guarded: null
  property string guardError: ""
  // The card's request is on its way (a mute can take a while).
  property bool guardBusy: false

  function runGuarded(method, params, onOk, why, onErr) {
    call(method, params, function(err, result) {
      if (!err) { if (onOk) onOk(result); return }
      if (err.indexOf("passphrase") !== -1) {
        root.setGuarded({ method: method, params: params || {}, onOk: onOk, onCancel: onErr,
          why: why || "Confirm with your Opal passphrase" })
      } else {
        root.message(err, true)
        if (onErr) onErr()
      }
    })
  }

  // A card stays up for a retry while it's the one showing. Once replaced
  // or dismissed, its request still finishes; a failure then ends in a
  // toast and its onCancel.
  function confirmGuarded(passphrase) {
    var g = guarded
    if (!g || g.inFlight) return
    g.inFlight = true
    root.guardBusy = true
    var fail = function(err) {
      g.inFlight = false
      if (root.guarded === g) { root.guardBusy = false; root.guardError = err; return }
      root.message(err, true)
      if (g.onCancel) g.onCancel()
    }
    // The same passphrase signs this shell in, if it hasn't yet.
    signIn(passphrase, function(err) {
      if (err) { fail(err); return }
      var p = Object.assign({}, g.params)
      p.passphrase = passphrase
      call(g.method, p, function(err2, result) {
        if (err2) { fail(err2); return }
        g.inFlight = false
        if (root.guarded === g) { root.guarded = null; root.guardError = ""; root.guardBusy = false }
        if (g.onOk) g.onOk(result)
      })
    })
  }

  // One card at a time: a new request replaces the one showing, which is
  // cancelled unless its request is already on its way.
  function setGuarded(g) {
    var old = guarded
    guardError = ""
    guardBusy = false
    guarded = g
    if (old && !old.inFlight && old.onCancel) old.onCancel()
  }

  function cancelGuarded() {
    var g = guarded
    guarded = null
    guardError = ""
    guardBusy = false
    if (g && !g.inFlight && g.onCancel) g.onCancel()
  }

  // A picture someone else chose (a profile picture, album art), as a small
  // PNG the daemon made: done(path), or done("") if there isn't one. Asked
  // once per URL; a failed call (not signed in yet, say) is asked again.
  property var _thumbs: ({})
  property var _thumbWaiters: ({})

  function thumbnail(url, done) {
    if (url in _thumbs) { done(_thumbs[url]); return }
    if (_thumbWaiters[url]) { _thumbWaiters[url].push(done); return }
    _thumbWaiters[url] = [done]
    call("image.thumbnail", { url: url }, function(err, r) {
      var path = !err && r && r.path ? r.path : ""
      if (!err) _thumbs[url] = path
      var waiting = _thumbWaiters[url] || []
      delete _thumbWaiters[url]
      for (var i = 0; i < waiting.length; i++) waiting[i](path)
    })
  }

  // The file went (the cache was pruned): ask again next time.
  function forgetThumbnail(url) { delete _thumbs[url] }

  // call() with a toast on error and an optional success callback.
  function run(method, params, onOk) {
    call(method, params, function(err, result) {
      if (err) root.message(err, true)
      else if (onOk) onOk(result)
    })
  }

  // "Start Opal": start the service and connect as soon as it listens.
  function startDaemon() {
    Quickshell.execDetached(["systemctl", "--user", "start", "opal.service"])
    reconnectNow()
  }

  // Show the Secret Service's unlock prompt again (it was dismissed).
  function unlockKeyring() { call("keyring.unlock", null) }

  function refreshApps() { call("apps.list", null, function(e, r) { if (!e) root.apps = r || [] }) }
  function refreshPrompts() { call("prompts.list", null, function(e, r) { if (!e) root.prompts = r || [] }) }
  // Apps waiting to be approved: nostrconnect:// links and local programs
  // (Peridot), in arrival order.
  function refreshOffers() {
    call("nostrconnect.offers", null, function(e, remote) {
      if (e) return
      call("app.offers", null, function(e2, local) {
        if (e2) return
        var all = (remote || []).map(function(o) { o.type = "nostrconnect"; return o }).concat(local || [])
        all.sort(function(a, b) { return a.seq - b.seq })
        root.offers = all
      })
    })
  }
  function refreshConfig() { call("config.get", null, function(e, r) { if (!e) root.config = r || {} }) }
  function refreshActivity() {
    call("activity.list", { limit: 200 }, function(e, r) { if (!e) root.activity = r || [] })
    call("activity.stats", null, function(e, r) { if (!e) root.stats = r || {} })
  }
  // What the spam filter set aside.
  property var filteredNotifications: []
  property var safelist: []
  function refreshNotifications() {
    call("notifications.list", { limit: 150 }, function(e, r) { if (!e) root.notifications = r || [] })
    call("notifications.list", { limit: 150, filtered: true }, function(e, r) { if (!e) root.filteredNotifications = r || [] })
    call("notifications.safelist", null, function(e, r) { if (!e) root.safelist = r || [] })
    call("notifications.status", null, function(e, r) { if (!e) root.notifyStatus = r || {} })
    refreshMutes()
  }

  // Muting from a notification. While unlocked it waits a few seconds so
  // it can be undone; the person's rows are hidden meanwhile. Locked, the
  // passphrase card stands in for the undo.
  property var mutes: []
  property var pendingMutes: ({})   // pubkey -> { name, at }
  readonly property int muteUndoMs: 5000

  function refreshMutes() {
    call("notifications.mutes", null, function(e, r) { if (!e) root.mutes = r || [] })
  }
  function isMuting(pubkey) { return pendingMutes[pubkey] !== undefined }
  function mute(pubkey, name) {
    if (isMuting(pubkey)) return
    var p = Object.assign({}, pendingMutes)
    p[pubkey] = { name: name, at: Date.now() }
    pendingMutes = p
    // Locked: no undo window, the passphrase card asks right away.
    if (locked && hasAccounts && !readOnly && identity.mode !== "external") _commitMute(pubkey)
  }
  function undoMute(pubkey) {
    var p = Object.assign({}, pendingMutes)
    delete p[pubkey]
    pendingMutes = p
  }
  function _commitMute(pubkey) {
    var m = pendingMutes[pubkey]
    if (!m || m.committing) return
    var p = Object.assign({}, pendingMutes)
    p[pubkey] = Object.assign({}, m, { committing: true })
    pendingMutes = p
    var done = function(r) {
      root.message(r && r.list === "opal"
        ? "Muted " + m.name + " in Opal only" + (r.why ? ": " + r.why : "")
        : "Muted " + m.name, false)
      // Show the rows again only once the list without them is in.
      root.call("notifications.list", { limit: 150 }, function(e, list) {
        if (!e) root.notifications = list || []
        root.undoMute(pubkey)
      })
      root.refreshNotifications()
    }
    call("notifications.mute", { pubkey: pubkey }, function(err, r) {
      if (!err) { done(r); return }
      if (err.indexOf("passphrase") !== -1) {
        root.setGuarded({ method: "notifications.mute", params: { pubkey: pubkey }, onOk: done,
          onCancel: function() { root.undoMute(pubkey) },
          why: root.locked ? "Unlock Opal to mute " + m.name : "Mute " + m.name + ": confirm with your Opal passphrase" })
      } else {
        root.undoMute(pubkey)
        root.message(err, true)
      }
    })
  }
  function unmute(pubkey, name) {
    runGuarded("notifications.unmute", { pubkey: pubkey }, function() {
      root.message("Unmuted " + name, false)
      root.refreshNotifications()
    }, root.locked ? "Unlock Opal to unmute " + name : "Unmute " + name + ": confirm with your Opal passphrase",
    // An error may still have changed something (a restart mid-save).
    function() { root.refreshMutes() })
  }
  // "Not spam": the filter leaves them alone from now on, or judges them again.
  function setNotSpam(pubkey, name, notSpam) {
    runGuarded("notifications.not_spam", { pubkey: pubkey, undo: !notSpam }, function() {
      root.message(notSpam ? name + " won't be filtered" : name + " can be filtered again", false)
      root.refreshConfig()
      root.refreshNotifications()
    })
  }
  Timer {
    id: muteTimer
    interval: 250
    repeat: true
    running: Object.keys(root.pendingMutes).some(function(pk) { return !root.pendingMutes[pk].committing })
    onTriggered: {
      var now = Date.now()
      for (var pk in root.pendingMutes) {
        if (now - root.pendingMutes[pk].at >= root.muteUndoMs) root._commitMute(pk)
      }
    }
  }
  function refreshStatus() {
    call("status.get", null, function(e, r) { if (!e) root.statusInfo = r || {} })
    call("scrobbles.recent", { limit: 30 }, function(e, r) { if (!e) root.plays = r || [] })
    call("scrobbles.stats", null, function(e, r) { if (!e) root.playStats = r || {} })
  }
  function refreshAll() {
    if (keyringLocked) return
    refreshApps(); refreshPrompts(); refreshOffers(); refreshActivity(); refreshConfig(); refreshNotifications(); refreshStatus()
  }

  function showApproval() {
    if (shell && typeof shell.summon === "function") shell.summon(pluginId, "{}")
  }
  function hideApproval() {
    if (shell && typeof shell.hide === "function") shell.hide(pluginId)
  }

  // Over stdin, never argv: what's copied can be a credential (a bunker
  // link's secret, an encrypted key backup), and any user can read a
  // process's command line in /proc.
  Component {
    id: clipboardWriter
    Process {
      property string text: ""
      command: ["wl-copy"]
      stdinEnabled: true
      onStarted: {
        write(text)
        text = ""
        stdinEnabled = false
      }
      onExited: destroy()
    }
  }

  function copy(text, what) {
    var p = clipboardWriter.createObject(root, { text: text })
    if (!p) {
      message("Couldn't copy to the clipboard", true)
      return
    }
    p.running = true
    message((what || "Copied") + " to the clipboard", false)
  }

  function handle(msg) {
    if (msg.id !== undefined && msg.id !== null) {
      var cb = _callbacks[msg.id]
      if (msg.result && typeof msg.result === "object" && msg.result.ui_token) root.uiToken = msg.result.ui_token
      if (cb) {
        delete _callbacks[msg.id]
        cb(msg.error || null, msg.result)
      }
      return
    }
    switch (msg.event) {
    case "state":
      status = msg.data || {}
      if (!locked) unlockRequest = null
      notifyDebounce.restart()
      statusDebounce.restart()
      break
    case "pending":
      // Before signing in the daemon only says how many are waiting.
      if (!signedIn && msg.data && msg.data.count > 0) showApproval()
      break
    case "signer":
      var d = msg.data || {}
      if (d.type === "unlock_needed") {
        unlockRequest = d
        showApproval()
      } else if (d.type === "request") {
        activityDebounce.restart()
      } else {
        refreshApps()
      }
      break
    case "prompt":
      refreshPrompts()
      if (msg.data && msg.data.type === "opened") showApproval()
      break
    case "status":
      statusDebounce.restart()
      break
    case "notify":
      notifyDebounce.restart()
      break
    case "unread":
      var st = Object.assign({}, status)
      st.unread_notifications = (msg.data && msg.data.count) || 0
      status = st
      notifyDebounce.restart()
      break
    case "nostrconnect_offer":
      refreshOffers()
      showApproval()
      break
    case "app_offer":
      refreshOffers()
      if (msg.data && msg.data.type !== "closed") showApproval()
      break
    }
  }

  Timer {
    id: statusDebounce
    interval: 500
    onTriggered: root.refreshStatus()
  }

  Timer {
    id: notifyDebounce
    interval: 600
    onTriggered: root.refreshNotifications()
  }

  Timer {
    id: activityDebounce
    interval: 400
    onTriggered: { root.refreshActivity(); root.refreshApps() }
  }

  // Quickshell's Socket won't retry after a failed attempt, so each attempt
  // gets a fresh Socket. It's built from a string rather than a component in
  // this file: when the plugin is updated the shell clears its component
  // cache, but this service (keepLoaded) lives on and must still be able to
  // make sockets.
  property var sock: null
  readonly property string sockQml: "import QtQuick; import Quickshell.Io; Socket {"
    + " property var owner: null;"
    + " parser: SplitParser { onRead: function(line) { if (owner) owner.onSocketLine(line) } }"
    + " onConnectedChanged: if (owner) owner.onSocketConnected(connected);"
    + " onError: if (owner) owner.onSocketConnected(false) }"

  function onSocketLine(line) {
    var msg
    try { msg = JSON.parse(line) } catch (e) { return }
    root.handle(msg)
  }

  function onSocketConnected(up) {
    if (up === root.linked) return
    root.linked = up
    // Replies to requests sent before won't come: fail them, so nothing
    // waits forever (a mute's rows, a card stuck on "Saving…").
    var waiting = root._callbacks
    root._callbacks = ({})
    for (var id in waiting) waiting[id]("Opal restarted before answering; check that it took effect", null)
    if (up) {
      root.everConnected = true
      root.call("subscribe", null, function(err, s) {
        if (err) return
        root.status = s || {}
        if (!root.keyringLocked) root.refreshAll()
      })
    } else {
      root.status = ({})
    }
  }

  // The daemon may start after the shell, or restart; keep trying.
  Timer {
    id: reconnect
    interval: 2000
    running: !root.linked
    repeat: true
    triggeredOnStart: true
    onTriggered: root.reconnectNow()
  }

  function reconnectNow() {
    if (root.linked) return
    if (root.sock) {
      root.sock.owner = null
      root.sock.destroy()
      root.sock = null
    }
    try {
      var s = Qt.createQmlObject(root.sockQml, root, "OpalSocket")
      s.owner = root
      s.path = root.socketPath
      root.sock = s
      s.connected = true
    } catch (e) {
      console.warn("opal: could not create a socket: " + e)
    }
  }

  // Keep "last used" times and stats fresh while idle.
  Timer {
    interval: 60000
    running: root.linked
    repeat: true
    onTriggered: root.refreshActivity()
  }

  // `omarchy-shell opal <fn>` from scripts and keybindings.
  IpcHandler {
    target: "opal"
    function panel(): string { root.panelToggleRequested(); return "ok" }
    function tab(name: string): string { root.tabRequested(name); return "ok" }
    function notifications(): string { root.tabRequested("notifications"); root.panelToggleRequested(); return "ok" }
    function lock(): string { root.call("lock", null); return "ok" }
    function approvals(): string { root.showApproval(); return "ok" }
    function pending(): string { return String(root.attentionCount) }
  }
}
