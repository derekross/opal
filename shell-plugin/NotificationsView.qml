import QtQuick
import Quickshell
import qs.Commons
import qs.Ui
import "util.js" as U

// Replies, mentions, reposts, reactions, zaps and DMs, newest first.
Column {
  id: root
  property var svc: null
  property color foreground: Color.foreground
  property color urgent: Color.urgent
  property bool panelOpen: false
  readonly property color dim: Qt.darker(foreground, 1.55)

  property string filter: "all"
  // Leave the DMs filter if it disappears.
  Connections {
    target: root.svc
    function onCanReadDmsChanged() { if (!root.svc.canReadDms && root.filter === "dms") root.filter = "all" }
  }
  property double nowMs: Date.now()

  spacing: Style.space(10)

  signal opened()

  // Showing what the spam filter set aside instead of the Inbox.
  property bool showFiltered: false
  readonly property var filteredAll: {
    var all = svc ? svc.filteredNotifications : []
    return svc && !svc.canReadDms ? all.filter(function(n) { return n.type !== "dm" }) : all
  }
  onFilteredAllChanged: if (filteredAll.length === 0) showFiltered = false
  function why(reason) {
    return {
      flagged: "Muted or reported by people you follow",
      flooding: "Posting the same thing repeatedly",
      hashtags: "Too many hashtags",
      spam: "Likely spam",
      network: "Outside your network"
    }[reason] || "Filtered"
  }

  readonly property var items: {
    var all = showFiltered ? filteredAll : (svc ? svc.notifications : [])
    if (svc && !svc.canReadDms) all = all.filter(function(n) { return n.type !== "dm" })
    if (filter !== "all") all = all.filter(function(n) {
      if (filter === "replies") return n.type === "reply" || n.type === "mention"
      if (filter === "zaps") return n.type === "zap"
      if (filter === "dms") return n.type === "dm"
      return true
    })
    // Someone being muted keeps one row, for the undo bar.
    var pending = svc ? svc.pendingMutes : ({})
    var kept = {}
    all = all.filter(function(n) {
      if (pending[n.author] === undefined) return true
      if (kept[n.author]) return false
      kept[n.author] = true
      return true
    })
    return all
  }
  readonly property var st: svc && svc.notifyStatus ? svc.notifyStatus : ({})

  function glyph(t) {
    return { reply: "󰑚", mention: "@", repost: "󰑖", reaction: "󰋑", zap: "󱐋", dm: "󰇮" }[t] || "󰂚"
  }
  function verb(n) {
    switch (n.type) {
    case "reply": return "replied"
    case "mention": return "mentioned you"
    case "repost": return "reposted"
    case "reaction": return "reacted " + n.detail
    case "zap": return "zapped " + (n.sats ? n.sats.toLocaleString() + " sats" : "you")
    case "dm": return "sent you a message"
    }
    return ""
  }
  function name(n) {
    return n.author_name || U.shortKey(n.author_npub || n.author)
  }

  // Seeing the list counts as reading it.
  Timer {
    id: readTimer
    interval: 1500
    running: root.visible && root.panelOpen && !root.showFiltered && !!root.svc && root.svc.unread > 0
    onTriggered: root.svc.call("notifications.mark_read", null)
  }
  Timer {
    interval: 30000
    running: root.visible
    repeat: true
    onTriggered: root.nowMs = Date.now()
  }

  Text {
    textFormat: Text.PlainText
    width: parent.width
    wrapMode: Text.Wrap
    color: root.dim
    font.family: Style.font.family
    font.pixelSize: Style.font.caption
    text: {
      if (!root.st.running) return "Starting…"
      var s = root.st.status || {}
      var parts = [(s.read_relays || []).length + " relays"]
      if (s.muted) parts.push(s.muted + " muted")
      if (root.svc && root.svc.canReadDms) parts.push(s.dms ? "DMs on" : "DMs off")
      return parts.join(" · ")
    }
  }

  ButtonGroup {
    width: parent.width
    options: [
      { value: "all", label: "All" },
      { value: "replies", label: "Replies" },
      { value: "zaps", label: "Zaps" },
      { value: "dms", label: "DMs" }
    ].filter(function(o) { return o.value !== "dms" || (!!root.svc && root.svc.canReadDms) })
    value: root.filter
    foreground: root.foreground
    onChanged: function(v) { root.filter = v }
  }

  Text {
    textFormat: Text.PlainText
    width: parent.width
    visible: root.items.length === 0
    wrapMode: Text.Wrap
    color: root.dim
    font.family: Style.font.family
    font.pixelSize: Style.font.bodySmall
    text: root.showFiltered ? "Nothing here." : "Nothing yet. New replies, mentions, reactions, zaps and messages show up here."
  }

  Repeater {
    model: root.items.slice(0, 80)
    delegate: CursorSurface {
      id: item
      required property var modelData
      readonly property var muting: root.svc ? root.svc.pendingMutes[modelData.author] : undefined
      readonly property bool canMute: !!root.svc && modelData.author !== (root.st.status || {}).account
      property bool muteHovered: false
      readonly property bool showMute: canMute && !muting && (rowMouse.containsMouse || muteHovered || notSpamHovered)
      property bool notSpamHovered: false
      readonly property bool showNotSpam: showMute && !!modelData.filtered
      width: root.width
      foreground: root.foreground
      current: modelData.unread && !muting
      implicitHeight: (muting ? muteBar.implicitHeight : row.implicitHeight) + Style.spacing.lg

      Row {
        id: muteBar
        visible: !!item.muting
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.leftMargin: Style.space(6)
        anchors.verticalCenter: parent.verticalCenter
        spacing: Style.space(10)
        Text {
          textFormat: Text.PlainText
          anchors.verticalCenter: parent.verticalCenter
          width: parent.width - (undo.visible ? undo.width + parent.spacing : 0)
          elide: Text.ElideRight
          color: root.dim
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
          text: item.muting
            ? (item.muting.committing ? "Muting " : "Muted ") + item.muting.name + (item.muting.committing ? "…" : "")
            : ""
        }
        Button {
          id: undo
          visible: !!item.muting && !item.muting.committing
          anchors.verticalCenter: parent.verticalCenter
          text: "Undo"
          foreground: root.foreground
          onClicked: root.svc.undoMute(item.modelData.author)
        }
      }

      Row {
        id: row
        visible: !item.muting
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.leftMargin: Style.space(6)
        anchors.rightMargin: Style.space(6)
        anchors.verticalCenter: parent.verticalCenter
        spacing: Style.space(10)

        Item {
          width: Style.space(32)
          height: Style.space(32)
          Avatar {
            svc: root.svc
            anchors.fill: parent
            size: parent.width
            picture: modelData.author_picture || ""
            foreground: root.foreground
          }
          Rectangle {
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            anchors.margins: -Style.space(3)
            width: Style.space(16)
            height: width
            radius: width / 2
            color: Color.popups.background
            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              text: root.glyph(modelData.type)
              color: modelData.type === "zap" ? Color.accent : root.foreground
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
            }
          }
        }

        Column {
          width: parent.width - Style.space(42)
          spacing: Style.space(2)
          Text {
            textFormat: Text.PlainText
            width: parent.width - (item.showMute ? muteButton.width : 0)
              - (item.showNotSpam ? notSpamButton.width : 0)
            elide: Text.ElideRight
            color: root.foreground
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
            font.bold: modelData.unread
            text: root.name(modelData) + " " + root.verb(modelData)
          }
          Text {
            textFormat: Text.PlainText
            width: parent.width
            visible: text !== "" && modelData.type !== "reaction"
            wrapMode: Text.Wrap
            maximumLineCount: 3
            elide: Text.ElideRight
            color: root.foreground
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
            text: modelData.type === "dm" && !modelData.detail ? "" : (modelData.detail || "")
          }
          Text {
            textFormat: Text.PlainText
            width: parent.width
            visible: !!modelData.context
            elide: Text.ElideRight
            color: root.dim
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            text: "on: " + (modelData.context || "").replace(/\s+/g, " ")
          }
          Text {
            textFormat: Text.PlainText
            color: root.dim
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            text: U.ago(modelData.created_at, root.nowMs)
              + (modelData.filtered ? " · " + root.why(modelData.filtered) : "")
          }
        }
      }
      MouseArea {
        id: rowMouse
        anchors.fill: parent
        enabled: !item.muting
        hoverEnabled: true
        cursorShape: modelData.url ? Qt.PointingHandCursor : Qt.ArrowCursor
        onClicked: {
          if (!modelData.url) return
          Quickshell.execDetached(["xdg-open", modelData.url])
          root.opened()
        }
      }
      PanelActionButton {
        id: muteButton
        anchors.top: parent.top
        anchors.right: parent.right
        anchors.margins: Style.space(4)
        visible: item.showMute
        iconText: "󰝟"
        tooltipText: "Mute " + root.name(item.modelData)
        foreground: root.dim
        hoverColor: root.foreground
        onHovered: function(h) { item.muteHovered = h }
        onClicked: {
          item.muteHovered = false
          root.svc.mute(item.modelData.author, root.name(item.modelData))
        }
      }
      PanelActionButton {
        id: notSpamButton
        anchors.top: parent.top
        anchors.right: muteButton.left
        anchors.topMargin: Style.space(4)
        visible: item.showNotSpam
        iconText: "󰄬"
        tooltipText: "Not spam: always show " + root.name(item.modelData)
        foreground: root.dim
        hoverColor: root.foreground
        onHovered: function(h) { item.notSpamHovered = h }
        onClicked: {
          item.notSpamHovered = false
          root.svc.setNotSpam(item.modelData.author, root.name(item.modelData), true)
        }
      }
    }
  }

  Button {
    visible: root.showFiltered || root.filteredAll.length > 0
    text: root.showFiltered ? "Back to Inbox" : "Filtered (" + root.filteredAll.length + ")"
    foreground: root.dim
    onClicked: root.showFiltered = !root.showFiltered
  }

  Row {
    spacing: Style.space(8)
    visible: root.items.length > 0 && !root.showFiltered
    Button {
      text: "Mark all read"
      iconText: "󰄹"
      foreground: root.foreground
      onClicked: root.svc.run("notifications.mark_read", null)
    }
    Button {
      text: "Clear"
      foreground: root.dim
      onClicked: root.svc.run("notifications.clear", null, function() { root.svc.refreshNotifications() })
    }
  }
}
