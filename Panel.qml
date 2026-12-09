import QtQuick
import QtQuick.Controls
import QtQuick.Effects
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui

Panel {
  id: root
  moduleName: "local.quickshare"
  ipcTarget: "local.quickshare"
  manageIpc: false

  property var stateData: ({
    running: false,
    autostart: false,
    visible: true,
    device_name: "",
    download_dir: "",
    port: 0,
    peers: [],
    transfers: []
  })
  property bool loaded: false
  property bool editingName: false
  property string feedbackMsg: ""
  property string pendingTargetPeerId: ""

  readonly property color foreground: bar ? bar.foreground : Commons.Color.foreground
  readonly property color accent: Commons.Color.accent
  readonly property color dim: Qt.darker(foreground, 1.55)
  readonly property string fontFamily: bar ? bar.fontFamily : Style.font.family
  readonly property string ctlPath: decodeURIComponent(Qt.resolvedUrl("qsctl.py").toString().replace(/^file:\/\//, ""))
  readonly property int intervalMs: Math.max(2000, Math.min(60000, (Number(settings.refreshIntervalSec) || 3) * 1000))

  readonly property bool serviceRunning: Boolean(stateData.running)
  readonly property bool autostartEnabled: Boolean(stateData.autostart)
  readonly property bool deviceVisible: Boolean(stateData.visible)
  readonly property var peers: stateData.peers instanceof Array ? stateData.peers : []
  readonly property var transfers: stateData.transfers instanceof Array ? stateData.transfers : []
  readonly property var pendingIncoming: transfers.filter(function(t) { return t && t.status === "pending_accept" })
  readonly property bool hasActiveTransfer: transfers.some(function(t) {
    return t && (t.status === "transferring" || t.status === "connecting" || t.status === "waiting_accept" || t.status === "pending_accept")
  })

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  Commons.Translations {
    id: strings
    directory: Qt.resolvedUrl("i18n")
  }

  function formatBytes(bytes) {
    var b = Number(bytes) || 0
    if (b < 1024) return b + " B"
    if (b < 1048576) return (b / 1024).toFixed(1) + " KB"
    if (b < 1073741824) return (b / 1048576).toFixed(1) + " MB"
    return (b / 1073741824).toFixed(2) + " GB"
  }

  function deviceTypeGlyph(dt) {
    var n = Number(dt) || 0
    if (n === 1) return "󰄜"
    if (n === 2) return "󰓷"
    if (n === 3) return "󰌢"
    return "󰹑"
  }

  function statusText() {
    if (!loaded) return strings.t("status.loading")
    if (!serviceRunning) return strings.t("status.stopped")
    return deviceVisible ? strings.t("status.running.visible") : strings.t("status.running.hidden")
  }

  function transferStatusLabel(t) {
    if (!t) return ""
    var st = String(t.status || "")
    if (st === "pending_accept") return "等待确认"
    if (st === "connecting") return "正在连接…"
    if (st === "waiting_accept") return "等待对方确认…"
    if (st === "transferring") return Math.round((Number(t.progress) || 0) * 100) + "%"
    if (st === "completed") return "已完成"
    if (st === "rejected") return "已拒绝"
    if (st === "failed") return "失败" + (t.error ? ": " + String(t.error) : "")
    return st
  }

  function refresh() {
    if (!probe.running) probe.running = true
  }

  function runCtl(args, note) {
    if (actionProc.running) return
    feedbackMsg = note || ""
    actionProc.command = [ctlPath].concat(args)
    actionProc.running = true
  }

  function startEditName() {
    nameInput.text = String(stateData.device_name || "")
    editingName = true
    Qt.callLater(function() { nameInput.forceActiveFocus(); nameInput.selectAll() })
  }

  function submitName() {
    var trimmed = nameInput.text.trim()
    if (!trimmed) {
      feedbackMsg = "设备名称不能为空"
      return
    }
    editingName = false
    runCtl(["set-name", trimmed], "已更新设备名称")
  }

  function openSendPicker(peerId) {
    runCtl(["pick-and-send", String(peerId)], "请选择要发送的文件…")
  }

  onOpenedChanged: {
    if (opened) {
      refresh()
      Qt.callLater(function() { keyCatcher.forceActiveFocus() })
    } else {
      editingName = false
    }
  }

  Component.onCompleted: refresh()

  Process {
    id: probe
    command: [root.ctlPath, "status"]
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        try {
          root.stateData = JSON.parse(text)
          root.loaded = true
        } catch (e) {
          root.loaded = true
        }
      }
    }
  }

  Process {
    id: actionProc
    running: false
    command: []
    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        var msg = text.trim()
        if (msg !== "") root.feedbackMsg = msg
      }
    }
    onExited: function(code) {
      if (code === 0) delayedRefresh.restart()
      else root.refresh()
    }
  }

  Timer {
    id: delayedRefresh
    interval: 250
    onTriggered: root.refresh()
  }

  Timer {
    id: pollTimer
    interval: root.opened || root.hasActiveTransfer ? 1200 : root.intervalMs
    running: true
    repeat: true
    onTriggered: root.refresh()
  }

  IpcHandler {
    target: root.ipcTarget
    function toggle(): void { root.toggle() }
    function open(): void { root.open() }
    function close(): void { root.close() }
    function refresh(): void { root.refresh() }
  }

  component QuickShareMark: Item {
    id: mark
    property real size: 16
    property color tint: root.foreground
    width: size
    height: size
    Image {
      id: markImage
      anchors.fill: parent
      source: Qt.resolvedUrl("assets/quickshare-mark.svg?v=3")
      sourceSize.width: Math.ceil(mark.size * 2)
      sourceSize.height: Math.ceil(mark.size * 2)
      fillMode: Image.PreserveAspectFit
      cache: false
      smooth: true
      visible: false
    }
    MultiEffect {
      anchors.fill: markImage
      source: markImage
      colorization: 1
      colorizationColor: mark.tint
    }
  }

  BarIconButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    iconComponent: Component {
      Item {
        QuickShareMark {
          anchors.centerIn: parent
          size: Style.space(15)
          tint: root.pendingIncoming.length > 0 || root.hasActiveTransfer ? root.accent : root.foreground
        }
      }
    }
    tooltipText: strings.t("tooltip") + " · " + root.statusText()
    dimmed: root.loaded && !root.serviceRunning
    active: root.pendingIncoming.length > 0 || root.hasActiveTransfer
    onPressed: function(buttonCode) {
      if (buttonCode === Qt.MiddleButton) root.runCtl(["scan"], "")
      else if (buttonCode === Qt.LeftButton) root.toggle()
    }
  }

  KeyboardPanel {
    id: panel
    anchorItem: button
    owner: root
    bar: root.bar
    open: root.opened
    focusTarget: keyCatcher
    contentWidth: panel.fittedContentWidth(Style.space(410))
    contentHeight: panel.fittedContentHeight(column.implicitHeight, Style.space(620))

    PanelKeyCatcher {
      id: keyCatcher
      anchors.fill: parent
      onCloseRequested: {
        if (root.editingName) root.editingName = false
        else root.close()
      }
      onTabRequested: function(direction) { root.switchPanel(direction) }
      onTextKey: function(t) {
        if (root.editingName) return
        if (t === "r" || t === "R") root.runCtl(["scan"], "正在扫描附近设备…")
        else if (t === "v" || t === "V") root.runCtl(["set-visibility", root.deviceVisible ? "off" : "on"], "")
        else if (t === "o" || t === "O") root.runCtl(["open-downloads"], "")
        else if ((t === "y" || t === "Y") && root.pendingIncoming.length > 0) {
          root.runCtl(["accept", root.pendingIncoming[0].id], "已确认接收")
        } else if ((t === "n" || t === "N") && root.pendingIncoming.length > 0) {
          root.runCtl(["reject", root.pendingIncoming[0].id], "已拒绝接收")
        }
      }

      Flickable {
        anchors.fill: parent
        contentWidth: width
        contentHeight: column.implicitHeight
        clip: true
        boundsBehavior: Flickable.StopAtBounds
        flickableDirection: Flickable.VerticalFlick
        interactive: contentHeight > height
        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

        Column {
          id: column
          width: parent.width
          spacing: Style.space(10)

          PanelHero {
            width: parent.width
            title: strings.t("title")
            meta: root.statusText()
            detail: root.serviceRunning && root.port > 0 ? ("TCP :" + root.port) : ""
            foreground: root.foreground
            fontFamily: root.fontFamily
            iconComponent: Component {
              QuickShareMark {
                size: Style.font.display
                tint: root.serviceRunning ? root.foreground : root.dim
              }
            }
            trailingControl: Component {
              ToggleSwitch {
                checked: root.serviceRunning
                busy: actionProc.running
                foreground: root.foreground
                onToggled: root.runCtl([root.serviceRunning ? "stop" : "start"], "")
              }
            }
          }

          Text {
            visible: root.feedbackMsg !== ""
            width: parent.width
            textFormat: Text.PlainText
            text: root.feedbackMsg
            color: root.accent
            font.family: root.fontFamily
            font.pixelSize: Style.font.caption
            wrapMode: Text.WordWrap
          }

          // Pending incoming transfer banner
          Column {
            visible: root.pendingIncoming.length > 0
            width: parent.width
            spacing: Style.space(6)

            PanelSectionHeader {
              text: strings.t("section.incoming")
              foreground: root.accent
              fontFamily: root.fontFamily
            }

            Repeater {
              model: root.pendingIncoming
              Rectangle {
                required property var modelData
                width: column.width
                height: reqCol.implicitHeight + Style.space(16)
                radius: Style.cornerRadius
                color: Qt.rgba(root.accent.r, root.accent.g, root.accent.b, 0.14)
                border.width: 1
                border.color: Qt.rgba(root.accent.r, root.accent.g, root.accent.b, 0.45)

                Column {
                  id: reqCol
                  anchors.left: parent.left
                  anchors.right: parent.right
                  anchors.top: parent.top
                  anchors.margins: Style.space(8)
                  spacing: Style.space(6)

                  Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: String(modelData.peer_name || "未知设备") + "  ·  " + root.formatBytes(modelData.total_bytes)
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.body
                    font.bold: true
                    elide: Text.ElideRight
                  }

                  Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: (modelData.files instanceof Array ? modelData.files.join(", ") : "") + "  (" + strings.t("pin.label").arg(String(modelData.pin || "")) + ")"
                    color: root.dim
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption
                    wrapMode: Text.WordWrap
                  }

                  Row {
                    spacing: Style.space(8)
                    Button {
                      text: strings.t("action.accept")
                      iconText: "󰄬"
                      bordered: true
                      active: true
                      onClicked: root.runCtl(["accept", String(modelData.id)], "已开始接收")
                    }
                    Button {
                      text: strings.t("action.reject")
                      iconText: "✕"
                      bordered: true
                      onClicked: root.runCtl(["reject", String(modelData.id)], "已拒绝")
                    }
                  }
                }
              }
            }
          }

          PanelSeparator { foreground: root.foreground }

          // Visibility toggle row
          Row {
            width: parent.width
            Text {
              width: parent.width - visSwitch.width
              anchors.verticalCenter: parent.verticalCenter
              textFormat: Text.PlainText
              text: strings.t("settings.visibility")
              color: root.foreground
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
            }
            ToggleSwitch {
              id: visSwitch
              checked: root.deviceVisible
              busy: actionProc.running
              foreground: root.foreground
              onToggled: root.runCtl(["set-visibility", root.deviceVisible ? "off" : "on"], "")
            }
          }

          // Autostart toggle row
          Row {
            width: parent.width
            Text {
              width: parent.width - autoSwitch.width
              anchors.verticalCenter: parent.verticalCenter
              textFormat: Text.PlainText
              text: strings.t("settings.autostart")
              color: root.foreground
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
            }
            ToggleSwitch {
              id: autoSwitch
              checked: root.autostartEnabled
              busy: actionProc.running
              foreground: root.foreground
              onToggled: root.runCtl(["set-autostart", root.autostartEnabled ? "off" : "on"], "")
            }
          }

          // Editable discovery name row
          Column {
            width: parent.width
            spacing: Style.space(4)
            Row {
              width: parent.width
              visible: !root.editingName
              Column {
                width: parent.width - editNameBtn.width
                anchors.verticalCenter: parent.verticalCenter
                Text {
                  textFormat: Text.PlainText
                  text: strings.t("settings.deviceName")
                  color: root.dim
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption
                }
                Text {
                  width: parent.width
                  textFormat: Text.PlainText
                  text: String(root.stateData.device_name || "Omarchy")
                  color: root.foreground
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.body
                  elide: Text.ElideRight
                }
              }
              PanelActionButton {
                id: editNameBtn
                iconText: "󰏫"
                tooltipText: strings.t("action.edit")
                foreground: root.foreground
                fontFamily: root.fontFamily
                onClicked: root.startEditName()
              }
            }

            Row {
              width: parent.width
              visible: root.editingName
              spacing: Style.space(6)
              TextField {
                id: nameInput
                width: parent.width - saveNameBtn.width - cancelNameBtn.width - Style.space(12)
                placeholderText: strings.t("settings.deviceName")
                onAccepted: root.submitName()
              }
              PanelActionButton {
                id: saveNameBtn
                iconText: "󰄬"
                tooltipText: strings.t("action.save")
                foreground: root.foreground
                fontFamily: root.fontFamily
                onClicked: root.submitName()
              }
              PanelActionButton {
                id: cancelNameBtn
                iconText: "✕"
                tooltipText: strings.t("action.cancel")
                foreground: root.dim
                fontFamily: root.fontFamily
                onClicked: { root.editingName = false; keyCatcher.forceActiveFocus() }
              }
            }
          }

          // Download directory row
          Row {
            width: parent.width
            Column {
              width: parent.width - dirBtns.width
              anchors.verticalCenter: parent.verticalCenter
              Text {
                textFormat: Text.PlainText
                text: strings.t("settings.downloadDir")
                color: root.dim
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
              }
              Text {
                width: parent.width
                textFormat: Text.PlainText
                text: String(root.stateData.download_dir || "~/Downloads")
                color: root.foreground
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
                elide: Text.ElideMiddle
              }
            }
            Row {
              id: dirBtns
              spacing: Style.space(4)
              PanelActionButton {
                iconText: "󰏌"
                tooltipText: strings.t("action.openDownloads")
                foreground: root.foreground
                fontFamily: root.fontFamily
                onClicked: root.runCtl(["open-downloads"], "")
              }
              PanelActionButton {
                iconText: "󰉖"
                tooltipText: strings.t("action.changeDir")
                foreground: root.foreground
                fontFamily: root.fontFamily
                onClicked: root.runCtl(["pick-download-dir"], "")
              }
            }
          }

          PanelSeparator { foreground: root.foreground }

          // Nearby devices header
          Row {
            width: parent.width
            PanelSectionHeader {
              width: parent.width - scanBtn.width
              anchors.verticalCenter: parent.verticalCenter
              text: strings.t("section.devices") + "  ·  " + root.peers.length
              foreground: root.foreground
              fontFamily: root.fontFamily
            }
            PanelActionButton {
              id: scanBtn
              iconText: "󰑐"
              tooltipText: strings.t("action.scan")
              foreground: root.foreground
              fontFamily: root.fontFamily
              onClicked: root.runCtl(["scan"], "正在扫描附近设备…")
            }
          }

          Text {
            visible: !root.serviceRunning || root.peers.length === 0
            width: parent.width
            textFormat: Text.PlainText
            text: root.serviceRunning ? strings.t("empty.devices") : strings.t("empty.stopped")
            color: root.dim
            font.family: root.fontFamily
            font.pixelSize: Style.font.caption
            wrapMode: Text.WordWrap
          }

          Repeater {
            model: root.peers
            Row {
              required property var modelData
              width: column.width
              spacing: Style.space(8)

              Text {
                anchors.verticalCenter: parent.verticalCenter
                textFormat: Text.PlainText
                text: root.deviceTypeGlyph(modelData.device_type)
                color: root.foreground
                font.family: root.fontFamily
                font.pixelSize: Style.font.subtitle
              }

              Column {
                width: parent.width - sendBtn.width - Style.space(34)
                anchors.verticalCenter: parent.verticalCenter
                Text {
                  width: parent.width
                  textFormat: Text.PlainText
                  text: String(modelData.name || "未知设备")
                  color: root.foreground
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.body
                  elide: Text.ElideRight
                }
                Text {
                  width: parent.width
                  textFormat: Text.PlainText
                  text: String(modelData.ip || "") + (modelData.port ? ":" + modelData.port : "")
                  color: root.dim
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption
                  elide: Text.ElideRight
                }
              }

              Button {
                id: sendBtn
                anchors.verticalCenter: parent.verticalCenter
                text: strings.t("action.send")
                iconText: "󰐲"
                bordered: true
                onClicked: root.openSendPicker(String(modelData.id))
              }
            }
          }

          PanelSeparator { visible: root.transfers.length > 0; foreground: root.foreground }

          Row {
            visible: root.transfers.length > 0
            width: parent.width
            PanelSectionHeader {
              width: parent.width - clearBtn.width
              anchors.verticalCenter: parent.verticalCenter
              text: strings.t("section.transfers")
              foreground: root.foreground
              fontFamily: root.fontFamily
            }
            PanelActionButton {
              id: clearBtn
              iconText: "󰃢"
              tooltipText: strings.t("action.clearHistory")
              foreground: root.dim
              fontFamily: root.fontFamily
              onClicked: root.runCtl(["clear-history"], "")
            }
          }

          Repeater {
            model: root.transfers
            Column {
              required property var modelData
              width: column.width
              spacing: Style.space(3)

              Row {
                width: parent.width
                Text {
                  width: parent.width - stLabel.implicitWidth - Style.space(8)
                  textFormat: Text.PlainText
                  text: (modelData.direction === "outgoing" ? "↑ " : "↓ ")
                    + (modelData.files instanceof Array && modelData.files.length > 0 ? String(modelData.files[0]) : "文件")
                    + " · " + String(modelData.peer_name || "")
                  color: root.foreground
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption
                  elide: Text.ElideRight
                }
                Text {
                  id: stLabel
                  textFormat: Text.PlainText
                  text: root.transferStatusLabel(modelData)
                  color: modelData.status === "failed" ? "#f38ba8" : (modelData.status === "completed" ? root.accent : root.dim)
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption
                }
              }

              Rectangle {
                visible: modelData.status === "transferring"
                width: parent.width
                height: 3
                radius: 1.5
                color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.15)
                Rectangle {
                  width: parent.width * Math.max(0, Math.min(1, Number(modelData.progress) || 0))
                  height: parent.height
                  radius: parent.radius
                  color: root.accent
                }
              }
            }
          }
        }
      }
    }
  }
}
