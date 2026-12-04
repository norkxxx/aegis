import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ApplicationWindow {
    id: root
    width: 1180
    height: 760
    minimumWidth: 860
    minimumHeight: 600
    visible: true
    title: "Aegis"
    color: "#07100d"

    readonly property color bg: "#07100d"
    readonly property color panel: "#0b1713"
    readonly property color panel2: "#0f211a"
    readonly property color line: "#1c4032"
    readonly property color text: "#dcf7ea"
    readonly property color muted: "#789a8c"
    readonly property color green: "#55f2a0"
    readonly property color danger: "#ff7180"

    component AegisButton: Button {
        id: control
        implicitHeight: 46
        font.pixelSize: 14
        font.weight: Font.DemiBold
        contentItem: Text { text: control.text; color: control.enabled ? "#06130d" : "#466558"; horizontalAlignment: Text.AlignHCenter; verticalAlignment: Text.AlignVCenter; font: control.font }
        background: Rectangle { radius: 12; color: control.pressed ? "#27c877" : root.green; opacity: control.enabled ? 1 : .45 }
    }

    component Panel: Rectangle {
        color: root.panel
        border.color: root.line
        border.width: 1
        radius: 18
    }

    Rectangle {
        anchors.fill: parent
        color: root.bg

        Rectangle {
            width: parent.width * .55
            height: width
            radius: width / 2
            x: -width * .3
            y: -height * .55
            color: "#153d2d"
            opacity: .46
        }
    }

    Item {
        anchors.fill: parent
        visible: !AegisController.unlocked

        Panel {
            width: Math.min(430, parent.width - 40)
            height: 410
            anchors.centerIn: parent

            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 34
                spacing: 16

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 16
                    Rectangle { width: 58; height: 58; radius: 17; color: "#0d251b"; border.color: "#35795a"; Text { anchors.centerIn: parent; text: "A"; color: root.green; font.pixelSize: 24; font.bold: true } }
                    ColumnLayout { spacing: 2; Text { text: "AEGIS"; color: root.text; font.pixelSize: 25; font.bold: true; font.letterSpacing: 2 } Text { text: "Вход в Aegis"; color: root.muted; font.pixelSize: 13 } }
                }

                Item { Layout.fillHeight: true; Layout.minimumHeight: 14 }
                Text { text: "PIN"; color: "#afd1c2"; font.pixelSize: 14 }
                TextField {
                    id: pinField
                    Layout.fillWidth: true
                    implicitHeight: 56
                    echoMode: TextInput.Password
                    inputMethodHints: Qt.ImhDigitsOnly | Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                    maximumLength: 6
                    horizontalAlignment: TextInput.AlignHCenter
                    font.pixelSize: 23
                    font.letterSpacing: 8
                    color: root.text
                    selectByMouse: false
                    background: Rectangle { radius: 13; color: "#06100d"; border.color: pinField.activeFocus ? root.green : root.line; border.width: 1 }
                    onAccepted: unlockButton.clicked()
                }
                AegisButton { id: unlockButton; Layout.fillWidth: true; text: "Войти"; enabled: pinField.length === 4 || pinField.length === 6; onClicked: { const value = pinField.text; pinField.clear(); AegisController.unlock(value) } }
                Text { Layout.fillWidth: true; text: AegisController.error; color: root.danger; wrapMode: Text.Wrap; horizontalAlignment: Text.AlignHCenter; minimumPixelSize: 11 }
            }
        }
    }

    RowLayout {
        anchors.fill: parent
        spacing: 0
        visible: AegisController.unlocked

        Rectangle {
            Layout.preferredWidth: 260
            Layout.fillHeight: true
            color: "#081510"
            border.color: root.line

            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 16
                spacing: 8

                RowLayout {
                    Layout.fillWidth: true; Layout.margins: 7; spacing: 12
                    Rectangle { width: 38; height: 38; radius: 11; color: "#0d251b"; border.color: "#35795a"; Text { anchors.centerIn: parent; text: "A"; color: root.green; font.bold: true; font.pixelSize: 18 } }
                    ColumnLayout { spacing: 0; Text { text: "AEGIS"; color: root.text; font.bold: true; font.letterSpacing: 2 } Text { text: "secure endpoint"; color: root.muted; font.pixelSize: 10 } }
                }

                Repeater {
                    model: [{t:"Чаты",i:"◫"},{t:"Группы",i:"◇"},{t:"Звонки",i:"⌁"},{t:"Настройки",i:"⚙"}]
                    delegate: Button {
                        required property var modelData
                        required property int index
                        Layout.fillWidth: true
                        implicitHeight: 48
                        flat: true
                        onClicked: pages.currentIndex = index
                        contentItem: RowLayout { spacing: 12; Text { text: modelData.i; color: pages.currentIndex === index ? root.green : root.muted; font.pixelSize: 19 } Text { text: modelData.t; color: pages.currentIndex === index ? root.text : "#9cbeaf"; font.pixelSize: 14; Layout.fillWidth: true } }
                        background: Rectangle { radius: 12; color: pages.currentIndex === index ? "#15372a" : (parent.hovered ? "#10261e" : "transparent") }
                    }
                }

                Item { Layout.fillHeight: true }
                Button {
                    Layout.fillWidth: true; text: "Заблокировать"; flat: true
                    contentItem: Text { text: parent.text; color: root.muted; horizontalAlignment: Text.AlignHCenter; verticalAlignment: Text.AlignVCenter }
                    background: Rectangle { radius: 11; color: "#0b1c16"; border.color: root.line }
                    onClicked: { pinField.clear(); AegisController.lock(); pinField.forceActiveFocus() }
                }
                Text { Layout.fillWidth: true; text: "Aegis 0.2.1"; color: "#4e7163"; font.pixelSize: 10; horizontalAlignment: Text.AlignHCenter }
            }
        }

        StackLayout {
            id: pages
            Layout.fillWidth: true
            Layout.fillHeight: true
            currentIndex: 0

            Repeater {
                model: ["Чаты", "Группы", "Звонки"]
                delegate: Item {
                    required property string modelData
                    ColumnLayout {
                        anchors.fill: parent; anchors.margins: 30; spacing: 20
                        Text { text: modelData; color: root.text; font.pixelSize: 27; font.bold: true }
                        Panel { Layout.fillWidth: true; Layout.fillHeight: true; ColumnLayout { anchors.centerIn: parent; Text { Layout.alignment: Qt.AlignHCenter; text: modelData === "Чаты" ? "Транспорт M2" : (modelData === "Группы" ? "MLS" : "WebRTC E2EE"); color: "#bad8cb"; font.pixelSize: 18; font.bold: true } Text { Layout.alignment: Qt.AlignHCenter; text: "Модуль ещё не подключён к интерфейсу"; color: root.muted } } }
                    }
                }
            }

            Item {
                ColumnLayout {
                    anchors.fill: parent; anchors.margins: 30; spacing: 20
                    RowLayout { Layout.fillWidth: true; Text { text: "Устройство"; color: root.text; font.pixelSize: 27; font.bold: true; Layout.fillWidth: true } Rectangle { implicitWidth: roleText.implicitWidth + 28; height: 34; radius: 17; color: "#0d251b"; border.color: "#285f46"; Text { id: roleText; anchors.centerIn: parent; text: AegisController.role; color: root.green } } }
                    GridLayout {
                        Layout.fillWidth: true; columns: 2; columnSpacing: 16; rowSpacing: 16
                        Panel { Layout.fillWidth: true; Layout.preferredHeight: 245; ColumnLayout { anchors.fill: parent; anchors.margins: 20; spacing: 13; Text { text: "Идентичность"; color: "#c2e6d6"; font.bold: true } Repeater { model: [{k:"Роль",v:AegisController.role},{k:"Состояние",v:AegisController.status},{k:"Account ID",v:AegisController.accountId || "—"},{k:"Device ID",v:AegisController.deviceId || "—"}]; delegate: RowLayout { Layout.fillWidth: true; Text { text: modelData.k; color: root.muted; Layout.preferredWidth: 100 } Rectangle { Layout.fillWidth: true; height: 31; radius: 7; color: "#06100d"; border.color: "#15392b"; Text { anchors.centerIn: parent; width: parent.width - 12; elide: Text.ElideMiddle; text: modelData.v; color: "#9ceabe"; font.family: "monospace"; font.pixelSize: 12; horizontalAlignment: Text.AlignHCenter } } } } } }
                        Panel { Layout.fillWidth: true; Layout.preferredHeight: 245; ColumnLayout { anchors.fill: parent; anchors.margins: 20; spacing: 16; Text { text: "Зеркало"; color: "#c2e6d6"; font.bold: true } Text { text: "Статус: " + AegisController.mirrorStatus; color: root.muted } Text { text: "Primary: " + (AegisController.primaryDeviceId || "—"); color: root.muted; font.family: "monospace" } Rectangle { Layout.fillWidth: true; Layout.fillHeight: true; radius: 10; color: "#08140f"; border.color: root.line; Text { anchors.centerIn: parent; width: parent.width - 26; text: "Mirror не получает ключи внешних чатов и работает только через Primary."; wrapMode: Text.Wrap; color: root.muted; horizontalAlignment: Text.AlignHCenter } } } }
                    }
                    Panel { Layout.fillWidth: true; Layout.fillHeight: true; ColumnLayout { anchors.centerIn: parent; Text { Layout.alignment: Qt.AlignHCenter; text: "Нативная граница интерфейса"; color: "#baddcd"; font.pixelSize: 17; font.bold: true } Text { Layout.alignment: Qt.AlignHCenter; text: "Qt Quick scene graph · WebEngine/WebView отсутствуют · IPv4/IPv6 запрещены seccomp"; color: root.muted } } }
                }
            }
        }
    }
}

