# Claude browser shortcuts for Galaxy Watch

Three app-grid icons open pages in Samsung Internet using its existing Claude login. This standalone Wear OS app needs no Claude Watch installation, host bridge, or API key.

| Icon | Opens |
| --- | --- |
| Claude New Chat (speech bubble) | [Start a conversation](https://claude.ai/new) |
| Claude Chats (clock) | [Browse and resume chats](https://claude.ai/recents) |
| Claude Code (angle brackets) | [Browse Code sessions](https://claude.ai/code) |

For a local coding session, enter `/remote-control` in Claude Code on your computer. Keep that session running and the computer awake. Open **Claude Code** under the same Claude account on the watch. Find your session in the session list. Online Remote Control sessions have a computer icon with a green dot. [Anthropic Remote Control guide](https://code.claude.com/docs/en/remote-control)

## Install

Use a Galaxy Watch running Wear OS with Samsung Internet installed. On the watch, turn on developer options and wireless debugging. Connect the computer and watch to the same Wi-Fi. In **Wireless debugging**, choose **Pair new device**. Enter its code when `adb pair` prompts. For the next commands, use the separate connection port on the main wireless-debugging screen.

From this folder, with Android Platform Tools on your path, run the following commands. Replace the address placeholders with your watch's values.

```sh
adb pair WATCH_IP:PAIR_PORT
adb connect WATCH_IP:CONNECT_PORT
adb -s WATCH_IP:CONNECT_PORT install -r build/outputs/apk/debug/claude-browser-shortcuts-debug.apk
```

Turn off wireless debugging after installation. Swipe up on the watch face to find the icons. To open your favorite from the Home button, look under **Settings → Advanced features → Customize buttons → Double press**. Choose a Claude shortcut if your watch lists it. Menu names vary by model. [Samsung Home key guide](https://www.samsung.com/us/support/answer/ANS10003380/)

To use the same destinations without installing an APK, open the three links in Samsung Internet and save each as a bookmark. You can also bookmark an individual conversation or Code session.

## Build

Open this folder in Android Studio, or run `gradle assembleDebug` here with Gradle 8.11.1, JDK 17 or 21, and Android SDK 35.
