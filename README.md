# Commands.com for macOS

Host an AI agent on your Mac or accept an invitation to chat with a shared agent. This native Swift menu bar app connects to Commands.com or to a [self-hosted gateway](https://github.com/Commands-com/gateway).

**Hosting and chat require macOS 26 or later.** Both clients need the [v2 encrypted relay](https://github.com/Commands-com/gateway/blob/main/docs/handshake-v2.md). On macOS 14 and 15 you can still open the app and explore the preview.

## Download

[**Download Commands.com for Mac**](https://github.com/Commands-com/mac-client/releases/latest/download/Commands.com.dmg) · [Release notes and SHA-256 checksum](https://github.com/Commands-com/mac-client/releases/latest)

The signed and notarized disk image works on Apple silicon and Intel Macs. Open it, drag **Commands.com** into **Applications**, and launch the app. Look for the Commands.com icon in your menu bar, then [connect to a gateway](#connect-and-share).

## Build and open the app

Install Xcode 26 or newer with the macOS 26 SDK or later. Select its command line tools, then run these commands in Terminal.

```sh
git clone https://github.com/Commands-com/mac-client.git
cd mac-client
./scripts/build-app.sh
open "out/Commands Menu.app"
```

Look for the Commands.com icon in the menu bar. To try sample data before signing in, quit the app and run `open "out/Commands Menu.app" --args --preview`.

The script signs the app locally. Rebuilding with an ad hoc signature may prompt you for Keychain access again. The [client guide](docs/guide.md#build-and-sign) explains how to use a stable signing identity.

## Connect and share

Open **Settings**. Keep the hosted gateway at `https://api.commands.com` or enter your own gateway’s HTTPS URL and click **Apply**. Sign in through your browser.

**Have an invitation?** Connect to the same gateway as the host. Choose **Join a shared agent**, paste your invitation link and select the agent to start chatting. Only the host needs the provider installed.

### Host an agent

1. Set up Claude Code, Codex CLI, Gemini through Antigravity (`agy`), or Ollama on your Mac.
2. Choose **Start an agent**, select a provider and workspace, and review permissions. New agents start with **Read-Only** selected.
3. Create an invitation for the recipient’s email address and send them the link. Keep the Mac awake and connected while the agent is in use. You can revoke access from the sharing view.

Provider processes run under your macOS account. The app stores a plaintext conversation journal on your Mac. Choose **Audit trail** to review prompts and replies.

## Develop and test

Open `CommandsMenu.xcodeproj`, select the **CommandsMenu** scheme and **My Mac**, and press **⌘R** to run or **⌘U** for the full test suite. Run `swift test` from the repository root for the core tests.

- [Client guide](docs/guide.md) covers sign-in, permissions, local data and the Ollama interface.
- [Gateway setup](https://github.com/Commands-com/gateway#quick-start) explains how to run your own relay.
- [Test fixtures](shared/fixtures/README.md) describe the synthetic data used to verify compatibility.

## License

[MIT](LICENSE) © 2026 Commands.com
