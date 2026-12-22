# macOS client guide

[Build and sign](#build-and-sign) · [Connect](#connect-to-a-gateway) · [Host](#host-an-agent) · [Permissions](#permissions) · [Local API](#local-ollama-interface) · [Data](#local-data-and-audit-trail) · [Tests](#tests)

## Build and sign

Use a Mac with Xcode 26 or later, including the macOS 26 SDK or newer. The deployment target is macOS 14. The encrypted chat and hosting features require CryptoKit on macOS 26 or later.

### Local build

From the repository root, run `./scripts/build-app.sh`. The script builds a native Swift release executable for your Mac, packages the icon and menu bar settings, and verifies the app signature. Its default output is `out/Commands Menu.app`. Set `COMMANDS_OUTPUT_DIR` or `COMMANDS_BUILD_DIR` to change the output or Swift build directory.

To see sample data without signing in, hosting an agent or opening network listeners, quit any running copy first and use

```sh
open "out/Commands Menu.app" --args --preview
```

### Xcode and Keychain

Open [CommandsMenu.xcodeproj](../CommandsMenu.xcodeproj) and select the **CommandsMenu** scheme and **My Mac**. The project uses local ad hoc signing by default. No development team is required. To use a stable identity, select your own team and signing certificate under **Signing & Capabilities**, or set `COMMANDS_SIGNING_IDENTITY` to an installed signing identity when running the build script.

Changing signatures may cause macOS to ask again for Keychain access. Verify the requesting app before granting access. Keep the same identity and bundle identifier across upgrades. If you already have a signed copy installed, keep it until you have verified your new build. The app uses `com.commands.menu` and the same local data directories across builds.

The local build script does not notarize builds. Release builds use Hardened Runtime and omit the debugger entitlement. Use an appropriate Developer ID identity and Apple’s notarization process for distribution.

## Connect to a gateway

1. Open **Settings** from the menu bar. Keep `https://api.commands.com` or enter the HTTPS base URL of your [self-hosted gateway](https://github.com/Commands-com/gateway#quick-start). Choose **Apply**.
2. Sign in using your system browser. A compatible gateway must support the `commands-agent` OAuth client, PKCE, `profile email` scopes and the loopback callback `http://127.0.0.1:<ephemeral-port>/callback`.
3. If you received an invitation, choose **Join a shared agent** on the same gateway and paste the link. Select the agent to chat. Both Macs must be online during a request.

HTTP is supported on loopback for development. Keep demo gateways on a private development machine. Changing gateways closes existing connections and clears the visible chats. Credentials and identity keys are scoped to the gateway in the login Keychain.

The [v2 relay protocol](https://github.com/Commands-com/gateway/blob/main/docs/handshake-v2.md) uses ML-KEM-768, ML-DSA-65 and Ed25519 signatures, HKDF-SHA256 and AES-256-GCM. Update both clients and the gateway together. The client refuses a downgrade to the older relay protocol. The gateway is trusted for identity and access control. The host’s selected provider processes prompts according to its own configuration.

## Host an agent

Install and authenticate the provider you want to use. The client supports Claude Code, Codex CLI, Gemini through Antigravity (`agy`) and Ollama. Provider tools and optional MCP servers have their own runtime requirements. The app itself uses Swift and Apple system libraries.

1. Choose **Start an agent**. Select a saved local agent or a provider under **New agent**.
2. Choose a workspace, model and permission profile. The client discovers models from the installed tool. For a custom executable or Ollama server, use **Load models** to request the list. Choose **Other…** to type a model identifier.
3. Review the advanced settings before starting. Use **Create invite** with the recipient’s email address and send them the generated link. Use **Revoke** to withdraw access.
4. Keep the host awake and connected. **Show offline** reveals stopped agents. **Stop agent** removes the agent from automatic restoration. Quitting the app preserves the restart list.

### Existing profiles

The client can recognize existing profiles under `~/.commands-com/workspace/profiles/<id>/profile.json`. Starting a matching agent retains its original identity. **Import existing profile…** creates a separate sharing identity that refers to the existing configuration.

**Open original profile** lets you review and edit the agent’s permissions, provider settings, instructions and integrations. **Save & restart** interrupts active turns on that host. If Keychain access needs approval, start the agent manually. Background restoration does not display authorization prompts.

## Permissions

New agents start with **Read-Only** selected. Keep access limited to the folders and tools needed for the task. Review custom MCP servers and shell rules before sharing. **Full Access** lets the provider use broader permissions.

The app runs provider processes as the current macOS user, with App Sandbox disabled. Enforcement depends on the provider. The built-in Claude runtime can apply individual tool rules. Codex uses the provider sandbox. The Claude Code CLI and Gemini CLI integrations offer full or disabled tool access. Ollama is text-only. Use a dedicated account if a host requires stronger isolation.

## Local Ollama interface

The optional Ollama-compatible interface exposes agents shared with you at `http://127.0.0.1:11435` by default. The listener binds to IPv4 loopback. Native apps on your Mac can use it without a separate local API key. Turn it off when it is not needed.

With the interface running, list the received agents with

```sh
curl http://127.0.0.1:11435/api/tags
```

Use the exact model name returned in that list. A chat request sends the prompt to the shared agent.

```sh
curl http://127.0.0.1:11435/api/chat \
  -H 'Content-Type: application/json' \
  -d '{"model":"commands/DEVICE_ID","messages":[{"role":"user","content":"Hello"}],"stream":false}'
```

The interface supports text chat, generation and model discovery. It accepts one request per connection, with a 1 MiB body limit and an 8 MiB response limit. Keep the connection open through the reply. The gateway checks remote authorization for each new session.

## Local data and audit trail

**Audit trail** groups prompts, replies and unsuccessful turns by conversation and person. Filter by participant, date or message text. The underlying logs also contain internal events that the conversation view omits.

The app writes its local plaintext journal to `~/Library/Application Support/Commands Menu/audit.jsonl`. The directory uses mode `0700` and the file uses `0600`. Anyone with access to the same macOS account can read conversation content. Hosted agents retain runtime logs, conversation records and results in the adjacent `runtime/` directory. Treat these files and backups as sensitive.

The journal uses a hash chain to detect edits and reordering. It cannot detect removal of the whole file or a valid suffix. The journal has a 64 MiB limit, with some space reserved for requests in progress. New work can stop when there is insufficient room for the required records. Quit the app and archive a full journal securely before starting a new segment. Preserve the old files if you need the complete history.

## Tests

Run `swift test` from the repository root for the core tests. The full Xcode suite includes the menu lifecycle and audit viewer tests. Use **⌘U** in Xcode or run

```sh
xcodebuild -project CommandsMenu.xcodeproj -scheme CommandsMenu \
  -destination 'platform=macOS' -parallel-testing-enabled NO test
```

Use macOS 26 or later for the [post-quantum interoperability checks](../shared/fixtures/README.md). Tests use temporary files, synthetic provider processes and loopback connections. They need the Xcode command line tools, Python 3 and permission to bind localhost. They do not require a production account. Live sign-in, invitations and two-account relay behavior require separate end-to-end verification.
