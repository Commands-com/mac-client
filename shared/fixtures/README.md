# Relay interoperability fixtures

These JSON files contain **public synthetic test keys**. Never use them for real connections. They are test inputs and are excluded from the application bundle.

| Fixture | Generated with |
| --- | --- |
| [gateway-pq-v2.json](gateway-pq-v2.json) | Node.js and OpenSSL |
| [gateway-pq-v2-native.json](gateway-pq-v2-native.json) | Apple CryptoKit |

[GatewayTests](../../Tests/CommandsCoreTests/GatewayTests.swift) checks both fixtures against the [v2 relay protocol](https://github.com/Commands-com/gateway/blob/main/docs/handshake-v2.md). The native fixture includes a Unicode conversation identifier.

Keep this directory in the source checkout. To run the interoperability test from the repository root on macOS 26 or later, use

```sh
swift test --filter GatewayTests.testPostQuantumOpenSSLAndNativeFixturesInteroperate
```
