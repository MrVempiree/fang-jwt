![fang-jwt banner](assets/banner.svg)

# fang-jwt

A client-side JWT inspector that decodes JSON Web Tokens and flags weak patterns — entirely in your browser.

## Features

- **Safe decoding** — header, payload, and signature presence shown in readable claim tables. Decoding is not verification, and the tool says so plainly: it never claims a token is genuine.
- **Weak-pattern checks** with severity levels:
  - `alg=none` and missing/empty signatures
  - Missing `exp`, expired tokens, and long-lived tokens (over a week / over 30 days)
  - Sensitive data sitting in the payload (passwords, secrets, card fields — payloads are only base64-encoded). Claim names are matched on whole words, so `secretary` is not flagged while `user_secret`, `apiKey` and `passwordHash` are.
  - Suspicious `kid` header values (path-traversal / SQL-looking hints)
  - Missing `typ`, `iss`, and `aud` claims, future `iat`/`nbf` values, privileged role claims. `exp`/`iat`/`nbf` accept numeric strings too, as some issuers emit them that way.
- **Live expiry countdown** that ticks down to the `exp` time.
- **Built-in samples** — one click loads a weak token or a well-formed short-lived token.
- **Copyable summary** — a plain-text digest of the token and its findings, ready to paste into notes or a report.
- **Private by design** — everything runs client-side. Tokens are never uploaded, stored, or sent anywhere; there are no network calls.

## Usage

Open `index.html` in any modern browser — that's it. No build step and no server required. If you prefer, serve the folder with any static server, e.g. `python3 -m http.server`.

**Live demo:** _placeholder — add the hosted URL here once published._

## Privacy

Your token never leaves the page. Paste tokens only on machines you trust, and treat decoded claims as untrusted until a server has verified the signature.

## Authorized use

Use this tool only on tokens from systems you own or are explicitly authorized to test.

## Tests

```sh
node --test tests/*.test.mjs
```

## License

MIT — see [LICENSE](LICENSE). Built by Lavish Gangwar.
