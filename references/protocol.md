# KeePassHTTP protocol notes

This skill uses the protocol described in the upstream KeePassHTTP README:

- Repository: https://github.com/pfn/keepasshttp
- README protocol section: https://github.com/pfn/keepasshttp/blob/master/README.md#protocol

## Key points

- KeePassHTTP listens on local HTTP by default, commonly `localhost:19455` or `127.0.0.1:19455`.
- The first trust step is `associate`, which sends a newly generated 256-bit AES key to KeePassHTTP and requires user approval in KeePass.
- Later requests use `test-associate` to confirm the saved client id and AES key still work.
- Read lookups use `get-logins` or `get-logins-count`.
- Requests and encrypted response fields use AES-256-CBC.
- The IV is the decoded request or response `Nonce`.
- The `Verifier` is the AES-encrypted base64 form of the nonce, used to prove both sides share the same key.
- Entry fields such as title, login, password, and UUID arrive encrypted and must be decrypted with the response nonce.

## Assumptions in this skill

- Padding is PKCS7, implemented with Python `cryptography`.
- The helper stores only the returned KeePassHTTP client id and AES key in `~/.config/keepasshttp-secrets/client.json`.
- The helper is intentionally read-only and does not implement `set-login`.

## When to read this file

- Change request/response handling in `scripts/read_secret.py`.
- Diagnose verifier mismatches or association failures.
- Extend the helper to support more KeePassHTTP request types.
