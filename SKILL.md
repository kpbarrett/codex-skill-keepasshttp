---
name: keepasshttp-secrets
description: Read credentials and other stored secrets from a local KeePass database through the KeePassHTTP plugin while minimizing exposure of secret values and never echoing decrypted payloads unless explicitly requested. Use when Codex needs to fetch a username, password, or matching entry for a service URL from a local KeePass/KeePassHTTP setup, especially for one-off secret lookups, CLI automation, or verifying which entry KeePassHTTP would return for a URL.
---

# KeePassHTTP Secrets

## Overview

Use the bundled helper instead of re-implementing the KeePassHTTP protocol. Installation creates a machine-local KeePassHTTP association, stores the returned client id and AES key for reuse on that system, and uses that association for all later read-only secret lookups until it is explicitly replaced or lost.

## Warning

- Never expose secret values unless the user explicitly asked for that exact field.
- Do not print passwords, API keys, recovery codes, or full decrypted entry payloads in explanations, logs, examples, or debugging output.
- Return the smallest safe field set and redact any unrelated secret material.

## Preconditions

- Confirm KeePass is running locally with the KeePassHTTP plugin enabled.
- Confirm the target database is unlocked, or pass `--trigger-unlock` so KeePassHTTP can prompt for unlock.
- Expect the first successful use on a machine to require approving a new client inside KeePass.
- Treat retrieved secrets as sensitive output. Return only the field the user asked for when possible, and never expand to a full secret payload unless explicitly requested.

## Installation

Use the skill directory as the working directory:

```bash
cd /path/to/keepasshttp-secrets
```

Install the skill on the current system:

```bash
make install
```

- `make install` installs dependencies and creates the KeePassHTTP association for the current user profile on this machine.
- Approve the new client inside KeePass when prompted.
- The saved association lives at `~/.config/keepasshttp-secrets/client.json` and is reused for the lifetime of the plugin on that system.

Validate the skill without touching KeePassHTTP:

```bash
make test
```

Create the association manually without reinstalling:

```bash
make associate
```

Recreate the association if the file is deleted, the key is lost, or KeePassHTTP stops accepting the saved client:

```bash
make reauthorize
```

Read the first matching password for a URL:

```bash
poetry run python scripts/read_secret.py https://example.com --field password --first
```

Count matching entries without printing decrypted entry fields:

```bash
poetry run python scripts/read_secret.py https://example.com
```

Inspect all matching entries as JSON only when full decrypted output is explicitly needed:

```bash
poetry run python scripts/read_secret.py https://example.com --field json
```

## Workflow

### 1. Associate once per machine/user profile

- Installation creates the KeePassHTTP association and stores the client id and AES key in `~/.config/keepasshttp-secrets/client.json`.
- The helper reuses that stored association for the lifetime of the plugin on the current system and user profile.
- If the saved association is missing or stale, the helper automatically re-associates unless `--no-auto-associate` is passed.
- If KeePass prompts for approval, wait for that approval before retrying other commands.

### 2. Query by service URL

- Pass the canonical service URL as the positional argument.
- Use `--submit-url` when the login form submit target differs from the main URL.
- KeePassHTTP decides which entries match; if multiple entries match, prefer `--field json` to inspect them or `--first` to accept the first match.

### 3. Minimize output

- Use `--field password`, `--field login`, `--field title`, `--field uuid`, or `--field count` for narrow output.
- Use `--field json` only when the user actually needs the full decrypted payload.
- If a command would reveal more secret data than needed, narrow the field first.

## Operational Notes

- The helper defaults to `http://localhost:19455`.
- Override the endpoint with `--endpoint` or `KEEPASSHTTP_ENDPOINT`.
- Use `--client-file` to isolate credentials per workspace or machine profile.
- Override the saved association path with `--client-file` or `KEEPASSHTTP_CLIENT_FILE`.
- Use `make reauthorize` or `--reauthorize` if the stored client id/key no longer works.
- The bundled helper is read-only. It does not implement `set-login`.
- If `client.json` is deleted, rerun `make install`, `make associate`, or `make reauthorize` to create a fresh association.
- If a command fails, summarize the error without echoing any retrieved secret values.

## Troubleshooting

- If connection fails, verify KeePassHTTP is listening on `localhost:19455`, or pass the correct URL with `--endpoint`.
- If the response says the database is locked, retry with `--trigger-unlock` and approve the unlock in KeePass.
- If association succeeds but later requests fail verification, rerun `make reauthorize`.
- If matching is surprising, inspect all matches with `--field json` and compare the URL stored in KeePass.
- When troubleshooting, do not paste decrypted fields into the response unless the user explicitly asked for them.

## Resources

- Use `scripts/read_secret.py` for all normal read flows.
- Read `references/protocol.md` only when changing the helper or debugging protocol-level failures.
