#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import requests
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

DEFAULT_ENDPOINT = os.environ.get("KEEPASSHTTP_ENDPOINT", "http://localhost:19455")
DEFAULT_CLIENT_FILE = Path(
    os.environ.get(
        "KEEPASSHTTP_CLIENT_FILE",
        Path.home() / ".config" / "keepasshttp-secrets" / "client.json",
    )
)


class KeepassHTTPError(RuntimeError):
    pass


def b64encode_bytes(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def b64decode_text(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"))


def encrypt_text(plaintext: str, key: bytes, iv: bytes) -> str:
    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    padded = padder.update(plaintext.encode("utf-8")) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    return b64encode_bytes(ciphertext)


def decrypt_text(ciphertext_b64: str, key: bytes, iv: bytes) -> str:
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded = decryptor.update(b64decode_text(ciphertext_b64)) + decryptor.finalize()
    unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
    plaintext = unpadder.update(padded) + unpadder.finalize()
    return plaintext.decode("utf-8")


@dataclass
class ClientState:
    client_id: str
    key_b64: str
    endpoint: str

    @property
    def key_bytes(self) -> bytes:
        return b64decode_text(self.key_b64)


class KeepassHTTPClient:
    def __init__(
        self,
        endpoint: str = DEFAULT_ENDPOINT,
        client_file: Path = DEFAULT_CLIENT_FILE,
        timeout: float = 10.0,
        trigger_unlock: bool = False,
    ) -> None:
        self.endpoint = endpoint
        self.client_file = client_file
        self.timeout = timeout
        self.trigger_unlock = trigger_unlock
        self.state = self._load_state()
        if self.state is not None and endpoint == DEFAULT_ENDPOINT:
            self.endpoint = self.state.endpoint

    def _load_state(self) -> ClientState | None:
        if not self.client_file.exists():
            return None
        data = json.loads(self.client_file.read_text())
        return ClientState(
            client_id=data["client_id"],
            key_b64=data["key_b64"],
            endpoint=data.get("endpoint", self.endpoint),
        )

    def _save_state(self, state: ClientState) -> None:
        self.client_file.parent.mkdir(parents=True, exist_ok=True)
        self.client_file.write_text(
            json.dumps(
                {
                    "client_id": state.client_id,
                    "key_b64": state.key_b64,
                    "endpoint": state.endpoint,
                },
                indent=2,
            )
            + "\n"
        )
        os.chmod(self.client_file, 0o600)
        self.state = state

    def _post(self, payload: dict[str, Any], key: bytes | None = None) -> dict[str, Any]:
        try:
            response = requests.post(self.endpoint, json=payload, timeout=self.timeout)
            response.raise_for_status()
        except requests.RequestException as exc:
            raise KeepassHTTPError(f"request to {self.endpoint} failed: {exc}") from exc

        try:
            data = response.json()
        except ValueError as exc:
            raise KeepassHTTPError("KeePassHTTP returned non-JSON data") from exc

        if key is not None:
            self._verify_response(data, key)
        return data

    def _verify_response(self, data: dict[str, Any], key: bytes) -> None:
        nonce_b64 = data.get("Nonce")
        verifier_b64 = data.get("Verifier")
        if not nonce_b64 or not verifier_b64:
            raise KeepassHTTPError("KeePassHTTP response is missing Nonce or Verifier")
        iv = b64decode_text(nonce_b64)
        verifier = decrypt_text(verifier_b64, key, iv)
        if verifier != nonce_b64:
            raise KeepassHTTPError("KeePassHTTP verifier mismatch")

    def _build_request(
        self,
        request_type: str,
        key: bytes,
        include_id: bool = True,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        iv = os.urandom(16)
        nonce_b64 = b64encode_bytes(iv)
        payload: dict[str, Any] = {
            "RequestType": request_type,
            "TriggerUnlock": self.trigger_unlock,
            "Nonce": nonce_b64,
            "Verifier": encrypt_text(nonce_b64, key, iv),
        }
        if include_id and self.state is not None:
            payload["Id"] = self.state.client_id
        if extra:
            payload.update(extra)
        return payload

    def test_associate(self) -> bool:
        if self.state is None:
            return False
        payload = self._build_request("test-associate", key=self.state.key_bytes)
        data = self._post(payload, key=self.state.key_bytes)
        return bool(data.get("Success"))

    def associate(self) -> ClientState:
        key = os.urandom(32)
        key_b64 = b64encode_bytes(key)
        payload = self._build_request(
            "associate",
            key=key,
            include_id=False,
            extra={"Key": key_b64},
        )
        data = self._post(payload, key=key)
        if not data.get("Success"):
            raise KeepassHTTPError(data.get("Error") or "association failed")
        client_id = data.get("Id")
        if not client_id:
            raise KeepassHTTPError("association succeeded but no client id was returned")
        state = ClientState(client_id=client_id, key_b64=key_b64, endpoint=self.endpoint)
        self._save_state(state)
        return state

    def ensure_associated(self, reauthorize: bool = False, auto_associate: bool = True) -> None:
        if reauthorize:
            self.associate()
            return
        if self.state is not None:
            if self.test_associate():
                return
            if not auto_associate:
                raise KeepassHTTPError("saved KeePassHTTP association is stale")
        if not auto_associate:
            raise KeepassHTTPError("no KeePassHTTP association exists")
        self.associate()

    def get_logins(
        self,
        url: str,
        submit_url: str | None = None,
        auto_associate: bool = True,
        reauthorize: bool = False,
    ) -> list[dict[str, Any]]:
        self.ensure_associated(reauthorize=reauthorize, auto_associate=auto_associate)
        assert self.state is not None
        request_nonce = os.urandom(16)
        request_nonce_b64 = b64encode_bytes(request_nonce)
        payload = {
            "RequestType": "get-logins",
            "TriggerUnlock": self.trigger_unlock,
            "Id": self.state.client_id,
            "Nonce": request_nonce_b64,
            "Verifier": encrypt_text(request_nonce_b64, self.state.key_bytes, request_nonce),
            "Url": encrypt_text(url, self.state.key_bytes, request_nonce),
            "SubmitUrl": encrypt_text(submit_url or url, self.state.key_bytes, request_nonce),
            "SortSelection": "true",
        }
        data = self._post(payload, key=self.state.key_bytes)
        if not data.get("Success"):
            raise KeepassHTTPError(data.get("Error") or "get-logins failed")
        response_nonce_b64 = data.get("Nonce")
        if not response_nonce_b64:
            raise KeepassHTTPError("response is missing Nonce")
        response_iv = b64decode_text(response_nonce_b64)
        entries = data.get("Entries") or []
        return [self._decrypt_entry(entry, response_iv) for entry in entries]

    def _decrypt_entry(self, entry: dict[str, Any], iv: bytes) -> dict[str, Any]:
        assert self.state is not None
        decrypted = {
            "title": decrypt_text(entry["Name"], self.state.key_bytes, iv),
            "login": decrypt_text(entry["Login"], self.state.key_bytes, iv),
            "password": decrypt_text(entry["Password"], self.state.key_bytes, iv),
            "uuid": decrypt_text(entry["Uuid"], self.state.key_bytes, iv),
        }
        string_fields = entry.get("StringFields")
        if isinstance(string_fields, list):
            decrypted["string_fields"] = [
                self._decrypt_string_field(item, iv) for item in string_fields
            ]
        elif isinstance(string_fields, dict):
            decrypted["string_fields"] = {
                key: self._decrypt_optional(value, iv) for key, value in string_fields.items()
            }
        else:
            decrypted["string_fields"] = string_fields
        return decrypted

    def _decrypt_string_field(self, item: Any, iv: bytes) -> Any:
        if not isinstance(item, dict):
            return item
        return {key: self._decrypt_optional(value, iv) for key, value in item.items()}

    def _decrypt_optional(self, value: Any, iv: bytes) -> Any:
        assert self.state is not None
        if not isinstance(value, str) or not value:
            return value
        try:
            return decrypt_text(value, self.state.key_bytes, iv)
        except Exception:
            return value


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Read secrets from KeePassHTTP.")
    parser.add_argument("url", nargs="?", help="service URL to query")
    parser.add_argument("--submit-url", help="submit URL if different from the main URL")
    parser.add_argument(
        "--field",
        choices=("json", "title", "login", "password", "uuid", "count"),
        default="count",
        help="output only one field when possible",
    )
    parser.add_argument("--first", action="store_true", help="accept the first matching entry")
    parser.add_argument(
        "--associate-only",
        action="store_true",
        help="create or refresh the local KeePassHTTP association and exit",
    )
    parser.add_argument(
        "--no-auto-associate",
        action="store_true",
        help="fail instead of auto-associating when the saved client is missing or stale",
    )
    parser.add_argument(
        "--reauthorize",
        action="store_true",
        help="force a new KeePassHTTP association before reading",
    )
    parser.add_argument(
        "--trigger-unlock",
        action="store_true",
        help="allow KeePassHTTP to prompt KeePass to unlock the database",
    )
    parser.add_argument("--endpoint", default=DEFAULT_ENDPOINT, help="KeePassHTTP endpoint")
    parser.add_argument(
        "--client-file",
        type=Path,
        default=DEFAULT_CLIENT_FILE,
        help="path to the saved KeePassHTTP client state",
    )
    parser.add_argument("--timeout", type=float, default=10.0, help="HTTP timeout in seconds")
    return parser.parse_args()


def format_output(entries: list[dict[str, Any]], field: str, first: bool) -> str:
    if field == "count":
        return str(len(entries))
    if field == "json":
        return json.dumps({"count": len(entries), "entries": entries}, indent=2)
    if not entries:
        raise KeepassHTTPError("no matching KeePassHTTP entries were returned")
    if len(entries) > 1 and not first:
        raise KeepassHTTPError(
            "multiple KeePassHTTP entries matched; use --first or --field json"
        )
    return str(entries[0][field])


def main() -> int:
    args = parse_args()
    client = KeepassHTTPClient(
        endpoint=args.endpoint,
        client_file=args.client_file,
        timeout=args.timeout,
        trigger_unlock=args.trigger_unlock,
    )
    try:
        if args.associate_only:
            client.ensure_associated(
                reauthorize=args.reauthorize,
                auto_associate=not args.no_auto_associate,
            )
            assert client.state is not None
            print(
                json.dumps(
                    {
                        "status": "associated",
                        "client_id": client.state.client_id,
                        "client_file": str(args.client_file),
                    },
                    indent=2,
                )
            )
            return 0

        if not args.url:
            raise KeepassHTTPError("url is required unless --associate-only is used")

        entries = client.get_logins(
            url=args.url,
            submit_url=args.submit_url,
            auto_associate=not args.no_auto_associate,
            reauthorize=args.reauthorize,
        )
        print(format_output(entries, args.field, args.first))
        return 0
    except KeepassHTTPError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
