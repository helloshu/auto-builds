#!/usr/bin/env python3
"""Unit tests for transient network retry handling in .github/scripts/vault-api.sh and transit-crypto.sh."""

from __future__ import annotations

import email.message
import http.client
import io
from pathlib import Path
import types
import unittest
from unittest import mock
import urllib.error

REPO_ROOT = Path(__file__).resolve().parents[1]
VAULT_API_SH = REPO_ROOT / ".github/scripts/vault-api.sh"
TRANSIT_CRYPTO_SH = REPO_ROOT / ".github/scripts/transit-crypto.sh"


def _load_heredoc_python(script_path: Path, module_name: str) -> types.ModuleType:
    raw = script_path.read_text(encoding="utf-8")
    marker = "<<'PY'\n"
    start = raw.index(marker) + len(marker)
    end = raw.rindex("\nPY\n")
    py_src = raw[start:end]
    mod = types.ModuleType(module_name)
    mod.__name__ = module_name
    exec(compile(py_src, str(script_path), "exec"), mod.__dict__)
    return mod


vault_mod = _load_heredoc_python(VAULT_API_SH, "vault_api_embedded")
transit_mod = _load_heredoc_python(TRANSIT_CRYPTO_SH, "transit_crypto_embedded")


class _FakeHTTPResponse:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self._body = body
        self.status = status

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        return False


def _http_error(url: str, code: int, body: bytes = b"{}", headers: dict[str, str] | None = None) -> urllib.error.HTTPError:
    msg = email.message.Message()
    for k, v in (headers or {}).items():
        msg[k] = v
    return urllib.error.HTTPError(url, code, f"HTTP {code}", msg, io.BytesIO(body))


class VaultApiRetryTests(unittest.TestCase):
    def test_gh_request_retries_remote_disconnected_and_recovers(self) -> None:
        url = "https://api.github.com/repos/example-org/sample-coord/releases/tags/cloudbox-android-3.1.0"
        calls = 0

        def fake_urlopen(req, timeout=120):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise http.client.RemoteDisconnected("Remote end closed connection without response")
            if calls == 2:
                raise ConnectionResetError("Connection reset by peer")
            return _FakeHTTPResponse(b'{"tag_name": "cloudbox-android-3.1.0", "draft": false}')

        with (
            mock.patch.object(vault_mod.urllib.request, "urlopen", side_effect=fake_urlopen),
            mock.patch.object(vault_mod.time, "sleep") as mock_sleep,
        ):
            payload = vault_mod.gh_request("GET", url, token="tok", allow_404=True, retries=4)

        self.assertEqual(calls, 3)
        self.assertEqual(payload, {"tag_name": "cloudbox-android-3.1.0", "draft": False})
        self.assertEqual([c.args[0] for c in mock_sleep.call_args_list], [2, 4])

    def test_gh_request_returns_none_on_404_when_allowed_without_retry(self) -> None:
        url = "https://api.github.com/repos/example-org/sample-coord/releases/tags/missing"
        with (
            mock.patch.object(
                vault_mod.urllib.request,
                "urlopen",
                side_effect=_http_error(url, 404, b'{"message":"Not Found"}'),
            ) as mock_open,
            mock.patch.object(vault_mod.time, "sleep") as mock_sleep,
        ):
            res = vault_mod.gh_request("GET", url, token="tok", allow_404=True, retries=4)

        self.assertIsNone(res)
        self.assertEqual(mock_open.call_count, 1)
        mock_sleep.assert_not_called()

    def test_gh_request_does_not_retry_non_transient_403(self) -> None:
        url = "https://api.github.com/repos/example-org/sample-coord/releases"
        with (
            mock.patch.object(
                vault_mod.urllib.request,
                "urlopen",
                side_effect=_http_error(url, 403, b'{"message":"Forbidden"}'),
            ) as mock_open,
            mock.patch.object(vault_mod.time, "sleep") as mock_sleep,
        ):
            with self.assertRaisesRegex(RuntimeError, "HTTP 403"):
                vault_mod.gh_request("GET", url, token="tok", retries=4)

        self.assertEqual(mock_open.call_count, 1)
        mock_sleep.assert_not_called()

    def test_download_asset_text_retries_remote_disconnected_on_redirect(self) -> None:
        redirect_url = "https://objects.githubusercontent.com/github-production-release-asset/123"
        api_calls = 0
        blob_calls = 0

        class FakeOpener:
            def open(self, req, timeout=120):
                nonlocal api_calls
                api_calls += 1
                if api_calls == 1:
                    raise http.client.RemoteDisconnected("Remote end closed connection without response")
                raise _http_error(req.full_url, 302, headers={"Location": redirect_url})

        def fake_blob_open(req_or_url, timeout=120):
            nonlocal blob_calls
            blob_calls += 1
            if isinstance(req_or_url, vault_mod.urllib.request.Request):
                self.assertIsNone(req_or_url.get_header("Authorization"))
            if blob_calls == 1:
                raise http.client.IncompleteRead(b"part", 64)
            return _FakeHTTPResponse(b"deadbeef" * 8 + b"  sample.apk\n")

        with (
            mock.patch.object(vault_mod.urllib.request, "build_opener", return_value=FakeOpener()),
            mock.patch.object(vault_mod.urllib.request, "urlopen", side_effect=fake_blob_open),
            mock.patch.object(vault_mod.time, "sleep") as mock_sleep,
        ):
            text = vault_mod.download_asset_text("example-org/sample-coord", "tok", 42, retries=4)

        self.assertIn("sample.apk", text)
        self.assertEqual(api_calls, 3)
        self.assertEqual(blob_calls, 2)
        self.assertEqual(mock_sleep.call_count, 2)

    def test_download_asset_text_rejects_untrusted_redirect_targets(self) -> None:
        for bad_loc in (
            "http://objects.githubusercontent.com/github-production-release-asset/123",
            "https://evil.example/asset.bin",
            "https://objects.githubusercontent.com.evil.example/asset.bin",
        ):
            class FakeBadOpener:
                def open(self, req, timeout=120, _loc=bad_loc):
                    raise _http_error(req.full_url, 302, headers={"Location": _loc})

            with (
                mock.patch.object(vault_mod.urllib.request, "build_opener", return_value=FakeBadOpener()),
                mock.patch.object(vault_mod.urllib.request, "urlopen") as mock_urlopen,
            ):
                with self.assertRaisesRegex(RuntimeError, "untrusted GitHub asset redirect"):
                    vault_mod.download_asset_text("example-org/sample-coord", "tok", 99, retries=1)
                mock_urlopen.assert_not_called()

    def test_transit_purge_urlopen_retry_recovers_from_remote_disconnected(self) -> None:
        url = "https://api.github.com/repos/example-org/auto-builds/actions/runs/1/artifacts?per_page=100"
        calls = 0

        def fake_urlopen(req, timeout=30):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise http.client.RemoteDisconnected("Remote end closed connection without response")
            return _FakeHTTPResponse(b'{"artifacts": []}')

        with (
            mock.patch.object(transit_mod.urllib.request, "urlopen", side_effect=fake_urlopen),
            mock.patch.object(transit_mod.time, "sleep") as mock_sleep,
        ):
            raw = transit_mod._urlopen_retry(url, headers={"Authorization": "Bearer tok"}, method="GET")

        self.assertEqual(raw, b'{"artifacts": []}')
        self.assertEqual(calls, 2)
        mock_sleep.assert_called_once_with(1)


if __name__ == "__main__":
    unittest.main()
