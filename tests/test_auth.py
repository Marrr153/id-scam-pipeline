"""Unit and integration tests for simple reviewer authentication."""

from __future__ import annotations

import unittest

from fastapi.testclient import TestClient

from src.app import create_app
from src.auth import (
    create_session_token,
    hash_password,
    verify_password,
    verify_session_token,
)


class _AuthMockDB:
    def __init__(self) -> None:
        self.users = {
            "jasson": {"id": 1, "username": "JASSON", "password_hash": hash_password("imphnen2026")},
            "zapran": {"id": 2, "username": "ZAPRAN", "password_hash": hash_password("imphnen2026")},
        }
        self.last_reviewer: str | None = None

    def get_user_by_username(self, username: str):
        return self.users.get(username.strip().lower())

    def fetch_review_queue(self, statuses=(), limit=15, exclude_ids=(), reviewer=None):
        self.last_reviewer = reviewer
        return []

    def get_status_counts(self):
        return {}


class TestAuthHelpers(unittest.TestCase):
    def test_password_hash_and_verify(self) -> None:
        hashed = hash_password("rahasia123")
        self.assertTrue(hashed.startswith("pbkdf2_sha256$"))
        self.assertTrue(verify_password("rahasia123", hashed))
        self.assertFalse(verify_password("salah", hashed))

    def test_session_token_roundtrip_and_tamper_rejected(self) -> None:
        token = create_session_token("ZAPRAN", secret="unit-secret")
        self.assertEqual(verify_session_token(token, secret="unit-secret"), "ZAPRAN")
        self.assertIsNone(verify_session_token(token + "x", secret="unit-secret"))
        self.assertIsNone(verify_session_token(token, secret="wrong-secret"))


class TestAppAuthFlow(unittest.TestCase):
    def test_login_session_protects_routes_and_binds_reviewer(self) -> None:
        db = _AuthMockDB()
        app = create_app(db=db, auth_enabled=True)
        client = TestClient(app)

        # Unauthenticated GET / redirects to /login; /api/* returns 401
        r_root = client.get("/", follow_redirects=False)
        self.assertEqual(r_root.status_code, 303)
        self.assertEqual(r_root.headers.get("location"), "/login")

        r_api = client.get("/api/review/queue")
        self.assertEqual(r_api.status_code, 401)

        r_login_page = client.get("/login")
        self.assertEqual(r_login_page.status_code, 200)
        self.assertIn("Masuk ke Dashboard", r_login_page.text)

        # Wrong password rejected
        bad = client.post("/api/auth/login", json={"username": "jasson", "password": "wrong"})
        self.assertEqual(bad.status_code, 401)

        # Valid login (case-insensitive) sets cookie and resolves canonical username
        ok = client.post("/api/auth/login", json={"username": "jasson", "password": "imphnen2026"})
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.json()["username"], "JASSON")

        # Authenticated GET / shows canonical username and readonly reviewer field
        r_dash = client.get("/")
        self.assertEqual(r_dash.status_code, 200)
        self.assertIn('value="JASSON"', r_dash.text)
        self.assertIn("readonly", r_dash.text)

        # Even if query tries to spoof another reviewer, session username wins
        r_q = client.get("/api/review/queue?reviewer=ZAPRAN")
        self.assertEqual(r_q.status_code, 200)
        self.assertEqual(db.last_reviewer, "JASSON")

        # Logout clears session
        r_out = client.post("/api/auth/logout")
        self.assertEqual(r_out.status_code, 200)
        self.assertEqual(client.get("/api/review/queue").status_code, 401)


if __name__ == "__main__":
    unittest.main()
