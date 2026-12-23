"""Smoke tests verifying the clean MockTransport adversarial harness."""

import httpx


async def test_mock_server_vercel_404_has_dynamic_id(mock_transport):
    async with httpx.AsyncClient(transport=mock_transport) as client:
        r1 = await client.get("https://example.test/api/profile/1")
        r2 = await client.get("https://example.test/api/profile/2")
    assert r1.status_code == 404
    assert r2.status_code == 404
    assert r1.text != r2.text
    assert "NOT_FOUND" in r1.text


async def test_mock_server_429_recovers_on_replay(mock_transport):
    async with httpx.AsyncClient(transport=mock_transport) as client:
        r1 = await client.get("https://example.test/api/limited")
        r2 = await client.get("https://example.test/api/limited")
    assert r1.status_code == 429
    assert r2.status_code == 200


async def test_mock_server_auth_redirect_and_logout_trap(mock_transport):
    async with httpx.AsyncClient(transport=mock_transport, follow_redirects=False) as client:
        unauth = await client.get("https://example.test/admin")
        assert unauth.status_code == 302
        assert unauth.headers["location"] == "/login"

        login = await client.post(
            "https://example.test/login",
            data={"username": "patient", "password": "pass"},
        )
        assert login.status_code == 302
        assert "session_token=valid_session_abc" in login.headers["set-cookie"]

        auth = await client.get("https://example.test/admin")
        assert auth.status_code == 200

        await client.get("https://example.test/logout")
        after_logout = await client.get("https://example.test/admin")
        assert after_logout.status_code == 302
