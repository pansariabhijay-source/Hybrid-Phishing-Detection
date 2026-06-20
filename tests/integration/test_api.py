"""Integration tests for the FastAPI scan endpoint."""

import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport

from backend.app.main import app


@pytest_asyncio.fixture
async def client():
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as c:
        yield c


class TestHealth:
    @pytest.mark.asyncio
    async def test_health(self, client: AsyncClient):
        resp = await client.get("/api/v1/health")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] in ("healthy", "degraded")


class TestScan:
    @pytest.mark.asyncio
    async def test_scan_returns_200(self, client: AsyncClient):
        resp = await client.post(
            "/api/v1/scan",
            json={"url": "https://www.google.com", "mode": "fast"},
        )
        assert resp.status_code == 200

    @pytest.mark.asyncio
    async def test_scan_result_shape(self, client: AsyncClient):
        resp = await client.post(
            "/api/v1/scan",
            json={"url": "https://www.google.com", "mode": "fast"},
        )
        body = resp.json()
        assert "scan_id" in body
        assert "verdict" in body
        assert "risk_score" in body
        assert isinstance(body["risk_score"], (int, float))
        assert 0 <= body["risk_score"] <= 100

    @pytest.mark.asyncio
    async def test_known_safe_gets_low_score(self, client: AsyncClient):
        resp = await client.post(
            "/api/v1/scan",
            json={"url": "https://www.google.com", "mode": "fast"},
        )
        body = resp.json()
        assert body["risk_score"] < 50, f"google.com got risk_score={body['risk_score']}"

    @pytest.mark.asyncio
    async def test_invalid_url_returns_422(self, client: AsyncClient):
        resp = await client.post(
            "/api/v1/scan",
            json={"url": "not_a_url", "mode": "fast"},
        )
        assert resp.status_code == 422

    @pytest.mark.asyncio
    async def test_missing_url_returns_422(self, client: AsyncClient):
        resp = await client.post("/api/v1/scan", json={"mode": "fast"})
        assert resp.status_code == 422

    @pytest.mark.asyncio
    async def test_scan_is_cached(self, client: AsyncClient):
        url = "https://example.com"
        await client.post("/api/v1/scan", json={"url": url, "mode": "fast"})
        resp2 = await client.post("/api/v1/scan", json={"url": url, "mode": "fast"})
        assert resp2.json().get("cached") is True


class TestHistory:
    @pytest.mark.asyncio
    async def test_history_shape(self, client: AsyncClient):
        resp = await client.get("/api/v1/history")
        assert resp.status_code == 200
        body = resp.json()
        assert "items" in body
        assert "total" in body
        assert isinstance(body["items"], list)
