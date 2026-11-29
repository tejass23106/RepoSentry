import uuid

from fastapi.testclient import TestClient

from app.core.config import settings
from app.db.session import SessionLocal
from app.main import app
from app.models import Project, Scan


def register(client: TestClient, email: str) -> tuple[dict, str]:
    response = client.post("/api/v1/auth/register", json={"email": email, "password": "correct horse battery"})
    assert response.status_code == 201
    body = response.json()
    client.headers["X-CSRF-Token"] = body["csrf_token"]
    return body, body["csrf_token"]


def test_registration_login_csrf_logout_and_tenant_isolation(real_client):
    assert real_client.get("/api/v1/projects").status_code == 401
    user_a, csrf_a = register(real_client, "a@example.com")
    project = real_client.post(
        "/api/v1/projects",
        json={"repository_url": "https://github.com/acme/widget"},
    )
    assert project.status_code == 201
    project_id = project.json()["id"]
    user_a_policies = real_client.get("/api/v1/policies").json()
    policy_id = user_a_policies[0]["id"]
    with SessionLocal() as db:
        db.add(Project(name="legacy/repo", repository_url="https://github.com/legacy/repo"))
        scan = Scan(project_id=uuid.UUID(project_id))
        db.add(scan)
        db.commit()
        scan_id = str(scan.id)

    real_client.headers.pop("X-CSRF-Token")
    blocked = real_client.post("/api/v1/projects", json={"repository_url": "https://github.com/acme/other"})
    assert blocked.status_code == 403
    real_client.headers["X-CSRF-Token"] = csrf_a

    with TestClient(app) as second_client:
        user_b, _ = register(second_client, "b@example.com")
        assert user_b["user"]["id"] != user_a["user"]["id"]
        assert second_client.get("/api/v1/projects").json() == []
        policies_b = second_client.get("/api/v1/policies").json()
        assert len(policies_b) == 1 and policies_b[0]["id"] != policy_id
        assert second_client.get(f"/api/v1/projects/{project_id}").status_code == 404
        assert second_client.get(f"/api/v1/scans/{scan_id}").status_code == 404
        assert second_client.get(f"/api/v1/policies/{policy_id}").status_code == 404

    assert real_client.post("/api/v1/auth/logout").status_code == 204
    assert real_client.get("/api/v1/auth/me").status_code == 401


def test_login_rejects_bad_password_and_restores_session(real_client):
    register(real_client, "login@example.com")
    real_client.headers.pop("X-CSRF-Token")

    invalid = real_client.post(
        "/api/v1/auth/login",
        json={"email": "login@example.com", "password": "incorrect password"},
    )
    assert invalid.status_code == 401

    accepted = real_client.post(
        "/api/v1/auth/login",
        json={"email": "LOGIN@example.com", "password": "correct horse battery"},
    )
    assert accepted.status_code == 200
    assert accepted.json()["user"]["email"] == "login@example.com"
    assert real_client.get("/api/v1/auth/me").status_code == 200


def test_cors_allowed_and_disallowed_origins(client):
    allowed = client.options(
        "/api/v1/policies",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "PUT",
            "Access-Control-Request-Headers": "content-type,x-csrf-token",
        },
    )
    disallowed = client.options(
        "/api/v1/policies",
        headers={
            "Origin": "https://attacker.example",
            "Access-Control-Request-Method": "PATCH",
        },
    )
    assert allowed.status_code == 200
    assert allowed.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert allowed.headers["access-control-allow-credentials"] == "true"
    assert disallowed.headers.get("access-control-allow-origin") is None


def test_auth_rate_limit_uses_shared_redis_counter(real_client, monkeypatch):
    from app.core import rate_limit

    class FakeRedis:
        counts = {}

        @classmethod
        def from_url(cls, *args, **kwargs):
            return cls()

        def eval(self, _script, _num_keys, key, _window):
            self.counts[key] = self.counts.get(key, 0) + 1
            return self.counts[key], 60

        def close(self):
            pass

    monkeypatch.setattr(settings, "rate_limit_enabled", True)
    monkeypatch.setattr(settings, "login_rate_limit", 1)
    monkeypatch.setattr(rate_limit, "Redis", FakeRedis)
    first = real_client.post("/api/v1/auth/login", json={"email": "unknown@example.com", "password": "x"})
    second = real_client.post("/api/v1/auth/login", json={"email": "unknown@example.com", "password": "x"})
    assert first.status_code == 401
    assert second.status_code == 429
