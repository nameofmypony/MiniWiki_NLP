import sqlite3
from io import BytesIO
from zipfile import ZipFile

import pytest
from fastapi.testclient import TestClient

from wiki.main import app

PASSWORD = "local-test-password"
PUBLIC = {
    "path": "/docs/nlp",
    "title": "Обработка текста",
    "content": "# Введение\nТокенизация: деление текста на токены.",
    "tags": ["Public", "nlp", "nlp"],
}
PRIVATE = {
    "path": "/staff/notes",
    "title": "Заметки",
    "content": "Токенизация для редактора.",
    "tags": ["not-public"],
}


@pytest.fixture
def wiki(monkeypatch, tmp_path):
    monkeypatch.setenv("MINIWIKI_DB", str(tmp_path / "test.sqlite3"))
    monkeypatch.setenv("MINIWIKI_ADMIN_USERNAME", "admin")
    monkeypatch.setenv("MINIWIKI_ADMIN_PASSWORD", PASSWORD)
    with TestClient(app) as client:
        yield client


def sign_in(client, username):
    response = client.post("/api/login", json={"username": username, "password": PASSWORD})
    assert response.status_code == 200
    return {"Authorization": f"Bearer {response.json()['token']}"}


def create_account(client, admin, role):
    response = client.post(
        "/api/users",
        headers=admin,
        json={"username": role, "password": PASSWORD, "role": role},
    )
    assert response.status_code == 201
    return sign_in(client, role)


def test_health_and_openapi(wiki):
    assert wiki.get("/health").json() == {"status": "ok"}
    assert wiki.get("/").status_code == 200
    assert wiki.get("/static/wiki.js").status_code == 200
    spec = wiki.get("/openapi.json").json()
    assert "HTTPBearer" in spec["components"]["securitySchemes"]
    assert "/api/pages/{page_path}" in spec["paths"]
    assert "application/zip" in spec["paths"]["/api/export"]["get"]["responses"]["200"]["content"]


def test_page_crud(wiki):
    admin = sign_in(wiki, "admin")
    assert wiki.post("/api/pages", headers=admin, json=PUBLIC).status_code == 201
    assert wiki.post("/api/pages", headers=admin, json=PUBLIC).status_code == 409
    assert wiki.post("/api/pages", headers=admin, json={**PUBLIC, "path": "/Bad"}).status_code == 422
    assert wiki.post("/api/pages", headers=admin, json={**PUBLIC, "path": "/prn"}).status_code == 422

    url = "/api/pages/docs/nlp"
    page = wiki.get(url, headers=admin).json()
    assert page["tags"] == ["public", "nlp"]
    assert page["path"] == PUBLIC["path"]
    assert page["content"] == PUBLIC["content"]
    assert wiki.put(url, headers=admin, json={**PUBLIC, "title": "NLP"}).json()["title"] == "NLP"
    assert wiki.delete(url, headers=admin).status_code == 204
    assert wiki.get(url, headers=admin).status_code == 404


def test_markdown_is_sanitized_in_preview_and_saved_page(wiki):
    admin = sign_in(wiki, "admin")
    content = "# Заголовок\n\n**Жирный**\n\n<script type=\"text/plain\">marker</script>"
    preview = wiki.post("/api/preview", headers=admin, json={"content": content}).json()["html"]
    response = wiki.post("/api/pages", headers=admin, json={**PUBLIC, "content": content})
    assert response.status_code == 201
    saved = wiki.get("/api/pages/docs/nlp", headers=admin).json()["html"]
    assert preview == saved
    assert "<h1>Заголовок</h1>" in saved
    assert "<strong>Жирный</strong>" in saved
    assert "<script" not in saved
    assert "&lt;script" in saved


def test_search_tags_and_hierarchical_tree(wiki):
    admin = sign_in(wiki, "admin")
    for form in (PUBLIC, PRIVATE, {**PUBLIC, "path": "/docs", "title": "Документы"}):
        assert wiki.post("/api/pages", headers=admin, json=form).status_code == 201

    def paths(**params):
        return [
            page["path"]
            for page in wiki.get("/api/pages", params=params, headers=admin).json()
        ]

    assert paths(q="ОБРАБОТКА") == ["/docs/nlp"]
    assert paths(q="ТОКЕНЫ") == ["/docs", "/docs/nlp"]
    assert paths(q="Токенизация", tag="not-public") == ["/staff/notes"]
    documents, staff = wiki.get("/api/tree", headers=admin).json()
    assert documents["page"]["path"] == "/docs"
    assert documents["children"][0]["page"]["path"] == "/docs/nlp"
    assert staff["page"] is None
    assert staff["children"][0]["page"]["path"] == "/staff/notes"


def test_permissions_for_all_three_roles(wiki):
    admin = sign_in(wiki, "admin")
    editor = create_account(wiki, admin, "editor")
    reader = create_account(wiki, admin, "reader")
    assert wiki.get("/api/pages").status_code == 401
    for headers, form in [(editor, PUBLIC), (admin, PRIVATE)]:
        assert wiki.post("/api/pages", headers=headers, json=form).status_code == 201

    assert wiki.get("/api/pages/docs/nlp", headers=reader).status_code == 200
    assert wiki.get("/api/pages/staff/notes", headers=reader).status_code == 404
    assert wiki.get("/api/pages/staff/notes", headers=editor).status_code == 200
    rows = wiki.get("/api/pages", headers=reader, params={"q": "токенизация"}).json()
    assert [row["path"] for row in rows] == ["/docs/nlp"]
    tree = wiki.get("/api/tree", headers=reader).json()
    assert [node["name"] for node in tree] == ["docs"]
    assert tree[0]["children"][0]["page"]["path"] == "/docs/nlp"
    assert wiki.post("/api/pages", headers=reader, json=PUBLIC).status_code == 403
    assert wiki.post("/api/preview", headers=reader, json={"content": "Черновик"}).status_code == 403
    assert wiki.put("/api/pages/docs/nlp", headers=reader, json=PUBLIC).status_code == 403
    assert wiki.delete("/api/pages/docs/nlp", headers=reader).status_code == 403
    assert wiki.put("/api/pages/docs/nlp", headers=editor, json=PUBLIC).status_code == 200
    for headers in (editor, reader):
        assert wiki.get("/api/export", headers=headers).status_code == 403
        assert wiki.post(
            "/api/users",
            headers=headers,
            json={"username": "other", "password": PASSWORD, "role": "reader"},
        ).status_code == 403
    assert wiki.get("/api/export", headers=admin).status_code == 200
    assert wiki.delete("/api/pages/staff/notes", headers=editor).status_code == 204


def test_export_preserves_original_markdown_and_paths(wiki):
    admin = sign_in(wiki, "admin")
    parent = {**PUBLIC, "path": "/docs", "title": "Документы"}
    for page in (PUBLIC, PRIVATE, parent):
        assert wiki.post("/api/pages", headers=admin, json=page).status_code == 201
    response = wiki.get("/api/export", headers=admin)
    assert response.headers["content-type"] == "application/zip"
    with ZipFile(BytesIO(response.content)) as archive:
        assert set(archive.namelist()) == {"docs.md", "docs/nlp.md", "staff/notes.md"}
        assert archive.read("docs/nlp.md").decode() == PUBLIC["content"]
        assert archive.read("staff/notes.md").decode() == PRIVATE["content"]


def test_session_hash_and_revocation(wiki):
    bad_login = wiki.post("/api/login", json={"username": "admin", "password": "wrong-pass"})
    assert bad_login.status_code == 401
    headers = sign_in(wiki, "admin")
    assert wiki.get("/api/me", headers=headers).json() == {"username": "admin", "role": "admin"}
    with sqlite3.connect(app.state.db_path) as connection:
        password_hash = connection.execute("SELECT password_hash FROM users").fetchone()[0]
        token_hash = connection.execute("SELECT token_hash FROM sessions").fetchone()[0]
    assert password_hash.startswith("$argon2id$")
    assert len(token_hash) == 64 and token_hash != headers["Authorization"].split()[1]
    assert wiki.post("/api/logout", headers=headers).status_code == 204
    assert wiki.get("/api/me", headers=headers).status_code == 401


def test_preserves_data_and_admin_on_restart(wiki, monkeypatch):
    headers = sign_in(wiki, "admin")
    assert wiki.post("/api/pages", headers=headers, json=PUBLIC).status_code == 201
    monkeypatch.setenv("MINIWIKI_ADMIN_PASSWORD", "changed-environment")
    with TestClient(app) as restarted:
        headers = sign_in(restarted, "admin")
        assert restarted.get("/api/pages/docs/nlp", headers=headers).status_code == 200
