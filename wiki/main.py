import hashlib
import json
import os
import re
import secrets
import sqlite3
import time
from contextlib import asynccontextmanager
from io import BytesIO
from pathlib import Path
from typing import Annotated, Literal
from zipfile import ZIP_DEFLATED, ZipFile

import nh3
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from markdown_it import MarkdownIt
from pydantic import BaseModel, Field, StringConstraints, field_validator

from wiki.db import database, initialize, passwords

STATIC = Path(__file__).with_name("static")
SESSION_SECONDS = 12 * 60 * 60
USERNAME_PATTERN = r"^[a-z0-9][a-z0-9_-]{1,39}$"
PATH_PATTERN = re.compile(r"(?:/[a-z0-9][a-z0-9_-]{0,62})+")
WINDOWS_NAMES = {"con", "prn", "aux", "nul", "conin", "conout"} | {
    f"{prefix}{number}" for prefix in ("com", "lpt") for number in range(10)
}
markdown = MarkdownIt("commonmark", {"html": False})
bearer = HTTPBearer(auto_error=False)
Role = Literal["admin", "editor", "reader"]
Username = Annotated[str, StringConstraints(pattern=USERNAME_PATTERN)]


class Credentials(BaseModel):
    username: Username
    password: str = Field(min_length=8, max_length=128)


class NewUser(Credentials):
    role: Literal["editor", "reader"]


class User(BaseModel):
    username: str
    role: Role


class Session(User):
    token: str


class MarkdownSource(BaseModel):
    content: str = Field(default="", max_length=100_000)


class PageInput(MarkdownSource):
    title: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=150)]
    tags: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("tags")
    @classmethod
    def normalize_tags(cls, values: list[str]) -> list[str]:
        tags = [value.strip().casefold() for value in values]
        if any(not tag or len(tag) > 30 or "," in tag for tag in tags):
            raise ValueError("Tags must contain 1–30 characters without commas")
        return list(dict.fromkeys(tags))


class NewPage(PageInput):
    path: str = Field(examples=["/docs/nlp"], max_length=180)

    @field_validator("path")
    @classmethod
    def validate_path(cls, path: str) -> str:
        if not PATH_PATTERN.fullmatch(path) or WINDOWS_NAMES.intersection(path.split("/")):
            raise ValueError("Use lowercase Latin letters, digits, hyphens or underscores in /path")
        return path


class PageInfo(BaseModel):
    path: str
    title: str
    tags: list[str]


class Page(PageInfo):
    content: str
    html: str


class Preview(BaseModel):
    html: str


class TreeNode(BaseModel):
    name: str
    page: PageInfo | None = None
    children: list["TreeNode"] = Field(default_factory=list)


@asynccontextmanager
async def lifespan(app: FastAPI):
    username = os.getenv("MINIWIKI_ADMIN_USERNAME", "admin")
    if not re.fullmatch(USERNAME_PATTERN, username):
        raise RuntimeError("Invalid MINIWIKI_ADMIN_USERNAME")
    app.state.db_path = Path(os.getenv("MINIWIKI_DB", "data/miniwiki.sqlite3"))
    initialize(app.state.db_path, username)
    app.state.dummy_hash = passwords.hash(secrets.token_hex(32))
    yield


app = FastAPI(title="MiniWiki API", version="1.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


def get_db_path(request: Request) -> Path:
    return request.app.state.db_path


DbPath = Annotated[Path, Depends(get_db_path)]
Token = Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]
AuthErrors = {401: {"description": "A valid Bearer token is required"}}
RoleErrors = {**AuthErrors, 403: {"description": "Role does not permit this operation"}}
ReadErrors = {**AuthErrors, 404: {"description": "Page is missing or not visible"}}
WriteErrors = {**RoleErrors, 404: {"description": "Page not found"}}
Conflict = {409: {"description": "The identifier already exists"}}


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def unauthorized(message: str) -> HTTPException:
    return HTTPException(401, message, headers={"WWW-Authenticate": "Bearer"})


def current_user(token: Token, path: DbPath) -> User:
    if token is not None:
        with database(path) as connection:
            row = connection.execute(
                """
                SELECT users.username, users.role FROM users JOIN sessions USING (username)
                WHERE sessions.token_hash = ? AND sessions.expires > ?
                """,
                (token_hash(token.credentials), int(time.time())),
            ).fetchone()
        if row:
            return User(**dict(row))
    raise unauthorized("Sign in first")


SignedIn = Annotated[User, Depends(current_user)]


def require_admin(user: SignedIn) -> User:
    if user.role != "admin":
        raise HTTPException(403, "Administrator role required")
    return user


def require_editor(user: SignedIn) -> User:
    if user.role == "reader":
        raise HTTPException(403, "Editor or administrator role required")
    return user


Admin = Annotated[User, Depends(require_admin)]
Editor = Annotated[User, Depends(require_editor)]


def render_markdown(content: str) -> str:
    return nh3.clean(markdown.render(content))


def page_info(row: sqlite3.Row) -> PageInfo:
    return PageInfo(path=row["path"], title=row["title"], tags=json.loads(row["tags"]))


def page_details(row: sqlite3.Row) -> Page:
    return Page(**page_info(row).model_dump(), content=row["content"],
                html=render_markdown(row["content"]))


def visible_pages(role: Role) -> str:
    # This SQL fragment is fixed; no values from a request are interpolated.
    if role == "reader":
        return "EXISTS (SELECT 1 FROM json_each(pages.tags) WHERE value = 'public')"
    return "1 = 1"


@app.get("/", include_in_schema=False)
def home() -> FileResponse:
    return FileResponse(STATIC / "index.html", headers={
        "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                   "img-src 'self' https: http:; object-src 'none'; "
                                   "base-uri 'none'; frame-ancestors 'none'",
    })


@app.get("/health", tags=["System"])
def health() -> dict[str, str]:
    """Return a liveness result after the application has started."""
    return {"status": "ok"}


@app.post("/api/login", tags=["Accounts"], responses=AuthErrors)
def login(form: Credentials, request: Request, path: DbPath, response: Response) -> Session:
    """Exchange credentials for a Bearer token valid for 12 hours."""
    with database(path) as connection:
        row = connection.execute(
            "SELECT username, role, password_hash FROM users WHERE username = ?",
            (form.username,),
        ).fetchone()
        password_hash = row["password_hash"] if row else request.app.state.dummy_hash
        try:
            passwords.verify(password_hash, form.password)
        except VerifyMismatchError:
            raise unauthorized("Invalid username or password") from None
        if row is None:
            raise unauthorized("Invalid username or password")
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        connection.execute("DELETE FROM sessions WHERE expires <= ?", (now,))
        connection.execute(
            "INSERT INTO sessions VALUES (?, ?, ?)",
            (token_hash(token), row["username"], now + SESSION_SECONDS),
        )
    response.headers["Cache-Control"] = "no-store"
    return Session(username=row["username"], role=row["role"], token=token)


@app.get("/api/me", tags=["Accounts"], responses=AuthErrors)
def me(user: SignedIn) -> User:
    """Return the identity and role associated with the current token."""
    return user


@app.post("/api/logout", status_code=204, tags=["Accounts"], responses=AuthErrors)
def logout(user: SignedIn, token: Token, path: DbPath) -> None:
    """Invalidate the current Bearer token."""
    with database(path) as connection:
        connection.execute(
            "DELETE FROM sessions WHERE token_hash = ?", (token_hash(token.credentials),)
        )


@app.post("/api/users", status_code=201, tags=["Accounts"], responses={**RoleErrors, **Conflict})
def create_user(form: NewUser, admin: Admin, path: DbPath) -> User:
    """Create an editor or reader account (admin only)."""
    password_hash = passwords.hash(form.password)
    with database(path) as connection:
        try:
            connection.execute(
                "INSERT INTO users VALUES (?, ?, ?)", (form.username, password_hash, form.role)
            )
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Username already exists") from None
    return User(username=form.username, role=form.role)


@app.get("/api/pages", tags=["Pages"], responses=AuthErrors)
def list_pages(user: SignedIn, path: DbPath, q: str = "", tag: str = "") -> list[PageInfo]:
    """Search visible pages by title or Markdown text; optionally filter by exact tag."""
    q, tag = q.strip().casefold(), tag.strip().casefold()
    with database(path) as connection:
        rows = connection.execute(
            f"""
            SELECT path, title, tags FROM pages WHERE {visible_pages(user.role)}
            AND (? = '' OR instr(casefold(title), ?) > 0 OR instr(casefold(content), ?) > 0)
            AND (? = '' OR EXISTS (SELECT 1 FROM json_each(pages.tags) WHERE value = ?))
            ORDER BY path
            """,
            (q, q, q, tag, tag),
        ).fetchall()
    return [page_info(row) for row in rows]


@app.get("/api/tree", tags=["Pages"], responses=AuthErrors)
def tree(user: SignedIn, path: DbPath) -> list[TreeNode]:
    """Return navigation branches derived only from visible page paths."""
    roots: list[TreeNode] = []
    nodes: dict[str, TreeNode] = {}
    for info in list_pages(user, path):
        children = roots
        prefix = ""
        for segment in info.path[1:].split("/"):
            prefix += "/" + segment
            if prefix not in nodes:
                nodes[prefix] = TreeNode(name=segment)
                children.append(nodes[prefix])
            children = nodes[prefix].children
        nodes[info.path].page = info
    return roots


@app.post("/api/preview", tags=["Pages"], responses=RoleErrors)
def preview(form: MarkdownSource, editor: Editor) -> Preview:
    """Render sanitized Markdown without saving it (editor or admin)."""
    return Preview(html=render_markdown(form.content))


@app.post("/api/pages", status_code=201, tags=["Pages"], responses={**RoleErrors, **Conflict})
def create_page(form: NewPage, editor: Editor, path: DbPath) -> Page:
    """Create a page at a unique hierarchical path (editor or admin)."""
    with database(path) as connection:
        try:
            row = connection.execute(
                "INSERT INTO pages VALUES (?, ?, ?, ?) RETURNING *",
                (form.path, form.title, form.content, json.dumps(form.tags)),
            ).fetchone()
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Page path already exists") from None
    return page_details(row)


@app.get("/api/pages/{page_path:path}", tags=["Pages"], responses=ReadErrors)
def read_page(page_path: str, user: SignedIn, path: DbPath) -> Page:
    """Read one visible page; use docs/nlp as the page_path for /docs/nlp."""
    with database(path) as connection:
        row = connection.execute(
            f"SELECT * FROM pages WHERE path = ? AND {visible_pages(user.role)}",
            ("/" + page_path,),
        ).fetchone()
    if row is None:
        raise HTTPException(404, "Page not found")
    return page_details(row)


@app.put("/api/pages/{page_path:path}", tags=["Pages"], responses=WriteErrors)
def update_page(page_path: str, form: PageInput, editor: Editor, path: DbPath) -> Page:
    """Replace the title, content and tags at an existing path (editor or admin)."""
    with database(path) as connection:
        row = connection.execute(
            "UPDATE pages SET title = ?, content = ?, tags = ? WHERE path = ? RETURNING *",
            (form.title, form.content, json.dumps(form.tags), "/" + page_path),
        ).fetchone()
    if row is None:
        raise HTTPException(404, "Page not found")
    return page_details(row)


@app.delete("/api/pages/{page_path:path}", status_code=204, tags=["Pages"], responses=WriteErrors)
def delete_page(page_path: str, editor: Editor, path: DbPath) -> None:
    """Delete exactly one page; descendants keep their paths (editor or admin)."""
    with database(path) as connection:
        result = connection.execute("DELETE FROM pages WHERE path = ?", ("/" + page_path,))
        if result.rowcount == 0:
            raise HTTPException(404, "Page not found")


@app.get(
    "/api/export", tags=["Pages"], response_class=Response,
    responses={**RoleErrors, 200: {
        "description": "ZIP archive of raw Markdown files",
        "content": {"application/zip": {"schema": {"type": "string", "format": "binary"}}},
    }},
)
def export_pages(admin: Admin, path: DbPath) -> Response:
    """Download all pages in a ZIP file reflecting their paths (admin only)."""
    with database(path) as connection:
        rows = connection.execute("SELECT path, content FROM pages ORDER BY path").fetchall()
    buffer = BytesIO()
    with ZipFile(buffer, "w", ZIP_DEFLATED) as archive:
        for row in rows:
            archive.writestr(row["path"][1:] + ".md", row["content"])
    return Response(
        buffer.getvalue(), media_type="application/zip",
        headers={"Content-Disposition": 'attachment; filename="miniwiki.zip"'},
    )
