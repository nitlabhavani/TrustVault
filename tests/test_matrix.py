"""Exhaustive authorization matrix: every role x every document operation, with the expected status AND a check of
what the operation did (or, when refused, did NOT do) to the real state. Guarantees G1, G2, G3, G4."""
import pytest
from conftest import Client, make_user, user_id, PDF

ROLES = ["anon", "stranger", "viewer", "downloader", "owner", "admin"]
SECRET = b"secret contents"


@pytest.fixture(scope="module")
def cast():
    class Cast: pass
    c = Cast()
    c.owner, c.viewer, c.downloader, c.stranger, c.target = (
        make_user(n) for n in ("mx-owner", "mx-viewer", "mx-down", "mx-stranger", "mx-target"))
    c.admin = Client("admin@test.local", "admin-password-123").login()
    c.anon = Client("anon@test.local")
    return c


def fresh_doc(c):
    d = c.owner.upload(name="matrix.pdf")
    for who, level in ((c.viewer, "view"), (c.downloader, "download"), (c.target, "download")):
        assert c.owner.share(d, who.email, level).status_code == 303
    return d


def csrf_for(client):
    return "x" if client.email.startswith("anon@") else client.csrf()


# action -> (method, url builder, form builder, {role: expected status})
ACTIONS = {
    "detail":      ("GET",  lambda d: f"/documents/{d}",          None, dict(anon=303, stranger=404, viewer=200, downloader=200, owner=200, admin=200)),
    "preview":     ("GET",  lambda d: f"/documents/{d}/preview",  None, dict(anon=303, stranger=404, viewer=200, downloader=200, owner=200, admin=404)),
    "download":    ("GET",  lambda d: f"/documents/{d}/download", None, dict(anon=303, stranger=404, viewer=403, downloader=200, owner=200, admin=404)),
    "access_page": ("GET",  lambda d: f"/documents/{d}/access",   None, dict(anon=303, stranger=404, viewer=403, downloader=403, owner=200, admin=200)),
    "doc_timeline": ("GET", lambda d: f"/audit?doc={d}",          None, dict(anon=303, stranger=404, viewer=403, downloader=403, owner=200, admin=200)),
    "share":       ("POST", lambda d: f"/documents/{d}/share",    lambda c: {"email": c.stranger.email, "level": "view"},
                    dict(anon=303, stranger=404, viewer=403, downloader=403, owner=303, admin=303)),
    "revoke":      ("POST", lambda d: f"/documents/{d}/revoke",   lambda c: {"user_id": user_id(c.target.email)},
                    dict(anon=303, stranger=404, viewer=403, downloader=403, owner=303, admin=303)),
    "delete":      ("POST", lambda d: f"/documents/{d}/delete",   lambda c: {},
                    dict(anon=303, stranger=404, viewer=403, downloader=403, owner=303, admin=303)),
}


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("action", list(ACTIONS))
def test_authorization_matrix(cast, action, role):
    method, url, form, expected = ACTIONS[action]
    doc = fresh_doc(cast)
    who = getattr(cast, role)
    if method == "GET":
        r = who.c.get(url(doc))
    else:
        r = who.c.post(url(doc), data={"csrf": csrf_for(who), **form(cast)})
    assert r.status_code == expected[role], f"{role} {action}: got {r.status_code}"
    allowed = expected[role] in (200, 303) and role not in ("anon",) and not (method == "GET" and role == "anon")

    if method == "GET" and expected[role] != 200:  # a refusal must not leak the file or its fingerprint
        assert SECRET not in r.content
        assert "c23c0118724838e35a9" not in r.text
    if action == "share":      # effect (or absence of effect) on the real state
        got = cast.stranger.c.get(f"/documents/{doc}/preview").status_code
        assert got == (200 if allowed else 404)
    elif action == "revoke":
        got = cast.target.c.get(f"/documents/{doc}/download").status_code
        assert got == (404 if allowed else 200)
    elif action == "delete":
        got = cast.owner.c.get(f"/documents/{doc}").status_code
        assert got == (404 if allowed else 200)
