"""Phase 5: pages render with real data, the CSP holds on every page, nothing is hard-coded or leaky."""
import re
import pytest
from sqlalchemy import text
from app.db import engine
from conftest import Client, make_user, user_id, PDF

PAGES = ["/", "/documents", "/shared", "/access", "/audit", "/settings", "/profile", "/security/logins", "/notifications"]


def test_every_page_sends_the_strict_csp_and_has_no_inline_style_or_script(alice, admin):
    doc = alice.upload()
    for client, paths in ((alice, PAGES + [f"/documents/{doc}", f"/documents/{doc}/access"]), (admin, ["/", "/audit/integrity"])):
        for p in paths:
            r = client.c.get(p)
            assert r.status_code == 200, p
            csp = r.headers["content-security-policy"]
            assert "default-src 'none'" in csp and "script-src" not in csp.replace("default-src 'none'", "") and "unsafe-inline" not in csp
            body = r.text
            assert not re.search(r"<script|\sstyle=|<style|\son[a-z]+=", body), p   # nothing the CSP would have to allow
            assert "https://" not in body.replace("https://www.w3.org", "") or "http" not in re.findall(r'(?:src|href)="(https?://[^"]+)"', body)
    for anon in ("/", "/login", "/signup"):
        r = Client("x").c.get(anon)
        assert r.status_code == 200, anon
        assert "default-src 'none'" in r.headers["content-security-policy"]
        assert not re.search(r"<script|\sstyle=|<style|\son[a-z]+=", r.text), anon


def test_static_assets_are_cacheable_but_pages_and_documents_never_are(alice):
    css = alice.c.get("/static/trustvault.css")
    assert css.status_code == 200 and "max-age" in css.headers["cache-control"] and "private" not in css.headers["cache-control"]
    assert alice.c.get("/static/fonts/ibm-plex-sans-latin-400-normal.woff2").status_code == 200
    assert "no-store" in alice.c.get("/documents").headers["cache-control"]


def test_overview_numbers_are_the_real_numbers(alice, bob):
    doc = alice.upload(name="a.pdf"); alice.upload(name="b.pdf")
    alice.share(doc, bob.email, "download"); alice.share(alice.upload(name="c.pdf"), bob.email, "view")
    bob.c.get(f"/documents/{doc}/preview"); bob.c.get(f"/documents/{doc}/preview"); bob.c.get(f"/documents/{doc}/download")
    alice.revoke(doc, user_id(bob.email))
    from app import stats
    from app.db import SessionLocal
    from app.models import User
    with SessionLocal() as db:
        s = stats.overview(db, db.get(User, user_id(alice.email)))
        sb = stats.overview(db, db.get(User, user_id(bob.email)))
    assert (s["owned"], s["active_given"], s["revoked"], s["views"], s["downloads"]) == (3, 1, 1, 2, 1)
    assert (sb["owned"], sb["shared"], sb["views"]) == (0, 1, 0)   # bob's own view counts are about HIS documents
    assert s["tone"] == "good" and "All 3" in s["headline"]
    assert s["series_total"] == sum(n for _, n in s["series"]) and len(s["series"]) == 14
    # the page shows exactly these figures
    page = alice.c.get("/").text
    assert re.search(r"Successful views</dt><dd>2</dd>", page) and re.search(r"Revoked grants</dt><dd>1</dd>", page)


def test_new_user_sees_honest_empty_states_not_fake_numbers(alice):
    page = alice.c.get("/").text
    assert "You have not uploaded anything yet." in page and "No activity in the last 14 days" in page
    assert "Nothing. No failed integrity checks" in page
    assert "You have not uploaded anything" in alice.c.get("/documents").text
    assert "Nothing has been shared with you" in alice.c.get("/shared").text
    assert "Nobody else has access to anything of yours" in alice.c.get("/access").text


def test_overview_turns_red_when_a_document_is_tampered(alice):
    doc = alice.upload()
    with engine.begin() as c:
        c.execute(text("UPDATE documents SET content=:b WHERE id=:d"), {"b": b"tampered", "d": doc})
    assert alice.c.get(f"/documents/{doc}/download").status_code == 409
    page = alice.c.get("/").text
    assert 'data-tone="bad"' in page and "failed an integrity check" in page and "no longer matches its fingerprint" in page


def test_admin_sees_chain_status_but_ordinary_users_do_not_get_it(alice, admin):
    assert "Audit chain" in admin.c.get("/").text and "events verified" in admin.c.get("/").text
    assert "events verified" not in alice.c.get("/").text and "verified by administrators" in alice.c.get("/").text


def test_shared_with_me_lists_only_live_grants(alice, bob):
    d1, d2 = alice.upload(name="one.pdf"), alice.upload(name="two.pdf")
    alice.share(d1, bob.email, "view"); alice.share(d2, bob.email, "download")
    alice.revoke(d2, user_id(bob.email))
    page = bob.c.get("/shared").text
    assert "one.pdf" in page and "two.pdf" not in page and alice.email in page


# ---------- Access Control Center ----------
def test_user_search_is_exact_rate_limited_and_owner_only(alice, bob, mallory, monkeypatch):
    from app import config
    doc = alice.upload()
    hit = alice.c.get(f"/documents/{doc}/access", params={"q": bob.email})
    assert hit.status_code == 200 and bob.email in hit.text and "Grant access" in hit.text
    part = alice.c.get(f"/documents/{doc}/access", params={"q": bob.email.split("@")[0]})   # no prefix browsing
    assert "No registered user has the address" in part.text and bob.email not in part.text
    assert "No registered user has the address" in alice.c.get(f"/documents/{doc}/access", params={"q": "ghost@test.local"}).text
    assert mallory.c.get(f"/documents/{doc}/access", params={"q": bob.email}).status_code == 404   # not the owner
    assert bob.c.get(f"/documents/{doc}/access").status_code == 404
    fresh = make_user("dave")  # own bucket: alice's earlier lookups above already count against her
    fdoc = fresh.upload()
    monkeypatch.setitem(config.LIMITS, "user_search", (2, 3600))
    codes = [fresh.c.get(f"/documents/{fdoc}/access", params={"q": f"x{i}@test.local"}).status_code for i in range(4)]
    assert codes == [200, 200, 429, 429]
    erin = make_user("erin"); edoc = erin.upload()  # dave is now blocked, but another user's bucket is untouched
    assert erin.c.get(f"/documents/{edoc}/access", params={"q": "x@test.local"}).status_code == 200


def test_access_pages_reflect_grants_and_revokes_live(alice, bob):
    doc = alice.upload(name="contract.pdf")
    alice.share(doc, bob.email, "download")
    assert bob.email in alice.c.get("/access").text and bob.email in alice.c.get(f"/documents/{doc}/access").text
    alice.revoke(doc, user_id(bob.email))
    live = alice.c.get("/access").text
    assert "Nobody else has access" in live
    page = alice.c.get(f"/documents/{doc}/access").text
    assert "Ended access" in page and "revoked" in page


def test_access_center_is_not_reachable_by_non_owners(alice, bob):
    doc = alice.upload()
    alice.share(doc, bob.email, "download")
    for path in (f"/documents/{doc}/access", f"/audit?doc={doc}"):
        assert bob.c.get(path).status_code in (403, 404)


# ---------- Security settings ----------
def test_password_change_signs_out_other_sessions_and_logs_once(alice):
    other = Client(alice.email, "correct-horse-battery").login()
    assert other.c.get("/documents").status_code == 200
    r = alice.c.post("/settings/password", data={"csrf": alice.csrf(), "current": "correct-horse-battery",
                                                  "new": "a-brand-new-passphrase", "confirm": "a-brand-new-passphrase"})
    assert r.status_code == 303
    assert other.c.get("/documents").status_code == 303          # the other session is gone
    assert alice.c.get("/documents").status_code == 200          # this one survives
    with engine.connect() as c:
        n = c.execute(text("SELECT COUNT(*) FROM audit_log WHERE action='password_change' AND actor_id=:u"), {"u": user_id(alice.email)}).scalar()
    assert n == 1
    assert Client(alice.email, "correct-horse-battery").raw_login().status_code == 401   # old password dead
    assert Client(alice.email, "a-brand-new-passphrase").raw_login().status_code == 303


@pytest.mark.parametrize("current,new,confirm,msg", [
    ("wrong-password-xx", "a-brand-new-passphrase", "a-brand-new-passphrase", "current password is not correct"),
    ("correct-horse-battery", "a-brand-new-passphrase", "different-passphrase!", "do not match"),
    ("correct-horse-battery", "short", "short", "at least 10"),
    ("correct-horse-battery", "correct-horse-battery", "correct-horse-battery", "different from the current"),
])
def test_password_change_rejects_bad_input_and_logs_nothing(alice, current, new, confirm, msg):
    with engine.connect() as c:
        before = c.execute(text("SELECT COUNT(*) FROM audit_log WHERE action='password_change'")).scalar()
    r = alice.c.post("/settings/password", data={"csrf": alice.csrf(), "current": current, "new": new, "confirm": confirm})
    assert r.status_code == 400 and msg in r.text
    with engine.connect() as c:
        assert c.execute(text("SELECT COUNT(*) FROM audit_log WHERE action='password_change'")).scalar() == before
    assert Client(alice.email, "correct-horse-battery").raw_login().status_code == 303   # password unchanged


def test_settings_actions_need_csrf_and_login(alice):
    assert alice.c.post("/settings/password", data={"csrf": "x", "current": "a", "new": "b", "confirm": "b"}).status_code == 403
    assert alice.c.post("/settings/sessions/revoke", data={"csrf": "x"}).status_code == 403
    anon = Client("x").c
    assert anon.get("/settings").status_code == 303 and anon.post("/settings/password", data={}).status_code in (303, 422)


def test_sign_out_other_sessions_logs_only_when_something_happened(alice):
    with engine.connect() as c:
        q = text("SELECT COUNT(*) FROM audit_log WHERE action='sessions_revoked' AND actor_id=:u")
        u = user_id(alice.email)
        assert alice.c.post("/settings/sessions/revoke", data={"csrf": alice.csrf()}).status_code == 303
        assert c.execute(q, {"u": u}).scalar() == 0          # no other sessions: nothing happened, nothing logged
    other = Client(alice.email, "correct-horse-battery").login()
    alice.c.post("/settings/sessions/revoke", data={"csrf": alice.csrf()})
    assert other.c.get("/documents").status_code == 303
    with engine.connect() as c:
        assert c.execute(q, {"u": u}).scalar() == 1


# ---------- profile, errors, landing ----------
def test_profile_shows_account_facts_and_login_lands_on_overview(alice):
    page = alice.c.get("/profile").text
    assert alice.email in page and "Standard user" in page
    r = Client(alice.email, "correct-horse-battery")
    resp = r.raw_login()
    assert resp.status_code == 303 and resp.headers["location"] == "/"


def test_browsers_get_html_errors_and_api_callers_keep_json(alice):
    doc = alice.upload()
    ghost = Client("g").c
    ghost2 = make_user("ghost")
    html = ghost2.c.get(f"/documents/{doc}", headers={"accept": "text/html"})
    assert html.status_code == 404 and "<h1>Not found</h1>" in html.text and doc not in html.text.replace("/documents/" + doc, "")
    js = ghost2.c.get(f"/documents/{doc}")
    assert js.status_code == 404 and js.json() == {"detail": "Not found"}


def test_public_homepage_and_logout_flow():
    anon = Client("landing@test.local").c
    home = anon.get("/")
    assert home.status_code == 200
    assert "Secure Your Digital Assets." in home.text
    assert "A Safer Digital Future." in home.text
    for required in ("Solutions", "Platform", "Security", "Pricing", "Get Protected", "Get Started", "Explore Platform",
                     "Login", "Secure File Sharing", "Access Control", "Security Monitoring", "Audit Trail",
                     "Secure File Storage", "SHA-256 File Integrity Verification", "Permission-Based File Sharing",
                     "Access Revocation", "Audit Trail Monitoring"):
        assert required in home.text, required

    user = make_user("flow")
    dash = user.c.get("/")
    assert "Documents I own" in dash.text
    for nav_label in ("Overview", "My Documents", "Shared with Me", "Manage Access",
                      "Activity / Audit Logs", "Security", "Profile", "Logout"):
        assert nav_label in dash.text, nav_label
    out = user.c.post("/logout", data={"csrf": user.csrf()})
    assert out.status_code == 303 and out.headers["location"] == "/"
    assert "Secure Your Digital Assets." in user.c.get("/").text
