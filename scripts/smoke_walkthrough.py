#!/usr/bin/env python3
"""Black-box walkthrough of the evaluator flow against ANY running TrustVault (local or deployed).

    python scripts/smoke_walkthrough.py http://127.0.0.1:8000
    ADMIN_EMAIL=... ADMIN_PASSWORD=... python scripts/smoke_walkthrough.py https://your-app.example   # also verifies the chain
    python scripts/smoke_walkthrough.py URL --a a@x.io:password1234 --b b@x.io:password1234            # reuse accounts

It only speaks HTTP (no database access). It registers two throwaway accounts unless you pass existing ones. Note the
sign-up rate limit (10 per hour per address by default): each run registers two accounts. A server running with
ENV=production sets Secure cookies, so use an https:// URL for those. Exit code 0 only if every step passes.
Requires: pip install httpx
"""
import argparse, hashlib, os, re, secrets, sys
import httpx

PW = "walkthrough-pass-" + secrets.token_hex(4)
BODY = b"%PDF-1.4\n% TrustVault walkthrough " + secrets.token_bytes(16).hex().encode() + b"\n"
results = []


def check(label, ok, detail=""):
    results.append(ok)
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}" + (f"  ({detail})" if detail and not ok else ""))


def token(c, page):
    m = re.search(r'name="csrf" value="([^"]+)"', c.get(page).text)
    if not m:
        sys.exit(f"could not find a CSRF token on {page} (is this a TrustVault server?)")
    return m.group(1)


def login(base, email, pw, register):
    c = httpx.Client(base_url=base, follow_redirects=False, timeout=30)
    if register:
        r = c.post("/signup", data={"email": email, "password": pw, "csrf": token(c, "/signup")})
        if r.status_code != 303:
            sys.exit(f"sign-up failed for {email}: HTTP {r.status_code} {r.text[:120]!r}")
    r = c.post("/login", data={"email": email, "password": pw, "csrf": token(c, "/login")})
    if r.status_code != 303:
        sys.exit(f"login failed for {email}: HTTP {r.status_code}. (http:// against ENV=production? Secure cookies need https)")
    return c


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("base")
    ap.add_argument("--a"); ap.add_argument("--b")
    args = ap.parse_args()
    base = args.base.rstrip("/")
    ea, pa = args.a.split(":", 1) if args.a else (f"walk-a-{secrets.token_hex(4)}@example.com", PW)
    eb, pb = args.b.split(":", 1) if args.b else (f"walk-b-{secrets.token_hex(4)}@example.com", PW)
    print(f"Target: {base}\n1. Two independent accounts")
    A, B = login(base, ea, pa, not args.a), login(base, eb, pb, not args.b)
    anon = httpx.Client(base_url=base, follow_redirects=False, timeout=30)
    check("both accounts can sign in and reach their documents page", A.get("/documents").status_code == 200 and B.get("/documents").status_code == 200)

    print("2. Upload a private document")
    r = A.post("/documents", data={"csrf": token(A, "/documents")}, files={"file": ("walkthrough.pdf", BODY, "application/pdf")})
    check("upload accepted", r.status_code == 303)
    doc = r.headers["location"].rsplit("/", 1)[1]
    fp = hashlib.sha256(BODY).hexdigest()

    print("3. Private by default: nobody else can reach it")
    for name, path in (("page", ""), ("preview", "/preview"), ("download", "/download")):
        check(f"other user: {name} refused (404)", B.get(f"/documents/{doc}{path}").status_code == 404)
        check(f"anonymous: {name} redirected to login", anon.get(f"/documents/{doc}{path}").status_code == 303)

    print("4. Share with VIEW only")
    r = A.post(f"/documents/{doc}/share", data={"csrf": token(A, "/documents"), "email": eb, "level": "view"})
    check("share accepted", r.status_code == 303)
    check("view user can preview", B.get(f"/documents/{doc}/preview").status_code == 200)
    check("view user cannot download (403)", B.get(f"/documents/{doc}/download").status_code == 403)

    print("5. Upgrade to DOWNLOAD")
    A.post(f"/documents/{doc}/share", data={"csrf": token(A, "/documents"), "email": eb, "level": "download"})
    r = B.get(f"/documents/{doc}/download")
    check("download user gets the exact bytes", r.status_code == 200 and r.content == BODY)

    print("6. Only the owner controls sharing")
    t = token(B, "/documents")
    check("recipient cannot share", B.post(f"/documents/{doc}/share", data={"csrf": t, "email": eb, "level": "download"}).status_code == 403)
    check("recipient cannot delete", B.post(f"/documents/{doc}/delete", data={"csrf": t}).status_code == 403)

    print("7. Access passport and fingerprint")
    page = A.get(f"/documents/{doc}").text
    check("passport shows the correct SHA-256", fp in page)
    check("passport shows the document as verified", "Verified" in page)
    check("recipient does NOT see other people's activity", "Activity on this document" not in B.get(f"/documents/{doc}").text)

    print("8. Revoke: the very same URLs stop working immediately")
    uid = re.search(r'name="user_id" value="([^"]+)"', A.get(f"/documents/{doc}/access").text)
    check("owner can find the recipient's grant", uid is not None)
    if uid:
        r = A.post(f"/documents/{doc}/revoke", data={"csrf": token(A, "/documents"), "user_id": uid.group(1)})
        check("revoke accepted", r.status_code == 303)
    for name, path in (("page", ""), ("preview", "/preview"), ("download", "/download")):
        check(f"revoked user: {name} refused (404)", B.get(f"/documents/{doc}{path}").status_code == 404)

    print("9. Evidence")
    tl = A.get(f"/audit?doc={doc}").text
    check("owner's timeline shows upload, share, permission change, revoke",
          all(w in tl for w in ("Uploaded", "Shared", "Changed permission on", "Revoked access to")))
    check("recipient cannot read the document's timeline", B.get(f"/audit?doc={doc}").status_code == 404)
    ae, ap_ = os.environ.get("ADMIN_EMAIL"), os.environ.get("ADMIN_PASSWORD")
    if ae and ap_:
        try:
            adm = login(base, ae, ap_, False)
            v = adm.get("/audit/verify")
            check("admin: audit chain verifies", v.status_code == 200 and v.json().get("ok") is True, v.text[:100])
        except SystemExit as e:
            check("admin login", False, str(e))
    else:
        print("  [skip] audit chain verification (set ADMIN_EMAIL and ADMIN_PASSWORD to include it)")
    bad = results.count(False)
    print(f"\n{len(results) - bad}/{len(results)} checks passed")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
