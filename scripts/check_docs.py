#!/usr/bin/env python3
"""Fails if the documentation says something the code does not back up.

Checks: every `test_...` named in THREATS.md / TESTING.md / PROMPTS.md exists; every `path::name` code reference points at a real
definition; every file path mentioned exists; the README route table matches the real routes in both directions; the
README environment-variable table matches the variables the code reads; counts that can be derived are right.
Run from the repository root:  python scripts/check_docs.py
"""
import os, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("ENV", "test"); os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("AUDIT_HMAC_KEY", "x" * 40)
problems, notes = [], []

def read(p): return (ROOT / p).read_text()
def bad(msg): problems.append(msg)

tests_src = "\n".join(p.read_text() for p in sorted((ROOT / "tests").glob("test_*.py")))
test_names = set(re.findall(r"^\s*def (test_\w+)", tests_src, re.M))

for doc in ("THREATS.md", "TESTING.md", "PROMPTS.md"):
    text = read(doc)
    for name in sorted(set(re.findall(r"`(test_\w+)`", text))):
        if name not in test_names: bad(f"{doc}: test `{name}` does not exist")
    for path, sym in sorted(set(re.findall(r"`([\w./-]+\.py)::(\w+)`", text))):
        f = ROOT / path
        if not f.exists(): bad(f"{doc}: file `{path}` does not exist"); continue
        if not re.search(rf"^\s*(?:async\s+)?(?:def|class)\s+{sym}\b|^{sym}\s*(?::[^=]+)?=", f.read_text(), re.M):
            bad(f"{doc}: `{path}::{sym}` is not defined")
    for path in sorted(set(re.findall(r"`((?:app|tests|scripts|migrations|docs)/[\w./-]+\.\w+)`", text))):
        if not (ROOT / path).exists(): bad(f"{doc}: path `{path}` does not exist")

# ---- README routes <-> real routes
from app.main import app
def walk(routes):
    for r in routes:
        inner = getattr(r, "router", None) or getattr(r, "original_router", None)
        sub = getattr(inner, "routes", None) if inner is not None else getattr(r, "routes", None)
        if sub is not None and not hasattr(r, "methods"): yield from walk(sub)
        elif getattr(r, "methods", None):
            for m in r.methods:
                if m != "HEAD": yield (m, re.sub(r"\{[^}]+\}", "{}", r.path))
real = set(walk(app.routes))
readme = read("README.md")
doc_routes = set()
sect = readme.split("## Pages and routes")[1].split("## Database")[0]
for line in sect.splitlines():
    cells = [c.strip() for c in line.strip().strip("|").split("|")]
    if len(cells) >= 3 and re.match(r"^(GET|POST)(, (GET|POST))*$", cells[0]):
        methods = [m.strip() for m in cells[0].split(",")]
        for path in re.findall(r"`([^`]+)`", cells[1]):
            for m in methods: doc_routes.add((m, re.sub(r"\{[^}]+\}", "{}", path)))
        # "GET, POST | `/signup`, `/login`" lists methods once for several paths: handled by the loop above
for m, p in sorted(real - doc_routes): bad(f"README: real route {m} {p} is not documented")
for m, p in sorted(doc_routes - real): bad(f"README: documented route {m} {p} does not exist")
notes.append(f"routes: {len(real)} real, {len(doc_routes)} documented")

# ---- README env vars <-> code
from app import config
src = "".join(p.read_text() for p in list((ROOT / "app").glob("*.py")) + list((ROOT / "migrations").glob("*.py")))
code_env = set(re.findall(r"environ(?:\.get)?\(?\[?\"([A-Z_]{3,})\"", src)) | {n.upper() + "_LIMIT" for n in config.LIMITS}
code_env.discard("")
conf = readme.split("## Configuration")[1].split("## Install and run")[0]
doc_env = set()
for line in conf.splitlines():
    if line.startswith("|"):
        first = line.strip().strip("|").split("|")[0]
        doc_env |= set(re.findall(r"`([A-Z][A-Z_]+)`", first))
for v in sorted(code_env - doc_env): bad(f"README: environment variable {v} is read by the code but not documented")
for v in sorted(doc_env - code_env): bad(f"README: environment variable {v} is documented but not read by the code")
envx = read(".env.example")
for v in sorted(code_env):
    if v not in envx: notes.append(f".env.example does not mention {v}")
notes.append(f"env vars: {len(code_env)} in code, {len(doc_env)} documented")

# ---- derivable counts
out = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider"], cwd=ROOT, capture_output=True, text=True,
                     env={**os.environ, "DATABASE_URL": "sqlite:///" + str(ROOT / "test_collect.db")}).stdout
m = re.search(r"(\d+) tests? collected", out)
if m:
    n = int(m.group(1)); notes.append(f"test cases collected: {n}")
    if f"{n} test cases" not in readme: bad(f"README says a different number of test cases than the {n} collected")
else: bad("could not collect tests")
for f in ("test_collect.db",): (ROOT / f).unlink(missing_ok=True)
mut_rows = len(re.findall(r"^\| M\d\d \|", read("TESTING.md"), re.M))
notes.append(f"mutation rows in TESTING.md: {mut_rows}")
if mut_rows != 30: bad(f"TESTING.md lists {mut_rows} mutants, expected 30")

for n in notes: print("  note:", n)
if problems:
    print("\nPROBLEMS:"); [print(" -", p) for p in problems]; sys.exit(1)
print("\nOK: documentation matches the code")
