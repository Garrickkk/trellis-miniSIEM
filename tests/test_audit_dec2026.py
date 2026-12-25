"""Regression tests for the bugs found in the December 2026 audit.

Same idea as test_regressions.py: every test here failed before its fix, except
the ones marked as controls, which check that a fix didn't over-correct."""

import subprocess
import sys
from pathlib import Path

import pytest

from trellis.engine import Pipeline
from trellis.rules import load_rules
from trellis.storage import Storage

ROOT = Path(__file__).resolve().parent.parent
RULES = load_rules(ROOT / "rules")


@pytest.fixture
def db(tmp_path):
    return str(tmp_path / "t.db")


def ingest(db, *files):
    """One run of the program: open the database, ingest, close it."""
    store = Storage(db)
    try:
        return Pipeline(store, RULES).ingest(files)
    finally:
        store.close()


def alerts(db, rule_id=""):
    store = Storage(db)
    try:
        return [dict(a) for a in store.list_alerts(rule_id=rule_id, limit=500)]
    finally:
        store.close()


def rule_ids(db):
    return {a["rule_id"] for a in alerts(db)}


def sshd(when: str, msg: str) -> str:
    return f"{when}+07:00 web01 sshd[1]: {msg}\n"


def failed(when: str, ip: str = "203.0.113.9", user: str = "deploy") -> str:
    return sshd(when, f"Failed password for {user} from {ip} port 4000 ssh2")


def web(path: str, when: str = "31/Oct/2026:10:00:00", status: int = 200,
        ip: str = "203.0.113.9") -> str:
    return f'{ip} - - [{when} +0700] "GET {path} HTTP/1.1" {status} 1 "-" "x"\n'


# ---- 1. one request could hang the SQL injection rule --------------------------

def test_sqli_rule_cannot_be_hung_by_one_request(tmp_path):
    """Each extra /**/ doubled the matching time, so 40 of them never finished.
    Runs in a separate process because a stuck regex can't be interrupted."""
    log = tmp_path / "access.log"
    log.write_text(web("/p?id=union" + "/**/" * 40))
    subprocess.run([sys.executable, "-m", "trellis", "--db", str(tmp_path / "t.db"),
                    "ingest", "-q", str(log)], cwd=ROOT, timeout=20, check=True,
                   capture_output=True)


@pytest.mark.parametrize("payload", [
    "union%20select", "UNION%20ALL%20SELECT", "union/**/select", "union/*a*//*b*/select",
    "union%20/*x*/%20all%20select", "union/*%0a*/select",
])
def test_union_select_variants_are_still_caught(db, tmp_path, payload):   # control
    log = tmp_path / "access.log"
    log.write_text(web(f"/p?id=1%20{payload}%201"))
    ingest(db, log)
    assert "web-sql-injection" in rule_ids(db)


# ---- 2. rsyslog folds repeated lines --------------------------------------------

def test_folded_repeats_count_as_separate_failures(db, tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(
        failed("2026-10-31T11:00:00")
        + sshd("2026-10-31T11:00:09", "message repeated 5 times: [ Failed password for deploy "
                                      "from 203.0.113.9 port 4000 ssh2]")
        + sshd("2026-10-31T11:00:12", "Accepted password for deploy from 203.0.113.9 port 4001 ssh2"))
    assert ingest(db, log).events == 7
    assert {"ssh-brute-force", "ssh-brute-force-success"} <= rule_ids(db)


def test_absurd_repeat_count_is_capped(db, tmp_path):
    """The count is just text in a log, so it can't be allowed to fill the database."""
    log = tmp_path / "auth.log"
    log.write_text(sshd("2026-10-31T11:00:00", "message repeated 999999999 times: "
                        "[ Failed password for deploy from 203.0.113.9 port 4000 ssh2]"))
    assert ingest(db, log).events == 1000
