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
    "union/**/all/**/select", "union/*x*/distinct/*y*/select", "union%20distinct%20select",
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


# ---- 3. grapevine scans of more than one host -------------------------------------

def network_scan(target: str, hosts: dict[str, list[int]]) -> str:
    """grapevine v0.4.1 output for several hosts."""
    lines = [f"Scanning {target} ({len(hosts)} hosts): 1024 port(s), connect scan, 100 threads", "",
             f"Discovering hosts...  {len(hosts)} of {len(hosts)} up (1.02s)"]
    for ip, ports in hosts.items():
        lines += ["", ip, "  Host is up: tcp/22 open",
                  "  PORT      STATE     SERVICE         VERSION"]
        lines += [f"  {f'{p}/tcp':<10}open      unknown" for p in ports]
    return "\n".join(lines) + "\n"


@pytest.mark.parametrize("target", ["10.0.0.0/30", "10.0.0.1 10.0.0.2"])
def test_network_scan_keeps_hosts_apart(db, tmp_path, target):
    first, second = tmp_path / "mon.txt", tmp_path / "tue.txt"
    first.write_text(network_scan(target, {"10.0.0.1": [22, 8080], "10.0.0.2": [22]}))
    result = ingest(db, first)
    assert (result.events, result.skipped_files) == (3, [])
    # 8080 is new on .2 but was already open on .1, which used to hide it
    second.write_text(network_scan(target, {"10.0.0.1": [22, 8080], "10.0.0.2": [22, 8080]}))
    ingest(db, second)
    assert [a["host"] for a in alerts(db, "new-open-port")] == ["10.0.0.2"]


def test_scan_of_one_named_host(db, tmp_path):   # control
    scan = tmp_path / "scan.txt"
    scan.write_text("Scanning web01 (10.0.0.10): 1024 port(s), connect scan, 100 threads\n\n"
                    "10.0.0.10 (web01)\n  Host is up: tcp/22 open\n"
                    "  PORT      STATE     SERVICE         VERSION\n"
                    "  6379/tcp  open      redis           Redis\n")
    ingest(db, scan)
    assert [a["host"] for a in alerts(db, "risky-service-exposed")] == ["10.0.0.10"]


# ---- 8. live mode kept the database locked ------------------------------------------

def test_watch_releases_the_database_after_uninteresting_lines(db, tmp_path):
    """Lines without a known event still move the read position. That write was
    left open, so closing an alert on the dashboard failed with a 500."""
    log = tmp_path / "auth.log"
    log.write_text(failed("2026-10-31T11:00:00"))
    store = Storage(db)
    pipe = Pipeline(store, RULES)
    pipe.ingest([log])
    with open(log, "a") as f:
        f.write("2026-10-31T11:05:00+07:00 web01 CRON[9]: pam_unix(cron:session): session opened\n")
    polls = iter([False, True])
    pipe.watch([log], interval=0, stop=lambda: next(polls))
    assert not store.conn.in_transaction
    store.close()
