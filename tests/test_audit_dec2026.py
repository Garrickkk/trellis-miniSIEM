"""Regression tests for the bugs found in the December 2026 audit.

Same idea as test_regressions.py: every test here failed before its fix, except
the ones marked as controls, which check that a fix didn't over-correct."""

import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from trellis.engine import Pipeline
from trellis.event import Event
from trellis.rules import Detector, load_rules, rule_from_dict
from trellis.storage import Storage
from trellis.web import create_app

ROOT = Path(__file__).resolve().parent.parent
RULES = load_rules(ROOT / "rules")
T0 = datetime(2026, 10, 31, tzinfo=timezone.utc)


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


# ---- 9. importing older logs ---------------------------------------------------------

def brute_force(day: int, hour: int = 11) -> str:
    return "".join(failed(f"2026-10-{day:02d}T{hour}:00:{s:02d}") for s in range(6))


def test_older_attack_gets_its_own_alert(db, tmp_path):
    new, old = tmp_path / "auth.log", tmp_path / "auth.log.1"
    new.write_text(brute_force(31))
    old.write_text(brute_force(1))
    ingest(db, new)
    assert ingest(db, old).new_alerts == 1
    assert [a["event_count"] for a in alerts(db, "ssh-brute-force")] == [6, 6]


def test_older_attack_in_the_same_run_as_live_events(db, tmp_path):
    """The in-memory shortcut must follow the same rule as the database lookup."""
    new, old = tmp_path / "auth.log", tmp_path / "auth.log.1"
    new.write_text(brute_force(31))
    old.write_text(brute_force(1))
    store = Storage(db)
    pipe = Pipeline(store, RULES)
    pipe.ingest([new])
    pipe.ingest([old])
    store.close()
    assert len(alerts(db, "ssh-brute-force")) == 2


def test_slightly_older_events_still_join_the_alert(db, tmp_path):
    """Within the suppression time they belong together, and the alert's first
    seen time has to move back to cover them."""
    new, old = tmp_path / "auth.log", tmp_path / "auth.log.1"
    new.write_text(brute_force(31, hour=11))
    old.write_text(failed("2026-10-31T10:55:00"))
    ingest(db, new)
    before = alerts(db, "ssh-brute-force")[0]
    ingest(db, old)
    (after,) = alerts(db, "ssh-brute-force")
    assert after["event_count"] == 7
    assert before["first_seen"] - after["first_seen"] == 300


# ---- 10. one attack read in two runs ---------------------------------------------------

LOGIN = sshd("2026-10-31T11:00:30", "Accepted password for deploy from 203.0.113.9 port 4001 ssh2")


def append(path, text):
    with open(path, "a") as f:
        f.write(text)


def test_brute_force_then_login_in_the_next_run(db, tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(brute_force(31))
    ingest(db, log)
    append(log, LOGIN)
    ingest(db, log)
    (alert,) = alerts(db, "ssh-brute-force-success")
    assert alert["event_count"] == 7   # the six failures are attached as evidence


def test_threshold_reached_across_runs(db, tmp_path):
    log = tmp_path / "auth.log"
    lines = brute_force(31).splitlines(keepends=True)
    log.write_text("".join(lines[:3]))
    ingest(db, log)
    assert alerts(db) == []
    append(log, "".join(lines[3:]))
    ingest(db, log)
    assert [a["event_count"] for a in alerts(db, "ssh-brute-force")] == [6]


def test_logs_can_be_ingested_in_any_order(db, tmp_path):
    """The login is already stored when the web scan that came before it is read."""
    auth, access = tmp_path / "auth.log", tmp_path / "access.log"
    auth.write_text(LOGIN)
    access.write_text("".join(web(f"/x{i}", status=404) for i in range(10)))
    ingest(db, auth)
    ingest(db, access)
    assert "web-recon-then-ssh-login" in rule_ids(db)


def test_watch_picks_up_an_attack_from_before_it_started(db, tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(brute_force(31))
    ingest(db, log)
    append(log, LOGIN)
    store = Storage(db)
    polls = iter([False, True])
    Pipeline(store, RULES).watch([log], interval=0, stop=lambda: next(polls))
    store.close()
    assert "ssh-brute-force-success" in rule_ids(db)


def test_stored_events_never_raise_an_alert_again(db, tmp_path):   # control
    log = tmp_path / "auth.log"
    log.write_text(brute_force(31) + LOGIN)
    ingest(db, log)
    store = Storage(db)
    raised = store.list_alerts()
    for a in raised:
        store.set_alert_status(a["id"], "closed")
    store.close()
    append(log, sshd("2026-10-31T11:00:40", "Failed password for bob from 198.51.100.7 port 1 ssh2"))
    ingest(db, log)
    assert len(alerts(db)) == len(raised)


# ---- 11. forged lines ---------------------------------------------------------------------

@pytest.mark.parametrize("char", ["\u2028", "\u2029", "\x85", "\x0b", "\x0c", "\x1c", "\r"])
def test_only_a_newline_ends_a_log_line(db, tmp_path, char):
    """Python's splitlines() also splits on characters that a user can put in a
    command or a URL, which let them write a whole fake log line."""
    log = tmp_path / "auth.log"
    log.write_text("2026-10-31T11:00:00+07:00 web01 sudo: bob : TTY=pts/0 ; PWD=/ ; USER=root ; "
                   "COMMAND=/bin/ls " + char +
                   sshd("2026-10-31T11:00:01", "Accepted password for root from 10.0.0.5 port 22 ssh2"),
                   encoding="utf-8", newline="")
    assert ingest(db, log).events == 1
    assert "ssh-root-login" not in rule_ids(db)


def test_windows_line_endings(db, tmp_path):   # control
    log = tmp_path / "auth.log"
    log.write_text(brute_force(31), newline="\r\n")
    assert ingest(db, log).events == 6


# ---- 12. live mode and files it can't read -----------------------------------------------

def test_watch_warns_once_about_an_unknown_format(tmp_path, monkeypatch, capsys):
    from trellis import cli
    junk = tmp_path / "junk.log"
    junk.write_text("this is not a log\n")
    polls = iter([False, False, False, True])
    watch = Pipeline.watch
    monkeypatch.setattr(Pipeline, "watch", lambda self, *a, **kw: watch(
        self, *a, **{**kw, "interval": 0, "stop": lambda: next(polls)}))
    # "-q" hides alerts, not problems
    cli.main(["--db", str(tmp_path / "t.db"), "watch", "-q", "--from-start", str(junk)])
    assert capsys.readouterr().err.count(f"couldn't recognize the format of {junk}") == 1


# ---- 13. wrong sudo passwords within one command --------------------------------------------

@pytest.mark.parametrize("summary, alerted", [
    ("3 incorrect password attempts", True),
    ("1 incorrect password attempt", False),   # control: a typo, then Ctrl+C
])
def test_sudo_giving_up_after_three_wrong_passwords(db, tmp_path, summary, alerted):
    log = tmp_path / "auth.log"
    log.write_text(f"2026-10-31T11:00:08+07:00 web01 sudo:      bob : {summary} ; TTY=pts/0 ; "
                   "PWD=/home/bob ; USER=root ; COMMAND=/bin/bash\n")
    ingest(db, log)
    assert ("sudo-attempts-exhausted" in rule_ids(db)) is alerted


# ---- 16. the dashboard answered to any host name -------------------------------------------

@pytest.mark.parametrize("host, ok", [
    ("localhost:5000", True), ("127.0.0.1:5000", True), ("[::1]:5000", True),
    ("evil.example", False), ("evil.example:5000", False),
    ("localhost.evil.example", False), ("[", False),
])
def test_dashboard_only_answers_to_local_names(db, host, ok):
    client = create_app(db, RULES).test_client()
    assert (client.get("/api/alerts", headers={"Host": host}).status_code == 200) is ok


def test_rebound_host_cannot_change_an_alert(db, tmp_path):
    """With DNS rebinding, the Origin and Host headers match each other."""
    log = tmp_path / "auth.log"
    log.write_text(brute_force(31))
    ingest(db, log)
    r = create_app(db, RULES).test_client().post(
        "/alerts/1/status", data={"status": "closed"},
        headers={"Host": "evil.example", "Origin": "http://evil.example"})
    assert r.status_code == 400
    assert alerts(db)[0]["status"] == "open"


@pytest.mark.parametrize("listen_on, host, ok", [
    ("192.168.1.20", "192.168.1.20:5000", True),
    ("192.168.1.20", "evil.example", False),
    ("0.0.0.0", "siem.lan:5000", True),   # open to the network on purpose, under any name
])
def test_dashboard_on_another_address(db, listen_on, host, ok):
    client = create_app(db, RULES, listen_on=listen_on).test_client()
    assert (client.get("/", headers={"Host": host}).status_code == 200) is ok


@pytest.mark.parametrize("command", [["serve"], ["watch", "--serve"]])
def test_commands_pass_on_the_listening_address(tmp_path, monkeypatch, command):
    from trellis import cli, web as web_app
    seen = []

    class FakeApp:
        def run(self, **kw):
            pass

    monkeypatch.setattr(web_app, "create_app",
                        lambda *a, listen_on: seen.append(listen_on) or FakeApp())
    monkeypatch.setattr(Pipeline, "watch", lambda self, *a, **kw: None)
    log = tmp_path / "auth.log"
    log.write_text(brute_force(31))
    files = [str(log)] if command[0] == "watch" else []
    cli.main(["--db", str(tmp_path / "t.db"), *command, "--host", "192.168.1.20", *files])
    assert seen == ["192.168.1.20"]


# ---- 19. counting distinct values --------------------------------------------------------------

def test_distinct_counting_does_not_slow_down_with_the_window():
    """Every event used to recount the whole window: 8,000 404s for one URL took
    about ten times as long as 8,000 normal requests. Counts the reads of the
    field instead of measuring time, which would be flaky."""
    reads = 0

    class CountingEvent(Event):
        def get(self, name):
            nonlocal reads
            reads += name == "path"
            return super().get(name)

    det = Detector([rule_from_dict({
        "id": "x", "name": "x", "type": "threshold", "severity": "low", "group_by": ["src_ip"],
        "distinct": "path", "threshold": 20, "window": 60})], Storage(":memory:"))
    n = 500
    for i in range(n):
        det.process(CountingEvent(T0 + timedelta(milliseconds=i), "web", "http_request",
                                  src_ip="203.0.113.9", extra={"path": "/same"}))
    assert reads <= 2 * n   # once going into the window, once coming out


def test_distinct_values_leave_the_window():   # control
    det = Detector([rule_from_dict({
        "id": "x", "name": "x", "type": "threshold", "severity": "low",
        "distinct": "path", "threshold": 3, "window": 10})], Storage(":memory:"))
    hits = [bool(det.process(Event(T0 + timedelta(seconds=s), "web", "x", extra={"path": p})))
            for s, p in [(0, "/a"), (1, "/b"), (11, "/b"), (12, "/c"), (13, "/a")]]
    assert hits == [False, False, False, False, True]   # the first /a is gone by the time /c comes


# ---- 20. sequences with three steps ---------------------------------------------------------------

@pytest.mark.parametrize("order, evidence", [
    ("abc", "abc"),
    ("babc", "abc"),     # an early b used to hide the attack that followed it
    ("abbc", "abbc"),
    ("bac", None),       # control: b never came after a
    ("acb", None),       # control: c came too early
])
def test_three_step_sequence(order, evidence):
    det = Detector([rule_from_dict({
        "id": "x", "name": "x", "type": "sequence", "severity": "low", "window": 60,
        "steps": [{"where": {"event_type": t}} for t in "abc"]})], Storage(":memory:"))
    hits = []
    for i, t in enumerate(order):
        hits += det.process(Event(T0 + timedelta(seconds=i), "test", t))
    assert [e.event_type for d in hits for e in d.events] == list(evidence or "")


def test_three_step_sequence_with_min_count():
    det = Detector([rule_from_dict({
        "id": "x", "name": "x", "type": "sequence", "severity": "low", "window": 60,
        "steps": [{"where": {"event_type": "a"}}, {"where": {"event_type": "b"}, "min_count": 2},
                  {"where": {"event_type": "c"}}]})], Storage(":memory:"))
    def run(order, start):
        return [d for i, t in enumerate(order)
                for d in det.process(Event(T0 + timedelta(seconds=start + i), "test", t))]
    assert run("babc", 0) == []          # only one b after the a
    assert len(run("babbc", 1000)) == 1
