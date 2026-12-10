"""Recently Junked window (Matt 2026-12-10): decisions-log parsing, plain
reasons, the shared rescue_sender routing, the dashboard rescue queue, and the
filter's move-back step."""
import json
import logging as _logging
import os
import sys
from datetime import datetime

import pytest

SRC = os.path.join(os.path.dirname(__file__), "..", "payload", "MailWarden", "src")
sys.path.insert(0, os.path.abspath(SRC))
APP = os.path.join(os.path.dirname(__file__), "..", "app")
sys.path.insert(0, os.path.abspath(APP))

import spam_filter  # noqa: E402
from mailwarden_app import config_io, junk_review, paths  # noqa: E402

_LOG = _logging.getLogger("junk_review_test")
_LOG.addHandler(_logging.NullHandler())

NOW = datetime(2026, 12, 10, 12, 0, 0)


def _rec(ts, account, mid, frm, subj, decision, signals, action, rule_ids=None):
    r = (f"[{ts}] ACCOUNT: {account}\n"
         f"  MESSAGE-ID: {mid}\n"
         f"  FROM: {frm}\n"
         f"  SUBJECT: {subj}\n"
         f"  DECISION: {decision}\n"
         f"  SIGNALS HIT: {signals}\n")
    if rule_ids:
        r += f"  RULE IDS: {rule_ids}\n"
    return r + f"  ACTION: {action}\n  ---\n"


LOG = "".join([
    _rec("2026-12-10 09:00:00", "Commerce", "<a1@x.test>", "Shop <deals@shop.test>",
         "50% off", "SPAM (confidence: 0.93)", "BRAND_IMPERSONATION, R-1, S-2",
         "[MOVED to Junk] (cascade: haiku+sonnet both junked)", "R-1, S-2"),
    _rec("2026-12-10 08:00:00", "Commerce", "<a2@x.test>", "<p@pol.test>",
         "Donate now", 'BLOCKED (subject keyword: "donate") (confidence: 1.00)',
         "subject_keyword", "[MOVED to Junk] (subject-keyword)"),
    _rec("2026-12-09 08:00:00", "Mom", "<a3@x.test>", "<z@bad.test>",
         "hi", 'BLACKLISTED (matched address: "z@bad.test") (confidence: 1.00)',
         "blacklist_address", "[MOVED to INBOX.spam]"),
    _rec("2026-12-09 07:00:00", "Mom", "<a4@x.test>", "<q@forged.test>",
         "x", "SPAM (confidence: 1.00)", "SPF_DKIM_BOTH_FAIL",
         "[MOVED to INBOX.spam] (pre-classifier)"),
    # not junked, failed move, too old, dry-run
    _rec("2026-12-10 07:00:00", "Commerce", "<ok@x.test>", "<a@b.test>", "ok",
         "NOT_SPAM (confidence: 0.10)", "", "No action taken"),
    _rec("2026-12-10 06:00:00", "Commerce", "<f@x.test>", "<a@b.test>", "f",
         "SPAM (confidence: 0.95)", "", "[MOVE FAILED to Junk]"),
    _rec("2026-11-01 06:00:00", "Commerce", "<old@x.test>", "<a@b.test>", "old",
         "SPAM (confidence: 0.95)", "", "[MOVED to Junk]"),
    _rec("2026-12-10 05:00:00", "Dad", "<d@x.test>", "<a@b.test>", "d",
         "SPAM (confidence: 0.95)", "", "[DRY RUN - would move to Junk]"),
    # the same message logged twice: newest record wins, listed once
    _rec("2026-12-10 10:00:00", "Commerce", "<a1@x.test>", "Shop <deals@shop.test>",
         "50% off", "SPAM (confidence: 0.97)", "BRAND_IMPERSONATION",
         "[MOVED to Junk]"),
])


def test_recent_junked_lists_only_junked_mail_newest_first():
    rows = junk_review.recent_junked(LOG, now=NOW)
    assert [r["message_id"] for r in rows] == [
        "<a1@x.test>", "<a2@x.test>", "<d@x.test>", "<a3@x.test>", "<a4@x.test>"]
    a1 = rows[0]
    assert a1["confidence"] == "0.97" and a1["folder"] == "Junk"
    assert [r["dry_run"] for r in rows] == [False, False, True, False, False]
    assert rows[3]["folder"] == "INBOX.spam"


def test_block_source_and_plain_reasons():
    rows = {r["message_id"]: r for r in junk_review.recent_junked(LOG, now=NOW)}
    assert rows["<a2@x.test>"]["block_source"] == "subject_keyword"
    assert '"donate"' in rows["<a2@x.test>"]["reason"]
    assert rows["<a3@x.test>"]["block_source"] == "blacklist"
    assert "z@bad.test" in rows["<a3@x.test>"]["reason"]
    assert rows["<a4@x.test>"]["block_source"] == "pre_classifier"
    assert "forged" in rows["<a4@x.test>"]["reason"]
    ai = rows["<a1@x.test>"]["reason"]
    assert "97% sure" in ai and "Brand impersonation" in ai
    assert "R-1" not in ai and "S-2" not in ai


def test_rule_ids_captured_for_review_queue():
    log = _rec("2026-12-10 09:00:00", "C", "<r@x.test>", "<a@b.test>", "s",
               "SPAM (confidence: 0.9)", "X, R-7", "[MOVED to Junk]", "R-7, S-2")
    (row,) = junk_review.recent_junked(log, now=NOW)
    assert row["rule_ids"] == ["R-7"]
    assert "learned from your past corrections" in row["reason"]


def test_sender_domain():
    assert junk_review.sender_domain("Shop <Deals@Shop.TEST>") == "shop.test"
    assert junk_review.sender_domain("<p@pol.test>") == "pol.test"
    assert junk_review.sender_domain("bare@x.test") == "x.test"
    assert junk_review.sender_domain("") == ""


# --- rescue_sender: one routing for APPROVE replies and the Not spam button ---

@pytest.fixture
def stores(tmp_path, monkeypatch):
    a = tmp_path / "approved_senders.json"
    w = tmp_path / "whitelist.json"
    w.write_text(json.dumps({"addresses": [], "domains": []}))
    monkeypatch.setattr(spam_filter, "APPROVED_SENDERS_PATH", a)
    monkeypatch.setattr(spam_filter, "WHITELIST_PATH", w)
    return a, w


def test_rescue_ai_junk_approves_domain(stores):
    a, w = stores
    msg = spam_filter.rescue_sender("Shop <deals@shop.test>", "shop.test", "ai", _LOG)
    assert msg.startswith("Approved: shop.test.")
    assert "shop.test" in json.loads(a.read_text())["domains"]
    again = spam_filter.rescue_sender("<deals@shop.test>", "shop.test", "ai", _LOG)
    assert "already approved" in again


def test_rescue_shared_provider_trusts_exact_address(stores):
    a, w = stores
    msg = spam_filter.rescue_sender("Pat <pat@gmail.com>", "gmail.com", "ai", _LOG)
    assert "pat@gmail.com" in msg and "shared" in msg
    assert not a.exists()
    assert json.loads(w.read_text())["addresses"][0]["value"] == "pat@gmail.com"


def test_rescue_tripwire_whitelists_domain(stores):
    a, w = stores
    spam_filter.rescue_sender("<q@forged.test>", "forged.test", "pre_classifier", _LOG)
    assert "forged.test" in json.dumps(json.loads(w.read_text())["domains"])


@pytest.mark.parametrize("source", ["subject_keyword", "blacklist"])
def test_rescue_owner_blocks_are_honest_no_ops(stores, source):
    a, w = stores
    msg = spam_filter.rescue_sender("<z@bad.test>", "bad.test", source, _LOG)
    assert "No change was made" in msg and "Whitelist / Blacklist tab" in msg
    assert not a.exists()
    assert json.loads(w.read_text()) == {"addresses": [], "domains": []}


def test_approve_reply_uses_shared_helper():
    import inspect
    src = inspect.getsource(spam_filter.run_filter)
    assert "rescue_sender(" in src
    assert "is_shared_mail_domain(dom)" not in src


# --- dashboard queue + filter move-back ---

@pytest.fixture
def queue(tmp_path, monkeypatch):
    q = tmp_path / "rescue_queue.json"
    monkeypatch.setattr(paths, "RESCUE_QUEUE_PATH", q)
    monkeypatch.setattr(spam_filter, "RESCUE_QUEUE_PATH", q)
    return q


def test_queue_rescue_move_records_request_and_rescued_id(queue):
    config_io.queue_rescue_move("me@x.test", "<a1@x.test>", "Junk")
    config_io.queue_rescue_move("me@x.test", "<a1@x.test>", "Junk")  # no dup
    config_io.queue_rescue_move("me@x.test", "<d@x.test>", "Junk", move=False)
    data = json.loads(queue.read_text())
    assert [r["message_id"] for r in data["requests"]] == ["<a1@x.test>"]
    assert config_io.rescued_message_ids() == {"<a1@x.test>", "<d@x.test>"}


class FakeConn:
    def __init__(self, found=b"7", move_ok=True, select_ok=True):
        self.found, self.move_ok, self.select_ok = found, move_ok, select_ok
        self.calls = []

    def select(self, folder):
        self.calls.append(("SELECT", folder))
        return ("OK" if self.select_ok else "NO"), [b""]

    def uid(self, cmd, *args):
        self.calls.append((cmd,) + args)
        if cmd == "SEARCH":
            return "OK", [self.found]
        if cmd == "MOVE":
            return ("OK" if self.move_ok else "NO"), [b""]
        return "NO", [b""]


def _queue(q, *reqs, rescued=()):
    q.write_text(json.dumps({"requests": list(reqs), "rescued": list(rescued)}))


def test_filter_moves_rescued_email_back_and_clears_request(queue, monkeypatch):
    _queue(queue,
           {"account": "Me@X.test", "message_id": "<a1@x.test>", "folder": "Junk"},
           {"account": "other@x.test", "message_id": "<o@x.test>", "folder": "Junk"},
           rescued=["<a1@x.test>"])
    conn = FakeConn()
    moved = spam_filter.process_rescue_moves(conn, {"username": "me@x.test"}, _LOG)
    assert moved == 1
    assert ("SELECT", '"Junk"') in conn.calls
    assert ("MOVE", b"7", '"INBOX"') in conn.calls
    data = json.loads(queue.read_text())
    assert [r["account"] for r in data["requests"]] == ["other@x.test"]
    assert data["rescued"] == ["<a1@x.test>"]  # dashboard's list untouched


def test_filter_drops_request_when_email_already_gone(queue):
    _queue(queue, {"account": "me@x.test", "message_id": "<a1@x.test>", "folder": "Junk"})
    moved = spam_filter.process_rescue_moves(FakeConn(found=b""), {"username": "me@x.test"}, _LOG)
    assert moved == 0
    assert json.loads(queue.read_text())["requests"] == []


def test_filter_retries_failed_move_then_gives_up(queue, monkeypatch):
    monkeypatch.setattr(spam_filter, "move_to_junk", lambda *a, **k: False)
    _queue(queue, {"account": "me@x.test", "message_id": "<a1@x.test>", "folder": "Junk"})
    for i in range(1, spam_filter.RESCUE_MAX_ATTEMPTS):
        spam_filter.process_rescue_moves(FakeConn(), {"username": "me@x.test"}, _LOG)
        assert json.loads(queue.read_text())["requests"][0]["attempts"] == i
    spam_filter.process_rescue_moves(FakeConn(), {"username": "me@x.test"}, _LOG)
    assert json.loads(queue.read_text())["requests"] == []


def test_filter_runs_rescue_moves_only_in_live_mode():
    import inspect
    src = inspect.getsource(spam_filter.run_filter)
    i = src.index("process_rescue_moves(conn, account, logger)")
    guard = src.rindex("if not dry_run:", 0, i)
    assert src.index("scan_train_folder(", guard) < i


# --- review fixes (2026-12-10) ---

def test_gmail_folder_with_brackets_is_read_whole():
    log = (_rec("2026-12-10 09:00:00", "G", "<g1@x.test>", "<a@b.test>", "s",
                "SPAM (confidence: 0.9)", "X", "[MOVED to [Gmail]/Spam] (cascade: a+b)")
           + _rec("2026-12-10 08:00:00", "G", "<g2@x.test>", "<a@b.test>", "s",
                  'BLOCKED (subject keyword: "x") (confidence: 1.00)', "subject_keyword",
                  "[MOVED to [Gmail]/Spam] (subject-keyword)")
           + _rec("2026-12-10 07:00:00", "G", "<g3@x.test>", "<a@b.test>", "s",
                  "SPAM (confidence: 0.9)", "X", "[MOVED to [Gmail]/Trash] (spam_action=trash)")
           + _rec("2026-12-10 06:00:00", "G", "<g4@x.test>", "<a@b.test>", "s",
                  "SPAM (confidence: 0.9)", "X", "[MOVED to [Gmail]/Spam]"))
    rows = junk_review.recent_junked(log, now=NOW)
    assert [r["folder"] for r in rows] == [
        "[Gmail]/Spam", "[Gmail]/Spam", "[Gmail]/Trash", "[Gmail]/Spam"]
    assert rows[1]["block_source"] == "subject_keyword"
    assert all(r["can_move"] for r in rows)


def test_deleted_dry_run_and_synthetic_rows_cannot_be_moved():
    log = (_rec("2026-12-10 09:00:00", "C", "<del@x.test>", "<a@b.test>", "s",
                "SPAM (confidence: 0.9)", "X", "[DELETED] (spam_action=delete)")
           + _rec("2026-12-10 08:00:00", "C", "<dry@x.test>", "<a@b.test>", "s",
                  "SPAM (confidence: 0.9)", "X", "[DRY RUN - would move to Junk]")
           + _rec("2026-12-10 07:00:00", "C", "<synthetic-abc>", "<a@b.test>", "s",
                  "SPAM (confidence: 0.9)", "X", "[MOVED to Junk]"))
    rows = {r["message_id"]: r for r in junk_review.recent_junked(log, now=NOW)}
    assert rows["<del@x.test>"]["deleted"] and rows["<del@x.test>"]["where"] == "Deleted"
    assert rows["<dry@x.test>"]["where"] == "Not moved (dry run)"
    assert rows["<synthetic-abc>"]["where"] == "Junk"
    assert not any(r["can_move"] for r in rows.values())


def test_rescue_queue_not_locked_during_imap(queue, monkeypatch):
    """The dashboard must be able to queue while the filter talks to IMAP."""
    _queue(queue, {"account": "me@x.test", "message_id": "<a1@x.test>", "folder": "Junk"})

    class SlowConn(FakeConn):
        def uid(self, cmd, *args):
            if cmd == "SEARCH":
                # a dashboard click lands mid-run; must not block or be lost
                config_io.queue_rescue_move("me@x.test", "<new@x.test>", "Junk")
            return super().uid(cmd, *args)

    monkeypatch.setattr(config_io.file_lock, "DEFAULT_TIMEOUT", 0.5, raising=False)
    spam_filter.process_rescue_moves(SlowConn(), {"username": "me@x.test"}, _LOG)
    data = json.loads(queue.read_text())
    assert [r["message_id"] for r in data["requests"]] == ["<new@x.test>"]
