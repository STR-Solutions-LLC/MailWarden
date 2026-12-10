"""2026-12-10 (Matt: "Do 2 and 3"): senders approved via a daily-report APPROVE
(approved_senders.json) are shown on the Whitelist screen and can be removed."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "app"))
sys.path.insert(0, os.path.join(HERE, "..", "payload", "MailWarden", "src"))

from mailwarden_app import config_io, paths  # noqa: E402
import spam_filter  # noqa: E402


def _store(tmp_path, monkeypatch, domains):
    p = tmp_path / "approved_senders.json"
    p.write_text(json.dumps({"domains": domains}))
    monkeypatch.setattr(paths, "APPROVED_SENDERS_PATH", p)
    return p


def test_app_and_engine_use_the_same_file_name():
    assert paths.APPROVED_SENDERS_PATH.name == spam_filter.APPROVED_SENDERS_PATH.name
    assert paths.APPROVED_SENDERS_PATH.parent.name == "memory"


def test_approved_domains_normalized_and_deduped(tmp_path, monkeypatch):
    _store(tmp_path, monkeypatch, ["Shop.test", "@shop.test", "", "news.test"])
    assert config_io.approved_sender_domains() == ["shop.test", "news.test"]


def test_missing_file_is_empty(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "APPROVED_SENDERS_PATH", tmp_path / "nope.json")
    assert config_io.approved_sender_domains() == []


def test_remove_approved_sender(tmp_path, monkeypatch):
    p = _store(tmp_path, monkeypatch, ["shop.test", "news.test"])
    assert config_io.remove_approved_sender("SHOP.test") is True
    assert json.loads(p.read_text())["domains"] == ["news.test"]
    assert config_io.remove_approved_sender("shop.test") is False
    # The engine reads the result the same way.
    monkeypatch.setattr(spam_filter, "APPROVED_SENDERS_PATH", p)
    import logging
    assert spam_filter.load_approved_senders(
        logging.getLogger("t"))["_domains_set"] == {"news.test"}


def test_whitelist_rows_include_approved():
    from mailwarden_app import dashboard
    rows = dashboard._whitelist_rows(
        {"addresses": ["a@x.test", {"value": "b@y.test", "provenance": "approve"}],
         "domains": ["z.test"]}, ["shop.test"])
    assert rows == [("address", "a@x.test"), ("address", "b@y.test"),
                    ("domain", "z.test"), ("approved", "shop.test")]
