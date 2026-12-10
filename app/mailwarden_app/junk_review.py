# (c) 2026 STR Solutions, LLC. All rights reserved.
"""
Data for the dashboard's "Recently Junked" window (Matt 2026-12-10).

Reads decisions.log and returns the emails MailWarden junked recently, newest
first, each with a plain-English reason. Pure module: standard library only,
no tkinter and no engine import, so it is unit-testable headless.

Record format (spam_filter.log_decision): a "[ts] ACCOUNT: name" line, then
MESSAGE-ID / FROM / SUBJECT / DECISION / SIGNALS HIT / [RULE IDS] / ACTION
lines, ending with "  ---". Sender-controlled fields are sanitized of newlines
by the engine, so anchoring on line starts cannot be forged by a subject.
"""
import re
from datetime import datetime, timedelta

from . import explain_text

DEFAULT_DAYS = 7

_TS = re.compile(r'^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\] ACCOUNT: ?(.*)$', re.M)


def _field(entry: str, name: str) -> str:
    m = re.search(r'^\s*' + name + r': ?(.*)$', entry, re.M)
    return m.group(1).strip() if m else ""


def block_source(entry: str) -> str:
    """What junked this record: blacklist / subject_keyword / pre_classifier /
    ai. Same tests, same order, as daily_report._classify_block_source, so the
    window and the daily report agree."""
    if re.search(r'^\s*DECISION: BLACKLISTED\b', entry, re.M):
        return "blacklist"
    if (re.search(r'^\s*DECISION: BLOCKED \(subject keyword', entry, re.M)
            or re.search(r'^\s*ACTION:.*\(subject-keyword\)', entry, re.M)):
        return "subject_keyword"
    if re.search(r'^\s*ACTION:.*\(pre-classifier\)', entry, re.M):
        return "pre_classifier"
    return "ai"


def _humanize_signal(sig: str) -> str:
    words = sig.replace("_", " ").strip().lower()
    return words[:1].upper() + words[1:]


def plain_reason(item: dict) -> str:
    """One or two plain sentences saying why this email was junked."""
    src = item["block_source"]
    decision = item.get("decision", "")
    if src == "blacklist":
        m = re.search(r'matched (address|domain|display_name): "(.*)"\)', decision)
        if m:
            kind = m.group(1).replace("_", " ")
            return f"It matched your blacklist ({kind}: {m.group(2)})."
        return "It matched your blacklist."
    if src == "subject_keyword":
        m = re.search(r'subject keyword: "(.*?)"\)', decision)
        word = f' "{m.group(1)}"' if m else ""
        return f"Its subject contains{word}, which is on your list of blocked subject words."
    signals = [s.strip() for s in item.get("signals", "").split(",") if s.strip()]
    if src == "pre_classifier":
        hard = [s for s in signals if explain_text.pre_signal_is_hard(s)]
        if hard:
            return " ".join(explain_text.explain_pre_signal(s) for s in hard)
        return "It failed one of MailWarden's built-in spam checks."
    pct = ""
    try:
        pct = f" ({round(float(item.get('confidence') or 0) * 100)}% sure)"
    except ValueError:
        pass
    named = [_humanize_signal(s) for s in signals
             if not re.match(r'^[RS]-', s)]
    text = f"The AI judged it to be junk{pct}."
    if named:
        text += " What it noticed: " + "; ".join(named) + "."
    if any(s.startswith("R-") for s in signals):
        text += " A rule MailWarden learned from your past corrections also applied."
    return text


def recent_junked(log_text: str, days: int = DEFAULT_DAYS, now=None) -> list:
    """Junked emails from the last ``days`` days, newest first, one row per
    message (the newest record wins when a message was logged more than once).
    Rows: time, account, message_id, from, subject, block_source, signals,
    confidence, decision, folder, dry_run, deleted, can_move, where, reason,
    rule_ids. Permanently deleted mail is listed too (its sender can still be
    trusted; the email itself is gone)."""
    now = now or datetime.now()
    cutoff = now - timedelta(days=days)
    rows = {}
    order = []
    for entry in (log_text or "").split("  ---\n"):
        m = _TS.search(entry)
        if not m:
            continue
        action = _field(entry, "ACTION")
        # The folder may itself contain "]" (Gmail's "[Gmail]/Spam"), so the
        # name runs to the "]" that ends the bracket: end of line or " (".
        where = re.match(
            r'\[(MOVED to|DRY RUN - would move to) (.+?)\](?: \(|$)', action)
        deleted = action.startswith("[DELETED]")
        if not (where or deleted) or "FAILED" in action:
            continue
        try:
            ts = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
        if ts < cutoff:
            continue
        decision = _field(entry, "DECISION")
        conf = re.search(r'\(confidence: ([\d.]+)\)', decision)
        item = {
            "time": ts,
            "account": m.group(2).strip(),
            "message_id": _field(entry, "MESSAGE-ID"),
            "from": _field(entry, "FROM"),
            "subject": _field(entry, "SUBJECT"),
            "block_source": block_source(entry),
            "signals": _field(entry, "SIGNALS HIT"),
            "confidence": conf.group(1) if conf else "",
            "decision": decision,
            "folder": where.group(2).strip() if where else "",
            "dry_run": bool(where and where.group(1).startswith("DRY")),
            "deleted": deleted,
            # Learned (R-) rules behind the verdict; a rescue queues them for
            # owner review, exactly as an APPROVE reply does.
            "rule_ids": [x.strip() for x in _field(entry, "RULE IDS").split(",")
                         if x.strip().startswith("R-")],
        }
        item["reason"] = plain_reason(item)
        # Whether "Not spam" can move it back: it must really be sitting in a
        # folder, and have a real Message-ID to find it by (mail without one
        # is logged under a made-up "<synthetic-...>" id).
        item["can_move"] = bool(
            item["folder"] and not item["dry_run"] and item["message_id"]
            and not item["message_id"].startswith("<synthetic-"))
        item["where"] = ("Deleted" if deleted else
                         "Not moved (dry run)" if item["dry_run"] else
                         item["folder"])
        key = (item["account"], item["message_id"] or f"{ts}|{item['subject']}")
        if key not in rows:
            order.append(key)
        rows[key] = item
    items = [rows[k] for k in order]
    items.sort(key=lambda r: r["time"], reverse=True)
    return items


def sender_domain(from_field: str) -> str:
    """Domain of the address in a FROM field like 'Name <a@b.com>'."""
    m = re.search(r'<([^<>@\s]+@([^<>\s]+))>\s*$', from_field or "")
    if not m:
        m = re.search(r'[^\s<>@]+@([^\s<>]+)', from_field or "")
        return (m.group(1) if m else "").lower().strip(".")
    return m.group(2).lower().strip(".")
