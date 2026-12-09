#!/usr/bin/env python3
# (c) 2026 STR Solutions, LLC. All rights reserved.
"""
2026-12-09 accuracy audit — focused tests for the classification-engine
redesign (all mocked; NO paid API calls):

  1. Verdicts requested as structured output (output_config.format json_schema,
     effort only where the model accepts it, no tools); on a structured-output
     400 the request shapes advance structured -> structured_no_effort (only
     when effort was sent) -> forced record_verdict tool; the last never
     advances.
  2. Response parsing: tool_use block .input; a leading thinking block is
     skipped; a ```json fenced block after prose is salvaged.
  3. CLASSIFY_MIN_MAX_TOKENS floor.
  4. temperature only for older models (claude-haiku-4-5-20251001 -> 0;
     claude-haiku-5-5 -> never sent).
  5. utils.upgrade_model_id maps exactly the old default ids.
  6. STEP 0 is spliced iff a curate rule is RENDERED into the account's prompt.
  7. Learned LEGITIMATE rules are grouped under one preamble, headline capped
     at 900 chars, no rationale.
  8. In-scope curate rules are always rendered; the 25-rule cap applies only
     to the other rules.
"""
import json
import logging
import os
import sys
import types

import pytest

SRC = os.path.join(os.path.dirname(__file__), "..", "payload", "MailWarden", "src")
sys.path.insert(0, os.path.abspath(SRC))

import spam_filter  # noqa: E402
import utils  # noqa: E402

LOG = logging.getLogger("test_accuracy_audit_2026_12")
LOG.addHandler(logging.NullHandler())

RAW = (
    b"From: Promo <promo@example.net>\r\n"
    b"To: someone@example.org\r\n"
    b"Subject: Hello\r\n"
    b"Message-ID: <a1@example.net>\r\n"
    b"\r\n"
    b"A perfectly ordinary body with enough real words in it to classify.\r\n"
)

VERDICT = {"decision": "SPAM", "confidence": 0.91,
           "signals_hit": ["A", "B"], "reasoning": "x"}

# Real captured shape (confirm model): prose paragraphs, then a fenced block.
FENCED_AFTER_PROSE = (
    "Looking at this email, the sender domain is a generic list-broker "
    "publication and the content is a sponsored offer.\n\n"
    "The authentication passes, but authentication proves identity, not "
    "legitimacy. Weighing the whole message, this is unsolicited bulk mail.\n\n"
    "```json\n"
    '{"decision": "SPAM", "confidence": 0.91, "signals_hit": ["A","B"], '
    '"reasoning": "x"}\n'
    "```"
)


def _msg_data():
    return spam_filter.extract_email_data(RAW)


def _text_block(text):
    return types.SimpleNamespace(type="text", text=text)


def _resp(*blocks):
    return types.SimpleNamespace(
        content=list(blocks),
        usage=types.SimpleNamespace(input_tokens=10, output_tokens=5),
        stop_reason="end_turn")


def _bad_request_error(message):
    import anthropic
    import httpx
    req = httpx.Request("POST", "https://api.anthropic.com/v1/messages")
    resp = httpx.Response(400, request=req,
                          json={"error": {"type": "invalid_request_error",
                                          "message": message}})
    return anthropic.BadRequestError(message, response=resp, body=None)


class _Client:
    """Mock client. ``responder(kw, n)`` returns a response or raises; every
    create() kwargs dict is recorded."""

    def __init__(self, responder):
        self.responder = responder
        self.calls = []
        self.messages = types.SimpleNamespace(create=self._create)

    def _create(self, **kw):
        self.calls.append(kw)
        return self.responder(kw, len(self.calls))


def _text_client(text):
    return _Client(lambda kw, n: _resp(_text_block(text)))


def _classify(client, model="claude-haiku-5-5", max_tokens=500):
    return spam_filter.classify_email(
        client, "system prompt", _msg_data(), model, max_tokens, LOG)


# ---------------------------------------------------------------------------
# 1. Request shape + structured-output fallback
# ---------------------------------------------------------------------------

def test_structured_output_request_shape_current_model():
    client = _text_client(json.dumps(VERDICT))
    result, _ = _classify(client, model="claude-haiku-5-5")
    assert result["decision"] == "SPAM"
    assert len(client.calls) == 1
    kw = client.calls[0]
    assert kw["model"] == "claude-haiku-5-5"
    assert "tools" not in kw and "tool_choice" not in kw
    oc = kw["output_config"]
    assert oc["format"] == {"type": "json_schema",
                            "schema": spam_filter._VERDICT_SCHEMA}
    assert oc["format"] is spam_filter.VERDICT_OUTPUT_FORMAT
    # Haiku 5.5 accepts effort; classify_email defaults to the screen effort.
    assert oc["effort"] == utils.DEFAULT_SCREEN_EFFORT
    assert "temperature" not in kw


def test_structured_output_older_model_has_no_effort_but_temperature_zero():
    client = _text_client(json.dumps(VERDICT))
    _classify(client, model="claude-haiku-4-5-20251001")
    kw = client.calls[0]
    assert kw["model"] == "claude-haiku-4-5-20251001"  # not upgraded here
    assert "effort" not in kw["output_config"]
    assert kw["output_config"]["format"] == spam_filter.VERDICT_OUTPUT_FORMAT
    assert kw.get("temperature") == 0


def _tool_resp():
    return _resp(types.SimpleNamespace(
        type="tool_use", name="record_verdict", id="tu_1",
        input=dict(VERDICT)))


def _structured_rejecting(message):
    """Reject every create() carrying output_config; answer the tool call."""
    def responder(kw, n):
        if "output_config" in kw:
            raise _bad_request_error(message)
        return _tool_resp()
    return responder


def test_structured_400_without_effort_goes_straight_to_tool():
    """A model that takes no effort (older or unknown id): structured ->
    tool, exactly one fallback."""
    for model in ("claude-haiku-4-5-20251001", "test-model"):
        client = _Client(_structured_rejecting(
            "output_config.format: structured output is not supported"))
        result, _ = _classify(client, model=model)
        assert result is not None and result["decision"] == "SPAM"
        assert result["confidence"] == 0.91
        assert len(client.calls) == 2, model
        first, second = client.calls
        assert "effort" not in first["output_config"]
        assert "tools" not in first
        assert "output_config" not in second
        assert second["tools"] == [spam_filter.VERDICT_TOOL]
        assert second["tool_choice"] == {"type": "tool",
                                         "name": "record_verdict"}
        assert first["messages"] == second["messages"]
        assert first["system"] == second["system"]


def test_structured_output_400_falls_back_to_forced_tool_once():
    """A model that takes effort: structured -> structured_no_effort -> tool,
    each shape tried once."""
    client = _Client(_structured_rejecting(
        "output_config.format: json_schema is not supported"))
    result, _ = _classify(client, model="claude-haiku-5-5")
    assert result is not None and result["decision"] == "SPAM"
    assert len(client.calls) == 3
    c1, c2, c3 = client.calls
    assert c1["output_config"]["effort"] == utils.DEFAULT_SCREEN_EFFORT
    assert c2["output_config"] == {"format": spam_filter.VERDICT_OUTPUT_FORMAT}
    assert "tools" not in c1 and "tools" not in c2
    assert "output_config" not in c3
    assert c3["tools"] == [spam_filter.VERDICT_TOOL]
    assert c3["tool_choice"] == {"type": "tool", "name": "record_verdict"}


def test_effort_400_retries_structured_without_effort():
    """The no-effort step: an effort rejection is answered by the same
    structured request minus effort — never reaching the tool shape."""
    def responder(kw, n):
        if "effort" in kw.get("output_config", {}):
            raise _bad_request_error(
                "output_config.effort: effort is not supported")
        return _resp(_text_block(json.dumps(VERDICT)))
    client = _Client(responder)
    result, _ = _classify(client, model="claude-haiku-5-5")
    assert result is not None and result["decision"] == "SPAM"
    assert len(client.calls) == 2
    assert "effort" in client.calls[0]["output_config"]
    assert client.calls[1]["output_config"] == {
        "format": spam_filter.VERDICT_OUTPUT_FORMAT}
    assert "tools" not in client.calls[1]


def test_structured_output_400_then_tool_400_fails_open():
    """The LAST shape never advances: its 400 propagates and the caller
    fails open."""
    for model, expected_calls in (("claude-haiku-5-5", 3),
                                  ("claude-haiku-4-5-20251001", 2)):
        def responder(kw, n):
            if "output_config" in kw:
                raise _bad_request_error("output_config is not supported")
            # Even a tool 400 that mentions a fallback keyword does not loop.
            raise _bad_request_error(
                "tool_choice is invalid with structured output")
        client = _Client(responder)
        result, response = _classify(client, model=model)
        assert result is None and response is None
        assert len(client.calls) == expected_calls, model


def test_temperature_retry_failure_raises_second_error_and_falls_back():
    """Older model: temperature rejected; the retry without it then hits a
    structured-output 400 (the SECOND error), which advances to the tool."""
    def responder(kw, n):
        if "temperature" in kw:
            raise _bad_request_error("temperature is not supported")
        if "output_config" in kw:
            raise _bad_request_error("output_config is not supported")
        return _tool_resp()
    client = _Client(responder)
    result, _ = _classify(client, model="claude-haiku-4-5-20251001")
    assert result is not None and result["decision"] == "SPAM"
    assert len(client.calls) == 3
    assert client.calls[0].get("temperature") == 0
    assert "temperature" not in client.calls[1]
    assert "output_config" in client.calls[1]
    assert "temperature" not in client.calls[2]
    assert "tools" in client.calls[2]


def test_format_mention_alone_does_not_fall_back():
    """Only structured-output keywords advance; a 400 that merely mentions
    'format' fails open after one call."""
    client = _Client(lambda kw, n: (_ for _ in ()).throw(
        _bad_request_error("messages.0.content: invalid image format")))
    result, _ = _classify(client)
    assert result is None
    assert len(client.calls) == 1


def test_unrelated_400_does_not_fall_back_to_tool():
    client = _Client(lambda kw, n: (_ for _ in ()).throw(
        _bad_request_error("max_tokens is too large")))
    result, _ = _classify(client)
    assert result is None
    assert len(client.calls) == 1


# ---------------------------------------------------------------------------
# 2. Response parsing
# ---------------------------------------------------------------------------

def test_tool_use_block_input_is_parsed():
    tool = types.SimpleNamespace(type="tool_use", name="record_verdict",
                                 id="tu_1", input=dict(VERDICT))
    # A text block BEFORE the tool block must not win over the tool input.
    client = _Client(lambda kw, n: _resp(_text_block("not json"), tool))
    result, _ = _classify(client)
    assert result["decision"] == "SPAM"
    assert result["signals_hit"] == ["A", "B"]
    assert spam_filter._extract_verdict_payload(
        _resp(_text_block("x"), tool)) == ("tool", VERDICT)


def test_invalid_tool_input_fails_validation():
    tool = types.SimpleNamespace(type="tool_use", name="record_verdict",
                                 id="tu_1", input={"decision": "MAYBE",
                                                   "confidence": 0.5})
    client = _Client(lambda kw, n: _resp(tool))
    result, response = _classify(client)
    assert result is None and response is not None


def test_leading_thinking_block_is_skipped():
    thinking = types.SimpleNamespace(
        type="thinking", thinking="Let me reason...",
        text="I am thinking, not JSON {")
    client = _Client(lambda kw, n: _resp(
        thinking, _text_block(json.dumps(VERDICT))))
    result, _ = _classify(client)
    assert result is not None and result["decision"] == "SPAM"
    assert result["confidence"] == 0.91


def test_fenced_json_after_prose_is_salvaged():
    client = _text_client(FENCED_AFTER_PROSE)
    result, _ = _classify(client)
    assert result is not None
    assert result["decision"] == "SPAM"
    assert result["confidence"] == 0.91
    assert result["signals_hit"] == ["A", "B"]
    assert result["reasoning"] == "x"


def test_fenced_json_after_prose_salvaged_when_flat_regex_cannot():
    """The fenced-block salvage specifically: a nested object inside the
    verdict defeats the flat {...} regexes, so only the new ```json path can
    recover it."""
    nested = dict(VERDICT, extra={"note": "nested"})
    text = ("Some analysis first.\n\nMore prose.\n\n```json\n"
            + json.dumps(nested) + "\n```")
    assert spam_filter.re.search(
        r'\{[^{}]*"decision"[^{}]*"confidence"[^{}]*\}', text) is None
    client = _text_client(text)
    result, _ = _classify(client)
    assert result is not None
    assert result["decision"] == "SPAM" and result["confidence"] == 0.91


def test_prose_without_verdict_still_fails_open():
    client = _text_client("I cannot decide about this email.")
    result, response = _classify(client)
    assert result is None and response is not None


# ---------------------------------------------------------------------------
# 3. max_tokens floor
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("given,expected", [
    (500, spam_filter.CLASSIFY_MIN_MAX_TOKENS),
    (1, spam_filter.CLASSIFY_MIN_MAX_TOKENS),
    (20000, 20000),
    ("not-a-number", spam_filter.CLASSIFY_MIN_MAX_TOKENS),
    (None, spam_filter.CLASSIFY_MIN_MAX_TOKENS),
])
def test_max_tokens_floor(given, expected):
    assert spam_filter.CLASSIFY_MIN_MAX_TOKENS == 8000
    client = _text_client(json.dumps(VERDICT))
    spam_filter._classify_create(client, "claude-haiku-5-5", given,
                                 "system prompt", "user msg", LOG)
    assert client.calls[0]["max_tokens"] == expected


# ---------------------------------------------------------------------------
# 4. temperature only for older models
# ---------------------------------------------------------------------------

def test_no_temperature_for_haiku_5_5():
    assert utils.model_accepts_temperature("claude-haiku-5-5") is False
    assert utils.sampling_kwargs("claude-haiku-5-5") == {}
    client = _text_client(json.dumps(VERDICT))
    _classify(client, model="claude-haiku-5-5")
    assert "temperature" not in client.calls[0]


def test_temperature_zero_for_haiku_4_5():
    assert utils.model_accepts_temperature("claude-haiku-4-5-20251001") is True
    assert utils.sampling_kwargs("claude-haiku-4-5-20251001") == \
        {"temperature": 0}
    client = _text_client(json.dumps(VERDICT))
    _classify(client, model="claude-haiku-4-5-20251001")
    assert client.calls[0]["temperature"] == 0


@pytest.mark.parametrize("model,accepts", [
    ("claude-3-5-haiku-20241022", True),
    ("claude-sonnet-4-5", True),
    ("claude-sonnet-4-6", True),
    ("claude-opus-4-1", True),
    ("claude-opus-4-6", True),
    ("claude-opus-4-7", False),
    ("claude-sonnet-5-5", False),
    ("claude-haiku-5-5", False),
    ("", False),
])
def test_model_accepts_temperature_table(model, accepts):
    assert utils.model_accepts_temperature(model) is accepts


# ---------------------------------------------------------------------------
# 5. upgrade_model_id
# ---------------------------------------------------------------------------

def test_default_model_constants():
    assert utils.DEFAULT_SCREEN_MODEL == "claude-haiku-5-5"
    assert utils.DEFAULT_CONFIRM_MODEL == "claude-sonnet-5-5"


@pytest.mark.parametrize("old,new", [
    ("claude-haiku-4-5-20251001", "claude-haiku-5-5"),
    ("claude-haiku-4-5", "claude-haiku-5-5"),
    ("claude-sonnet-4-6", "claude-sonnet-5-5"),
    ("claude-opus-4-7", "claude-opus-5-5"),
])
def test_upgrade_model_id_maps_old_defaults(old, new):
    assert utils.upgrade_model_id(old) == new


@pytest.mark.parametrize("other", [
    "claude-sonnet-4-5", "claude-opus-4-6",
    "claude-haiku-5-5", "claude-sonnet-5-5", "my-custom-model", "",
])
def test_upgrade_model_id_leaves_other_ids_unchanged(other):
    assert utils.upgrade_model_id(other) == other


def test_upgrade_model_id_non_string_unchanged():
    assert utils.upgrade_model_id(None) is None


def test_offline_classify_upgrades_configured_old_id(monkeypatch):
    client = _text_client(json.dumps(dict(VERDICT, decision="NOT_SPAM",
                                          confidence=0.95)))
    monkeypatch.setattr(spam_filter.anthropic, "Anthropic",
                        lambda *a, **k: client)
    res = spam_filter.classify_eml_offline(
        RAW, {"signals": {}, "ai_refinements": []}, api_key="k",
        model="claude-haiku-4-5-20251001")
    assert res["final_decision"] == "PASS"
    assert client.calls[0]["model"] == "claude-haiku-5-5"
    assert "temperature" not in client.calls[0]


# ---------------------------------------------------------------------------
# 6. STEP 0 iff a rendered curate rule is in scope
# ---------------------------------------------------------------------------

ACCT = "inbox-a@example.test"
OTHER = "inbox-b@example.test"


def _curate(**over):
    r = {"id": "R-20261209-c1", "status": "active", "verdict": "spam",
         "rule_class": "curate",
         "headline": "Political fundraising asking for donations",
         "rationale": ""}
    r.update(over)
    return r


def _prompt(refinements, account=ACCT):
    return spam_filter.build_classifier_prompt(
        {"signals": {}, "ai_refinements": refinements}, account)


def test_step0_present_with_rendered_curate_rule():
    p = _prompt([_curate()])
    assert spam_filter.STEP_0_TEXT in p
    # Spliced right after the priority header, before RULE 1.
    anchor = spam_filter._PRIORITY_HEADER_ANCHOR
    assert anchor + "\n" + spam_filter.STEP_0_TEXT + "\n" in p
    assert p.index(spam_filter.STEP_0_TEXT) < p.index(
        spam_filter._RULE_1_ANCHOR)
    assert p.count("STEP 0 —") == 1


def test_step0_wording_honest_confidence_and_header():
    t = spam_filter.STEP_0_TEXT
    assert ("If the email CLEARLY matches a USER PREFERENCE rule, return SPAM "
            "(with your honest confidence that it matches)") in t
    assert "0.9" not in t
    assert ("If it does not clearly match, continue with the rules below "
            "exactly as written.") in t
    assert spam_filter._PRIORITY_HEADER_ANCHOR.endswith(
        "SUBORDINATE to the rules in this section.\n")
    assert spam_filter._PRIORITY_HEADER_ANCHOR in spam_filter.BASE_SYSTEM_PROMPT


def test_step0_present_for_authored_ai_and_mixed_with_residual():
    authored = _curate(source="user_authored", enforcement="ai")
    assert spam_filter.STEP_0_TEXT in _prompt([authored])
    mixed = _curate(source="user_authored", enforcement="mixed",
                    residual_text="appeals for money from campaigns")
    assert spam_filter.STEP_0_TEXT in _prompt([mixed])


def test_step0_absent_for_deterministic_only_curate():
    det = _curate(source="user_authored", enforcement="deterministic")
    p = _prompt([det])
    assert spam_filter.STEP_0_TEXT not in p
    assert "USER PREFERENCE (curate" not in p


def test_step0_absent_for_mixed_with_empty_residual():
    mixed = _curate(source="user_authored", enforcement="mixed",
                    residual_text="  ")
    assert spam_filter.STEP_0_TEXT not in _prompt([mixed])


def test_step0_absent_for_out_of_scope_account():
    scoped = _curate(scope=[OTHER])
    assert spam_filter.STEP_0_TEXT not in _prompt([scoped], account=ACCT)
    assert spam_filter.STEP_0_TEXT in _prompt([scoped], account=OTHER)


def test_step0_absent_for_inactive_or_non_curate_rules():
    assert spam_filter.STEP_0_TEXT not in _prompt([_curate(status="paused")])
    assert spam_filter.STEP_0_TEXT not in _prompt(
        [_curate(rule_class="protect")])
    assert spam_filter.STEP_0_TEXT not in _prompt(
        [_curate(verdict="legitimate", rule_class=None)])
    assert spam_filter.STEP_0_TEXT not in _prompt([])


def test_step0_coexists_with_rule0_splices():
    p = spam_filter.build_classifier_prompt(
        {"signals": {}, "ai_refinements": [_curate()]}, ACCT,
        approvals_active=True, whitelist_curate_active=True)
    # With approvals, STEP 0 carries the approved-sender exception right
    # after its heading (Matt 2026-12-09).
    assert (spam_filter._STEP_0_HEADING + spam_filter.STEP_0_APPROVED_LINE) in p
    assert spam_filter.STEP_0_TEXT[len(spam_filter._STEP_0_HEADING):] in p
    assert spam_filter.RULE_0_TEXT in p and spam_filter.RULE_0W_TEXT in p
    i_step0 = p.index(spam_filter._STEP_0_HEADING)
    assert i_step0 < p.index(spam_filter.RULE_0_TEXT)
    assert i_step0 < p.index(spam_filter._RULE_1_ANCHOR)


# ---------------------------------------------------------------------------
# 7. Learned LEGITIMATE patterns grouped under one preamble, 900-char cap
# ---------------------------------------------------------------------------

PREAMBLE_START = ("- LEARNED LEGITIMATE PATTERNS (each was written after a "
                  "message the owner said was wrongly junked)")


def test_legitimate_patterns_grouped_under_single_preamble_with_cap():
    long_headline = "L" * 1000
    refs = [
        {"id": "R-legit-1", "status": "active", "verdict": "legitimate",
         "headline": "Receipts from acme.example", "rationale": "RAT-1"},
        {"id": "R-threat-1", "status": "active", "verdict": "spam",
         "rule_class": "protect", "headline": "Fake invoice phish",
         "rationale": "why"},
        {"id": "R-legit-2", "status": "active", "verdict": "legitimate",
         "headline": long_headline, "rationale": "RAT-2"},
    ]
    signals = {"signals": {}, "ai_refinements": refs}
    lines, injected, attribution_on = spam_filter._build_learned_lines(
        signals, None)
    assert attribution_on is True
    pre = [i for i, l in enumerate(lines) if l.startswith(PREAMBLE_START)]
    assert len(pre) == 1, "exactly one preamble line"
    i_pre = pre[0]
    threat = [i for i, l in enumerate(lines) if "LEARNED THREAT PATTERN" in l]
    legit = [i for i, l in enumerate(lines)
             if "LEARNED LEGITIMATE PATTERN:" in l]
    assert len(threat) == 1 and len(legit) == 2
    # Legitimate rules come AFTER every other learned line, under the preamble.
    assert threat[0] < i_pre
    assert all(i > i_pre for i in legit)
    assert i_pre == len(lines) - 3
    rendered = {lines[i] for i in legit}
    assert "- [R-legit-1] LEARNED LEGITIMATE PATTERN: Receipts from " \
           "acme.example" in rendered
    assert f"- [R-legit-2] LEARNED LEGITIMATE PATTERN: {'L' * 900}…" \
        in rendered
    # No rationale on legitimate lines; still attributable.
    assert not any("RAT-" in lines[i] for i in legit)
    assert {"R-legit-1", "R-legit-2", "R-threat-1"} <= injected
    assert {"R-legit-1", "R-legit-2"} <= spam_filter.injected_rule_ids(
        signals, None)


def test_headline_at_cap_is_not_truncated():
    refs = [{"id": "R-l", "status": "active", "verdict": "legitimate",
             "headline": "M" * 900}]
    lines, _, _ = spam_filter._build_learned_lines(
        {"signals": {}, "ai_refinements": refs}, None)
    assert lines[-1] == f"- [R-l] LEARNED LEGITIMATE PATTERN: {'M' * 900}"


def test_no_preamble_without_legitimate_rules():
    lines, _, _ = spam_filter._build_learned_lines(
        {"signals": {}, "ai_refinements": [_curate()]}, None)
    assert not any(l.startswith(PREAMBLE_START) for l in lines)


# ---------------------------------------------------------------------------
# 8. Curate rules are never squeezed out by the 25-rule cap
# ---------------------------------------------------------------------------

def _protect(i):
    return {"id": f"R-p{i:02d}", "status": "active", "verdict": "spam",
            "rule_class": "protect", "headline": f"Threat pattern {i}"}


def test_old_curate_rule_survives_25_newer_protect_rules():
    # Stored oldest first: the curate rule is the OLDEST of 26.
    refs = [_curate(id="R-curate-old")] + [_protect(i) for i in range(25)]
    signals = {"signals": {}, "ai_refinements": refs}
    lines, injected, _ = spam_filter._build_learned_lines(signals, ACCT)
    assert any("USER PREFERENCE (curate): Political fundraising" in l
               for l in lines)
    assert "R-curate-old" in injected
    # Cap = 25 - 1 curate -> the 24 NEWEST protect rules; the oldest drops.
    protect_ids = {i for i in injected if i.startswith("R-p")}
    assert len(protect_ids) == 24
    assert "R-p00" not in protect_ids and "R-p24" in protect_ids
    p = spam_filter.build_classifier_prompt(signals, ACCT)
    assert "USER PREFERENCE (curate): Political fundraising" in p
    assert spam_filter.STEP_0_TEXT in p


def test_cap_is_still_25_without_curate_rules():
    refs = [_protect(i) for i in range(30)]
    _, injected, _ = spam_filter._build_learned_lines(
        {"signals": {}, "ai_refinements": refs}, ACCT)
    protect_ids = {i for i in injected if i.startswith("R-p")}
    assert len(protect_ids) == 25
    # newest first: R-p05..R-p29 kept
    assert protect_ids == {f"R-p{i:02d}" for i in range(5, 30)}
