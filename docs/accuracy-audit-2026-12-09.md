# Accuracy audit — 2026-12-09

Branch `accuracy-audit-2026-12` (uncommitted at time of writing). Goal from Matt:
"make the app better at what it is supposed to do" — catch more spam via the API,
apply the owner's written rules more faithfully; total freedom on accuracy.

## Evidence (live install on the mini, `~/MailWarden`, logs 2026-09-09 → 2026-12-09)

1. **Truncated answers delivered as "not spam".** 2026-11-15 → 12-09: 410 confirm-stage
   calls, 100 unparseable (24%) → fail-open → delivered; plus 20 screen-stage parse
   failures. Of the 100 captured raw answers (`memory/classify_parse_failures/`), 59 had
   said `"decision": "SPAM"`. Cause: Sonnet 4.6 wrote prose before the JSON and ran past
   `max_tokens=500`; Haiku 4.5 sometimes echoed all ~25 rule ids into `matched_rules`.
   Replaying all 100 through the text salvage recovers 0 — they are truncated, not
   mis-formatted.
2. **Owner rules ignored.** Since 2026-11-01 ~70 political fundraising emails were
   delivered to Dad/Mom accounts whose authored rule says remove political fundraising
   (e.g. DNC "If you can't spare $25, how about $7?", logged
   `LEGITIMATE_POLITICAL_FUNDRAISING`). RULE 1 ("authenticated + brand-matched →
   NOT_SPAM, STOP") sat above the curate rules, which lived at the end of the prompt.
3. **Authenticated spam operations treated as legitimate.** 535 deliveries at confidence
   0.72 and ~190 at 0.15–0.25 (Nov–Dec): list-broker clickbait ("Things You Didn't Know",
   "Eagle News Source", "The Morning Brief" .co, "OpenFinancial" .co, "Foodtalk"),
   lookalike `kitchenaid-countertop.com`, scam-PAC mail with headline display names.
   They own and DKIM-sign their domains, so RULE 1 passed them; the prompt's
   "Confidence below 0.85 should return NOT_SPAM" turned the model's doubts into
   deliveries; "established sender history" (this filter's own past deliveries)
   reinforced earlier leaks.
4. **Rescue-only cascade.** The confirm model ran only on screen-junk verdicts, so a
   doubtful screen pass was final.
5. **Learned "legitimate" rules read as global policy.** ~14 auto-written FP-narrowing
   rules ("suppress all soft signals", "no single soft signal should be sufficient…")
   were rendered as "treat matching mail as NOT_SPAM", loosening every sender.

## Changes

- **Structured verdicts** (`_classify_create`): `output_config.format` JSON schema →
  (without effort) → forced `record_verdict` tool; parser reads tool input or first
  non-thinking text block; fenced-JSON salvage; `max_tokens` floor 8000; client
  timeout 180 s.
- **Models** (`utils.py`): Haiku 5.5 screen, Sonnet 5.5 confirm (effort `medium` each,
  config keys `screen_effort` / `confirm_effort`). `upgrade_model_id` maps the old
  default ids (haiku-4-5, sonnet-4-6, opus-4-7) at read time; config files untouched.
  Temperature only for older models. Learner, fp analysis/follow-up, report labels,
  dashboard menu values, key validator, breadth advisor updated. App copy of the map in
  `config_io.py` (checked equal by test).
- **Second look** (`classify_email_cascade`): doubtful deliveries (NOT_SPAM < 0.85 or
  SPAM below threshold) also go to the confirm model, which may junk on its own
  confident SPAM. Delivered results are always NOT_SPAM-shaped (log/history/counts).
- **Prompt rewrite** (`BASE_SYSTEM_PROMPT`): explicit definition of spam (incl.
  authenticated list-broker, lead-gen, lookalike, disguised-thread mail) and of what is
  NOT spam (real businesses incl. platforms acting for them, real campaigns/charities
  with their normal urgent appeals, settlement administrators, personal mail);
  "authentication proves identity, not legitimacy"; honest confidence; sender history
  weak; RULE 1 = authenticated REAL organization; RULE 2 keeps "clearly unrelated" with
  a platform carve-out.
- **Owner rules first** (`STEP_0_TEXT`): spliced when the account has a rendered curate
  rule; match by main purpose, honor stated exceptions, "clearly" bar, honest
  confidence. Curate rules exempt from the 25-rule cap.
- **Legitimate patterns** grouped under one preamble, scoped to their own senders,
  capped at 900 chars, rationale dropped.

## Verification so far

- Full suite: only the 3 keychain tests that failed before the change fail
  (`test_keychain_batch3::test_maybe_run_at_config_backend_is_skipped`,
  `test_keychain_batch5::test_flip_is_dev_safe_via_install_gate`,
  `test_keychain_self_mail_a1_1::test_repair_is_noop_at_config_backend`).
  New: `tests/test_accuracy_audit_2026_12.py`, `tests/test_accuracy_audit_app_2026_12.py`.
- Independent review (fresh agent, code only): 12 findings; all addressed (political/
  charity FP risk, platform senders, settlements, delivered-as-SPAM logging, CLI
  printout, log wording, STEP 0 bar/confidence, curate cap, legit-pattern strength,
  fallback order, timeout, stale text).
- **NOT yet done: a live before/after accuracy run against the 413-email labelled corpus**
  (`~/Claude-Projects/Archive/MailWarden-Benchmark`). Reading the API key from the
  Keychain was refused by the session's permission check; needs Matt. Command once a key
  is available to the shell:
  `tests/.venv/bin/python tools/eval_run.py --cascade --benchmark-dir "/Users/Matt/Claude-Projects/Archive/MailWarden-Benchmark"`
  (baseline: same command in a `git worktree` of `main`). Estimated cost ≈ $15 total.
- Not installed on the live app; no build made.

## Open items for Matt

- Approval of the dashboard advisory text, now inaccurate ("Sonnet re-checks anything
  flagged junk. Mail is junked only when both agree"). Proposed: "Double-check: Haiku
  screens all mail; Sonnet takes a second look at anything flagged junk or that Haiku
  is unsure about. Single-model modes skip the second check."
- Permission to run the live accuracy test (API key access + ~$15).

## Logged, not pursued

- 3 keychain tests fail on this Mac before and after the change (environment).
- `app/dist/` holds a stale build copy with old code (rebuilt by the build script).
- 5 oldest learned rules were silently past the 25-rule cap before this change (now
  only non-curate rules are capped).
- Running cost estimate: Haiku 5.5 is ~1/10 the token price of Haiku 4.5; Sonnet 5.5
  runs on more mail (second look). Expected monthly API cost roughly unchanged; to be
  measured after install.
