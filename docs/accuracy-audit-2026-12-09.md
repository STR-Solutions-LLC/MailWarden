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

## Live results (later on 2026-12-09)

Key read from the Keychain with Matt's permission (`ANTHROPIC_API_KEY` set inline per
command; never printed).

**Corpus, old (main, Haiku 4.5 -> Sonnet 4.6) vs new (branch, Haiku 5.5 -> Sonnet 5.5),
both `tools/eval_run.py --cascade`, 413 items:**

| | old | new |
|---|---|---|
| Spam caught (of 186) | 174 (93.5%) | 182 (97.8%) |
| Legit junked (of 182) | 0 | 1 |
| Graymail junked (of 45) | 1 | 1 |

New misses: Hilton Grand Vacations, SSA "Making Life More Affordable", VIP Products,
ROOM gala. New FP: Pizza Today <pizzatoday@emeraldeex.com> "Boost Your Pizza Profits with
Our Free Checklist". Reports: scratch `old.txt` / `new.txt` (not kept).

**Matt's real inboxes (false-positive check, his requirement).** Script (scratch,
`inbox_check.py`): IMAP EXAMINE read-only + BODY.PEEK, newest 200 INBOX messages of
"Matt - Nth Monkey" and "Commerce" (parents' accounts excluded at Matt's instruction),
each through `classify_eml_offline` (cascade, live whitelist/blacklist/approved senders
and signals read from a scratch COPY of `~/MailWarden/memory`; no sender history, as on
the offline path).
- 400/400 PASS: 394 by AI, 6 by whitelist; 0 errors. 72 got the confirm model.
- Screen model said SPAM on 7; confirm cleared 6 (Whitaker Garage Door x3 incl. an
  appointment invite, Carepod return approval, an F Team Substack, and a Chase
  payment-date notice from firstib@customercenter.net — Matt confirmed real). The
  second look is what keeps these out of junk.
- 7th: Premium★Tesla <Sales.SG@premiumtesla.com> "Fall Upgrade Event — 15% Off
  Sitewide": both SPAM at 0.80 < 0.85 threshold -> delivered.
- Conclusion: no false positives on Matt's real good mail; no prompt tuning indicated
  by the inbox run.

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

## Copy updated (Matt approved 2026-12-09: "yes, and any more that you find")
- Dashboard advisory (`MODEL_ADVISORY_TEXT`) -> "Double-check: Haiku screens all mail;
  Sonnet takes a second look at anything flagged junk or that Haiku is unsure about.
  Single-model modes skip the second check." (test_cascade updated).
- Welcome-email dashboard bullet (help_content ~444) -> same meaning.
- Help "How it decides, in the moment" step 4 and the cost paragraph (HOW_IT_DECIDES):
  rescue-only description replaced with the second-look behavior.
- Code comments (config_io, spam_filter docstring) and eval_run `--cascade` help text.
- Suite after: 1741 passed, 3 failed (same keychain three), 2 skipped.

## Release 1.9.0 build notes (2026-12-09)
- Version bumped 1.8.1 -> 1.9.0 (same four places as b2d09fa).
- Three keychain tests assumed no MailWarden in /Applications; they now point
  keychain_store APP_PATH/PY_PATH at nonexistent paths (and batch5 sets
  `_SECURITY_IMPORTED` False) so the dev-box condition is explicit. Mutation-checked:
  all three fail if `_installed()` always returns True. Suite: 1744 passed, 2 skipped.
- Build fixes on the mini: python.org 3.12.10 installed (last 3.12 with a macOS
  installer); `anthropic==0.107.1` pinned (unpinned pulled SDK 2.x/httpx2 and broke
  py2app; 0.107.1 is what tests and the live runs used); source tree had lost
  group/other read bits (106 files would have installed 0600) -> `chmod -R go+rX` on
  app/payload/resources/scripts (codesign/ secrets left 0600) and a new build guard
  that dies on any non-world-readable staged file.
- The test suite writes lock files / decisions.log into payload/MailWarden/memory
  (ignored dir; build cleans locks but the audit fails on decisions.log). Logged.
- Built-app check: the bundle's own Python (3.12.10, anthropic 0.107.1 from the
  bundle) classified one corpus spam -> JUNK and one personal -> PASS, ~4 s each.
