# Handoff — MailWarden accuracy work (from session of 2026-12-09)

Read first: `docs/accuracy-audit-2026-12-09.md` (evidence, every change, verification,
open items). This file only says where things stand and what to do next.

## State
- Repo `/Users/Matt/Claude-Projects/MailWarden-app`, branch `accuracy-audit-2026-12`,
  ALL WORK UNCOMMITTED (Matt has not asked for a commit). `main` is untouched.
- Full suite: 1741 passed, 3 failed, 2 skipped — the 3 are keychain tests that failed
  before any change (named in the audit doc). Command:
  `tests/.venv/bin/python -m pytest -q -p no:cacheprovider tests`
- Independent code review done; all 12 findings fixed and re-tested.
- Nothing installed. The live filter (`/Applications/MailWarden.app`, data in
  `~/MailWarden`) still runs the old version on this Mac for all 4 accounts.
- NOT done: any live run of the new prompt/models against real email.

## Matt's ruling on testing (2026-12-09, his words in substance)
The labelled corpus (`~/Claude-Projects/Archive/MailWarden-Benchmark`) may be used, but
it will NOT show whether the app wrongly junks good mail. Only running against his
inbox, or a set of good emails, shows that. So the false-positive check must use real
good mail. (Note for the next session: the corpus does have 182 legit + 45 graymail
items, but per the 2026-06-24 corpus design doc it has no legit mail with passing
authentication and little personal mail — consistent with Matt's point. Treat the
corpus as a catch-rate check, not as the false-positive proof.)

## Blocker: API key
The session's permission check refused reading the Anthropic key from the Keychain
(service `com.strsolutions.mailwarden`, account `anthropic-api-key`). Do not work
around it. Ask Matt how he wants to supply the key for testing (e.g. he exports
`ANTHROPIC_API_KEY` himself in the shell he starts Claude Code from, or approves a
permission rule). Both eval paths read `$ANTHROPIC_API_KEY` first.

## Update (same day, later session)
Steps 1-3 DONE — results in the audit doc "Live results". Corpus 174 -> 182 of 186 spam
caught, 0 -> 1 legit junked (Pizza Today). Matt's two inboxes: 0 of 400 would be junked.
Copy approved and updated (see audit doc). Next: Matt's go-ahead to commit/build/install;
whitelist-order ruling still open.

## Status at end of session (2026-12-09 ~15:40)
- Committed 112755a on accuracy-audit-2026-12 and pushed. NOT merged to main; no
  GitHub release yet.
- Built + signed: dist/MailWarden-signed.pkg (1.9.0). Notarization FAILED: Apple
  notary 403 "A required agreement is missing or has expired" -> Matt must accept the
  updated agreement at developer.apple.com (Account -> Agreements). Then rerun
  `./codesign/sign_and_notarize.sh dist/MailWarden.pkg` (it copies the stapled pkg to
  dist/MailWarden-1.9.0.pkg and ~/Desktop); also copy to the repo root (as 1.8.1 was).
- Then: merge to main, push, `gh release create v1.9.0` with the notes in docs/release-notes-1.9.0.md (Matt approved as written 2026-12-09) AFTER Matt approves the notes
  and the README credits line ("Opus 4.8" -> add Opus 5.5). Give Matt the link
  https://github.com/STR-Solutions-LLC/MailWarden/releases.
- No Keychain prompts are needed for any of that.

## Next steps, in order (original)
1. Get the key arrangement from Matt (one plain question; cost estimate ≈ $15 for the
   corpus run, before + after).
2. Catch-rate check on the corpus, old vs new:
   - new: `tests/.venv/bin/python tools/eval_run.py --cascade --yes --benchmark-dir "/Users/Matt/Claude-Projects/Archive/MailWarden-Benchmark" --out <scratch>/new.txt`
   - old: `git worktree add <scratch>/base main`, run the same command from there with
     the same venv (old defaults are Haiku 4.5 / Sonnet 4.6).
3. False-positive check on REAL GOOD MAIL (Matt's requirement). Propose to Matt before
   doing it; options to put to him:
   - a dry run of the new build against his inbox (config `filter.dry_run: true`,
     sandboxed install — must not disturb the live app or its data), comparing
     verdicts to what he kept; or
   - a folder of good emails he exports (drag to Finder) and `--classify-eml` /
     `classify_eml_offline` over each.
   Report every good email the new version would junk, with its reasoning.
4. Tune the prompt only from those results; rerun both checks.
5. Then, with Matt's go-ahead only: commit, build, install on this Mac.

## Matt's ruling on order (2026-12-09)
Written rules (curate / USER PREFERENCE) come SECOND, after the blacklist and
whitelist, which cost no tokens. Current code: blacklist and whitelist are checked in
code before any AI call; STEP 0 (written rules first) applies only INSIDE the AI
prompt, i.e. after those lists. One point to resolve with Matt before changing
anything: under an earlier ruling (audit 2026-07-06 Part A/B, RULE_0W_TEXT in
spam_filter.py), a whitelisted sender is still sent to the AI when the account has an
AI written rule, and a clear written-rule match junks it ("the owner's own rule
outranks the whitelist"). If "whitelist first" means a whitelisted sender is always
delivered, that reverses the earlier ruling. Put both rulings to him side by side
and wait for his choice; build nothing until he answers.

## Needs Matt's approval (copy — do not change without him)
Dashboard advisory text is now inaccurate. Current: "Double-check: Haiku screens all
mail; Sonnet re-checks anything flagged junk. Mail is junked only when both agree.
Single-model modes skip the second check." Proposed: "Double-check: Haiku screens all
mail; Sonnet takes a second look at anything flagged junk or that Haiku is unsure
about. Single-model modes skip the second check."

## How to talk to Matt
Follow `~/.claude/CLAUDE.md`: short plain-English reports (~120 words), no file names
or code in prose to him, one question per message with usage, options, recommendation.

## Matt's ruling 2026-12-09 (later): WHITELIST ALWAYS WINS
Put side by side with the July ruling (audit 2026-07-06 Part A/B: an active curate rule
outranks APPROVE-sourced whitelist addresses and domain-whitelist entries, which are
routed to the AI with RULE_0W_TEXT). Matt chose: anyone on the whitelist is always
delivered, even when a written rule matches. NOT BUILT YET. Code touch points:
run_filter gate 1 (`addr_is_approve and account_curate_active`) and gate 4
(`if account_curate_active`), the same two in classify_eml_offline, and the
`whitelist_curate_active` prompt splice (RULE_0W_TEXT). Open scope questions found
while scoping (to put to Matt one at a time):
1. Ship 1.9.0 as built and do this in 1.9.1, or hold 1.9.0 for it? (recommend 1.9.1)
2. Written rules that compile to block-list entries (gates 2/3) already beat a
   DOMAIN whitelist entry (gate 4 runs after them). Does "whitelist always wins"
   cover these too?
3. RULE 0 (approved_senders domains from APPROVE, AI-screened) also lets a curate
   rule junk ("the owner's own rule outranks their earlier approval"). Same ruling?

## Matt's rulings 2026-12-09 (latest): "Whitelist should be a whitelist, pure and simple"
- Whitelist always wins over written rules — BUILT (switch WHITELIST_YIELDS_TO_CURATE=False).
- Q2 yes: domain whitelist now checked BEFORE blacklist + subject-keyword gates (gate 1b),
  live loop and offline — BUILT. Hand-typed and written-rule block entries alike.
- Q3 yes: written (curate) rules no longer junk owner-APPROVED (RULE 0) senders — RULE 0
  clause (d) removed; STEP 0 says skip when an OWNER-APPROVED block is present — BUILT.
- Release-notes replacement bullet approved. Copy edits made under this ruling and still
  needing Matt's OK before release: dashboard rule-save disclosure ("Senders on your allow
  list are still delivered.") and help "How it decides" Steps 1-2 — APPROVED. Standing rule: wording that only makes false text true is self-approved.
- No live-email testing (Matt unavailable for Keychain prompts).
- Review of the pure-whitelist commit fixed: teach-"legitimate" warning now silent for a
  whitelisted sender; STEP 0's approved-sender exception spliced (after the heading)
  only when approvals exist; stale comments.
- OPEN, for Matt (conflict between his own actions, not built): an APPROVE of an
  AI-junked sender goes to approved_senders (not the whitelist). A written rule that
  compiled to an exact sender/keyword block entry still junks that approved sender at
  gates 2/3 before the AI. Does "written rules never remove approved senders" cover
  these exact-match block entries too?
- RESOLVED (Matt "Agree", 2026-12-09): approved senders also win over a written rule's
  exact block entries (gates 2/3, live + offline) — BUILT via _rule_block_spares_approved
  (entry provenance "rule" + verified approved sender per _match_approved_domain).
  Hand-typed blocks still beat approvals. Known limit (rare-cases log): check_blacklist
  returns only the first matching entry, so a sender matched by BOTH a rule entry and a
  hand-typed entry is judged by whichever matches first.
- Review of 06ec119 fixed: the exemption now re-runs the normal block checks on a
  hand-typed-only copy of the blacklist (_typed_only_blacklist), so any hand-typed
  entry of any kind/scope still blocks an approved sender (the "first match only"
  limit above no longer applies). Noted, unchanged (existing behavior): an approved
  sender can still be junked by a pre-classifier hard signal / DNSBL at gate 5.
- Rare-cases log (not built): if the owner hand-types in the Dashboard Lists tab (or
  imports) a block value a written rule already owns, the tab says "Already blocked" and
  the entry stays rule-owned — so an approved sender at that value is still spared.
  Reached only by: rule blocks X, owner approved a sender at X, then also hand-types X.
- Pre-existing, noted: when the same block value appears twice with different scopes,
  the first entry's scope wins (_normalize_block_entries).

## RELEASED 2026-12-10: MailWarden 1.9.0
- Notarized (submission 3dca22b9-40df-4712-8300-4644422b9852, Accepted), stapled,
  spctl "Notarized Developer ID". Earlier 403s were the Paid Apps Agreement's pending new
  version (accepted by Matt 2026-12-10) plus propagation delay.
- main fast-forwarded to c500434; GitHub release v1.9.0 (latest) with MailWarden-1.9.0.pkg
  (37,680,396 bytes; same file in dist/, repo root and ~/Desktop).
- NOT yet done: installing 1.9.0 on this Mac's live MailWarden (all four accounts) —
  awaiting Matt's go-ahead.

## 2026-12-10 afternoon: UX/code follow-ups (branch ux-and-rules-2026-12, NOT merged, NOT released)
Matt picked items 2, 3, 1 from the audit and authorized working unattended.
- 086397d — one shared list-decision function (decide_by_lists) for the live
  loop and Check an Email; dead WHITELIST_YIELDS_TO_CURATE switch removed.
- 303f4b6 — Whitelist pane lists APPROVE-rescued senders ("approved" rows)
  with Remove; Remove buttons no longer pushed off narrow panes.
- 0aea77d, a39539d — review fixes (Gmail "[Gmail]/Spam" folder names, no
  queue lock during IMAP, honest messages for deleted/dry-run/no-ID mail,
  Where column). Two independent reviews done; suite 1785 passed, 2 skipped.
- 70153d0 — Recently Junked window (Home + menu bar "View Recent Decisions"):
  plain reasons, Not spam = rescue_sender (shared with APPROVE) + queued move
  back to INBOX done by the filter's next live run (rescue_queue.json).
New copy for Matt to review (written, not yet approved): the "approved" rows
note on the Whitelist pane; the Recently Junked window's heading, intro,
reason sentences, button labels and result messages. No Help-page text for
the new window yet (needs his wording OK).
Not done: merge to main, version bump, build, release, install on this Mac.
Build hygiene: tests leave files in payload/MailWarden/memory/ — move them
out before building (they are git-ignored but the build may copy them).

## RELEASED 2026-12-10 evening: MailWarden 1.9.1
Merged ux-and-rules-2026-12 into main (fast-forward), tag v1.9.1, notes
approved by Matt. Notarized (spctl: Notarized Developer ID). Copies:
~/Desktop/MailWarden-1.9.1.pkg and the repo root. Not yet installed on this
Mac (the live install still runs the older version). Help page has no text
for Recently Junked yet (new copy; needs Matt's wording OK).
