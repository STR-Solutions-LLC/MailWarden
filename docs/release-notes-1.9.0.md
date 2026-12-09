**Apple Silicon only** — M1 and later Macs.

**Catches more junk**
- Now uses Anthropic's newest models: Claude Haiku 5.5 screens your mail and Claude Sonnet 5.5 double-checks it.
- **A second look at uncertain mail.** When the first model isn't sure about a message, Sonnet now takes a second look and moves it to Junk if it's clearly spam. Before, anything the first model was unsure about went straight to your inbox.
- **Better at spotting junk that looks official.** Clickbait from mailing-list brokers, lookalike store websites and scam political mail can pass email security checks because the senders own their domains. MailWarden now knows that passing those checks proves who sent an email, not that you want it.
- **Fixed: answers cut off mid-sentence.** Some of the AI's answers were cut off before they finished, and those emails were delivered by default. Answers now always come back complete.

**Your rules come first**
- Rules you write in Unwanted Categories (for example, "remove political fundraising") are now checked before anything else the AI considers, so a well-known sender can no longer slip past them. Senders on your whitelist are always delivered, even if a rule matches.
- Patterns MailWarden learns from mail you want are now applied only to the senders they came from, instead of loosening the filter for everyone.

**In our testing**, on a set of 413 labeled emails, the new version caught 182 of 186 junk emails (up from 174). In a check of 400 real inbox emails, it didn't junk a single good one.
