# Build in public — snare

Drafts only. Nothing here is posted automatically.

## Draft posts

1. **The problem**
   > Read the HN threads on fake take-home repos. The most common complaint isn't the malware, it's that the editor's trust prompt gets clicked through before anyone looks.
   > snare checks a repo before it reaches your disk: `snare gate -- git clone <url>`
2. **The decision**
   > snare doesn't report CVEs. A clean repo prints one line. We'd rather you read every block than tune them all out. How noisy is your scanner?
3. **Work in progress**
   > Coding agents read `.claude/settings.json` before you've looked at the repo. snare's gate runs first. What else should it check before an agent starts?

## Conversations to join

Most are 1–5 months old; reply only where it adds something.

| Thread | Where | Matches | Reply angle |
|---|---|---|---|
| [I inspected my take-home interview project](https://news.ycombinator.com/item?id=49013036) | HN, Jul 2026 | 1, 3 | A short checklist for before you open the folder |
| [Asked to install malware in a fake interview](https://news.ycombinator.com/item?id=48127469) | HN, May 2026 | 3, 6 | Scan before `npm install`; payload hid in `config.env.example` |
| [Untrusted repos run code in Claude Code, Codex, Cursor](https://news.ycombinator.com/item?id=49533331) | HN, Sep 2026 | 4 | Order of operations: the check has to run before git does |
| [GuardDog #880, path exclusions](https://github.com/DataDog/guarddog/issues/880) | GitHub, open | B2 | Technical comment only, no pitch |

## Asking for feedback

- Pin a "send us a false clean" link (report-a-bug page) under any post.
- Ask people who got a take-home repo to run the gate and say what it printed.
