# Known problems and how the site answers them

design-studio 2.1.0, Phase 2 problem research, run 2026-12-04. Sources: Hacker News threads and comment
search, first-person write-ups, vendor research, GitHub issues of GuardDog, OSV-Scanner and LavaMoat.
Reddit was blocked to the fetch tool and X was not searched, so treat rates as directional.

## User problems

| # | Problem | Rate | Sources | What the site does |
|---|---|---|---|---|
| 1 | Opening a folder runs code (`tasks.json` `runOn: folderOpen`); trust prompts get clicked through, Cursor ships with trust off | 13 of 19 HN comments on Workspace Trust | [HN](https://news.ycombinator.com/item?id=46713526), [HN](https://news.ycombinator.com/item?id=49013036), [SANS](https://isc.sans.edu/diary/Automatic+Script+Execution+In+Visual+Studio+Code/32644/) | Home: "A repo from a recruiter?" band says the trust prompt is one click from running it; check first. **Shipped.** |
| 2 | `npm install` is the trigger; `--ignore-scripts` is blunt and doesn't cover `npm run` | 7 of 19 HN comments | [HN](https://news.ycombinator.com/item?id=48100706), [dev.to](https://dev.to/pavelespitia/how-a-fake-job-interview-repo-tried-to-steal-my-keys-and-how-i-caught-it-1pkp) | attack.html already says the run-script prefix isn't an install hook. |
| 3 | No quick, trustworthy way to check a recruiter's repo; fear of uploading code to a cloud or AI | 8 of 30 comments in the take-home thread | [HN](https://news.ycombinator.com/item?id=49013036), [HN](https://news.ycombinator.com/item?id=48127469) | Home: `snare gate -- git clone <url>` clones into quarantine and scans there before the real clone (≈4 s, measured); hero says no account, never uploads. **Shipped.** |
| 4 | Coding agents run repo config before the trust prompt (`.claude/settings.json` hooks, `core.fsmonitor`) | 4 of 7 comments; 3 vendor write-ups | [HN](https://news.ycombinator.com/item?id=49533331), [Sonar](https://www.sonarsource.com/blog/claude-arbitrary-code-execution/) | Home route 04 and the Gate card. Backlog: a "how the gate orders things" note in docs. |
| 5 | Isolation advice (VM, devcontainer) is heavy, so people skip it | 4 of 22 / 3 of 30 comments | [HN](https://news.ycombinator.com/item?id=46713526) | Backlog: position snare as the seconds-long step before a sandbox, not instead of one. |
| 6 | Payload hides outside `package.json` (padded `tasks.json`, `config.env.example`) | 2 of 2 victim write-ups | [ashishb](https://ashishb.net/security/contagious-interview/) | attack.html covers the hiding places. |
| 7 | Audit tools are noisy, so people tune out | thin: 1 of 3 comments | [HN](https://news.ycombinator.com/item?id=44371740) | Home note: one line when clean; reports malware, not every CVE. **Shipped.** |

## Build problems

| # | Problem | Rate | Sources | snare |
|---|---|---|---|---|
| 1 | Entropy/minification heuristics cause false positives; users disable rules | 7 of 10 GuardDog FP issues | [#654](https://github.com/DataDog/guarddog/issues/654), [#903](https://github.com/DataDog/guarddog/issues/903) | Rules are pattern-specific; a block explains what it caught and `snare gate allow` is the user's call. |
| 2 | Path exclusions become evasion (`dist/` scored 0) | 2 of 10 | [#880](https://github.com/DataDog/guarddog/issues/880) | Open question: the repo-file scan skips `node_modules` for speed (lib/scan.sh). Worth a tracked look, not a site claim. |
| 3 | Install-script allowlists break across npm/pnpm/yarn workspaces | 6 of 10 LavaMoat issues | [#717](https://github.com/LavaMoat/LavaMoat/issues/717) | snare reads the repo; it doesn't resolve lockfiles to decide. |
| 4 | The check must run before anything touches the repo (even `git status`) | 3 of 3 pre-trust write-ups | [Sonar](https://www.sonarsource.com/blog/claude-arbitrary-code-execution/) | The gate runs as a pre-tool hook and clones into quarantine and scans before the real clone runs. |
