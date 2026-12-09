# ShadowSweep detection catalog

This repository publishes the signed list of AI tools that ShadowSweep recognizes. It runs itself:

| When | What happens | What you do |
|---|---|---|
| Every Monday | GitHub looks for popular new AI extensions, drafts entries, checks them, and opens a pull request titled **New AI tools found**. GitHub emails you. | Open it and read each row. Anything that isn't an AI tool (a privacy, security or screenshot add-on, a database tool) must come out before you merge: once merged, ShadowSweep reports it as an AI tool on every customer's PC. Then click **Merge pull request**, or close it to skip. |
| When you merge | The catalog is checked, given a new version number, signed with your key, and published to GitHub Pages. | Nothing. ShadowSweep users get it within a day. |
| Quiet weeks | The check is recorded so GitHub keeps the schedule running. | Nothing. |

## Files

- `catalog.json`: the catalog itself (AI tools, apps with built-in AI, AI engine files).
- `safe-app-names.txt`: common apps that are **not** AI tools. Publishing is blocked if any AI pattern matches one of them, which prevents false alarms. If a customer reports a false alarm, add the app's name here.
- `signer/`: the checking and signing tool (the same code as `sswkeygen`).
- `scripts/discover.py`: the weekly discovery job.

## Keeping GitHub in step with Work

The master copy of these files is `C:\ShadowSweep\Work\ShadowSweepWindows\catalog-repo`. After changing anything there (catalog.json, safe-app-names.txt, this README, scripts or the checker), double-click **Push catalog to GitHub.cmd**. It checks GitHub first: if the weekly job has merged AI tools that aren't in Work yet, it stops without changing anything and saves GitHub's copy next to yours as catalog.from-github.json, so the two can be combined first. Otherwise it pushes the changes, and the catalog is checked and published automatically. (Workflow files under .github are left alone; change those on GitHub.)

## Changing something by hand

Open `catalog.json` on GitHub, click the pencil icon, make the change, and click **Commit changes**. The checks run before anything is published; if something's wrong, the run under **Actions** shows a red X with a plain-English reason, and nothing reaches customers.

Entries are checked from the top down and the first match wins, so put specific entries above general ones. The checks will tell you if an entry is in the wrong place.

## Secrets (Settings › Secrets and variables › Actions)

- `SSW_PRIVATE_KEY`: your signing key. Required.
- `ANTHROPIC_API_KEY`: optional. Lets Claude write descriptions and ratings for newly found tools and drop ones that aren't really AI.

## Privacy scorecards

The `privacy` section rates each AI service's privacy policy in plain English. Each entry's `id` must match an AI tool in `signatures`. Fields:

| Field | Meaning |
|---|---|
| `training` | `Local`, `No`, `OffByDefault`, `PaidPlanOnly`, `OnUnlessOptOut`, `YesNoOptOut` or `Unknown`. Sets the grade (A, A, B, C, C, F). Data stored outside the US/EU (`dataLocation`) lowers it one step. |
| `retention`, `sharing`, `dataLocation`, `howToOptOut` | Short sentences shown to the user |
| `optOutUrl`, `policyUrl` | Full `https://` links. `optOutUrl` powers the “Turn off AI training” button |
| `reviewed` | Date you last checked the policy (`yyyy-mm-dd`). The check warns after a year |
| `grade` | Optional A–F override |

When a company changes its policy, edit its entry, update `reviewed`, and commit. The check also tries every link and flags any that return an error (as a warning, so a site being down never blocks a release).
