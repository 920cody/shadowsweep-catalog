# ShadowSweep detection catalog

This repository publishes the signed list of AI tools that ShadowSweep recognizes. It runs itself:

| When | What happens | What you do |
|---|---|---|
| Every Monday | GitHub looks for popular new AI extensions, drafts entries and checks them. **With the `ANTHROPIC_API_KEY` secret set**, Claude also checks that each one really is an AI tool, and the new tools are published by themselves. If anything goes wrong, nothing is published and GitHub emails you "Run failed". | Nothing. If you get a "Run failed" email, follow section 9.7 of the Developer Setup Guide. |
| Every Monday, without the key (or if Claude couldn't be reached that week) | The same search, but a pull request titled **New AI tools found** is opened instead and GitHub emails you. | Read each row. Anything that isn't an AI tool (a privacy, security or screenshot add-on, a database tool) must come out before you merge. Then click **Merge pull request**, or close it to skip. |
| When you merge | The catalog is checked, given a new version number, signed with your key, and published to GitHub Pages. | Nothing. ShadowSweep users get it within a day. |
| Quiet weeks | The check is recorded so GitHub keeps the schedule running. | Nothing. |

## Files

- `catalog.json`: the catalog itself (AI tools, apps with built-in AI, AI engine files).
- `safe-app-names.txt`: common apps that are **not** AI tools. Publishing is blocked if any AI pattern matches one of them, which prevents false alarms. If a customer reports a false alarm, add the app's name here.
- `signer/`: the checking and signing tool (the same code as `sswkeygen`).
- `scripts/discover.py`: the weekly discovery job.

## Keeping GitHub in step with Work

The master copy of these files is `C:\ShadowSweep\Work\ShadowSweepWindows\catalog-repo`. After changing anything there (catalog.json, safe-app-names.txt, this README, scripts or the checker), double-click **Push catalog to GitHub.cmd**. It first copies into Work any AI tools the weekly job has published on GitHub, so nothing is lost, then pushes Work's files, including the automatic jobs (their master copies are in the `workflows` folder here), and the catalog is checked and published automatically.

## Changing something by hand

Open `catalog.json` on GitHub, click the pencil icon, make the change, and click **Commit changes**. The checks run before anything is published; if something's wrong, the run under **Actions** shows a red X with a plain-English reason, and nothing reaches customers.

Entries are checked from the top down and the first match wins, so put specific entries above general ones. The checks will tell you if an entry is in the wrong place.

## Secrets (Settings › Secrets and variables › Actions)

- `SSW_PRIVATE_KEY`: your signing key. Required.
- `ANTHROPIC_API_KEY`: optional, about a cent a month. Claude checks each newly found tool, drops ones that aren't really AI, writes its description and rating, and the weekly job then publishes by itself. Without it you review a pull request each week something is found.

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
