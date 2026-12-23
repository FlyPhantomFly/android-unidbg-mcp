# Review report template

Save as `reports/SUMMARY-YYYY-MM-DD.md`. Use the run date (local time) in both
the filename and the title. Never overwrite an earlier summary; if a second
review happens on the same day, suffix `-2`.

---

# android-unidbg-mcp review — YYYY-MM-DD

## Scope

- Repo, branch, HEAD (`git rev-parse --short HEAD`), dirty/untracked files
- Diff range reviewed (or "working tree at HEAD" / "dirty tree")
- What prompted the review (change under review, release, periodic)

## Environment

- Java build/runtime version, Maven wrapper version
- `~/github/unidbg` checkout: branch, commit, clean?
- Slots running (`systemctl --user list-units 'unidbg-mcp@*' --all`), ports
- Target library used for any dynamic check (name, path, sha256 if known)

## Checks run

List every command with its outcome. Skips go in their own list with the reason:
no slot connected, no target library, no network, no JitPack access.

```text
build:        ./mvnw -B -DskipTests package            PASS/FAIL (evidence)
smoke test:   UNIDBG_PORT=9299 ... timeout 40 java ... PASS/FAIL (loaded/listening lines)
behaviour:    scripts/mcp_probe.py <jar> <lib>          OK/DEFECT per case
vendored diff: diff -r ... against <pin>               ONLY RECORDED/UNRECORDED HUNKS
JitPack pin:  <pom URL>                                RESOLVES/404
```

## Pin and upstream state

- Pinned sha, `origin/master` sha, commits in between
- Classification of each newer commit (Android-affecting / iOS-only / CI-docs)
- JitPack artifact availability for the pin
- Verdict: pin current / lagging (and whether it matters)

## Vendored-source identity

- `diff -r` result against the pinned commit
- Each hunk matched to a `LOCAL UB-nn` marker and its local `docs/UPSTREAM-BUGS.md` entry; entries upstream has since fixed

## Findings

One block per finding, ordered by severity:

### [High|Medium|Low] Short title — `file:line`

- **Impact:** what can go wrong, for whom
- **Evidence:** command output, quote, or test result
- **Confidence:** High/Medium/Low, and what would raise it
- **Smallest correct fix:** one or two sentences

## Docs and deployment drift

- Tool count and parameters vs `docs/tools.md`
- Falsifiable claims checked (pin, base address, backend matrix, Java version)
- Unit/slot drift between repo copies and deployed config
- Staleness: `~/.m2` snapshot jars vs checkout; runner class present

## Verdict

**APPROVE** / **APPROVE WITH NITS** / **REQUEST CHANGES** / **BLOCK**

One sentence of reasoning. Blocking findings listed by title.

## Changes made (only when fixes were requested)

- Finding → fix → test that proves it
- Re-run evidence (build, smoke test, deployment check)

## Verification

- Exact commands and outputs after fixes
- Remaining risks and anything still unexercised
