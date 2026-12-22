# Dependency security remediation

The daily planner proposes changes to the `deps` blocks in Melange recipes. Package
builds replay committed pins without contacting OSV. The image workflow separately
checks what actually ships on each architecture.

## Run locally

After `mise install` and `just setup`, use Docker and the native architecture.

```sh
just lint
just remediate garage aarch64
git diff -- apps/garage/melange.yaml
jq '{deps, updates, blocked}' out/remediation/garage/rust/plan.json
TAG=remediation-check just build garage aarch64
just verify-remediation garage aarch64
```

`just remediate` defaults to x86_64 and builds local prerequisites first. It writes
the recipe and `out/remediation/<name>/pr.md`. A changed recipe gets one epoch bump
when its version and epoch already exist on the base branch. Use `just remediate-all
aarch64` only when you want to re-plan every enrolled recipe. `just regenerate`
limits this to enrolled recipes changed on the current branch.

## Coverage

| Recipes                          | Language | What the planner can change                                                   |
| -------------------------------- | -------- | ----------------------------------------------------------------------------- |
| Garage, Vaultwarden              | rust     | Cargo dependencies, including parallel 0.x lines                              |
| Garage WebUI                     | js, go   | pnpm frontend and backend Go modules                                          |
| Configarr, Seerr                 | js       | Exact pnpm selectors                                                          |
| BentoPDF                         | npm      | Exact npm selectors                                                           |
| Lidarr, Prowlarr, Radarr, Sonarr | nuget    | Direct references under src, verified through a Linux console project restore |
| Tautulli                         | python   | Inventory only. Unidentified vendored modules are listed separately           |

Add one step per language after source preparation and before dependency
installation, compilation or copying another dependency tree.

```yaml
- uses: eudaldgr-labs/bump
  with:
    language: go
    modroot: backend
    policy: minor
    deps: ""
```

Use one `name@version` per line. JS selectors include the affected version, for
example `@scope/library@1.2.3@1.2.4`. pnpm 10 uses package.json overrides.
pnpm 11 and later read workspace overrides. The resolver refreshes the lockfile
with installation scripts disabled. The build rejects retained vulnerable selectors.
Seerr copies the patched lockfile to the production tree as well as the build tree.
Its manually selected major changes to nodemailer and tar have offline tests for
mail generation, tar extraction and SQLite. Review the dependency paths and tests
again when upstream changes.

## How a proposal is selected

1. Melange runs the recipe through its bump steps with the planning pipeline.
   OSV-Scanner inventories the prepared manifests with upstream ignores disabled.
   The planner retains live pins from the pristine inventory, replays them, then
   scans the pinned baseline. A failed replay stops planning.
2. Consider stable fixes in ascending order. The default allows patches. The
   optional minor policy also allows same-major updates, keeping 0.x on its
   minor line except for golang.org/x modules. A query checks each target with OSV.
3. Restore the original manifests for each trial, apply all proposed pins and
   rescan the resolved graph. A compatible clean version above the requested
   floor counts. Reject remaining targeted versions, downgrades, policy violations
   and newly vulnerable resolutions. The planner retries groups and a bounded set
   of pairs. For blocked JS children it can try compatible parent releases.
4. Replay the complete proposal once more and verify both report hashes on
   extraction. Each language produces `plan.json`, `scan-before.json` and
   `scan-after.json`. Blocked updates include reasons, other releases and upstream
   fix links when available. Majors and source backports require manual review.

[omnibump](https://github.com/chainguard-dev/omnibump) handles Go, single-line
Cargo, npm and pnpm 10. For parallel Cargo versions, the adapter uses a versioned
Cargo package ID and a precise target per line. NuGet restores the Linux project
and inventories its generated lockfiles. Transitive-only packages require a
parent change. Vendored Python versions are extracted from literal assignments
without importing application code. Go source call paths from govulncheck
are additional evidence. Bundled code may be invisible to image scanners.

## Runtime packages and image checks

Seerr needs Node 22. The local nodejs-22 recipe verifies the upstream release
keyring checksum, the detached signature on SHASUMS256.txt and the exact Linux
archive checksum before packaging the runtime and separate headers. Renovate
tracks 22.x. Rotate the keyring commit and checksum together after review.
Configarr uses Wolfi Node 26. Check the actual Wolfi index on both platforms
before relying on a rebuild for a runtime fix.

On pull requests and merge groups, existing enrolled images are compared with
the platform digest resolved from the published latest index. Grype and Trivy
rescan that digest with database updates disabled after the candidate scan.
Grype's database timestamp must match. New high or critical matches, severity
escalations to critical and Grype findings below committed floors fail the job.
A version change counts as a new match even if its advisory ID is unchanged.
Scanner errors fail the check. The step summary and
`out/comparison/<image>-<arch>/comparison.json` record the baseline, added,
removed and retained matches. Verify the digest and the affected paths when
reviewing a regression. The daily publishing run still reports findings without
blocking on their severity.

## Automation and reporting

The scheduled and manual Remediate Dependencies workflow plans each recipe
with read-only permissions. Each successful job retains its plan for 30 days,
including unchanged plans. Only a separate bot job can push recipe changes
and open or refresh a pull request. Renovate regeneration re-plans changed
recipes on the Renovate branch. Both workflows use the organisation GitHub App
secrets BOT_CLIENT_ID and BOT_APP_PRIVATE_KEY. Keep the bot email in the
organisation preset's gitIgnoredAuthors so Renovate can rebase those branches.

For a local dashboard, download one build's reports to an empty reports directory.

```sh
gh run download "$RUN_ID" --pattern 'cve-report-*' --dir reports
just audit
```

The dashboard groups verified single-CVE aliases by image and package version
across architectures. Raw reports remain available. It annotates runtime fixes
found in the public Wolfi index and can use the latest successful scheduled plans
to explain pending work. Those plans can predate the scanned build. Only complete
two-platform observations enter the rolling 30-day history. A disappeared match
can also reflect a scanner data change. Use a same-database comparison to confirm
a fix.

Optional `vex/*.json` files use OpenVEX statements with a repository-specific
ISO date `expires`. An annotation needs status `not_affected`, a justification,
an impact statement, a matching advisory name, the exact product image reference
including its digest and a matching subcomponent package URL. It is displayed
for that architecture until expiry. It never removes findings or waives checks.
