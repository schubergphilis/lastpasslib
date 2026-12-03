<!-- canonical: rendered from docs/maintaining/explanation/design-principles.md in the paleofuturistic_python template repo by `./workflow.cmd maintain.sync-docs`. Edit there, not here. -->
# Design principles

The scaffold this project inherited is opinionated. The choices below were made deliberately, not by accumulation — each replaces something an earlier revision of the template relied on. This page is the overview; each principle has a dated [decision record](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/index.html), published with the template, with the situation it was made in and what it cost.

## Pipelines run template commands only

Records: [ADR-0004](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0004-pipelines-run-template-commands-only.html), [ADR-0033](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0033-the-deps-image-is-content-addressed-and-handed-on-by-digest.html), [ADR-0034](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0034-the-deps-image-runs-as-uid-1001.html), [ADR-0035](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0035-github-reuses-a-deps-tag-gitlab-builds-with-kaniko.html), [ADR-0036](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0036-checkouts-persist-no-credentials.html), [ADR-0041](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0041-fork-pull-requests-run-the-gate-on-the-runners-image.html), [ADR-0043](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0043-the-gitlab-deps-tag-is-computed-by-the-launcher.html).

Every CI step is a `./workflow.cmd <task>` call — no inline `uv …`, `pip install …`, ad-hoc `properdocs …`, or other business logic in YAML. Behaviour changes happen in `_CI/tasks/`; workflow files are glue.

Two side-effects of this rule earn the rule a section of its own:

**Parity.** What CI runs is exactly what you can run locally. Debugging a failing CI step means running the same `./workflow.cmd` command on your laptop. No "but it worked on my machine" gap, no separate path to maintain.

**And those commands lean on tracked dependencies.** When a `properdocs` / `uv` / `pytest` invocation can do a CI step, it is preferred over a GitHub Action, because every Python dependency is pinned in `uv.lock` and surfaces in the project SBOM. Action dependencies are hidden inside `uses:` references and never appear in the supply-chain picture. Concretely: `properdocs gh-deploy` over `actions/upload-pages-artifact` + `actions/deploy-pages`; `./workflow.cmd test` over inline `pytest` invocations; and so on. Three actions are unavoidable: `actions/checkout` to fetch the repo, `astral-sh/setup-uv` to bootstrap the toolchain itself when the deps image isn't used, and `actions/attest-build-provenance`, since GitHub's own provenance attestation can only be recorded by GitHub — beyond those, prefer commands.

## The QA gate

Records: [ADR-0009](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0009-one-qa-gate.html), [ADR-0010](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0010-verifying-is-the-default-writing-is-a-flag.html), [ADR-0011](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0011-report-names-carry-a-scope.html), [ADR-0022](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0022-one-commit-stage-hook-and-no-filter-on-pre-push.html), [ADR-0023](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0023-staged-paths-with-shell-characters-are-refused.html), [ADR-0024](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0024-commit-messages-are-checked-over-the-unpushed-range.html), [ADR-0026](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0026-pyscn-json-in-the-gate-html-on-demand.html), [ADR-0027](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0027-heavy-imports-stay-out-of-launcher-startup.html).

The **QA gate** is not a command; it is the role a command plays. `verify` with no flags is the gate: it
runs every check, compares every derived value against what the tools just measured, writes nothing,
and exits non-zero if anything is wrong or out of date. "The gate" is the short form used from here
on; the individual tools it runs — `format`, `lint`, `test`, `grade`, `build` — are the QA checks. That is what the pre-push hook runs and what
the CI pipeline runs, the same task with no flag either way. The commit hook runs the part of the same declaration
that can be judged from the files you staged. The hooks start the launcher's own command rather
than the launcher, because pre-commit runs an entry through its shebang's interpreter, or execs it
directly when it has none, and the launcher works under neither on every system; [The CI tasks architecture](the-ci-tasks-architecture.md) has the detail.

Give `verify` the `--write` flag and it stops being a gate: the same steps run, but the derived
files are updated instead of compared.

Eight rules hold this together, and they fall into two kinds. The first kind is about how the checks
run. The second is about who may write the values the checks later compare — which belongs here
because it is what makes comparing meaningful: a gate can only hold a badge to a measurement if
exactly one thing ever writes that badge, and only from a run that measured it.

### How the checks run

**One registry, three consumers.** `STEPS` in `_CI/tasks/verify.py` declares every check once,
with its scope, its path filter and whether it writes. The commit hook, the pre-push hook and the CI
job read that declaration rather than keeping their own lists, so a check added there reaches all
three without editing three files — and two lists of checks can never disagree about what "green"
means.

**Scope decides the tier.** A check that answers correctly from the staged files alone runs on every
commit; one that needs the whole program runs on push. ty needs the callers of a changed signature,
pyscn needs every file to know what is dead or duplicated, the matrix needs the suite on every
interpreter, and a wheel builds from the whole tree or not at all. This is a rule about correctness
rather than speed: a whole-program check narrowed to a diff does not run faster, it answers wrongly.

**One run reports everything you must fix.** Steps keep running after one fails, and the run exits
non-zero at the end. A gate that stops at the first failure makes you re-run to discover the second,
and the steps are ordered cheapest-first so the verdict itself is early even when the run is not.

**The gate produces what the gate consumes.** Every report a gate run writes has a reader inside that
run — the coverage JSON the badge reads, the pyscn JSON the grade comes from. Nothing renders a
browsable HTML report that no hook and no pipeline opens; `test.coverage` and `grade.pyscn-analyze`
produce those on demand, for a human who asked.

### Who may write what the checks measure

**Verifying is the default; writing is a flag.** The bare command compares; `--write` updates. So the
gate needs no flag, and reproducing a pipeline failure means typing what you see in the log. The
general form is about names: a command named for an inspection may not modify the tree, and one named
for a mutation may — which is why `format` and `release.bump` write without being asked and nothing
else does.

**A derived value is written by whatever measured it.** The coverage badge is written by the command
that ran the matrix, the pyscn badge by the command that produced the grade, the version badge by the
command that bumps the version. No task refreshes a value it did not compute, because a value copied
from a report nobody just produced is a claim about a tree that may no longer exist.

**A name carries a scope.** `reports/coverage.json` means coverage across every interpreter in
`env_list`; `reports/coverage.py311.json` means one of them; `coverage.local.json` means whichever one
a bare `pytest` happened to use. Whatever writes one of those names has to be running at that scope,
because the readers cannot tell — the badge and the ratchet read a filename, not a provenance.

**Flags add; they never subtract.** The bare command is the narrow, read-only one: `--write` updates
derived files, `--audit-dependencies` adds a step. No flag makes a gate check less, a gate you can
quietly weaken being one that stops meaning anything. `env_list` in `pyproject.toml` is what shortens
the test matrix, and it shortens CI with it.

One consequence of the two kinds meeting: the derived-value steps are skipped once anything has
failed, in either mode. A badge computed from a tree that just failed its checks asserts something
untrue about it, so there is nothing for `--write` to write and nothing for the gate to compare.

Together these are what make one command mean the same thing in three places: your terminal, your
hooks and your pipeline. What each task does with them is in the
[task catalog](../reference/invoke-tasks.md), and which knob is which in
[Environment variables and flags](../reference/environment-and-flags.md).

## uv is the only tool you install

Records: [ADR-0002](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0002-uv-is-the-only-tool-you-install.html), [ADR-0008](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0008-reproducibility-by-pin.html), [ADR-0042](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0042-refresh-deps-moves-the-boundary-and-the-pins-together.html).

Earlier revisions asked users to install Python, then `pipx`, then `tox`, then `pre-commit`, then `commitizen`. Today, every one of those is a uv-managed dependency group inside this project. You install uv; uv installs the rest.

**Tradeoff:** the template is now bound to uv's lifecycle. If uv goes away or changes lock format incompatibly, the template needs work. That risk is accepted because uv has compressed the toolchain to a single binary that's fast enough to run on every commit.

## Why groups, not extras

Record: [ADR-0005](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0005-dependency-groups-not-extras.html).

The template used to put dev tools under `[project.optional-dependencies]` (PEP 621 extras). Those work but they conflate two ideas:

- **Optional features** of the library (e.g. an `excel` extra for openpyxl support).
- **Internal dev concerns** (lint, test, docs).

[PEP 735 dependency groups](https://peps.python.org/pep-0735/) — uv's first-class support for them — are explicitly for the second category. They never ship in the wheel and are never user-installable via `pip install <pkg>[<extra>]`. Cleaner contract, less to explain to users.

## Ruff replaces Black + isort + flake8 (and most of pylint)

Record: [ADR-0016](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0016-ruff-replaces-black-isort-and-flake8.html).

One tool, one config block, one cache. Ruff doesn't yet cover everything pylint does — so pylint stays, but only for the checks Ruff doesn't have. Expect pylint's role to shrink as Ruff grows.

## ty replaces mypy

Record: [ADR-0017](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0017-ty-replaces-mypy.html).

[ty](https://github.com/astral-sh/ty) is Astral's type checker, written in Rust. It's faster than mypy and shares the Ruff/uv codebase's quality bar. Mypy compatibility issues still surface occasionally; that trade is accepted for the speed and consistency.

## pytest, not unittest

Records: [ADR-0018](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0018-pytest-replaces-unittest.html), [ADR-0025](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0025-coverage-is-a-union-and-the-ratchet-starts-dormant.html).

The original lineage used `python -m unittest`. The template moved to pytest for fixtures, parametrization, coverage integration, and parallel execution via xdist. Unittest test classes still work — pytest discovers them.

## Conventional Commits drive the release notes

Records: [ADR-0019](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0019-conventional-commits-drive-the-changelog.html), [ADR-0014](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0014-a-release-is-the-version-bump-arriving-on-the-default-branch.html) for how a release reaches the default branch, and [ADR-0040](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0040-the-default-branch-is-a-copier-answer.html) for where that branch's name comes from.

Commit messages must follow [Conventional Commits](https://www.conventionalcommits.org/) — the lint step rejects anything that doesn't parse. They drive the **automatic release notes**: [commitizen](https://commitizen-tools.github.io/commitizen/) reads the commits since the last tag and groups them by prefix (`feat:`, `fix:`, etc.) into a generated changelog.

Commitizen's autorelease mode is **not** used. The version bump is an explicit choice you make at release time: `./workflow.cmd release -i <major|minor|patch|…>`. Commit prefixes inform changelog structure, not the version number.

## properdocs (not vanilla mkdocs), with mkdocstrings for API docs

Records: [ADR-0020](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0020-properdocs-with-mkdocstrings.html), [ADR-0037](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0037-docs-deploy-on-release-through-gh-deploy.html).

properdocs is mkdocs with a curated plugin set. mkdocstrings reads the source directly — no `.rst` files in the middle. Sphinx is more capable; that capability isn't needed here.

## SBOMs ship inside the wheel

Records: [ADR-0012](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0012-the-sbom-ships-inside-the-wheel.html), [ADR-0013](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0013-the-audit-runs-on-a-schedule-and-the-dependency-surface.html), [ADR-0021](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0021-trusted-publishing-with-attestations.html), [ADR-0028](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0028-the-audit-reads-the-lockfile-and-retries-without-a-verdict.html), [ADR-0029](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0029-suppressions-from-three-sources-two-of-them-must-expire.html), [ADR-0032](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0032-dependency-track-upload-removed.html).

Every release composes a CycloneDX 1.7 SBOM covering four sources — runtime dependencies (from `uv export --no-dev` against the lockfile), dev / build / develop / lint / test / docs / grade / security groups (the lockfile minus the runtime set), vendored CI tooling (every package in `_CI/lib/vendor.txt`), and the chosen host's pipeline components (GitHub Actions `uses:` refs or GitLab CI `image:` refs). Each component carries an SPDX-identified licence, a SHA-256 hash where the lockfile provides one, and an external_reference pointing at its upstream page. CycloneDX `scope` (`required` / `optional` / `excluded`) distinguishes what ships in the wheel from what builds it. A two-level dependency graph (project → runtime + dev + a synthetic `build-environment` → vendored + pipeline) makes "what's in the wheel" vs "what built the wheel" walkable from the root bom-ref.

The SBOM is validated against the CycloneDX 1.7 JSON schema and written to `src/{{ project_slug }}/sbom.cdx.json`, which `uv build` automatically ships **inside the wheel** rather than next to it. A downstream consumer extracts it with `unzip -p <wheel> {{ project_slug }}/sbom.cdx.json` or `importlib.resources` — the SBOM travels with the artefact instead of needing to be re-correlated post-release.

The cost is one Python module (`_CI/tasks/sbom.py`) and one extra build step; the benefit is that supply-chain questions have an answer the day someone asks them, without depending on a separate registry or pinned cyclonedx-cli binary.

## Vendored CI tooling

Records: [ADR-0003](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0003-vendored-invoke-behind-one-launcher.html), [ADR-0015](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0015-local-py-is-the-projects-module.html).

`_CI/lib/vendor/` ships Invoke + its dependencies committed to the repo. `./workflow.cmd` works on a fresh clone with only uv installed — no `pip install invoke` step, no version drift between contributor machines. The vendoring cost is bytes in the repo; the benefit is that the dev cycle is the same on day one as on day one thousand.

## What we deliberately do not do

Record: [ADR-0006](https://schubergphilis.github.io/paleofuturistic_python/maintaining/decisions/0006-deliberate-non-goals.html).

- **No framework choice.** This is a library scaffold. It does not know about FastAPI, Django, or Click. Add what you need.
- **No monorepo support.** One package, one repo. If you want a monorepo, use a different template.
- **No Python below the project's chosen `min_python_version` (as low as 3.11).** `tomllib` is in the standard library from 3.11, the template's floor, so no fallback is needed.
- **No GitHub-only or GitLab-only assumptions in the dev cycle.** Host-specific code lives in `_CI/tasks/<host>.py`; the rest of the workflow runs identically.

## See also

- [The scaffold](../index.md) — the tour of everything these principles produced.
- [The _CI tasks architecture](the-ci-tasks-architecture.md) — the task-runner design in depth.
