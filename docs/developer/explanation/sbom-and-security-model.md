<!-- canonical: rendered from docs/using/explanation/sbom-and-security-model.md in the paleofuturistic_python template repo by `./workflow.cmd maintain.sync-docs`. Edit there, not here. -->
# SBOM and security model

The template's security pipeline has three layers: known-vulnerability scanning, SBOM generation, and build provenance. This page explains what each layer does and what threat model it addresses.

## The threat model

The template assumes this project:

- Publishes a Python package consumed by people its maintainers mostly don't know.
- Has a dependency graph that's large and changes frequently.
- Will, eventually, have one of its dependencies ship a vulnerability.
- Will eventually get asked by a downstream consumer "is your software affected by CVE-X?" — faster than anyone could audit by hand.

The pipeline answers those questions before the questions are asked.

## Layer 1 — pip-audit

`./workflow.cmd secure.audit` runs [pip-audit](https://github.com/pypa/pip-audit) over every package version in this project's `uv.lock`, plus `_CI/lib/vendor.txt`, comparing each against the [PyPI advisory database](https://github.com/pypa/advisory-database). `--strict`, so a package the service cannot resolve fails the audit rather than being listed in a skip table under exit 0.

Every version in the lockfile, not a rendering of it. Two narrower forms were tried and both saw less: `pip-audit` with no `-r` enumerates *installed* distributions, so a Linux runner omits whatever a platform marker, an extra or an unsynced group kept out of the venv; `uv export` keeps those markers in the file and pip-audit evaluates them, so the same pins are skipped one step later — an export audited on one interpreter skips every pin whose marker excludes it, though other matrix interpreters install it and the SBOM lists it. Reading `[[package]]` entries straight out of `uv.lock` has no markers to evaluate and no extras or groups to remember to ask for. One requirement file per version slot, because pip-audit refuses a file that names a package twice and a lockfile legitimately pins two versions behind different markers.

The vendored CI tree needs naming for a different reason: it ships as committed source with no `.dist-info`, so nothing that enumerates installed distributions can see it, and it is code `./workflow.cmd` executes in every job.

What it catches: a vulnerability with a known CVE/PYSEC ID affecting any locked version, or any vendored one.

What it doesn't catch:

- Zero-days (no advisory exists yet).
- A vendored file edited by hand — `vendor.txt` describes the packages that *should* be there.
- Anything in `[build-system] requires`, which nothing in this workflow audits.
- Vulnerabilities in the project's *own* code.
- Misuse of a safe dependency.

**When it runs, and why not on every push.** The audit's answer depends on the advisory
database at the moment it runs rather than on your branch, so a pull request touching a
docstring can go red for a CVE published overnight that its author neither introduced nor can
fix — and a pipeline failing for reasons outside the author's control is one people learn to
ignore. It is triggered on the axes it varies along instead:

- **On a schedule** (daily), which is what makes the expiry dates in `.security-overrides`
  load-bearing — a dependency can turn out to be vulnerable, and an override can come due,
  without anyone pushing anything.
- **On pushes that change the dependency surface** — `uv.lock`, `_CI/lib/vendor.txt`, the
  vendored tree and its patches, and `.security-overrides`. Change what you depend on and you
  own the result. A release lands here too: `version_provider = "uv"` re-locks, so the bump
  commit carries `uv.lock`, and the commit that publishes is worth auditing anyway. A pull
  request from a fork that touches the same files runs it too, on the runner's own image since
  its token cannot push a deps image.
- **A hand-edited vendored file is watched, not audited.** A push touching `_CI/lib/vendor/`
  fires the job so the diff reaches a human. No scanner can say anything about a patched
  vendored source: `vendor.txt` is what pip-audit reads, and it describes the packages that
  *should* be there.
- **Before publishing.** `release.dist` audits before it builds. That is the moment the outside
  world is exposed to these dependencies, and the one place where refusing to proceed protects
  somebody.

It is deliberately *not* part of `build`. The SBOM is (see Layer 2 — `uv build` ships it inside
the wheel); the audit is not, because coupling them would mean a newly published CVE making it
impossible to build a wheel from code that built yesterday. `./workflow.cmd verify
--audit-dependencies` runs it locally alongside everything else.

## Layer 2 — CycloneDX SBOM

`./workflow.cmd secure.sbom-extract --write` generates a [CycloneDX](https://cyclonedx.org/) 1.7 bill of materials and writes it to `src/lastpasslib/sbom.cdx.json`. Because that path is inside the package data tree, `uv build` automatically ships the SBOM **inside the wheel** — a downstream consumer unpacks the wheel and finds `lastpasslib/sbom.cdx.json` alongside the Python modules.

### What's in it

**Metadata header** declares:

- A `lifecycles` entry of `phase: build` — this SBOM was produced during the build, not as a post-shipment inventory.
- A `tools.components` list naming what produced the SBOM (cyclonedx-python-lib, uv, the project's own generator), each with a version pin.
- `supplier` + `authors` derived from `pyproject.toml`'s `[project.authors]`.
- A `properties` entry recording the chosen `git_hosting_service` answer for downstream tools that want template-aware context.

**Components** are organised by **scope** so a consumer can distinguish what ships from what doesn't:

| Source | CycloneDX `scope` | Source path |
| --- | --- | --- |
| Project itself (root) | `required` | `[project]` block in pyproject.toml; root carries the project's licence and a `vcs` external_reference pointing at the git remote when present |
| Runtime dependencies | `required` | `uv export --no-dev` against `uv.lock` — exactly what ships in the wheel |
| Dev / build / develop / lint / test / docs / grade / security groups | `optional` | full lockfile via `uv export --all-groups`, minus the runtime set |
| Vendored CI tooling | `excluded` | every package in `_CI/lib/vendor.txt` |
| Pipeline components | `excluded` | GitHub Actions (`uses:`), sourced from `_CI/tasks/github.py`'s `iter_pipeline_components()` |

Plus one **synthetic build-environment component** (type `platform`, scope `excluded`) that groups the vendored + pipeline material into a single sub-graph.

**Dependencies** form a two-level graph:

- The project root depends on each runtime + dev component and on the build-environment.
- The build-environment depends on the vendored + pipeline components.

Reading top-down: "the project depends on these runtime + dev components for itself, and on the build-environment to be assembled. The build-environment in turn depends on these vendored + pipeline components."

### Per-component enrichment

Each PyPI component (runtime, dev, vendored) carries:

- **`licenses`** — declared SPDX expression. The lookup walks `PEP 639 License-Expression → legacy License header → LICENSE-File text → Trove classifier mapping`. Vendored entries first try text-detection over the `_CI/lib/vendor/<name>/LICENSE*` files (the vendored tree carries no dist-info but keeps the LICENSE), then defer to the venv-installed copy when the same package is also a transitive dev dep. A handful of packages with no licence-bearing file locally end up with `licenses: []` — graceful degradation rather than failure.
- **`hashes`** — SHA-256 from `uv.lock`'s `wheels[*].hash` (or `sdist.hash` fallback). Pipeline and vendored components carry no hash here — the GitHub-Action PURL already encodes the commit SHA, and vendored entries aren't in the lockfile.
- **`external_references`** — every PyPI component points at its PyPI project page (`type=website`); GitHub Actions point at their repo (`type=vcs`).

### Validation

`./workflow.cmd secure.sbom-validate` runs the CycloneDX 1.7 JSON-schema validator from the project venv. The aggregate `./workflow.cmd secure` runs all three sub-steps; a clean run means: no known vulns, a fresh SBOM written, validated against the schema.

### What this enables

- A downstream consumer can extract the SBOM from the wheel with `unzip -p <wheel> lastpasslib/sbom.cdx.json` or `importlib.resources` — no separate artefact to track.
- A security responder can answer "are we affected by X?" against this project in seconds, not hours.
- Compliance frameworks (SLSA, NIST SSDF, EU CRA) that mandate SBOMs are satisfied — the SBOM travels with the artefact instead of needing to be re-correlated post-release.

The SBOM is part of every release.

Watching a released version for advisories published after the release is outside the template. The scheduled audit re-checks `uv.lock` on the default branch every day, but that is the code as it is now, not the versions already on PyPI. To track those, point your organisation's software composition analysis platform (OWASP Dependency-Track, the GitHub dependency graph, or similar) at the SBOM inside each wheel. Which platform, and the credentials to reach it, are your organisation's call, so the template ships no upload step.

## Layer 3 — build provenance

The SBOM says what is *inside* your artifact. Provenance says where it *came from*, and unlike the SBOM it is not self-reported. `release.attest` signs a [PEP 740](https://packaging.python.org/en/latest/specifications/index-hosted-attestations/) attestation for every wheel and sdist: a statement binding the file's digest to this repository, the publish workflow and the commit. The signing identity is the CI job's own OIDC token, the signature chains to Sigstore's public instance, and the signing event lands in Sigstore's transparency log, so nothing this project controls can mint one after the fact. A forged SBOM is a text edit; a forged attestation is not.

`uv publish` uploads each `<file>.publish.attestation` with its file, and PyPI shows the publishing repository and workflow on the release page. Anyone who downloads a release can verify it:

```bash
pypi-attestations verify pypi --repository <repository URL> pypi:lastpasslib-<version>-py3-none-any.whl
```

The publish job also records GitHub's own provenance attestation (`actions/attest-build-provenance`), stored with the repository:

```bash
gh attestation verify lastpasslib-<version>-py3-none-any.whl --repo <owner>/<repo>
```

The two answer the same question for different audiences: the PEP 740 one travels with the package to PyPI, the GitHub one stays where the source is.

Order matters in the publish job, and `release.ship` fixes it: `release.dist` builds into `dist/`, `release.attest` signs those files, and the upload sends them *without* rebuilding. Rebuilding in between would publish files that no attestation refers to, and verification would then fail — reading as tampering rather than as a fresh build. GitHub's provenance step runs after the upload over the same files, still in `dist/`; a statement about file contents proves the same thing whichever side of the upload it is taken on.

PyPI accepts attestations only through [Trusted Publishing](../how-to/set-up-trusted-publishing.md). Publishing with `UV_PUBLISH_*` credentials instead uploads none: `release.publish` passes `--no-attestations` on that path. [Verify a release attestation](../how-to/verify-a-release-attestation.md) walks through checking one.

## What about overrides?

`.security-overrides` is a project-local allow-list for `pip-audit`: one vulnerability id per line, with an optional expiry date (`CVE-2024-1234::2026-12-31`). It does **not** suppress findings in the SBOM, which continues to show the world the full truth. Override = "we accept this locally for now," not "make this invisible."

The expiry date is what makes an acceptance temporary: on that date the audit reports the finding again, and the scheduled run is what brings the date round with nobody pushing. `secure.validate-overrides` checks every entry's format and date, as a commit hook whenever the file is staged. Whether an entry carries a date at all is a code-review call; only suppressions passed in from outside the repository, through the `<PROJECT>_SECURITY_OVERRIDE` variable, must carry one.

## What's deliberately out of scope

- **SAST**: Bandit / Semgrep / pyright security rules are not shipped. Add them as a `secure.*` task if needed.
- **Container scanning**: Trivy / Grype are not shipped. The deps image built by `container.publish` is a dev convenience, not a published artifact, so releases aren't gated on it.
- **License compliance**: SBOM includes license metadata, but the template doesn't enforce license policies. An SCA platform reading the SBOM can.

## See also

- [Triage a security finding](../how-to/triage-a-security-finding.md) — what to do when pip-audit flags something.
- [Verify a release attestation](../how-to/verify-a-release-attestation.md) — checking layer 3 on a published release.
- [Packaging specifications](../reference/packaging-specifications.md) — every PyPA spec, and how this project meets it.
