# Environment variables and flags

Which knob is which, every variable this workflow reads, and how to get past a hook when you
have to.

## Which kind of knob to expect where

Three mechanisms, and they are not interchangeable:

| Mechanism | Means | Example |
| --- | --- | --- |
| **Sub-task** | a unit of work you might want to run *alone* | `lint.pylint`, `test.tox` |
| **Flag** | a modifier *you* choose for one invocation | `--paths`, `--write`, `--env` |
| **Environment variable** | something the *environment* supplies, not the operator | `CI`, `GITHUB_TOKEN` |

So: a tool or step you might run on its own is a sub-task; something a person decides at the
prompt is a flag; a secret, a detection, or a knob owned by a tool this workflow calls is an
environment variable.

Two conventions hold on top of that:

- **Flags add; they do not subtract.** The bare command is the narrow, read-only one;
  `--write` and `--audit-dependencies` each add something, and no flag makes a gate check
  less. [Design principles](../explanation/design-principles.md#the-qa-gate) says why.
- **`--write` always means "update the derived files".** `verify --write`, `test.tox --write`,
  `grade.pyscn-analyze --write`, `secure.sbom-extract --write`, `release.changelog --write`.
  Without it they report what they would change, so no automated run modifies anything you did
  not ask for. The [task catalog](invoke-tasks.md) says which commands write what.

One deliberate exception: `LASTPASSLIB_SECURITY_OVERRIDE` exists as an
environment variable *and* as `secure.audit --ignore` *and* as the `.security-overrides` file.
Three doors to the same room, because a pipeline needs to suppress a finding without committing
it and a person wants the reverse. [Triage a security
finding](../how-to/triage-a-security-finding.md) documents the precedence.

## Variables this workflow reads

Nothing here needs setting for local work. Every one has a default or a reason to be absent.

| Variable | Read by | What it does |
| --- | --- | --- |
| `CI` | `shared.is_ci()` | When `true`, suppresses anything that wants a human — the bootstrap's prompts, and opening a report in a browser — and switches `container.publish` from a local build to a registry push. Set by GitHub Actions and GitLab CI themselves. |
| `LASTPASSLIB_SECURITY_OVERRIDE` | `secure.audit` | Comma-separated pip-audit suppressions, each `<VULN_ID>::<YYYY-MM-DD>`. An expiry is **required** here, unlike in the file: a suppression that leaves no trace in the repository must not be able to last forever. |
| `COVERAGE_FILE` | tox, per env | Set to `.coverage.{envname}` by `[tool.tox.env_run_base]` so the matrix's envs do not race one data file. Not yours to set. |
| `DEPS_IMAGE` | `container.audit`, in the pipeline | The digest-pinned reference of the image the build job pushed, which the jobs after it run in. The audit reads it when no `.deps-image` file is beside it, which is the case in every job but the one that built the image. |
| `UV_DEFAULT_INDEX` | uv, and `container.build`, `container.publish`, `container.tag` | The organisation's package index in place of PyPI, read by uv for every resolution and install. The deps-image build hands it to its builder stage as `INDEX_URL`, so the netrc there names the right host. See [Work behind a fenced index](../how-to/work-behind-a-fenced-index.md). |
| `INDEX_URL`, `INDEX_USERNAME`, `INDEX_PASSWORD` | `index.login`, `container.build`, `container.publish`, `container.tag`, `release.publish` | Credentials for that index, by hand from your own identity token, or in the build job from repository secrets. They are named on the build command line and supplied through the environment, reach the builder stage of `Dockerfile.deps` only, and `container.audit` checks that they stayed there. The same pair logs the engine in to the base image's registry first, when that registry is the index host or one of its subdomains (ADR-0065). Set, they win over an OIDC exchange. |
| `JFROG_URL`, `JFROG_PROJECT`, `JFROG_AUDIENCE`, `JFROG_PROVIDER` | `index.login`, `container.tag`, `release.publish`, in the pipeline | Set once by the organisation, as repository variables the workflows hand down: the Artifactory instance, the project its token is scoped to, the audience the job mints its ID token for, and the identity provider name, `github` unless set. |
| `NETRC` | `index.login` | Where the login writes the credentials, `~/.netrc` unless set; uv, pip and tox-uv read the same variable. Not yours to set in a pipeline. |
| `PYTHONIOENCODING` | every command a task runs | Set to `utf-8` by the tasks for the tools they run, unless already set: a Windows console writes in its codepage, cp1252, and complexipy's status ticks or pyscn's box drawing would end a run with `UnicodeEncodeError` there (ADR-0068). Set it yourself to choose otherwise. |
| `UV_PYTHON_INSTALL_MIRROR` | uv, during the tox matrix | Where uv downloads interpreters from, in place of GitHub's releases; a generic remote behind a fence. Set as a repository variable the workflows hand down; empty reads as unset. |
| `GITHUB_REPOSITORY`, `GITHUB_ACTOR` | `container.publish`, in CI | Where to push the dependency image and who is pushing it, both injected by GitHub Actions. The image path is lowercased on the way through, ghcr.io rejecting uppercase while these preserve the repository's case. |
| `GITHUB_TOKEN` | `release`, `release.tag`, `document.deploy-github`, `container.publish` in CI | Opens the release pull request, creates the release tag and its Release entry (the publish job passes the workflow token, which needs `contents: write`), requests the Pages build after pushing the docs to `gh-pages`, and logs in to ghcr.io for the deps image. Locally you need a PAT only if you run those tasks by hand. |
| `DEPS_IMAGE_REGISTRY` | `container.publish`, `container.audit`, in CI | A docker repository in the organisation's Artifactory, `host/repository`, the deps image goes to instead of ghcr.io. The push logs in with the index identity when the host is the index host; the jobs that run in the image, and the audit, read it anonymously. A repository variable, handed down by the build workflow; empty reads as unset (ADR-0066). |
| `UV_MANIFEST_FILE` | `setup-uv`, in the build job | The URL of a uv version manifest the organisation hosts, in the `astral-sh/versions` format, for the one job that runs outside the deps image. Empty means Astral's mirror. |
| `ACTIONS_ID_TOKEN_REQUEST_URL`, `ACTIONS_ID_TOKEN_REQUEST_TOKEN` | `release.publish`, `release.attest`, `index.login` | Checked, not set by you. GitHub Actions injects both when a job has `id-token: write`. `release.publish` takes their presence as the signal to publish through PyPI Trusted Publishing, `pypi-attestations` exchanges them for the Sigstore certificate it signs with, and behind a fenced index `index.login` mints the ID token it exchanges at Artifactory from them. |
| `UV_PUBLISH_URL`, `UV_PUBLISH_USERNAME`, `UV_PUBLISH_PASSWORD` | `release.publish`, `release.attest` | Publishing credentials, for an index or host without Trusted Publishing (a private index, a self-managed GitLab). When all three are set `release.publish` uses them and passes `--no-attestations`, and `release.attest` signs nothing: PyPI accepts attestations only through Trusted Publishing, and other indexes may reject an upload that carries them. Empty values are dropped first, because `uv publish` treats an empty `UV_PUBLISH_URL` as an explicit "no base URL" rather than falling back to PyPI. See [Publish to a private index](../how-to/publish-to-a-private-index.md). |
| `PRE_COMMIT_FROM_REF`, `PRE_COMMIT_TO_REF` | `lint.commitizen` | The commit range a push would add, which pre-commit hands to pre-push hooks straight from git. It is the authoritative answer to "which messages are mine to fix", so it wins over anything the task can infer from the branch. The shipped `Verify` job exports the same two names from the event that ran it, a pull request's base and head or a push's before and after, since a CI clone cannot infer them. Absent elsewhere, where the tracking branch stands in. |
| `SKIP` | pre-commit, not this workflow | The escape hatch below. |

`pytest` also loads a `.env` file if you keep one (`[tool.pytest.ini_options] env_files`), which
is for your tests' own configuration and is read by nothing in this workflow.

## Getting past a hook

`SKIP` takes hook `id`s from `.pre-commit-config.yaml` and suspends those hooks for one
command, which is the option to reach for first — `--no-verify` switches off every hook at that
stage and tells you nothing afterwards about what it skipped. CI runs `./workflow.cmd verify`
on the push regardless, so either way a skipped check is deferred rather than avoided.

[Skip a check, once](../how-to/skip-a-check.md) has the commands and the order to try them in.
