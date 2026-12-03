# Network egress

Which services each command reaches, so a firewall rule, a proxy allowance or a fence can be
set from a list rather than from a failed run. Every row names the service in the open and
what changes behind a fenced index, as [Work behind a fenced index](../how-to/work-behind-a-fenced-index.md)
sets one up. A command not listed under a heading reaches nothing.

## The scenarios

Four things decide what a command reaches, and they combine.

- **Open or fenced.** In the open, packages come from PyPI and interpreters from GitHub. Behind
  the fence, `UV_DEFAULT_INDEX` and `UV_PYTHON_INSTALL_MIRROR` redirect both to Artifactory,
  and the `JFROG_*` variables add one more destination: the token exchange at `JFROG_URL`.
- **Cold or warm.** The first `./workflow.cmd` of any kind syncs the environment from
  `uv.lock`, which fetches every package from the index and, if `.python-version` names an
  interpreter the machine lacks, that interpreter. Once synced, the launcher itself reaches
  nothing; the rows below assume a warm environment and list what the command adds.
- **Laptop or pipeline.** A pipeline job adds the host's own traffic: pulling the deps image,
  fetching actions, pushing a registry. The pipeline sections list those per job.
- **GitLab or GitHub.** The release and docs tasks talk to the host's API, and the pipelines
  pull their images from different places. This project is on GitHub.

Where a row says *index*, read PyPI (`pypi.org` and `files.pythonhosted.org`) in the open and
`UV_DEFAULT_INDEX` behind the fence. Where it says *interpreters*, read GitHub's
`python-build-standalone` releases in the open and `UV_PYTHON_INSTALL_MIRROR` behind it.
*Artifactory* means the token exchange at `JFROG_URL`, reached only when the fence is set, by
`index.login`, `container.tag` and `release.publish` and nothing else.

## Commands that reach nothing

Formatting, linting, type-checking, complexity, commit-message checks, the test run on the
project's own interpreter, the SBOM, and the hook setup all run on what is already installed.

| Command | Why nothing |
| --- | --- |
| `bootstrap` | `git init` and `pre-commit install`; the hooks are local, nothing is cloned. |
| `format`, `format.ruff` | ruff rewrites files. |
| `lint`, `lint.ruff`, `lint.format`, `lint.pyproject`, `lint.pylint`, `lint.ty`, `lint.complexipy`, `lint.commitizen` | Every checker reads the tree; validate-pyproject carries its schemas. |
| `test`, `test.pytest`, `test.coverage` | pytest on the synced environment. |
| `test.view` | Opens a report in your browser; the page is local. |
| `grade`, `grade.pyscn`, `grade.pyscn-analyze`, `grade.pyscn-check`, `grade.pyscn-analyze-only`, `grade.pyscn-json-report` | pyscn ships its binary in its wheel. |
| `secure.sbom`, `secure.sbom-extract`, `secure.sbom-validate`, `secure.validate-overrides` | The SBOM is composed from the installed metadata and `uv.lock`; the schema is bundled. |
| `develop.pre-commit-install`, `develop.pre-commit`, `develop.pylock` | Local hooks; `uv export` reads the lock. |
| `document.serve` | Serves the site on localhost, rebuilding on change; the inventories `document.build` fetches are cached by then. |
| `verify.staged` | The per-file checks above, on staged files. |
| `release.validate`, `release.bump`, `release.changelog`, `release.clean` | `release.validate` runs `git fetch origin`, which is the one exception: it reaches the git host. The others run commitizen on the tree. |
| `index.login`, `container.tag` in the open | Both say there is no fence and stop. |

## Commands that fetch

| Command | In the open | Behind the fence |
| --- | --- | --- |
| `test.tox`, `verify.tox` | *Index*, for an environment per interpreter in `env_list` (uv's cache serves what it has); *interpreters* the machine lacks. | The same, through the two variables; the netrc `index.login` wrote supplies the credentials. |
| `build`, `build.package` | *Index*, for the `uv_build` backend if the cache lacks it. | The same. |
| `document.build`, and `document` or `document.all`, which build first | `docs.python.org` and `typing-extensions.readthedocs.io`, for the two object inventories `properdocs.yml` names. | Unchanged, and unreachable from inside a network fence: drop or rehost the two `inventories` entries. |
| `secure.audit` | `pypi.org`, the advisory API, once per package; `--no-deps --disable-pip` keep it off the *index*. | Unchanged. Nothing proxies the advisory API; the audit needs egress to `pypi.org` or runs where it has it. |
| `develop.refresh-deps` | *Index*, `uv lock --upgrade`. | The same. |
| `develop.bump-uv` | `pypi.org`, for uv's releases; `ghcr.io`, for the image digest. | Unchanged and unreachable; the bump is a hand edit of the two pins. |
| `index.login`, `container.tag` | Nothing. | *Artifactory*, and GitHub's token endpoint for the ID token first. |
| `container.build` | `ghcr.io`, the base image; *index* inside the build. | The base image from the docker remote your `base-image` names, logged in with the index identity when that remote is on the index host, or `ghcr.io` if none; *index* through the credentials the builder stage is given. |
| `container.publish` | `container.build`, then `ghcr.io` for the push and, with `--reuse`, the manifest check. | The same, plus *Artifactory* for the credentials; `DEPS_IMAGE_REGISTRY` in place of `ghcr.io` when set. |
| `container.audit` | The container engine, locally; in a pipeline without one, `ghcr.io` through the registry API. | Unchanged, or `DEPS_IMAGE_REGISTRY` anonymously. |
| `verify` | The union of `document.build`, `verify.tox` and `build`; `--audit-dependencies` adds `secure.audit`. | The same union, through the fence. |

## Commands that publish

| Command | In the open | Behind the fence |
| --- | --- | --- |
| `release` | `git push` to `origin`, then `api.github.com` to open the pull request when a token is set. | Unchanged. |
| `release.dist` | `build` and `secure.audit`, above. | The same. |
| `release.attest` | Sigstore: `fulcio.sigstore.dev` for the signing certificate, `rekor.sigstore.dev` for the log, and the host's OIDC token endpoint. Skipped when `UV_PUBLISH_*` credentials are set. | Skipped: a fenced project publishes with credentials. |
| `release.publish` | `release.dist`, `release.attest`, then `upload.pypi.org`, with `pypi.org` first to mint the Trusted Publishing token. | `UV_PUBLISH_URL` instead of PyPI, and *Artifactory* for the credentials when only the URL is set. |
| `release.tag` | `api.github.com`, to create the tag and its release entry. | Unchanged. |
| `release.ship` | `git` on the local clone to detect the release, then `release.tag` and `release.publish`. | The same. |
| `document.deploy-github` | `git push` of `gh-pages` to `origin`, then `api.github.com` to request the Pages build. | Unchanged. |

## The pipeline, per job

Every job fetches the actions it uses from `github.com`, and `setup-uv` downloads uv from
Astral's mirror at `releases.astral.sh`, or from the manifest `UV_MANIFEST_FILE` names,
wherever the deps image is not the job's container. *Deps registry* below means `ghcr.io`,
or `DEPS_IMAGE_REGISTRY` when set, pulled anonymously then.

| Job | Workflow | Reaches |
| --- | --- | --- |
| `build-deps-image` | every workflow that needs the image | `github.com`, for the actions; `releases.astral.sh` or `UV_MANIFEST_FILE`, for uv; the base image, from `ghcr.io` or your docker remote, with the index identity when the remote is on the index host; *index* inside the build; the *deps registry*, for the push; *Artifactory*, for the credentials when the fence is set. |
| `verify` | `continuous-integration.yaml` | The *deps registry*, for the deps image; *Artifactory* for `index.login`; then everything `verify` reaches above. |
| `verify-from-fork` | `continuous-integration.yaml` | `github.com` for the actions, `releases.astral.sh` for uv; *index* and *interpreters* at job time, with no fence credentials; then `verify`. |
| `secure`, `secure-from-fork` | `security-audit.yaml` | As the two above, then `pypi.org` for the advisory API. |
| `publish` | `publish.yaml` | The *deps registry*; *Artifactory* for `index.login` and the upload credentials; `api.github.com` for the tag and the provenance attestation; Sigstore in the open; `upload.pypi.org` or `UV_PUBLISH_URL`. |
| `deploy-docs` | `pages.yaml` | The *deps registry*; `document.build`'s two inventory hosts; `git push` of `gh-pages`; `api.github.com` for the Pages build. |

## Generation

`uvx copier copy` fetches copier from the *index* and the template from `github.com`, or from
a local clone when given a path. The render hook then asks `pypi.org` for uv's releases and
`ghcr.io` for the image digest, to stamp a fresh pin; both fall back to the committed pin and
say so, which is what happens behind a fence. It then runs `uvx uv lock`, which fetches uv
and resolves every package from the *index*, and `uvx ruff format`, which fetches ruff the
same way. A `uv lock` on a machine without the floor interpreter fetches that too.

## Not a command

The README badges are images on `img.shields.io` that the reader's browser fetches; nothing
in the project requests them. The links in the docs are links.
