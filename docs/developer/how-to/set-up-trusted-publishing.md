# Set up Trusted Publishing

Do this once, before your first release. Trusted Publishing lets the publish job upload to PyPI
with a short-lived token minted from the job's own OIDC identity, so no PyPI API token is stored
anywhere, and it is the only way PyPI accepts the PEP 740 attestations this project signs.

## Step 1 — Register the publisher on PyPI

Sign in to PyPI and open the publishing settings:

- **First release of a new project:** *Your account → Publishing* (<https://pypi.org/manage/account/publishing/>),
  and add a *pending* publisher. PyPI creates the project on the first upload. A pending
  publisher is invalidated if someone else registers the name first, so do not wait long.
- **Existing project:** *Your projects → lastpasslib → Manage → Publishing*.

Fill in the form for GitHub Actions:

| Field | Value |
| --- | --- |
| PyPI project name | `lastpasslib` |
| Owner | the GitHub user or organisation that owns the repository |
| Repository name | the repository's name |
| Workflow name | `publish.yaml` |
| Environment name | `pypi` |

The environment must match exactly. The publish job declares `environment: pypi`, and a token
minted for any other environment is refused.

## Step 2 — Protect the environment

In the repository, *Settings → Environments → New environment*, name it `pypi`, and restrict
deployment to the default branch. Do not add required reviewers: the publish job runs on every
push to `main` and exits early when the push carried no release, so a reviewer gate would hold
every push. The review that guards a release is the pull request's, and only what is merged
into `main` can reach this environment. GitHub's [environments guide](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments)
has the details.

## Step 3 — Nothing to configure in the workflow

`.github/workflows/publish.yaml` already has what Trusted Publishing needs: `id-token: write` on
the publish job, and `environment: pypi`. GitHub injects `ACTIONS_ID_TOKEN_REQUEST_URL` and
`ACTIONS_ID_TOKEN_REQUEST_TOKEN`; the upload step of `release.ship` sees them and runs
`uv publish --trusted-publishing always`.

## Step 4 — Check it worked

Make a release ([Make your first release](../tutorials/make-your-first-release.md)). In the
publish job's log, `release.ship` prints:

```console
OIDC token present — publishing through PyPI Trusted Publishing.
```

On PyPI, the release's files list a *Provenance* section naming this repository and the publish
workflow. [Verify a release attestation](verify-a-release-attestation.md) checks it from
the command line.

If the upload fails with `invalid-publisher`, the form in step 1 does not match the job: compare
the repository, workflow file and environment character by character.

## Publishing with credentials instead

For an index without Trusted Publishing (a private one, or PyPI from a self-managed GitLab), set
all three of `UV_PUBLISH_URL`, `UV_PUBLISH_USERNAME` and `UV_PUBLISH_PASSWORD` as masked
secrets on the `pypi` environment. For PyPI with an API token, the
username is `__token__` and the URL `https://upload.pypi.org/legacy/`.

When all three are set, the upload (`release.ship` in the pipeline, `release.publish` by hand)
uses them and passes `--no-attestations`, and `release.attest` signs nothing. PyPI accepts attestations only through Trusted Publishing, and
other indexes may reject an upload that carries them. [Publish to a private index](publish-to-a-private-index.md)
covers the rest.

## Source of truth

- [PyPI: Trusted Publishers](https://docs.pypi.org/trusted-publishers/) and [adding a publisher](https://docs.pypi.org/trusted-publishers/adding-a-publisher/)
- [PyPI: creating a project through a pending publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/)
- [uv: publishing a package](https://docs.astral.sh/uv/guides/package/)
