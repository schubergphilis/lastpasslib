# Make your first release

Picks up after [First-run setup](first-run-setup.md): you have a green dev cycle. This tutorial cuts a real release — branch, bump, changelog, push, merge; CI tags and publishes.

## Before your first release — register the publisher

The publish workflow uploads to PyPI through Trusted Publishing, so PyPI has to know which
repository and workflow may publish this project. Follow
[Set up Trusted Publishing](../how-to/set-up-trusted-publishing.md) once, then come back. To
publish somewhere other than PyPI, see [Publish to a private index](../how-to/publish-to-a-private-index.md)
instead.

## Step 1 — Write a feature

Open `src/lastpasslib/lastpasslib.py` and edit `hello()`:

```python
def hello(someone: str = 'you') -> str:
    """Greet `someone` and announce the project."""
    return f'Hello {someone} from lastpasslib!'
```

Update the smoke test under `tests/` to match. Confirm the dev cycle is still green:

```bash
./workflow.cmd format && ./workflow.cmd lint && ./workflow.cmd test
```

## Step 2 — Commit with Conventional Commits

```bash
git add -A
git commit -m "feat: greet someone by name"
```

The prefix does **not** drive the version bump — you'll pass that explicitly in the next step. What it drives is the **release notes**: when commitizen generates the changelog, it groups commits by prefix (`feat:` under "Features", `fix:` under "Bug Fixes", etc.). The lint step rejects any message that doesn't parse as Conventional Commits.

## Step 3 — Cut the release

```bash
./workflow.cmd release -i minor
```

`-i` is your explicit version-increment choice (`major`, `minor`, `patch`, `alpha`, `beta`, or `rc`). The template does not infer it from commit messages.

The `release` task is the orchestrator. In order, it:

1. **Validates** — working tree is clean and synced with origin, you're on `main`.
2. **Resolves the next version** — runs `cz bump --dry-run` to project the new version.
3. **Checks for collisions** — fails if the target tag or `release/<version>` branch already exists locally or on origin. The tag must not exist yet because CI is about to create it.
4. **Branches** — `git checkout -b release/<version>`.
5. **Bumps** — `cz bump --version-files-only` writes the new version into `pyproject.toml` and `uv.lock`, and `release` commits it as `bump: version X → Y`. No tag is created here.
6. **Updates the changelog** — `cz changelog` adds the new release to `docs/reference/changelog.md`, the *Reference → Changelog* page of these docs, below its header, and commits it. Signing follows your `commit.gpgsign` setting; if signing is configured but no key can be reached — the usual case in CI — the commit is made unsigned and says so. Nothing is committed when the changelog is already current.
7. **Pushes** — the branch goes to origin.
8. **Opens the PR/MR** — via the host's API when a token is set, otherwise prints a URL you can open yourself. Set `GITHUB_TOKEN` to a token with `Pull requests: read/write`.

Pass `--no-push` to keep the branch local for inspection.

## Step 4 — Approve and merge

On your git host, approve the release PR/MR and merge it the way your project merges: merge commit, squash or rebase all work, because what marks the release is the version bump arriving on `main`, not a tag. The publish workflow runs `release.ship` on that push. It:

1. sees that `[project].version` changed between the previous tip of `main` and the new one;
2. creates the tag `v<version>` on the new tip through the host's Release API, with a Release entry on the releases page (`release.tag`);
3. builds the wheel and sdist (`release.dist`), checking both with `twine check --strict` and `check-wheel-contents`;
4. signs a PEP 740 attestation per file (`release.attest`);
5. uploads the files and their attestations through Trusted Publishing.
6. records GitHub's build-provenance attestation over the uploaded wheel and sdist.

A push to `main` that carries no version bump runs the same job, which prints that there is nothing to publish and exits 0.

## Verify

- `pip install lastpasslib==<new_version>` from a fresh venv succeeds.
- `pypi.org/project/lastpasslib/` shows the new version, with the links from `[project.urls]` in the sidebar.
- The file details on PyPI show a *Provenance* section naming this repository. Check it from the command line with [Verify a release attestation](../how-to/verify-a-release-attestation.md):

  ```bash
  uv run pypi-attestations verify pypi --repository <repository URL> pypi:lastpasslib-<new_version>-py3-none-any.whl
  ```

## You're done

You've cut a release. Next:

- [Triage a security finding](../how-to/triage-a-security-finding.md) — what to do when pip-audit flags something.
- [Yank or archive a release](../how-to/yank-or-archive-a-release.md) — when a release turns out to be broken.
- [The scaffold](../index.md) — what the release shipped beyond the wheel (SBOM and security overview).
