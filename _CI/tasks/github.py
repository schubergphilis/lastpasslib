"""GitHub-specific helpers: container registry publish, release PR creation, pipeline SBOM components."""

import json
import os
import re
import urllib.error
import urllib.request
from collections.abc import Iterator
from http import HTTPStatus
from pathlib import Path
from typing import NamedTuple

from invoke import Context

from _CI import info

from .configuration import CHANGELOG_FILE, DEFAULT_BRANCH
from .index import build_deps_image, build_environment, fenced_registry, login_registry, registry_of, setting
from .shared import PipelineComponent, container_engine, execute, image_digest_reference, strip_credentials

WORKFLOWS_DIR = Path('.github/workflows')
USES_PATTERN = re.compile(r'^\s*-?\s*uses:\s*([A-Za-z0-9._\-]+/[A-Za-z0-9._\-]+)@([A-Za-z0-9._\-]+)')


class RegistrySettings(NamedTuple):
    """Container registry credentials and image-prefix for the chosen host."""

    url: str
    user: str
    password_env: str
    image_prefix: str


def registry_settings() -> RegistrySettings:
    """Return where the deps image goes and who pushes it: ghcr.io with the workflow token, or `DEPS_IMAGE_REGISTRY`.

    An organisation whose runners reach only its Artifactory sets ``DEPS_IMAGE_REGISTRY`` to
    the docker repository there, ``host/repository``; the image goes under it by repository
    name, and the push is logged in with the index identity when the host is the index host.
    The jobs after the build pull it anonymously, which the repository must allow from inside
    the network (ADR-0066). Unset, the image goes to ghcr.io as before.
    """
    # ghcr.io rejects uppercase in image paths, but GITHUB_REPOSITORY preserves org/repo case.
    repo = os.environ['GITHUB_REPOSITORY'].lower()
    registry = setting('DEPS_IMAGE_REGISTRY').strip('/')
    if registry:
        return RegistrySettings(url=registry_of(registry), user='', password_env='', image_prefix=f'{registry}/{repo}')
    return RegistrySettings(
        url='ghcr.io',
        user=os.environ['GITHUB_ACTOR'],
        password_env='GITHUB_TOKEN',  # noqa: S106 — the name of an env var to read, not a credential
        image_prefix=f'ghcr.io/{repo}',
    )


def login_deps_registry(context: Context, engine: str, settings: RegistrySettings, environment: dict[str, str]) -> None:
    """Log ``engine`` in to the deps image registry: ghcr.io with the workflow token, a fenced one as the index.

    A ``DEPS_IMAGE_REGISTRY`` on a host other than the index host gets no credentials and the
    push goes anonymously, which says so.
    """
    if settings.user:
        context.run(
            f'echo "${settings.password_env}" | {engine} login {settings.url} -u "{settings.user}" --password-stdin',
            hide=True,
        )
        return
    registry = fenced_registry(settings.image_prefix, environment.get('INDEX_URL', ''))
    if registry:
        login_registry(context, engine, registry, environment)
    else:
        print(f'No credentials for {settings.url}; pushing anonymously.')


def registry_read_credentials() -> tuple[str, str] | None:
    """Return what `container.audit` reads a pushed image back with: the workflow token, or nothing by hand.

    ghcr takes any username with ``GITHUB_TOKEN`` as the password for a pull the job's
    ``packages: read`` permission allows; a public image needs no credentials at all. A
    ``DEPS_IMAGE_REGISTRY`` is read anonymously, as the jobs that run in the image read it.
    """
    if setting('DEPS_IMAGE_REGISTRY'):
        return None
    token = os.environ.get('GITHUB_TOKEN', '')
    return (os.environ.get('GITHUB_ACTOR', 'github'), token) if token else None


def publish_deps_image(context: Context, tag: str, *, reuse: bool = False) -> str:
    """Build and push the deps image to ghcr.io. Return a digest-pinned reference.

    Logs into the registry with the detected engine, then builds and pushes. With
    ``reuse``, a tag already in the registry is pulled instead of built: the tag is
    content-addressed on the lockfile, the Dockerfile and the base image, so a hit means
    those inputs match. That trusts whoever pushed the tag first, which is why it is the
    opt-in and not the default (ADR-0050); the CI framework reference has the trade-off.
    The returned reference is digest-pinned either way, so the tag cannot be repointed
    between this job and the jobs that run inside the image.
    """
    settings = registry_settings()
    image = f'{settings.image_prefix}-deps:{tag}'
    engine = container_engine()
    environment = build_environment()
    login_deps_registry(context, engine, settings, environment)
    if reuse and not context.run(f'{engine} manifest inspect {image}', hide=True, warn=True).failed:
        print(f'Reusing {image}')
        # Pull so a repo digest exists locally to pin against, and so a corrupt or
        # unpullable image fails here rather than in every consumer job.
        execute(context, f'{engine} pull {image}')
    else:
        build_deps_image(context, engine, info.base_image(), image, environment)
        execute(context, f'{engine} push {image}')
    return image_digest_reference(context, engine, image)


def origin_slug(context: Context) -> str:
    """Return the ``owner/repo`` slug of the origin remote, or '' if not GitHub."""
    remote = context.run('git remote get-url origin', hide=True, warn=True)
    if remote.failed:
        return ''
    # In CI origin carries a token (https://x-access-token:<token>@github.com/…),
    # which the patterns below would otherwise fail to match.
    url = strip_credentials(remote.stdout.strip())
    match = re.match(
        r'(?:git@github\.com:|https://github\.com/)([^/]+/[^/]+?)(?:\.git)?/?$',
        url,
    )
    return match.group(1) if match else ''


def pipeline_badge(context: Context) -> str:
    """Return the README markdown for GitHub's own workflow-status badge, or '' if unknown.

    GitHub serves a badge that always reflects the latest run on the default branch, so the
    status needs no writer here. Only the *URL* is derived, from `origin`, and it stops changing
    once written — a locally written status would describe whoever last ran `build` on their own
    machine, and could say "passing" on a run that failed.

    An empty string means `origin` is not readable yet: a project not pushed anywhere is not the
    same as a wrong badge, so the caller leaves the placeholder be.
    """
    slug = origin_slug(context)
    if not slug:
        return ''
    workflow = 'continuous-integration.yaml'
    return (
        f'[![Build](https://github.com/{slug}/actions/workflows/{workflow}/badge.svg?branch={DEFAULT_BRANCH})]'
        f'(https://github.com/{slug}/actions/workflows/{workflow})'
    )


def pr_create_url(context: Context, release_branch: str) -> str:
    """Compose the GitHub PR-create URL for a release branch, or '' if origin isn't GitHub."""
    slug = origin_slug(context)
    return f'https://github.com/{slug}/pull/new/{release_branch}' if slug else ''


def create_release_pr(context: Context, release_branch: str, new_version: str) -> str:
    """Create the release pull request via the GitHub REST API. Return PR URL, or '' on failure.

    Requires ``GITHUB_TOKEN`` in the environment (a PAT or fine-grained token
    with ``Contents: read/write`` and ``Pull requests: read/write`` on the repo).
    No external CLI dependencies — uses only stdlib.
    """
    token = os.environ.get('GITHUB_TOKEN', '').strip()
    if not token:
        print(
            'GITHUB_TOKEN not set — release PR will not be opened automatically. '
            'Export a token with Pull requests: read/write to have it created for you.'
        )
        return ''
    slug = origin_slug(context)
    if not slug:
        print('Origin remote is not GitHub; cannot open PR via API.')
        return ''
    payload = json.dumps(
        {
            'title': f'chore(release): v{new_version}',
            'body': (
                f'Release v{new_version} prepared by `./workflow.cmd release`. '
                f'Merge it any way; the version bump arriving on {DEFAULT_BRANCH} is what makes '
                'CI create the tag and publish.'
            ),
            'head': release_branch,
            'base': DEFAULT_BRANCH,
        }
    ).encode('utf-8')
    request = urllib.request.Request(
        f'https://api.github.com/repos/{slug}/pulls',
        data=payload,
        method='POST',
        headers={
            'Accept': 'application/vnd.github+json',
            'Authorization': f'Bearer {token}',
            'Content-Type': 'application/json',
            'X-GitHub-Api-Version': '2022-11-28',
            'User-Agent': 'lastpasslib-release',
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
            data = json.loads(response.read().decode('utf-8'))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode('utf-8', errors='replace')[:500]
        print(f'GitHub API returned {exc.code}: {detail}')
        return ''
    except OSError as exc:
        print(f'GitHub API request failed: {exc}')
        return ''
    return data.get('html_url', '')


def github_api(token: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
    """Call the GitHub REST API. Return the status and the decoded body (``{}`` on failure).

    A ``404`` comes back as a status rather than an error, because "is there a tag of this
    name" is a question with no as its answer. Every other failure prints what the API said
    and returns ``0``, so the caller decides whether that is fatal.
    """
    request = urllib.request.Request(
        f'https://api.github.com{path}',
        data=json.dumps(payload).encode('utf-8') if payload is not None else None,
        method='POST' if payload is not None else 'GET',
        headers={
            'Accept': 'application/vnd.github+json',
            'Authorization': f'Bearer {token}',
            'Content-Type': 'application/json',
            'X-GitHub-Api-Version': '2022-11-28',
            'User-Agent': 'lastpasslib-release',
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
            return response.status, json.loads(response.read().decode('utf-8') or '{}')
    except urllib.error.HTTPError as exc:
        if exc.code == HTTPStatus.NOT_FOUND:
            return exc.code, {}
        detail = exc.read().decode('utf-8', errors='replace')[:500]
        print(f'GitHub API returned {exc.code}: {detail}')
        return 0, {}
    except OSError as exc:
        print(f'GitHub API request failed: {exc}')
        return 0, {}


def release_token(context: Context) -> tuple[str, str]:
    """Return the token and repository slug the Release API calls need, or abort with why not."""
    token = os.environ.get('GITHUB_TOKEN', '').strip()
    if not token:
        print('GITHUB_TOKEN not set: creating the release tag needs a token with Contents: write.')
        raise SystemExit(1)
    slug = origin_slug(context)
    if not slug:
        print('Origin remote is not GitHub; cannot create the release through the API.')
        raise SystemExit(1)
    return token, slug


def release_tag_commit(context: Context, tag: str) -> str:
    """Return the commit `tag` marks on GitHub, or '' when no such tag exists.

    Asked through the API rather than `git ls-remote`, because the publish job checks out
    without persisted credentials and a private repository would refuse the remote query.
    """
    token, slug = release_token(context)
    status, data = github_api(token, f'/repos/{slug}/git/ref/tags/{tag}')
    if status == HTTPStatus.NOT_FOUND:
        return ''
    if not status:
        raise SystemExit(1)
    target = data.get('object', {})
    if target.get('type') == 'tag':
        # An annotated tag points at a tag object; one more hop reaches the commit.
        status, data = github_api(token, f'/repos/{slug}/git/tags/{target.get("sha", "")}')
        if not status:
            raise SystemExit(1)
        target = data.get('object', {})
    return target.get('sha', '')


def release_notes(tag: str, changelog: Path = CHANGELOG_FILE) -> str:
    """Return the changelog section for ``tag``, for the body of its GitHub Release.

    commitizen heads each release ``## <tag> (<date>)``; the section runs to the next ``## ``.
    Releases from before the project used the template carry no ``v``, so both spellings match.
    Falls back to a pointer at the changelog when the file or the section is missing, so a
    release is never refused over its notes.
    """
    fallback = f'Release {tag}, published by the publish workflow. Changelog: `{CHANGELOG_FILE.as_posix()}`.'
    if not changelog.is_file():
        return fallback
    headings = {f'## {tag} ', f'## {tag.removeprefix("v")} '}
    section: list[str] = []
    for line in changelog.read_text(encoding='utf-8').splitlines():
        if section and line.startswith('## '):
            break
        if section or any(line.startswith(heading) for heading in headings):
            section.append(line)
    body = '\n'.join(section[1:]).strip()
    return body or fallback


def create_release(context: Context, tag: str, sha: str) -> str:
    """Create a GitHub Release for `tag` at `sha`, which creates the tag. Return its URL, or ''.

    One API call does both: a Release whose tag does not exist yet is created on
    ``target_commitish``. ``GITHUB_TOKEN`` with ``contents: write`` is enough, and a tag the
    Actions token creates triggers no further workflow runs, so this cannot loop.
    """
    token, slug = release_token(context)
    status, data = github_api(
        token,
        f'/repos/{slug}/releases',
        {
            'tag_name': tag,
            'target_commitish': sha,
            'name': tag,
            'body': release_notes(tag),
        },
    )
    return data.get('html_url', '') if status else ''


# What the Pages API answers while the repository has no Pages site to build.
PAGES_NOT_ENABLED = 404


def request_pages_build(context: Context) -> None:
    """Ask GitHub to build Pages from the freshly pushed gh-pages branch.

    Pushes made with the Actions ``GITHUB_TOKEN`` do not trigger the legacy
    (deploy-from-branch) Pages build, so CI must request one explicitly after
    ``properdocs gh-deploy``. Locally the push itself triggers the build and
    ``GITHUB_TOKEN`` is normally absent, making this a no-op.

    Before Pages is enabled on the repository the request answers 404. That is the first
    deploy of every new project, since the branch the setting needs is the one this run just
    pushed; the run says what to enable and ends green, because enabling Pages on the branch
    builds it without a request.
    """
    token = os.environ.get('GITHUB_TOKEN', '').strip()
    if not token:
        return
    slug = origin_slug(context)
    if not slug:
        return
    request = urllib.request.Request(
        f'https://api.github.com/repos/{slug}/pages/builds',
        data=b'',
        method='POST',
        headers={
            'Accept': 'application/vnd.github+json',
            'Authorization': f'Bearer {token}',
            'X-GitHub-Api-Version': '2022-11-28',
            'User-Agent': 'lastpasslib-docs',
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
            print(f'Requested GitHub Pages build (HTTP {response.status}).')
    except urllib.error.HTTPError as exc:
        if exc.code == PAGES_NOT_ENABLED:
            # The branch is pushed; enabling Pages on it builds it, so nothing is lost and
            # nothing can be done from here: creating the site needs repository admin rights
            # the Actions token does not carry.
            print(
                f'GitHub Pages is not enabled for {slug}, so no build was requested. The gh-pages '
                'branch is pushed: enable Pages under Settings → Pages with source "Deploy from a '
                'branch", branch gh-pages, folder /(root). Enabling it builds the site from the branch.'
            )
            return
        detail = exc.read().decode('utf-8', errors='replace')[:500]
        print(f'GitHub Pages build request returned {exc.code}: {detail}')
        raise SystemExit(1) from exc
    except OSError as exc:
        print(f'GitHub Pages build request failed: {exc}')
        raise SystemExit(1) from exc


def iter_pipeline_components() -> Iterator[PipelineComponent]:
    """Yield CI pipeline components for inclusion in the SBOM.

    Walks every workflow file under `.github/workflows/` and emits one entry per
    third-party `uses: <owner>/<repo>@<ref>` reference. Local workflow refs
    (those starting with `./`) and re-usable workflows in the same repo are
    skipped because they have no external version to record.
    """
    seen: set[tuple[str, str]] = set()
    for name, ref in action_uses():
        if (name, ref) in seen:
            continue
        seen.add((name, ref))
        yield PipelineComponent(name=name, version=ref, purl=f'pkg:github/{name}@{ref}')


def action_uses() -> Iterator[tuple[str, str]]:
    """Yield ``(action, ref)`` for every third-party `uses:` line in the workflow files, repeats included."""
    if not WORKFLOWS_DIR.is_dir():
        return
    for workflow in sorted(WORKFLOWS_DIR.glob('*.y*ml')):
        for line in workflow.read_text(encoding='utf-8').splitlines():
            match = USES_PATTERN.match(line)
            if match:
                yield match.group(1), match.group(2)
