"""Container task definitions for building and running the deps image."""

import hashlib
import json
import os
from pathlib import Path
from typing import cast

from invoke import Collection, Context, Task, task

from _CI import info

from .configuration import DEPS_IMAGE_FILE, DEPS_IMAGE_SECRET_MARKERS, DOCKERFILE_DEPS, IMAGE_NAME, UV_LOCK
from .github import publish_deps_image, registry_read_credentials
from .index import build_deps_image, build_environment, fenced_registry
from .registry import RegistryError, image_config
from .shared import available_container_engine, container_engine, is_ci, logged


def deps_image_tag() -> str:
    """Content-address the deps image on every input that changes what it contains.

    The lockfile alone is not enough: editing ``Dockerfile.deps`` or bumping the base
    image changes the image's contents without changing its tag, so CI would keep
    running a stale image.

    Each input is reduced to its own hex digest before being folded into the outer
    hash. Those digests are fixed-width, so the concatenation is unambiguous: no
    combination of inputs can collide with a different combination. This is the one
    implementation; a pipeline job that cannot run Python gets the value from
    `container.tag` as an artifact rather than recomputing it (ADR-0043).
    """
    digest = hashlib.sha256()
    parts = (
        UV_LOCK.read_bytes(),
        DOCKERFILE_DEPS.read_bytes(),
        info.base_image().encode('utf-8'),
    )
    for part in parts:
        digest.update(hashlib.sha256(part).hexdigest().encode('ascii'))
    return digest.hexdigest()[:32]


@task
@logged('container.build')
def build(context: Context) -> None:
    """Build the dependency cache container image locally.

    Behind a fenced index the builder stage takes the credentials `index.build_environment`
    finds, named on the command line and supplied by the environment (ADR-0063), and the
    engine logs in to the base image's registry first when the index host serves it (ADR-0065).
    """
    build_deps_image(context, container_engine(), info.base_image(), f'{IMAGE_NAME}:latest')


@task
@logged('container.tag')
def tag(context: Context, output: str = '') -> None:  # noqa: ARG001
    """Print the deps-image tag, or write it, the base image and the index credentials to a dotenv file.

    The tag is the content address `container.publish` builds under. A pipeline job that
    builds the image without Python, such as GitLab's kaniko job, needs the address computed
    for it; with ``--output`` this writes ``DEPS_TAG`` and ``BASE_IMAGE`` as a dotenv artifact
    that job reads, so the algorithm above stays the only one (ADR-0043). Behind a fenced
    index the same file carries the credential arguments the builder stage takes, minted here
    from the job's ID token, because the kaniko job cannot mint them itself (ADR-0063), and
    ``BASE_IMAGE_REGISTRY`` when the index host serves the base image, so the job pulls it with
    the same identity (ADR-0065).

    Args:
        context: Invoke context.
        output: File to write the ``KEY=value`` lines to, instead of printing the tag.

    """
    value = deps_image_tag()
    base_image = info.base_image()
    if not output:
        print(value)
        return
    environment = build_environment()
    registry = fenced_registry(base_image, environment.get('INDEX_URL', ''))
    lines = [f'DEPS_TAG={value}', f'BASE_IMAGE={base_image}', *(f'{name}={val}' for name, val in environment.items())]
    if registry:
        lines.append(f'BASE_IMAGE_REGISTRY={registry}')
    Path(output).write_text('\n'.join(lines) + '\n', encoding='utf-8')
    handed = ', with the index credentials' if environment else ''
    pulled = f', which also pull from {registry}' if registry else ''
    print(f'Wrote {output}: deps-{value} on {base_image}{handed}{pulled}')


@task
@logged('container.publish')
def publish(context: Context, reuse: bool = False) -> None:
    """Build the deps image and publish to a container registry (CI) or keep it local.

    In CI: delegates to the host-specific submodule (``github``)
    to log in, build and push. Every run builds; ``--reuse`` lets a tag already in the
    registry stand in for the build, which trusts whoever pushed it (ADR-0050).

    Locally: builds and tags the image without pushing anywhere.

    Writes the full image reference to ``.deps-image`` for downstream steps. In CI
    that reference is digest-pinned, so a tag repointed mid-run cannot change the
    container a later job runs in.
    """
    address = deps_image_tag()
    if is_ci():
        image = publish_deps_image(context, address, reuse=reuse)
    else:
        image = f'{IMAGE_NAME}:{address}'
        engine = container_engine()
        result = context.run(f'{engine} image inspect {image}', hide=True, warn=True)
        if not result.failed:
            print(f'Image already exists: {image}')
        else:
            build_deps_image(context, engine, info.base_image(), image)
    DEPS_IMAGE_FILE.write_text(image, encoding='utf-8')


def deps_image_reference() -> str:
    """Return the image to audit by default: the one just published, else the pipeline's, else the local build."""
    if DEPS_IMAGE_FILE.exists():
        return DEPS_IMAGE_FILE.read_text(encoding='utf-8').strip()
    return os.environ.get('DEPS_IMAGE') or f'{IMAGE_NAME}:latest'


def holds_image(context: Context, engine: str, image: str) -> bool:
    """Report whether ``engine`` has ``image`` locally, without the note a missing one would print."""
    return not context.run(f'{engine} image inspect {image}', hide=True, warn=True).failed


def local_image_facts(context: Context, engine: str, image: str) -> tuple[list[str], list[str]]:
    """Return the history commands and the environment of a local ``image`` through ``engine``."""
    # The Go template is assembled rather than written out: this module is rendered by Jinja
    # at generation, which would read a literal pair of braces as an expression of its own.
    created_by = '{' * 2 + ' .CreatedBy ' + '}' * 2
    history = context.run(f"{engine} history --no-trunc --format '{created_by}' {image}", hide=True).stdout
    entries = json.loads(context.run(f'{engine} image inspect {image}', hide=True).stdout)
    environment = entries[0].get('Config', {}).get('Env') or []
    return [line for line in history.splitlines() if line.strip()], list(environment)


def registry_image_facts(image: str) -> tuple[list[str], list[str]]:
    """Return the history commands and the environment of a pushed ``image`` from its registry."""
    config = image_config(image, registry_read_credentials())
    history = [entry.get('created_by', '') for entry in config.get('history', [])]
    return history, list(config.get('config', {}).get('Env') or [])


def image_facts(context: Context, image: str) -> tuple[list[str], list[str]]:
    """Read ``image`` back from wherever it is: a local engine that holds it, else its registry."""
    engine = available_container_engine()
    if engine and holds_image(context, engine, image):
        return local_image_facts(context, engine, image)
    return registry_image_facts(image)


def credential_marker(entry: str) -> str | None:
    """Return the first credential marker ``entry`` mentions, or None when it is clean."""
    return next((marker for marker in DEPS_IMAGE_SECRET_MARKERS if marker in entry), None)


def credential_traces(history: list[str], environment: list[str]) -> list[str]:
    """Return every history line or environment entry that names a credential marker."""
    labelled = [('history', entry) for entry in history] + [('env', entry) for entry in environment]
    found = ((kind, entry, credential_marker(entry)) for kind, entry in labelled)
    return [f'{kind}: {marker!r} in {entry[:120]!r}' for kind, entry, marker in found if marker]


@task
@logged('container.audit')
def audit(context: Context, image: str = '') -> None:
    """Fail if the deps image carries any trace of the credentials its builder stage was given.

    A build argument is written into the history of every layer of the stage that declares
    it, so `Dockerfile.deps` confines the index credentials to a builder stage the final image
    only copies from. This reads the image's configuration back and refuses any history line
    or environment entry naming those arguments, the sync command that used them or the file
    it used them through: any of them means the stage boundary was lost (ADR-0062).

    Runs where the image is: through a container engine on the image just built, otherwise
    through the registry API with the pipeline's read credentials, which is the GitLab case,
    where the build job runs kaniko and the jobs after it run inside the image.

    Args:
        context: Invoke context.
        image: The reference to audit. Defaults to `.deps-image`, then `DEPS_IMAGE`, then the
            local build's tag.

    """
    reference = image or deps_image_reference()
    try:
        history, environment = image_facts(context, reference)
    except RegistryError as exc:
        print(f'Could not read {reference} back: {exc}')
        raise SystemExit(1) from exc
    traces = credential_traces(history, environment)
    if traces:
        print(f'{reference} carries credential traces; the builder stage leaked into the image:')
        for trace in traces:
            print(f'  {trace}')
        raise SystemExit(1)
    print(f'{reference}: {len(history)} history and {len(environment)} environment entries, no credential trace.')


namespace = Collection('container')
namespace.add_task(cast(Task, publish), default=True)
namespace.add_task(cast(Task, audit))
namespace.add_task(cast(Task, build))
namespace.add_task(cast(Task, tag))
