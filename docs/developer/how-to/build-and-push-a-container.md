# Build and push a container

The template ships a `Dockerfile.deps` that builds a dependency-cache image — wheels for everything in `uv.lock`, frozen into an OCI layer the test/lint/build jobs can pull from. Three tasks operate on it: two build, one reads the result back.

## Build locally

```bash
./workflow.cmd container.build
```

Uses the detected container engine (docker or podman) to build `lastpasslib-deps:latest` from `Dockerfile.deps`. The build args are read from `[tool.docker-versions]` in `pyproject.toml`.

## Audit what was built

```bash
./workflow.cmd container.audit
```

Reads the image back, the local build by default or `--image <reference>` for a pushed one, and fails on any trace of the index credentials the builder stage of `Dockerfile.deps` takes: an argument name, the sync command or the netrc in the image's history or environment. The pipelines run it on every image they build, and the [CI framework reference](../reference/ci-framework.md) explains what it protects.

## Publish in CI

```bash
./workflow.cmd container.publish
```

In CI, this delegates to the host-specific publish in `_CI/tasks/github.py`:

- **GitHub**: logs into `ghcr.io` with `GITHUB_ACTOR` / `GITHUB_TOKEN`, builds and pushes. With `DEPS_IMAGE_REGISTRY` set, the image goes under that `host/repository` instead, logged in with the index identity when the host is the index host. `--reuse` pulls a tag already in the registry instead of building it.
- **GitLab**: logs into `CI_REGISTRY` with the `DEPS_IMAGE_USERNAME` / `DEPS_IMAGE_PASSWORD` Deploy Token, builds and pushes `$CI_REGISTRY_IMAGE:deps-<tag>`, the same reference the shipped `build-deps-image` job builds. That job does not call this task: shared runners allow no docker daemon, so it builds with kaniko, which has no Python. The address it pushes to comes from `./workflow.cmd container.tag --output`, run in a small job before it and handed on as a dotenv artifact, so the tag is computed in one place.

The image tag is 32 hex characters of a SHA-256 over `uv.lock`, `Dockerfile.deps` and the base image, so a change to any of the three produces a new tag, and with `--reuse` the same three reuse the existing image.

The full image reference is written to `.deps-image` (gitignored) for downstream CI steps to pick up.

## Publish locally (uncommon)

`container.publish` outside CI falls back to a local build + tag, no push. The task branches on `CI=true`, so to push from a developer machine set that together with the registry variables above and run the task.

## Customizing the build

The Dockerfile is small and host-agnostic. Common edits:

- **Base image**: edit `[tool.docker-versions]` in `pyproject.toml`. The `base-image` key feeds into the Dockerfile build arg. Behind a fenced index, point it at the docker remote that serves it and keep the digest: the build logs in to that registry with the index credentials when it is the index host or one of its subdomains, as [Work behind a fenced index](work-behind-a-fenced-index.md) describes.
- **Extra system packages**: edit `Dockerfile.deps` directly. The edit changes the deps-image tag, so the next pipeline run rebuilds rather than reusing the old image.

## When you outgrow the deps cache

The deps image is a dev-cycle optimization, not a production artifact. Production container images are out of scope for the template — write them in your own `Dockerfile` next to the deps file.

## See also

- [Reference: configuration files](../reference/configuration-files.md) — where `[tool.docker-versions]` lives.
- [The _CI tasks architecture](../explanation/the-ci-tasks-architecture.md) — why container logic is split across `container.py` and the host submodule.
