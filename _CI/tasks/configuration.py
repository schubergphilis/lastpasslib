"""Centralized constants for CI task definitions."""

import re
from pathlib import Path

# `_CI/info.py` and `_CI/uv_release.py` are outside: stdlib-only helpers that must stay importable
# before any environment exists, kept out of the gate on purpose.
PATHS = 'src/ _CI/tasks/ tests/'
# Which paths a per-file check accepts, and the same answer for anything else asking "is this
# file ours?". One source of truth the invariant suite can read, rather than a `files:` pattern
# per hook (ADR-0022). The gate names it when it prints the command that fixes a formatting
# failure, so that command covers the files the checks have an opinion on.
CODE_FILES = re.compile(r'^(_CI/tasks/|src/|tests/).*\.py$')
SRC_FILES = re.compile(r'^src/.*\.py$')
PYPROJECT_FILES = re.compile(r'^pyproject\.toml$')
SECURITY_OVERRIDE_ENV = 'LASTPASSLIB_SECURITY_OVERRIDE'
SECURITY_OVERRIDES_FILE = Path('.security-overrides')

PYSCN_REPORTS_DIR = Path('reports')

IGNORE_PATTERN = re.compile(
    r'(?P<vulnerability_id>[A-Za-z0-9\-_]+)'
    r'(::(?P<expiration_date>\d{4}-\d{2}-\d{2}))?'
)

IMAGE_NAME = 'lastpasslib-deps'

PROJECT_NAME = 'lastpasslib'

# The branch a release lands on: `release` refuses to start anywhere else, the release pull
# request targets it, and the CI badge reads its status. The pipelines trigger on the same
# copier answer, written into them at generation time, so renaming the branch is a
# `copier update` with a new answer rather than a hunt through the tree (ADR-0040).
DEFAULT_BRANCH = 'main'

# SBOM ships inside the wheel via the package data tree, so consumers of the
# released artefact can extract it via importlib.resources or by unzipping.
SBOM_FILE = Path('src') / PROJECT_NAME / 'sbom.cdx.json'
# How many times `secure.audit` will re-run a pip-audit invocation that crashed. Three is one
# original plus two retries: enough for a single reset connection or a service blip, few enough
# that a service which is properly down still fails the run inside a minute.
AUDIT_ATTEMPTS = 3

# How far out an expiry can be before `secure.audit` points out that it is not really an
# expiry. A remark, not a limit: the date is there to force a re-review, and a distant one
# defeats that while looking like it honours it — but how long an acceptance is worth carrying
# belongs to the project.
MAX_SUPPRESSION_DAYS = 365

# Where `secure.audit` writes the requirement files it derives from `uv.lock`. Gitignored with
# the rest of `reports/`: they are a rendering of the lockfile, not a second source of truth.
AUDIT_REQUIREMENTS = Path('reports') / 'audit-requirements.txt'

# How pip-audit says it reached a conclusion, either way: "No known vulnerabilities found" or
# "Found N known vulnerabilities in M packages". `secure.audit` retries a run that says neither,
# because a run that never reported has established nothing.
AUDIT_VERDICTS = ('known vulnerabilit',)
VENDOR_TXT = Path('_CI') / 'lib' / 'vendor.txt'
VENDOR_DIR = Path('_CI') / 'lib' / 'vendor'
UV_LOCK = Path('uv.lock')

# Inputs to the deps-image tag, plus where `container.publish` records the
# resolved reference for downstream CI jobs to consume.
DOCKERFILE_DEPS = Path('Dockerfile.deps')
DEPS_IMAGE_FILE = Path('.deps-image')
# The build arguments that carry index credentials into the builder stage of `Dockerfile.deps`,
# and what the pushed image must never mention: those names, the command that used them and the
# file it used them through. A build argument is recorded in the history of every layer of the
# stage that declares it, so any of these in the final image means the builder's history was
# kept (ADR-0062). `container.audit` holds the line.
DEPS_IMAGE_BUILD_ARGS = ('INDEX_URL', 'INDEX_USERNAME', 'INDEX_PASSWORD')
DEPS_IMAGE_SECRET_MARKERS = (*DEPS_IMAGE_BUILD_ARGS, 'uv sync', 'netrc')
# The identity provider Artifactory verifies a job's ID token against, unless `JFROG_PROVIDER`
# says otherwise: the host that minted the token, as the organisation most likely named it.
INDEX_OIDC_PROVIDER = 'github'
UV_PUBLISH_SETTINGS = ('UV_PUBLISH_URL', 'UV_PUBLISH_PASSWORD', 'UV_PUBLISH_USERNAME')
# Presence of both signals an OIDC-capable job: GitHub Actions injects them when the job has
# `id-token: write`. `uv publish` exchanges them for a short-lived PyPI token (Trusted
# Publishing), and `pypi-attestations sign` for a Sigstore signing certificate.
OIDC_ENV_VARS = ('ACTIONS_ID_TOKEN_REQUEST_URL', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN')
# `uv export --format pylock.toml` writes here: a standard lock for tools that do not read
# uv.lock. Under reports/ because it is derived, and gitignored there.
PYLOCK_FILE = Path('reports') / 'pylock.toml'
# Must match `[tool.commitizen] changelog_file`, which is what `cz changelog` writes; this is
# what `release.changelog` stages. It is also the page the docs nav lists as the changelog.
CHANGELOG_FILE = Path('docs') / 'reference' / 'changelog.md'
DIST_DIR = Path('dist')

SENTINEL = Path('_CI/.bootstrapped')
