"""Security task definitions."""

import hashlib
import os
import re
import tomllib
from datetime import date, timedelta
from pathlib import Path
from typing import NamedTuple, cast

from invoke import Collection, Context, Task, task

from .configuration import (
    AUDIT_ATTEMPTS,
    AUDIT_REQUIREMENTS,
    AUDIT_VERDICTS,
    IGNORE_PATTERN,
    MAX_SUPPRESSION_DAYS,
    SBOM_FILE,
    SECURITY_OVERRIDE_ENV,
    SECURITY_OVERRIDES_FILE,
    UV_LOCK,
    VENDOR_TXT,
)
from .shared import execute_with_retries, logged


class Suppression(NamedTuple):
    """A validated suppression: which vulnerability, until when, and where it came from."""

    vulnerability_id: str
    expires: date | None
    source: str


def validate_override_entry(entry: str, source: str, *, require_expiry: bool = False) -> None:
    """Abort with a clear message if `entry` is not a valid suppression.

    Format: ``<VULN_ID>[::YYYY-MM-DD]`` — the vulnerability id must match the
    project-wide ``IGNORE_PATTERN``, and the expiry, when present, must be a
    real calendar date. ``source`` is prepended to the error for context
    (e.g. ``.security-overrides:7``).

    With ``require_expiry``, a missing expiry is also an error. That is applied to
    suppressions arriving from outside the repository, where a permanent entry would
    leave no reviewable trace.

    An expiry further out than ``MAX_SUPPRESSION_DAYS`` is said out loud but allowed: how long
    an acceptance is worth carrying is the project's call, not this workflow's (ADR-0029).

    Raises:
        SystemExit: with exit code 1 if the entry is malformed.

    """
    expected = (
        '<VULN_ID>[::YYYY-MM-DD] — e.g. CVE-2024-1234::2026-12-31 (expires, '
        'forces re-review on the date) or plain CVE-2024-1234 (permanent '
        'suppression, the audit will never flag this vulnerability again — '
        'prefer an expiry when you can)'
    )
    match = IGNORE_PATTERN.fullmatch(entry)
    if not match:
        print(f'{source}: invalid entry {entry!r}; expected {expected}')
        raise SystemExit(1)
    expiry = match.group('expiration_date')
    if not expiry:
        if require_expiry:
            print(
                f'{source}: {entry!r} has no expiry. Suppressions from this source must expire '
                f'(<VULN_ID>::YYYY-MM-DD) — a permanent one here would mute a finding with no '
                f'record in the repository. Put permanent suppressions in {SECURITY_OVERRIDES_FILE}, '
                f'where they are reviewed with the code.'
            )
            raise SystemExit(1)
        return
    try:
        expires = date.fromisoformat(expiry)
    except ValueError as exc:
        print(f'{source}: invalid expiry {expiry!r}: {exc}; expected YYYY-MM-DD (or omit for a permanent suppression)')
        raise SystemExit(1) from None
    horizon = date.today() + timedelta(days=MAX_SUPPRESSION_DAYS)  # noqa: DTZ011
    if expires > horizon:
        print(
            f'{source}: expiry {expiry} is further out than {horizon}, so it will not force a '
            f'review any time soon. That is allowed; an omitted date says the same thing more '
            f'plainly in {SECURITY_OVERRIDES_FILE}.'
        )


def audit_requirement_files() -> list[Path]:
    """Write every pin in `uv.lock` to requirement files, and return their paths.

    The lockfile is the whole resolution: every package for every interpreter and platform the
    project supports, with nothing to evaluate and no extras or groups to remember to ask for.

    Not `uv export`: its universal requirements file keeps the environment markers, and
    pip-audit evaluates them, so a pin another interpreter installs audits clean on this one
    (ADR-0028). Reading the lock directly is also why this needs no `--all-groups`/`--all-extras`
    pair to keep in step with the project's own: a locked package is in the lock.

    One file per version slot. pip-audit refuses a file that names a package twice — exit 1,
    "has duplicate requirements" — and a lockfile legitimately pins two versions of one package
    behind different markers, which is exactly the case that has to be audited rather than
    resolved away.

    Only packages with a registry source: a git, URL or path dependency has no published
    release to compare a name and version against. Those are named on stdout rather than
    dropped in silence, since everything written about this audit claims every locked version.
    The project and any workspace members are skipped without comment — they are what is being
    audited, not dependencies of it.
    """
    locked = tomllib.loads(UV_LOCK.read_text(encoding='utf-8'))
    packages, unauditable = registry_packages(locked.get('package', []))
    if unauditable:
        # Said out loud, because everything written about this audit claims every locked
        # version: a git or URL dependency has no registry release to compare against, so
        # nothing here can speak for it.
        print(f'Not audited, having no registry release to compare against: {", ".join(unauditable)}')
    AUDIT_REQUIREMENTS.parent.mkdir(parents=True, exist_ok=True)
    written = []
    for index, slot in enumerate(version_slots(packages)):
        target = AUDIT_REQUIREMENTS if index == 0 else AUDIT_REQUIREMENTS.with_suffix(f'.{index}.txt')
        body = ''.join(f'{name}=={version}\n' for name, version in sorted(slot.items()))
        target.write_text(body, encoding='utf-8')
        written.append(target)
    return written


def registry_packages(packages: list[dict]) -> tuple[list[tuple[str, str]], list[str]]:
    """Split locked packages into ``(name, version)`` pairs with a registry release and the names without one.

    A key of the source table, not a substring of it: a `url` source pointing at
    `https://registry.example.com/thing.whl` matched the string form and was then audited as
    though a PyPI release of that name and version were the artefact in use. The project and
    its workspace members are neither: they are what is being audited.
    """
    auditable: list[tuple[str, str]] = []
    unauditable: list[str] = []
    for package in packages:
        source = package.get('source', {})
        version = package.get('version')
        if 'registry' in source and version:
            auditable.append((package['name'], version))
        elif not source.keys() & {'editable', 'virtual'}:
            kind = ', '.join(sorted(source)) or 'no source'
            unauditable.append(f'{package["name"]} ({kind})')
    return auditable, unauditable


def version_slots(packages: list[tuple[str, str]]) -> list[dict[str, str]]:
    """Pack ``(name, version)`` pairs into the fewest files that name no package twice."""
    slots: list[dict[str, str]] = []
    for name, version in sorted(packages):
        slot = next((candidate for candidate in slots if name not in candidate), None)
        if slot is None:
            slot = {}
            slots.append(slot)
        slot[name] = version
    return slots


def parse_suppressions(raw: str, source: str, *, require_expiry: bool = False) -> list[Suppression]:
    """Validate every entry in a comma/whitespace-separated list and return them parsed.

    Each entry is matched whole. Scanning the joined list for id-shaped substrings
    instead would let malformed input through in the most dangerous direction: a
    mistyped expiry such as ``CVE-1::2020-1-1`` does not match the optional expiry
    group, so the id alone would match and the entry would silently become a
    *permanent* suppression, with the date fragments tacked on as extra ids.
    """
    suppressions: list[Suppression] = []
    for entry in (part for part in re.split(r'[,\s]+', raw.strip()) if part):
        validate_override_entry(entry, source, require_expiry=require_expiry)
        match = cast(re.Match[str], IGNORE_PATTERN.fullmatch(entry))
        expiry = match.group('expiration_date')
        suppressions.append(
            Suppression(
                vulnerability_id=match.group('vulnerability_id'),
                expires=date.fromisoformat(expiry) if expiry else None,
                source=source,
            )
        )
    return suppressions


def load_overrides_file() -> list[Suppression]:
    """Return validated suppressions from `.security-overrides`, stripping `#` comments and blanks."""
    if not SECURITY_OVERRIDES_FILE.exists():
        return []
    suppressions: list[Suppression] = []
    for lineno, raw in enumerate(SECURITY_OVERRIDES_FILE.read_text(encoding='utf-8').splitlines(), start=1):
        entry = raw.split('#', 1)[0].strip()
        if not entry:
            continue
        suppressions.extend(parse_suppressions(entry, f'{SECURITY_OVERRIDES_FILE}:{lineno}'))
    return suppressions


def active_suppressions(suppressions: list[Suppression], today: date) -> dict[str, Suppression]:
    """Return the suppressions still in force by vulnerability id, saying which ones have expired.

    First wins, which is the documented precedence: --ignore, then env, then file.
    """
    active: dict[str, Suppression] = {}
    for suppression in suppressions:
        if suppression.expires is not None and suppression.expires <= today:
            print(
                f'{suppression.source}: suppression for {suppression.vulnerability_id} expired on '
                f'{suppression.expires}; it will be reported again until re-reviewed.'
            )
            continue
        active.setdefault(suppression.vulnerability_id, suppression)
    return active


def report_suppressions(active: dict[str, Suppression]) -> None:
    """Print every suppression being applied with its expiry and where it came from."""
    if not active:
        return
    print(f'Applying {len(active)} suppression(s):')
    for suppression in active.values():
        expiry = f'expires {suppression.expires}' if suppression.expires else 'permanent'
        print(f'  {suppression.vulnerability_id} ({expiry}) from {suppression.source}')


@task
@logged('secure.audit')
def audit(context: Context, ignore: str | None = None) -> None:
    """Run pip-audit security scan.

    Suppressions are sourced, in precedence order, from ``--ignore``, the
    ``LASTPASSLIB_SECURITY_OVERRIDE`` environment
    variable, and a ``.security-overrides`` file at the project root. All three
    are merged and deduplicated. Each entry is a vulnerability ID with an
    optional expiry (``CVE-2024-1234::2026-12-31``); entries whose expiry has
    passed are dropped so the audit fails until the suppression is reviewed.

    Every entry is validated whatever its source, and the two sources that leave no
    trace in the repository — ``--ignore`` and the environment variable — must carry an
    expiry, so they cannot mute a finding indefinitely (ADR-0029). Whatever ends up applied
    is printed with its origin, so a suppression injected through CI configuration alone
    still shows up in the build log.

    What is audited is every version in `uv.lock`, plus the vendored CI manifest — not the
    environment this happens to be running in, and not a rendering of the lock that depends on
    it (ADR-0028 records the two narrower forms this replaced). See `audit_requirement_files`.
    The vendored tree needs naming separately because it ships as source with no `.dist-info`
    for any scan to find, and it is code `./workflow.cmd` runs in every job.

    What it still cannot see: a vendored file edited by hand, since `vendor.txt` describes the
    packages that should be there; and anything in `[build-system] requires`, which no part of
    this workflow audits.

    Args:
        context: Invoke context.
        ignore: Comma-separated vulnerability IDs to ignore.

    """
    today = date.today()  # noqa: DTZ011
    suppressions = [
        *parse_suppressions(ignore or '', '--ignore', require_expiry=True),
        *parse_suppressions(
            os.environ.get(SECURITY_OVERRIDE_ENV, ''), f'${SECURITY_OVERRIDE_ENV}', require_expiry=True
        ),
        *load_overrides_file(),
    ]
    active = active_suppressions(suppressions, today)
    report_suppressions(active)
    ignore_args = ' '.join(f'--ignore-vuln {vulnerability_id}' for vulnerability_id in active)
    ignore_opts = f' {ignore_args}' if ignore_args else ''
    # `--disable-pip`: without it pip-audit builds a resolution environment for the
    # requirements file, which needs a network it may not have. `--strict` so a package the
    # advisory service cannot resolve fails the audit instead of being listed in a skip table
    # under exit 0 — a private index, a yanked release, a name pulled after a takedown.
    #
    # Retried, unlike every other command in this workflow: these ask a service on the internet
    # about 125 packages one request at a time, and a reset connection partway through has
    # established nothing. A finding is never retried, because pip-audit reported it — see
    # `execute_with_retries` and `AUDIT_VERDICTS`.
    for requirements in (*audit_requirement_files(), VENDOR_TXT):
        execute_with_retries(
            context,
            f'uv run pip-audit -r {requirements} --no-deps --disable-pip --strict{ignore_opts}',
            attempts=AUDIT_ATTEMPTS,
            verdicts=AUDIT_VERDICTS,
        )


@task
@logged('secure.sbom-extract')
def sbom_extract(context: Context, write: bool = False) -> None:  # noqa: ARG001
    """Compose a CycloneDX SBOM covering runtime deps, vendored CI deps, and pipeline components.

    By default prints the SBOM to stdout. With --write, writes the SBOM to the
    package data path so `uv build` ships it inside the wheel.

    Args:
        context: Invoke context.
        write: Write SBOM to ``src/<package>/sbom.cdx.json`` instead of printing to stdout.

    """
    # Imported here, not at module scope. `.sbom` pulls in `cyclonedx`, whose JSON validator
    # reaches `jsonschema._format` and a lark grammar built at import time — 1.2s, measured,
    # paid by every `./workflow.cmd` because `build` imports this module. The three tasks that
    # actually compose an SBOM are the ones that should pay for it.
    from .sbom import render_sbom, write_sbom  # noqa: PLC0415

    if write:
        write_sbom()
        print(f'Wrote SBOM to {SBOM_FILE}.')
    else:
        print(render_sbom())


# Everything the SBOM is composed from. While none of these changes, a validation that passed
# holds, so the gate records the digest of the lot and skips the validator until it moves.
VALIDATION_INPUTS = (UV_LOCK, Path('pyproject.toml'), Path('_CI') / 'tasks' / 'sbom.py', VENDOR_TXT)
SBOM_VALIDATED = Path('reports') / 'sbom-validated'


def validation_key() -> str:
    """Return one digest over every file the SBOM is composed from."""
    digest = hashlib.sha256()
    for path in VALIDATION_INPUTS:
        digest.update(path.read_bytes() if path.exists() else b'')
    return digest.hexdigest()


@task
@logged('secure.sbom-validate')
def sbom_validate(context: Context) -> None:
    """Validate the generated SBOM against the CycloneDX 1.7 JSON schema.

    Re-runs ``sbom-extract --write`` if the SBOM file is missing so the validation has
    something to check. A validation that passed is recorded against the digest of the
    composer's inputs, and the validator is skipped while they are unchanged: it was a quarter
    of the gate's time, spent re-checking a file the same inputs had produced the run before.
    """
    from .sbom import validate_sbom  # noqa: PLC0415

    if not SBOM_FILE.exists():
        sbom_extract(context, write=True)
    key = validation_key()
    if SBOM_VALIDATED.exists() and SBOM_VALIDATED.read_text(encoding='utf-8').strip() == key:
        print(f'SBOM at {SBOM_FILE} was validated from these same inputs; skipping the validator.')
        return
    errors = validate_sbom()
    if errors:
        for err in errors:
            print(err)
        raise SystemExit(1)
    SBOM_VALIDATED.parent.mkdir(parents=True, exist_ok=True)
    SBOM_VALIDATED.write_text(f'{key}\n', encoding='utf-8')
    print(f'SBOM at {SBOM_FILE} validates against CycloneDX 1.7 schema.')


@task
@logged('secure.validate-overrides')
def validate_overrides(context: Context) -> None:  # noqa: ARG001
    """Validate every entry in .security-overrides without running the audit.

    Intended as a pre-commit hook: fails fast with a ``file:line: <reason>``
    message if any entry is malformed, the expiry is not a real date, or the
    file contains merge conflict markers. Silent no-op when the file is absent.
    """
    load_overrides_file()


@task
@logged('secure.sbom')
def sbom(context: Context) -> None:
    """Compose the SBOM and validate it; reports all failures before exiting.

    The half of this module `build` depends on. `uv build` ships
    ``src/<package>/sbom.cdx.json`` inside the wheel, so composing it is a build *input*: a
    description of what the artifact contains, derived from the lockfile and the tree.

    Separate from `audit`, which `build` does not run. An audit's answer depends on the advisory
    database on the day it runs, so bundling the two would mean a newly published CVE making it
    impossible to build a wheel from code that built yesterday — a hotfix blocked by an
    unrelated advisory. The audit gates *publishing*, where the outside world is exposed, and
    runs from `release.dist`, on a schedule, and on any change to the dependency surface.
    """
    failed = False
    try:
        sbom_extract(context, write=True)
    except SystemExit:
        failed = True
    try:
        sbom_validate(context)
    except SystemExit:
        failed = True
    if failed:
        raise SystemExit(1)


@task
@logged('secure')
def secure(context: Context) -> None:
    """Run every security task — audit and SBOM; reports all failures before exiting.

    The human-facing "all of it". Nothing automated calls it: `build` takes `sbom` alone, and
    the audit runs from `release.dist`, the daily schedule, and the dependency-change job.
    """
    failed = False
    try:
        audit(context)
    except SystemExit:
        failed = True
    try:
        sbom(context)
    except SystemExit:
        failed = True
    if failed:
        raise SystemExit(1)


namespace = Collection('secure')
namespace.add_task(cast(Task, secure), default=True, name='all')
namespace.add_task(cast(Task, audit))
namespace.add_task(cast(Task, sbom))
namespace.add_task(cast(Task, sbom_extract))
namespace.add_task(cast(Task, sbom_validate))
namespace.add_task(cast(Task, validate_overrides))
