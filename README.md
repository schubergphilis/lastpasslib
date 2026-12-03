# lastpasslib

[![Version](https://img.shields.io/badge/version-1.2.2-blue)](https://pypi.org/project/lastpasslib/)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13%20%7C%203.14%20%7C%203.15-blue?logo=python&logoColor=white)](https://www.python.org)
[![License](https://img.shields.io/badge/license-MIT-blue)](https://opensource.org/license/mit)
[![Documentation: Diátaxis](https://img.shields.io/badge/docs-Di%C3%A1taxis-009485?logo=readthedocs&logoColor=white)](https://diataxis.fr/)
[![Build](https://github.com/schubergphilis/lastpasslib/actions/workflows/continuous-integration.yaml/badge.svg?branch=main)](https://github.com/schubergphilis/lastpasslib/actions/workflows/continuous-integration.yaml)
[![Coverage](https://img.shields.io/badge/coverage-39%25-red)](https://coverage.readthedocs.io/)
[![pyscn quality](https://img.shields.io/badge/pyscn-B-green)](https://pyscn.ludo-tech.org)

A library able to retrieve and decrypt all items in lastpass along with their change history and attachments.

## Features

- Decrypts every secret, attachment, and the history of every field that keeps one.
- Saves the encrypted vault blob locally.
- Saves the attachments of secrets.
- Exposes share information to and from people.
- Creates, moves and deletes passwords and secure notes.

## Usage

Install with `uv add lastpasslib`, or `pip install lastpasslib`.

```python
from lastpasslib import Lastpass

lastpass = Lastpass(USERNAME, PASSWORD, MFA)

for secret in lastpass.get_secrets():
    print(secret.name)
```

The [getting started tutorial](docs/tutorials/getting-started.md) walks through secrets, shares and field history.

## Documentation

Published at <https://to_be_filled_in_org.github.io/lastpasslib/> on every release. Build and open it locally with `./workflow.cmd document`.

## Project inspiration

Initial inspiration was taken from <https://github.com/konomae/lastpass-python>. More features were needed and I could not
really follow the design of that project so well, so I ended up rewriting all of it with a new design that made sense to
me and implemented all the required features on that. This project is now quite further than the original project feature wise.

During my reverse engineering efforts I also found <https://github.com/cfbao/lastpass-vault-parser/blob/master/lastpass-vault-format.md>
sadly a little too late. Also extended my model further than the documentation of that project.

## Developing

> Development flow as [Paleofuturistic Python](https://github.com/schubergphilis/paleofuturistic_python)

Prerequisite: [uv](https://docs.astral.sh/uv/). Every development action runs through `./workflow.cmd <task>` — the first run bootstraps the environment automatically.

The one command to remember is `./workflow.cmd verify`: it lints, type-checks, tests, builds, and checks that the badges above and the coverage bar match what the tools measured. It is exactly what the pre-push hook and CI run, so a green run here means a green pipeline. Add `--write` when it tells you a badge is stale and it updates them. The hooks cover the rest — the staged files on every commit, `verify` on every push.

The scaffold manual lives in the docs' **Developer** section: start with [First-run setup](docs/developer/tutorials/first-run-setup.md); the full command list is in the [Invoke task catalog](docs/developer/reference/invoke-tasks.md).
