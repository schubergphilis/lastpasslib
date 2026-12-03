# Getting started with lastpasslib

This tutorial logs in to LastPass, lists your secrets, and prints their share and change history.

## You need

- A supported Python, listed on the [PyPI page](https://pypi.org/project/lastpasslib/).
- A LastPass account: username, master password and, if the account has one, the current MFA code.

## Step 1: install

```bash
uv add lastpasslib
```

or, with pip: `pip install lastpasslib`.

## Step 2: log in and list secrets

```python
from lastpasslib import Lastpass

lastpass = Lastpass(USERNAME, PASSWORD, MFA)

for secret in lastpass.get_secrets():
    print(secret.name)
```

## Step 3: shares and history

```python
for secret in lastpass.get_secrets():
    print(secret.name)
    # If the secret is shared, print who it is shared with.
    if secret.shared_to_people:
        for share in secret.shared_to_people:
            print(share)
    # Passwords keep a separate history for the note, the username and the password.
    if secret.type == 'Password':
        for history in secret.note_history or []:
            print(history)
        for history in secret.username_history or []:
            print(history)
        for history in secret.password_history or []:
            print(history)
    # Every other type is a secure note with a single history.
    else:
        for history in secret.history or []:
            print(history)
```

The full set of objects and methods is in the [API reference](../reference/api.md).
