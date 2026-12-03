"""Tests for `lastpasslib.secrets`."""

import logging
from unittest.mock import Mock

import pytest

from lastpasslib.secrets import Secret


def test_move_to_missing_folder_logs_and_returns_false(caplog: pytest.LogCaptureFixture) -> None:
    """Moving a secret to a folder that does not exist reports it instead of raising."""
    lastpass = Mock()
    lastpass._get_base_folder_by_path.return_value = None  # noqa: SLF001  # pylint: disable=protected-access
    secret = Secret(lastpass, {'name': 'mail', 'group': 'personal'})

    with caplog.at_level(logging.ERROR):
        assert secret.move_to_folder('does-not-exist') is False

    assert 'No folder found for "does-not-exist".' in caplog.text
