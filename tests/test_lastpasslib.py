#!/usr/bin/env python
# -*- coding: utf-8 -*-
# File: test_lastpasslib.py
#
# Copyright 2023 Costas Tyfoxylos
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
#  of this software and associated documentation files (the "Software"), to
#  deal in the Software without restriction, including without limitation the
#  rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
#  sell copies of the Software, and to permit persons to whom the Software is
#  furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
#  all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
#  IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
#  FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
#  AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
#  LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
#  FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
#  DEALINGS IN THE SOFTWARE.
#

"""Tests for the `lastpasslib` encryption helpers."""

import pytest

from lastpasslib.encryption import EncryptManager

__author__ = '''Costas Tyfoxylos <TO_BE_FILLED_IN>'''
__docformat__ = '''google'''
__date__ = '''08-02-2023'''
__copyright__ = '''Copyright 2023, Costas Tyfoxylos'''
__credits__ = ['Costas Tyfoxylos', 'Yorick Hoorneman']
__license__ = '''MIT'''
__maintainer__ = '''Costas Tyfoxylos'''
__email__ = '''<TO_BE_FILLED_IN>'''
__status__ = '''Development'''  # "Prototype", "Development", "Production".

CLEAR_TEXT = b'this is a test text to encode.'
HEX_ENCODED = b'7468697320697320612074657374207465787420746f20656e636f64652e'
AES256_CBC_ENCRYPTED = (
    b"\x01\x07\xb1\xec-i\xba\xe3\xfan\x11\x98S\xd5\xa0\xf3y\xdb\xce{%\x16\x14\x91'\x02Gc\x1b\xe9mj"
)
AES256_ECB_ENCRYPTED = b'\x93X\xd6\xd8\x83\x8a\x1f:\xae\xcf\xd0\xa6\xae\xa9c\x00@\x19,?/\xb0p\x97a7,\x15\xa8\xebHZ'
IV = b'1234567898765432'
ENCRYPTION_KEY = b'OR5T^[s_mZQ6$fRe{Tx)W[D$j;|+og&%'


def test_encode_hex() -> None:
    """Hex-encoding the clear text gives the known hex string."""
    assert EncryptManager.encode_hex(CLEAR_TEXT) == HEX_ENCODED


def test_decode_hex() -> None:
    """Hex-decoding the known hex string gives the clear text."""
    assert EncryptManager.decode_hex(HEX_ENCODED) == CLEAR_TEXT


@pytest.mark.parametrize('value', [CLEAR_TEXT, b'', bytes(range(256))])
def test_encode_decode_hex_round_trip(value: bytes) -> None:
    """Decoding what was encoded gives the input back."""
    assert EncryptManager.decode_hex(EncryptManager.encode_hex(value)) == value


def test_decode_encode_hex_round_trip() -> None:
    """Encoding what was decoded gives the hex string back."""
    assert EncryptManager.encode_hex(EncryptManager.decode_hex(HEX_ENCODED)) == HEX_ENCODED


def test_encrypt_aes256_cbc() -> None:
    """CBC encryption with a fixed IV and key gives the known ciphertext."""
    assert EncryptManager.encrypt_aes256_cbc(IV, CLEAR_TEXT, ENCRYPTION_KEY) == AES256_CBC_ENCRYPTED


def test_decrypt_aes256_cbc() -> None:
    """CBC decryption of the known ciphertext gives the clear text."""
    assert EncryptManager.decrypt_aes256_cbc(IV, AES256_CBC_ENCRYPTED, ENCRYPTION_KEY) == CLEAR_TEXT


def test_encrypt_decrypt_aes256_cbc_round_trip() -> None:
    """CBC decryption of what was encrypted gives the clear text."""
    encrypted = EncryptManager.encrypt_aes256_cbc(IV, CLEAR_TEXT, ENCRYPTION_KEY)
    assert EncryptManager.decrypt_aes256_cbc(IV, encrypted, ENCRYPTION_KEY) == CLEAR_TEXT


def test_decrypt_aes256_ecb() -> None:
    """ECB decryption of the known ciphertext gives the clear text."""
    assert EncryptManager.decrypt_aes256_ecb(AES256_ECB_ENCRYPTED, ENCRYPTION_KEY) == CLEAR_TEXT
