import hashlib

import pytest

from password_auditor import analyze, breach_count, generate


@pytest.mark.parametrize("password", ["123456", "Passw0rd!", "P@ssw0rd123", "haslo123", "admin"])
def test_common_passwords_are_very_weak(password):
    assert analyze(password).score == 0


def test_long_random_password_is_strong():
    assert analyze("vT9#mQ2$xL7!rB4&").score == 4


def test_warnings():
    text = " ".join(analyze("abcd1111").warnings)
    assert "12 znaków" in text and "sekwencję" in text


def test_repeated_characters_lower_the_score():
    assert analyze("a" * 20).bits < analyze("kzmwpqhvtyrbxnlgcjfd").bits


def test_empty_password():
    with pytest.raises(ValueError):
        analyze("")


def test_only_hash_prefix_leaves_the_computer():
    digest = hashlib.sha1(b"sekret").hexdigest().upper()
    sent = []

    def fake(prefix):
        sent.append(prefix)
        return f"{'0' * 35}:3\r\n{digest[5:]}:42\r\n"

    assert breach_count("sekret", fake) == 42
    assert sent == [digest[:5]]
    assert breach_count("inne", fake) == 0


def test_generator():
    passwords = {generate(16) for _ in range(50)}
    assert len(passwords) == 50
    assert all(len(p) == 16 and analyze(p).score >= 3 for p in passwords)
    with pytest.raises(ValueError):
        generate(8)
