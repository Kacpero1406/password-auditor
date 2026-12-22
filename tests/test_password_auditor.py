import hashlib

import pytest

from password_auditor import (
    Entry,
    analyze,
    audit,
    breach_count,
    generate,
    generate_passphrase,
    load_export,
    load_words,
    main,
)


@pytest.mark.parametrize("password", ["123456", "Passw0rd!", "P@ssw0rd123", "haslo123", "Zima2024!", "Kaktus99"])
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


EXPORT = """name,url,username,password
Poczta,https://poczta.example,jan,Zima2024
Sklep,https://sklep.example,jan@example.com,vT9#mQ2$xL7!rB4&
Forum,https://forum.example,jan,vT9#mQ2$xL7!rB4&
Pusty,https://x.example,jan,
"""


@pytest.fixture
def export(tmp_path):
    path = tmp_path / "eksport.csv"
    path.write_text(EXPORT, encoding="utf-8-sig")
    return path


def test_export_from_password_manager(export):
    report = audit(load_export(export))
    assert report.total == 3
    assert [label for label, _ in report.weak] == ["Poczta (jan)"]
    assert report.reused == [["Sklep (jan@example.com)", "Forum (jan)"]]


def test_report_never_shows_passwords(export, capsys):
    assert main(["--csv", str(export)]) == 1
    out = capsys.readouterr().out
    assert "Poczta (jan)" in out and "Zima2024" not in out and "vT9#" not in out
    assert "Zima2024" not in repr(load_export(export))


def test_each_password_is_checked_once(export):
    calls = []

    def fake(prefix):
        calls.append(prefix)
        return ""

    assert audit(load_export(export), fake).breached == []
    assert len(calls) == 2
    digest = hashlib.sha1(b"abc").hexdigest().upper()
    assert audit([Entry("x", "abc")], lambda _: f"{digest[5:]}:7").breached == [("x", 7)]


def test_file_without_password_column(tmp_path):
    path = tmp_path / "zly.csv"
    path.write_text("a,b\n1,2\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_export(path)


def test_passphrase():
    words = load_words()
    assert len(words) == len(set(words)) >= 256
    assert all(word.isascii() and word.isalpha() for word in words)
    phrase, bits = generate_passphrase(8)
    assert len(phrase.split("-")) == 8 and bits >= 64
    with pytest.raises(ValueError):
        generate_passphrase(4)
