from __future__ import annotations

import argparse
import csv
import getpass
import hashlib
import math
import secrets
import string
import sys
import urllib.error
import urllib.request
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

API = "https://api.pwnedpasswords.com/range/"
COMMON = {
    "password",
    "123456",
    "123456789",
    "12345678",
    "12345",
    "qwerty",
    "qwerty123",
    "abc123",
    "admin",
    "admin123",
    "letmein",
    "welcome",
    "iloveyou",
    "monkey",
    "dragon",
    "zaq12wsx",
    "haslo",
    "haslo123",
    "polska",
    "kacper",
    "misiek",
    "bartek",
    "mateusz",
    "kochanie",
    "lol123",
    "test",
    "test123",
    "root",
    "changeme",
    "passw0rd",
}
SEQUENCES = ("abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm")
LEET = str.maketrans("@4310$5!", "aaeiossi")
GUESSES_PER_SECOND = 1e10
WORDS = Path(__file__).with_name("words.txt")
DICTIONARY = set(WORDS.read_text(encoding="utf-8").split()) | set(
    "wiosna lato jesien zima styczen luty marzec kwiecien maj czerwiec lipiec sierpien wrzesien listopad grudzien "
    "spring summer autumn winter".split()
)
COLUMNS = {
    "name": ("name", "title", "nazwa", "url", "login_uri"),
    "user": ("username", "login_username", "user", "login", "email"),
    "password": ("password", "login_password", "hasło", "haslo"),
}


@dataclass
class Report:
    bits: float
    score: int
    label: str
    crack_time: str
    warnings: list[str] = field(default_factory=list)


@dataclass
class Entry:
    label: str
    password: str = field(repr=False)


@dataclass
class VaultReport:
    total: int
    weak: list[tuple[str, str]]
    reused: list[list[str]]
    breached: list[tuple[str, int]] = field(default_factory=list)


def _pool_size(password: str) -> int:
    size = 0
    if any(c in string.ascii_lowercase for c in password):
        size += 26
    if any(c in string.ascii_uppercase for c in password):
        size += 26
    if any(c in string.digits for c in password):
        size += 10
    if any(c in string.punctuation or c == " " for c in password):
        size += 33
    if any(ord(c) > 127 for c in password):
        size += 60
    return size


def _find_sequence(password: str, length: int = 4) -> str | None:
    text = password.lower()
    for i in range(len(text) - length + 1):
        part = text[i : i + length]
        if any(part in s or part in s[::-1] for s in SEQUENCES):
            return part
    return None


def _human_time(seconds: float) -> str:
    if seconds < 1:
        return "poniżej sekundy"
    for limit, divider, unit in (
        (60, 1, "s"),
        (3600, 60, "min"),
        (86400, 3600, "godz."),
        (31_557_600, 86400, "dni"),
        (31_557_600 * 1000, 31_557_600, "lat"),
    ):
        if seconds < limit:
            return f"ok. {seconds / divider:.0f} {unit}"
    return "ponad 1000 lat"


def analyze(password: str) -> Report:
    if not password:
        raise ValueError("Hasło jest puste")
    warnings = []
    bits = len(password) * math.log2(_pool_size(password))

    plain = password.lower()
    base = plain.rstrip(string.digits + string.punctuation).translate(LEET)
    if plain in COMMON or (base and base in COMMON | DICTIONARY):
        warnings.append("Hasło jest popularne albo oparte na jednym słowie")
        bits = min(bits, 12)
    if len(password) < 12:
        warnings.append("Hasło ma mniej niż 12 znaków")
    unique = len(set(password))
    if unique <= len(password) / 2:
        warnings.append("Wiele znaków się powtarza")
        bits *= unique / len(password)
    if sequence := _find_sequence(password):
        warnings.append(f"Zawiera łatwą sekwencję: {sequence}")
        bits -= 15
    bits = max(bits, 1.0)

    score = sum(bits >= limit for limit in (28, 45, 60, 80))
    label = ("bardzo słabe", "słabe", "średnie", "dobre", "bardzo dobre")[score]
    return Report(round(bits, 1), score, label, _human_time(2 ** (bits - 1) / GUESSES_PER_SECOND), warnings)


def _download(prefix: str) -> str:
    request = urllib.request.Request(API + prefix, headers={"User-Agent": "password-auditor", "Add-Padding": "true"})
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.read().decode("utf-8")


def breach_count(password: str, download=_download) -> int:
    digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    for line in download(prefix).splitlines():
        candidate, _, count = line.partition(":")
        if candidate.strip() == suffix:
            return int(count)
    return 0


def generate(length: int = 20) -> str:
    if length < 12:
        raise ValueError("Minimalna długość to 12 znaków")
    groups = (string.ascii_lowercase, string.ascii_uppercase, string.digits, "!@#$%^&*-_=+?")
    while True:
        password = "".join(secrets.choice("".join(groups)) for _ in range(length))
        if all(any(c in group for c in password) for group in groups):
            return password


def load_words() -> list[str]:
    return WORDS.read_text(encoding="utf-8").split()


def generate_passphrase(count: int, words: list[str] | None = None) -> tuple[str, float]:
    words = words or load_words()
    bits = count * math.log2(len(words))
    if bits < 60:
        raise ValueError(f"Użyj co najmniej {math.ceil(60 / math.log2(len(words)))} słów")
    return "-".join(secrets.choice(words) for _ in range(count)), round(bits, 1)


def load_export(path: Path) -> list[Entry]:
    with path.open(encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        found = {name.strip().lower(): name for name in reader.fieldnames or [] if name}
        pick = {key: next((found[n] for n in names if n in found), None) for key, names in COLUMNS.items()}
        if not pick["password"] or not (pick["name"] or pick["user"]):
            raise ValueError("Plik musi mieć kolumny z nazwą i hasłem (eksport z menedżera haseł)")
        entries = []
        for row in reader:
            if password := row.get(pick["password"]):
                name = (row.get(pick["name"]) or "" if pick["name"] else "").strip() or "bez nazwy"
                user = (row.get(pick["user"]) or "" if pick["user"] else "").strip()
                entries.append(Entry(f"{name} ({user})" if user else name, password))
        return entries


def audit(entries: list[Entry], download=None) -> VaultReport:
    groups = defaultdict(list)
    for entry in entries:
        groups[entry.password].append(entry.label)
    weak = [(e.label, r.label) for e in entries if (r := analyze(e.password)).score <= 1]
    reused = sorted((labels for labels in groups.values() if len(labels) > 1), key=len, reverse=True)
    breached = []
    if download:
        for password, labels in groups.items():
            if count := breach_count(password, download):
                breached += [(label, count) for label in labels]
    return VaultReport(len(entries), weak, reused, breached)


def print_vault(report: VaultReport) -> None:
    def clean(text: str) -> str:
        return "".join(c if c.isprintable() else "?" for c in text)

    print(f"Sprawdzone hasła: {report.total}")
    print(f"\nSłabe hasła: {len(report.weak)}")
    for label, rating in report.weak:
        print(f"  - {clean(label)}: {rating}")
    print(f"\nPowtórzone hasła: {len(report.reused)}")
    for labels in report.reused:
        print(f"  - {', '.join(map(clean, labels))}")
    if report.breached:
        print(f"\nHasła z wycieków: {len(report.breached)}")
        for label, count in report.breached:
            print(f"  - {clean(label)}: {count} razy")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ocena siły haseł i sprawdzenie wycieków")
    parser.add_argument("--csv", type=Path, metavar="PLIK", help="sprawdź eksport z menedżera haseł")
    parser.add_argument("--generate", type=int, metavar="DŁUGOŚĆ", help="wygeneruj losowe hasło")
    parser.add_argument("--passphrase", type=int, metavar="SŁOWA", help="wygeneruj hasło z losowych słów")
    parser.add_argument("--check-breach", action="store_true", help="sprawdź w bazie wycieków (internet)")
    args = parser.parse_args(argv)
    try:
        if args.generate is not None:
            print(generate(args.generate))
            return 0
        if args.passphrase is not None:
            phrase, bits = generate_passphrase(args.passphrase)
            print(f"{phrase}\n{bits} bitów entropii")
            return 0
        if args.csv:
            report = audit(load_export(args.csv), _download if args.check_breach else None)
            print_vault(report)
            return 1 if report.weak or report.reused or report.breached else 0
    except (urllib.error.URLError, TimeoutError) as error:
        print(f"Nie udało się sprawdzić wycieków: {error}", file=sys.stderr)
        return 2
    except (OSError, ValueError, csv.Error) as error:
        parser.error(str(error))

    password = getpass.getpass("Hasło (nie będzie widoczne): ")
    if not password:
        parser.error("hasło jest puste")
    report = analyze(password)
    print(f"Ocena:         {report.label} ({report.score}/4)")
    print(f"Entropia:      {report.bits} bitów (szacunek)")
    print(f"Czas łamania:  {report.crack_time} (atak offline, szybki hash)")
    for warning in report.warnings:
        print(f"  ! {warning}")
    if args.check_breach:
        try:
            count = breach_count(password)
        except (urllib.error.URLError, TimeoutError) as error:
            print(f"Nie udało się sprawdzić wycieków: {error}", file=sys.stderr)
            return 2
        print(f"Wycieki:       {'znalezione ' + str(count) + ' razy, zmień to hasło' if count else 'nie znaleziono'}")
        if count:
            return 1
    return 0 if report.score >= 3 else 1


if __name__ == "__main__":
    sys.exit(main())
