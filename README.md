# Audytor haseł

Ocenia siłę haseł, sprawdza, czy wyciekły, i tworzy nowe.

![Audyt eksportu z menedżera haseł](docs/screenshot.png)

## Funkcje

- ocena jednego hasła (wpisywane hasło nie jest widoczne)
- audyt eksportu CSV z menedżera haseł: słabe, powtórzone i ujawnione hasła
- losowe hasła znakowe i hasła z losowych polskich słów

## Uruchomienie

```bash
python password_auditor.py                       # jedno hasło
python password_auditor.py --csv eksport.csv     # cały eksport
python password_auditor.py --csv eksport.csv --check-breach
python password_auditor.py --generate 20
python password_auditor.py --passphrase 8
```

## Jak to działa

- **Ocena:** długość i rodzaje znaków, minus kary za słowa ze słownika (także z podmianami jak `@` zamiast `a`), sekwencje i powtórzenia.
- **Wycieki:** program wysyła do Have I Been Pwned tylko 5 pierwszych znaków skrótu SHA-1 i resztę porównuje na komputerze (k-anonimowość).
- **Audyt:** raport pokazuje nazwy kont, a nigdy haseł. Pilnuje tego test.
- **Generator:** używa modułu `secrets`. Hasło ze słów musi mieć co najmniej 60 bitów entropii.

## Ograniczenia

Ocena to szacunek, a nie gwarancja. Plik CSV z hasłami nie jest szyfrowany, dlatego po audycie trzeba go trwale usunąć.

## Testy

```bash
pip install pytest
python -m pytest
```

## Technologie

Python 3.11+ bez dodatkowych bibliotek, pytest, Ruff, GitHub Actions.

---

[Więcej moich projektów](https://github.com/Kacpero1406)
