# Password Auditor

Ocenia siłę hasła, sprawdza, czy wyciekło, i generuje losowe hasła. Czysty Python, bez dodatkowych bibliotek.

```bash
python password_auditor.py                  # ocena (hasło nie jest widoczne)
python password_auditor.py --check-breach   # także baza wycieków
python password_auditor.py --generate 20    # nowe hasło
```

Przykład dla hasła `P@ssw0rd123`:

```
Ocena:         bardzo słabe (0/4)
Entropia:      12 bitów (szacunek)
Czas łamania:  poniżej sekundy (atak offline, szybki hash)
  ! Hasło jest popularne albo oparte na popularnym słowie
  ! Hasło ma mniej niż 12 znaków
```

## Jak to działa

- **Ocena:** długość i rodzaje znaków, minus kary za popularne słowa (także z podmianami jak `@` zamiast `a`), sekwencje i powtórzenia. To szacunek, nie gwarancja.
- **Wycieki:** program liczy SHA-1 hasła i wysyła do Have I Been Pwned tylko 5 pierwszych znaków skrótu. Resztę porównuje na komputerze, więc hasło nigdzie nie trafia (k-anonimowość).
- **Generator:** używa modułu `secrets`, czyli generatora kryptograficznego, a nie `random`.

Hasła nie da się podać jako argumentu, bo zostałoby w historii terminala.

## Testy

```bash
pip install pytest
python -m pytest
```
