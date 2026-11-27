# Лабораторна робота №3 — Stream API, Optional та Stream Gatherers

**Дисципліна:** Технології розробки на платформі Java  
**Виконав:** Сергіюк Андрій Юрійович, група ІА-42  
**Варіант:** 2

## Розрахунок варіанта

За формулою `V = N mod 3`, де `N = 5` (порядковий номер у списку групи):
`V = 5 mod 3 = 2` — Обробка безпекових подій (`SecurityLogAnalyzer`).

## Опис проєкту

Клас `ua.kpi.comsys.streams.SecurityLogAnalyzer` обробляє потік записів `SecurityLog`, зокрема нескінченний:

- `findFirstCriticalEvent` — перша подія з рівнем `CRITICAL` або `Optional.empty()`.
- `getLogsBeforeDeadline` — події, що йдуть у потоці до першої з часом, не ранішим за дедлайн.
- `detectIpBursts` — IP-адреси, від яких надійшло щонайменше `burstThreshold` подій поспіль (власний `Gatherer`). Кожна адреса потрапляє у звіт один раз, максимум `maxIpsToReport` адрес.

Якщо аргумент дорівнює `null` або числовий параметр не більший за нуль, кидається `IllegalArgumentException`.

На нескінченному потоці метод завершується лише тоді, коли потрібні події в ньому є.

## Запуск тестів та збірка

Потрібен JDK 25 (Stream Gatherers стали сталою частиною мови в Java 24).

```bash
git clone https://github.com/Andrii2006u/java-lab3-streams.git
cd java-lab3-streams
./gradlew test
```

Для повної збірки проєкту:

```bash
./gradlew build
```

У Windows використовуйте `gradlew.bat` замість `./gradlew`.
