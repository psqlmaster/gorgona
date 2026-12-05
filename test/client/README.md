# test/client - тестовые модули клиента

Модули для измерения и регрессии производительности клиента (gorgona CLI) против
epoll+shard сервера gorgonad 3.5.9+. Контекст и план: журнал client/promts в рабочем
дереве (не в git): client/promts/HANDOFF_phase0.md - точка входа, полный план
и журнал в client/promts/client_perf_epoll_sharding.md.

Содержимое (по мере реализации фазы 0):
- client_bench.sh - матрица прогонов `gorgona send` с GORGONA_BENCH=1, p50/p95/p99 по фазам connect/auth/send/ack на awk.
- delivery_latency.sh - распределение e2e-задержки доставки (маркеры с epoch-us, listen new на второй ноде).

Правила:
- Бинарники и результаты прогонов сюда не коммитить; снимки базлайна - в test/debug/.
- Прогоны на стенде 170 (порты 17771-17775, см. .agents/skills/mesh-testbed); порт 7777 не трогать.
- Каждый замер подтверждать доставкой ("added successfully" / listen last), а не только rc=0.
