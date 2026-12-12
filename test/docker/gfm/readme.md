# GFM-стенд: 5 узлов gorgonad + PostgreSQL + gfm.py в Docker (этап 0)

Параллельный стенд к mesh-тестбенду (`test/docker/readme.md`): здесь на каждом
узле крутится полный стек HA-ноды - gorgonad, PostgreSQL и контроллер gfm.py,
смонтированный из рабочего дерева `plugins/gfm/`. Топология этапа 0 - звезда:
node-a лидер, node-b..e стендбаи.

Узел = контейнер = одна "железка" прода: mesh-нода и PG видят соседей по одним
и тем же DNS-именам (node_address = hostname).

## Состав

| Файл | Что |
|------|-----|
| `Dockerfile.gfm` | образ: gorgonad из дерева + PG из репозитория PGDG (`ARG PG_MAJOR`, по умолчанию 19) + python3 |
| `docker-compose.yml` | node-a..node-e, mesh-порты хоста 17871..17875 (не пересекаются с mesh-стендом 17771..17775 и рабочим 7777), volume `pg-data-X` на каждый узел |
| `entrypoint.sh` | gorgonad + init_pg, рендерит `gfm.conf` из шаблона, ждёт маркеров `.gfm_hash`/`.gfm_ready` от setup.sh, затем запускает gfm.py |
| `init_pg.sh` | идемпотентный бутстрап кластера PG: `pg_createcluster --data-checksums` (нужно для pg_rewind), wal_level=replica, max_slot_wal_keep_size, pg_hba, repuser, .pgpass |
| `systemctl` | шимма: в контейнере нет systemd - юниты `postgresql@VER-main` мапятся на `pg_ctlcluster` (demote/rebuild идут через systemctl) |
| `gfm.conf.tmpl` | конфиг gfm для стенда: тайминги сжаты (heartbeat 3s, missing 2 -> выборы ~11s), секции `[topology]` нет = star |
| `setup.sh` | деплой+бутстрап: поднимает контейнеры, раздаёт общий ключ канала gfm из `keys/`, бустрапит стенбаев через `gfm_rebuild.sh <conf> node-a`, выставляет `.gfm_ready` |
| `keys/` | ФИКСИРОВАННАЯ пара ключей канала gfm (`GbCxUwKcCEg=`), переживает `down -v` - читалка алертов на хосте 10 не требует перенастройки |
| `gorgona-client.conf` | конфиг клиента gorgona для чтения алертов стенда с хоста 10 (подключение к 192.168.1.170:17871) | |
| `scenarios.sh` | приёмочные сценарии этапа 0 (см. ниже), exit!=0 при провале |

## Деплой на хост 170 (как mesh-стенд, но plugins/gfm тоже синкается)

```bash
cd ~/repository/c/gorgona
rsync -az --delete --exclude '.git' --exclude '*.o' --exclude './gorgona' \
    --exclude './gorgonad' --exclude 'docs' --exclude 'packages' \
    --exclude 'debian' --exclude '.cache' --exclude '.agents' --exclude '.orca' \
    --exclude 'mytest' ./ root@192.168.1.170:/root/gorgona-testbed/
VER=$(git describe --tags --match "gorgonad-v*" --abbrev=0 | sed 's/gorgonad-v//')
ssh root@192.168.1.170 "cd /root/gorgona-testbed && SERVER_VER=$VER PG_MAJOR=${PG_MAJOR:-19} bash test/docker/gfm/setup.sh"
```

`gfm.py`/`gfm_rebuild.sh` монтируются из дерева - правка кода в `plugins/gfm/` +
`docker compose restart node-X` подхватывается без пересборки образа.
Смена версии PG: `PG_MAJOR=17 docker compose ... up -d --build` (пересборка образа).

## Управление

```bash
C="docker compose -f /root/gorgona-testbed/test/docker/gfm/docker-compose.yml"
ssh root@192.168.1.170 "$C up -d"          # запустить (данные и маркеры на месте - gfm стартует сам)
ssh root@192.168.1.170 "$C down"           # остановить и удалить контейнеры (PG-данные в volumes остаются)
ssh root@192.168.1.170 "$C down -v"        # ПОЛНЫЙ СБРОС стенда (включая данные PG и ключи)
ssh root@192.168.1.170 "$C logs --tail 50 node-b"          # лог gfm.py + gorgonad stdout
ssh root@192.168.1.170 "$C exec -T node-b sh"              # shell внутрь узла
ssh root@192.168.1.170 "$C exec -T node-b sudo -u postgres psql -p 5432 -c 'SELECT pg_is_in_recovery()'"
```

Логи: stdout контейнера = gfm.py; `/var/log/gorgona/rebuild_gfmtest.log` внутри
узла = gfm_rebuild.sh; `/var/log/gorgona/gorgonad.out` = mesh.

## Чтение алертов канала gfm с хоста 10

Ключ канала фиксированный: `GbCxUwKcCEg=` (лежит в `keys/`, конфиг - рядом).
Каждый блок ниже самодостаточен: копируется отдельно и выполняется из любой
dиректории хоста 10.

Поток новых сообщений (лидер-пульсы каждые 3с, EVENT, MONITOR), Ctrl-C для выхода:

```bash
gorgona -c /home/su/repository/c/gorgona/test/docker/gfm/gorgona-client.conf listen new GbCxUwKcCEg=

# После `down -v` на стенде ОБЯЗАТЕЛЬНО чистить watermark клиента, иначе
# listen new молча фильтрует все алерты (серверные ID обнулились):
#   rm -rf /tmp/gorgona-gfm-client
```

Последние 20 сообщений из истории (не блокируется):

```bash
gorgona -c /home/su/repository/c/gorgona/test/docker/gfm/gorgona-client.conf listen last 20 GbCxUwKcCEg=
```

Отправить своё сообщение в канал (проверка доставки, вернётся в `listen new`):

```bash
gorgona -c /home/su/repository/c/gorgona/test/docker/gfm/gorgona-client.conf send "$(date -u '+%Y-%m-%d %H:%M:%S')" "$(date -u -d '+30 days' '+%Y-%m-%d %H:%M:%S')" "manual note" /home/su/repository/c/gorgona/test/docker/gfm/keys/GbCxUwKcCEg=.pub
```

Ключ для `listen` можно писать голым хешем - в конфиге `conf_dir` уже указывает
на `.../test/docker/gfm/keys`. Формат сообщений: `LEADER_STATUS|gfmtest|<узел>|<lsn>|<epoch>`,
`CANDIDATE|...`, `EVENT|gfmtest|<узел>|<текст>`, `MONITOR|<время узла>|gfmtest|<узел>|<epoch>|<роль>|<lsn>|<репликация>|<ip:port>`.

В потоке `listen new` осмысленные строки: `LEADER_STATUS|gfmtest|<узел>|<lsn>|<epoch>`,
`CANDIDATE|...`, `EVENT|gfmtest|<узел>|<текст>` (промоуты, фенсинг, ребилды),
`MONITOR|<время узла>|gfmtest|<узел>|<epoch>|<роль>|<lsn>|<репликация>|<ip:port>`. Узлы различаются по имени
узла в сообщении (ключ на всех общий). Если node-a недоступен, в конфиге можно
поменять порт на 17872..17875 (node-b..e) - mesh доставит с любого узла.

## Назначение лидера вручную

На нужном узле (он должен быть здоровым стендбаем с данными) создать force-флаг -
gfm поднимет выборы немедленно, победит по epoch (max+1), старый лидер уступит
по LEADER_STATUS-конфликту и уйдёт в rewind:

```bash
# со стороны 170, стенд:
docker compose -f /root/gorgona-testbed/test/docker/gfm/docker-compose.yml exec -T node-d touch /tmp/gfm_force_leader_gfmtest.flag
# на прод-узле: просто touch /tmp/gfm_force_leader_<cluster_id>.flag локально
```

Флаг одноразовый (gfm удаляет его сам); если узел уже лидер - флаг игнорируется.

## Сценарии этапа 0 (приёмка)

```bash
ssh root@192.168.1.170 'bash /root/gorgona-testbed/test/docker/gfm/scenarios.sh all'
```

1. `replication` - ровно один лидер; запись на лидере видна на всех 4 стендбаях.
2. `kill_leader` - `compose stop` лидера: за ~30с выбирается ровно один новый
   лидер, запись через него реплицируется остальным.
3. `old_leader_return` - старт старого узла: gfm видит более свежего лидера,
   демут + pg_rewind/basebackup, узел возвращается как стендбай и догоняет записи.
4. `zombie_under_load` (этап 2.5) - то же возвращение старого лидера, но loadgen
   не останавливается: зомби не должен ни мгновения работать primary
   (startup gate + epoch), законный лидер не сменяется.
5. `standby_crash` - падение реплики: ноль HA-реакции (выборов нет, лидер тот
   же, остальные стримят), возврат стендбая дешёвым путём (rewind/basebackup).

Сценарии нумерованные и последовательные (2 продолжает 1, 3 продолжает 2);
после полного сброса прогонять `all` целиком.

## Что нашёл и починил этап 0 (правки в продуктовом коде)

1. `gfm_rebuild.sh`: скрипт держит flock на fd 9 весь прогон, а запускаемый им
   postmaster наследовал fd -> lock /tmp/gfm_db_query_*.lock оставался у PG
   навсегда, gfm терял доступ к базе (LSN=0/0, выборы блокировались).
   Исправлено: `9>&-` при systemctl stop/start.
2. `gfm.py` + `gfm_rebuild.sh`: эскалация самолечения - 3+ auto_rebuild за
   5 минут дают следующему ребилду флаг `full` (пропуск pg_rewind, полная
   пересборка). Без этого двойной промоут на одну таймлайн (CANDIDATE-сообщения
   разъехались в mesh) загонял узел в вечный цикл "rewind not required".
3. Стенд: entrypoint держит python ребёнком и пробрасывает SIGTERM (PID1 без
   обработчика игнорирует сигналы -> compose stop превращался в SIGKILL).
4. Стенд: setup.sh стирает data dir стендбаев перед первым basebackup -
   независимые initdb в одну секунду дают одинаковый system identifier, и
   pg_rewind "успешно" переписывает чужую базу вместо basebackup.

## Известные особенности стенда

- Между стартом контейнера старого лидера и его демутом есть окно ~5-10с, когда
  он формально принимает записи как PG-мастер на старом таймлайне (так же в
  проде до реакции gfm). Loadgen в s3 останавливается на это окно: иначе он сам
  раздувает зомби-лидеру LSN и тот побеждает в арбитраже по букве протокола.
  Защита клиента от записи в зомби - задача уровня подключения, не gfm (отмечено
  в план как отдельный мини-этап 2.5 (epoch + кворум + управляемый старт PG).
- Двойная промоуция двух стендбаев одновременно возможна при потере CANDIDATE в
  mesh (окно выборов 10с, доставка не гарантирована). Съезжается арбитражем LSN
  + эскалацией rebuild; корректное решение (epoch) - мини-этап 2.5.
- `repuser` - SUPERUSER: упрощение тестов (требования источника pg_rewind);
  в проде роль уже и проверяется отдельно.
- Общий ключ канала на всех узлах: различие узлов по полю node_address, как
  делает gfm; per-node ключи для этапа 0 не нужны.
- Полный reset после сбоя сценариев: `$C down -v` + `setup.sh`.
