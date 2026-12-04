# Mesh test bed: five nodes that know each other only by name

Five gorgonad nodes in one Docker network, where every `peer` entry in the
config is a DNS name and no address is written anywhere. Docker's embedded DNS
stands in for a Kubernetes headless service: a container answers to its service
name, and its address changes whenever it is recreated.

The bed was written while testing FQDN support (#9) and reproduces the two
failure modes that came up there: a node listing itself as a neighbour, and one
node appearing twice, once by name from the config and once by address from PEX.

## Ports and the host gorgonad

The test cluster uses its own `sync_psk` (see `node-a.conf`), different from
the production one, so it can never join a real mesh by accident.

Inside every container the daemon listens on 7777 as usual. On the host the
nodes are published as 17771..17775, because port 7777 on the test host
(192.168.1.170) is occupied by the production gorgonad service:

| Container | Host port |
|---|---|
| node-a | 17771 |
| node-b | 17772 |
| node-c | 17773 |
| node-d | 17774 |
| node-e | 17775 |

## Run

```bash
docker compose -f test/docker/docker-compose.yml up -d --build
./test/docker/check.sh
./test/docker/mesh_test.sh
```

The image is built from the working tree, so it always carries the code you are
testing.

## Deploying the bed on 192.168.1.170

The build context is the repository root, so sync the sources and run compose
there:

The build host has no git checkout, so the version tag is passed in from the
local repo via SERVER_VER (otherwise the image reports 0.0.0):

```bash
VER=$(git describe --tags --match "gorgonad-v*" --abbrev=0 | sed 's/gorgonad-v//')
rsync -az --delete --exclude '.git' --exclude '*.o' --exclude 'gorgona' \
    --exclude 'gorgonad' --exclude 'docs' --exclude 'plugins' \
    ./ root@192.168.1.170:/root/gorgona-testbed/
ssh root@192.168.1.170 \
    "cd /root/gorgona-testbed && SERVER_VER=$VER docker compose -f test/docker/docker-compose.yml up -d --build"
```

Then probe the mesh from any machine:

```bash
PSK=$(sed -n 's/^sync_psk *= *//p' test/docker/node-a.conf | awk '{print $1}')
cmd="status $PSK"
echo "$cmd" | nc 192.168.1.170 17771; echo "$cmd" | nc 192.168.1.170 17772
echo "$cmd" | nc 192.168.1.170 17773; echo "$cmd" | nc 192.168.1.170 17774
echo "$cmd" | nc 192.168.1.170 17775
```

## What a healthy mesh looks like

Give the nodes a few sync cycles, then every node should report exactly four
neighbours, each with a resolved address next to the name:

```
--- node-a ---
--- L2 Cluster Topology (Known nodes: 4) ---
  [node-b (172.31.0.3) :7777 ] SEED [UP]
  [node-c (172.31.0.4) :7777 ] SEED [UP]
  [node-d (172.31.0.5) :7777 ] SEED [UP]
  [node-e (172.31.0.6) :7777 ] SEED [UP]
```

Signs of trouble:

- `Known nodes` higher than four: the same node is held twice, usually once by
  name and once by address.
- A node listing its own name.
- An entry with no address in brackets that stays `DEAD` while the node is up:
  the name was never resolved, so it never merged with the address entry.

## Cold start

The harder case is a node that starts before its neighbours exist, when DNS
cannot resolve them yet. Start one node alone, let it sit, then bring up the
rest:

```bash
docker compose -f test/docker/docker-compose.yml up -d --build node-a
sleep 15
docker compose -f test/docker/docker-compose.yml up -d node-b node-c node-d node-e
```

Entries begin without addresses and should pick them up on a later cycle.

## Message delivery

`mesh_test.sh` automates the whole flow: it generates a key on node-a, copies
the private key to nodes b..e, sends one alert from node-a and checks that the
alert arrives on every other node through gossip replication. It prints
PASS/FAIL per node and exits non-zero on any failure.

Manually, the same flow looks like this:

```bash
C="docker compose -f test/docker/docker-compose.yml"
$C exec node-a gorgona genkeys
KEY=$($C exec -T node-a sh -c 'ls /etc/gorgona/*.pub | head -1 | xargs basename | sed s/.pub//')
$C exec -T node-a sh -c "cat /etc/gorgona/$KEY.key" > /tmp/k.key
for n in node-b node-c node-d node-e; do
    $C exec -T $n sh -c "cat > /etc/gorgona/$KEY.key" < /tmp/k.key
done
$C exec node-a sh -c "gorgona send \"\$(date -u '+%Y-%m-%d %H:%M:%S')\" \"\$(date -u -d '+1 day' '+%Y-%m-%d %H:%M:%S')\" 'hello over dns' '$KEY.pub'"
for n in node-b node-c node-d node-e; do
    $C exec $n sh -c "timeout 8 gorgona listen last 1 '$KEY'"
done
```

An alert sent from one node should come back on every other node.

## Chain hash consistency

`hash_check.sh` compares the hash chain of one key across all five nodes:
every alert ID must carry the same "Hash in the chain" everywhere.

```bash
./test/docker/hash_check.sh [KEY] [COUNT]   # default: newest key on node-a, last 20
```

## Storage coverage

node-e runs with `use_disk_db = true` and a named volume (`node-e-data` ->
`/var/lib/gorgona`), the other four nodes keep the in-memory path. Every
regression therefore exercises both storage modes, and any redeploy or restart
of node-e additionally verifies reload-from-disk: its chains must still match
the memory nodes in hash_check.

## Load test

`load_test.sh` pushes PAR alerts x COUNT senders from every node on one fresh
key, times the ingest, measures how fast a marker alert crosses the mesh and
then requires identical hash chains on all five nodes.

```bash
./test/docker/load_test.sh [PAR] [COUNT]   # defaults: 4 senders x 25 alerts per node
```

Run it on every significant server commit (chain, replication, storage,
concurrency), not only the quick delivery check.

## Split-brain (simulation of github discussion #15)

`partition_test.sh` isolates node-c from the docker network (the scripted
iptables isolation of the discussion, done with `docker network disconnect`
instead), sends diverging alerts on both sides of the partition, reconnects
and waits for chain healing. It then requires identical hashes on all nodes
and both messages visible on both former sides.

```bash
./test/docker/partition_test.sh   # takes a few minutes, exits non-zero on failure
```

## Cleanup

```bash
docker compose -f test/docker/docker-compose.yml down
```
