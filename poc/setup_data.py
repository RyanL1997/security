#!/usr/bin/env python3
"""Create test indices on nodeC: wlmtest, wlm_owners, hot (heavy)."""
from harness import req
import json


def bulk(index, docs):
    lines = []
    for d in docs:
        lines.append(json.dumps({"index": {"_index": index}}))
        lines.append(json.dumps(d))
    body = "\n".join(lines) + "\n"
    s, t = req("POST", "/_bulk?refresh=true", body=body, ctype="application/x-ndjson")
    j = json.loads(t)
    print(index, "status", s, "errors", j.get("errors"))


# wlmtest: 1200 docs, host x10, status, latency
req("DELETE", "/wlmtest")
req("PUT", "/wlmtest", body={"settings": {"number_of_shards": 2, "number_of_replicas": 0}})
docs = []
for i in range(1200):
    docs.append({"host": f"host{i % 10}", "status": 200 if i % 7 else 500, "latency": (i % 50) + 1,
                 "@timestamp": "2026-12-01T00:00:00Z"})
bulk("wlmtest", docs)

# wlm_owners: 10 docs
req("DELETE", "/wlm_owners")
req("PUT", "/wlm_owners", body={"settings": {"number_of_shards": 1, "number_of_replicas": 0}})
bulk("wlm_owners", [{"host": f"host{i}", "owner": f"team{i % 3}"} for i in range(10)])

# hot: heavy index, 6000 docs, key k x20 for expensive joins
req("DELETE", "/hot")
req("PUT", "/hot", body={"settings": {"number_of_shards": 3, "number_of_replicas": 0}})
docs = []
for i in range(6000):
    docs.append({"k": f"k{i % 20}", "v": i, "payload": "x" * 40})
# chunk the bulk
for off in range(0, len(docs), 2000):
    bulk("hot", docs[off:off + 2000])

print(req("GET", "/_cat/indices?v")[1])
