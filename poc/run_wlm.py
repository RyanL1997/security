#!/usr/bin/env python3
"""WLM cases: admission rejection (concurrent load) and mid-flight cancellation."""
from harness import req, ppl
import json
import time
import threading

GID = "JqBrBAt4QEOqnPk1pNyW_g"  # wg-poc, cpu 0.001 enforced
BOOT_LOG = "/home/jiallian/workplace/wlm-audit-build/nodeC/boot.log"
OUT = "/home/jiallian/workplace/aws-related/.scratch/wlm-audit/poc-results-wlm.json"
results = {}


def count_qc():
    req("POST", "/security-auditlog-*/_refresh")
    body = {"query": {"term": {"audit_category.keyword": "QUERY_COMPLETED"}}, "size": 0, "track_total_hits": True}
    return json.loads(req("GET", "/security-auditlog-*/_search", body=body)[1])["hits"]["total"]["value"]


def recent_qc(n):
    body = {"query": {"term": {"audit_category.keyword": "QUERY_COMPLETED"}}, "size": n, "sort": [{"@timestamp": "desc"}]}
    return [h["_source"] for h in json.loads(req("GET", "/security-auditlog-*/_search", body=body)[1])["hits"]["hits"]]


def diag_lines(sub):
    try:
        with open(BOOT_LOG) as f:
            return [l.strip() for l in f if "QUERY_COMPLETED diag" in l and sub in l]
    except OSError:
        return []


def wlm_reject():
    n0 = count_qc()
    statuses = []
    lock = threading.Lock()

    def fire(i):
        s, _ = ppl(f"source=hot | stats avg(v) by k | head {i}", headers={"workloadGroupId": GID})
        with lock:
            statuses.append(s)

    threads = [threading.Thread(target=fire, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=120)
    time.sleep(3)
    n1 = count_qc()
    codes = {}
    for s in statuses:
        codes[s] = codes.get(s, 0) + 1
    recs = recent_qc(n1 - n0 if n1 > n0 else 25)
    rejected = [r for r in recs if (r.get("audit_request_failure_details") or {}).get("source") == "wlm"
                and (r.get("audit_request_failure_details") or {}).get("type") == "rejected"]
    results["wlm_reject"] = {
        "fired": len(statuses), "http_codes": codes, "qc_delta": n1 - n0,
        "rejected_record_count": len(rejected),
        "sample_rejected_record": rejected[0] if rejected else None,
        "diag_rejected": [d.split('] ', 2)[-1] for d in diag_lines("source=wlm type=rejected")][-3:],
    }
    print(f"[wlm_reject] codes={codes} qc_delta={n1-n0} rejected_records={len(rejected)}")


def wlm_cancel():
    n0 = count_qc()
    box = {}
    q = "source=hot | join left=a right=b ON a.k=b.k hot | join left=c right=d ON c.k=d.k hot | stats count() | head 7"

    def fire():
        box["http"], box["text"] = ppl(q, headers={"workloadGroupId": GID})

    th = threading.Thread(target=fire)
    th.start()
    th.join(timeout=120)
    time.sleep(3)
    n1 = count_qc()
    recs = recent_qc(3)
    rec = recs[0] if (n1 > n0 and recs) else None
    results["wlm_cancel"] = {
        "query": q, "http": box.get("http"), "qc_delta": n1 - n0, "record": rec,
        "resp_head": str(box.get("text"))[:240],
        "diag": [d.split('] ', 2)[-1] for d in diag_lines("wlm=CANCELLED")][-2:],
    }
    print(f"[wlm_cancel] http={box.get('http')} qc_delta={n1-n0} source={(rec or {}).get('audit_request_failure_details',{})}")


if __name__ == "__main__":
    import sys
    which = sys.argv[1] if len(sys.argv) > 1 else "all"
    if which in ("all", "reject"):
        wlm_reject()
    if which in ("all", "cancel"):
        wlm_cancel()
    with open(OUT, "w") as f:
        json.dump(results, f, indent=2)
    print("wrote", OUT)
