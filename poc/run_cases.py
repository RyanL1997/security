#!/usr/bin/env python3
"""Run the deterministic QUERY_COMPLETED cases and dump results as JSON.

Counts records per query by the delta of total QUERY_COMPLETED docs across the
case (queries run sequentially), and fetches the newest record for the shape.
"""
from harness import req, ppl
import json
import time
import threading

BOOT_LOG = "/home/jiallian/workplace/wlm-audit-build/nodeC/boot.log"
OUT = "/home/jiallian/workplace/aws-related/.scratch/wlm-audit/poc-results-raw.json"
results = {}


def refresh():
    req("POST", "/security-auditlog-*/_refresh")


def count_qc():
    refresh()
    body = {"query": {"term": {"audit_category.keyword": "QUERY_COMPLETED"}}, "size": 0, "track_total_hits": True}
    d = json.loads(req("GET", "/security-auditlog-*/_search", body=body)[1])
    return d["hits"]["total"]["value"]


def newest_qc():
    body = {"query": {"term": {"audit_category.keyword": "QUERY_COMPLETED"}}, "size": 1,
            "sort": [{"@timestamp": "desc"}]}
    d = json.loads(req("GET", "/security-auditlog-*/_search", body=body)[1])
    hits = d["hits"]["hits"]
    return hits[0]["_source"] if hits else None


def arrival_for(req_id):
    if not req_id:
        return None
    body = {"query": {"bool": {"must": [{"term": {"audit_request_id.keyword": req_id}},
                                        {"term": {"audit_category.keyword": "AUTHENTICATED"}}]}}, "size": 1}
    d = json.loads(req("GET", "/security-auditlog-*/_search", body=body)[1])
    hits = d["hits"]["hits"]
    return hits[0]["_source"].get("audit_request_id") if hits else None


def last_diag():
    try:
        with open(BOOT_LOG) as f:
            lines = [l for l in f if "QUERY_COMPLETED diag" in l]
        return lines[-1].strip() if lines else None
    except OSError:
        return None


def run_simple(name, query, user="admin", pw="AdminPass123", headers=None, fmt="jdbc"):
    n0 = count_qc()
    status, text = ppl(query, user=user, pw=pw, headers=headers, fmt=fmt)
    time.sleep(3)
    n1 = count_qc()
    rec = newest_qc() if n1 > n0 else None
    rid = rec.get("audit_request_id") if rec else None
    res = {
        "query": query, "user": user, "http": status, "qc_count": n1 - n0,
        "record": rec, "arrival_id_matches": (arrival_for(rid) == rid and rid is not None) if rec else None,
        "diag": last_diag() if (n1 > n0 and rec and rec.get("audit_request_result") == "failure") else None,
        "resp_head": text[:240],
    }
    results[name] = res
    print(f"[{name}] http={status} qc_records={n1-n0} result={rec.get('audit_request_result') if rec else None}")
    return res


def run_user_cancel(name):
    query = "source=hot | join left=a right=b ON a.k=b.k hot | join left=c right=d ON c.k=d.k hot | stats count() | head 1"
    n0 = count_qc()
    box = {}

    def fire():
        box["http"], box["text"] = ppl(query)

    th = threading.Thread(target=fire)
    th.start()
    time.sleep(4)
    # find the PPL task
    d = json.loads(req("GET", "/_tasks?actions=cluster:admin/opensearch/ppl&detailed=true")[1])
    task_id = None
    for node, nd in d.get("nodes", {}).items():
        for tid, task in nd.get("tasks", {}).items():
            task_id = tid
    cancel_status = None
    if task_id:
        cancel_status = req("POST", f"/_tasks/{task_id}/_cancel")[0]
    th.join(timeout=90)
    time.sleep(3)
    n1 = count_qc()
    rec = newest_qc() if n1 > n0 else None
    rid = rec.get("audit_request_id") if rec else None
    results[name] = {
        "query": query, "http": box.get("http"), "task_id": task_id, "cancel_http": cancel_status,
        "qc_count": n1 - n0, "record": rec,
        "arrival_id_matches": (arrival_for(rid) == rid and rid is not None) if rec else None,
        "diag": last_diag(), "resp_head": str(box.get("text"))[:240],
    }
    print(f"[{name}] query_http={box.get('http')} cancel_http={cancel_status} qc_records={n1-n0}")


def run_timeout(name):
    req("PUT", "/_cluster/settings", body={"transient": {"plugins.ppl.query.timeout": "1s"}})
    query = "source=hot | join left=a right=b ON a.k=b.k hot | join left=c right=d ON c.k=d.k hot | stats count() | head 1"
    res = run_simple(name, query)
    req("PUT", "/_cluster/settings", body={"transient": {"plugins.ppl.query.timeout": "300s"}})
    return res


if __name__ == "__main__":
    run_simple("success", "source=wlmtest | stats count() by host | head 900101",
               headers={"workloadGroupId": "client-grp-aaa"})
    run_simple("join", "source=wlmtest | join left=l right=r ON l.host=r.host wlm_owners | head 900102")
    run_simple("analysis_error", "source=wlmtest | where latency < 900103 | stats count() by nonexistent_field")
    run_simple("empty_fold", "source=wlmtest | where 1=2 | head 900104")
    run_simple("denial_ppl_no_index", "source=wlmtest | head 900105", user="pplprobe", pw="PplPass123")
    run_simple("denial_no_ppl_perm", "source=wlmtest | head 900106", user="noppl", pw="NopplPass123")
    run_timeout("timeout")
    run_user_cancel("user_cancel")

    with open(OUT, "w") as f:
        json.dump(results, f, indent=2)
    print("wrote", OUT)
