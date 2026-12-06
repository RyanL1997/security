#!/usr/bin/env python3
"""POC test harness for the QUERY_COMPLETED ActionFilter on nodeC.

Single-node security cluster, HTTPS :9210. Talks over basic auth with verify=False
(demo certs). Uses only the Python standard library. See poc-filter-results.md.
"""
import base64
import json
import os
import ssl
import time
import urllib.request
import urllib.error

# POC admin password: required, no default. Export before running the harness.
ADMIN_PW = os.environ.get("POC_ADMIN_PASSWORD")
if not ADMIN_PW:
    raise SystemExit("set POC_ADMIN_PASSWORD (POC admin password; no default)")

HOST = "https://127.0.0.1:9210"
_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE


def req(method, path, user="admin", pw=ADMIN_PW, body=None, headers=None, ctype="application/json"):
    url = HOST + path
    data = None
    if body is not None:
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
    r = urllib.request.Request(url, data=data, method=method)
    tok = base64.b64encode(f"{user}:{pw}".encode()).decode()
    r.add_header("Authorization", "Basic " + tok)
    if data is not None:
        r.add_header("Content-Type", ctype)
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    try:
        with urllib.request.urlopen(r, context=_CTX, timeout=120) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def ppl(query, user="admin", pw=ADMIN_PW, headers=None, fmt="jdbc"):
    return req("POST", f"/_plugins/_ppl?format={fmt}", user=user, pw=pw,
               body={"query": query}, headers=headers)


if __name__ == "__main__":
    import sys
    m, p = sys.argv[1], sys.argv[2]
    b = sys.argv[3] if len(sys.argv) > 3 else None
    s, t = req(m, p, body=b)
    print(s)
    print(t)
