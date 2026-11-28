"""Example Bananalyst plugin (protocol bananalyst-plugin/1). Standard library only."""
import base64
import hashlib
import json
import sys
from datetime import datetime, timezone

request = json.loads(sys.stdin.readline())
for item in request["inputs"]:
    name = item["value"].strip(".").lower()
    labels = name.split(".")
    record = json.dumps({"input": name, "parents": [".".join(labels[i:]) for i in range(1, len(labels) - 1)]}).encode()
    ref = "e%d" % item["index"]
    print(json.dumps({
        "type": "evidence", "ref": ref, "title": "Parent domains of " + name,
        "media_type": "application/json",
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
        "data_base64": base64.b64encode(record).decode(),
        "sha256": hashlib.sha256(record).hexdigest(),
    }))
    child = {"input": item["index"]}
    for i in range(1, len(labels) - 1):
        parent = ".".join(labels[i:])
        print(json.dumps({
            "type": "entity", "kind": "domain", "value": parent,
            "links": [{"kind": "subdomain_of", "direction": "incoming", "to": child}],
            "evidence": [ref], "quote": name + " is under " + parent,
        }))
        child = {"kind": "domain", "value": parent}
print(json.dumps({"type": "done", "status": "ok"}))
