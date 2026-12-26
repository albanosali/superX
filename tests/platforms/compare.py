"""Asks superX if a route works, sends a real request, and compares. Prints annotations for GitHub Actions.

usage: compare.py EXPECTED_PLATFORM kind/name ...
"""

import json
import re
import subprocess
import sys


def run(*command):
    return subprocess.run(command, capture_output=True, text=True)


def say(level, text):
    text = text.replace("%", "%25").replace("\n", "%0A")
    print(f"::{level}::{text}")


def request(host, path, address, port):
    answer = run("curl", "-s", "-o", "/dev/null", "-m", "6", "-w", "%{http_code}", "--resolve", f"{host}:{port}:{address}", f"http://{host}:{port}{path}")
    return answer.stdout


def main():
    wanted, targets, failed = sys.argv[1], sys.argv[2:], 0
    check = run("superx", "validate", "-o", "json", "-q")
    if not check.stdout:
        say("error", f"validate printed nothing: {check.stderr[-1500:]}")
        return 1
    result = json.loads(check.stdout)
    lines = [f"{r['state']} {r['name']}: {r['text']}" + (f" [{'; '.join(r['details'][:4])}]" if r["details"] else "") for r in result["rows"]]
    say("notice" if result["ok"] else "error", f"{result['platformName']} {result['version']}\n" + "\n".join(lines))
    if not result["ok"] or result["platform"] != wanted:
        say("error", f"expected platform {wanted}, found {result['platform']}")
        failed += 1
    out = []
    for target in targets:
        answer = run("superx", "path", target, "-n", "superx-net", "-o", "json", "-q")
        if not answer.stdout:
            say("error", f"path {target}: {answer.stderr[-600:]}")
            failed += 1
            continue
        path = json.loads(answer.stdout)
        nodes = {n["id"]: n for n in path["nodes"]}
        for rule in (n for n in path["nodes"] if n["column"] == 2 and n["ref"] == path["ref"]):
            entry = next((e for e in path["edges"] if e["to"] == rule["id"]), None)
            reach, todo = False, [rule["id"]] if entry and entry["live"] else []
            while todo:
                here = todo.pop()
                reach = reach or nodes[here]["column"] == 4 and nodes[here]["state"] != "bad"
                todo += [e["to"] for e in path["edges"] if e["from"] == here and e["live"]]
            curl = next((t for t in path["tests"] if t.startswith("curl")), "")
            found = re.search(r":(\d+):([\d.]+) ", curl)
            port, address = found.groups() if found else ("80", ADDRESS)
            match = re.search(r"Host\(`([^`]+)`\)(?:.*PathPrefix\(`([^`]+)`\))?", rule["title"])
            host, way = (match.group(1), match.group(2) or "/") if match else re.match(r"([^/ ]+)(/\S*)?", rule["title"]).groups()
            code = request(host, way or "/", address, port)
            real = code == "200"
            if rule.get("fallback") and not reach:  # superX says: this rule is skipped, and another one answers
                other = next(e for e in path["edges"] if e["from"] == rule["fallback"])
                reach = other["live"] and "skipped, wrong application"
            same = real == bool(reach)
            failed += not same
            if not same:
                out.append(f"     superX said: {'; '.join(path['breaks'])}. Test: {curl}. Entry: {[(n['title'], n['facts']) for n in path['nodes'] if n['column'] < 2]}, "
                           f"{[e['label'] for e in path['edges'] if nodes[e['from']]['column'] == 0]}. Load balancers: "
                           + run("kubectl", "get", "services", "-A", "-o", "jsonpath={range .items[?(@.spec.type=='LoadBalancer')]}{.metadata.name} {.status.loadBalancer} {.spec.ports} {end}").stdout[:900])
            out.append(f"{'OK  ' if same else 'DIFF'} {target} {host}{way or '/'} superX={reach if isinstance(reach, str) else 'open' if reach else 'closed'} HTTP={code}")
    say("error" if any(x.startswith("DIFF") for x in out) else "notice", "superX compared with real requests\n" + "\n".join(out))
    if any("ingressroute" in t or "virtualservice" in t for t in targets):
        found = json.loads(run("superx", "scan", "-q", "-n", "superx-net", "--only", "NET-ROUTE-BACKEND", "-o", "json").stdout)["findings"]
        say("notice" if found else "error", "NET-ROUTE-BACKEND: " + "; ".join(f["summary"] for f in found))
        failed += not found
    return 1 if failed else 0


ADDRESS = next((i.get("ip", "") for s in json.loads(run("kubectl", "get", "services", "-A", "-o", "json").stdout)["items"]
                for i in s.get("status", {}).get("loadBalancer", {}).get("ingress") or []), "127.0.0.1")
if __name__ == "__main__":
    sys.exit(main())
