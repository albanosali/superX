"""Compares the diagnosis of the real cluster, of its bundle, and of the API that troubleshoot-live makes from the bundle."""

import json
import os
import signal
import subprocess
import sys
import tarfile
import time

BUNDLE = "/tmp/nkp-bundle.tar.gz"


def say(level, text):
    print(f"::{level}::" + text.replace("%", "%25").replace("\n", "%0A"))


def run(*command, **more):
    return subprocess.run(command, capture_output=True, text=True, **more)


def findings(report):
    return {(f["id"], f["kind"], f["namespace"] or "", f["name"]): f for f in report["findings"]}


def bundle(*options):
    started = time.time()
    answer = run("superx", "bundle", BUNDLE, "--no-dashboard", "-o", "json", "-q", *options, cwd="/tmp")
    if not answer.stdout:
        say("error", f"superx bundle {options}: {answer.stderr[-2500:]}")
        sys.exit(1)
    data = json.loads(answer.stdout)
    return data["overview"], next(iter(data["clusters"].values())), time.time() - started


failed = 0
with tarfile.open(BUNDLE) as tar:
    names = [m.name.split("/", 1)[1] for m in tar if "/" in m.name]
    tops = sorted({n.split("/")[0] for n in names})
    say("notice", f"{len(names)} files, folders: {tops}\nnode files: {[n for n in names if n.startswith('node-diagnostics')][:14]}")
real = json.load(open("/tmp/a.json"))
overview, direct, seconds = bundle("--engine", "direct")
_, live, live_seconds = bundle("--engine", "live")
after = findings(json.load(open("/tmp/a2.json")))
a, b, c = {k: f for k, f in findings(real).items() if k in after}, findings(direct), findings(live)  # what changed in between does not count
skipped = set(direct.get("notChecked") or direct.get("skipped") or {})
lost = {k for k in a if k not in b and k[0] not in skipped and a[k]["severity"] not in ("LOW", "INFO") and "Secret" not in a[k]["summary"]}
new = {k for k in b if k not in a and k not in after and k[0][:3] not in ("LOG", "BUN")}
say("notice", f"real cluster {len(a)} findings, bundle {len(b)} in {seconds:.1f}s, troubleshoot-live {len(c)} in {live_seconds:.0f}s\nnot checked in a bundle: {sorted(skipped)}\nonly in the real cluster: {sorted(lost)}\nonly in the bundle: {sorted(new)}")
if set(b) != set(c):
    say("error", f"direct and live differ. only direct: {sorted(set(b) - set(c))} only live: {sorted(set(c) - set(b))}")
    failed += 1
if lost:
    say("error", f"too much is missing: {sorted(lost)}")
    failed += 1
say("notice", "START HERE\n" + "\n".join(f"{x['severity']} {x['layer']} {x['id']} {x['target']} explains {x['explains']}: {x['summary'][:220]}\n   evidence {str(x['evidence'])[:420]}\n   fix {x['fix'][:1]}" for x in overview["start"][:16]))
say("notice", "chains\n" + "\n".join(f"{k[0]} {k[2]}/{k[3]} <- {[x['id'] + ' ' + x['target'] for x in f['causedBy']]}" for k, f in b.items() if f["causedBy"]))
for wanted in ("NODE-UNKNOWN", "FLUX-SOURCE", "FLUX-RELEASE", "CAPI-CLUSTER", "CAPI-INFRA", "LOG-PRISM-LOGIN", "POD-VOLUME-MOUNT", "NET-LB-PENDING"):
    if not any(k[0] == wanted for k in b):
        say("error", f"{wanted} was not found")
        failed += 1

# The dashboard with a kubeconfig for kubectl
process = subprocess.Popen(["superx", "bundle", BUNDLE, "--port", "8099", "--host", "127.0.0.1", "--no-auth", "-q"], cwd="/tmp", stdout=open("/tmp/serve.log", "w"), stderr=subprocess.STDOUT)
config = None
for _ in range(300):
    time.sleep(1)
    text = open("/tmp/serve.log").read()
    if "export KUBECONFIG=" in text:
        config = text.split("export KUBECONFIG=")[1].split()[0]
        break
    if "troubleshoot-live has stopped" in text:
        break
if config:
    env = {**os.environ, "KUBECONFIG": config}
    nodes = run("kubectl", "get", "nodes", env=env)
    log = run("kubectl", "-n", "kube-system", "logs", "-l", "component=etcd", "--tail", "2", env=env)
    say("notice" if "NotReady" in nodes.stdout and log.stdout else "error", f"kubectl on the bundle:\n{nodes.stdout}{nodes.stderr}\n{log.stdout[:400]}{log.stderr[:400]}")
    failed += not ("NotReady" in nodes.stdout and log.stdout)
else:
    say("error", "no kubeconfig: " + open("/tmp/serve.log").read()[-2500:])
    failed += 1
process.send_signal(signal.SIGINT)
process.wait(60)
time.sleep(1)
left = run("pgrep", "-fa", "etcd|kube-apiserver|troubleshoot-live").stdout
if left or config and os.path.exists(config):
    say("error", f"still there after the end: {left} {config}")
    failed += 1
sys.exit(1 if failed else 0)
