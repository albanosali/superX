from __future__ import annotations

import re

from ..models import Finding, Severity, key
from ..util import (
    condition,
    duration,
    human,
    is_control_plane,
    is_finished,
    labels,
    matches,
    node_usage,
    pod_events,
    pod_key,
    pod_requests,
    quantity,
    short,
    workload_of,
)
from . import check
from .nodes import broken_nodes, node_key

GRACE = 60  # seconds before a slow start counts as a problem
RECENT = 24 * 3600
RESTART_LIMIT = 5

EXIT_CODES = {
    0: "The process finished without an error. A Deployment expects a process that never ends, so the kubelet starts it again.",
    1: "General application error. The reason is in the log.",
    2: "Usually wrong arguments, or an error in a shell script.",
    126: "The command was found but cannot be executed. Check the file permissions.",
    127: "Command not found. Check `command` and `args`, and that the program is in the image.",
    128: "The container could not be started, or the program used a wrong exit code.",
    134: "The program aborted itself (SIGABRT), for example after a failed assertion.",
    137: "The process was killed (SIGKILL): out of memory, a failed liveness probe, or it did not stop in time.",
    139: "Memory access error (SIGSEGV). This is a bug in the program, or the image does not fit the CPU type.",
    143: "The process was asked to stop (SIGTERM), for example by a failed liveness probe.",
}


def base(c, pod) -> tuple:
    kind, name = workload_of(c, pod)
    return kind, pod["metadata"].get("namespace"), name


def pod_vars(pod, container=None) -> dict:
    return {"pod": pod["metadata"]["name"], "container": container, "node": pod["spec"].get("nodeName")}


def set_image(kind, ns, name, container) -> str:
    if kind in ("Deployment", "StatefulSet", "DaemonSet"):
        return f"`kubectl -n {ns} set image {kind.lower()}/{name} {container}=<correct-image>`"
    if kind not in ("Pod", "Job", "CronJob", "ReplicaSet"):
        return f"change the image in the {kind} object, because its operator creates the Pods"
    return "change `image` in your manifest, delete the Pod and apply the manifest again"


def edit(kind, ns, name) -> str:
    if kind in ("Deployment", "StatefulSet", "DaemonSet"):
        return f"`kubectl -n {ns} edit {kind.lower()} {name}`"
    if kind not in ("Pod", "Job", "CronJob", "ReplicaSet"):
        return f"change the settings in the {kind} object {name}, because its operator creates the Pods"
    return f"change your manifest and create the {kind} again (most fields of a {kind} cannot be changed)"


# ------------------------------------------------------------------ containers
@check("POD-CRASHLOOP", "POD-LIVENESS", "POD-OOM", "POD-IMAGE-PULL", "POD-CONFIG-ERROR", "POD-START-ERROR",
       "POD-INIT", "POD-RESTARTS", "POD-NOT-READY", needs=["pods"])
def containers(c):
    sick_nodes = broken_nodes(c)
    for pod in c.list("pods"):
        status = pod.get("status") or {}
        if is_control_plane(pod) or is_finished(pod) or pod["metadata"].get("deletionTimestamp"):
            continue
        if pod["spec"].get("nodeName") in sick_nodes:
            continue  # the state on a dead node is old, the node finding explains it
        specs = {s["name"]: s for s in (pod["spec"].get("initContainers") or []) + pod["spec"]["containers"]}
        found = False
        for state in status.get("initContainerStatuses") or []:
            sidecar = specs.get(state["name"], {}).get("restartPolicy") == "Always"
            finding = container_problem(c, pod, state, specs.get(state["name"], {}), init=not sidecar)
            if finding:
                found = True
                yield finding
        for state in status.get("containerStatuses") or []:
            finding = container_problem(c, pod, state, specs.get(state["name"], {}))
            if finding:
                found = True
                yield finding
        if not found:
            yield from not_ready(c, pod)


def container_problem(c, pod, state, spec, init=False):
    kind, ns, name = base(c, pod)
    container = state["name"]
    waiting = (state.get("state") or {}).get("waiting") or {}
    ended = (state.get("state") or {}).get("terminated") or {}
    last = (state.get("lastState") or {}).get("terminated") or {}
    reason = waiting.get("reason", "")
    restarts = state.get("restartCount", 0)
    failure = ended or last
    where = f"init container {container}" if init else f"container {container}"

    def finding(check_id, summary, evidence, fix=(), group="", log=False, severity=None, general=True, depends=()):
        return Finding(check_id, kind, ns, name, summary, evidence=evidence, fix=list(fix), affected=[pod_key(pod)],
                       variables=pod_vars(pod, container), group=f"{container}|{group}", severity=severity,
                       log_from=(ns, pod["metadata"]["name"], container) if log else None, general_fix=general,
                       depends=list(depends))

    if reason in ("ImagePullBackOff", "ErrImagePull", "InvalidImageName", "ErrImageNeverPull", "ImageInspectError",
                  "RegistryUnavailable", "SignatureValidationFailed"):
        events = pod_events(c, pod, "Failed")
        detail = next((e["message"] for e in events if "ailed to pull" in e.get("message", "")
                       and spec.get("image", "\0") in e["message"]), waiting.get("message", ""))
        what, fix = image_problem(reason, detail, set_image(kind, ns, name, container), ns)
        return finding("POD-IMAGE-PULL", f"The image {spec.get('image')} cannot be pulled: {what}.",
                       [f"{where}: {reason}", f"message: {detail}"], fix, spec.get("image", ""))

    if reason == "CreateContainerConfigError":
        message = waiting.get("message", "")
        what, fix, missing = config_problem(message, ns, edit(kind, ns, name))
        return finding("POD-CONFIG-ERROR", what, [f"{where}: {reason}", f"message: {message}"], fix, message,
                       depends=missing)

    start_failed = failure.get("reason") in ("StartError", "ContainerCannotRun")
    if reason in ("RunContainerError", "CreateContainerError", "PostStartHookError") or start_failed:
        message = failure.get("message") if start_failed else waiting.get("message", "")
        return finding("POD-START-ERROR", f"The {where} cannot be started.",
                       [f"{where}: {reason or failure.get('reason')}, {restarts} restarts", f"message: {message}"],
                       start_fix(message or "", edit(kind, ns, name)), "start")

    crashed = bool(failure) and (reason == "CrashLoopBackOff" or (ended and restarts > 0) or
                                 (ended and ended.get("exitCode")))
    recent = bool(last) and c.age(last.get("finishedAt")) < RECENT
    code = failure.get("exitCode")
    evidence = [f"{where}: {reason or ended.get('reason') or 'Running'}, {restarts} restarts",
                f"last exit code: {code} ({failure.get('reason')}), {duration(c.age(failure.get('finishedAt')))} ago"
                if failure else ""]

    if failure.get("reason") == "OOMKilled" and (crashed or recent):
        limit = ((spec.get("resources") or {}).get("limits") or {}).get("memory")
        evidence.append(f"memory limit: {limit or 'none, so the node itself had no memory left'}")
        fix = [oom_fix(kind, ns, name, container, limit)]
        return finding("POD-OOM", f"The {where} was killed because it used too much memory.", evidence, fix,
                       "oom", log=True, severity=None if crashed else Severity.MEDIUM)

    if init and (crashed or (ended and ended.get("exitCode"))):
        evidence.append(f"meaning: {EXIT_CODES[code]}" if code in EXIT_CODES else "")
        return finding("POD-INIT", f"The {where} stops with exit code {code}, so the Pod cannot start.", evidence,
                       log=True, group=str(code))
    if init:
        return None

    probe = probe_failure(c, pod, container)
    if probe and (crashed or (restarts and recent)):
        evidence.append(f"event: {probe}")
        evidence.append(f"probe: {describe_probe(spec.get('livenessProbe') or spec.get('startupProbe'))}")
        return finding("POD-LIVENESS", f"The kubelet restarts the {where}, because its health probe fails.", evidence,
                       probe_fix(probe, spec, "livenessProbe") + [f"To change the probe: {edit(kind, ns, name)}."],
                       "probe", log=True)

    if crashed and (code or reason == "CrashLoopBackOff"):
        evidence.append(f"meaning: {EXIT_CODES[code]}" if code in EXIT_CODES else "")
        fix = []
        if code == 0:
            fix = ["The program ends by itself. Run it as a Job, or start a process that keeps running."]
        return finding("POD-CRASHLOOP", f"The {where} keeps stopping with exit code {code}.", evidence, fix,
                       str(code), log=True)

    if restarts >= RESTART_LIMIT and recent:
        evidence.append(f"meaning: {EXIT_CODES[code]}" if code in EXIT_CODES else "")
        return finding("POD-RESTARTS", f"The {where} has restarted {restarts} times.", evidence, group=str(code), log=True)
    return None


def image_problem(reason, message, change, ns) -> tuple:
    low = message.lower()
    login = (f"For a private registry create a pull secret: `kubectl -n {ns} create secret docker-registry regcred "
             "--docker-server=<registry> --docker-username=<user> --docker-password=<token>`, and add "
             "`imagePullSecrets: [{name: regcred}]` to the Pod template.")
    rename = f"Correct the image name or tag: {change}."
    rules = [
        (reason == "InvalidImageName", "the name is not valid", [rename]),
        (reason == "ErrImageNeverPull", "imagePullPolicy is Never and the image is not on the node",
         ["Load the image onto the node (kind: `kind load docker-image <image> --name <cluster>`), "
          "or set imagePullPolicy to IfNotPresent."]),
        ("toomanyrequests" in low or "429" in low, "the registry limits the number of pulls",
         ["Wait, log in to the registry to get a higher limit, or use a registry mirror.", login]),
        (any(x in low for x in ("no such host", "server misbehaving", "name resolution")),
         "the node cannot resolve the name of the registry",
         [f"Check the registry name for a typing error. If it is wrong: {change}.",
          "If the name is right, test the DNS of the node with `getent hosts <registry>`. The node uses its own "
          "/etc/resolv.conf and not CoreDNS."]),
        ("x509" in low or "certificate" in low, "the node does not trust the certificate of the registry",
         ["Install the CA of the registry on each node, for containerd in /etc/containerd/certs.d/<registry>/."]),
        (any(x in low for x in ("unauthorized", "authentication required", "authorization failed", "denied", "403 forbidden")),
         "the registry refuses access. The image is private, or it does not exist",
         ["Many registries give this answer also for a wrong name, so check the name first.", login]),
        (any(x in low for x in ("no match for platform", "no matching manifest")),
         "there is no build for the CPU type of this node",
         ["Build the image for the CPU type of the node: `docker buildx build --platform linux/amd64,linux/arm64 ...`."]),
        (any(x in low for x in ("not found", "manifest unknown", "does not exist")), "this image or tag does not exist",
         [rename, "If you built it locally for kind: `kind load docker-image <image> --name <cluster>`."]),
        (any(x in low for x in ("timeout", "deadline exceeded", "connection refused", "unreachable", "connection reset", "eof")),
         "the node has no connection to the registry",
         ["Test from the node with `sudo crictl pull <image>`. Check the firewall, and the proxy settings of containerd."]),
    ]
    for hit, what, fix in rules:
        if hit:
            return what, fix
    return "the reason is in the message below", [rename, login]


def config_problem(message, ns, change) -> tuple:
    match = re.search(r"couldn't find key (\S+) in (ConfigMap|Secret) (\S+)", message)
    if match:
        name, kind, full = match.groups()
        obj = full.split("/")[-1]
        return (f"The {kind} {obj} has no key {name}.",
                [f"List the keys that exist: `kubectl -n {ns} describe {kind.lower()} {obj}`.",
                 f"Add the key {name} to the {kind}, or correct the key name: {change}."], [])
    match = re.search(r'(configmap|secret) "([^"]+)" not found', message)
    if match:
        kind, name = match.groups()
        proper = {"configmap": "ConfigMap", "secret": "Secret"}[kind]
        create = "configmap" if kind == "configmap" else "secret generic"
        return (f"The {proper} {name} does not exist in the namespace {ns}.",
                [f"Create it: `kubectl -n {ns} create {create} {name} --from-literal=<key>=<value>`, "
                 "or apply the manifest that contains it. The Pod then starts by itself.",
                 f"If the name is wrong: {change}."], [])
    if "runAsNonRoot" in message or "non-root" in message:
        return ("The Pod must not run as root (runAsNonRoot), but the image runs as root or does not say which user it uses.",
                ["Set `runAsUser` to a number that is not 0, for example 1000, and check that the application may write to its folders.",
                 "Better: add `USER 1000` to the Dockerfile."], [])
    return "The kubelet cannot build the container configuration.", [f"Correct what the message names: {change}."], []


def start_fix(message, change) -> list:
    low = message.lower()
    match = re.search(r'exec: "([^"]+)"', message)
    program = match.group(1) if match else "the program"
    if "no such file or directory" in low or "executable file not found" in low:
        return [f"{program} does not exist in the image. Correct or remove `command`: {change}.",
                "If the file is there, it may be a script whose first line names a shell that the image does not have."]
    if "permission denied" in low:
        return [f"{program} is not executable. Add `RUN chmod +x {program}` to the Dockerfile."]
    if "exec format error" in low:
        return ["The program was built for another CPU type. Build the image for the CPU type of the node."]
    if "is not a directory" in low or "not a directory" in low:
        return ["A volume mounts a file over a folder, or a folder over a file. Use `subPath` to mount one single file."]
    return [f"Correct what the message names: {change}."]


def oom_fix(kind, ns, name, container, limit) -> str:
    if not limit:
        return ("The container has no memory limit, so the node ran out of memory. Set a memory request and a limit on this "
                "and on the other large Pods of the node.")
    double = human("memory", quantity(limit) * 2)
    if kind in ("Deployment", "StatefulSet", "DaemonSet"):
        return (f"Give it more memory and watch the real usage: `kubectl -n {ns} set resources {kind.lower()} {name} "
                f"-c {container} --limits=memory={double} --requests=memory={limit}`. {double} is only a first try "
                "(twice the current limit).")
    return f"Raise the memory limit in the manifest (now {limit}, try {double} first) and create the {kind} again."


def probe_failure(c, pod, container):
    for event in pod_events(c, pod, "Unhealthy"):
        path = (event.get("involvedObject") or {}).get("fieldPath", "")
        if container in path and re.match(r"(Liveness|Startup) probe", event.get("message", "")):
            return event["message"]
    return None


def describe_probe(probe) -> str:
    if not probe:
        return "not set"
    for how, text in (("httpGet", lambda h: f"HTTP GET {h.get('path', '/')} on port {h.get('port')}"),
                      ("tcpSocket", lambda h: f"TCP connection to port {h.get('port')}"),
                      ("exec", lambda h: f"command {' '.join(h.get('command') or [])}"),
                      ("grpc", lambda h: f"gRPC on port {h.get('port')}")):
        if how in probe:
            return (f"{text(probe[how])}, every {probe.get('periodSeconds', 10)}s, timeout {probe.get('timeoutSeconds', 1)}s, "
                    f"{probe.get('failureThreshold', 3)} failures allowed")
    return "unknown type"


def probe_fix(message, spec, name) -> list:
    low = message.lower()
    probe = spec.get(name) or spec.get("startupProbe") or {}
    port = next((probe[h].get("port") for h in ("httpGet", "tcpSocket", "grpc") if h in probe), None)
    declared = [p.get("containerPort") for p in spec.get("ports") or []] + [p.get("name") for p in spec.get("ports") or []]
    if "connection refused" in low:
        fix = [f"Nothing listens on port {port} of the Pod IP."]
        if declared and port not in declared:
            fix[0] += f" The container declares port {short([p for p in declared if isinstance(p, int)])}, so the probe port is probably wrong."
        else:
            fix[0] += " Check that the application listens on 0.0.0.0 and not only on 127.0.0.1, and that it starts fast enough."
        return fix
    status = re.search(r"statuscode: (\d+)", low)
    if status:
        code = status.group(1)
        if code == "404":
            return ["The path of the probe does not exist in the application (HTTP 404). Correct the path."]
        if code in ("401", "403"):
            return [f"The health path needs a login (HTTP {code}). Use a path without login."]
        return [f"The application answers with HTTP {code}. Read its log. A dependency is often missing."]
    if "deadline exceeded" in low or "timeout" in low:
        return [f"The application did not answer within {probe.get('timeoutSeconds', 1)}s. Raise timeoutSeconds, "
                "or find out why it is slow (a low CPU limit is a common reason)."]
    return []


def not_ready(c, pod):
    ready = condition(pod, "Ready")
    phase = (pod.get("status") or {}).get("phase")
    if phase != "Running" or ready.get("status") != "False" or c.age(ready.get("lastTransitionTime")) < GRACE:
        return
    kind, ns, name = base(c, pod)
    specs = {s["name"]: s for s in pod["spec"]["containers"]}
    waiting = [s["name"] for s in pod["status"].get("containerStatuses") or [] if not s.get("ready")]
    if not waiting:
        gates = [g.get("conditionType") for g in pod["spec"].get("readinessGates") or []]
        yield Finding("POD-NOT-READY", kind, ns, name, "All containers are ready, but the Pod is not.",
                      evidence=[f"{ready.get('reason')}: {ready.get('message')}", f"readiness gates: {short(gates) or 'none'}"],
                      affected=[pod_key(pod)], variables=pod_vars(pod))
        return
    container = waiting[0]
    message = next((e["message"] for e in pod_events(c, pod, "Unhealthy")
                    if e.get("message", "").startswith(("Readiness", "Startup"))), "")
    probe = specs.get(container, {}).get("readinessProbe")
    yield Finding(
        "POD-NOT-READY", kind, ns, name,
        f"The container {container} runs but has not been Ready for {duration(c.age(ready.get('lastTransitionTime')))}.",
        evidence=[f"probe: {describe_probe(probe)}", f"event: {message}" if message else ""],
        fix=probe_fix(message, specs.get(container, {}), "readinessProbe"), affected=[pod_key(pod)],
        variables=pod_vars(pod, container), group=container, log_from=(ns, pod["metadata"]["name"], container))


# ------------------------------------------------------------------ scheduling
@check("POD-UNSCHEDULABLE", "POD-NO-SCHEDULER", "POD-GATED", needs=["pods"])
def scheduling(c):
    for pod in c.list("pods"):
        if (pod.get("status") or {}).get("phase") != "Pending" or pod["spec"].get("nodeName") \
                or pod["metadata"].get("deletionTimestamp"):
            continue
        kind, ns, name = base(c, pod)
        state = condition(pod, "PodScheduled")
        common = {"affected": [pod_key(pod)], "variables": pod_vars(pod)}
        if state.get("reason") == "SchedulingGated":
            yield Finding("POD-GATED", kind, ns, name, "The Pod waits until its scheduling gate is removed.",
                          evidence=[f"gates: {short(g['name'] for g in pod['spec'].get('schedulingGates') or [])}"], **common)
        elif not state:
            age = c.age(pod["metadata"].get("creationTimestamp"))
            if age > GRACE:
                scheduler = pod["spec"].get("schedulerName", "default-scheduler")
                fix = [] if scheduler == "default-scheduler" else [
                    f"The Pod asks for the scheduler {scheduler}. Check that it is installed and runs, or remove schedulerName: {edit(kind, ns, name)}."]
                yield Finding("POD-NO-SCHEDULER", kind, ns, name, f"No scheduler has looked at the Pod for {duration(age)}.",
                              evidence=[f"schedulerName: {scheduler}"], fix=fix,
                              depends=[key("Lease", "kube-system", "kube-scheduler")] if scheduler == "default-scheduler" else [],
                              **common)
        elif state.get("status") == "False":
            message = state.get("message", "")
            # Only the first part of the message is about the nodes, the rest is about preemption.
            nodes_part = re.split(r"\.? (?:no new claims|preemption:)", message)[0].rstrip(" .")
            evidence, fix, depends = scheduler_reasons(c, pod, message, edit(kind, ns, name))
            yield Finding("POD-UNSCHEDULABLE", kind, ns, name, "No node fits this Pod.",
                          evidence=[f"scheduler: {nodes_part}", *evidence], fix=fix,
                          depends=depends, group=re.sub(r"\d+", "", message), **common)


def scheduler_reasons(c, pod, message, change) -> tuple:
    """Turn the message of the scheduler into evidence, repair steps and possible root causes."""
    evidence, fix, depends = [], [], []
    ns, low = pod["metadata"].get("namespace"), message.lower()
    nodes = c.list("nodes")
    requests = pod_requests(pod)

    for resource in dict.fromkeys(re.findall(r"Insufficient ([\w./-]*\w)", message)):
        want = requests.get(resource, 0)
        if nodes and not c.meta.get("namespaces"):
            sizes = {n["metadata"]["name"]: quantity((n["status"].get("allocatable") or {}).get(resource)) for n in nodes}
            usage = node_usage(c)
            free = {n: size - usage.get(n, {}).get(resource, 0) for n, size in sizes.items()}
            best, largest = max(free, key=free.get), max(sizes.values())
            evidence.append(f"{resource}: the Pod requests {human(resource, want)}, the most free node ({best}) has "
                            f"{human(resource, max(free[best], 0))}, the largest node offers {human(resource, largest)} in total")
            if want > largest:
                fix.append(f"No node is large enough for {human(resource, want)} {'' if resource == 'cpu' else resource}".rstrip()
                           + f", not even an empty one. Lower the request: {change}. Or add a larger node.")
                continue
        fix.append(f"Free some {resource}: lower the request of this Pod, scale down other workloads, or add a node.")

    if "node affinity/selector" in low or "node selector" in low:
        selector = pod["spec"].get("nodeSelector") or {}
        for name, value in selector.items():
            have = sorted({(n["metadata"].get("labels") or {}).get(name) for n in nodes} - {None})
            if nodes and value not in have:
                evidence.append(f"nodeSelector {name}={value}: no node has it"
                                + (f", values in use: {short(have)}" if have else ", and no node has the label " + name))
                fix.append(f"Label a node that fits: `kubectl label node <node> {name}={value}`. Or correct the nodeSelector: {change}.")
        if not fix or not selector:
            fix.append(f"Compare the nodeAffinity of the Pod with `kubectl get nodes --show-labels`, then correct it: {change}.")

    for taint, value in dict.fromkeys(re.findall(r"untolerated taint\(?s?\)? \{([^:}]+):? ?([^}]*)\}", message)):
        evidence.append(f"taint without a toleration: {taint}{'=' + value.strip() if value.strip() else ''}")
        if taint.startswith("node.kubernetes.io/"):
            fix.append(f"Kubernetes sets the taint {taint} by itself when a node has a problem. Repair the node, do not remove the taint.")
            depends += [k for n in nodes for k in node_key(n["metadata"]["name"])]
        elif "control-plane" in taint:
            fix.append("Only control plane nodes are left, and they are reserved. Add a worker node. On a one-node lab you can allow Pods: "
                       "`kubectl taint nodes --all node-role.kubernetes.io/control-plane-`.")
        else:
            fix.append(f"Add a toleration for {taint} to the Pod if it may run there, or remove the taint: `kubectl taint nodes <node> {taint}-`.")
    if "taint" in low and not any("taint" in f for f in fix):
        fix.append("Look at the taints with `kubectl describe nodes | grep Taints`, and add a toleration if the Pod may run there.")

    if "persistentvolumeclaim" in low or "volume node affinity" in low:
        claims = [v["persistentVolumeClaim"]["claimName"] for v in pod["spec"].get("volumes") or [] if v.get("persistentVolumeClaim")]
        depends += [key("PersistentVolumeClaim", ns, claim) for claim in claims]
        for claim in claims:
            found = c.get("persistentvolumeclaims", ns, claim)
            if c.has("persistentvolumeclaims") and not found:
                evidence.append(f"the PVC {claim} does not exist")
                fix.append(f"Create the PVC {claim} in the namespace {ns}, or correct claimName.")
            elif found and (found.get("status") or {}).get("phase") != "Bound":
                evidence.append(f"the PVC {claim} is {found['status'].get('phase')}")
                fix.append(f"Repair the PVC {claim} first. Look at `kubectl -n {ns} describe pvc {claim}`.")
        if "volume node affinity" in low:
            fix.append("The disk of the Pod exists only on another node or in another zone. Free capacity on that node or in that zone.")
    if "anti-affinity" in low:
        fix.append("The Pod refuses to share a node with similar Pods. Add nodes, use fewer replicas, or change the rule to "
                   "preferredDuringSchedulingIgnoredDuringExecution.")
    if "topology spread" in low:
        fix.append("The topologySpreadConstraints cannot be met. Add nodes in the missing zone, or set whenUnsatisfiable to ScheduleAnyway.")
    if "free ports" in low:
        fix.append("The hostPort is already used on every node. Remove hostPort and use a Service.")
    if "too many pods" in low:
        fix.append("The nodes have reached their maximum number of Pods. Add a node or raise maxPods in the kubelet configuration.")
    if "were unschedulable" in low:
        fix.append("Nodes are cordoned. If maintenance is finished: `kubectl uncordon <node>`.")
        depends += [k for n in nodes if n["spec"].get("unschedulable") for k in node_key(n["metadata"]["name"])]
    if "no nodes available" in low:
        fix.append("The cluster has no nodes. Join a worker node.")
    return evidence, fix or [f"Read the message of the scheduler, then correct the Pod: {change}."], depends


# ------------------------------------------------------------------ start on the node
@check("POD-SANDBOX", "POD-VOLUME-MOUNT", "POD-CREATING-STUCK", needs=["pods"])
def creating(c):
    sick_nodes = broken_nodes(c)
    for pod in c.list("pods"):
        node = pod["spec"].get("nodeName")
        status = pod.get("status") or {}
        if status.get("phase") != "Pending" or not node or node in sick_nodes or is_control_plane(pod) \
                or pod["metadata"].get("deletionTimestamp"):
            continue
        states = (status.get("initContainerStatuses") or []) + (status.get("containerStatuses") or [])
        reasons = {((s.get("state") or {}).get("waiting") or {}).get("reason") for s in states}
        started = any((s.get("state") or {}).get("running") or (s.get("state") or {}).get("terminated")
                      or s.get("restartCount") for s in states)
        age = c.age(condition(pod, "PodScheduled").get("lastTransitionTime"))
        if started or not reasons <= {"ContainerCreating", "PodInitializing", None} or age < GRACE:
            continue
        kind, ns, name = base(c, pod)
        common = {"affected": [pod_key(pod)], "variables": pod_vars(pod), "depends": node_key(node)}
        mounts = pod_events(c, pod, "FailedMount", "FailedAttachVolume", "FailedMapVolume")
        sandbox = pod_events(c, pod, "FailedCreatePodSandBox")
        if mounts:
            message = next((e["message"] for e in mounts if "not found" in e["message"]), mounts[0]["message"])
            what, fix = mount_problem(message, ns, edit(kind, ns, name))
            yield Finding("POD-VOLUME-MOUNT", kind, ns, name, what, evidence=[f"event: {message}"], fix=fix,
                          group=what, **common)
        elif sandbox:
            message = sandbox[0]["message"]
            what, fix = sandbox_problem(message, node)
            yield Finding("POD-SANDBOX", kind, ns, name, f"The kubelet on {node} cannot create the Pod sandbox: {what}.",
                          evidence=[f"event: {message}"], fix=fix, group=what, **common)
        elif age > 5 * GRACE:
            pulling = pod_events(c, pod, "Pulling")
            yield Finding("POD-CREATING-STUCK", kind, ns, name, f"The containers have not started for {duration(age)}.",
                          evidence=[f"event: {pulling[0]['message']}" if pulling else ""], **common)


def mount_problem(message, ns, change) -> tuple:
    match = re.search(r'(configmap|secret) "([^"]+)" not found', message)
    if match:
        kind, name = match.groups()
        proper = {"configmap": "ConfigMap", "secret": "Secret"}[kind]
        if kind == "secret":
            create = (f"`kubectl -n {ns} create secret generic {name} --from-file=<file>` "
                      f"(for a certificate: `kubectl -n {ns} create secret tls {name} --cert=<file> --key=<file>`)")
        else:
            create = f"`kubectl -n {ns} create configmap {name} --from-file=<file>`"
        return (f"The volume needs the {proper} {name}, which does not exist in the namespace {ns}.",
                [f"Create it: {create}. The kubelet tries again by itself.", f"If the name is wrong: {change}."])
    if "references non-existent" in message and "key" in message:
        return ("The volume names a key that the ConfigMap or Secret does not have.",
                [f"Correct the `items` of the volume, or add the key: {change}."])
    low = message.lower()
    if "multi-attach" in low:
        return ("The disk is still attached to another node.",
                ["A ReadWriteOnce disk can be used by one node only. Delete the old Pod, or wait until its node has released the disk.",
                 "For a Deployment with such a disk, use the update strategy Recreate and not RollingUpdate."])
    if "csi" in low and ("not found in the list" in low or "no such file" in low):
        return ("The CSI driver does not run on this node.",
                ["Check the CSI DaemonSet: `kubectl get daemonset,pods -A -o wide | grep -i csi`."])
    if "nfs" in low or "mount.nfs" in low:
        return ("The NFS volume cannot be mounted.",
                ["Install the NFS client on the node (nfs-common or nfs-utils), and check the server address and the export path."])
    return "A volume of the Pod cannot be mounted.", [f"Correct what the event names: {change}."]


def sandbox_problem(message, node) -> tuple:
    low = message.lower()
    if "no ip addresses available" in low or "failed to allocate for range" in low or "ipam" in low:
        return "there is no free IP address", [
            f"The Pod address range of the node is used up. Count the Pods: `kubectl get pods -A --field-selector spec.nodeName={node} | wc -l`.",
            "With the host-local plugin, addresses of dead Pods can stay in /var/lib/cni/networks. Restart the CNI Pod of the node, "
            "or use a larger Pod range."]
    if "containerd.sock" in low or "crio.sock" in low:
        return "the container runtime does not answer", [
            "On the node run `sudo systemctl status containerd` and `sudo systemctl restart containerd`."]
    if "cni" in low or "network" in low and "plugin" in low:
        return "the CNI plugin failed", [
            f"Look at the CNI Pod on this node: `kubectl get pods -A -o wide --field-selector spec.nodeName={node}`, and read its log.",
            "If a CNI was removed or replaced, delete its old file in /etc/cni/net.d on the node. The first file in the folder is used."]
    if "runc" in low or "oci runtime" in low or "cgroup" in low:
        return "the low-level runtime (runc) failed", [
            "The problem is on the node and not in your Pod. Check that containerd and the kubelet use the same cgroup driver "
            "(SystemdCgroup in /etc/containerd/config.toml, cgroupDriver in the kubelet configuration).",
            "Read the runtime log on the node: `sudo journalctl -u containerd --since '15 min ago'`."]
    if "pause" in low or "sandbox image" in low:
        return "the pause image cannot be pulled", ["Check that the node can reach registry.k8s.io, or set a mirror in the containerd configuration."]
    return "the reason is in the event", ["Read the kubelet and containerd logs on the node."]


# ------------------------------------------------------------------ end of life
@check("POD-TERMINATING", needs=["pods"])
def terminating(c):
    for pod in c.list("pods"):
        # deletionTimestamp already includes the grace period
        overdue = c.age(pod["metadata"].get("deletionTimestamp"))
        if overdue < 2 * GRACE:
            continue
        kind, ns, name = base(c, pod)
        node = pod["spec"].get("nodeName")
        finalizers = pod["metadata"].get("finalizers") or []
        fix = []
        if node and c.has("nodes") and not c.get("nodes", None, node):
            fix = [f"The node {node} no longer exists, so nobody can confirm the stop. The Pod garbage collector normally removes the Pod "
                   "after a short time. Check that kube-controller-manager runs."]
        elif finalizers:
            fix = [f"The Pod waits for the finalizer {short(finalizers)}. Find the controller that owns it and repair it."]
        yield Finding("POD-TERMINATING", kind, ns, name, f"The Pod should have been gone {duration(overdue)} ago.",
                      evidence=[f"node: {node}", f"finalizers: {short(finalizers)}" if finalizers else ""], fix=fix,
                      affected=[pod_key(pod)], variables=pod_vars(pod), depends=node_key(node))


@check("POD-EVICTED", "POD-FAILED", needs=["pods"])
def failed(c):
    for pod in c.list("pods"):
        status = pod.get("status") or {}
        if status.get("phase") != "Failed" or pod["metadata"].get("deletionTimestamp"):
            continue
        kind, ns, name = base(c, pod)
        if kind in ("Job", "CronJob"):
            continue  # WORK-JOB-FAILED reports the Job
        reason = status.get("reason", "")
        common = {"affected": [pod_key(pod)], "variables": pod_vars(pod), "group": reason}
        if reason == "Evicted":
            yield Finding("POD-EVICTED", kind, ns, name, "The kubelet evicted Pods of this workload.",
                          evidence=[f"message: {status.get('message')}"], depends=node_key(pod["spec"].get("nodeName")), **common)
            continue
        ended = [(s["name"], s["state"]["terminated"]) for s in status.get("containerStatuses") or []
                 if (s.get("state") or {}).get("terminated")]
        bad = [(n, t) for n, t in ended if t.get("exitCode")]
        evidence = [f"container {n}: exit code {t['exitCode']} ({t.get('reason')}). {EXIT_CODES.get(t['exitCode'], '')}" for n, t in bad]
        yield Finding("POD-FAILED", kind, ns, name, f"The Pod has failed{f' ({reason})' if reason else ''}.",
                      evidence=[*evidence, f"message: {status['message']}" if status.get("message") else ""],
                      log_from=(ns, pod["metadata"]["name"], bad[0][0]) if bad else None, **common)


# ------------------------------------------------------------------ best practice
def user_pods(c):
    """Pods that a normal user is responsible for."""
    for pod in c.list("pods"):
        ns = pod["metadata"].get("namespace", "")
        if not ns.startswith("kube-") and ns not in ("local-path-storage", "gatekeeper-system") and not is_finished(pod):
            yield pod


def per_namespace(c, check_id, test, text):
    """One finding for each namespace, not one for each Pod."""
    hits = {}
    for pod in user_pods(c):
        details = test(pod)
        if details:
            entry = hits.setdefault(pod["metadata"]["namespace"], {})
            entry.setdefault("/".join(workload_of(c, pod)), (pod_key(pod), details))
    for ns, workloads in hits.items():
        yield Finding(check_id, "Namespace", ns, ns, text.format(count=f"{len(workloads)} workload{'s' if len(workloads) > 1 else ''}"),
                      evidence=[f"{name}: {short(details)}" for name, (_, details) in sorted(workloads.items())[:10]]
                      + ([f"and {len(workloads) - 10} more"] if len(workloads) > 10 else []),
                      group=check_id)


@check("BP-RESOURCES", "BP-PROBES", "BP-IMAGE-TAG", "BP-BARE-POD", needs=["pods"])
def best_practice(c):
    def resources(pod):
        if (pod["spec"].get("resources") or {}).get("requests"):
            return []
        out = []
        for container in pod["spec"]["containers"]:
            res = container.get("resources") or {}
            requests, limits = res.get("requests") or {}, res.get("limits") or {}
            missing = [f"{r} request" for r in ("cpu", "memory") if r not in requests and r not in limits]
            missing += [] if "memory" in limits else ["memory limit"]
            if missing:
                out.append(f"{container['name']} has no {', no '.join(missing)}")
        return out

    services = [(s["metadata"].get("namespace"), s["spec"]["selector"]) for s in c.list("services") if s["spec"].get("selector")]

    def probes(pod):
        ns = pod["metadata"].get("namespace")
        if not any(n == ns and matches({"matchLabels": sel}, labels(pod)) for n, sel in services):
            return []
        return [x["name"] for x in pod["spec"]["containers"] if x.get("ports") and not x.get("readinessProbe")]

    def tag(pod):
        out = []
        for container in pod["spec"]["containers"]:
            image = container.get("image", "")
            last = image.rsplit("/", 1)[-1]
            if "@" not in image and (":" not in last or last.endswith(":latest")):
                out.append(image)
        return out

    def bare(pod):
        return [] if pod["metadata"].get("ownerReferences") else ["no controller"]

    yield from per_namespace(c, "BP-RESOURCES", resources, "{count} with containers that have no requests or no memory limit.")
    yield from per_namespace(c, "BP-PROBES", probes, "{count} behind a Service without a readiness probe.")
    yield from per_namespace(c, "BP-IMAGE-TAG", tag, "{count} with an image that has no fixed version.")
    yield from per_namespace(c, "BP-BARE-POD", bare, "{count} without a controller.")
