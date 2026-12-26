from __future__ import annotations

import re

from ..models import Finding, Severity, key
from ..util import condition, controller_of, events_for, is_ready, labels, matches, pod_key, short, workload_of
from . import check

START_TIME = 60


def pods_of(c, kind, ns, name) -> list:
    return [p for p in c.list("pods")
            if p["metadata"].get("namespace") == ns and workload_of(c, p) == (kind, name)]


def create_failure(c, kind, ns, name, message):
    """The API server rejects the Pods of a controller."""
    low = message.lower()
    fix, depends = [], []
    if "serviceaccount" in low and "not found" in low:
        account = message.split('serviceaccount "')[-1].split('"')[0]
        what = f"the ServiceAccount {account} does not exist"
        fix = [f"Create it: `kubectl -n {ns} create serviceaccount {account}`, or correct serviceAccountName. "
               "The controller tries again after some time."
               + (f" To try at once: `kubectl -n {ns} rollout restart {kind.lower()} {name}`."
                  if kind in ("Deployment", "StatefulSet", "DaemonSet") else "")]
    elif "exceeded quota" in low:
        what = "the ResourceQuota of the namespace is used up"
        fix = [f"Compare the usage: `kubectl -n {ns} describe resourcequota`. Lower the requests, remove other Pods, or raise the quota."]
        depends = [key("ResourceQuota", ns, q["metadata"]["name"]) for q in c.list("resourcequotas") if q["metadata"].get("namespace") == ns]
    elif "failed quota" in low and "must specify" in low:
        what = "the quota requires requests or limits that the Pod does not set"
        fix = ["Add the requests and limits that the message names, or set defaults with a LimitRange."]
    elif "violates podsecurity" in low:
        what = "Pod Security admission forbids the settings of the Pod"
        fix = ["Correct the fields that the message names (securityContext).",
               f"The level is a label of the namespace: `kubectl get namespace {ns} --show-labels`. Lower it only if the Pod really needs more rights."]
    elif "webhook" in low:
        what = "an admission webhook rejects the Pod or does not answer"
        fix = ["If the webhook denied the request, follow its message. If it could not be called, see the finding CP-WEBHOOK."]
        for resource, hook_kind in (("validatingwebhookconfigurations", "ValidatingWebhookConfiguration"),
                                    ("mutatingwebhookconfigurations", "MutatingWebhookConfiguration")):
            depends += [key(hook_kind, None, conf["metadata"]["name"]) for conf in c.list(resource)
                        if any(f'"{h["name"]}"' in message for h in conf.get("webhooks") or [])]
    elif "limitrange" in low or "per container" in low or "per pod" in low:
        what = "the Pod does not respect the LimitRange of the namespace"
        fix = [f"Compare with `kubectl -n {ns} describe limitrange` and correct the requests and limits."]
    else:
        what = "the API server rejects them"
        fix = ["Correct what the message names, and apply the workload again."]
    return Finding("WORK-CREATE-FAILED", kind, ns, name, f"The Pods cannot be created, because {what}.",
                   evidence=[f"message: {message}"], fix=fix, depends=depends)


@check("WORK-CREATE-FAILED", needs=["replicasets", "events"])
def rejected_pods(c):
    seen = set()
    for rs in c.list("replicasets"):
        if not rs["spec"].get("replicas"):
            continue
        failure = condition(rs, "ReplicaFailure")
        if failure.get("status") == "True":
            meta = rs["metadata"]
            account = re.search(r'serviceaccount "([^"]+)" not found', failure.get("message", ""))
            if account and c.get("serviceaccounts", meta.get("namespace"), account.group(1)):
                continue  # repaired in the meantime, the controller has not tried again yet
            kind, name = controller_of(rs) or ("ReplicaSet", meta["name"])
            seen.add((kind, meta.get("namespace"), name))
            yield create_failure(c, kind, meta.get("namespace"), name, failure.get("message", ""))
    for resource, kind in (("statefulsets", "StatefulSet"), ("daemonsets", "DaemonSet"), ("jobs", "Job")):
        for obj in c.list(resource):
            meta, status = obj["metadata"], obj.get("status") or {}
            if kind == "Job" and (condition(obj, "Complete") or condition(obj, "Failed") or status.get("active")):
                continue
            if kind == "StatefulSet" and status.get("readyReplicas", 0) >= obj["spec"].get("replicas", 1):
                continue
            if kind == "DaemonSet" and status.get("currentNumberScheduled", 0) >= status.get("desiredNumberScheduled", 0):
                continue
            events = events_for(c, kind, meta.get("namespace"), meta["name"], ["FailedCreate"])
            if events and (kind, meta.get("namespace"), meta["name"]) not in seen:
                yield create_failure(c, kind, meta.get("namespace"), meta["name"], events[0].get("message", ""))


@check("WORK-DEPLOYMENT", "WORK-STATEFULSET", needs=["deployments", "statefulsets", "pods"])
def replicas(c):
    for resource, kind, check_id in (("deployments", "Deployment", "WORK-DEPLOYMENT"),
                                     ("statefulsets", "StatefulSet", "WORK-STATEFULSET")):
        for obj in c.list(resource):
            meta, status = obj["metadata"], obj.get("status") or {}
            ns, name = meta.get("namespace"), meta["name"]
            want = obj["spec"].get("replicas", 1)
            have = status.get("availableReplicas", 0) if kind == "Deployment" else status.get("readyReplicas", 0)
            progress = condition(obj, "Progressing")
            stalled = progress.get("reason") == "ProgressDeadlineExceeded"
            since = c.age(condition(obj, "Available").get("lastTransitionTime") or meta.get("creationTimestamp"))
            if obj["spec"].get("paused") or not want or (have >= want and not stalled) or (since < START_TIME and not stalled):
                continue
            own = pods_of(c, kind, ns, name)
            evidence = [f"replicas: {want} wanted, {len(own)} created, {have} available, {status.get('updatedReplicas', 0)} of the new version"]
            if stalled:
                evidence.append(f"rollout: {progress.get('message')}")
            text = f"{have} of {want} replicas are available" + (", and the rollout has stopped." if stalled else ".")
            yield Finding(check_id, kind, ns, name, text, evidence=evidence,
                          severity=Severity.HIGH if not have else Severity.MEDIUM,
                          depends=[key(kind, ns, name), *map(pod_key, own), *(key("Node", None, p["spec"]["nodeName"]) for p in own if not is_ready(p) and p["spec"].get("nodeName"))], variables={"pod": own[0]["metadata"]["name"] if own else None})


@check("WORK-DAEMONSET", needs=["daemonsets", "pods"])
def daemonsets(c):
    for obj in c.list("daemonsets"):
        meta, status = obj["metadata"], obj.get("status") or {}
        want, have = status.get("desiredNumberScheduled", 0), status.get("numberAvailable", 0)
        if have >= want or c.age(meta.get("creationTimestamp")) < 2 * START_TIME:
            continue
        ns, name = meta.get("namespace"), meta["name"]
        own = pods_of(c, "DaemonSet", ns, name)
        bad = sorted({p["spec"].get("nodeName") or "(no node)" for p in own if not is_ready(p)})
        if not bad and own:
            continue  # status is a little behind
        yield Finding("WORK-DAEMONSET", "DaemonSet", ns, name, f"{have} of {want} nodes have a working Pod.",
                      evidence=[f"not ready on: {short(bad)}" if bad else "no Pod was created"],
                      depends=[key("DaemonSet", ns, name), *map(pod_key, own), *(key("Node", None, n) for n in bad)])


@check("WORK-JOB-FAILED", needs=["jobs", "pods"])
def jobs(c):
    for job in c.list("jobs"):
        failed = condition(job, "Failed")
        if failed.get("status") != "True":
            continue
        meta = job["metadata"]
        ns = meta.get("namespace")
        own = [p for p in c.list("pods") if p["metadata"].get("namespace") == ns and controller_of(p) == ("Job", meta["name"])]
        bad = [p for p in own if (p.get("status") or {}).get("phase") == "Failed"]
        log, evidence = None, [f"{failed.get('reason')}: {failed.get('message')}",
                               f"failed Pods: {(job.get('status') or {}).get('failed', 0)}, backoffLimit: {job['spec'].get('backoffLimit', 6)}"]
        for state in (bad[0]["status"].get("containerStatuses") or []) if bad else []:
            ended = (state.get("state") or {}).get("terminated") or {}
            if ended.get("exitCode"):
                log = (ns, bad[0]["metadata"]["name"], state["name"])
                evidence.append(f"container {state['name']}: exit code {ended['exitCode']} ({ended.get('reason')})")
        parent = controller_of(job)
        yield Finding("WORK-JOB-FAILED", *((parent[0], ns, parent[1]) if parent else ("Job", ns, meta["name"])),
                      f"The Job {meta['name']} has failed.", evidence=evidence, log_from=log,
                      affected=[key("Job", ns, meta["name"])], variables={"name": meta["name"]}, group="job")


@check("WORK-CRONJOB", needs=["cronjobs"])
def cronjobs(c):
    for cron in c.list("cronjobs"):
        if cron["spec"].get("suspend"):
            meta = cron["metadata"]
            last = (cron.get("status") or {}).get("lastScheduleTime")
            yield Finding("WORK-CRONJOB", "CronJob", meta.get("namespace"), meta["name"], "The CronJob is suspended.",
                          evidence=[f"schedule: {cron['spec'].get('schedule')}", f"last run: {last or 'never'}"])


@check("WORK-HPA", "WORK-HPA-MAX", needs=["horizontalpodautoscalers"])
def autoscalers(c):
    metrics_api = c.get("apiservices", None, "v1beta1.metrics.k8s.io")
    for hpa in c.list("horizontalpodautoscalers"):
        meta, spec = hpa["metadata"], hpa["spec"]
        ns, name = meta.get("namespace"), meta["name"]
        target = spec["scaleTargetRef"]
        able, active, limited = (condition(hpa, t) for t in ("AbleToScale", "ScalingActive", "ScalingLimited"))
        broken = next((x for x in (able, active) if x.get("status") == "False"), None)
        if broken and broken.get("reason") != "ScalingDisabled":
            fix, message = [], broken.get("message", "")
            uses_resource = any(m.get("type") in ("Resource", "ContainerResource") for m in spec.get("metrics") or [])
            if broken is able and "not found" in message:
                fix.append(f"The target {target['kind']} {target['name']} does not exist. Correct scaleTargetRef.")
            elif uses_resource and c.has("apiservices") and not metrics_api:
                fix.append("metrics-server is not installed. Install it: `kubectl apply -f https://github.com/kubernetes-sigs/metrics-server/"
                           "releases/latest/download/components.yaml`. On kind also add the argument --kubelet-insecure-tls.")
            elif uses_resource and metrics_api and condition(metrics_api, "Available").get("status") == "False":
                fix.append("metrics-server is installed but does not work. See the finding CP-APISERVICE.")
            wanted = {m["resource"]["name"] for m in spec.get("metrics") or []
                      if m.get("type") == "Resource" and m["resource"]["target"].get("type") == "Utilization"}
            workload = c.get(target["kind"].lower() + "s", ns, target["name"])
            for container in ((workload or {}).get("spec", {}).get("template", {}).get("spec", {}).get("containers") or []):
                have = (container.get("resources") or {}).get("requests") or (container.get("resources") or {}).get("limits") or {}
                for resource in sorted(wanted - set(have)):
                    fix.append(f"The container {container['name']} has no {resource} request, but the target is a percentage of it. Set one: "
                               f"`kubectl -n {ns} set resources {target['kind'].lower()} {target['name']} -c {container['name']} "
                               f"--requests={resource}={'100m' if resource == 'cpu' else '128Mi'}`.")
            yield Finding("WORK-HPA", "HorizontalPodAutoscaler", ns, name, f"The HPA cannot scale {target['kind']} {target['name']}.",
                          evidence=[f"{broken.get('reason')}: {message}"], fix=fix or ["Correct what the message names."],
                          depends=[key("APIService", None, "v1beta1.metrics.k8s.io")])
        elif limited.get("status") == "True" and limited.get("reason") == "TooManyReplicas":
            yield Finding("WORK-HPA-MAX", "HorizontalPodAutoscaler", ns, name,
                          f"{target['kind']} {target['name']} already has the maximum of {spec.get('maxReplicas')} replicas.",
                          evidence=[f"message: {limited.get('message')}"])


@check("WORK-PDB", needs=["poddisruptionbudgets", "pods"])
def budgets(c):
    for pdb in c.list("poddisruptionbudgets"):
        status, meta, spec = pdb.get("status") or {}, pdb["metadata"], pdb["spec"]
        if status.get("disruptionsAllowed", 0) > 0 or not status.get("expectedPods"):
            continue
        ns = meta.get("namespace")
        own = [p for p in c.list("pods") if p["metadata"].get("namespace") == ns and matches(spec.get("selector"), labels(p))]
        rule = f"minAvailable: {spec['minAvailable']}" if "minAvailable" in spec else f"maxUnavailable: {spec.get('maxUnavailable')}"
        healthy, wanted = status.get("currentHealthy", 0), status.get("desiredHealthy", 0)
        text = "The budget can never allow an eviction." if wanted >= status["expectedPods"] else "Too many Pods are unhealthy for an eviction."
        yield Finding("WORK-PDB", "PodDisruptionBudget", ns, meta["name"], text,
                      evidence=[f"{rule}, healthy Pods: {healthy}, needed: {wanted}, total: {status['expectedPods']}"],
                      depends=[pod_key(p) for p in own if not is_ready(p)])
