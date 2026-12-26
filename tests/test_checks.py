import pytest
from builders import ago, cluster, cond, crd, custom, event, meta, node, pod

from superx.checks.pods import image_problem, sandbox_problem
from superx.engine import scan
from superx.models import Severity


def ids(report, area=None):
    return {f.id for f in report.findings if not area or f.knowledge.area == area}


def one(report, check_id):
    found = [f for f in report.findings if f.id == check_id]
    assert len(found) == 1, [(f.id, f.target) for f in report.findings]
    return found[0]


def ended(code, reason="Error", age=30, **extra):
    return {"exitCode": code, "reason": reason, "finishedAt": ago(age), **extra}


CRASH = {"waiting": {"reason": "CrashLoopBackOff", "message": "back-off"}}


def test_healthy_cluster_has_no_findings():
    good = pod(ready=True, owner=("StatefulSet", "web"), labels={"app": "web"}, container={"readinessProbe": {"tcpSocket": {"port": 1}}})
    report = scan(cluster(pods=[good], services=[{"metadata": meta("web"), "spec": {"selector": {"app": "web"}, "ports": [{"port": 80}]}}],
                          customresourcedefinitions=[crd()], customresources=[custom(status={"conditions": [cond("Ready", "True")]})]))
    assert report.findings == []
    assert report.custom[0]["objects"] == 1


def test_crashloop_uses_log_and_exit_code():
    sick = pod(state=CRASH, last=ended(1), restarts=7)
    finding = one(scan(cluster(pods=[sick], logs={"shop/web-1/app": ["ERROR connect ECONNREFUSED 10.0.0.1:5432"]})), "POD-CRASHLOOP")
    assert "exit code 1" in finding.summary
    assert "cannot reach another service" in finding.fix[0]


def test_replicas_with_the_same_problem_are_one_finding():
    rs = {"metadata": {**meta("web-abc"), "ownerReferences": [{"kind": "Deployment", "name": "web", "uid": "u", "controller": True}]}, "spec": {"replicas": 3}}
    pods = [pod(f"web-{i}", state=CRASH, last=ended(1), restarts=3, owner=("ReplicaSet", "web-abc")) for i in range(3)]
    finding = one(scan(cluster(pods=pods, replicasets=[rs]), only=["POD"]), "POD-CRASHLOOP")
    assert (finding.kind, finding.name, len(finding.affected)) == ("Deployment", "web", 3)


def test_oom_killed():
    finding = one(scan(cluster(pods=[pod(state=CRASH, last=ended(137, "OOMKilled"), restarts=4)]), logs=False), "POD-OOM")
    assert "128Mi" in finding.fix[0]  # twice the limit


def test_failed_liveness_probe_is_not_reported_as_a_plain_crash():
    sick = pod(state=CRASH, last=ended(137), restarts=4, container={"ports": [{"containerPort": 80}], "livenessProbe": {"httpGet": {"port": 81}}})
    ev = event("Pod", "web-1", "Unhealthy", "Liveness probe failed: dial tcp: connect: connection refused", field="spec.containers{app}")
    report = scan(cluster(pods=[sick], events=[ev]), logs=False)
    assert "port 80" in one(report, "POD-LIVENESS").fix[0]
    assert "POD-CRASHLOOP" not in ids(report)


@pytest.mark.parametrize("message, expected", [
    ("pull access denied, repository does not exist or may require authorization", "refuses access"),
    ("toomanyrequests: You have reached your pull rate limit", "limits the number of pulls"),
    ("dial tcp: lookup reg.local: no such host", "cannot resolve"),
    ("manifest unknown", "does not exist"),
    ("x509: certificate signed by unknown authority", "does not trust"),
    ("no match for platform in manifest", "CPU type"),
    ("net/http: TLS handshake timeout", "no connection"),
])
def test_image_pull_reasons(message, expected):
    assert expected in image_problem("ErrImagePull", message, "", "shop")[0]


@pytest.mark.parametrize("message, expected", [
    ('plugin type="cilium-cni" failed (add): unable to connect to Cilium agent', "CNI plugin failed"),
    ("no IP addresses available in range set", "no free IP"),
    ("OCI runtime create failed: runc create failed", "runc"),
    ("dial unix /run/containerd/containerd.sock: connect: no such file", "does not answer"),
])
def test_sandbox_reasons(message, expected):
    assert expected in sandbox_problem(message, "n1")[0]


def pending(message, **spec):
    out = pod("big", phase="Pending", node=None, conditions=[cond("PodScheduled", "False", "Unschedulable", message)])
    out["spec"].update(spec)
    return out


def test_unschedulable_compares_request_with_nodes():
    sick = pending("0/1 nodes are available: 1 Insufficient cpu. preemption: 0/1 nodes are available.")
    sick["spec"]["containers"][0]["resources"] = {"requests": {"cpu": "64"}}
    finding = one(scan(cluster(pods=[sick])), "POD-UNSCHEDULABLE")
    assert any("requests 64 CPU" in e and "offers 4 CPU" in e for e in finding.evidence)
    assert "No node is large enough" in finding.fix[0]


def test_unschedulable_taint_names_the_taint():
    finding = one(scan(cluster(pods=[pending("0/1 nodes are available: 1 node(s) had untolerated taint {gpu: true}.")])), "POD-UNSCHEDULABLE")
    assert "toleration for gpu" in finding.fix[0]


def test_pending_pod_is_a_result_of_its_volume_claim():
    sick = pending("0/1 nodes are available: pod has unbound immediate PersistentVolumeClaims.",
                   volumes=[{"name": "d", "persistentVolumeClaim": {"claimName": "data"}}])
    claim = {"metadata": meta("data"), "spec": {"storageClassName": "fast"}, "status": {"phase": "Pending"}}
    report = scan(cluster(pods=[sick], persistentvolumeclaims=[claim]))
    assert [x["id"] for x in one(report, "POD-UNSCHEDULABLE").caused_by] == ["STOR-PVC-PENDING"]
    assert report.findings.index(one(report, "STOR-PVC-PENDING")) < report.findings.index(one(report, "POD-UNSCHEDULABLE"))


def test_wait_for_first_consumer_is_only_information():
    claim = {"metadata": meta("data"), "spec": {"storageClassName": "std"}, "status": {"phase": "Pending"}}
    sc = {"metadata": {**meta("std", None), "annotations": {"storageclass.kubernetes.io/is-default-class": "true"}}, "volumeBindingMode": "WaitForFirstConsumer"}
    assert one(scan(cluster(persistentvolumeclaims=[claim], storageclasses=[sc])), "STOR-PVC-PENDING").severity == Severity.INFO


def test_node_loss_hides_old_pod_states():
    sick = pod(state=CRASH, last=ended(1), restarts=3)
    report = scan(cluster(nodes=[node(ready="Unknown")], pods=[sick]))
    assert "NODE-UNKNOWN" in ids(report) and "POD-CRASHLOOP" not in ids(report)


@pytest.mark.parametrize("version, expected", [("v1.36.1", False), ("v1.33.0", False), ("v1.32.9", True), ("v1.37.0", True)])
def test_version_skew(version, expected):
    assert ("NODE-VERSION-SKEW" in ids(scan(cluster(nodes=[node(version=version)])))) is expected


def service(name="web", selector=None, target=80, port=80):
    return {"metadata": meta(name), "spec": {"selector": selector or {"app": "web"}, "ports": [{"port": port, "targetPort": target}]}}


def test_selector_typo_gets_a_suggestion():
    ok = pod(ready=True, labels={"app": "web"})
    finding = one(scan(cluster(pods=[ok], services=[service(selector={"app": "webb"})])), "NET-NO-MATCH")
    assert '"app":"web"' in finding.fix[0]


def test_named_target_port():
    ok = pod(ready=True, labels={"app": "web"}, container={"ports": [{"name": "http", "containerPort": 8080}]})
    assert '"targetPort":8080' in one(scan(cluster(pods=[ok], services=[service(target="web")])), "NET-TARGET-PORT").fix[0]


def policy(egress):
    return {"metadata": meta("deny"), "spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": egress}}


@pytest.mark.parametrize("egress, blocked", [
    ([], True), ([{"ports": [{"port": 443}]}], True), ([{"ports": [{"port": 53, "protocol": "UDP"}]}], False), ([{}], False),
    ([{"ports": [{"port": 1, "endPort": 100}]}], False)])
def test_policy_that_blocks_dns(egress, blocked):
    assert ("NET-POLICY-DNS" in ids(scan(cluster(pods=[pod(ready=True)], networkpolicies=[policy(egress)])))) is blocked


def test_webhook_without_service():
    hook = {"metadata": meta("old", None), "webhooks": [{"name": "h", "failurePolicy": "Fail", "rules": [{"resources": ["pods"]}],
                                                         "clientConfig": {"service": {"namespace": "x", "name": "gone"}}}]}
    assert one(scan(cluster(validatingwebhookconfigurations=[hook])), "CP-WEBHOOK").severity == Severity.CRITICAL


def test_missing_reference_is_not_reported_twice():
    sick = pod(state={"waiting": {"reason": "CreateContainerConfigError", "message": 'configmap "cfg" not found'}},
               container={"envFrom": [{"configMapRef": {"name": "cfg"}}]})
    report = scan(cluster(pods=[sick]))
    assert "POD-CONFIG-ERROR" in ids(report) and "CFG-MISSING-REF" not in ids(report)


def test_optional_reference_is_fine():
    ok = pod(ready=True, container={"envFrom": [{"secretRef": {"name": "x", "optional": True}}]})
    assert "CFG-MISSING-REF" not in ids(scan(cluster(pods=[ok])))


# ---------------------------------------------------------------- CRDs and custom resources
def test_custom_resource_is_linked_to_its_pod():
    sick = custom(status={"conditions": [cond("Ready", "False", "PodsNotReady", "0/1 ready")]})
    crash = pod("main-0", state=CRASH, last=ended(1), restarts=3, owner=("Database", "main"))
    crash["metadata"]["ownerReferences"][0]["uid"] = "uid-main"
    report = scan(cluster(customresourcedefinitions=[crd()], customresources=[sick], pods=[crash]), logs=False)
    finding = one(report, "CR-UNHEALTHY")
    assert [x["id"] for x in finding.caused_by] == ["POD-CRASHLOOP"]
    assert "databases.acme.example.com" in finding.diagnose_steps()[0]
    assert report.custom[0]["withProblems"] == 1


@pytest.mark.parametrize("status, bad", [
    ({"conditions": [cond("Ready", "True"), cond("Degraded", "False"), cond("Progressing", "False")]}, False),
    ({"conditions": [cond("Degraded", "True")]}, True),
    ({"conditions": [cond("ReconcileError", "True")]}, True),
    ({"conditions": [cond("Synced", "False")]}, True),
    ({"conditions": [cond("Ready", "False", age=10)]}, False),
    ({"conditions": [cond("Ready", "False", "Suspended")]}, False),
    ({"conditions": [cond("SomethingElse", "False")]}, False),
    ({"conditions": "text"}, False),
    ({"phase": "Failed"}, True),
    ({"phase": "Running"}, False),
    ({"health": {"status": "Degraded"}, "sync": {"status": "Synced"}}, True),
    ({"ceph": {"health": "HEALTH_ERR"}}, True),
])
def test_status_of_custom_resources(status, bad):
    report = scan(cluster(customresourcedefinitions=[crd()], customresources=[custom(status=status)]))
    assert ("CR-UNHEALTHY" in ids(report)) is bad


def test_paused_custom_resource_is_ignored():
    report = scan(cluster(customresourcedefinitions=[crd()], customresources=[custom(status={"phase": "Failed"}, spec={"suspend": True})]))
    assert ids(report, "CR") == set()


def test_custom_resources_without_status_are_one_finding():
    objects = [custom(f"o{i}") for i in range(5)]
    finding = one(scan(cluster(customresourcedefinitions=[crd()], customresources=objects)), "CR-NOT-RECONCILED")
    assert len(finding.affected) == 5


def test_custom_resource_stuck_in_deletion_and_its_crd():
    definition = crd()
    definition["metadata"]["deletionTimestamp"] = ago(900)
    held = custom(deletionTimestamp=ago(900), finalizers=["acme/cleanup"])
    report = scan(cluster(customresourcedefinitions=[definition], customresources=[held]))
    assert [x["id"] for x in one(report, "CRD-TERMINATING").caused_by] == ["CR-TERMINATING"]


def test_cluster_scoped_custom_resource_has_no_namespace_in_commands():
    report = scan(cluster(customresourcedefinitions=[crd()], customresources=[custom(ns=None, status={"phase": "Failed"})]))
    assert one(report, "CR-UNHEALTHY").diagnose_steps()[0] == "kubectl describe databases.acme.example.com main"


def test_crd_problems():
    clash, convert, old = crd("a", "A"), crd("b", "B"), crd("c", "C")
    clash["status"]["conditions"] = [cond("NamesAccepted", "False", "KindConflict", "taken"), cond("Established", "False")]
    convert["spec"]["conversion"] = {"webhook": {"clientConfig": {"service": {"namespace": "op", "name": "gone"}}}}
    old["status"]["storedVersions"] = ["v1beta1", "v1"]
    assert ids(scan(cluster(customresourcedefinitions=[clash, convert, old]))) == {"CRD-NOT-ESTABLISHED", "CRD-CONVERSION", "CRD-STORED-VERSION"}


# ---------------------------------------------------------------- behaviour of the scan
def test_missing_data_is_reported_and_never_guessed():
    report = scan(cluster(services=[service()], errors={"pods": "not allowed (RBAC)"}))
    assert "NET-NO-MATCH" not in ids(report)
    assert "pods: not allowed (RBAC)" in report.skipped["NET-NO-MATCH"]


def test_filters():
    c = cluster(pods=[pod(state=CRASH, last=ended(1), restarts=3)])
    assert ids(scan(c, only=["POD-CRASHLOOP"], logs=False)) == {"POD-CRASHLOOP"}
    assert "POD-CRASHLOOP" not in ids(scan(c, skip=["POD"], logs=False))
    assert ids(scan(c, exclude_namespaces=["shop"], logs=False)) == set()
    assert scan(c, min_severity=Severity.CRITICAL, logs=False).hidden > 0


def test_skip_cr_does_not_skip_crd():
    old = crd()
    old["status"]["storedVersions"] = ["v0", "v1"]
    c = cluster(customresourcedefinitions=[old], customresources=[custom(status={"phase": "Failed"})])
    assert ids(scan(c, skip=["CR"])) == {"CRD-STORED-VERSION"}


def test_a_filtered_check_is_still_named_as_the_cause():
    crash = pod("main-0", state=CRASH, last=ended(1), restarts=3)
    crash["metadata"]["ownerReferences"] = [{"kind": "Database", "name": "main", "uid": "uid-main", "controller": True}]
    c = cluster(customresourcedefinitions=[crd()], customresources=[custom(status={"phase": "Failed"})], pods=[crash])
    report = scan(c, only=["CR"], logs=False)
    assert ids(report) == {"CR-UNHEALTHY"} and report.findings[0].caused_by[0]["id"] == "POD-CRASHLOOP"
