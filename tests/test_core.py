import json
import re
from pathlib import Path

import pytest
from builders import cluster, cond, crd, custom, pod

from superx import cli
from superx.checks import CHECKS
from superx.cluster import Cluster, _slim, _slim_custom, bypass_proxy, explain_connection_error, redact
from superx.engine import scan
from superx.models import AREAS, Finding, catalog
from superx.report import Text, to_html, to_json, to_markdown
from superx.util import human, matches, pod_requests, quantity


def test_knowledge_base_is_complete():
    for entry in catalog().values():
        assert entry.area in AREAS
        assert entry.causes and entry.diagnose and entry.verify and entry.docs
        for text in [entry.title, entry.what, entry.how, *entry.causes, *entry.diagnose, *entry.fix, *entry.verify]:
            assert isinstance(text, str) and text
        assert all(u.startswith("https://") for u in entry.docs)


def test_every_check_has_an_explanation_and_the_other_way_round():
    used = {i for c in CHECKS for i in c.ids}
    assert used | {"CP-UNREACHABLE", "EVT-WARNING"} == set(catalog())


@pytest.mark.parametrize("text, value", [("500m", 0.5), ("1Gi", 2**30), ("2", 2), ("1e3", 1000), ("100M", 1e8), (None, 0), ("bad", 0)])
def test_quantity(text, value):
    assert quantity(text) == value


def test_human():
    assert human("memory", 64 * 2**20) == "64Mi" and human("cpu", 0.25) == "0.25 CPU"


def test_label_selector():
    assert matches({}, {"a": "b"}) and not matches(None, {})
    assert matches({"matchExpressions": [{"key": "a", "operator": "In", "values": ["b"]}]}, {"a": "b"})
    assert not matches({"matchExpressions": [{"key": "a", "operator": "DoesNotExist"}]}, {"a": "b"})


def test_pod_requests_follow_the_scheduler_rules():
    def box(cpu, **extra):
        return {"name": "x", "resources": {"requests": {"cpu": cpu}}, **extra}
    spec = {"containers": [box("1"), box("1")], "initContainers": [box("500m", restartPolicy="Always"), box("4")]}
    assert pod_requests({"spec": spec})["cpu"] == 4.5


@pytest.mark.parametrize("text", [
    "password=hunter2", "DB_PASSWORD: hunter2", '{"token": "hunter2"}', "postgres://app:hunter2@db:5432/x", "Authorization: Bearer hunter2hunter2"])
def test_redact(text):
    assert "hunter2" not in redact(text)


def test_no_secret_values_are_kept():
    p = pod(container={"env": [{"name": "DB", "value": "hunter2"}], "args": ["--password=hunter2"]})
    assert "hunter2" not in json.dumps(_slim(p))
    raw = {"metadata": {"name": "x"}, "spec": {"auth": "hunter2", "suspend": True}, "status": {"message": "password=hunter2"}}
    slim = _slim_custom(raw, crd())
    assert "hunter2" not in json.dumps(slim) and slim["spec"] == {"suspend": True}


@pytest.mark.parametrize("host, rules, expected", [
    ("10.0.0.5", "10.0.0.0/8", True), ("api.corp.io", ".corp.io", True), ("api.corp.io", "other.io", False), ("127.0.0.1", "", True)])
def test_no_proxy(host, rules, expected):
    assert bypass_proxy(host, rules) is expected


@pytest.mark.parametrize("text, reason", [
    ("[Errno 111] Connection refused", "refused"), ("certificate has expired", "certificate-expired"), ("connect timed out", "timeout"),
    ("CERTIFICATE_VERIFY_FAILED: certificate verify failed: unable to get local issuer", "certificate-untrusted")])
def test_connection_errors(text, reason):
    assert explain_connection_error(Exception(text)).reason == reason


def evil():
    text = "\x1b[31m<script>alert(1)</script> | `x`"
    return cluster(customresourcedefinitions=[crd()], customresources=[custom(status={"conditions": [cond("Ready", "False", "Bad", text)]})])


def test_reports_are_safe_against_text_from_the_cluster():
    report = scan(evil())
    assert "\x1b" not in Text(color=False).render(report)
    assert "<script>alert" not in to_html(report)
    data = json.loads(to_json(report))
    assert data["findings"][0]["id"] == "CR-UNHEALTHY" and data["customResources"][0]["objects"] == 1
    assert "## 1. A custom resource reports a problem" in to_markdown(report)


def test_context_is_added_to_commands_only():
    f = Finding("POD-GATED", "Pod", "shop", "x", "s", fix=["Run `kubectl get pods | kubectl apply -f -` with kubectl."], context="my ctx")
    assert f.fix_steps()[0].count("--context 'my ctx'") == 2 and f.fix_steps()[0].endswith("with kubectl.")


def test_snapshot_round_trip(tmp_path, capsys):
    path = str(tmp_path / "c.json.gz")
    evil().save(path)
    assert scan(Cluster.load(path)).findings[0].id == "CR-UNHEALTHY"
    assert cli.main(["scan", "--from-snapshot", path, "--fail-on", "high", "--detail", "full"]) == 1
    out = capsys.readouterr().out
    assert "How to fix it" in out and not re.search(r"\{(ns|name|pod|kind|node|container)\}", out)


def test_cli_errors(tmp_path, capsys):
    bad = tmp_path / "x.json"
    bad.write_text("[]")
    assert cli.main(["scan", "--from-snapshot", str(bad)]) == 2
    assert cli.main(["explain", "POD-CRASHLOP"]) == 2
    assert "Did you mean POD-CRASHLOOP" in capsys.readouterr().err
    assert cli.main(["scan", "--kubeconfig", str(tmp_path / "none")]) == 2


@pytest.mark.parametrize("check_id", sorted(catalog()))
def test_explain(check_id, capsys):
    assert cli.main(["explain", check_id]) == 0
    assert "How to fix it" in capsys.readouterr().out


def test_check_documentation_is_up_to_date():
    root = Path(__file__).resolve().parent.parent
    code = {"__file__": str(root / "scripts" / "generate_checks_doc.py"), "__name__": "doc"}
    exec((root / "scripts" / "generate_checks_doc.py").read_text("utf-8"), code)
    assert (root / "docs" / "CHECKS.md").read_text("utf-8") == code["build"]()


def test_recorded_cluster():
    """tests/data/broken-cluster.json.gz was recorded from a real Kubernetes 1.36 cluster with many planted faults."""
    report = scan(Cluster.load(str(Path(__file__).parent / "data" / "broken-cluster.json.gz")))
    found = {f.id for f in report.findings}
    expected = """CP-WEBHOOK CP-APISERVICE CP-CSR-PENDING POD-START-ERROR POD-LIVENESS POD-CRASHLOOP POD-INIT POD-OOM POD-NOT-READY
        POD-CONFIG-ERROR POD-UNSCHEDULABLE POD-NO-SCHEDULER POD-TERMINATING WORK-CREATE-FAILED WORK-DEPLOYMENT WORK-STATEFULSET WORK-JOB-FAILED
        WORK-CRONJOB WORK-HPA WORK-PDB NET-NO-READY NET-LB-PENDING NET-DNS NET-PROXY NET-INGRESS-BACKEND NET-INGRESS-CLASS STOR-PVC-PENDING
        STOR-PV-STATE STOR-DEFAULT-CLASS CFG-QUOTA CRD-NOT-ESTABLISHED CRD-CONVERSION CRD-STORED-VERSION CR-UNHEALTHY SEC-ANONYMOUS
        SEC-CLUSTER-ADMIN""".split()
    assert set(expected) - found == set()
