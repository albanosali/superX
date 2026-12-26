import io
import json
import os
import re
import stat
import sys
import tarfile
import threading
import urllib.error
import urllib.request
from pathlib import Path

import bundles as make
import pytest
import yaml
from builders import ago, cluster, cond, crd, custom, meta, node

from superx.bundle import Bundle, BundleProblem, repair, slices_from
from superx.cli import main
from superx.cluster import Cluster, redact
from superx.engine import scan
from superx.fleet import Member, overview, text
from superx.history import History
from superx.live import LiveProblem, LiveServer
from superx.server import Fleet, Monitor, Server


@pytest.fixture(scope="module")
def archives(tmp_path_factory):
    return make.examples(tmp_path_factory.mktemp("bundles"))


@pytest.fixture(scope="module")
def members(archives):
    out = []
    for path in archives:
        c = Bundle(str(path)).read()
        out.append(Member(path.name.split("-support")[0], c, scan(c), str(path)))
        assert not out[-1].report.broken
    return out


def by_id(report, check_id, name=None):
    return next(f for f in report.findings if f.id == check_id and name in (None, f.name))


def causes(report, finding):
    """All root causes of a finding, through the whole chain."""
    targets = {(f.id, f.target): f for f in report.findings}
    if not finding.caused_by:
        return {finding.id}
    return set().union(*(causes(report, targets[(x["id"], x["target"])]) for x in finding.caused_by))


# ------------------------------------------------------------------ reading
def write(folder: Path, files: dict) -> Path:
    for name, content in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    return folder


def test_reads_all_types(members):
    c = members[1].cluster
    assert len(c.list("nodes")) == 3 and c.meta["version"] == "v1.34.3"
    assert c.get("deployments", "team-a", "velero")
    assert {o["kind"] for o in c.list("customresources")} >= {"HelmRelease", "Kustomization", "IPAddressPool"}
    assert len([o for o in c.list("customresources") if o["kind"] == "HelmRelease"]) == 1  # the file exists as JSON and as YAML
    assert not c.has("secrets") and "some of the Secrets" in c.errors["secrets"]
    assert "not in this bundle" in c.errors["horizontalpodautoscalers"]


def test_time_comes_from_the_leases(members):
    assert members[0].cluster.meta["collectedAt"].startswith("2026-03-10T09:29:57")
    # So the leases of the control plane are fresh, although the bundle is old.
    assert not any(f.id == "CP-LEASE" for m in members for f in m.report.findings)


def test_one_wrong_clock_does_not_decide_the_time(tmp_path):
    m = make.management()
    m.objects["leases"][0]["spec"]["renewTime"] = "2027-01-01T00:00:00.000000Z"
    c = Bundle(str(m.archive(tmp_path / "x.tar.gz"))).read()
    assert c.meta["collectedAt"].startswith("2026-03-10")
    assert by_id(scan(c), "NODE-CLOCK").name == "nkp-mgmt-cp-1"


def test_unpacked_folder_and_yaml(tmp_path, archives):
    files = make.workload().write()
    events = json.loads(files.pop("cluster-resources/events/team-a.json"))["items"]
    files["cluster-resources/events.yaml"] = re.sub(r"'(\d{4}-[^']+Z)'", r"\1", yaml.safe_dump(events))  # times without quotes
    folder = write(tmp_path / "bundle", files)
    c = Bundle(str(folder)).read()
    assert "dkp-velero" in by_id(scan(c), "POD-VOLUME-MOUNT").summary
    assert folder.exists()


def test_old_bundle_without_endpoint_slices():
    out = slices_from([{"metadata": {"name": "web", "namespace": "shop"}, "subsets": [
        {"addresses": [{"ip": "10.0.0.1"}], "notReadyAddresses": [{"ip": "10.0.0.2"}], "ports": [{"port": 80}]}]}])
    assert out[0]["metadata"]["labels"]["kubernetes.io/service-name"] == "web"
    assert [e["conditions"]["ready"] for e in out[0]["endpoints"]] == [True, False]


@pytest.mark.parametrize("path", ["pod-logs/shop/web-1-app.log", "allPodLogs/shop/web-1-app.log", "cluster-resources/pods/logs/shop/web-1/app.log", "my-logs/web-1/app.log"])
def test_finds_logs_in_every_layout(tmp_path, path):
    m = make.Maker("c", "default", [("n1", "control-plane", True)])
    m.pod("web-1", "shop", "app", node="n1")
    m.put(path, "one\ntwo\n")
    m.put(path.replace(".log", "-previous.log"), "old\n")
    c = Bundle(str(m.archive(tmp_path / "b.tgz"))).read()
    assert c.bundle.read_log("shop", "web-1", "app", 5, (False,))[0].splitlines() == ["one", "two"]
    assert c.bundle.read_log("shop", "web-1", "app", 5, (True,))[0] == "old"
    assert c.logs("shop", "web-1", "app") == ["old"]  # the log before the crash first


def test_damaged_file_is_reported(tmp_path):
    m = make.management()
    m.put("cluster-resources/services/broken.json", '{"items": [ {"metadata": {"name": "x"')
    c = Bundle(str(m.archive(tmp_path / "x.tar.gz"))).read()
    assert "services/broken.json" in " ".join(by_id(scan(c), "BUN-INCOMPLETE").evidence)


def test_cut_archive(tmp_path, archives):
    data = Path(archives[0]).read_bytes()
    path = tmp_path / "cut.tar.gz"
    path.write_bytes(data[:int(len(data) * .97)])
    try:
        c = Bundle(str(path)).read()
    except BundleProblem:
        return  # nothing useful was in the first part
    assert "too early" in " ".join(by_id(scan(c), "BUN-INCOMPLETE").evidence)


def test_wrong_files(tmp_path, capsys):
    (tmp_path / "a.tar.gz").write_text("no archive")
    (tmp_path / "empty").mkdir()
    for path, words in (("a.tar.gz", "cannot open"), ("empty", "no folder cluster-resources"), ("none.tar.gz", "does not exist")):
        assert main(["bundle", str(tmp_path / path), "--no-dashboard"]) == 2
        assert words in capsys.readouterr().err


# ------------------------------------------------------------------ the archive is not trusted
def test_archive_cannot_write_or_link_outside(tmp_path):
    path = tmp_path / "evil.tar.gz"
    secret = tmp_path / "secret.log"
    secret.write_text("private")
    files = make.management().write()
    with tarfile.open(path, "w:gz") as tar:
        def put(name, data=b"", **more):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            for k, v in more.items():
                setattr(info, k, v)
            tar.addfile(info, io.BytesIO(data))
        for name, content in files.items():
            put("b/" + name, content.encode())
        put("../../escaped.txt", b"x")
        put("/abs-escaped.txt", b"x")
        put("b/pod-logs/x/evil.log", type=tarfile.SYMTYPE, linkname=str(secret))
        put("b/pod-logs/x/up.log", type=tarfile.SYMTYPE, linkname="../../../../secret.log")
        put("b/pod-logs/x/pipe.log", type=tarfile.FIFOTYPE)
        put("b/pod-logs/x/good.log", type=tarfile.SYMTYPE, linkname="../../version.yaml")
    b = Bundle(str(path))
    names = {p.name for p in b.root.rglob("*")}
    assert not names & {"evil.log", "up.log", "pipe.log"} and "good.log" in names
    assert not (tmp_path / "escaped.txt").exists() and not Path("/abs-escaped.txt").exists()
    assert stat.S_IMODE(os.stat(b.root.parent).st_mode) == 0o700
    for name in ("../../secret.log", "/etc/passwd", "..", ""):
        with pytest.raises(FileNotFoundError):
            b.text(name)


def test_links_in_a_folder_do_not_leave_it(tmp_path):
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps([{"metadata": {"name": "leaked", "namespace": "x"}}]))
    folder = write(tmp_path / "b", make.management().write())
    (folder / "cluster-resources/services/link.json").symlink_to(outside)
    assert not Bundle(str(folder)).read().get("services", "x", "leaked")


def test_hidden_values():
    assert repair('"ip": "***HIDDEN***.49.39"') == '"ip": "198.18.49.39"'
    assert repair('"ip": "***HIDDEN***.39"') == '"ip": "198.18.0.39"'
    assert repair('"host": "***HIDDEN***"') == '"host": "redacted"'
    assert repair("nothing") == "nothing"


def test_hidden_values_do_not_stop_a_check(tmp_path):
    m = make.workload()
    files = {k: v.replace("192.0.2.", "***HIDDEN***.2.").replace(make.ago(5400), "***HIDDEN***") for k, v in m.write().items()}
    report = scan(Bundle(str(write(tmp_path / "b", files))).read())
    assert not report.broken and report.findings


def test_redaction_keeps_names_of_secrets():
    assert "secret 'a/b' not found" in redact("cannot get certSecretRef: secret 'a/b' not found")
    assert redact("secretName: web-tls") == "secretName: web-tls"
    for text_ in ("password: hunter22", "clientSecret: abcdef", "secret=abcdef", "SECRET_KEY=abcdef"):
        assert "abcdef" not in redact(text_) and "hunter22" not in redact(text_)


# ------------------------------------------------------------------ diagnosis
def test_chain_of_flux_ends_at_the_cause(members):
    report = members[1].report
    for name in ("velero-post-install", "velero-helmrelease"):
        assert causes(report, by_id(report, "FLUX-KUSTOMIZATION", name)) == {"CR-UNHEALTHY"}
    bucket = by_id(report, "CR-UNHEALTHY", "dkp-velero")
    assert bucket.explains == 5 and bucket.layer == "storage"  # it should create the Secret that the Pod needs
    source = by_id(members[0].report, "FLUX-SOURCE")
    assert causes(members[0].report, by_id(members[0].report, "FLUX-KUSTOMIZATION")) == {"FLUX-SOURCE"}
    assert "kommander get secret nkp-oci-proxy-ca" in source.fix[0]


def test_prism_login_explains_the_machines(members):
    report = members[0].report
    login = by_id(report, "LOG-PRISM-LOGIN")
    assert login.name == "capx-controller-manager" and login.layer == "infra" and str(login.severity) == "CRITICAL"
    assert {f.kind for f in report.findings if f.id == "CAPI-INFRA"} == {"NutanixCluster", "NutanixMachine"}
    assert all(causes(report, f) == {"LOG-PRISM-LOGIN"} for f in report.findings if f.id.startswith("CAPI-"))


def test_node_files(members):
    report = members[1].report
    assert "11 more days" in by_id(report, "NODE-CERT-EXPIRY").summary
    assert by_id(report, "NODE-DISK-FULL").evidence == ["/ (/dev/sda1) is 97% full"]
    assert by_id(report, "LOG-NODE-RUNTIME").name == "prod-1-md-0-w1"
    assert "prod-1-md-0-w2" in by_id(report, "BUN-INCOMPLETE").evidence[0]
    # A full disk is no reason for a missing Secret on the same node.
    assert by_id(report, "NODE-DISK-FULL").explains == 0


def test_address_pool(members):
    pool = by_id(members[1].report, "NET-LB-POOL")
    assert "All 2 addresses" in pool.summary and "shop/reports" in " ".join(pool.evidence)
    assert by_id(members[1].report, "NET-LB-PENDING").caused_by[0]["id"] == "NET-LB-POOL"


def test_suspended_object_is_shown_once(members):
    found = [f for f in members[1].report.findings if f.name == "grafana-logging"]
    assert [f.id for f in found] == ["CR-PAUSED"]


def test_old_log_lines_do_not_count(tmp_path):
    m = make.Maker("c", "default", [("n1", "control-plane", True)])
    line = '{"ts":"%s","msg":"write /data/x: no space left on device"}\n'
    m.pod("old", "shop", "app", node="n1", log=line % make.ago(3 * 86400))
    m.pod("quiet", "shop", "app", node="n1", log=line % make.ago(6 * 3600))
    report = scan(Bundle(str(m.archive(tmp_path / "b.tar.gz"))).read())
    found = by_id(report, "LOG-DISK-FULL")
    assert found.name == "quiet" and found.affected == ["Pod/shop/quiet"] and str(found.severity) == "LOW"


def test_healthy_bundle_is_quiet(tmp_path):
    m = make.Maker("c", "default", [("n1", "control-plane", True), ("n2", "worker", True)], make.FLUX_CRDS)
    m.deployment("web", "shop", "web", node="n2", log="ready\n")
    make.kustomization(m, "apps", "kommander-flux")
    c = Bundle(str(m.archive(tmp_path / "b.tar.gz"))).read()
    assert not [f for f in scan(c).findings if f.severity >= 2]
    assert overview([Member("c", c, scan(c))])["start"] == []


def test_clock_needs_three_nodes():
    def lease(name, age):
        return {"metadata": meta(name, "kube-node-lease"), "spec": {"renewTime": ago(age)}}
    two = cluster(nodes=[node("a"), node("b")], leases=[lease("a", 5), lease("b", -600)])
    assert not [f for f in scan(two).findings if f.id == "NODE-CLOCK"]
    three = cluster(nodes=[node("a"), node("b"), node("c")], leases=[lease("a", 5), lease("b", -600), lease("c", 8)])
    assert [f.name for f in scan(three).findings if f.id == "NODE-CLOCK"] == ["b"]


def test_service_on_a_dead_node():
    from builders import pod
    dead = node("n1", "Unknown")
    c = cluster(nodes=[dead], pods=[pod("web-1", labels={"app": "web"})],
                services=[{"metadata": meta("web"), "spec": {"selector": {"app": "web"}, "ports": [{"port": 80}]}}])
    assert "NODE-UNKNOWN" in [x["id"] for x in by_id(scan(c), "NET-NO-READY").caused_by]


def test_offline_member_cluster():
    c = cluster(customresourcedefinitions=[crd("kubefedclusters", "KubeFedCluster", "core.kubefed.io")],
                customresources=[custom("prod", "KubeFedCluster", "kubefedclusters.core.kubefed.io", {"conditions": [cond("Offline", "True", "ClusterNotReachable", "cluster is not reachable")]})])
    assert "NKP-CLUSTER-LINK" in [f.id for f in scan(c).findings]


# ------------------------------------------------------------------ several clusters
def test_roles_and_links(members):
    data = overview(members)
    assert [(c["id"], c["role"], c["manager"]) for c in data["clusters"]] == [("nkp-mgmt", "management", ""), ("prod-1", "workload", "nkp-mgmt")]
    assert [x["name"] for x in data["missing"]] == ["dev-1"]
    first = data["start"][0]
    assert (first["cluster"], first["id"], first["explains"]) == ("nkp-mgmt", "LOG-PRISM-LOGIN", 5)
    lost = next(x for x in data["start"] if x["id"] == "NODE-UNKNOWN")
    assert lost["elsewhere"][0]["target"] == "Machine team-a/prod-1-md-0-w2"  # related, but both stay in the list
    layers = [x["layer"] for x in data["start"] if x["severity"] == "HIGH"]
    order = [x["id"] for x in data["layers"]]
    assert layers == sorted(layers, key=order.index)
    out = text(data, lambda t, _: t)
    assert "START HERE" in out and "No bundle was given for the cluster team-a/dev-1" in out


def test_broken_workload_explains_the_lost_connection():
    offline = {"conditions": [cond("Ready", "False", "ClusterNotReady", "no answer")]}
    capi = {"finalizers": []}
    m = cluster(customresourcedefinitions=[crd("clusters", "Cluster", "cluster.x-k8s.io"), crd("kubefedclusters", "KubeFedCluster", "core.kubefed.io")],
                customresources=[custom("prod", "Cluster", "clusters.cluster.x-k8s.io", {"phase": "Provisioned"}, ns="team", **capi), custom("prod-x1", "KubeFedCluster", "kubefedclusters.core.kubefed.io", offline)])
    bad = node("p1", "False", "container runtime network not ready: cni plugin not initialized")
    bad["metadata"]["annotations"] = {"cluster.x-k8s.io/cluster-name": "prod", "cluster.x-k8s.io/cluster-namespace": "team"}
    w = cluster(nodes=[bad])
    data = overview([Member("m", m, scan(m)), Member("w", w, scan(w))])
    assert data["links"][0]["sure"] and data["links"][0]["cause"]["target"] == "Node p1"
    assert "NKP-CLUSTER-LINK" not in [x["id"] for x in data["start"]]


def test_two_unrelated_clusters(tmp_path):
    a = cluster(nodes=[node("a")])
    b = cluster(nodes=[node("b")])
    assert {c["role"] for c in overview([Member("a", a, scan(a)), Member("b", b, scan(b))])["clusters"]} == {"cluster"}


# ------------------------------------------------------------------ command line
def test_command(archives, capsys, tmp_path):
    paths = [str(p) for p in archives]
    assert main(["bundle", *paths, "--no-dashboard", "--fail-on", "critical"]) == 1
    out = capsys.readouterr().out
    assert out.index("Prism Central refuses the login") < out.index("A node has stopped reporting")
    assert main(["bundle", *paths, "-o", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert set(data["clusters"]) == {"nkp-mgmt", "prod-1"} and data["overview"]["start"]
    assert main(["bundle", *paths, "-o", "html", "-f", str(tmp_path / "r.html")]) == 0
    assert (tmp_path / "r-prod-1.html").read_text().startswith("<!DOCTYPE html>")
    assert main(["bundle", *paths, "-o", "markdown", "-f", str(tmp_path / "r.md")]) == 0
    assert "# Start here" in (tmp_path / "r.md").read_text()
    assert main(["scan", "--from-snapshot", paths[1], "--only", "NET-LB-POOL"]) == 0
    assert "All 2 addresses" in capsys.readouterr().out.replace("\n    ", " ")


def test_same_bundle_twice_is_one_cluster(archives, capsys):
    assert main(["bundle", str(archives[0]), str(archives[0]), "--no-dashboard", "-o", "json"]) == 0
    assert len(json.loads(capsys.readouterr().out)["clusters"]) == 1


# ------------------------------------------------------------------ troubleshoot-live
@pytest.fixture
def program(tmp_path):
    path = tmp_path / "troubleshoot-live"
    path.write_text(f"#!/bin/sh\nexec {sys.executable} {Path(__file__).with_name('fake_live.py')} \"$@\"\n")
    path.chmod(0o755)
    return str(path)


posix = pytest.mark.skipif(os.name != "posix", reason="the test program is a shell script")


@posix
def test_live_engine(archives, program, tmp_path):
    direct = Bundle(str(archives[1])).read()
    server = LiveServer(direct.bundle, program, tmp_path / "k", "prod-1")
    server.start(30)
    try:
        assert stat.S_IMODE(server.kubeconfig.stat().st_mode) == 0o600
        live = server.read(direct)
        assert live.meta["server"] == "troubleshoot-live" and live.meta["version"] == "v1.34.3"
        assert not live.get("namespaces", None, "made-by-envtest")         # an object of the new API server
        assert live.meta["notImported"]["services"] == 1 and live.get("services", "shop", "reports")
        a, b = ({(f.id, f.target, str(f.severity)) for f in scan(c).findings} for c in (direct, live))
        assert a == b
    finally:
        server.stop()
    assert server.process.returncode == 0 and not server.kubeconfig.exists() and not server.folder.exists()


@posix
def test_live_engine_failure(archives, program, tmp_path):
    direct = Bundle(str(archives[1])).read()
    (direct.bundle.root / "cluster-resources/refuse-to-start").write_text("x")
    server = LiveServer(direct.bundle, program, tmp_path, "x")
    with pytest.raises(LiveProblem, match="no such version"):
        server.start(30)
    assert server.state == "failed" and not server.folder.exists()


@posix
def test_live_command(archives, program, capsys, tmp_path):
    common = ["bundle", str(archives[1]), "--no-dashboard", "--engine", "live", "--kubeconfig-dir", str(tmp_path)]
    assert main([*common, "--troubleshoot-live", program]) == 0
    assert "address pool of the load balancer" in capsys.readouterr().out
    assert main([*common, "--troubleshoot-live", "/no/such/program"]) == 2


# ------------------------------------------------------------------ dashboard
@pytest.fixture(scope="module")
def web(members, tmp_path_factory):
    history = History(":memory:")
    monitors = {}
    for m in members:
        monitors[m.id] = Monitor(history, snapshot=m.source)
        monitors[m.id].adopt(m.cluster, m.report)
    server = Server(("127.0.0.1", 0), Fleet(monitors, {m.id: {"source": "x.tar.gz"} for m in members}), "tok")
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def get(path, token="tok"):
        request = urllib.request.Request(f"http://127.0.0.1:{server.server_address[1]}/api/{path}", headers={"Authorization": f"Bearer {token}"})
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request) as answer:
                return answer.status, json.loads(answer.read())
        except urllib.error.HTTPError as problem:
            return problem.code, json.loads(problem.read())
    yield get
    server.shutdown()
    server.server_close()


def test_dashboard_with_two_clusters(web):
    _, one = web("state?c=nkp-mgmt")
    _, two = web("state?c=prod-1")
    assert one["cluster"]["context"] != two["cluster"]["context"] and two["bundle"] and len(two["clusters"]) == 2
    assert web("state?c=unknown")[1]["id"] == "nkp-mgmt"
    assert two["now"] == Cluster(meta={"collectedAt": two["cluster"]["collected"]}).now.timestamp()  # ages are counted from the bundle
    assert web("start")[1]["start"][0]["id"] == "LOG-PRISM-LOGIN"
    assert web("start", token="wrong")[0] == 401
    assert any(f["layer"] == "network" for f in web("findings?c=prod-1")[1]["findings"])


def test_dashboard_search_and_files(web):
    _, found = web("grep?q=PLEG")
    assert {h["cluster"] for h in found["hits"]} == {"prod-1"} and found["hits"][0]["ref"].startswith("nodes//")
    assert web("grep?q=PLEG&only=nkp-mgmt")[1]["hits"] == []
    assert "error" in web("grep?q=a")[1]
    _, files = web("files?c=prod-1")
    path = next(f["path"] for f in files["nodes"]["prod-1-cp-1"] if f["name"] == "certs_expiration_kubeadm")
    assert "admin.conf" in web("file?c=prod-1&path=" + path)[1]["text"]
    for path in ("cluster-resources/nodes.json", "../../etc/passwd", ""):
        assert web("file?c=prod-1&path=" + path)[0] == 404


def test_dashboard_reads_pod_logs(web):
    _, log = web("log?c=prod-1&ns=kube-system&pod=etcd-extra&container=etcd&lines=5")
    assert len(log["lines"]) == 5 and "apply request took too long" in log["lines"][0]
    assert "did not restart" in web("log?c=prod-1&ns=kube-system&pod=etcd-extra&container=etcd&previous=1")[1]["error"]
