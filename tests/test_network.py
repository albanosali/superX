import json

import pytest
from builders import ago, cluster, cond, crd, custom, meta, node, pod

from superx import cli
from superx.cluster import _slim, _slim_custom
from superx.engine import scan
from superx.paths import same_host
from superx.platform import detect, is_system_namespace
from superx.routing import read_routing
from superx.validate import validate
from superx.views import View


def web(name="web-1", ready=True, port=8080):
    return pod(name, ready=ready, labels={"app": "web"}, container={"ports": [{"name": "http", "containerPort": port}]})


def service(name="web", port=80, target="http", **spec):
    return {"metadata": meta(name), "spec": {"type": "ClusterIP", "clusterIP": "10.96.0.9", "selector": {"app": "web"}, "ports": [{"port": port, "targetPort": target}], **spec}}


def piece(*pods, of="web", port=8080):
    return {"metadata": meta(f"{of}-x", labels={"kubernetes.io/service-name": of}), "ports": [{"name": "", "port": port, "protocol": "TCP"}], "endpoints": [
        {"addresses": [f"10.244.0.{i}"], "conditions": {"ready": ready}, "nodeName": "n1", "targetRef": {"kind": "Pod", "name": name}} for i, (name, ready) in enumerate(pods, 1)]}


def ingress(backend="web", port=80, cls="demo"):
    return {"metadata": meta("shop"), "spec": {"ingressClassName": cls, "rules": [{"host": "shop.test", "http": {"paths": [
        {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": backend, "port": {"number": port}}}}]}}]}, "status": {"loadBalancer": {"ingress": [{"ip": "1.2.3.4"}]}}}


CLASS = {"metadata": meta("demo", None), "spec": {"controller": "example.com/demo"}}
READY = {"pods": [web()], "services": [service()], "endpointslices": [piece(("web-1", True))]}


def path(ref, **data):
    c = cluster(**{**READY, "ingressclasses": [CLASS], **data})
    return View(c, scan(c, logs=False)).paths.focus(ref)


def test_open_way_from_the_address_to_the_pod():
    p = path("ingresses/shop/shop", ingresses=[ingress()])
    assert p["state"] == "ok" and p["breaks"] == [] and all(e["live"] for e in p["edges"])
    assert [n["title"] for n in p["nodes"]] == ["1.2.3.4", "demo", "shop.test/", "web", "web-1"]
    assert {e["to"].split(":")[0]: e["label"] for e in p["edges"] if e["to"].startswith(("svc", "ep"))} == {"svc": "port 80", "ep": "port 8080"}
    assert p["tests"][-1] == "curl -v --resolve shop.test:80:1.2.3.4 http://shop.test:80/"


@pytest.mark.parametrize("data, words", [
    ({"ingresses": [ingress("webb")]}, "Did you mean web?"),
    ({"ingresses": [ingress(port=8080)]}, "has no port 8080. It has 80"),
    ({"ingresses": [ingress(cls="other")]}, "IngressClass other does not exist"),
    ({"ingresses": [ingress()], "pods": [web(ready=False)], "endpointslices": [piece(("web-1", False))]}, "not Ready"),
    ({"ingresses": [ingress()], "services": [service(selector={"app": "typo"})], "endpointslices": []}, "No Pod has the labels"),
    ({"ingresses": [ingress()], "services": [service(target="nope")], "endpointslices": []}, "no port that fits targetPort"),
    ({"ingresses": [ingress()], "networkpolicies": [{"metadata": meta("deny"), "spec": {"podSelector": {}, "policyTypes": ["Ingress"]}}]}, "blocks incoming traffic on port 8080"),
])
def test_closed_way_names_the_reason(data, words):
    p = path("ingresses/shop/shop", **data)
    assert p["state"] == "bad" and any(words in b for b in p["breaks"]), p["breaks"]


def test_skipped_ingress_rule_names_the_rule_that_answers():
    both = ingress()
    both["spec"]["rules"][0]["http"]["paths"].append({"path": "/old", "pathType": "Prefix", "backend": {"service": {"name": "gone", "port": {"number": 80}}}})
    p = path("ingresses/shop/shop", ingresses=[both])
    assert any("shop.test/old" in b and "go to the rule shop.test/ and get the wrong application" in b for b in p["breaks"])


def test_route_status_for_each_listener():
    answered = route()
    answered["status"]["parents"][0]["parentRef"]["sectionName"] = "http"
    assert path("httproutes/shop/shop", gateways=[gateway()], httproutes=[answered])["state"] == "ok"


def test_policy_with_a_named_port_is_open():
    rule = {"metadata": meta("p"), "spec": {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [{"ports": [{"port": "http"}]}]}}
    assert path("ingresses/shop/shop", ingresses=[ingress()], networkpolicies=[rule])["state"] == "ok"


def test_service_shows_all_entries_and_the_way_inside():
    p = path("services/shop/web", ingresses=[ingress()])
    assert {n["kind"] for n in p["nodes"] if n["column"] == 0} == {"Address", "Pods in the cluster"}


def gateway(port=80, **listener):
    return {"metadata": meta("public"), "spec": {"gatewayClassName": "demo", "listeners": [{"name": "http", "protocol": "HTTP", "port": port, **listener}]},
            "status": {"addresses": [{"value": "1.2.3.4"}], "conditions": [cond("Programmed", "True")]}}


def route(host="shop.test", accepted="True", backend="web"):
    return {"metadata": meta("shop"), "spec": {"parentRefs": [{"name": "public"}], "hostnames": [host], "rules": [{"backendRefs": [{"name": backend, "port": 80}]}]},
            "status": {"parents": [{"parentRef": {"name": "public"}, "conditions": [cond("Accepted", accepted, "Reason", "because")]}]}}


def test_gateway_and_http_route():
    assert path("httproutes/shop/shop", gateways=[gateway()], httproutes=[route()])["state"] == "ok"
    refused = path("httproutes/shop/shop", gateways=[gateway()], httproutes=[route(accepted="False")])
    assert refused["state"] == "bad" and "because" in " ".join(refused["breaks"])
    assert "No listener" in " ".join(path("httproutes/shop/shop", gateways=[gateway(hostname="*.other.test")], httproutes=[route()])["breaks"])
    assert "does not exist" in " ".join(path("httproutes/shop/shop", httproutes=[route()])["breaks"])


def test_listener_port_behind_a_load_balancer():
    lb = {**service("entry"), "status": {"loadBalancer": {"ingress": [{"ip": "1.2.3.4"}]}}}
    p = path("httproutes/shop/shop", gateways=[gateway(8000)], httproutes=[route()], services=[service(), lb], endpointslices=[piece(("web-1", True)), piece(("web-1", True), of="entry", port=8000)])
    assert "port 80 → 8000" in [e["label"] for e in p["edges"]] and ":80:1.2.3.4" in p["tests"][-1]


def test_host_names():
    assert same_host("*.a.test", "x.a.test") and same_host("a", "a") and not same_host("*.a.test", "x.b.test")


# ---------------------------------------------------------------- routes of other products
TRAEFIK = {"entryPoints": ["web"], "routes": [{"match": "Host(`a`)", "services": [{"name": "web", "port": 80}], "middlewares": [{"name": "x"}]}], "tls": {"secretName": "t"}, "password": "hunter2"}
CONTOUR = {"virtualhost": {"fqdn": "a"}, "routes": [{"conditions": [{"prefix": "/"}], "services": [{"name": "web", "port": 80}], "requestHeadersPolicy": {"set": [{"value": "hunter2"}]}}]}
ISTIO = {"hosts": ["a"], "gateways": ["other/entry"], "http": [{"route": [{"destination": {"host": "web.shop.svc.cluster.local", "port": {"number": 80}}}], "headers": {"x": "hunter2"}}]}


@pytest.mark.parametrize("group, kind, spec", [("traefik.io", "IngressRoute", TRAEFIK), ("projectcontour.io", "HTTPProxy", CONTOUR), ("networking.istio.io", "VirtualService", ISTIO)])
def test_only_the_routing_part_of_a_custom_resource_is_kept(group, kind, spec):
    slim = _slim_custom({"metadata": {"name": "r", "namespace": "shop"}, "spec": spec}, crd("rs", kind, group))
    assert "hunter2" not in json.dumps(slim) and slim["_routing"]["rules"][0]["backends"][0]["name"] == "web"
    read_routing(group, kind, {"routes": 5, "http": "x", "gateways": 3, "entryPoints": 1})  # a strange form must not raise


def test_silent_route_problem_is_found():
    r = custom("r", "IngressRoute", "ingressroutes.traefik.io")
    r["_routing"] = read_routing("traefik.io", "IngressRoute", {**TRAEFIK, "routes": [{"match": "x", "services": [{"name": "webb", "port": 80}, {"name": "web", "port": 99}]}]})
    found = [f.summary for f in scan(cluster(**READY, customresourcedefinitions=[crd("ingressroutes", "IngressRoute", "traefik.io")], customresources=[r])).findings if f.id == "NET-ROUTE-BACKEND"]
    assert found == ["The Service shop/webb does not exist.", "The Service shop/web has no port 99."]


def test_private_key_of_an_openshift_route_and_header_values_are_dropped():
    assert "SECRET" not in json.dumps(_slim({"metadata": {}, "spec": {"tls": {"termination": "edge", "key": "SECRET"}}}))
    assert "SECRET" not in json.dumps(_slim({"metadata": {}, "spec": {"rules": [{"filters": [{"requestHeaderModifier": {"set": [{"name": "a", "value": "SECRET"}]}}]}]}}))


# ---------------------------------------------------------------- platforms
def labelled(**extra):
    n = node(version=extra.pop("version", "v1.34.2"))
    n["metadata"]["labels"] = extra.pop("labels", {})
    n["spec"].update(extra)
    return n


def spaces(*names):
    return [{"metadata": meta(n, None)} for n in names]


@pytest.mark.parametrize("expected, managed, data", [
    ("vanilla", False, {}),
    ("aks", True, {"nodes": [labelled(labels={"kubernetes.azure.com/agentpool": "np1"})]}),
    ("eks", True, {"nodes": [labelled(version="v1.34.1-eks-113cf36")]}),
    ("gke", True, {"nodes": [labelled(labels={"cloud.google.com/gke-nodepool": "p"})]}),
    ("openshift", False, {"namespaces": spaces("openshift-config"), "customresourcedefinitions": [crd("clusterversions", "ClusterVersion", "config.openshift.io")]}),
    ("tanzu", False, {"nodes": [labelled(version="v1.33.1+vmware.1-fips")]}),
    ("tanzu", False, {"namespaces": spaces("vmware-system-tkg")}),
    ("nkp", False, {"namespaces": spaces("kommander", "kommander-flux")}),
    ("aks", True, {"nodes": [labelled(labels={"kubernetes.azure.com/agentpool": "np1"})], "namespaces": spaces("kommander-flux")}),
    ("k3s", False, {"nodes": [labelled(version="v1.34.1+k3s1")]}),
    ("rke2", False, {"nodes": [labelled(version="v1.34.1+rke2r1")]}),
    ("kind", False, {"nodes": [labelled(providerID="kind://docker/kind/n")]}),
])
def test_platform(expected, managed, data):
    found = detect(cluster(**data))
    assert (found.id, found.managed) == (expected, managed) and (found.signs or expected == "vanilla")


def test_advice_fits_the_platform():
    n = labelled(labels={"kubernetes.azure.com/agentpool": "np1"})
    n["status"]["conditions"] = [cond("Ready", "Unknown")]
    fix = next(f for f in scan(cluster(nodes=[n])).findings if f.id == "NODE-UNKNOWN").fix_steps()
    assert "node pool" in fix[0]


@pytest.mark.parametrize("labels, words", [
    ({"kustomize.toolkit.fluxcd.io/name": "apps", "kustomize.toolkit.fluxcd.io/namespace": "flux-system"}, "Kustomization flux-system/apps"),
    ({"argocd.argoproj.io/instance": "shop"}, "Application shop"), ({"kapp.k14s.io/app": "1"}, "PackageInstall")])
def test_owner_that_undoes_changes_is_named(labels, words):
    sick = pod(state={"waiting": {"reason": "CrashLoopBackOff"}}, last={"exitCode": 1, "finishedAt": ago(9)}, restarts=3, labels=labels)
    fix = next(f for f in scan(cluster(pods=[sick]), logs=False).findings if f.id == "POD-CRASHLOOP").fix_steps()
    assert words in fix[0]


def test_system_namespaces():
    assert all(map(is_system_namespace, ("kube-system", "openshift-dns", "vmware-system-csi", "capi-system", "kommander"))) and not is_system_namespace("shop")


# ---------------------------------------------------------------- commands
def test_a_defect_in_one_check_does_not_stop_the_scan():
    strange = {"metadata": meta("odd"), "spec": {"ports": "text", "selector": {"app": "web"}}}
    c = cluster(pods=[web()], services=[strange], nodes=[node(ready="Unknown")])
    report = scan(c)
    assert "services" in report.broken and "NODE-UNKNOWN" in {f.id for f in report.findings}
    assert not validate(c, 0)["ok"]


def test_path_and_validate_commands(tmp_path, capsys):
    file = str(tmp_path / "c.json")
    cluster(**READY, ingressclasses=[CLASS], ingresses=[ingress(), {**ingress("gone"), "metadata": meta("bad")}]).save(file)
    assert cli.main(["path", "ing/shop", "-n", "shop", "--from-snapshot", file]) == 0
    assert "Pod web-1" in capsys.readouterr().out
    assert cli.main(["path", "ingress/bad", "--from-snapshot", file]) == 1
    assert cli.main(["path", "ingress/nope", "--from-snapshot", file]) == 2
    assert cli.main(["path", "nope", "--from-snapshot", file]) == 2
    assert cli.main(["validate", "--from-snapshot", file]) == 0


def test_path_reads_the_namespace_of_the_entry_too(monkeypatch):
    asked = []

    class Reader:
        def __init__(self, *args):
            pass

        def collect(self, namespaces, progress, custom):
            asked.append(namespaces)
            return cluster(**READY, ingressclasses=[CLASS], ingresses=[ingress()])
    monkeypatch.setattr(cli, "LiveReader", Reader)
    assert cli.main(["path", "ingress/shop", "-n", "shop", "-q"]) == 0
    assert asked == [[]]
