"""The few fields of a spec that connect one platform object to another (Flux, Cluster API, Kommander, MetalLB).

superX does not keep the spec of a custom resource, because it can contain passwords. This list names what it does keep.
"""

from __future__ import annotations

import re

FLUX_SOURCES = {"OCIRepository", "HelmRepository", "GitRepository", "HelmChart", "Bucket"}


def _ref(value, kind=""):
    if not isinstance(value, dict) or not isinstance(value.get("name"), str):
        return None
    return {"kind": str(value.get("kind") or kind), "ns": value.get("namespace"), "name": value["name"]}


def _list(value) -> list:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def read_refs(group: str, kind: str, spec: dict) -> dict:
    """{"uses": [references], and single plain values}"""
    uses, out = [], {}
    if group.endswith("toolkit.fluxcd.io"):
        uses += [_ref(d, kind) for d in _list(spec.get("dependsOn"))]
        chart = _dict(_dict(spec.get("chart")).get("spec"))
        uses += [_ref(spec.get("sourceRef")), _ref(spec.get("chartRef")), _ref(chart.get("sourceRef"))]
        secrets = [_ref(spec.get(n), "Secret") for n in ("secretRef", "certSecretRef", "proxySecretRef")]
        uses += secrets
        uses += [_ref(v) for v in _list(spec.get("valuesFrom")) + _list(_dict(spec.get("postBuild")).get("substituteFrom")) if not v.get("optional")]
        for name in ("releaseName", "targetNamespace", "storageNamespace", "path", "interval"):
            if isinstance(spec.get(name), str):
                out[name] = spec[name]
        if kind in FLUX_SOURCES and isinstance(spec.get("url"), str):
            from .cluster import redact
            out["url"] = redact(spec["url"])
        if chart.get("chart"):
            out["chart"] = f"{chart['chart']} {chart.get('version', '')}".strip()
    elif group.endswith("cluster.x-k8s.io"):
        uses += [_ref(spec.get(n)) for n in ("infrastructureRef", "controlPlaneRef")]
        uses += [_ref(_dict(spec.get("bootstrap")).get("configRef"))]
        machine = _dict(_dict(spec.get("template")).get("spec")) or _dict(spec.get("machineTemplate"))
        uses += [_ref(machine.get("infrastructureRef"))]
        for name in ("clusterName", "version", "replicas", "providerID", "failureDomain"):
            if isinstance(spec.get(name), (str, int)):
                out[name] = spec[name]
        topology = _dict(spec.get("topology"))
        if topology.get("version"):
            out["version"] = str(topology["version"])
        endpoint = _dict(spec.get("controlPlaneEndpoint"))
        if endpoint.get("host"):
            out["endpoint"] = f"{endpoint['host']}:{endpoint.get('port', 6443)}"
        central = _dict(spec.get("prismCentral"))
        if central.get("address"):
            out["prismCentral"] = f"{central['address']}:{central.get('port', 9440)}"
    elif group.startswith("kommander.") or group.endswith(".kommander.mesosphere.io") or group.endswith("kommander.d2iq.io"):
        uses += [_ref(spec.get(n)) for n in ("appRef", "clusterRef", "kubeconfigRef", "clusterTunnelConnectorRef", "licenseSecretRef")]
        capi = _dict(_dict(spec.get("clusterRef")).get("capiCluster"))
        uses += [_ref(capi, "Cluster")]
        for name in ("namespaceName", "workspaceNamespace"):
            if isinstance(spec.get(name), str):
                out[name] = spec[name]
    elif group == "core.kubefed.io":
        if isinstance(spec.get("apiEndpoint"), str):
            out["endpoint"] = spec["apiEndpoint"]
        uses += [_ref(spec.get("secretRef"), "Secret")]
    elif group == "metallb.io":
        if isinstance(spec.get("addresses"), list):
            out["addresses"] = [str(a) for a in spec["addresses"]]
        if isinstance(spec.get("ipAddressPools"), list):
            out["pools"] = [str(a) for a in spec["ipAddressPools"]]
        if spec.get("autoAssign") is False:
            out["autoAssign"] = False
    # Operators that write a Secret. If they fail, the Secret is missing, and the Pods that use it do not start.
    creates = {"Certificate": spec.get("secretName"), "BucketAccess": spec.get("credentialsSecretName"), "ObjectBucketClaim": spec.get("bucketName") and True,
               "ExternalSecret": _dict(spec.get("target")).get("name") or True, "SealedSecret": True}.get(kind)
    if creates and re.search(r"cert-manager\.io$|objectstorage\.k8s\.io$|objectbucket\.io$|external-secrets\.io$|bitnami\.com$", group):
        out["creates"] = creates if isinstance(creates, str) else ""  # "" = a Secret with the name of the object
    uses = [u for u in uses if u]
    if uses:
        out["uses"] = uses
    return out
