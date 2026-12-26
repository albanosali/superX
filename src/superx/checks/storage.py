from __future__ import annotations

from ..models import Finding, Severity, key
from ..util import duration, events_for, is_finished, short, similar
from . import check

DEFAULT = "storageclass.kubernetes.io/is-default-class"


def default_classes(c) -> list:
    return [s["metadata"]["name"] for s in c.list("storageclasses") if (s["metadata"].get("annotations") or {}).get(DEFAULT) == "true"]


@check("STOR-PVC-PENDING", "STOR-PVC-LOST", needs=["persistentvolumeclaims", "storageclasses", "pods"])
def claims(c):
    classes = {s["metadata"]["name"]: s for s in c.list("storageclasses")}
    for claim in c.list("persistentvolumeclaims"):
        meta, spec = claim["metadata"], claim["spec"]
        ns, name, phase = meta.get("namespace"), meta["name"], (claim.get("status") or {}).get("phase")
        if phase == "Lost":
            yield Finding("STOR-PVC-LOST", "PersistentVolumeClaim", ns, name, f"The volume {spec.get('volumeName')} no longer exists.")
        if phase != "Pending" or c.age(meta.get("creationTimestamp")) < 30:
            continue
        users = [p["metadata"]["name"] for p in c.list("pods") if p["metadata"].get("namespace") == ns and not is_finished(p)
                 and any((v.get("persistentVolumeClaim") or {}).get("claimName") == name for v in p["spec"].get("volumes") or [])]
        wanted = spec.get("storageClassName")
        events = events_for(c, "PersistentVolumeClaim", ns, name)
        # "waiting for first consumer" is a normal event and explains nothing
        warnings = [e for e in events if e.get("type") == "Warning"]
        evidence = [f"storageClassName: {wanted if wanted is not None else 'not set'}, size: "
                    f"{spec.get('resources', {}).get('requests', {}).get('storage')}, access: {short(spec.get('accessModes') or [])}",
                    f"used by: {short(users) or 'no Pod'}", f"event: {warnings[0]['message']}" if warnings else ""]
        severity, depends = None, []
        if wanted is None:
            text = "The claim names no StorageClass, and the cluster has no default."
            fix = [f"Mark a class as default: `kubectl annotate storageclass <name> {DEFAULT}=true`. Classes: {short(classes) or 'none, so install a storage driver first'}."]
            depends = [key("Cluster", None, "storageclass")]
        elif wanted == "":
            text = "The claim waits for a volume that somebody creates by hand (storageClassName is empty)."
            fix = ["Create a PersistentVolume with the same access mode, enough space and no class. Or name a StorageClass in a new claim."]
        elif wanted not in classes:
            volumes = [v for v in c.list("persistentvolumes") if v["spec"].get("storageClassName") == wanted]
            text = f"The StorageClass {wanted} does not exist" + (", and no free volume with this class fits." if volumes else ".")
            guess = similar(wanted, classes)
            evidence.append(f"classes in the cluster: {short(classes) or 'none'}")
            fix = [f"{f'Did you mean {guess}? ' if guess else ''}The class of a claim cannot be changed. Save the claim with "
                   f"`kubectl -n {ns} get pvc {name} -o yaml`, delete it, and create it again with an existing class. A Pending claim holds no data.",
                   f"Or create the StorageClass {wanted}."]
        elif classes[wanted].get("volumeBindingMode") == "WaitForFirstConsumer" and not users:
            text, severity = "The claim waits for the first Pod that uses it. This is normal (WaitForFirstConsumer).", Severity.INFO
            fix = ["Nothing to repair. Create a Pod that uses the claim, or delete the claim if it is not needed."]
        else:
            provisioner = classes[wanted].get("provisioner")
            text = f"The provisioner {provisioner} has not created a volume for {duration(c.age(meta['creationTimestamp']))}."
            fix = ["Check that the storage driver runs: `kubectl get pods -A | grep -i -E 'csi|provisioner'`, and read its log.",
                   "Compare the access mode with what the driver can do. Many drivers cannot do ReadWriteMany."]
            if provisioner == "kubernetes.io/no-provisioner":
                text = "The class has no provisioner, so a volume must be created by hand."
                fix = [f"Create a PersistentVolume with storageClassName {wanted}, the same access mode and enough space."]
        yield Finding("STOR-PVC-PENDING", "PersistentVolumeClaim", ns, name, text, evidence=evidence, fix=fix, severity=severity, depends=depends)


@check("STOR-PV-STATE", needs=["persistentvolumes"])
def volumes(c):
    for volume in c.list("persistentvolumes"):
        phase, spec = (volume.get("status") or {}).get("phase"), volume["spec"]
        if phase not in ("Failed", "Released"):
            continue
        claim = spec.get("claimRef") or {}
        yield Finding("STOR-PV-STATE", "PersistentVolume", None, volume["metadata"]["name"], f"The volume is {phase}.",
                      evidence=[f"old claim: {claim.get('namespace')}/{claim.get('name')}",
                                f"reclaim policy: {spec.get('persistentVolumeReclaimPolicy')}, size: {(spec.get('capacity') or {}).get('storage')}",
                                f"message: {volume['status']['message']}" if volume["status"].get("message") else ""],
                      severity=Severity.MEDIUM if phase == "Failed" else None)


@check("STOR-DEFAULT-CLASS", needs=["storageclasses"])
def default_class(c):
    found = default_classes(c)
    if len(found) == 1 or not c.list("storageclasses") and not c.list("persistentvolumeclaims"):
        return
    yield Finding("STOR-DEFAULT-CLASS", "Cluster", None, "storageclass",
                  f"{len(found)} classes are marked as default." if found else "No StorageClass is marked as default.",
                  evidence=[f"default: {short(found) or 'none'}", f"all: {short(s['metadata']['name'] for s in c.list('storageclasses')) or 'none'}"])


@check("STOR-ATTACH", needs=["volumeattachments"])
def attachments(c):
    for item in c.list("volumeattachments"):
        status = item.get("status") or {}
        error = status.get("attachError") or status.get("detachError")
        if error:
            spec = item["spec"]
            yield Finding("STOR-ATTACH", "VolumeAttachment", None, item["metadata"]["name"],
                          f"The volume {(spec.get('source') or {}).get('persistentVolumeName')} cannot be "
                          f"{'attached to' if status.get('attachError') else 'detached from'} the node {spec.get('nodeName')}.",
                          evidence=[f"message: {error.get('message')}", f"driver: {spec.get('attacher')}"],
                          depends=[key("Node", None, spec.get("nodeName"))])
