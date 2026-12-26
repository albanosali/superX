#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
trap 'echo "::error::stopped in line $LINENO: $BASH_COMMAND"; kubectl get pods -A 2>/dev/null | tail -40 || true' ERR
printf 'kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\nnodes: [{role: control-plane}, {role: worker}, {role: worker}]\n' > /tmp/kind.yaml
kind create cluster --config /tmp/kind.yaml --wait 180s
kubectl cordon kind-worker2   # the node that dies later must not run a controller
git clone -q --depth 1 --branch v0.134.1-d2iq.1 https://github.com/nutanix-cloud-native/troubleshoot /tmp/troubleshoot
(cd /tmp/troubleshoot && go build -o /tmp/support-bundle ./cmd/troubleshoot)
kubectl apply --server-side -f https://github.com/fluxcd/flux2/releases/latest/download/install.yaml > /dev/null
curl -sSfLo /tmp/clusterctl https://github.com/kubernetes-sigs/cluster-api/releases/latest/download/clusterctl-linux-amd64; chmod +x /tmp/clusterctl
export NUTANIX_ENDPOINT=192.0.2.1 NUTANIX_USER=x NUTANIX_PASSWORD=x NUTANIX_INSECURE=true NUTANIX_PORT=9440
/tmp/clusterctl init --infrastructure nutanix --wait-providers
kubectl -n flux-system rollout status deployment/helm-controller --timeout=240s
kubectl apply -f "$here/broken.yaml"; kubectl apply -f "$here/../../examples/broken-lab.yaml"
sleep 240                              # Flux and CAPX need some time until they report the problem
docker stop kind-worker2 > /dev/null   # a node that dies
sleep 150
kubectl -n capx-system logs deployment/capx-controller-manager --tail=3 | cut -c1-900 | sed 's/^/::notice title=capx::/'
superx scan -o json -q -f /tmp/a.json
cd /tmp; ./support-bundle --interactive=false --output /tmp/nkp-bundle.tar.gz "$here/spec.yaml" > /tmp/collect.log 2>&1 || true
ls -la /tmp/nkp-bundle.tar.gz || { echo "::error::$(tail -c 1500 /tmp/collect.log | tr '\n' ' ')"; exit 1; }
curl -sSfL https://github.com/mhrabovcin/troubleshoot-live/releases/download/v0.3.0/troubleshoot-live_v0.3.0_linux_amd64.tar.gz -o live.tar.gz
echo "::notice::troubleshoot-live v0.3.0 sha256 $(sha256sum live.tar.gz | cut -d' ' -f1)"
mkdir -p /tmp/bin; tar xzf live.tar.gz -C /tmp/bin; export PATH=/tmp/bin:$PATH
superx scan -o json -q -f /tmp/a2.json
kind delete cluster   # from now on there is only the bundle
python3 "$here/compare.py"
