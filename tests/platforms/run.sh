#!/usr/bin/env bash
# Creates one kind of cluster, installs the parts that the platform uses, and compares superX with real requests.
set -euo pipefail
profile=$1
here=$(cd "$(dirname "$0")" && pwd)
step() { echo "::group::$*"; }
trap 'echo "::error::$profile stopped in line $LINENO: $BASH_COMMAND"; kubectl get pods -A -o wide 2>/dev/null | tail -40 || true' ERR

kind_cluster() {  # image, disable default network, kube-proxy mode
  cat > /tmp/kind.yaml <<X
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking: {disableDefaultCNI: ${2:-false}, kubeProxyMode: ${3:-iptables}}
nodes: [{role: control-plane}, {role: worker}]
X
  if [ "${2:-false}" = true ]; then kind create cluster --config /tmp/kind.yaml ${1:+--image $1}; else kind create cluster --config /tmp/kind.yaml ${1:+--image $1} --wait 180s; fi
}
load_balancer() {
  kubectl apply -f https://raw.githubusercontent.com/metallb/metallb/v0.15.2/config/manifests/metallb-native.yaml
  kubectl -n metallb-system rollout status deployment/controller --timeout=240s
  kubectl -n metallb-system rollout status daemonset/speaker --timeout=240s
  net=$(docker network inspect kind | jq -r '.[0].IPAM.Config[] | select(.Subnet | contains(".")) | .Subnet' | cut -d. -f1-2)
  for _ in $(seq 20); do
    kubectl apply -f - <<X && break || sleep 5
apiVersion: metallb.io/v1beta1
kind: IPAddressPool
metadata: {name: pool, namespace: metallb-system}
spec: {addresses: ["$net.255.200-$net.255.220"]}
---
apiVersion: metallb.io/v1beta1
kind: L2Advertisement
metadata: {name: l2, namespace: metallb-system}
X
  done
}
gateway_crds() { kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.4.1/standard-install.yaml; }
traefik() {
  helm repo add traefik https://traefik.github.io/charts > /dev/null
  helm install traefik traefik/traefik -n traefik --create-namespace --wait --timeout 5m --set providers.kubernetesGateway.enabled=true --set gateway.enabled=false
}
lab() {  # ingress class, gateway class, listener port
  sed -e "s/INGRESS_CLASS/$1/" -e "s/GATEWAY_CLASS/$2/" -e "s/protocol: HTTP, port: 80/protocol: HTTP, port: ${3:-80}/" "$here/../../examples/network-lab.yaml" | kubectl apply -f -
}
expected=kind
targets="ingress/shop"
case $profile in
  kind-*)  # plain Kubernetes, several versions, with Traefik
    kind_cluster "$(grep "^$profile " "$here/images.txt" | cut -d' ' -f2)"; load_balancer; gateway_crds; traefik; lab traefik traefik 8000
    kubectl apply -f "$here/extra-traefik.yaml"
    targets="$targets httproute/shop httproute/wrong-host ingressroute/crd-shop ingressroute/crd-broken" ;;
  nkp-parts)  # what NKP is made of: Cilium without kube-proxy, Traefik, Flux, Cluster API
    kind_cluster "" true none; gateway_crds
    helm repo add cilium https://helm.cilium.io/ > /dev/null
    helm install cilium cilium/cilium -n kube-system --set ipam.mode=kubernetes --set kubeProxyReplacement=true --set k8sServiceHost=kind-control-plane --set k8sServicePort=6443 --set operator.replicas=1
    kubectl -n kube-system rollout status daemonset/cilium --timeout=300s; kubectl wait --for=condition=Ready nodes --all --timeout=180s
    load_balancer; traefik
    kubectl apply --server-side -f https://github.com/fluxcd/flux2/releases/latest/download/install.yaml; kubectl -n flux-system rollout status deployment/source-controller --timeout=240s
    curl -sSfLo /tmp/clusterctl https://github.com/kubernetes-sigs/cluster-api/releases/latest/download/clusterctl-linux-amd64; chmod +x /tmp/clusterctl
    CLUSTER_TOPOLOGY=true /tmp/clusterctl init --infrastructure docker --wait-providers
    lab traefik traefik 8000; kubectl apply -f "$here/extra-traefik.yaml"
    targets="$targets httproute/shop httproute/wrong-host ingressroute/crd-shop ingressroute/crd-broken" ;;
  tanzu-parts)  # what Tanzu is made of: Antrea, Contour, kapp-controller
    kind_cluster "" true; gateway_crds
    kubectl apply -f https://raw.githubusercontent.com/antrea-io/antrea/main/build/yamls/antrea.yml
    kubectl -n kube-system rollout status daemonset/antrea-agent --timeout=300s; kubectl wait --for=condition=Ready nodes --all --timeout=180s
    load_balancer
    kubectl apply -f https://github.com/carvel-dev/kapp-controller/releases/latest/download/release.yml
    kubectl apply -f https://projectcontour.io/quickstart/contour.yaml; kubectl -n projectcontour rollout status daemonset/envoy --timeout=300s
    kubectl apply -f - <<< '{"apiVersion": "networking.k8s.io/v1", "kind": "IngressClass", "metadata": {"name": "contour"}, "spec": {"controller": "projectcontour.io/ingress-controller"}}'
    lab contour contour; kubectl apply -f "$here/extra-contour.yaml"
    targets="$targets httpproxy/crd-shop httpproxy/crd-broken" ;;
  istio)  # Calico and Istio, with Ingress, Gateway API and VirtualService
    kind_cluster "" true; gateway_crds
    kubectl apply --server-side -f https://raw.githubusercontent.com/projectcalico/calico/v3.31.3/manifests/calico.yaml
    kubectl -n kube-system rollout status daemonset/calico-node --timeout=300s; kubectl wait --for=condition=Ready nodes --all --timeout=180s
    load_balancer
    (cd /tmp && curl -sSfL https://istio.io/downloadIstio | sh -); /tmp/istio-*/bin/istioctl install -y --set profile=default
    kubectl apply -f - <<< '{"apiVersion": "networking.k8s.io/v1", "kind": "IngressClass", "metadata": {"name": "istio"}, "spec": {"controller": "istio.io/ingress-controller"}}'
    lab istio istio; kubectl apply -f "$here/extra-istio.yaml"
    targets="httproute/shop httproute/wrong-host virtualservice/crd-shop virtualservice/crd-broken" ;;
  k3s)
    curl -sfL https://get.k3s.io | sh -s - --write-kubeconfig-mode 644; mkdir -p ~/.kube; cp /etc/rancher/k3s/k3s.yaml ~/.kube/config
    for _ in $(seq 60); do kubectl -n kube-system get deployment traefik > /dev/null 2>&1 && break; sleep 5; done
    kubectl -n kube-system rollout status deployment/traefik --timeout=240s; gateway_crds || true
    expected=k3s; lab traefik traefik 8000; kubectl apply -f "$here/extra-traefik.yaml"; targets="$targets ingressroute/crd-shop ingressroute/crd-broken" ;;
  rke2)
    curl -sfL https://get.rke2.io | sudo sh -; sudo systemctl enable --now rke2-server.service
    mkdir -p ~/.kube; sudo cat /etc/rancher/rke2/rke2.yaml > ~/.kube/config; kubectl wait --for=condition=Ready nodes --all --timeout=300s
    expected=rke2; gateway_crds; lab traefik none; kubectl apply -f "$here/extra-traefik.yaml"; targets="$targets ingressroute/crd-shop ingressroute/crd-broken" ;;
  minikube)
    minikube start --driver=docker --wait=all; expected=minikube; gateway_crds; lab none none; targets="" ;;
esac
kubectl -n superx-net rollout status deployment/web --timeout=300s
sleep 75  # superX gives new objects one minute before it reports a problem
python3 "$here/compare.py" "$expected" $targets
superx scan --detail brief -q | tail -60
