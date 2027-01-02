# superX

superX finds problems in a Kubernetes cluster, explains them, and shows how to fix them.

It works with a **running cluster** and with the **support bundles** of `nkp diagnose`, also for several clusters together (management and workload).

## Quick start

```bash
pipx install git+https://github.com/albanosali/superX.git

superx scan                                 # check the cluster of your current kubectl context
superx serve                                # the same as a dashboard with history, on port 8088
superx bundle mgmt.tar.gz prod-1.tar.gz     # find the problems in NKP support bundles, no cluster needed
```

## What you get

For each problem:

- **what is wrong**, with the evidence from your cluster (status, events, last log lines)
- **how it works**: which components are involved and how they work together
- **commands to check it yourself**, with your real names filled in
- **repair steps** for your exact case, and a command that proves the repair
- **links** to the official Kubernetes documentation

superX also separates causes from results. If a Pod crashes, its Deployment, its Service and the operator object that created it have problems too. superX shows the crash first and links the others to it.

**superX only reads.** It never changes anything in the cluster. You decide which commands to run.

```text
 HIGH  [1] The container image cannot be pulled
    Deployment superx-lab/bad-image  (POD-IMAGE-PULL)

  What is wrong
    The image registry.invalid/team/does-not-exist:v9 cannot be pulled: the node cannot resolve
    the name of the registry.

  How to fix it
    1. Check the registry name for a typing error. If it is wrong: `kubectl -n superx-lab set image
       deployment/bad-image app=<correct-image>`.
    2. If the name is right, test the DNS of the node with `getent hosts <registry>`. The node uses
       its own /etc/resolv.conf and not CoreDNS.
```

![The dashboard: every Pod is a cell inside its node](docs/dashboard.png)

## Contents

- [Quick start](#quick-start)
- [What you get](#what-you-get)
- [Requirements](#requirements)
- [Installation](#installation)
- [First scan](#first-scan)
- [Usage](#usage)
- [Dashboard](#dashboard)
- [Support bundles (nkp diagnose)](#support-bundles-nkp-diagnose)
- [Traffic paths](#traffic-paths)
- [Platforms](#platforms)
- [Options](#options)
- [What superX checks](#what-superx-checks)
- [CRDs and custom resources](#crds-and-custom-resources)
- [Read-only access](#read-only-access)
- [Practice with the broken lab](#practice-with-the-broken-lab)
- [If superX itself has a problem](#if-superx-itself-has-a-problem)
- [Privacy](#privacy)
- [Limits of this version](#limits-of-this-version)
- [Development](#development)

## Requirements

- Python 3.10 or newer
- `git` for the installation
- For a running cluster: a kubeconfig that works. Test it with `kubectl get nodes`.
- For support bundles: no cluster and no kubeconfig are needed.

superX runs on your computer. It does not install anything in the cluster.

## Installation

### With pipx (recommended)

[pipx](https://pipx.pypa.io) gives superX its own environment and puts the command `superx` on your PATH.

```bash
pipx install git+https://github.com/albanosali/superX.git
superx --version
```

### With pip in a virtual environment

```bash
python3 -m venv ~/.venvs/superx
source ~/.venvs/superx/bin/activate        # Windows: .venvs\superx\Scripts\activate
pip install git+https://github.com/albanosali/superX.git
superx --version
```

### From the source code

```bash
git clone https://github.com/albanosali/superX.git
cd superX
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
superx --version
```

### Update and remove

```bash
pipx reinstall superx-k8s      # get the newest version
pipx uninstall superx-k8s
```

### If the installation fails

| Message | What to do |
|---|---|
| `neither 'setup.py' nor 'pyproject.toml' found` | This came from an older state of the repository. Run `pipx install --force git+https://github.com/albanosali/superX.git` again. |
| `'superx-k8s' already seems to be installed` | Add `--force` to the command. Do this also if you installed superX from a branch such as `@superx-v0.4.0`, because `pipx reinstall` stays on that branch. |
| `superx: command not found` | Run `pipx ensurepath` and open a new terminal. |
| `requires a different Python` | superX needs Python 3.10 or newer: `pipx install --python python3.12 git+https://github.com/albanosali/superX.git` |
| `pipx: command not found` | Install [pipx](https://pipx.pypa.io/stable/installation/), or use pip as shown above. |

## First scan

```bash
kubectl config current-context    # is this the right cluster?
superx scan
```

The report has these parts:

| Part | Meaning |
|---|---|
| Problems to fix | Root causes, the most serious first. Start here. |
| Results of the problems above | Caused by a finding in the first part. They normally go away when you fix the cause. |
| Smaller points and recommendations | Low and info findings, one line each |
| Custom resources | Every CRD, how many objects were inspected, and how many have problems |
| Not checked | What superX could not read, for example because of missing rights |

| Severity | Meaning |
|---|---|
| CRITICAL | The cluster or a central part does not work, or it is open to strangers |
| HIGH | An application or an important function does not work |
| MEDIUM | Something works only partly or will fail soon |
| LOW | A weakness, or something to clean up |
| INFO | Good to know |

## Usage

```bash
# Everything, with a full explanation for each finding
superx scan --detail full

# One line for each finding
superx scan --detail brief

# Only some namespaces (kube-system is always read too, because DNS and the control plane live there)
superx scan -n shop -n payments

# Another cluster
superx scan --context kind-training
superx scan --kubeconfig ~/clusters/prod.yaml

# Only some areas or checks, or leave some out
superx scan --only POD,NET-DNS
superx scan --skip BP,SEC

# Only serious problems
superx scan --min-severity high

# Reports for other people or tools
superx scan -o html -f superx-report.html
superx scan -o markdown -f superx-report.md
superx scan -o json | jq '.findings[] | {id, name, summary}'

# In a pipeline: exit code 1 if there is a high or critical finding
superx scan --fail-on high
```

Learn without a cluster:

```bash
superx checks                    # list all checks
superx checks NET                # only one area
superx explain POD-CRASHLOOP     # what it means, how it works, how to fix it
```

Save the state now and look at it later, or on another computer:

```bash
superx snapshot cluster.json.gz
superx scan --from-snapshot cluster.json.gz
```

## Dashboard

```bash
superx serve
```

superX then scans the cluster every 60 seconds and shows the result in the browser. It listens on `0.0.0.0`, so you can open it from this machine and from other machines in your network. It prints the addresses when it starts:

```text
  http://localhost:8088/?token=...
  http://192.168.1.20:8088/?token=...
```

Open one of them once. Your browser then stays signed in for 30 days.

### Menus

| Menu | What it shows |
|---|---|
| Overview | Every Pod as a cell inside its node, the health score, what to fix first, and what changed |
| Issues | All findings with the full explanation, filters, and report download |
| History | Issues, health and Pods over time, times when the cluster did not answer, and the life of each issue. Select a column to see the issues of that moment. |
| Traffic map | Ingress or route, Service, workload and storage of a namespace, with their connections |
| Network, Traffic paths | Every way into the cluster. Select a Gateway, Ingress, route or Service to open its map. See [Traffic paths](#traffic-paths). |
| Check guide | The explanation of every check |
| Cluster, Workloads, Network, Storage, Configuration, Access | One list for each type: nodes, Pods, Deployments, Services, volumes, roles and so on |
| Custom resources | All CRDs, and one menu for each CRD with its objects |

Every object has its own page: issues, containers, logs, conditions, events, related objects and YAML. The search field finds any object by name, kind or namespace. The key `/` opens it.

The **health score** is 100 without problems. It falls with each root cause: `100 * 40 / (40 + points)`, with 25 points for each critical, 8 for each high, 3 for each medium and 1 for each low cause. Best-practice and event findings do not count.

### Security

The dashboard shows a lot about your cluster, so protect it:

- **Token.** Nobody gets in without it. superX creates it at the first start and stores it in `~/.local/share/superx/token`. For a new token, delete this file and start superX again. You can also set your own with `--token` or the variable `SUPERX_TOKEN`.
- **Encryption.** Plain `http` can be read by others in the network. In shared networks use your own certificate: `superx serve --tls-cert cert.pem --tls-key key.pem`.
- **Only this machine.** `superx serve --host 127.0.0.1`
- **Rights.** Use the account from [Read-only access](#read-only-access). The dashboard has no button that changes the cluster.

If another machine cannot open the page, allow the port in the firewall of this machine, for example `sudo ufw allow 8088/tcp` or `sudo firewall-cmd --add-port=8088/tcp`.

### History

The history is a SQLite file in `~/.local/share/superx/history.db`. It keeps 30 days. Each cluster has its own history in the same file. superX records only while `superx serve` runs.

### Run it all the time

On Linux with systemd, save this as `/etc/systemd/system/superx.service`:

```ini
[Unit]
Description=superX dashboard
After=network-online.target
Wants=network-online.target

[Service]
User=YOUR_USER
Environment=KUBECONFIG=/home/YOUR_USER/.kube/config
ExecStart=/home/YOUR_USER/.local/bin/superx serve
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now superx
journalctl -u superx | head -20     # shows the addresses with the token
```

To watch several clusters, start one `superx serve` for each, with a different `--context` and `--port`.

## Support bundles (nkp diagnose)

superX can examine a cluster that you cannot reach. It reads the archive that `nkp diagnose` writes (or `dkp diagnose`, or any [troubleshoot.sh](https://troubleshoot.sh) bundle) and tells you where to start.

```bash
# 1. On a machine with access: one bundle for each cluster
nkp diagnose --kubeconfig management.conf --bundle-name-prefix mgmt-
nkp diagnose --kubeconfig prod-1.conf --bundle-name-prefix prod-1-

# 2. Anywhere: give all bundles to superX
superx bundle mgmt-support-bundle-*.tar.gz prod-1-support-bundle-*.tar.gz
```

The terminal shows the causes at once, then the dashboard opens with all clusters:

```text
START HERE (causes only, the most serious first, then the lowest layer)

 1. CRITICAL  Prism Central refuses the login  [LOG-PRISM-LOGIN]
    nkp-mgmt | Infrastructure | Deployment capx-system/capx-controller-manager
    40 lines in its log, the last one 57s before the bundle was made.
    It explains 5 other problems.
    Fix: Test the user and password in the Prism Central console.

 2. CRITICAL  A node has stopped reporting  [NODE-UNKNOWN]
    prod-1 | Nodes | Node prod-1-md-0-w2
    In nkp-mgmt: Machine team-a/prod-1-md-0-w2. This is the machine of that node on the management cluster. Look at both.
```

![Start here: the causes on the left, the layers of every cluster on the right](docs/bundle.png)

You can try it without a cluster. This writes two invented bundles and opens them:

```bash
git clone https://github.com/albanosali/superX.git && cd superX
python3 tests/bundles.py /tmp/bundles
superx bundle /tmp/bundles/*.tar.gz
```

### How it finds the start

- **Layers.** Infrastructure, nodes, control plane, network, storage, platform services, sign-in, applications. A broken layer breaks what is above it. Of two equally serious causes, the lower layer comes first.
- **Chains.** superX follows the references: Kustomization → HelmRelease → Pod → Secret → the object that should have created the Secret. The list shows only the end of the chain.
- **Clusters together.** superX sees which bundle is the management cluster, and connects a node of a workload cluster to its Machine there. It also names the clusters that have no bundle.
- **All logs.** It searches every Pod log and node file for lines with one clear meaning: refused logins at Prism Central, etcd without space, wrong clocks, expired certificates, full disks and more. Lines older than one day do not count.
- **Every custom resource.** It reads every object of every CRD, as in a live cluster.

### New pages in the dashboard

| Page | What it shows |
|---|---|
| Start here | The causes of all clusters in the order of repair, and the layers of each cluster. Select a cell to see its issues. |
| Search the logs | Finds a text in all Pod logs and node files of all clusters. |
| Files from the nodes | What the collector took from each node, and what it could not read. |

With several bundles, choose the cluster at the top of the page. All ages are counted from the moment when the bundle was made.

### Use kubectl on a bundle

superX works with [troubleshoot-live](https://github.com/mhrabovcin/troubleshoot-live). This program starts a real kube-apiserver and etcd on your computer and loads the bundle into it.

1. Download it from its [releases page](https://github.com/mhrabovcin/troubleshoot-live/releases) and put it in a folder of your PATH.
2. Start `superx bundle` as before. superX starts one API for each bundle in the background, reads the cluster again from that API, and prints the kubeconfig:

```text
  kubectl   prod-1 is ready: export KUBECONFIG=/home/me/prod-1.kubeconfig
```

superX does this work for you: it replaces the hidden values (`***HIDDEN***`) that would stop the import, chooses free ports, raises the limit of open files, and stops all servers at the end (Ctrl+C).

troubleshoot-live downloads kube-apiserver and etcd at the first start, so it needs the internet once for each Kubernetes version. Without internet, superX still finds the same problems: it then reads the files itself.

| `--engine` | What happens |
|---|---|
| `auto` (default) | The result of the files at once. The APIs start in the background if troubleshoot-live is installed. |
| `direct` | Only the files. The fastest way. |
| `live` | With `--no-dashboard`: wait for the API and make the report from it. |

### What a bundle does not have

- **Autoscalers and API services** are not collected, so these checks are listed as not checked.
- **Secrets**: a bundle has only some of them. superX does not report a Secret as missing just because it is not in the bundle. It needs an event or a message that says so.
- **No controllers run** in the API of troubleshoot-live. You can read, but a Pod that you create there never starts.

## Traffic paths

![The way of the traffic from the address to the Pods](docs/traffic-path.png)

In the dashboard, open a Gateway, an Ingress, a route or a Service. The page shows the complete way of the traffic, from left to right:

| Column | What you see |
|---|---|
| Clients | The address of the load balancer, the node port, or the name that Pods use inside the cluster |
| Entry | The listener of the Gateway or the ingress controller, with port, protocol, host and certificate |
| Route | Each rule with host and path |
| Service | The cluster address, and which port leads to which port in the Pod |
| Endpoint | Each Pod with its address, port, node and state |

Moving dots show where traffic can pass. A red line with a cross shows where it stops, and the reason stands on the card. Select a card to see its details, its connections and a link to the object. Below the map are the steps in words and commands to test each step.

The same in the terminal:

```bash
superx path ingress/shop -n shop
superx path gateway/public -n infra
superx path service/web -n shop -o json      # exit code 1 if the way is closed
```

Here `-n` only says where the object is. superX still reads all namespaces, because the entry is normally in another one. If you limit `superx serve` with `-n`, include the namespace of your ingress controller, or the map cannot show the outside port.

superX finds these problems on the way:

- the Service does not exist, or the rule names a port that the Service does not have
- the selector fits no Pod, or `targetPort` does not exist in the Pods
- the Pods are not Ready
- the Gateway refuses the route, or no listener fits the host name
- the IngressClass or the TLS Secret is missing
- a NetworkPolicy blocks the port
- **a skipped rule**: Traefik and Contour leave out an Ingress rule with a wrong backend. The request then goes to the next rule that fits, so users get the wrong application and no error.

Supported types: Service, Ingress, Gateway, HTTPRoute, GRPCRoute, TLSRoute, TCPRoute, UDPRoute, Traefik IngressRoute, Contour HTTPProxy, Istio Gateway and VirtualService, OpenShift Route.

superX reads the configuration and the status. It sends no test traffic, so it cannot see a firewall outside the cluster.

## Platforms

superX uses only the standard Kubernetes API, so it works on every conformant cluster. It also recognises the platform and changes its advice. On AKS, for example, it does not tell you to edit files on a control plane that Microsoft runs. If Flux, Argo CD, Helm or kapp-controller manages an object, the repair steps say so, because these tools undo a change with `kubectl`.

| Platform | Recognised | Tested on a real cluster |
|---|---|---|
| Kubernetes 1.34, 1.35, 1.36, 1.37 (kind) | yes | **yes**, on every change |
| K3s, RKE2, minikube | yes | **yes**, on every change |
| Nutanix NKP | yes | **only its parts**: Cilium without kube-proxy, Traefik, Flux and Cluster API |
| VMware Tanzu (TKG, VKS) | yes | **only its parts**: Antrea, Contour and kapp-controller |
| Azure AKS | yes | no |
| Amazon EKS, Google GKE, Red Hat OpenShift | yes | no |
| k0s, MicroK8s | yes | no |

For every route in these tests, the answer of superX is compared with a real HTTP request. The tests are in [tests/platforms](tests/platforms).

### Validate your own cluster

This command tests superX itself on your cluster. It reads only.

```bash
superx validate
```

```text
PASS  Connection         Kubernetes v1.36.4, 526 objects read in 0.6s
PASS  Platform           kind
PASS  Pod network        kindnet
PASS  Service proxy      kube-proxy
PASS  Entry controllers  traefik (traefik.io/ingress-controller)
PASS  Built-in types     42 readable, 0 not readable
PASS  CRDs               39 found, 9 objects read
PASS  Checks             all 42 groups of checks ran, 21 findings in 0.1s
PASS  Dashboard pages    526 pages can be opened
PASS  Traffic paths      12 paths, 4 open, 3 with a weak point, 5 closed

superX works on this cluster.
```

- **PASS**: this part works here.
- **WARN**: something could not be read or was not recognised. The rest is still correct.
- **FAIL**: superX has a defect on this cluster. Please open an issue with the output.

If you run it on AKS, Tanzu, NKP, EKS, GKE or OpenShift, please share the result.

## Options

### Commands

| Command | What it does |
|---|---|
| `superx scan` | Check the cluster and print a report |
| `superx serve` | Run the web dashboard with history |
| `superx bundle FILE...` | Find the problems in support bundles of one or several clusters |
| `superx path KIND/NAME` | Show the way of the traffic to or from one object |
| `superx validate` | Test superX itself on this cluster |
| `superx snapshot FILE` | Save the state of the cluster to a file |
| `superx explain ID` | Explain one check |
| `superx checks [AREA]` | List all checks |
| `superx rbac` | Print a read-only role for the custom resources of this cluster |

### Connection (`scan`, `serve`, `path`, `validate`, `snapshot`, `rbac`)

| Option | Meaning | Default |
|---|---|---|
| `--kubeconfig FILE` | kubeconfig file | `$KUBECONFIG` or `~/.kube/config` |
| `--context NAME` | kubeconfig context. The commands in the report use it too. | current context |
| `--in-cluster` | Use the ServiceAccount of the Pod that superX runs in | off |
| `-n`, `--namespace NS` | Only these namespaces. Repeat it or separate names with commas. | all |
| `--timeout SEC` | Time limit for one request | 20 |
| `--no-custom` | Do not look at CRDs and custom resources | off |
| `-q`, `--quiet` | No progress messages | off |

### What to check (`scan`)

| Option | Meaning | Default |
|---|---|---|
| `--only IDS` | Only these checks or areas | all |
| `--skip IDS` | Leave out these checks or areas | none |
| `--exclude-namespace NS` | Leave out findings of these namespaces | none |
| `--min-severity LEVEL` | Hide findings below `info`, `low`, `medium`, `high` or `critical` | `info` |
| `--no-logs` | Do not read container logs | off |
| `--log-lines N` | Log lines for each finding | 15 |
| `--from-snapshot FILE` | Check a saved snapshot instead of a live cluster | off |

### Report (`scan`)

| Option | Meaning | Default |
|---|---|---|
| `-o`, `--output FORMAT` | `text`, `markdown`, `json` or `html` | `text` |
| `-f`, `--file FILE` | Write the report to a file | screen |
| `--detail LEVEL` | Text report: `brief` = one line each, `auto` = explain the root causes, `full` = explain everything | `auto` |
| `--no-color` | No colors. The variable `NO_COLOR` works too. | off |
| `--fail-on LEVEL` | Exit code 1 if there is a finding of this level or higher | off |

### Dashboard (`serve`)

| Option | Meaning | Default |
|---|---|---|
| `--host ADDRESS` | Address to listen on | `0.0.0.0` (all) |
| `--port PORT` | Port | 8088 |
| `--interval SEC` | Seconds between two scans, 10 or more | 60 |
| `--retention DAYS` | Days to keep the history | 30 |
| `--data-dir DIR` | Folder for the history and the token | `~/.local/share/superx` |
| `--token TOKEN` | Your own access token (other users of this machine can see it in the process list, so prefer `SUPERX_TOKEN`) | created once |
| `--no-auth` | No sign-in. Everybody who can reach the port sees the cluster. | off |
| `--tls-cert FILE`, `--tls-key FILE` | Certificate and key for https | off |
| `--skip IDS`, `--exclude-namespace NS`, `--no-logs` | Same as for `scan` | |
| `--from-snapshot FILE` | Show a saved snapshot, for example in a training | off |

### Support bundles (`bundle`)

| Option | Meaning | Default |
|---|---|---|
| `BUNDLE...` | Archives (`.tar.gz`, `.tgz`, `.tar`) or unpacked folders, one for each cluster | needed |
| `--engine NAME` | `auto`, `direct` or `live`. See [Use kubectl on a bundle](#use-kubectl-on-a-bundle). | `auto` |
| `--troubleshoot-live FILE` | The program troubleshoot-live. The variable `TROUBLESHOOT_LIVE` works too. | the one in PATH |
| `--kubeconfig-dir DIR` | Folder for the kubeconfig files | this folder |
| `--live-timeout SEC` | Time limit for the start of one API | 900 |
| `--no-dashboard` | Print the report and stop | off |
| `-o`, `--output FORMAT` | `text`, `markdown`, `json` or `html` (no dashboard then) | `text` |
| `-f`, `--file FILE` | Write the report to a file. With `html` and several bundles you get one file for each cluster. | screen |
| `--limit N` | Text: number of causes | 10 |
| `--full` | Text: add the full report of every cluster | off |
| `--fail-on LEVEL` | Exit code 1 if there is a finding of this level or higher (without the dashboard) | off |
| `--host`, `--port`, `--token`, `--no-auth`, `--tls-cert`, `--tls-key`, `--data-dir` | Same as for `serve` | |
| `--skip IDS`, `--exclude-namespace NS`, `-q`, `--no-color` | Same as for `scan` | |

`superx scan`, `path`, `validate` and `serve` read a bundle too: `superx path service/web -n shop --from-snapshot bundle.tar.gz`.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Done |
| 1 | `--fail-on` was given, and there is such a finding |
| 2 | The cluster cannot be reached, or an option is wrong |

## What superX checks

108 checks in 17 areas. [docs/CHECKS.md](docs/CHECKS.md) explains every one of them.

| Area | Examples |
|---|---|
| `CP` Control plane | API server health and certificate, etcd, scheduler and controller manager, extension APIs, admission webhooks |
| `NODE` Nodes | NotReady, no heartbeat, memory or disk pressure, cordoned, full, version skew, wrong clock, certificates that expire |
| `POD` Pods | CrashLoopBackOff, OOMKilled, image pull, probes, Pending, volumes, sandbox and CNI errors, init containers, Terminating |
| `WORK` Workloads | Deployments, StatefulSets, DaemonSets, Jobs, CronJobs, autoscaling, disruption budgets, Pods rejected by quota or policy |
| `NET` Network | Services without endpoints, wrong ports, CoreDNS, kube-proxy, CNI, Ingress, Gateway API, NetworkPolicy that blocks DNS |
| `STOR` Storage | Pending or lost claims, StorageClasses, volumes, attach errors |
| `CFG` Configuration | Missing ConfigMaps, Secrets and ServiceAccounts, stuck namespaces, quotas |
| `CRD` Custom resource definitions | Not active, name conflicts, stuck deletion, conversion webhook, old stored versions |
| `CR` Custom resources | Every object of every CRD: not ready, failed, stuck, not processed by its operator |
| `FLUX` Flux delivery | Sources, Kustomizations and HelmReleases that fail or wait for each other |
| `CAPI` Cluster API | Clusters, control planes, node pools, machines, and the Nutanix provider (CAPX) |
| `NKP` NKP platform | The connection from the management cluster to its clusters (Kommander, KubeFed) |
| `LOG` Logs | Support bundles only: known problems in all Pod logs and node files |
| `BUN` Support bundle | What the collector could not read |
| `SEC` Security | Access for anonymous users, cluster-admin for applications, privileged containers |
| `BP` Best practice | Missing requests, limits and probes, `latest` images, Pods without a controller |
| `EVT` Events | Warnings that no other check explains, so that nothing is hidden |

## CRDs and custom resources

superX asks the cluster for **all** CRDs and reads **every object** that was created from them. There is no fixed list of products, so it also works with the operators of your own company.

For each object it reads:

- **conditions**, for example `Ready=False` or `Degraded=True`, with the reason and message of the operator
- **state fields**, for example `status.phase: Failed` or `status.health.status: Degraded`
- **deletion** that hangs on a finalizer
- **generation**: has the operator seen the last change?
- **warning events** of the object
- **the Pods, claims and other objects that it owns**, to find the real cause

The report ends with a list of all CRDs with objects. `--detail full` also lists the CRDs without objects. The JSON, HTML and Markdown reports always contain all of them.

superX knows the usual words for "good" and "bad" in a status. If an operator uses its own words, the object is counted as inspected, but superX cannot judge it.

## Read-only access

superX works with your normal kubeconfig. If you want an account that can do nothing else:

```bash
# 1. Account and role for the built-in types
kubectl apply -f https://raw.githubusercontent.com/albanosali/superX/main/deploy/rbac-readonly.yaml

# 2. Role for the CRDs of your cluster (run it again after you install a new operator)
superx rbac | kubectl apply -f -

# 3. A kubeconfig context with a token for 8 hours
CLUSTER=$(kubectl config view --minify -o jsonpath='{.contexts[0].context.cluster}')
kubectl config set-credentials superx --token="$(kubectl -n kube-system create token superx --duration=8h)"
kubectl config set-context superx --cluster="$CLUSTER" --user=superx

superx scan --context superx
```

This account cannot list Secrets, because Kubernetes has no right for "names only". superX then says in the report that Secrets were not read.

## Practice with the broken lab

[examples/broken-lab.yaml](examples/broken-lab.yaml) creates 21 typical faults in the namespace `superx-lab`. Use it only on a test cluster.

```bash
kind create cluster --name superx-lab
kubectl apply -f examples/broken-lab.yaml
sleep 90
superx scan -n superx-lab
```

A good exercise: find each fault with `kubectl` first, then compare with superX. Repair one fault, scan again, and watch its results disappear.

```bash
kind delete cluster --name superx-lab
```

## If superX itself has a problem

| Message or symptom | What to do |
|---|---|
| `superx: command not found` | Run `pipx ensurepath` and open a new terminal, or activate your virtual environment |
| `Cannot load the kubeconfig` | Check `kubectl config get-contexts`, or use `--kubeconfig` and `--context` |
| `Cannot reach the API server ... refused` | The API server is down or the port is wrong. With kind, run `docker ps -a`. |
| `... through the HTTP proxy of your shell` | Add the address of the API server to `NO_PROXY` and `no_proxy` |
| `does not accept your login (401)` | Your token or certificate has expired. Log in again. |
| Many lines under "Not checked" | Your account has too few rights. See [Read-only access](#read-only-access). |
| Another machine cannot open the dashboard | Allow the port in the firewall. Check that you did not use `--host 127.0.0.1`. |
| `cannot listen on 0.0.0.0:8088` | The port is in use. Choose another one with `--port`. |
| The scan is slow | Limit it with `-n`, or use `--no-custom` and `--no-logs` |

## Privacy

- superX sends requests only to your API server. The dashboard loads nothing from the internet.
- From ConfigMaps and Secrets it requests only the metadata, never the content.
- It removes the values of environment variables and the spec of custom resources before it keeps an object. For the route types of Traefik, Contour, Istio and the Gateway API it keeps only hosts, paths, ports and the names of Services, Gateways and TLS Secrets. For Flux, Cluster API, Kommander and MetalLB it keeps only the names of other objects, chart names, versions, addresses and the address pools.
- It masks passwords and tokens in log lines, arguments and status messages. This works with patterns, so it can miss some.

- **Support bundles**: superX unpacks an archive to a private temporary folder and deletes it at the end. The dashboard shows logs and node files, but not the ConfigMaps and Secrets of the bundle. A bundle of a customer can still contain private data, so use `--host 127.0.0.1` if only you need the dashboard.

Reports and snapshots contain names, events and log lines. Read them before you share them.

## Limits of this version

- In a live cluster superX sees what the API server knows. It does not log in to nodes, so it cannot read the logs of the kubelet or containerd. A support bundle has them.
- It does not send test traffic. A firewall between nodes, for example, shows up only through its results.
- It compares requests with node size, but it does not read live usage from metrics-server.
- On managed clusters (EKS, AKS, GKE) the control plane is only partly visible.
- The bundle reader is tested with the collector that NKP uses and with the real Flux and CAPX controllers, but on a kind cluster. superX has not yet seen a bundle from a real NKP installation.
- superX is not yet tested on real AKS, EKS, GKE, OpenShift, Tanzu and NKP clusters. See [Platforms](#platforms).

No tool can find every possible problem. If superX reports nothing and something still fails, start with `kubectl get events -A --sort-by=.lastTimestamp`.

## Development

```bash
pip install -e ".[dev]"
pytest
ruff check src tests
```

| Path | Content |
|---|---|
| `src/superx/knowledge.yaml` | Texts of all checks. No Python is needed to improve an explanation. |
| `src/superx/checks/` | The checks, one file for each area |
| `src/superx/cluster.py` | Reads the cluster or a snapshot |
| `src/superx/bundle.py`, `bundles.py`, `live.py` | Support bundles: reader, command, and the connection to troubleshoot-live |
| `src/superx/fleet.py`, `layers.py` | Several clusters together, layers and the order of repair |
| `src/superx/engine.py` | Runs the checks and links results to causes |
| `src/superx/server.py`, `views.py`, `history.py` | Dashboard: web server, content and history |
| `src/superx/web/` | Dashboard: page, style, script and font (Saira, SIL Open Font License) |
| `src/superx/paths.py`, `routing.py` | Traffic paths, and the readers for the route types |
| `src/superx/platform.py` | Platform recognition and advice |
| `src/superx/report.py` | Text, Markdown, JSON and HTML |
| `tests/bundle/` | CI test with the real NKP collector and the real troubleshoot-live |
| `tests/data/` | A recorded Kubernetes 1.36 cluster with many faults |

To add a check:

1. Add an entry to `knowledge.yaml`.
2. Write a generator with `@check("AREA-NAME", needs=[...])` in the file of its area.
3. Add a test.
4. Run `python scripts/generate_checks_doc.py`.
