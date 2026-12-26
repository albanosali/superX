"""Command line of superX."""

from __future__ import annotations

import argparse
import os
import sys
import time

from . import __version__
from .cluster import Cluster, ConnectionProblem, LiveReader
from .engine import all_ids, scan
from .models import AREAS, Finding, Severity, catalog
from .report import Text, explain, to_html, to_json, to_markdown

LEVELS = [str(s).lower() for s in Severity]
EXIT_OK, EXIT_FOUND, EXIT_ERROR = 0, 1, 2


def comma(value: str) -> list:
    return [v.strip() for v in value.split(",") if v.strip()]


def positive(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return number


def port_number(value: str) -> int:
    number = int(value)
    if not 0 <= number <= 65535:
        raise argparse.ArgumentTypeError("must be between 0 and 65535")
    return number


def interval(value: str) -> int:
    number = int(value)
    if number < 10:
        raise argparse.ArgumentTypeError("must be 10 or more, so that the API server is not overloaded")
    return number


def check_ids(value: str) -> list:
    known = all_ids() | set(AREAS)
    out = comma(value.upper())
    for item in out:
        if item not in known:
            raise argparse.ArgumentTypeError(f"unknown check or area '{item}'. See `superx checks`.")
    return out


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="superx", description="Finds problems in a Kubernetes cluster, explains them and shows how to fix them. superX only reads.",
        epilog="Exit codes: 0 = done, 1 = findings at or above --fail-on, 2 = cluster not reachable or wrong usage.")
    parser.add_argument("--version", action="version", version=f"superx {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    connection = argparse.ArgumentParser(add_help=False)
    group = connection.add_argument_group("connection")
    group.add_argument("--kubeconfig", metavar="FILE", help="kubeconfig file (default: $KUBECONFIG or ~/.kube/config)")
    group.add_argument("--context", metavar="NAME", help="kubeconfig context (default: the current one)")
    group.add_argument("--in-cluster", action="store_true", help="use the ServiceAccount of the Pod that superX runs in")
    group.add_argument("--timeout", type=positive, default=20, metavar="SEC", help="time limit for one request (default: 20)")
    group.add_argument("-n", "--namespace", action="append", type=comma, metavar="NS",
                       help="only these namespaces; repeat it or separate with commas (default: all)")
    group.add_argument("-q", "--quiet", action="store_true", help="no progress messages")

    group.add_argument("--no-custom", action="store_true", help="do not look at CRDs and custom resources (faster on very large clusters)")

    p = commands.add_parser("scan", parents=[connection], help="check the cluster and print a report")
    p.add_argument("--from-snapshot", metavar="FILE", help="check a saved snapshot or a support bundle instead of a live cluster")
    group = p.add_argument_group("what to check")
    group.add_argument("--only", type=check_ids, default=[], metavar="IDS", help="only these checks or areas, for example POD,NET-DNS")
    group.add_argument("--skip", type=check_ids, default=[], metavar="IDS", help="leave out these checks or areas, for example BP,SEC")
    group.add_argument("--exclude-namespace", action="append", type=comma, metavar="NS", help="leave out findings of these namespaces")
    group.add_argument("--min-severity", choices=LEVELS, default="info", help="hide findings below this level (default: info)")
    group.add_argument("--no-logs", action="store_true", help="do not read container logs")
    group.add_argument("--log-lines", type=positive, default=15, metavar="N", help="log lines for each finding (default: 15)")
    group = p.add_argument_group("report")
    group.add_argument("-o", "--output", choices=["text", "markdown", "json", "html"], default="text", help="report format (default: text)")
    group.add_argument("-f", "--file", metavar="FILE", help="write the report to this file")
    group.add_argument("--detail", choices=["brief", "auto", "full"], default="auto",
                       help="text report: brief = one line each, auto = explain the root causes, full = explain everything (default: auto)")
    group.add_argument("--no-color", action="store_true", help="no colors (also with the NO_COLOR variable)")
    group.add_argument("--fail-on", choices=LEVELS, help="exit with code 1 if there is a finding of this level or higher (for CI)")

    web = argparse.ArgumentParser(add_help=False)
    group = web.add_argument_group("web server")
    group.add_argument("--host", default="0.0.0.0", metavar="ADDRESS",
                       help="address to listen on (default: 0.0.0.0 = every address of this machine; 127.0.0.1 = only this machine)")
    group.add_argument("--port", type=port_number, default=8088, help="port (default: 8088)")
    group.add_argument("--token", help="access token (default: $SUPERX_TOKEN, or one that is created once and saved in the data folder)")
    group.add_argument("--no-auth", action="store_true", help="no sign-in; everybody who can reach the port sees the cluster")
    group.add_argument("--tls-cert", metavar="FILE", help="certificate file for https")
    group.add_argument("--tls-key", metavar="FILE", help="key file for https")
    group.add_argument("--data-dir", metavar="DIR", help="folder for the history and the token (default: ~/.local/share/superx)")

    p = commands.add_parser("serve", parents=[connection, web], help="run the web dashboard with history")
    p.add_argument("--from-snapshot", metavar="FILE", help="show a saved snapshot or a support bundle instead of a live cluster")
    group = p.add_argument_group("scans and history")
    group.add_argument("--interval", type=interval, default=60, metavar="SEC", help="seconds between two scans, 10 or more (default: 60)")
    group.add_argument("--retention", type=positive, default=30, metavar="DAYS", help="days to keep the history (default: 30)")
    group.add_argument("--skip", type=check_ids, default=[], metavar="IDS", help="leave out these checks or areas, for example BP,SEC")
    group.add_argument("--exclude-namespace", action="append", type=comma, metavar="NS", help="leave out findings of these namespaces")
    group.add_argument("--no-logs", action="store_true", help="do not read container logs during the scans")

    p = commands.add_parser("bundle", parents=[web], help="find the problems in support bundles (nkp diagnose), one or several clusters together",
                            description="Reads support bundles that `nkp diagnose` has made, for example of the management cluster and of its workload clusters. "
                                        "Prints where to start, then opens the dashboard. No cluster is needed.")
    p.add_argument("bundles", nargs="+", metavar="BUNDLE", help="archive (.tar.gz, .tgz, .tar) or unpacked folder; one for each cluster")
    p.add_argument("-q", "--quiet", action="store_true", help="no progress messages")
    group = p.add_argument_group("engine")
    group.add_argument("--engine", choices=["auto", "direct", "live"], default="auto",
                       help="direct = superX reads the files (seconds). live = start a Kubernetes API from each bundle with troubleshoot-live and read that. "
                            "auto = show the direct result at once, and start the APIs in the background if troubleshoot-live is installed (default)")
    group.add_argument("--troubleshoot-live", metavar="FILE", help="the program troubleshoot-live (default: $TROUBLESHOOT_LIVE or the one in PATH)")
    group.add_argument("--kubeconfig-dir", metavar="DIR", default=".", help="folder for the kubeconfig files of the started APIs (default: this folder)")
    group.add_argument("--live-timeout", type=positive, default=900, metavar="SEC", help="time limit for the start of one API (default: 900)")
    group = p.add_argument_group("report")
    group.add_argument("--no-dashboard", action="store_true", help="print the report and stop")
    group.add_argument("-o", "--output", choices=["text", "markdown", "json", "html"], default="text", help="report format (default: text). Any other format needs --no-dashboard or -f")
    group.add_argument("-f", "--file", metavar="FILE", help="write the report to this file")
    group.add_argument("--limit", type=positive, default=10, metavar="N", help="text: number of causes to show (default: 10)")
    group.add_argument("--full", action="store_true", help="text: add the full report of every cluster")
    group.add_argument("--no-color", action="store_true", help="no colors")
    group.add_argument("--fail-on", choices=LEVELS, help="with --no-dashboard: exit with code 1 if there is a finding of this level or higher")
    group.add_argument("--skip", type=check_ids, default=[], metavar="IDS", help="leave out these checks or areas, for example BP,SEC")
    group.add_argument("--exclude-namespace", action="append", type=comma, metavar="NS", help="leave out findings of these namespaces")

    p = commands.add_parser("path", parents=[connection], help="show the way of the traffic to or from one object, with all ports")
    p.add_argument("target", help="for example service/web, ingress/shop, gateway/public, httproute/shop, ingressroute/shop or httpproxy/shop (needs -n)")
    p.add_argument("--from-snapshot", metavar="FILE", help="use a saved snapshot or a support bundle instead of a live cluster")
    p.add_argument("-o", "--output", choices=["text", "json"], default="text", help="format (default: text)")
    p.add_argument("--no-color", action="store_true", help="no colors")

    p = commands.add_parser("validate", parents=[connection], help="test if superX works completely on this cluster and platform")
    p.add_argument("--from-snapshot", metavar="FILE", help="use a saved snapshot or a support bundle instead of a live cluster")
    p.add_argument("-o", "--output", choices=["text", "json"], default="text", help="format (default: text)")

    p = commands.add_parser("snapshot", parents=[connection], help="save the state of the cluster to a file for a later scan")
    p.add_argument("file", help="file to write, for example cluster.json.gz")
    p.add_argument("--no-logs", action="store_true", help="do not save container logs")

    p = commands.add_parser("rbac", parents=[connection],
                            help="print a read-only ClusterRole for the custom resources of this cluster")

    p = commands.add_parser("explain", help="explain a check in detail, without a cluster")
    p.add_argument("id", type=str.upper, help="check ID, for example POD-CRASHLOOP")
    p.add_argument("--no-color", action="store_true", help="no colors")

    p = commands.add_parser("checks", help="list all checks")
    p.add_argument("area", nargs="?", type=str.upper, choices=list(AREAS), help="only this area")
    return parser


def use_color(args) -> bool:
    return not getattr(args, "no_color", False) and "NO_COLOR" not in os.environ and sys.stdout.isatty() and not getattr(args, "file", None)


def progress_for(args):
    if getattr(args, "quiet", False) or not sys.stderr.isatty():
        return lambda text: None
    return lambda text: print(f"\r\033[K  {text}...", end="", file=sys.stderr, flush=True)


def flat(values) -> list:
    return [v for group in values or [] for v in group]


def write(text: str, path) -> None:
    if path:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text if text.endswith("\n") else text + "\n")
        print(f"Report written to {path}", file=sys.stderr)
    else:
        print(text)


def read_cluster(args, progress, everything=False) -> Cluster:
    reader = LiveReader(args.kubeconfig, args.context, args.in_cluster, args.timeout)
    cluster = reader.collect([] if everything else flat(args.namespace), progress, not args.no_custom)
    known = {n["metadata"]["name"] for n in cluster.list("namespaces")}
    unknown = [n for n in flat(args.namespace) if known and n not in known]
    if unknown:
        raise ValueError(f"namespace not found: {', '.join(unknown)}")
    return cluster


def render(report, args) -> str:
    if args.output == "json":
        return to_json(report)
    if args.output == "markdown":
        return to_markdown(report)
    if args.output == "html":
        return to_html(report)
    return Text(use_color(args), args.detail).render(report)


def command_scan(args) -> int:
    progress = progress_for(args)
    if args.from_snapshot:
        if args.namespace:
            raise ValueError("--namespace works only with a live cluster. Give it to `superx snapshot`.")
        cluster = Cluster.load(args.from_snapshot)
    else:
        cluster = read_cluster(args, progress)
    report = scan(cluster, args.only, args.skip, Severity.parse(args.min_severity), flat(args.exclude_namespace),
                  not args.no_logs, args.log_lines, progress)
    for finding in report.findings:
        finding.context = args.context or ""
    if sys.stderr.isatty() and not args.quiet:
        print("\r\033[K", end="", file=sys.stderr)
    write(render(report, args), args.file)
    worst = report.worst()
    return EXIT_FOUND if args.fail_on and worst is not None and worst >= Severity.parse(args.fail_on) else EXIT_OK


def command_snapshot(args) -> int:
    progress = progress_for(args)
    cluster = read_cluster(args, progress)
    if not args.no_logs:
        scan(cluster, log_lines=50, progress=progress)  # the scan reads the logs of the failing containers
    cluster.save(args.file)
    os.chmod(args.file, 0o600)
    print(f"\nSnapshot written to {args.file}. It contains names, specs, events and log lines. Read it before you share it.", file=sys.stderr)
    return EXIT_OK


def command_serve(args) -> int:
    from .server import serve

    if bool(args.tls_cert) != bool(args.tls_key):
        raise ValueError("--tls-cert and --tls-key must be used together")
    return serve(args, flat(args.namespace), {
        "skip": args.skip, "exclude_namespaces": flat(args.exclude_namespace), "logs": not args.no_logs})


def command_bundle(args) -> int:
    from .bundles import command

    if bool(args.tls_cert) != bool(args.tls_key):
        raise ValueError("--tls-cert and --tls-key must be used together")
    return command(args)


def command_path(args) -> int:
    from .validate import find_path, path_text

    # -n says where the object is. The entry (Traefik, Contour, a shared Gateway) is normally in another namespace, so read all of them.
    cluster = Cluster.load(args.from_snapshot) if args.from_snapshot else read_cluster(args, progress_for(args), everything=True)
    found = find_path(cluster, args.target, flat(args.namespace))
    if args.output == "json":
        import json
        print(json.dumps(found, indent=2, ensure_ascii=False))
    else:
        print(path_text(found, Text(use_color(args))))
    return EXIT_FOUND if found["state"] == "bad" else EXIT_OK


def command_validate(args) -> int:
    from .validate import validate, validate_text

    progress = progress_for(args)
    started = time.time()
    cluster = Cluster.load(args.from_snapshot) if args.from_snapshot else read_cluster(args, progress)
    result = validate(cluster, time.time() - started)
    if args.output == "json":
        import json
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(validate_text(result))
    return EXIT_OK if result["ok"] else EXIT_FOUND


def command_rbac(args) -> int:
    """RBAC has no rule for "all custom resources", so list the ones that exist."""
    import yaml

    crds = LiveReader(args.kubeconfig, args.context, args.in_cluster, args.timeout).custom_resource_definitions()
    groups = {}
    for crd in crds:
        groups.setdefault(crd["spec"]["group"], []).append(crd["spec"]["names"]["plural"])
    if not groups:
        print("superx: this cluster has no CRDs, so no extra role is needed.", file=sys.stderr)
        return EXIT_OK
    role = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": "superx-reader-custom"},
            "rules": [{"apiGroups": [g], "resources": sorted(r), "verbs": ["list"]} for g, r in sorted(groups.items())]}
    binding = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": "superx-reader-custom"},
               "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "superx-reader-custom"},
               "subjects": [{"kind": "ServiceAccount", "name": "superx", "namespace": "kube-system"}]}
    print(yaml.safe_dump_all([role, binding], sort_keys=False), end="")
    return EXIT_OK


def command_explain(args) -> int:
    entry = catalog().get(args.id)
    if not entry:
        from .util import similar
        guess = similar(args.id, catalog())
        raise ValueError(f"unknown check '{args.id}'." + (f" Did you mean {guess}?" if guess else " See `superx checks`."))
    print(explain(entry, use_color(args)))
    return EXIT_OK


def command_checks(args) -> int:
    for area, title in AREAS.items():
        if args.area and area != args.area:
            continue
        print(f"\n{title} ({area})")
        for entry in catalog().values():
            if entry.area == area:
                print(f"  {entry.id:<22} {str(entry.severity):<9} {entry.title}")
    return EXIT_OK


def report_connection_problem(problem, args) -> None:
    finding = Finding("CP-UNREACHABLE", "APIServer", None, "connection", str(problem), evidence=[f"reason: {problem.reason}"], fix=[problem.hint])
    color = sys.stderr.isatty() and "NO_COLOR" not in os.environ and not getattr(args, "no_color", False)
    print(Text(color, "full").finding(1, finding), file=sys.stderr)


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    command = {"scan": command_scan, "serve": command_serve, "bundle": command_bundle, "snapshot": command_snapshot, "path": command_path, "validate": command_validate, "rbac": command_rbac, "explain": command_explain, "checks": command_checks}[args.command]
    try:
        return command(args)
    except ConnectionProblem as problem:
        report_connection_problem(problem, args)
        return EXIT_ERROR
    except (ValueError, OSError) as problem:
        if isinstance(problem, BrokenPipeError):
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
            return EXIT_OK
        print(f"superx: error: {problem}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        return 130
