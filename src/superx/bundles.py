"""The command `superx bundle`: support bundles in, problems out."""

from __future__ import annotations

import json
import os
import signal
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .bundle import Bundle
from .engine import scan
from .fleet import Member, identity, overview, text, unique
from .live import PROJECT, LiveProblem, LiveServer, find_program
from .models import Severity
from .report import Text, to_html, to_json, to_markdown


def command(args) -> int:
    from .cli import EXIT_FOUND, EXIT_OK, flat, progress_for, use_color

    progress = progress_for(args)
    options = {"skip": args.skip, "exclude_namespaces": flat(args.exclude_namespace)}
    program = find_program(args.troubleshoot_live) if args.engine != "direct" else None
    if args.engine == "live" and not program:
        raise LiveProblem(f"troubleshoot-live is not installed. Download it from {PROJECT}/releases and put it in a folder of your PATH, or give it with --troubleshoot-live. "
                          "Without it, --engine direct finds the same problems.")
    paths = list(dict.fromkeys(os.path.abspath(p) for p in args.bundles))
    progress("unpacking")
    with ThreadPoolExecutor(min(4, len(paths))) as pool:  # unpacking does not need the Python lock most of the time
        bundles = list(pool.map(lambda p: Bundle(p, progress), paths))
    show = not args.no_dashboard and args.output == "text" and not args.file
    servers = []
    signal.signal(signal.SIGTERM, _stop)  # so that kill also stops the servers that superX has started
    try:
        members = []
        for bundle in bundles:
            cluster = bundle.read(progress)
            name = unique(identity(cluster)[0] or bundle.name, {m.id for m in members})
            cluster.meta["context"] = name
            members.append(Member(name, cluster, None, bundle.path))
        for m in members:
            if program and (args.engine == "live" and not show):  # the report must come from the API, so wait for it
                servers.append(start_live(m, program, args, progress, m.cluster))
                m.cluster = servers[-1].read(m.cluster, progress)
            m.report = scan(m.cluster, progress=progress, **options)
        if not args.quiet and sys.stderr.isatty():
            print("\r\033[K", end="", file=sys.stderr)
        report(args, members, use_color(args))
        if show:
            return dashboard(args, members, program, options, servers)
        worst = max((m.report.worst() for m in members if m.report.findings), default=None)
        return EXIT_FOUND if args.fail_on and worst is not None and worst >= Severity.parse(args.fail_on) else EXIT_OK
    finally:
        for server in servers:
            server.stop()


def _stop(*_):
    raise KeyboardInterrupt


def start_live(member, program, args, progress, direct) -> LiveServer:
    server = LiveServer(direct.bundle, program, Path(args.kubeconfig_dir).expanduser().resolve(), member.id)
    server.start(args.live_timeout, progress)
    return server


def report(args, members, color) -> None:
    from .cli import write

    if args.output == "html":
        if len(members) > 1 and not args.file:
            raise ValueError("html with several bundles needs -f FILE. superX writes one file for each cluster")
        for m in members:
            path = args.file and (Path(args.file) if len(members) == 1 else Path(args.file).with_name(f"{Path(args.file).stem}-{m.id}.html"))
            write(to_html(m.report), path)
        return
    data = overview(members)
    if args.output == "json":
        write(json.dumps({"overview": data, "clusters": {m.id: json.loads(to_json(m.report)) for m in members}}, indent=2, ensure_ascii=False), args.file)
    elif args.output == "markdown":
        start = "\n".join(f"{n}. **{f['severity']}** {f['clusterTitle']}: {f['title']} (`{f['id']}`), {f['target']}. {f['summary']}" for n, f in enumerate(data["start"][:30], 1))
        write("\n\n".join([f"# Start here\n\n{start or 'No problem was found that needs a repair.'}", *(to_markdown(m.report) for m in members)]), args.file)
    else:
        painter = Text(color)
        out = text(data, painter.paint, args.limit)
        if args.full:
            out += "".join(f"\n\n{'=' * 78}\n{m.title}\n{Text(color, 'full').render(m.report)}" for m in members)
        write(out, args.file)


def dashboard(args, members, program, options, servers) -> int:
    from .history import History
    from .server import Fleet, Monitor, default_data_dir, load_token, run

    folder = Path(args.data_dir).expanduser() if args.data_dir else default_data_dir()
    token = None if args.no_auth else args.token or os.environ.get("SUPERX_TOKEN") or load_token(folder)
    history = History(":memory:")  # a bundle is one moment, so there is no history to keep
    monitors, details = {}, {}
    for m in members:
        monitors[m.id] = Monitor(history, snapshot=m.source)
        monitors[m.id].adopt(m.cluster, m.report)
        details[m.id] = {"source": Path(m.source).name}
    stopping = threading.Event()

    def live():
        """One after the other: the import needs much CPU and memory."""
        for m in members:
            if stopping.is_set():
                return
            server = LiveServer(m.cluster.bundle, program, Path(args.kubeconfig_dir).expanduser().resolve(), m.id)
            servers.append(server)
            details[m.id]["live"] = server
            try:
                server.start(args.live_timeout)
                cluster = server.read(m.cluster)
                monitors[m.id].adopt(cluster, scan(cluster, **options))
                print(f"  kubectl   {m.id} is ready: export KUBECONFIG={server.kubeconfig}", flush=True)
            except Exception as problem:  # the direct result stays, and the dashboard shows the reason
                if not stopping.is_set():
                    server.state, server.error = "failed", str(problem)
                    print(f"  kubectl   {m.id}: {problem}", file=sys.stderr, flush=True)

    worker = threading.Thread(target=live, name="superx-live", daemon=True)
    if program:
        more = "kubectl   troubleshoot-live starts a Kubernetes API for each bundle now. You can use the dashboard already."
    else:
        more = f"kubectl   Install troubleshoot-live ({PROJECT}) if you want to use kubectl or k9s on the bundles."
    print()
    try:
        return run(args, Fleet(monitors, details), token, folder, worker.start if program else lambda: None, f"dashboard of {len(members)} support bundle{'s' if len(members) > 1 else ''}", more)
    finally:
        stopping.set()
        for server in list(servers):
            server.stop()
        if worker.ident:
            worker.join(5)
        history.close()
