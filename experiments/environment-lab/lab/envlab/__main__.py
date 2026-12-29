"""All state goes to caller-selected files. Endpoints are separate from portable profiles."""

import argparse
import json
import signal
import sys
import time
from pathlib import Path

from .bind import plan
from .model import (
    RECIPES,
    Problem,
    Registry,
    compare,
    load,
    require,
    spec,
    validate_manifest,
    validate_spec,
    write_new,
)
from .run import execute, verify
from .service import Client, Service


def emit(x):
    print(json.dumps(x, indent=2, ensure_ascii=False), flush=True)


def save(a, x):
    if a.out:
        write_new(a.out, x)
    else:
        emit(x)


def provide(a):
    profile = validate_manifest(load(a.replica)) if a.replica else None
    s = profile["spec"] if profile else validate_spec(load(a.spec))
    if sys.platform != "win32":
        a.ticket.parent.mkdir(mode=0o700, exist_ok=True, parents=True)
        require(
            not a.ticket.parent.is_symlink() and not (a.ticket.parent.stat().st_mode & 0o022),
            "USE_PRIVATE_TICKET_DIRECTORY",
        )
    with Service(s, published_port=a.published_port) as srv:
        if profile:
            diff = compare(profile, srv.client().describe())
            require(diff["exact"], "REPLICA_DRIFT", ",".join(diff["fields"]))
        local = srv.ticket()
        active = True

        def stop(*_):
            nonlocal active
            active = False

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        write_new(a.ticket, local)
        try:
            emit(
                {
                    "ready": True,
                    "target": local["target"],
                    "provider": s["provider"],
                    "mode": "replica" if profile else "fixture",
                }
            )
            while active:
                time.sleep(0.1)
        finally:
            try:
                if load(a.ticket) == local:
                    a.ticket.unlink()
            except (OSError, Problem):
                pass


def cli(argv=None):
    p = argparse.ArgumentParser(
        prog="python -m envlab", description="跨环境挂载与读取验证 · 客户测试网关试验"
    )
    cmds = p.add_subparsers(dest="action", required=True)
    serve = cmds.add_parser("serve", help="启动独立的本地测试网关，或按当前系统上的兼容清单重建")
    g = serve.add_mutually_exclusive_group(required=True)
    g.add_argument("--spec", type=Path)
    g.add_argument("--replica", type=Path)
    serve.add_argument("--published-port", type=int, help="仅接入本机已指定的只读样本文档服务")
    serve.add_argument(
        "--ticket", type=Path, required=True, help="仅本机使用的临时连接票据，请勿分享"
    )

    def sub(n, help_, args):
        v = cmds.add_parser(n, help=help_)
        for arg in args.split():
            v.add_argument(arg, type=str if arg in ("case", "ref", "tenant") else Path)
        v.add_argument("--out", type=Path, help="仅创建新文件")
        return v

    init = sub("init", "为新的测试环境生成声明，不扫描主机", "tenant")
    init.add_argument("--environment", required=True)
    init.add_argument("--provider", choices=sorted(RECIPES), required=True)
    init.add_argument("--revision", default="r1")
    init.add_argument("--omit", action="append", default=[])
    sub("capture", "读取已授权测试服务的清单", "ticket")
    sub("import", "校验并存入不可覆盖的客户版本", "store manifest")
    sub("list", "按客户列出清单版本", "store tenant")
    sub("export", "按完整版本引用导出清单", "store ref")
    sub("diff", "比对两个版本或副本", "a b")
    sub("bind", "生成仅对所选环境有效的执行计划", "manifest case")
    sub("run", "重新核验清单并执行受控读取", "ticket manifest plan")
    sub("verify", "离线重算读取证据链", "proof")
    sub("review", "核对整组实测记录，包括反向检查和版本差异", "folder")
    sub("report", "从一组已复核记录生成单文件报告", "folder html")
    sub("demo", "在本机新进程复测 A 和 B，不连接现有 DTap 服务", "folder")
    a = p.parse_args(argv)
    if a.action == "serve":
        provide(a)
        return
    if a.action == "init":
        v = spec(a.tenant, a.environment, a.provider, omit=a.omit, revision=a.revision)
    if a.action == "capture":
        v = Client.from_path(a.ticket).describe()
    if a.action == "import":
        v = {"ref": Registry(a.store).add(load(a.manifest))}
    if a.action == "list":
        v = list(Registry(a.store).items(a.tenant))
    if a.action == "export":
        v = Registry(a.store).get(a.ref)
    if a.action == "diff":
        v = compare(load(a.a), load(a.b))
    if a.action == "bind":
        v = plan(load(a.manifest), a.case)
    if a.action == "run":
        v = execute(Client.from_path(a.ticket), load(a.manifest), load(a.plan))
    if a.action == "verify":
        v = {"consistent": verify(load(a.proof)), "answer_scored": False}
    if a.action == "review":
        from .review import review

        v = review(a.folder)["totals"]
    if a.action == "report":
        from .review import build_report

        v = build_report(a.folder, a.html)
    if a.action == "demo":
        from .published import exercise_published
        from .trial import exercise

        a.folder.mkdir(exist_ok=False, mode=0o700, parents=True)
        v = {}
        for key in ["a", "b"]:
            item = exercise(key)
            item["existing_http"] = exercise_published()
            write_new(a.folder / (key + ".json"), item)
            write_new(a.folder / (key + "-profile.json"), item["environment"])
            v[key] = item["summary"]
        from .review import build_report

        build_report(a.folder, a.folder / "index.html")
    save(a, v)
    if a.action == "run" and v["status"] == "blocked":
        return 3
    if a.action == "bind" and v["state"] == "blocked":
        return 3
    if a.action == "diff" and not v["exact"]:
        return 4


if __name__ == "__main__":
    try:
        sys.exit(cli())
    except (Problem, OSError, KeyError, TypeError, ValueError) as e:
        print(
            json.dumps(
                {"error": e.code if isinstance(e, Problem) else type(e).__name__},
                ensure_ascii=False,
            ),
            file=sys.stderr,
        )
        sys.exit(2)
