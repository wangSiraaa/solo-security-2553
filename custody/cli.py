"""命令行入口：本地重放迁移台。

用法：
  python -m custody.cli demo [--journal out/journal.json]   跑完整演练并落事件日志
  python -m custody.cli replay --journal out/journal.json   仅从日志重放并比对
  python -m custody.cli guards                               签章绑定/防篡改隔离检查
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .hashing import canon
from .migration.scenarios import (STATION_KEY, build_contracts, build_handovers,
                                  build_orders, extra_guards, run_demo)
from .migration.station import Station
from .attestation.scenario import run_public_day


def _factories():
    contracts, orders = build_contracts(), build_orders()

    def order_factory(order_id: str):
        return orders[order_id]

    def contract_factory(payload: dict):
        return contracts[(payload["contract_id"], payload["version"])]

    return order_factory, contract_factory


def cmd_demo(args) -> int:
    station = run_demo()
    if args.journal:
        os.makedirs(os.path.dirname(args.journal) or ".", exist_ok=True)
        station.save_journal(args.journal)
        print(f"\n事件日志已写入 {args.journal}")
    guards = extra_guards()
    assert all(guards.values()), "隔离检查未通过"
    print(f"隔离检查通过：跨单复用={guards['cross_order_blocked']}，"
          f"篡改拦截={guards['tamper_blocked']}")
    if args.journal:
        print(f"根哈希 {station.root_hash} 可用 `replay` 子命令复核")
    return 0


def cmd_replay(args) -> int:
    order_factory, contract_factory = _factories()
    replayed = Station.replay(args.journal, order_factory, contract_factory)
    # 1) 自证：事件哈希链逐环可验，且同一日志独立重放两次根哈希一致（确定性）
    replayed_again = Station.replay(args.journal, order_factory, contract_factory)
    ok_chain = replayed.verify_journal_chain()
    ok_deterministic = replayed.root_hash == replayed_again.root_hash
    print(f"重放哈希链有效 : {ok_chain}")
    print(f"两次重放根哈希一致: {ok_deterministic}  ({replayed.root_hash})")
    # 2) 若日志恰为基线故事线，再与现场重跑做根哈希+完整报告双重比对；
    #    含运行期本地续约/出具记录的扩展日志没有对应基线，跳过该比对（链与确定性已自证）
    live = run_demo(verbose=False)
    if replayed.root_hash == live.root_hash:
        ok_report = canon(replayed.report()) == canon(live.report())
        print(f"基线故事线完整报告一致: {ok_report}")
        if not (ok_chain and ok_deterministic and ok_report):
            print("重放结果与现场运行不一致！", file=sys.stderr)
            return 1
    elif not (ok_chain and ok_deterministic):
        print("重放链或确定性校验失败！", file=sys.stderr)
        return 1
    else:
        print("日志含基线之外的运行期事件（如本地续约/出具记录），按链自证通过，跳过基线比对")
    print("\n各库执行审计（重放结果）：")
    print(json.dumps(replayed.audit_stores(), ensure_ascii=False, indent=2))
    return 0


def cmd_guards(args) -> int:
    result = extra_guards()
    return 0 if all(result.values()) else 1


def cmd_public(args) -> int:
    """同日双馆公示演练：实际渲染并交出可核验证明，落机读件与扩展事件日志。"""
    result = run_public_day(verbose=True)
    kiosk, station = result["kiosk"], result["station"]
    out_dir = args.out_dir
    os.makedirs(out_dir, exist_ok=True)

    docs = [("minimal_a", result["minimal_a"]),
            ("full_a", result["full_a"]),
            ("reprint_a", result["reprint_a"]),
            ("review_a", result["review_a"]),
            ("full_b", result["full_b"]),
            ("full_b_after", result["full_b_after"])]
    for name, doc in docs:
        with open(os.path.join(out_dir, f"{name}.txt"), "w", encoding="utf-8") as f:
            f.write(kiosk.render_text(doc))
        with open(os.path.join(out_dir, f"{name}.json"), "w", encoding="utf-8") as f:
            f.write(kiosk.machine_readable(doc))
    station.save_journal(os.path.join(out_dir, "journal-public-day.json"))
    print(f"\n证明文件已渲染至 {out_dir}/（每件含纸面 .txt 与机读 .json）")
    print(f"来源台扩展事件日志: {out_dir}/journal-public-day.json "
          f"根哈希 {station.root_hash}")
    print(f"展台出具登记链有效: {kiosk.verify_registry_chain()}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="资料保管单迁移台（本地可重放）")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_demo = sub.add_parser("demo", help="运行完整迁移演练")
    p_demo.add_argument("--journal", default="out/journal.json")
    p_demo.set_defaults(func=cmd_demo)

    p_replay = sub.add_parser("replay", help="从事件日志重放并与现场运行比对")
    p_replay.add_argument("--journal", default="out/journal.json")
    p_replay.set_defaults(func=cmd_replay)

    p_guards = sub.add_parser("guards", help="签章绑定与防篡改隔离检查")
    p_guards.set_defaults(func=cmd_guards)

    p_public = sub.add_parser("public-day", help="同日双馆公示出具演练（分级遮蔽/打印窗口）")
    p_public.add_argument("--out-dir", default="out/public")
    p_public.set_defaults(func=cmd_public)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
