"""同日双馆公示故事线（在迁移台基线之上扩展）。

背景：迁移台基线故事跑完后，STORE-A（甲馆 HALL-A）与 STORE-C（乙馆 HALL-B）
同日要交公示单，现场只有一台打印机（共享唯一优先窗口 W-PRIORITY）。

本模块落实题面「任选一项」中的**选项一：甲先出仍有充分依据的最小证明，
中午补证到齐后取得合规全页（更正件与旧凭证共存）**，并把另一条
「现场等证占掉乙的备用窗口」路径作为反证同场演示。
"""
from __future__ import annotations

from dataclasses import replace
from datetime import date

from ..hashing import digest
from ..model import CustodyOrder, StoreLogEntry
from .facts import build_fact_envelope
from .kiosk import (AttestationDoc, KioskError, PrintKiosk, PrintPermit,
                    PrintWindow)
from ..migration.scenarios import (HORIZONS, STATION_KEY, build_contracts,
                                   build_handovers, build_orders, seal_order)
from ..migration.station import Station

KIOSK_KEY = "展台演示密钥-local-only"

# 馆 -> 该馆自己的只读库（别馆底稿在事实层就不可见）
HALLS = {"HALL-A": "STORE-A", "HALL-B": "STORE-C"}
PUBLIC_DAY = date(2025, 12, 21)
NOON = date(2025, 12, 21)
AFTER_EFFECTIVE = date(2025, 12, 22)     # 晚到续约 R-NRN-LATE 的生效日次日


def _late_renewal() -> CustodyOrder:
    """晚到的续约原件：12-21 才受理入库，12-22 才实际生效。"""
    base = build_orders()["R-NRN"]
    return seal_order(replace(
        base, order_id="R-NRN-LATE",
        issued_on=date(2025, 12, 22), term_days=30,
        text="晚到续约（受理 2025-12-21，生效 2025-12-22，30 天）"))


def build_windows() -> list[PrintWindow]:
    return [
        PrintWindow("W-PRIORITY", "priority", None),            # 两馆共享，仅一次
        PrintWindow("W-REG-A", "regular", "HALL-A"),
        PrintWindow("W-REG-B", "regular", "HALL-B"),
        PrintWindow("W-BACKUP-B", "backup", "HALL-B"),           # 乙的备用窗口
    ]


def build_kiosk() -> PrintKiosk:
    return PrintKiosk(KIOSK_KEY, STATION_KEY, build_windows())


def grant_permits(kiosk: PrintKiosk):
    kiosk.grant_permit(PrintPermit(
        "PP-PUB-A", "甲馆公开经办人", "HALL-A", "public",
        ("W-PRIORITY", "W-REG-A"), ()))
    kiosk.grant_permit(PrintPermit(
        "PP-REV-A", "甲馆专用复核员", "HALL-A", "review",
        ("W-PRIORITY", "W-REG-A"), ()))
    kiosk.grant_permit(PrintPermit(
        "PP-PUB-B", "乙馆公开经办人", "HALL-B", "public",
        ("W-PRIORITY", "W-REG-B", "W-BACKUP-B"), ()))
    kiosk.grant_permit(PrintPermit(
        "PP-REV-B", "乙馆专用复核员", "HALL-B", "review",
        ("W-PRIORITY", "W-REG-B", "W-BACKUP-B"), ()))


def build_public_day_station(verbose: bool = False) -> Station:
    """在基线故事之上补：转交冻结案追认、晚到续约受理入库。"""
    def say(msg):
        if verbose:
            print(msg)

    station = Station(STATION_KEY, HORIZONS)
    contracts, orders, handovers = build_contracts(), build_orders(), build_handovers()
    for c in contracts.values():
        station.register_contract(c)
    for oid, hs in handovers.items():
        station.register_handovers(oid, hs, date(2025, 6, 1))

    # 复刻基线故事（与 run_demo 同序），保证事件链确定
    first_batch = ["R-OLD-BLANK", "R-OLD-EXPLICIT", "R-NEW-EXPLICIT",
                   "R-TR-1", "R-TR-2", "R-GROWN"]
    station.retire_interpreter([orders[i] for i in first_batch], date(2025, 6, 1))
    station.dispatch("R-OLD-EXPLICIT", "STORE-A", date(2025, 6, 2))
    station.dispatch("R-NEW-EXPLICIT", "STORE-C", date(2025, 9, 2))
    station.dispatch("R-OLD-BLANK", "STORE-A", date(2025, 6, 2))
    station.dispatch("R-TR-1", "STORE-A", date(2025, 6, 2))
    station.dispatch("R-TR-2", "STORE-A", date(2025, 6, 2))
    station.dispatch("R-GROWN", "STORE-B", date(2025, 6, 2))
    station.dispatch("R-GROWN", "STORE-A", date(2025, 6, 3))
    station.offline_dispose("R-OLD-EXPLICIT", "STORE-A", date(2025, 2, 1))
    station.offline_dispose("R-OLD-EXPLICIT", "STORE-A", date(2025, 4, 10))
    station.offline_dispose("R-NEW-EXPLICIT", "STORE-C", date(2025, 11, 5))
    station.offline_dispose("R-OLD-BLANK", "STORE-A", date(2025, 12, 31))
    station.simulate_transfer("R-TR-1", "STORE-A", date(2025, 10, 5),
                              "原受托方", "STORE-A")
    station.simulate_transfer("R-TR-2", "STORE-A", date(2025, 10, 5),
                              "原受托方", "STORE-A")
    rc = next(c for c in station.cases.values() if c.order_id == "R-TR-2"
              and c.status == "open" and "转交被冻结" in c.trigger)
    station.ratify(rc.case_id, date(2025, 12, 20), "approved")
    say(f"[补证] R-TR-2 转交冻结案 {rc.case_id} 于 12-20 追认批准")
    # 追认后的绝对日期许可重新入库（中午补证到齐的素材之一）
    r = station.dispatch("R-TR-2", "STORE-A", date(2025, 12, 20))
    assert isinstance(r, StoreLogEntry) and r.action == "receive"

    # 基线续约 + 晚到续约：普通入口、带生效日、事件内嵌签章快照
    station.intake_renewal(orders["R-NRN"], date(2025, 11, 20))
    station.dispatch("R-NRN", "STORE-C", date(2025, 12, 1))
    late = _late_renewal()
    station.intake_renewal(late, date(2025, 12, 21))
    r = station.dispatch(late.order_id, "STORE-C", date(2025, 12, 21))
    assert isinstance(r, StoreLogEntry) and r.action == "receive"
    say("[收件] 晚到续约 R-NRN-LATE 12-21 受理入库，12-22 才生效")
    return station


HALL_A_ORDERS = ["R-OLD-BLANK", "R-OLD-EXPLICIT", "R-TR-1", "R-TR-2",
                 "R-GROWN"]
HALL_B_ORDERS = ["R-NEW-EXPLICIT", "R-NRN", "R-NRN-LATE"]


def run_public_day(verbose: bool = True) -> dict:
    def say(msg):
        if verbose:
            print(msg)

    station = build_public_day_station(verbose=verbose)
    kiosk = build_kiosk()
    grant_permits(kiosk)

    # ---- 清早（出具日 12-21，晚到续约尚未生效）两馆各自的事实信封 ----
    env_a = build_fact_envelope(station, "HALL-A", HALLS["HALL-A"],
                                HALL_A_ORDERS, PUBLIC_DAY)
    env_b = build_fact_envelope(station, "HALL-B", HALLS["HALL-B"],
                                HALL_B_ORDERS, PUBLIC_DAY)
    assert env_a.verify(STATION_KEY) and env_b.verify(STATION_KEY)

    say("=" * 72)
    say("选项一（落实）：甲先出最小证明 -> 中午补证到齐出更正全页；乙先用优先窗口")
    say("=" * 72)

    # 1) 12-20 预出：甲的最小证明（常规窗口，不碰唯一优先窗口）
    env_a_early = build_fact_envelope(station, "HALL-A", HALLS["HALL-A"],
                                      HALL_A_ORDERS, date(2025, 12, 20))
    minimal_a = kiosk.issue("PP-PUB-A", env_a_early, date(2025, 12, 20),
                            "W-REG-A", minimal=True)
    say(f"[预出] 甲最小证明 {minimal_a.doc_id}（窗口 W-REG-A），"
        f"含 {sum(len(v) for v in minimal_a.body['sections'].values())} 项有依据事实，"
        "尚不能核实项暂不列入")

    # 2) 12-21 清早：乙持公开许可用唯一优先窗口先办全页
    full_b = kiosk.issue("PP-PUB-B", env_b, PUBLIC_DAY, "W-PRIORITY")
    say(f"[清早] 乙全页证明 {full_b.doc_id} 占用 W-PRIORITY；甲无需现场等证")

    # 3) 反证：若甲改走现场等证路线，清早再抢优先窗口必被拒，只能占乙的备用窗口
    try:
        kiosk.issue("PP-PUB-A", env_a, PUBLIC_DAY, "W-PRIORITY")
        raise AssertionError("优先窗口竟可同日重复占用")
    except KioskError as e:
        say(f"[反证] 甲等证路线抢 W-PRIORITY 被拒：{e}")
    waiting_b = kiosk.issue("PP-PUB-B", env_b, PUBLIC_DAY, "W-BACKUP-B")
    say(f"[反证] 现场等证只会逼乙启用备用窗口 W-BACKUP-B（件 {waiting_b.doc_id}）")

    # 4) 中午补证到齐：甲出合规全页更正件，取代但不删除清早最小证明
    full_a = kiosk.issue("PP-PUB-A", env_a, NOON, "W-REG-A",
                         supersedes=minimal_a.doc_id)
    say(f"[中午] 甲更正全页 {full_a.doc_id} 取代 {minimal_a.doc_id}；"
        "旧件状态变 superseded 但内容与封印原样留存，仍可按原日志根核查")

    # 5) 撤回后公开重印：遮蔽口径不变，内部合同号/主体绝不出现
    kiosk.withdraw("PP-PUB-A", full_a.doc_id, date(2025, 12, 22))
    reprint_a = kiosk.reprint("PP-PUB-A", full_a.doc_id, date(2025, 12, 22),
                              "W-REG-A")
    say(f"[撤回重印] {reprint_a.doc_id} 重印自 {full_a.doc_id}，"
        f"状态 {reprint_a.status}，公开件仍无合同编号/受保管主体")

    # 6) 复核级：专用复核员可见本馆授权部分（含原凭签章引用），次日窗口出具
    review_a = kiosk.issue("PP-REV-A", env_a, date(2025, 12, 23), "W-REG-A")
    say(f"[复核] 甲复核级件 {review_a.doc_id} 含原凭签章引用与受保管主体")

    # 7) 别馆不能旁读：乙的复核许可碰甲的信封
    try:
        kiosk.issue("PP-REV-B", env_a, date(2025, 12, 23), "W-REG-A")
        raise AssertionError("跨馆出具竟被放行")
    except KioskError as e:
        say(f"[隔离] 乙复核员旁读甲信封被拒：{e}")

    # 8) 晚到续约生效后：新信封扩大对外机读范围；清早旧证锚定旧根、仍按原条件核查
    env_b_late = build_fact_envelope(station, "HALL-B", HALLS["HALL-B"],
                                     HALL_B_ORDERS, AFTER_EFFECTIVE)
    full_b_after = kiosk.issue("PP-PUB-B", env_b_late, AFTER_EFFECTIVE, "W-REG-B")
    late_token = next(i.material_token for i in env_b.items
                      if i.order_id == "R-NRN-LATE")
    say(f"[生效闸门] 清早乙证机读范围不含晚到续约；生效后新件 {full_b_after.doc_id} "
        f"纳入 {late_token}；清早件 {full_b.doc_id} 仍锚定 {full_b.journal_root[:12]}… 可验")

    assert kiosk.verify_registry_chain()
    return {
        "station": station,
        "kiosk": kiosk,
        "env_a": env_a,
        "env_b": env_b,
        "env_b_late": env_b_late,
        "minimal_a": minimal_a,
        "full_a": full_a,
        "reprint_a": reprint_a,
        "review_a": review_a,
        "full_b": full_b,
        "full_b_after": full_b_after,
        "waiting_b": waiting_b,
        "late_token": late_token,
    }
