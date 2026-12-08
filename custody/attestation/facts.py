"""公示事实层（来源台）。

受托站是唯一事实来源：只认三库的哈希链日志、已封印许可/证据与事件日志，
按馆生成可授权的证明事实信封（FactEnvelope），并由站级 HMAC 封印。
展台（PrintKiosk）只消费信封，不直接碰内部底稿。

三段事实（与题面一一对应）：
- fulfilled            已经履行：库日志存在 dispose 记录；
- in-custody           仍在保管：存在 receive/transfer-in 且未处置；
- not-yet-verifiable   短时尚不能核实：被拒、冻结、未受理或续约未生效。

公开口径 reason_code 不携带任何合同编号/主体名称；明细 reason 仅留给复核级。
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from typing import Optional

from ..hashing import digest, station_seal, verify_seal
from ..migration.station import Station
from ..model import CustodyOrder, StoreLogEntry

# 公开口径：只描述状态，绝不出现合同号、单据号、受保管主体
PUBLIC_REASON = {
    "disposed": "PUBLIC-DISPOSED",
    "held": "PUBLIC-HELD",
    "refused": "PUBLIC-UNDER-REVIEW",
    "frozen": "PUBLIC-UNDER-REVIEW",
    "not-received": "PUBLIC-NOT-VERIFIABLE",
    "renewal-not-effective": "PUBLIC-RENEWAL-PENDING",
}

# 续约未生效前，对外机读范围一律不得包含该资料
PENDING_RENEWAL_CODE = "renewal-not-effective"


@dataclass(frozen=True)
class FactItem:
    """一条可授权事实。内部字段仅供封印与复核级视图，公开渲染时再遮蔽。"""
    order_id: str
    order_seal: str                     # 原凭件签章引用（完整值留复核级）
    material_token: str                 # 公开可用的资料代号（签章派生，不可逆推内部号）
    section: str                        # fulfilled | in-custody | not-yet-verifiable
    reason_code: str                    # 公开口径
    reason_detail: str                  # 内部明细（仅复核级可见）
    is_renewal: bool
    effective_on: Optional[date]        # 续约生效日；非续约为 None
    custodian: Optional[str]            # 受保管主体（仅复核级可见）
    store_id: Optional[str]             # 实际保管库（仅复核级可见）
    retain_until: Optional[str]         # 可公开的保管期限（绝对日期或派生日期）
    entry_hash: Optional[str]           # 库日志原凭引用（哈希，可离线核对）
    machine_readable: bool              # 当前是否允许进入对外机读范围


@dataclass(frozen=True)
class FactEnvelope:
    """按馆封印的事实信封；展台与复核员都只能在信封授权范围内工作。"""
    envelope_id: str
    hall_id: str
    issued_on: date
    journal_root: str                   # 锚定出具时的事件日志根哈希（旧证永久可按原条件核查）
    items: tuple[FactItem, ...]
    station_seal: str

    def sealing_payload(self) -> dict:
        return {
            "envelope_id": self.envelope_id,
            "hall_id": self.hall_id,
            "issued_on": self.issued_on.isoformat(),
            "journal_root": self.journal_root,
            "items": [
                {
                    "order_id": i.order_id,
                    "order_seal": i.order_seal,
                    "material_token": i.material_token,
                    "section": i.section,
                    "reason_code": i.reason_code,
                    "reason_detail": i.reason_detail,
                    "is_renewal": i.is_renewal,
                    "effective_on": i.effective_on.isoformat() if i.effective_on else None,
                    "custodian": i.custodian,
                    "store_id": i.store_id,
                    "retain_until": i.retain_until,
                    "entry_hash": i.entry_hash,
                    "machine_readable": i.machine_readable,
                }
                for i in self.items],
        }

    def verify(self, station_key: str) -> bool:
        return verify_seal(station_key, self.sealing_payload(), self.station_seal)


def _material_token(order: CustodyOrder) -> str:
    # 由原凭签章派生：可关联同一资料的前后凭证，但无法反推内部单据号/合同号
    return "MAT-" + digest({"seal": order.seal})[:12]


def _store_entries(station: Station, store_id: str, order_id: str) -> tuple[StoreLogEntry, ...]:
    return tuple(e for e in station.stores[store_id].log if e.order_id == order_id)


def build_fact_envelope(station: Station, hall_id: str, hall_store: str,
                        order_ids: list[str], as_of: date) -> FactEnvelope:
    """按馆生成事实信封。

    只遍历该馆被授权的 order_ids，且只读本馆库日志——别馆底稿在数据层就不可见，
    不依赖渲染端自觉遮蔽。
    """
    items: list[FactItem] = []
    for order_id in order_ids:
        order = station.orders[order_id]
        entries = _store_entries(station, hall_store, order_id)
        actions = [e.action for e in entries]
        last = entries[-1] if entries else None
        handovers = station.handovers.get(order_id, [])
        custodian = handovers[-1].to_party if handovers else None

        is_renewal = order_id in {
            ev["payload"]["order_id"]
            for ev in station.journal if ev["type"] == "renewal-intaken"}
        # issue 起算的续约：生效日即起算日；显式到期单本身日期即对外口径
        effective_on = order.issued_on if is_renewal else None
        not_effective = is_renewal and as_of < effective_on

        retain_until: Optional[str] = None
        permit = station.permits.get(order_id)
        if permit is not None:
            retain = next((o for o in permit.operations if o.op == "retain-until"), None)
            if retain is not None:
                # 条件公式不直接公开；若库内已派生出绝对日期则公开派生值
                derived = next((e.detail.get("derived_until") for e in reversed(entries)
                                if e.detail.get("derived_until")), None)
                retain_until = derived or (None if str(retain.arg).startswith("transfer_on+")
                                           else retain.arg)

        if "dispose" in actions:
            section, code = "fulfilled", "disposed"
            detail = f"库 {hall_store} 已记录处置 {last.on}"
        elif "receive" in actions or "transfer-in" in actions:
            section, code = "in-custody", "held"
            detail = f"库 {hall_store} 在管，最近动作 {last.action}@{last.on}"
        elif "refuse" in actions:
            section, code = "not-yet-verifiable", "refused"
            detail = f"库 {hall_store} 拒绝受理：{last.detail.get('reason', '')}"
        elif not entries:
            section, code = "not-yet-verifiable", "not-received"
            detail = "本馆库尚无该资料的任何哈希链记录"
        else:  # 理论上不可达，保守按不可核实处理
            section, code = "not-yet-verifiable", "frozen"
            detail = "库日志状态无法归入已履行/在管"

        open_cases = [c for c in station.cases.values()
                      if c.order_id == order_id and c.status == "open"]
        if open_cases:
            section, code = "not-yet-verifiable", "frozen"
            detail = "存在未决复核案：" + "；".join(c.trigger for c in open_cases)

        if not_effective:
            section, code = "not-yet-verifiable", PENDING_RENEWAL_CODE
            detail = (f"续约 {order_id} 生效日 {effective_on} 晚于出具日 {as_of}，"
                      "生效前不得扩大对外机读范围")

        machine_readable = (section != "not-yet-verifiable")
        items.append(FactItem(
            order_id=order_id,
            order_seal=order.seal,
            material_token=_material_token(order),
            section=section,
            reason_code=PUBLIC_REASON[code],
            reason_detail=detail,
            is_renewal=is_renewal,
            effective_on=effective_on,
            custodian=custodian,
            store_id=hall_store if entries else None,
            retain_until=retain_until,
            entry_hash=last.entry_hash if last else None,
            machine_readable=machine_readable,
        ))

    payload_base = {
        "hall_id": hall_id,
        "issued_on": as_of.isoformat(),
        "journal_root": station.root_hash,
        "items": [
            {
                "order_id": i.order_id,
                "order_seal": i.order_seal,
                "material_token": i.material_token,
                "section": i.section,
                "reason_code": i.reason_code,
                "reason_detail": i.reason_detail,
                "is_renewal": i.is_renewal,
                "effective_on": i.effective_on.isoformat() if i.effective_on else None,
                "custodian": i.custodian,
                "store_id": i.store_id,
                "retain_until": i.retain_until,
                "entry_hash": i.entry_hash,
                "machine_readable": i.machine_readable,
            }
            for i in items],
    }
    envelope_id = "FE-" + digest(payload_base)[:16]
    envelope = FactEnvelope(
        envelope_id, hall_id, as_of, station.root_hash, tuple(items),
        station_seal(station.station_key, {**payload_base, "envelope_id": envelope_id}))
    return envelope
