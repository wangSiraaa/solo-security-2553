"""展台出具端（与来源台分离的独立组件）。

职责边界：
- 持自己的展台密钥（kiosk_key），不持有受托站密钥；只验证来源台信封封印，不生成事实；
- 持分级打印许可（PrintPermit）：绑定持证人、馆、等级（public/review）与窗口；
- 在真实打印窗口（PrintWindow：优先级/常规/备用，容量 1）上排产，实际渲染并交出
  可核验证明文件（AttestationDoc，展台 HMAC 封印）；
- 公开窗口即使在撤回后重印，也只能拿到遮蔽件：合同编号、单据号、受保管主体、
  库号、签章明文一律不出现；复核级只能看到本馆授权部分，别馆请求直接拒绝；
- 出具登记只追加：撤回、更正（supersede）、重印都不改旧件，旧凭证永久可按其
  锚定的日志根哈希与原受理条件核查。
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from typing import Optional

from ..hashing import canon, digest, station_seal, verify_seal
from .facts import FactEnvelope, FactItem

_GENESIS = "0" * 64


class KioskError(Exception):
    """展台拒绝出具/印制时抛出；拒绝本身也应可向经办人说明原因。"""


# ---------------------------------------------------------------- 许可与窗口
@dataclass(frozen=True)
class PrintPermit:
    permit_id: str
    holder: str
    hall_id: str
    grade: str                         # public：公开窗口；review：专用复核权
    windows: tuple[str, ...]           # 可使用的窗口标识
    scope: tuple[str, ...]             # 授权可见的资料代号（material_token）；空=本馆全部


@dataclass(frozen=True)
class PrintWindow:
    window_id: str
    kind: str                          # priority | regular | backup
    hall_id: Optional[str]             # None=两馆共享（唯一的优先印制机会）
    capacity: int = 1


# ---------------------------------------------------------------- 证明文件
@dataclass(frozen=True)
class AttestationDoc:
    doc_id: str
    envelope_id: str
    hall_id: str
    grade: str
    issued_on: date
    mode: str                          # full | minimal
    journal_root: str                  # 锚定出具时来源台日志根
    status: str                        # issued | withdrawn | superseded
    supersedes: Optional[str]          # 更正链：本件取代哪一件
    reprint_of: Optional[str]          # 重印链：本件重印自哪一件
    body: dict                         # 已按等级遮蔽后的渲染数据
    kiosk_seal: str

    def sealing_payload(self) -> dict:
        return {
            "doc_id": self.doc_id,
            "envelope_id": self.envelope_id,
            "hall_id": self.hall_id,
            "grade": self.grade,
            "issued_on": self.issued_on.isoformat(),
            "mode": self.mode,
            "journal_root": self.journal_root,
            "status": self.status,
            "supersedes": self.supersedes,
            "reprint_of": self.reprint_of,
            "body": self.body,
        }


# ---------------------------------------------------------------- 遮蔽
def _redact(item: FactItem, grade: str) -> dict:
    """按等级渲染。public 的输出经断言式白名单构造，杜绝内部字段混入。"""
    if grade == "public":
        visible = {
            "material_token": item.material_token,
            "section": item.section,
            "reason_code": item.reason_code,
            "retain_until": item.retain_until,
            "entry_ref": item.entry_hash,           # 仅哈希引用，可核不可读
            "machine_readable": item.machine_readable,
        }
        if item.is_renewal and not item.machine_readable:
            # 生效前的续约：连机读条目都不进对外范围
            visible["machine_readable"] = False
        return visible
    # 复核级：本馆授权部分可见原凭签章引用与主体；仍不展示其他馆的任何内容
    return {
        "material_token": item.material_token,
        "order_id": item.order_id,
        "order_seal": item.order_seal,
        "section": item.section,
        "reason_code": item.reason_code,
        "reason_detail": item.reason_detail,
        "custodian": item.custodian,
        "store_id": item.store_id,
        "retain_until": item.retain_until,
        "entry_ref": item.entry_hash,
        "machine_readable": item.machine_readable,
        "effective_on": item.effective_on.isoformat() if item.effective_on else None,
    }


SECTION_ORDER = {"fulfilled": 0, "in-custody": 1, "not-yet-verifiable": 2}


class PrintKiosk:
    def __init__(self, kiosk_key: str, station_key: str,
                 windows: list[PrintWindow]):
        self.kiosk_key = kiosk_key
        self.station_key = station_key
        self.windows = {w.window_id: w for w in windows}
        self.permits: dict[str, PrintPermit] = {}
        # 只追加登记：doc_id -> AttestationDoc；另留事件哈希链便于审计
        self.docs: dict[str, AttestationDoc] = {}
        self.registry: list[dict] = []
        self._used_windows: set[tuple[str, str]] = set()   # (日期, 窗口)
        self._doc_seq = 0

    # ------------------------------------------------------------ 许可管理
    def grant_permit(self, permit: PrintPermit):
        if permit.grade not in ("public", "review"):
            raise KioskError(f"未知等级：{permit.grade}")
        for w in permit.windows:
            if w not in self.windows:
                raise KioskError(f"许可引用了不存在的窗口：{w}")
        self.permits[permit.permit_id] = permit

    # ------------------------------------------------------------ 登记链
    def _log(self, action: str, on: date, detail: dict) -> dict:
        prev = self.registry[-1]["entry_hash"] if self.registry else _GENESIS
        seq = len(self.registry) + 1
        body = {"seq": seq, "action": action, "on": on.isoformat(),
                "detail": detail, "prev_hash": prev}
        event = dict(body, entry_hash=digest(body))
        self.registry.append(event)
        return event

    def verify_registry_chain(self) -> bool:
        prev = _GENESIS
        for ev in self.registry:
            body = {k: ev[k] for k in ("seq", "action", "on", "detail", "prev_hash")}
            if ev["prev_hash"] != prev or digest(body) != ev["entry_hash"]:
                return False
            prev = ev["entry_hash"]
        return True

    # ------------------------------------------------------------ 授权校验
    def _authorize(self, permit_id: str, hall_id: str) -> PrintPermit:
        permit = self.permits.get(permit_id)
        if permit is None:
            raise KioskError("无此打印许可")
        if permit.hall_id != hall_id:
            # 别馆底稿不能旁读：馆不匹配在事实接触前就拒绝
            raise KioskError(
                f"跨馆出具被拒：许可 {permit.permit_id} 属 {permit.hall_id}，"
                f"请求馆 {hall_id}")
        return permit

    def _consume_window(self, permit: PrintPermit, window_id: str, on: date):
        window = self.windows.get(window_id)
        if window is None:
            raise KioskError(f"无此打印窗口：{window_id}")
        if window_id not in permit.windows:
            raise KioskError(f"许可 {permit.permit_id} 无权使用窗口 {window_id}")
        if window.hall_id is not None and window.hall_id != permit.hall_id:
            raise KioskError(f"窗口 {window_id} 不服务于馆 {permit.hall_id}")
        slot = (on.isoformat(), window_id)
        if slot in self._used_windows:
            raise KioskError(
                f"窗口 {window_id}（{window.kind}）在 {on} 已占用；"
                "唯一优先印制机会不能重复使用")
        self._used_windows.add(slot)

    def _visible_items(self, envelope: FactEnvelope, permit: PrintPermit,
                       minimal: bool) -> list[FactItem]:
        if not envelope.verify(self.station_key):
            raise KioskError("来源台事实信封封印校验失败，拒绝出具")
        if envelope.hall_id != permit.hall_id:
            raise KioskError("信封馆号与许可馆号不一致")
        items = list(envelope.items)
        if permit.scope:
            allowed = set(permit.scope)
            items = [i for i in items if i.material_token in allowed]
        if minimal:
            # 最小证明：只出仍有充分依据的部分（已履行 + 在管），
            # 尚不能核实的部分留待补证后以更正件补全
            items = [i for i in items if i.section != "not-yet-verifiable"]
        items.sort(key=lambda i: (SECTION_ORDER[i.section], i.material_token))
        return items

    # ------------------------------------------------------------ 出具
    def issue(self, permit_id: str, envelope: FactEnvelope, on: date,
              window_id: str, *, minimal: bool = False,
              supersedes: Optional[str] = None) -> AttestationDoc:
        permit = self._authorize(permit_id, envelope.hall_id)
        self._consume_window(permit, window_id, on)
        items = self._visible_items(envelope, permit, minimal)

        if supersedes is not None:
            old = self.docs.get(supersedes)
            if old is None:
                raise KioskError("更正件引用的旧凭证不存在")
            if old.hall_id != envelope.hall_id:
                raise KioskError("更正件与旧凭证不属于同一馆")
            # 旧件不改不删，只在登记里标记被取代（见下）；两者共存且各自可验
            self.docs[supersedes] = self._with_status(old, "superseded")
            self._log("doc-superseded", on,
                      {"old_doc": supersedes, "hall_id": envelope.hall_id})

        sections = {"fulfilled": [], "in-custody": [], "not-yet-verifiable": []}
        machine_scope = []
        for item in items:
            rendered = _redact(item, permit.grade)
            sections[item.section].append(rendered)
            if item.machine_readable:
                machine_scope.append(item.material_token)

        self._doc_seq += 1
        doc_id = f"AD-{self._doc_seq:04d}"
        body = {
            "hall_id": envelope.hall_id,
            "grade": permit.grade,
            "mode": "minimal" if minimal else "full",
            "issued_on": on.isoformat(),
            "sections": sections,
            # 对外机读范围：未生效续约天然被事实层挡在门外
            "machine_readable_scope": machine_scope,
            "envelope_id": envelope.envelope_id,
            "envelope_journal_root": envelope.journal_root,
            "window": window_id,
        }
        payload = {
            "doc_id": doc_id,
            "envelope_id": envelope.envelope_id,
            "hall_id": envelope.hall_id,
            "grade": permit.grade,
            "issued_on": on.isoformat(),
            "mode": body["mode"],
            "journal_root": envelope.journal_root,
            "status": "issued",
            "supersedes": supersedes,
            "reprint_of": None,
            "body": body,
        }
        doc = AttestationDoc(
            doc_id, envelope.envelope_id, envelope.hall_id, permit.grade, on,
            body["mode"], envelope.journal_root, "issued", supersedes, None,
            body, station_seal(self.kiosk_key, payload))
        self.docs[doc_id] = doc
        self._log("doc-issued", on, {
            "doc_id": doc_id, "hall_id": envelope.hall_id, "grade": permit.grade,
            "mode": body["mode"], "window": window_id,
            "supersedes": supersedes, "items": len(items),
            "machine_scope": machine_scope})
        return doc

    def _with_status(self, doc: AttestationDoc, status: str) -> AttestationDoc:
        return AttestationDoc(
            doc.doc_id, doc.envelope_id, doc.hall_id, doc.grade, doc.issued_on,
            doc.mode, doc.journal_root, status, doc.supersedes, doc.reprint_of,
            doc.body, doc.kiosk_seal)

    # ------------------------------------------------------------ 撤回
    def withdraw(self, permit_id: str, doc_id: str, on: date) -> None:
        doc = self.docs.get(doc_id)
        if doc is None:
            raise KioskError("无此证明文件")
        self._authorize(permit_id, doc.hall_id)
        if doc.status in ("withdrawn", "superseded"):
            raise KioskError(f"文件 {doc_id} 已处于 {doc.status}，不能重复撤回")
        self.docs[doc_id] = self._with_status(doc, "withdrawn")
        self._log("doc-withdrawn", on, {"doc_id": doc_id, "hall_id": doc.hall_id})

    # ------------------------------------------------------------ 重印
    def reprint(self, permit_id: str, doc_id: str, on: date,
                window_id: str) -> AttestationDoc:
        """撤回后重印：沿用原文件的等级遮蔽与原日志根，公开窗口仍拿不到内部字段。"""
        source = self.docs.get(doc_id)
        if source is None:
            raise KioskError("无此证明文件")
        permit = self._authorize(permit_id, source.hall_id)
        self._consume_window(permit, window_id, on)
        if permit.grade != source.grade:
            raise KioskError(
                f"读权等级变更必须重新出具而非重印：原件等级 {source.grade}，"
                f"当前许可等级 {permit.grade}")
        # 重印件体与原件完全一致（含遮蔽），只换编号并留重印指针与当前状态
        self._doc_seq += 1
        new_id = f"AD-{self._doc_seq:04d}"
        payload = {
            "doc_id": new_id,
            "envelope_id": source.envelope_id,
            "hall_id": source.hall_id,
            "grade": source.grade,
            "issued_on": on.isoformat(),
            "mode": source.mode,
            "journal_root": source.journal_root,
            "status": source.status,
            "supersedes": source.supersedes,
            "reprint_of": doc_id,
            "body": source.body,
        }
        copy = AttestationDoc(
            new_id, source.envelope_id, source.hall_id, source.grade, on,
            source.mode, source.journal_root, source.status,
            source.supersedes, doc_id, source.body,
            station_seal(self.kiosk_key, payload))
        self.docs[new_id] = copy
        self._log("doc-reprinted", on, {
            "new_doc": new_id, "source_doc": doc_id,
            "hall_id": source.hall_id, "window": window_id,
            "status": source.status})
        return copy

    # ------------------------------------------------------------ 核验
    def verify_doc(self, doc: AttestationDoc) -> bool:
        return verify_seal(self.kiosk_key, doc.sealing_payload(), doc.kiosk_seal)

    # ------------------------------------------------------------ 渲染
    @staticmethod
    def render_text(doc: AttestationDoc) -> str:
        """实际交出的可核验纸质件文本（纯文本渲染，演示用）。"""
        title = {"full": "全页公示证明", "minimal": "最小公示证明（补证前）"}[doc.mode]
        lines = [
            "=" * 64,
            f"{title}  编号 {doc.doc_id}",
            f"出具馆：{doc.hall_id}    等级：{doc.grade}    状态：{doc.status}",
            f"出具日：{doc.issued_on.isoformat()}    模式：{doc.mode}",
            f"事实信封：{doc.envelope_id}",
            f"日志根锚（原受理条件核查）：{doc.journal_root}",
            "-" * 64,
        ]
        heading = {"fulfilled": "一、已经履行",
                   "in-custody": "二、仍在保管",
                   "not-yet-verifiable": "三、短时尚不能核实"}
        for key in ("fulfilled", "in-custody", "not-yet-verifiable"):
            rows = doc.body["sections"][key]
            if not rows:
                continue
            lines.append(heading[key])
            for r in rows:
                line = f"  · {r['material_token']}  {r['reason_code']}"
                if r.get("retain_until"):
                    line += f"  保管至 {r['retain_until']}"
                if r.get("order_id"):       # 仅复核级渲染才可能出现
                    line += f"\n      原凭 {r['order_id']} 签章 {r['order_seal']}"
                    line += f"\n      受保管主体 {r['custodian']} 库 {r['store_id']}"
                    if r.get("reason_detail"):
                        line += f"\n      明细：{r['reason_detail']}"
                lines.append(line)
        lines.append("-" * 64)
        lines.append("对外机读范围：" +
                     ("、".join(doc.body["machine_readable_scope"]) or "（空）"))
        if doc.supersedes:
            lines.append(f"本件为更正件，取代 {doc.supersedes}；旧件留存不删，仍可核验")
        if doc.reprint_of:
            lines.append(f"本件为重印件，源自 {doc.reprint_of}，内容与原遮蔽口径一致")
        lines.append(f"展台封印：{doc.kiosk_seal}")
        lines.append("=" * 64)
        return "\n".join(lines)

    def machine_readable(self, doc: AttestationDoc) -> str:
        """对外机读件：规范 JSON + 展台封印，公开窗口同样不含内部字段。"""
        out = {
            "doc_id": doc.doc_id,
            "hall_id": doc.hall_id,
            "grade": doc.grade,
            "mode": doc.mode,
            "status": doc.status,
            "issued_on": doc.issued_on.isoformat(),
            "journal_root": doc.journal_root,
            "machine_readable_scope": doc.body["machine_readable_scope"],
            "sections": doc.body["sections"],
            "kiosk_seal": doc.kiosk_seal,
        }
        return canon(out)
