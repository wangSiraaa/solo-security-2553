"""公示出具子系统测试，逐条对应题面硬性要求。"""
from __future__ import annotations

import json
import unittest
from datetime import date

from custody.attestation.facts import build_fact_envelope
from custody.attestation.kiosk import (KioskError, PrintKiosk, PrintPermit,
                                       PrintWindow, _redact)
from custody.attestation.scenario import (AFTER_EFFECTIVE, HALL_A_ORDERS,
                                          HALL_B_ORDERS, HALLS, KIOSK_KEY,
                                          PUBLIC_DAY, build_kiosk,
                                          build_public_day_station,
                                          grant_permits, run_public_day)
from custody.hashing import canon, verify_seal
from custody.migration.scenarios import STATION_KEY

# 公开件任何形式的输出都不得出现这些内部字段值
SECRET_TOKENS = ("C-FRAME", "R-OLD", "R-NEW", "R-TR", "R-GROWN", "R-NRN",
                 "STORE-A", "STORE-B", "STORE-C", "受托站", "SEAL-")


def _flatten(obj) -> str:
    return canon(obj)


class FactLayerTests(unittest.TestCase):
    def setUp(self):
        self.station = build_public_day_station()
        self.env_a = build_fact_envelope(
            self.station, "HALL-A", HALLS["HALL-A"], HALL_A_ORDERS, PUBLIC_DAY)
        self.env_b = build_fact_envelope(
            self.station, "HALL-B", HALLS["HALL-B"], HALL_B_ORDERS, PUBLIC_DAY)

    def test_envelope_station_sealed_and_anchored_to_journal(self):
        # 记录原凭件的签章引用，且信封可凭站钥验封、锚定出具时日志根
        self.assertTrue(self.env_a.verify(STATION_KEY))
        self.assertEqual(self.env_a.journal_root, self.station.root_hash)
        self.assertTrue(all(i.order_seal.startswith("SEAL-") for i in self.env_a.items))

    def test_three_sections_facts_fulfilled_held_unverifiable(self):
        # 已经履行（R-OLD-EXPLICIT 已处置）、仍在保管、尚不能核实三段齐备
        a = {i.order_id: i for i in self.env_a.items}
        self.assertEqual(a["R-OLD-EXPLICIT"].section, "fulfilled")
        self.assertEqual(a["R-TR-1"].section, "in-custody")
        # R-OLD-BLANK 自动处置被冻结且追认案未决 -> 短时尚不能核实
        self.assertEqual(a["R-OLD-BLANK"].section, "not-yet-verifiable")
        b = {i.order_id: i for i in self.env_b.items}
        self.assertEqual(b["R-NEW-EXPLICIT"].section, "fulfilled")
        self.assertEqual(b["R-NRN"].section, "in-custody")

    def test_late_renewal_not_verifiable_before_effective(self):
        # 晚到续约只允许在实际生效后扩大对外机读范围
        b = {i.order_id: i for i in self.env_b.items}
        late = b["R-NRN-LATE"]
        self.assertEqual(late.section, "not-yet-verifiable")
        self.assertFalse(late.machine_readable)
        self.assertEqual(late.effective_on, date(2025, 12, 22))
        env_after = build_fact_envelope(
            self.station, "HALL-B", HALLS["HALL-B"], HALL_B_ORDERS, AFTER_EFFECTIVE)
        late_after = next(i for i in env_after.items if i.order_id == "R-NRN-LATE")
        self.assertEqual(late_after.section, "in-custody")
        self.assertTrue(late_after.machine_readable)

    def test_fact_builder_only_sees_authorized_orders(self):
        # 数据层隔离：甲馆信封里物理上不存在乙馆资料
        ids_a = {i.order_id for i in self.env_a.items}
        self.assertTrue(ids_a.isdisjoint({"R-NEW-EXPLICIT", "R-NRN", "R-NRN-LATE"}))


class KioskRedactionTests(unittest.TestCase):
    def setUp(self):
        self.station = build_public_day_station()
        self.kiosk = build_kiosk()
        grant_permits(self.kiosk)
        self.env_a = build_fact_envelope(
            self.station, "HALL-A", HALLS["HALL-A"], HALL_A_ORDERS, PUBLIC_DAY)
        self.env_b = build_fact_envelope(
            self.station, "HALL-B", HALLS["HALL-B"], HALL_B_ORDERS, PUBLIC_DAY)

    def test_public_doc_never_exposes_contract_or_custodian(self):
        doc = self.kiosk.issue("PP-PUB-A", self.env_a, PUBLIC_DAY, "W-REG-A")
        blob = _flatten(doc.body) + self.kiosk.render_text(doc) + self.kiosk.machine_readable(doc)
        for token in SECRET_TOKENS:
            self.assertNotIn(token, blob, f"公开件泄露内部字段：{token}")
        self.assertTrue(self.kiosk.verify_doc(doc))

    def test_review_grade_sees_authorized_parts_with_seal_reference(self):
        doc = self.kiosk.issue("PP-REV-A", self.env_a, PUBLIC_DAY, "W-REG-A")
        blob = _flatten(doc.body)
        self.assertIn("R-TR-1", blob)                       # 内部单据号仅复核级
        self.assertIn("SEAL-", blob)                        # 原凭签章引用
        self.assertIn("STORE-A", blob)                      # 受保管库/主体线索
        self.assertIn("受托站", blob)

    def test_grade_change_actually_changes_verifiable_printed_scope(self):
        # 差分二：只改变打印窗口的读权等级，实际印件的可核范围必须变化
        pub = self.kiosk.issue("PP-PUB-A", self.env_a, date(2025, 12, 22), "W-REG-A")
        rev = self.kiosk.issue("PP-REV-A", self.env_a, date(2025, 12, 23), "W-REG-A")
        pub_blob, rev_blob = _flatten(pub.body), _flatten(rev.body)
        self.assertNotIn("order_id", pub_blob)
        self.assertIn("order_id", rev_blob)
        self.assertNotEqual(pub_blob, rev_blob)
        # 两份印件都真实可验，只是等级不同
        self.assertTrue(self.kiosk.verify_doc(pub))
        self.assertTrue(self.kiosk.verify_doc(rev))

    def test_cross_hall_permit_cannot_read_other_hall_envelope(self):
        # 别馆的底稿不能旁读
        with self.assertRaises(KioskError):
            self.kiosk.issue("PP-REV-B", self.env_a, PUBLIC_DAY, "W-REG-B")
        with self.assertRaises(KioskError):
            self.kiosk.issue("PP-PUB-A", self.env_b, PUBLIC_DAY, "W-REG-A")

    def test_withdrawn_reprint_keeps_redaction_and_old_root(self):
        doc = self.kiosk.issue("PP-PUB-A", self.env_a, PUBLIC_DAY, "W-REG-A")
        self.kiosk.withdraw("PP-PUB-A", doc.doc_id, date(2025, 12, 22))
        copy = self.kiosk.reprint("PP-PUB-A", doc.doc_id, date(2025, 12, 22),
                                  "W-REG-A")
        self.assertEqual(copy.status, "withdrawn")
        self.assertEqual(copy.journal_root, doc.journal_root)   # 原受理条件不变
        self.assertEqual(copy.body, doc.body)                   # 遮蔽口径一致
        blob = _flatten(copy.body) + self.kiosk.render_text(copy)
        for token in SECRET_TOKENS:
            self.assertNotIn(token, blob)
        # 重印不允许顺带提权
        with self.assertRaises(KioskError):
            self.kiosk.reprint("PP-REV-A", doc.doc_id, date(2025, 12, 23), "W-REG-A")

    def test_review_cannot_use_public_permits_window_set(self):
        narrow = PrintPermit("PP-NARROW", "见习员", "HALL-A", "review",
                             ("W-REG-A",), ())
        self.kiosk.grant_permit(narrow)
        with self.assertRaises(KioskError):
            self.kiosk.issue("PP-NARROW", self.env_a, PUBLIC_DAY, "W-PRIORITY")


class MinimalCorrectionTests(unittest.TestCase):
    def setUp(self):
        self.result = run_public_day(verbose=False)
        self.kiosk = self.result["kiosk"]

    def test_minimal_then_correction_coexist_and_both_verify(self):
        minimal, full = self.result["minimal_a"], self.result["full_a"]
        # 最小证明只含已履行/在管，剔除尚不能核实
        self.assertEqual(minimal.mode, "minimal")
        self.assertEqual(minimal.body["sections"]["not-yet-verifiable"], [])
        self.assertTrue(minimal.body["sections"]["fulfilled"]
                        or minimal.body["sections"]["in-custody"])
        # 更正全页三段齐备，并通过 supersedes 与旧件链接
        self.assertEqual(full.mode, "full")
        self.assertTrue(full.body["sections"]["not-yet-verifiable"])
        self.assertEqual(full.supersedes, minimal.doc_id)
        # 共存：旧件不删不改（仅状态转 superseded），各自封印可验
        self.assertEqual(self.kiosk.docs[minimal.doc_id].status, "superseded")
        # 更正全页在演示后段被公开撤回，但更正动作发生时它是 issued；
        # 撤回登记不影响更正链与封印可验性
        self.assertIn(self.kiosk.docs[full.doc_id].status, ("issued", "withdrawn"))
        self.assertTrue(self.kiosk.verify_doc(minimal))
        self.assertTrue(self.kiosk.verify_doc(full))
        self.assertNotEqual(minimal.kiosk_seal, full.kiosk_seal)

    def test_old_minimal_remains_verifiable_under_original_conditions(self):
        # 清早交出的证仍能按原受理条件核查：旧件锚定的日志根是来源台链上的真实一环
        minimal = self.result["minimal_a"]
        station = self.result["station"]
        self.assertIn(minimal.journal_root,
                      {ev["entry_hash"] for ev in station.journal})


class SchedulingTests(unittest.TestCase):
    def setUp(self):
        self.result = run_public_day(verbose=False)
        self.kiosk = self.result["kiosk"]
        self.station = self.result["station"]
        self.env_b = self.result["env_b"]

    def test_single_priority_window_cannot_be_double_booked(self):
        # 乙已在清早占用唯一优先窗口；甲同日再抢必拒
        env_a = build_fact_envelope(
            self.station, "HALL-A", HALLS["HALL-A"], HALL_A_ORDERS, PUBLIC_DAY)
        with self.assertRaises(KioskError):
            self.kiosk.issue("PP-PUB-A", env_a, PUBLIC_DAY, "W-PRIORITY")

    def test_wait_on_site_consumes_b_backup_window(self):
        # 反证路径：现场等证占去乙的备用印制窗口
        waiting = self.result["waiting_b"]
        self.assertEqual(waiting.body["window"], "W-BACKUP-B")
        # 备用窗口同日也只能用一次
        with self.assertRaises(KioskError):
            self.kiosk.issue("PP-PUB-B", self.env_b, PUBLIC_DAY, "W-BACKUP-B")

    def test_chosen_path_lets_both_halls_deliver_same_day(self):
        # 落实路径：乙优先窗口全页 + 甲预出最小证明、中午更正全页，同日交单
        self.assertEqual(self.result["full_b"].body["window"], "W-PRIORITY")
        self.assertEqual(self.result["minimal_a"].issued_on, date(2025, 12, 20))
        self.assertEqual(self.result["full_a"].issued_on, PUBLIC_DAY)
        self.assertTrue(self.kiosk.verify_registry_chain())


class RenewalGateTests(unittest.TestCase):
    def setUp(self):
        self.result = run_public_day(verbose=False)
        self.kiosk = self.result["kiosk"]

    def test_diff_one_late_renewal_changes_machine_scope(self):
        # 差分一：只晚来一处已受理续约，实际印件可核范围必须变化。
        # 来源台事件流未变 -> 两信封锚定同一日志根（旧证按原受理条件永久可验），
        # 变化的只是生效闸门对同一事实的机读授权。
        before, after = self.result["full_b"], self.result["full_b_after"]
        token = self.result["late_token"]
        self.assertNotIn(token, before.body["machine_readable_scope"])
        self.assertIn(token, after.body["machine_readable_scope"])
        # 清早件不被回溯改写：其机读范围保持原样，且锚根与出具时来源台根一致
        self.assertNotIn(token, before.body["machine_readable_scope"])
        self.assertEqual(before.journal_root, self.result["station"].root_hash)
        self.assertEqual(before.journal_root, after.journal_root)
        self.assertTrue(self.kiosk.verify_doc(before))
        self.assertTrue(self.kiosk.verify_doc(after))

    def test_effective_renewal_but_unreceived_still_unverifiable(self):
        # 生效闸门与在管事实是两个条件：构造一份生效但未入库的续约，仍不得进机读范围
        from dataclasses import replace
        from custody.attestation.scenario import _late_renewal  # noqa: F401
        station = build_public_day_station()
        ghost = self._make_ghost(station)
        station.intake_renewal(ghost, PUBLIC_DAY)   # 只受理，不 dispatch
        env = build_fact_envelope(station, "HALL-B", HALLS["HALL-B"],
                                  HALL_B_ORDERS + [ghost.order_id], AFTER_EFFECTIVE)
        item = next(i for i in env.items if i.order_id == ghost.order_id)
        self.assertFalse(item.machine_readable)
        self.assertEqual(item.section, "not-yet-verifiable")

    @staticmethod
    def _make_ghost(station):
        from custody.migration.scenarios import seal_order
        from custody.model import CustodyOrder
        raw = CustodyOrder("R-NRN-GHOST", "v2", "C-FRAME", 3,
                           date(2025, 12, 22), 15, None, "issue",
                           "已生效但未入库的续约", "")
        return seal_order(raw)


class RegistryIntegrityTests(unittest.TestCase):
    def test_kiosk_registry_is_append_only_chain(self):
        kiosk = run_public_day(verbose=False)["kiosk"]
        self.assertTrue(kiosk.verify_registry_chain())
        # 出具、撤回、重印、更正全部留痕
        actions = [ev["action"] for ev in kiosk.registry]
        for expected in ("doc-issued", "doc-withdrawn", "doc-reprinted",
                         "doc-superseded"):
            self.assertIn(expected, actions)

    def test_machine_readable_output_is_canonical_json(self):
        result = run_public_day(verbose=False)
        text = result["kiosk"].machine_readable(result["full_b"])
        parsed = json.loads(text)
        self.assertEqual(text, canon(parsed))
        # 机读件同样过公开遮蔽
        for token in SECRET_TOKENS:
            self.assertNotIn(token, text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
