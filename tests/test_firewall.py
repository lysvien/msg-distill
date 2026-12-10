import json
import os
import sqlite3
import tempfile
import unittest
from datetime import datetime
from email.header import decode_header
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

import firewall

OFF_PEAK_DT = datetime(2026, 12, 2, 22, 0, tzinfo=firewall.SHANGHAI_TZ)  # Wed 22:00
PEAK_DT = datetime(2026, 12, 2, 10, 30, tzinfo=firewall.SHANGHAI_TZ)     # Wed 10:30


def _decode_subject(msg) -> str:
    parts = decode_header(msg["Subject"])
    chunks = []
    for raw, enc in parts:
        if isinstance(raw, bytes):
            chunks.append(raw.decode(enc or "utf-8"))
        else:
            chunks.append(raw)
    return "".join(chunks)


class FakeSMTPSSL:
    sent_messages = []

    def __init__(self, host, port, timeout=30):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.logged_in = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        return False

    def login(self, user, password):
        self.logged_in = (user, password)

    def send_message(self, msg):
        FakeSMTPSSL.sent_messages.append(msg)


class FirewallTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.tmpdir.name)
        FakeSMTPSSL.sent_messages = []
        self.env_patch = patch.dict(
            os.environ,
            {
                "WX_FW_DATA_DIR": str(self.data_dir),
                "INGEST_TOKEN": "test_token_32_chars_0123456789abcd",
                "ADMIN_TOKEN": "admin_token_32_chars_9876543210zyx",
                "ADMIN_SESSION_SECRET": "session_secret_32_chars_abcdef0123",
                "LLM_PROVIDER": "deepseek",
                "LLM_API_KEY": "fake-deepseek-key",
                "LLM_MODEL": "deepseek-flash",
                "SMTP_HOST": "smtp.example.com",
                "SMTP_PORT": "465",
                "SMTP_USER": "bot@example.com",
                "SMTP_PASS": "smtp-secret",
                "USER_EMAIL": "me@example.com",
                "DIDA_EMAIL": "todo@mail.dida365.com",
                "WATCHED_GROUPS": "示例班级群,学院通知群",
                "VIP_SENDERS": "辅导员,张老师,班长",
                "INSTANT_ALERT_MAX_AGE_SEC": "0",
            },
            clear=False,
        )
        self.env_patch.start()
        self.now_patch = patch("firewall.now_shanghai", return_value=OFF_PEAK_DT)
        self.now_patch.start()
        self.token = os.environ["INGEST_TOKEN"]
        self.admin_token = os.environ["ADMIN_TOKEN"]
        self.client_cm = TestClient(firewall.app)
        self.client = self.client_cm.__enter__()

    def tearDown(self):
        self.client_cm.__exit__(None, None, None)
        self.now_patch.stop()
        self.env_patch.stop()
        self.tmpdir.cleanup()

    def test_extract_json_object_variants(self):
        raw = '{"tier_3": [], "tier_2": [], "dropped_ids": [1]}'
        self.assertEqual(firewall.extract_json_object(raw)["dropped_ids"], [1])

        fenced = '这是结果：\n```json\n{"tier_3": [], "dropped_ids": [2]}\n```'
        self.assertEqual(firewall.extract_json_object(fenced)["dropped_ids"], [2])

        wrapped = '分析如下：{"is_urgent_tier3": true, "deadline": "今晚20:00"} 请查收'
        self.assertTrue(firewall.extract_json_object(wrapped)["is_urgent_tier3"])

    def test_resolve_llm_settings_deepseek_default_and_gemini_switch(self):
        with patch.dict(
            os.environ,
            {
                "LLM_PROVIDER": "",
                "LLM_API_KEY": "",
                "LLM_BASE_URL": "",
                "LLM_MODEL": "",
                "LLM_PROXY": "",
                "DEEPSEEK_API_KEY": "ds-key",
                "GEMINI_API_KEY": "",
            },
            clear=False,
        ):
            ds = firewall.resolve_llm_settings()
            self.assertEqual(ds["provider"], "deepseek")
            self.assertEqual(ds["api_key"], "ds-key")
            self.assertEqual(ds["base_url"], "https://api.deepseek.com")
            self.assertEqual(ds["model"], "deepseek-flash")
            self.assertEqual(ds["proxy"], "")

        with patch.dict(
            os.environ,
            {
                "LLM_PROVIDER": "",
                "LLM_API_KEY": "",
                "LLM_BASE_URL": "",
                "LLM_MODEL": "",
                "LLM_PROXY": "",
                "DEEPSEEK_API_KEY": "",
                "GEMINI_API_KEY": "gm-key",
                "GEMINI_PROXY": "http://proxy.example.invalid:8080",
            },
            clear=False,
        ):
            gm = firewall.resolve_llm_settings()
            self.assertEqual(gm["provider"], "gemini")
            self.assertEqual(gm["api_key"], "gm-key")
            self.assertEqual(
                gm["base_url"],
                "https://generativelanguage.googleapis.com/v1beta/openai/",
            )
            self.assertEqual(gm["model"], "gemini-2.5-flash")
            self.assertEqual(gm["proxy"], "http://proxy.example.invalid:8080")

    def test_is_off_peak_time_windows(self):
        cfg = firewall.load_config()
        # Weekday peak windows: 09:00-12:00, 14:00-18:00
        self.assertFalse(
            firewall.is_off_peak_time(
                cfg, datetime(2026, 12, 2, 10, 30, tzinfo=firewall.SHANGHAI_TZ)
            )
        )
        self.assertFalse(
            firewall.is_off_peak_time(
                cfg, datetime(2026, 12, 2, 15, 0, tzinfo=firewall.SHANGHAI_TZ)
            )
        )
        # Weekday off-peak windows
        self.assertTrue(
            firewall.is_off_peak_time(
                cfg, datetime(2026, 12, 2, 8, 30, tzinfo=firewall.SHANGHAI_TZ)
            )
        )
        self.assertTrue(
            firewall.is_off_peak_time(
                cfg, datetime(2026, 12, 2, 12, 30, tzinfo=firewall.SHANGHAI_TZ)
            )
        )
        self.assertTrue(
            firewall.is_off_peak_time(
                cfg, datetime(2026, 12, 2, 22, 0, tzinfo=firewall.SHANGHAI_TZ)
            )
        )
        # Weekend (Saturday 10:30) is off-peak all day
        self.assertTrue(
            firewall.is_off_peak_time(
                cfg, datetime(2026, 12, 5, 10, 30, tzinfo=firewall.SHANGHAI_TZ)
            )
        )

    def test_auth_rejection(self):
        self.assertEqual(self.client.get("/api/groups").status_code, 401)
        self.assertEqual(
            self.client.get("/api/groups", headers={"x-token": "wrong"}).status_code,
            401,
        )
        self.assertEqual(self.client.post("/ingest", json=[]).status_code, 401)
        self.assertEqual(self.client.post("/digest/run").status_code, 401)
        self.assertEqual(self.client.get("/admin?token=wrong").status_code, 401)

    def test_ingest_dedup_hard_rules_and_evidence(self):
        payload = [
            {
                "group_name": "示例班级群",
                "sender": "普通同学A",
                "msg_type": "text",
                "content": "收到",
                "ts": 1700000001,
                "at_me": False,
            },
            {
                "group_name": "示例班级群",
                "sender": "辅导员-李老师",
                "msg_type": "text",
                "content": "[文件] 奖学金评定.pdf 请同学周三前完成签字确认",
                "ts": 1700000002,
                "at_me": False,
            },
            {
                "group_name": "学院通知群",
                "sender": "普通同学B",
                "msg_type": "image",
                "content": "看下群公告",
                "ts": 1700000003,
                "at_me": False,
            },
        ]

        res = self.client.post("/ingest", json=payload, headers={"x-token": self.token})
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["inserted"], 3)
        self.assertEqual(body["duplicates"], 0)
        self.assertEqual(body["evidence_saved"], 1)

        # Duplicate ingest should be ignored
        res_dup = self.client.post("/ingest", json=payload, headers={"x-token": self.token})
        self.assertEqual(res_dup.status_code, 200)
        self.assertEqual(res_dup.json()["inserted"], 0)
        self.assertEqual(res_dup.json()["duplicates"], 3)

        conn = sqlite3.connect(firewall.get_db_path())
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM messages ORDER BY id ASC").fetchall()
        conn.close()
        self.assertEqual(len(rows), 3)
        self.assertEqual((rows[0]["is_vip"], rows[0]["is_non_text"], rows[0]["never_drop"]), (0, 0, 0))
        self.assertEqual((rows[1]["is_vip"], rows[1]["is_non_text"], rows[1]["never_drop"]), (1, 1, 1))
        self.assertEqual((rows[2]["is_vip"], rows[2]["is_non_text"], rows[2]["never_drop"]), (0, 1, 1))

        evidence_files = list(firewall.get_evidence_dir().glob("*.jsonl"))
        self.assertEqual(len(evidence_files), 1)
        lines = evidence_files[0].read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(lines), 1)
        ev = json.loads(lines[0])
        self.assertEqual(ev["sender"], "辅导员-李老师")
        self.assertIn("签字", ev["matched_high_risk_kw"])

    @patch("firewall.smtplib.SMTP_SSL", FakeSMTPSSL)
    @patch("firewall.call_llm_json")
    def test_instant_tier3_alert_only_when_confirmed(self, mock_llm):
        # Case 1: urgent_kw + vip, but model says NOT same-day Tier-3 -> silent
        mock_llm.return_value = {
            "is_urgent_tier3": False,
            "deadline": "下周五",
            "action": "提交表",
            "reason": "非当天硬截止",
        }
        r1 = self.client.post(
            "/ingest",
            json=[
                {
                    "group_name": "学院通知群",
                    "sender": "张老师",
                    "msg_type": "text",
                    "content": "大家务必下周五前填一下表格",
                    "ts": 1700000100,
                    "at_me": False,
                }
            ],
            headers={"x-token": self.token},
        )
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.json()["urgent_alerts_sent"], 0)
        self.assertEqual(len(FakeSMTPSSL.sent_messages), 0)

        # Case 2: @me + urgent_kw and model confirms True -> emails user + dida
        mock_llm.return_value = {
            "is_urgent_tier3": True,
            "deadline": "今天18:00前",
            "action": "补交答辩PPT",
            "reason": "当天硬截止",
        }
        r2 = self.client.post(
            "/ingest",
            json=[
                {
                    "group_name": "示例班级群",
                    "sender": "助教",
                    "msg_type": "text",
                    "content": "@我 今天18点前务必补交答辩PPT，逾期取消资格",
                    "ts": 1700000101,
                    "at_me": True,
                }
            ],
            headers={"x-token": self.token},
        )
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(r2.json()["urgent_alerts_sent"], 2)
        self.assertEqual(len(FakeSMTPSSL.sent_messages), 2)
        subjects = [_decode_subject(m) for m in FakeSMTPSSL.sent_messages]
        self.assertIn("[三级紧急] 今天18:00前 补交答辩PPT #示例班级群", subjects)
        self.assertIn("今天18:00前 补交答辩PPT #示例班级群", subjects)

    @patch("firewall.smtplib.SMTP_SSL", FakeSMTPSSL)
    @patch("firewall.call_llm_json")
    def test_peak_window_blocks_digest_but_allows_instant_urgent_check(self, mock_llm):
        mock_llm.side_effect = [
            {
                "is_urgent_tier3": False,
                "needs_more_context": False,
                "deadline": "今天17:00前",
                "action": "提交表格",
                "reason": "mock",
            },
            {
                "tier_3": [],
                "tier_2": [
                    {
                        "id": 1,
                        "group_name": "示例班级群",
                        "sender": "辅导员",
                        "deadline": "今天17:00前",
                        "action": "提交表格",
                        "attachment": "无",
                        "line": "[今天17:00前] + [提交表格] + [无]",
                    }
                ],
                "dropped_ids": [],
            },
        ]

        with patch("firewall.now_shanghai", return_value=PEAK_DT):
            ingest_res = self.client.post(
                "/ingest",
                json=[
                    {
                        "group_name": "示例班级群",
                        "sender": "辅导员",
                        "msg_type": "text",
                        "content": "紧急！今天17点前务必提交表格，违纪自负",
                        "ts": 1700000150,
                        "at_me": False,
                    }
                ],
                headers={"x-token": self.token},
            )
            self.assertEqual(ingest_res.status_code, 200)
            self.assertEqual(ingest_res.json()["inserted"], 1)
            self.assertEqual(ingest_res.json()["evidence_saved"], 1)
            self.assertNotIn("deferred_urgent_peak", ingest_res.json())
            # Instant check IS allowed during peak hours
            self.assertEqual(mock_llm.call_count, 1)

            # Batch daily digest is STILL blocked during peak hours unless ?force=true
            with patch(
                "firewall._schedule_deferred_digest",
                side_effect=lambda dt: dt.isoformat(),
            ) as mock_sched_defer:
                digest_blocked = self.client.post(
                    "/digest/run", headers={"x-admin-token": self.admin_token}
                )
            self.assertEqual(digest_blocked.status_code, 200)
            self.assertEqual(digest_blocked.json()["status"], "deferred")
            self.assertEqual(digest_blocked.json()["reason"], "peak_pricing_window")
            self.assertIn("12:00", digest_blocked.json()["scheduled_retry_at"])
            mock_sched_defer.assert_called_once()
            scheduled_dt = mock_sched_defer.call_args[0][0]
            self.assertEqual(scheduled_dt, datetime(2026, 12, 2, 12, 0, tzinfo=firewall.SHANGHAI_TZ))
            self.assertEqual(mock_llm.call_count, 1)

            digest_forced = self.client.post(
                "/digest/run?force=true", headers={"x-admin-token": self.admin_token}
            )
            self.assertEqual(digest_forced.status_code, 200)
            self.assertEqual(digest_forced.json()["status"], "ok")
            self.assertEqual(digest_forced.json()["processed_count"], 1)
            self.assertEqual(mock_llm.call_count, 2)

    @patch("firewall.smtplib.SMTP_SSL", FakeSMTPSSL)
    @patch("firewall.call_llm_json")
    def test_daily_digest_dehydration_fallback_and_processed_flag(self, mock_llm):
        self.client.post(
            "/ingest",
            json=[
                {
                    "group_name": "示例班级群",
                    "sender": "普通同学",
                    "msg_type": "text",
                    "content": "收到",
                    "ts": 1700000201,
                    "at_me": False,
                },
                {
                    "group_name": "示例班级群",
                    "sender": "辅导员",
                    "msg_type": "file",
                    "content": "[文件] 综合测评确认表.xlsx 所有人必须周五17:00前提交，后果自负！！！",
                    "ts": 1700000202,
                    "at_me": False,
                },
                {
                    "group_name": "学院通知群",
                    "sender": "普通同学C",
                    "msg_type": "image",
                    "content": "[图片]",
                    "ts": 1700000203,
                    "at_me": False,
                },
            ],
            headers={"x-token": self.token},
        )

        mock_llm.return_value = {
            "tier_3": [],
            "tier_2": [
                {
                    "id": 2,
                    "group_name": "示例班级群",
                    "sender": "辅导员",
                    "deadline": "周五17:00前",
                    "action": "提交综合测评确认表",
                    "attachment": "综合测评确认表.xlsx",
                    "line": "[周五17:00前] + [提交综合测评确认表] + [综合测评确认表.xlsx]",
                }
            ],
            "dropped_ids": [1, 3],
        }

        res = self.client.post("/digest/run", headers={"x-admin-token": self.admin_token})
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["processed_count"], 3)
        self.assertEqual(data["dropped_ids"], [1])
        self.assertEqual(len(data["fallback_items"]), 1)
        self.assertEqual(data["fallback_items"][0]["id"], 3)
        self.assertEqual(data["emails_sent"], 2)

        digest_mail = FakeSMTPSSL.sent_messages[0]
        dida_mail = FakeSMTPSSL.sent_messages[1]
        html_body = digest_mail.get_content()
        self.assertIn("【硬底线兜底 · 关键人/非纯文本防漏】", html_body)
        self.assertIn("[周五17:00前] + [提交综合测评确认表] + [综合测评确认表.xlsx]", html_body)
        self.assertEqual(
            _decode_subject(dida_mail),
            "周五17:00前 提交综合测评确认表 #示例班级群",
        )

        res_again = self.client.post("/digest/run", headers={"x-admin-token": self.admin_token})
        self.assertEqual(res_again.status_code, 200)
        self.assertEqual(res_again.json()["status"], "skipped")
        self.assertEqual(res_again.json()["reason"], "no_unprocessed_messages")

    def test_hot_config_reschedule_and_admin_html(self):
        groups_res = self.client.get("/api/groups", headers={"x-token": self.token})
        self.assertEqual(groups_res.status_code, 200)
        self.assertEqual(groups_res.json()["watched_groups"], ["示例班级群", "学院通知群"])

        bad_res = self.client.post(
            "/api/config",
            headers={"x-admin-token": self.admin_token},
            json={"peak_windows": ["9am-12pm"]},
        )
        self.assertEqual(bad_res.status_code, 422)

        update_res = self.client.post(
            "/api/config",
            headers={"x-admin-token": self.admin_token},
            json={
                "watched_groups": ["新监控群A", "新监控群B"],
                "vip_senders": ["班主任", "学院办"],
                "digest_time": "21:30",
                "off_peak_only": False,
                "peak_windows": ["09:00-12:00", "14:00-18:00"],
                "peak_weekdays_only": True,
            },
        )
        self.assertEqual(update_res.status_code, 200)
        self.assertEqual(update_res.json()["config"]["digest_time"], "21:30")
        self.assertFalse(update_res.json()["config"]["off_peak_only"])
        self.assertTrue(update_res.json()["is_off_peak_now"])

        groups_after = self.client.get("/api/groups", headers={"x-token": self.token})
        self.assertEqual(groups_after.json()["watched_groups"], ["新监控群A", "新监控群B"])

        job = firewall.scheduler.get_job(firewall.DAILY_DIGEST_JOB_ID)
        self.assertIsNotNone(job)
        self.assertIn("21:30", update_res.json()["next_run_time"])

        # URL query token must be rejected
        self.assertEqual(self.client.get(f"/admin?token={self.token}").status_code, 401)
        # Login via POST /admin/login sets HttpOnly cookie
        login_res = self.client.post("/admin/login", json={"token": self.admin_token})
        self.assertEqual(login_res.status_code, 200)
        admin_res = self.client.get("/admin")
        self.assertEqual(admin_res.status_code, 200)
        self.assertEqual(admin_res.headers.get("cache-control"), "no-store")
        self.assertIn("保存并生效", admin_res.text)
        self.assertIn("立即测试汇总", admin_res.text)
        self.assertIn("新监控群A", admin_res.text)
        self.assertIn("deepseek / deepseek-flash", admin_res.text)
        self.assertNotIn(self.admin_token, admin_res.text)  # token must NEVER be embedded in HTML/JS

    @patch("firewall.smtplib.SMTP_SSL", FakeSMTPSSL)
    @patch("firewall.call_llm_json")
    def test_at_all_does_not_force_never_drop_or_instant_alert(self, mock_llm):
        import collector

        # 1. Collector distinguishes @all vs personal @me
        _, _, _, at_me_1, at_all_1 = collector.parse_message(
            1, "wxid_other:\n@所有人 祝大家开心", "<msgsource><atuserlist>notify@all</atuserlist></msgsource>", "wxid_me"
        )
        self.assertFalse(at_me_1)
        self.assertTrue(at_all_1)

        _, _, _, at_me_2, at_all_2 = collector.parse_message(
            1, "wxid_other:\n@我 过来签字", "<msgsource><atuserlist>wxid_me</atuserlist></msgsource>", "wxid_me"
        )
        self.assertTrue(at_me_2)
        self.assertFalse(at_all_2)

        # 2. Firewall does NOT mark at_all noise as never_drop; urgent_kw+at_all checks silently
        mock_llm.return_value = {
            "is_urgent_tier3": False,
            "needs_more_context": False,
            "deadline": "无",
            "action": "无",
            "reason": "寒暄废话",
        }
        r_in = self.client.post(
            "/ingest",
            json=[
                {
                    "group_name": "示例班级群",
                    "sender": "普通同学",
                    "msg_type": "text",
                    "content": "@所有人 祝大家周四开心",
                    "ts": 1700000900,
                    "at_me": False,
                    "at_all": True,
                },
                {
                    "group_name": "示例班级群",
                    "sender": "普通同学",
                    "msg_type": "text",
                    "content": "@所有人 今天天气真好",
                    "ts": 1700000901,
                    "at_me": False,
                    "at_all": True,
                },
            ],
            headers={"x-token": self.token},
        )
        self.assertEqual(r_in.status_code, 200)
        self.assertEqual(r_in.json()["evidence_saved"], 0)
        self.assertEqual(r_in.json()["urgent_alerts_sent"], 0)
        self.assertEqual(mock_llm.call_count, 0)  # @all is treated identically to ordinary messages at code level

        conn = sqlite3.connect(firewall.get_db_path())
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT at_me, at_all, never_drop FROM messages ORDER BY id ASC").fetchall()
        conn.close()
        self.assertEqual([(r["at_me"], r["at_all"], r["never_drop"]) for r in rows], [(0, 1, 0), (0, 1, 0)])

        # 3. Digest allows LLM to drop @all fluff without fallback rescue
        mock_llm.return_value = {"tier_3": [], "tier_2": [], "dropped_ids": [1, 2]}
        r_dig = self.client.post("/digest/run", headers={"x-admin-token": self.admin_token})
        self.assertEqual(r_dig.status_code, 200)
        self.assertEqual(r_dig.json()["dropped_ids"], [1, 2])
        self.assertEqual(r_dig.json()["fallback_items"], [])

    @patch("firewall.smtplib.SMTP_SSL", FakeSMTPSSL)
    @patch("firewall.call_llm_json")
    def test_instant_tier3_two_stage_context_expansion(self, mock_llm):
        base_ts = 1700001000
        # 5 preceding messages in same group (1st has real file/deadline, 2-5 are chatter)
        self.client.post(
            "/ingest",
            json=[
                {
                    "group_name": "示例班级群",
                    "sender": "普通助教",
                    "msg_type": "file",
                    "content": "[文件] 答辩顺序.pdf 请于今天16:00前确认",
                    "ts": base_ts,
                    "at_me": False,
                },
                {"group_name": "示例班级群", "sender": "同学A", "msg_type": "text", "content": "收到", "ts": base_ts + 10, "at_me": False},
                {"group_name": "示例班级群", "sender": "同学B", "msg_type": "text", "content": "好的", "ts": base_ts + 20, "at_me": False},
                {"group_name": "示例班级群", "sender": "同学C", "msg_type": "text", "content": "谢谢", "ts": base_ts + 30, "at_me": False},
                {"group_name": "示例班级群", "sender": "同学D", "msg_type": "text", "content": "明白", "ts": base_ts + 40, "at_me": False},
            ],
            headers={"x-token": self.token},
        )
        self.assertEqual(mock_llm.call_count, 0)

        mock_llm.side_effect = [
            {
                "is_urgent_tier3": False,
                "needs_more_context": True,
                "deadline": "无",
                "action": "未知",
                "reason": "引用上方文件但前3条未见",
            },
            {
                "is_urgent_tier3": True,
                "needs_more_context": False,
                "deadline": "今天16:00前",
                "action": "确认答辩顺序",
                "reason": "结合扩展上下文确认硬截止",
            },
        ]

        r = self.client.post(
            "/ingest",
            json=[
                {
                    "group_name": "示例班级群",
                    "sender": "班长",
                    "msg_type": "text",
                    "content": "抓紧按上面文件确认，逾期后果自负",
                    "ts": base_ts + 60,
                    "at_me": False,
                    "at_all": False,
                }
            ],
            headers={"x-token": self.token},
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["urgent_alerts_sent"], 2)
        self.assertEqual(mock_llm.call_count, 2)

        first_user_prompt = mock_llm.call_args_list[0][0][1]
        second_user_prompt = mock_llm.call_args_list[1][0][1]
        self.assertNotIn("答辩顺序.pdf", first_user_prompt)
        self.assertIn("答辩顺序.pdf", second_user_prompt)

    def test_collector_pat_ignored_and_chatroom_protobuf_parsed(self):
        import collector

        # 1. Pat message (appmsg type=62) must be ignored
        pat_xml = '<msg><appmsg><type>62</type><title>"同学A" 拍了拍 "老师"</title></appmsg></msg>'
        _, mtype, content, at_me, at_all = collector.parse_message(49, pat_xml, "", "wxid_me")
        self.assertEqual(mtype, "ignore")
        self.assertEqual(content, "")
        self.assertFalse(at_me)
        self.assertFalse(at_all)

        # 2. Protobuf chat_room.ext_buffer parses wxid -> group card display name
        def _ld(fn: int, data: bytes) -> bytes:
            return bytes([(fn << 3) | 2, len(data)]) + data

        entry1 = _ld(1, b"wxid_teacher1") + _ld(2, "邓老师".encode("utf-8"))
        entry2 = _ld(1, b"wxid_stu2") + _ld(2, "张三".encode("utf-8"))
        ext_buf = _ld(1, entry1) + _ld(1, entry2)
        parsed = collector.parse_chatroom_ext_buffer(ext_buf)
        self.assertEqual(parsed, {"wxid_teacher1": "邓老师", "wxid_stu2": "张三"})

    @patch("firewall.smtplib.SMTP_SSL", FakeSMTPSSL)
    @patch("firewall.call_llm_json")
    def test_digest_merged_ids_cover_never_drop_without_fallback(self, mock_llm):
        # Two consecutive VIP messages merged into one tier_2 item via merged_ids
        self.client.post(
            "/ingest",
            json=[
                {
                    "group_name": "示例班级群",
                    "sender": "辅导员",
                    "msg_type": "text",
                    "content": "下周一之前把报告PDF传雨课堂",
                    "ts": 1700002000,
                    "at_me": False,
                },
                {
                    "group_name": "示例班级群",
                    "sender": "辅导员",
                    "msg_type": "text",
                    "content": "截止日期已经修改了 大家可以上传了",
                    "ts": 1700002060,
                    "at_me": False,
                },
            ],
            headers={"x-token": self.token},
        )

        mock_llm.return_value = {
            "tier_3": [],
            "tier_2": [
                {
                    "id": 1,
                    "merged_ids": [1, 2],
                    "group_name": "示例班级群",
                    "sender": "辅导员",
                    "deadline": "已调整开放上传",
                    "action": "将报告转PDF上传雨课堂",
                    "attachment": "雨课堂",
                    "line": "[已调整开放上传] + [将报告转PDF上传雨课堂] + [雨课堂]",
                }
            ],
            "dropped_ids": [],
        }

        r = self.client.post("/digest/run", headers={"x-admin-token": self.admin_token})
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertEqual(len(data["tier_2"]), 1)
        self.assertEqual(data["fallback_items"], [])


    @patch("firewall.smtplib.SMTP_SSL", FakeSMTPSSL)
    @patch("firewall.call_llm_json")
    def test_digest_missing_ordinary_message_retries_then_unclassified_not_silently_dropped(self, mock_llm):
        self.client.post(
            "/ingest",
            json=[
                {"group_name": "示例班级群", "sender": "普通同学A", "msg_type": "text", "content": "收到", "ts": 1700003001},
                {"group_name": "示例班级群", "sender": "普通同学B", "msg_type": "text", "content": "明早8点教室换到302", "ts": 1700003002},
            ],
            headers={"x-token": self.token},
        )

        # LLM repeatedly omits ordinary message id=2
        mock_llm.return_value = {"tier_3": [], "tier_2": [], "dropped_ids": [1]}

        res = self.client.post("/digest/run", headers={"x-admin-token": self.admin_token})
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(mock_llm.call_count, 2)  # retried once due to missing id
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["dropped_ids"], [1])
        self.assertEqual([x["id"] for x in data["unclassified_items"]], [2])
        self.assertEqual(data["emails_sent"], 1)

        html_body = FakeSMTPSSL.sent_messages[0].get_content()
        self.assertIn("【未分类 · 需人工确认】", html_body)
        self.assertIn("明早8点教室换到302", html_body)

        conn = sqlite3.connect(firewall.get_db_path())
        conn.row_factory = sqlite3.Row
        statuses = {
            r["id"]: (r["processed"], r["classification_status"])
            for r in conn.execute("SELECT id, processed, classification_status FROM messages").fetchall()
        }
        conn.close()
        self.assertEqual(statuses, {1: (1, "dropped"), 2: (1, "unclassified")})

    @patch("firewall.smtplib.SMTP_SSL", FakeSMTPSSL)
    @patch("firewall.call_llm_json")
    def test_digest_rejects_hallucinated_duplicate_and_invalid_merged_ids_with_failsafe(self, mock_llm):
        self.client.post(
            "/ingest",
            json=[
                {"group_name": "示例班级群", "sender": "普通同学", "msg_type": "text", "content": "普通通知内容", "ts": 1700003101},
                {"group_name": "示例班级群", "sender": "辅导员", "msg_type": "text", "content": "周五前提交材料", "ts": 1700003102},
            ],
            headers={"x-token": self.token},
        )

        # Attempt 1: hallucinated id 999; Attempt 2: cross-classification duplicate id 1
        mock_llm.side_effect = [
            {
                "tier_3": [],
                "tier_2": [{"id": 2, "merged_ids": [2, 999], "group_name": "示例班级群", "sender": "辅导员", "action": "交材料"}],
                "dropped_ids": [1],
            },
            {
                "tier_3": [],
                "tier_2": [{"id": 1, "group_name": "示例班级群", "sender": "普通同学", "action": "查看"}],
                "dropped_ids": [1, 2],
            },
        ]

        res = self.client.post("/digest/run", headers={"x-admin-token": self.admin_token})
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(mock_llm.call_count, 2)
        self.assertEqual(data["status"], "degraded_failsafe")
        self.assertEqual(data["processed_count"], 1)  # only never_drop=1 VIP message handled via failsafe
        self.assertEqual(data["deferred_unprocessed_count"], 1)  # ordinary message NOT consumed
        self.assertEqual([x["id"] for x in data["fallback_items"]], [2])
        self.assertGreaterEqual(data["emails_sent"], 1)

        conn = sqlite3.connect(firewall.get_db_path())
        conn.row_factory = sqlite3.Row
        rows = {
            r["id"]: (r["processed"], r["classification_status"])
            for r in conn.execute("SELECT id, processed, classification_status FROM messages").fetchall()
        }
        conn.close()
        self.assertEqual(rows[1], (0, "pending"))
        self.assertEqual(rows[2], (1, "failsafe"))

    @patch("firewall.smtplib.SMTP_SSL", FakeSMTPSSL)
    @patch("firewall.call_llm_json")
    def test_digest_llm_exception_triggers_failsafe_and_preserves_ordinary_messages(self, mock_llm):
        self.client.post(
            "/ingest",
            json=[
                {"group_name": "示例班级群", "sender": "普通同学", "msg_type": "text", "content": "明天带实验报告", "ts": 1700003201},
                {"group_name": "示例班级群", "sender": "普通同学", "msg_type": "image", "content": "[图片]", "ts": 1700003202},
            ],
            headers={"x-token": self.token},
        )
        mock_llm.side_effect = RuntimeError("API timeout 504")

        res = self.client.post("/digest/run", headers={"x-admin-token": self.admin_token})
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(mock_llm.call_count, 2)
        self.assertEqual(data["status"], "degraded_failsafe")
        self.assertEqual(data["processed_count"], 1)
        self.assertEqual(data["deferred_unprocessed_count"], 1)
        subjects = [_decode_subject(m) for m in FakeSMTPSSL.sent_messages]
        self.assertTrue(any("[模型降级兜底]" in s for s in subjects))

    @patch("firewall.smtplib.SMTP_SSL", FakeSMTPSSL)
    @patch("firewall.call_llm_json")
    def test_instant_tier3_llm_failure_triggers_failsafe_raw_alert(self, mock_llm):
        mock_llm.side_effect = RuntimeError("DeepSeek 429 rate limit")
        r = self.client.post(
            "/ingest",
            json=[
                {
                    "group_name": "示例班级群",
                    "sender": "辅导员",
                    "msg_type": "text",
                    "content": "紧急！今天15点前必须到301签字",
                    "ts": 1700003301,
                    "at_me": False,
                }
            ],
            headers={"x-token": self.token},
        )
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["urgent_alerts_sent"], 2)  # user email + dida task via fail-safe
        subjects = [_decode_subject(m) for m in FakeSMTPSSL.sent_messages]
        self.assertTrue(any("[三级紧急·模型降级]" in s for s in subjects))

    @patch("firewall.call_llm_json")
    def test_outbox_partial_smtp_failure_retries_only_failed_without_duplicates(self, mock_llm):
        from datetime import timedelta

        class FlakySMTP(FakeSMTPSSL):
            fail_once_for_dida = True

            def send_message(self, msg):
                if FlakySMTP.fail_once_for_dida and "dida365" in str(msg["To"]):
                    FlakySMTP.fail_once_for_dida = False
                    raise RuntimeError("SMTP temporary 421")
                super().send_message(msg)

        self.client.post(
            "/ingest",
            json=[
                {"group_name": "示例班级群", "sender": "辅导员", "msg_type": "text", "content": "周五交开题报告", "ts": 1700003401},
            ],
            headers={"x-token": self.token},
        )
        mock_llm.return_value = {
            "tier_3": [],
            "tier_2": [
                {
                    "id": 1,
                    "group_name": "示例班级群",
                    "sender": "辅导员",
                    "deadline": "周五",
                    "action": "提交开题报告",
                    "attachment": "无",
                    "line": "[周五] + [提交开题报告] + [无]",
                }
            ],
            "dropped_ids": [],
        }

        with patch("firewall.smtplib.SMTP_SSL", FlakySMTP):
            res = self.client.post("/digest/run", headers={"x-admin-token": self.admin_token})
            self.assertEqual(res.status_code, 200)
            data = res.json()
            self.assertEqual(data["emails_sent"], 1)  # user email succeeded, dida failed
            self.assertEqual(data["delivery"]["failed_retryable"], 1)
            self.assertEqual(len(FakeSMTPSSL.sent_messages), 1)

            # Immediate retry before backoff expires should not send yet
            r_early = firewall.process_delivery_outbox(now=OFF_PEAK_DT + timedelta(seconds=5))
            self.assertEqual(r_early["attempted"], 0)
            self.assertEqual(len(FakeSMTPSSL.sent_messages), 1)

            # Retry after backoff window sends ONLY the failed dida task (zero duplicate of user digest)
            r_retry = firewall.process_delivery_outbox(now=OFF_PEAK_DT + timedelta(seconds=60))
            self.assertEqual(r_retry["sent"], 1)
            self.assertEqual(r_retry["failed_retryable"], 0)
            self.assertEqual(len(FakeSMTPSSL.sent_messages), 2)
            self.assertIn("me@example.com", str(FakeSMTPSSL.sent_messages[0]["To"]))
            self.assertIn("todo@mail.dida365.com", str(FakeSMTPSSL.sent_messages[1]["To"]))

    @patch("firewall.call_llm_json")
    def test_no_recipients_blocks_digest_and_config_without_consuming_messages(self, mock_llm):
        # /api/config must reject clearing both recipients
        bad_cfg = self.client.post(
            "/api/config",
            headers={"x-admin-token": self.admin_token},
            json={"user_email": "", "dida_email": ""},
        )
        self.assertEqual(bad_cfg.status_code, 422)

        # Simulate config on disk with no recipients
        cfg = firewall.load_config()
        cfg["user_email"] = ""
        cfg["dida_email"] = ""
        firewall.save_config(cfg)

        self.client.post(
            "/ingest",
            json=[
                {"group_name": "示例班级群", "sender": "普通同学", "msg_type": "text", "content": "明天交表", "ts": 1700003501},
            ],
            headers={"x-token": self.token},
        )
        res = self.client.post("/digest/run", headers={"x-admin-token": self.admin_token})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["status"], "error")
        self.assertEqual(res.json()["reason"], "no_recipients_configured")
        self.assertEqual(mock_llm.call_count, 0)

        conn = sqlite3.connect(firewall.get_db_path())
        unprocessed = conn.execute("SELECT COUNT(*) FROM messages WHERE processed = 0").fetchone()[0]
        conn.close()
        self.assertEqual(unprocessed, 1)

    def test_stable_data_contract_dedup_group_rename_and_same_second_different_groups(self):
        # 1. Same group_id + message_server_id after group rename -> deduplicated
        r1 = self.client.post(
            "/ingest",
            json=[
                {
                    "group_name": "一班群",
                    "group_id": "11111@chatroom",
                    "sender": "张老师",
                    "sender_id": "wxid_zhang",
                    "message_server_id": "900001",
                    "local_id": 10,
                    "shard_name": "message_0.db",
                    "msg_type": "text",
                    "content": "通知内容",
                    "ts": 1700003601,
                }
            ],
            headers={"x-token": self.token},
        )
        self.assertEqual(r1.json()["inserted"], 1)

        r1_renamed = self.client.post(
            "/ingest",
            json=[
                {
                    "group_name": "2026级一班正式群",
                    "group_id": "11111@chatroom",
                    "sender": "张老师",
                    "sender_id": "wxid_zhang",
                    "message_server_id": "900001",
                    "local_id": 10,
                    "shard_name": "message_0.db",
                    "msg_type": "text",
                    "content": "通知内容",
                    "ts": 1700003601,
                }
            ],
            headers={"x-token": self.token},
        )
        self.assertEqual(r1_renamed.json()["inserted"], 0)
        self.assertEqual(r1_renamed.json()["duplicates"], 1)

        # 2. Two distinct groups with identical display name, sender, timestamp, and content -> both inserted
        r2 = self.client.post(
            "/ingest",
            json=[
                {
                    "group_name": "通知群",
                    "group_id": "22222@chatroom",
                    "sender": "秘书",
                    "msg_type": "text",
                    "content": "请查收",
                    "ts": 1700003602,
                },
                {
                    "group_name": "通知群",
                    "group_id": "33333@chatroom",
                    "sender": "秘书",
                    "msg_type": "text",
                    "content": "请查收",
                    "ts": 1700003602,
                },
            ],
            headers={"x-token": self.token},
        )
        self.assertEqual(r2.json()["inserted"], 2)
        self.assertEqual(r2.json()["duplicates"], 0)

    def test_context_ordered_by_real_timestamp_not_autoincrement_id(self):
        base_ts = 1700004000
        # Insert newer message FIRST (id=1), older message SECOND (id=2), current message THIRD (id=3)
        self.client.post(
            "/ingest",
            json=[
                {"group_name": "示例班级群", "group_id": "g1@chatroom", "sender": "同学B", "msg_type": "text", "content": "第二条消息", "ts": base_ts + 50},
                {"group_name": "示例班级群", "group_id": "g1@chatroom", "sender": "同学A", "msg_type": "text", "content": "第一条消息", "ts": base_ts + 10},
                {"group_name": "示例班级群", "group_id": "g1@chatroom", "sender": "辅导员", "msg_type": "text", "content": "第三条触发消息", "ts": base_ts + 60},
            ],
            headers={"x-token": self.token},
        )
        conn = firewall.get_db_connection()
        try:
            ctx = firewall._fetch_recent_group_context(
                conn, "示例班级群", 3, str(base_ts + 60), limit=10, max_age_sec=1800, group_id="g1@chatroom"
            )
        finally:
            conn.close()
        self.assertEqual([c["content"] for c in ctx], ["第一条消息", "第二条消息"])

    def test_email_header_sanitization_strips_newlines_and_caps_length(self):
        dirty_subject = "紧急通知\r\nBcc: attacker@evil.test\n" + ("长" * 250)
        msg = firewall._build_email("me@example.com", "bot@example.com", dirty_subject, "body")
        decoded = _decode_subject(msg)
        self.assertNotIn("\r", decoded)
        self.assertNotIn("\n", decoded)
        self.assertLessEqual(len(decoded), 180)

    def test_token_split_url_rejection_and_ingest_limits(self):
        # Missing ADMIN_TOKEN must refuse fallback to INGEST_TOKEN (500)
        with patch.dict(os.environ, {"ADMIN_TOKEN": ""}, clear=False):
            self.assertEqual(
                self.client.get("/status", headers={"x-token": self.token}).status_code,
                500,
            )

        with patch.dict(os.environ, {"ADMIN_TOKEN": "admin_secret_only_999"}, clear=False):
            # INGEST_TOKEN cannot call admin endpoints when ADMIN_TOKEN is set
            self.assertEqual(
                self.client.get("/status", headers={"x-token": self.token}).status_code,
                401,
            )
            self.assertEqual(
                self.client.post("/digest/run", headers={"x-admin-token": self.admin_token}).status_code,
                401,
            )
            # ADMIN_TOKEN works via header or cookie login
            st_res = self.client.get("/status", headers={"x-admin-token": "admin_secret_only_999"})
            self.assertEqual(st_res.status_code, 200)
            self.assertEqual(st_res.headers.get("cache-control"), "no-store")

            # Batch size > 200 rejected with 413
            oversized_batch = [
                {"group_name": "g", "sender": "s", "content": "hi", "ts": 1700005000 + i}
                for i in range(201)
            ]
            self.assertEqual(
                self.client.post("/ingest", json=oversized_batch, headers={"x-token": self.token}).status_code,
                413,
            )
            # Oversized content rejected with 422
            self.assertEqual(
                self.client.post(
                    "/ingest",
                    json=[{"group_name": "g", "sender": "s", "content": "x" * 20001, "ts": 1700005999}],
                    headers={"x-token": self.token},
                ).status_code,
                422,
            )

    @patch("firewall.smtplib.SMTP_SSL", FakeSMTPSSL)
    def test_health_status_heartbeat_and_watchdog_offline_recovery_alerts(self):
        from datetime import timedelta

        # /health/live and /health/ready healthy
        self.assertEqual(self.client.get("/health/live").status_code, 200)
        r_ready = self.client.get("/health/ready")
        self.assertEqual(r_ready.status_code, 200)
        self.assertTrue(r_ready.json()["db_ok"])

        # Collector posts heartbeat at t0
        hb = self.client.post(
            "/api/heartbeat",
            json={"collector_host": "win-pc", "matched_groups": 3, "collected_count": 5, "status": "ok"},
            headers={"x-token": self.token},
        )
        self.assertEqual(hb.status_code, 200)

        st1 = self.client.get("/status", headers={"x-admin-token": self.admin_token}).json()
        self.assertTrue(st1["collector_online"])
        self.assertTrue(st1["healthy"])

        # 25 minutes later (> 20m default timeout) without heartbeat -> watchdog sends active offline email alert
        t_offline = OFF_PEAK_DT + timedelta(minutes=25)
        wd_off = firewall.check_collector_watchdog(now=t_offline)
        self.assertEqual(wd_off["status"], "offline_alerted")
        self.assertTrue(wd_off["alert_sent"])
        self.assertEqual(len(FakeSMTPSSL.sent_messages), 1)
        self.assertIn("防火墙离线告警", _decode_subject(FakeSMTPSSL.sent_messages[0]))

        # Calling watchdog again 5 minutes later OR 12 hours later stays silent (1 alert per outage)
        wd_cool = firewall.check_collector_watchdog(now=t_offline + timedelta(minutes=5))
        self.assertEqual(wd_cool["status"], "offline_cooldown")
        wd_later = firewall.check_collector_watchdog(now=t_offline + timedelta(hours=12))
        self.assertEqual(wd_later["status"], "offline_cooldown")
        self.assertEqual(len(FakeSMTPSSL.sent_messages), 1)

        # Heartbeat resumes -> watchdog sends recovery email
        t_recover = t_offline + timedelta(minutes=10)
        with patch("firewall.now_shanghai", return_value=t_recover):
            hb2 = self.client.post(
                "/api/heartbeat",
                json={"collector_host": "win-pc", "matched_groups": 3, "collected_count": 0, "status": "ok"},
                headers={"x-token": self.token},
            )
            self.assertEqual(hb2.status_code, 200)
            self.assertEqual(hb2.json()["watchdog"]["status"], "recovered")
        self.assertEqual(len(FakeSMTPSSL.sent_messages), 2)
        self.assertIn("防火墙恢复", _decode_subject(FakeSMTPSSL.sent_messages[1]))

        # /health/ready turns 503 when scheduler stops
        firewall.scheduler.shutdown(wait=False)
        self.assertEqual(self.client.get("/health/ready").status_code, 503)

    @patch("firewall.smtplib.SMTP_SSL", FakeSMTPSSL)
    @patch("firewall.call_llm_json")
    def test_digest_chunking_splits_large_backlog_and_merges_results(self, mock_llm):
        self.client.post(
            "/ingest",
            json=[
                {"group_name": "示例班级群", "sender": "同学1", "content": "收到1", "ts": 1700006001},
                {"group_name": "示例班级群", "sender": "同学2", "content": "收到2", "ts": 1700006002},
                {"group_name": "示例班级群", "sender": "辅导员", "content": "明晚交表", "ts": 1700006003},
            ],
            headers={"x-token": self.token},
        )
        mock_llm.side_effect = [
            {"tier_3": [], "tier_2": [], "dropped_ids": [1, 2]},
            {
                "tier_3": [],
                "tier_2": [
                    {
                        "id": 3,
                        "group_name": "示例班级群",
                        "sender": "辅导员",
                        "deadline": "明晚",
                        "action": "交表",
                        "attachment": "无",
                        "line": "[明晚] | [交表] | [示例班级群 / 辅导员] | [无]",
                    }
                ],
                "dropped_ids": [],
            },
        ]
        with patch.dict(os.environ, {"DIGEST_CHUNK_MAX_ITEMS": "2"}, clear=False):
            res = self.client.post("/digest/run", headers={"x-admin-token": self.admin_token})
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["chunks_count"], 2)
        self.assertEqual(mock_llm.call_count, 2)
        self.assertEqual(data["processed_count"], 3)
        self.assertEqual(len(data["tier_2"]), 1)
        self.assertEqual(data["dropped_ids"], [1, 2])

    def test_three_window_digest_times_scheduling(self):
        res = self.client.post(
            "/api/config",
            headers={"x-admin-token": self.admin_token},
            json={"digest_times": ["11:50", "17:50", "22:00"]},
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["config"]["digest_times"], ["11:50", "17:50", "22:00"])
        self.assertIsNotNone(firewall.scheduler.get_job(firewall.DAILY_DIGEST_JOB_ID))
        self.assertIsNotNone(firewall.scheduler.get_job(f"{firewall.DAILY_DIGEST_JOB_ID}_1"))
        self.assertIsNotNone(firewall.scheduler.get_job(f"{firewall.DAILY_DIGEST_JOB_ID}_2"))

    def test_legacy_single_digest_time_config_and_clean_heading(self):
        cfg_path = firewall.get_config_path()
        cfg_path.write_text(json.dumps({"digest_time": "21:00"}), encoding="utf-8")

        loaded = firewall.load_config()
        self.assertEqual(loaded["digest_time"], "21:00")
        self.assertEqual(loaded["digest_times"], ["21:00"])

        firewall.reschedule_daily_digest(loaded["digest_times"])
        self.assertIsNotNone(firewall.scheduler.get_job(firewall.DAILY_DIGEST_JOB_ID))
        self.assertIsNone(firewall.scheduler.get_job(f"{firewall.DAILY_DIGEST_JOB_ID}_1"))

        html_out = firewall._render_digest_html(
            "2026-12-06", 1, [], [{"group_name": "测试群", "sender": "张三", "line": "明天交表"}], [], []
        )
        self.assertIn("【二级 · 待办与通知】", html_out)
        self.assertNotIn("去情绪", html_out)

    @patch("firewall.smtplib.SMTP_SSL", FakeSMTPSSL)
    def test_watchdog_quiet_hours_suppresses_overnight_alerts(self):
        from datetime import timedelta

        with patch.dict(
            os.environ,
            {
                "HEARTBEAT_TIMEOUT_SEC": "1200",
                "WATCHDOG_REPEAT_SEC": "0",
                "WATCHDOG_QUIET_HOURS": "23:00-08:30",
            },
            clear=False,
        ):
            # (a) Shutdown overnight & boot before 08:30 -> 0 offline and 0 recovery emails
            t_night1 = datetime(2026, 12, 2, 23, 10, tzinfo=firewall.SHANGHAI_TZ)
            with patch("firewall.now_shanghai", return_value=t_night1):
                r1 = self.client.post("/api/heartbeat", json={"status": "ok"}, headers={"x-token": self.token})
                self.assertEqual(r1.status_code, 200)

            wd1 = firewall.check_collector_watchdog(now=t_night1 + timedelta(minutes=30))
            self.assertEqual(wd1["status"], "offline_quiet_hours")
            wd2 = firewall.check_collector_watchdog(now=datetime(2026, 12, 3, 3, 0, tzinfo=firewall.SHANGHAI_TZ))
            self.assertEqual(wd2["status"], "offline_quiet_hours")
            self.assertEqual(len(FakeSMTPSSL.sent_messages), 0)

            t_boot_early = datetime(2026, 12, 3, 8, 15, tzinfo=firewall.SHANGHAI_TZ)
            with patch("firewall.now_shanghai", return_value=t_boot_early):
                r2 = self.client.post("/api/heartbeat", json={"status": "ok"}, headers={"x-token": self.token})
                self.assertEqual(r2.status_code, 200)
                self.assertEqual(r2.json()["watchdog"]["status"], "online")
            self.assertEqual(len(FakeSMTPSSL.sent_messages), 0)

            # (b) Shutdown overnight & still offline after 08:30 -> 1 morning alert, no repeat, then 1 recovery
            t_night2 = datetime(2026, 12, 3, 23, 10, tzinfo=firewall.SHANGHAI_TZ)
            with patch("firewall.now_shanghai", return_value=t_night2):
                self.client.post("/api/heartbeat", json={"status": "ok"}, headers={"x-token": self.token})

            wd_morn = firewall.check_collector_watchdog(now=datetime(2026, 12, 4, 8, 35, tzinfo=firewall.SHANGHAI_TZ))
            self.assertEqual(wd_morn["status"], "offline_alerted")
            self.assertTrue(wd_morn["alert_sent"])
            self.assertEqual(len(FakeSMTPSSL.sent_messages), 1)
            self.assertIn("9 小时 25 分钟", _decode_subject(FakeSMTPSSL.sent_messages[0]))

            wd_repeat = firewall.check_collector_watchdog(now=datetime(2026, 12, 4, 10, 0, tzinfo=firewall.SHANGHAI_TZ))
            self.assertEqual(wd_repeat["status"], "offline_cooldown")
            self.assertEqual(len(FakeSMTPSSL.sent_messages), 1)

            with patch("firewall.now_shanghai", return_value=datetime(2026, 12, 4, 10, 15, tzinfo=firewall.SHANGHAI_TZ)):
                r3 = self.client.post("/api/heartbeat", json={"status": "ok"}, headers={"x-token": self.token})
                self.assertEqual(r3.json()["watchdog"]["status"], "recovered")
            self.assertEqual(len(FakeSMTPSSL.sent_messages), 2)

            # (c) Daytime offline alerted, recovery happens during quiet hours -> clears lock without email
            FakeSMTPSSL.sent_messages.clear()
            t_day = datetime(2026, 12, 4, 22, 0, tzinfo=firewall.SHANGHAI_TZ)
            with patch("firewall.now_shanghai", return_value=t_day):
                self.client.post("/api/heartbeat", json={"status": "ok"}, headers={"x-token": self.token})
            wd_day_off = firewall.check_collector_watchdog(now=t_day + timedelta(minutes=25))
            self.assertEqual(wd_day_off["status"], "offline_alerted")
            self.assertEqual(len(FakeSMTPSSL.sent_messages), 1)

            with patch("firewall.now_shanghai", return_value=datetime(2026, 12, 4, 23, 30, tzinfo=firewall.SHANGHAI_TZ)):
                r4 = self.client.post("/api/heartbeat", json={"status": "ok"}, headers={"x-token": self.token})
                self.assertEqual(r4.json()["watchdog"]["status"], "recovered_quiet_hours")
            self.assertEqual(len(FakeSMTPSSL.sent_messages), 1)
            self.assertIsNone(firewall._get_state("watchdog_alerted_at"))

    @patch("firewall.smtplib.SMTP_SSL", FakeSMTPSSL)
    def test_admin_ui_and_api_config_watchdog_quiet_hours(self):
        import re
        import shutil
        import subprocess
        from datetime import timedelta

        login_page = self.client.get("/admin")
        self.assertEqual(login_page.status_code, 200)

        login_res = self.client.post("/admin/login", json={"token": self.admin_token})
        self.assertEqual(login_res.status_code, 200)

        page = self.client.get("/admin")
        self.assertEqual(page.status_code, 200)
        self.assertIn('id="watchdog_quiet_hours"', page.text)
        self.assertIn("23:00-08:30", page.text)
        self.assertIn(r'showStatus(true, "汇总执行完成：\n"', page.text)

        node_bin = shutil.which("node")
        for idx, html_doc in enumerate((login_page.text, page.text)):
            scripts = re.findall(r"<script>([\s\S]*?)</script>", html_doc)
            self.assertTrue(scripts, f"Expected <script> block in /admin response #{idx}")
            if node_bin:
                with tempfile.TemporaryDirectory() as js_tmp:
                    for s_i, js_code in enumerate(scripts):
                        js_file = Path(js_tmp) / f"admin_{idx}_{s_i}.js"
                        js_file.write_text(js_code, encoding="utf-8")
                        chk = subprocess.run(
                            [node_bin, "--check", str(js_file)],
                            capture_output=True,
                            text=True,
                            timeout=10,
                            check=False,
                        )
                        self.assertEqual(chk.returncode, 0, f"JS syntax error: {chk.stderr}")

        # Update quiet hours to 22:00-09:00 via API -> 22:25 offline check stays silent
        res_upd = self.client.post(
            "/api/config",
            headers={"x-admin-token": self.admin_token},
            json={"watchdog_quiet_hours": "22:00-09:00"},
        )
        self.assertEqual(res_upd.status_code, 200)
        self.assertEqual(res_upd.json()["config"]["watchdog_quiet_hours"], ["22:00-09:00"])

        t_hb = datetime(2026, 12, 2, 22, 0, tzinfo=firewall.SHANGHAI_TZ)
        with patch("firewall.now_shanghai", return_value=t_hb):
            self.client.post("/api/heartbeat", json={"status": "ok"}, headers={"x-token": self.token})
        wd_sil = firewall.check_collector_watchdog(now=t_hb + timedelta(minutes=25))
        self.assertEqual(wd_sil["status"], "offline_quiet_hours")
        self.assertEqual(len(FakeSMTPSSL.sent_messages), 0)

        # Clear quiet hours with "" -> disables quiet hours and alerts immediately at 23:40
        res_clr = self.client.post(
            "/api/config",
            headers={"x-admin-token": self.admin_token},
            json={"watchdog_quiet_hours": ""},
        )
        self.assertEqual(res_clr.status_code, 200)
        self.assertEqual(res_clr.json()["config"]["watchdog_quiet_hours"], [])

        wd_alert = firewall.check_collector_watchdog(now=datetime(2026, 12, 2, 23, 40, tzinfo=firewall.SHANGHAI_TZ))
        self.assertEqual(wd_alert["status"], "offline_alerted")
        self.assertTrue(wd_alert["alert_sent"])
        self.assertEqual(len(FakeSMTPSSL.sent_messages), 1)

        # Invalid window rejected with 422
        res_bad = self.client.post(
            "/api/config",
            headers={"x-admin-token": self.admin_token},
            json={"watchdog_quiet_hours": "25:99-08:00"},
        )
        self.assertEqual(res_bad.status_code, 422)

    def test_vip_senders_matches_exact_sender_id_and_keyword_fallback(self):
        res_cfg = self.client.post(
            "/api/config",
            headers={"x-admin-token": self.admin_token},
            json={"vip_senders": ["wxid_teacher_demo01", "CustomTeacherID", "老师"]},
        )
        self.assertEqual(res_cfg.status_code, 200)

        payload = [
            {
                "group_name": "示例群",
                "group_id": "demo@chatroom",
                "sender": "折耳根",
                "sender_id": "wxid_teacher_demo01",
                "msg_type": "text",
                "content": "消息A",
                "ts": "2026-12-07 10:00:01",
            },
            {
                "group_name": "示例群",
                "group_id": "demo@chatroom",
                "sender": "盛世中华",
                "sender_id": "customteacherid",
                "msg_type": "text",
                "content": "消息B",
                "ts": "2026-12-07 10:00:02",
            },
            {
                "group_name": "示例群",
                "group_id": "demo@chatroom",
                "sender": "新来的物理老师",
                "sender_id": "wxid_other999",
                "msg_type": "text",
                "content": "消息C",
                "ts": "2026-12-07 10:00:03",
            },
            {
                "group_name": "示例群",
                "group_id": "demo@chatroom",
                "sender": "普通同学",
                "sender_id": "wxid_teacher_demo01_extra",
                "msg_type": "text",
                "content": "消息D",
                "ts": "2026-12-07 10:00:04",
            },
        ]
        res_ing = self.client.post("/ingest", json=payload, headers={"x-token": self.token})
        self.assertEqual(res_ing.status_code, 200)
        self.assertEqual(res_ing.json()["inserted"], 4)

        with sqlite3.connect(firewall.get_db_path()) as conn:
            rows = conn.execute(
                "SELECT content, is_vip, never_drop FROM messages ORDER BY id ASC"
            ).fetchall()
        by_content = {r[0]: (r[1], r[2]) for r in rows}
        self.assertEqual(by_content["消息A"], (1, 1))
        self.assertEqual(by_content["消息B"], (1, 1))
        self.assertEqual(by_content["消息C"], (1, 1))
        self.assertEqual(by_content["消息D"], (0, 0))

    @patch("firewall.smtplib.SMTP_SSL", FakeSMTPSSL)
    @patch("firewall.call_llm_json")
    def test_digest_time_awareness_custom_rules_and_at_all_instant_freshness(self, mock_llm):
        import re
        import shutil
        import subprocess
        from datetime import timedelta

        # 1. Default instant max age must be 1800s when env var is omitted
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("INSTANT_ALERT_MAX_AGE_SEC", None)
            self.assertEqual(firewall._get_instant_alert_max_age_sec(), 1800)

        # 2. Admin UI renders custom_rules field (empty by default) and passes JS syntax check
        self.assertEqual(self.client.post("/admin/login", json={"token": self.admin_token}).status_code, 200)
        page = self.client.get("/admin")
        self.assertEqual(page.status_code, 200)
        self.assertIn('id="custom_rules"', page.text)
        node_bin = shutil.which("node")
        if node_bin:
            scripts = re.findall(r"<script>([\s\S]*?)</script>", page.text)
            with tempfile.TemporaryDirectory() as js_tmp:
                for i, js_code in enumerate(scripts):
                    jf = Path(js_tmp) / f"page_{i}.js"
                    jf.write_text(js_code, encoding="utf-8")
                    chk = subprocess.run([node_bin, "--check", str(jf)], capture_output=True, text=True, timeout=10, check=False)
                    self.assertEqual(chk.returncode, 0, f"JS syntax error: {chk.stderr}")

        # 3. Validate custom_rules length limit & prompt injection behavior
        bad_rule = self.client.post(
            "/api/config",
            headers={"x-admin-token": self.admin_token},
            json={"custom_rules": "x" * 2001},
        )
        self.assertEqual(bad_rule.status_code, 422)

        # Ingest 1 message and run digest with empty custom_rules -> time label included, no custom_rules block
        fresh_ts = int((OFF_PEAK_DT - timedelta(minutes=5)).timestamp())
        self.client.post(
            "/ingest",
            json=[{
                "group_name": "示例班级群",
                "sender": "同学A",
                "msg_type": "text",
                "content": "通知消息1",
                "ts": fresh_ts,
                "at_me": False,
            }],
            headers={"x-token": self.token},
        )
        mock_llm.return_value = {"tier_3": [], "tier_2": [], "dropped_ids": [1]}
        self.assertEqual(self.client.post("/digest/run", headers={"x-admin-token": self.admin_token}).status_code, 200)
        sys_p1, usr_p1 = mock_llm.call_args[0]
        self.assertIn("当前汇总时间（北京时间）：2026-12-02 22:00", usr_p1)
        self.assertIn("时间感知与已过期降级", sys_p1)
        self.assertIn("必做优先与可选区分", sys_p1)
        self.assertNotIn("用户补充偏好规则", sys_p1)

        # Configure custom_rules and re-run digest -> injected into system prompt
        ok_rule = self.client.post(
            "/api/config",
            headers={"x-admin-token": self.admin_token},
            json={"custom_rules": "常规训练如未改动时间无需高优"},
        )
        self.assertEqual(ok_rule.status_code, 200)
        self.assertEqual(ok_rule.json()["config"]["custom_rules"], "常规训练如未改动时间无需高优")

        self.client.post(
            "/ingest",
            json=[{
                "group_name": "示例班级群",
                "sender": "同学A",
                "msg_type": "text",
                "content": "通知消息2",
                "ts": fresh_ts + 10,
                "at_me": False,
            }],
            headers={"x-token": self.token},
        )
        mock_llm.reset_mock()
        mock_llm.return_value = {"tier_3": [], "tier_2": [], "dropped_ids": [2]}
        self.assertEqual(self.client.post("/digest/run", headers={"x-admin-token": self.admin_token}).status_code, 200)
        sys_p2 = mock_llm.call_args[0][0]
        self.assertIn("用户补充偏好规则", sys_p2)
        self.assertIn("常规训练如未改动时间无需高优", sys_p2)

        # 4. @all + action cue + fresh -> LLM check triggers & pushes alert, while never_drop stays 0
        mock_llm.reset_mock()
        FakeSMTPSSL.sent_messages.clear()
        with patch.dict(os.environ, {"INSTANT_ALERT_MAX_AGE_SEC": "1800"}, clear=False):
            # Fresh @all fluff ("今天天气真好", no action cue) -> 0 LLM calls
            r_fluff = self.client.post(
                "/ingest",
                json=[{
                    "group_name": "示例班级群",
                    "sender": "普通同学",
                    "msg_type": "text",
                    "content": "@所有人 今天天气真好",
                    "ts": fresh_ts + 20,
                    "at_me": False,
                    "at_all": True,
                }],
                headers={"x-token": self.token},
            )
            self.assertEqual(r_fluff.status_code, 200)
            self.assertEqual(mock_llm.call_count, 0)

            # Fresh @all with action cue ("今天25届必须到 考试") -> triggers LLM & sends alert
            mock_llm.return_value = {
                "is_urgent_tier3": True,
                "needs_more_context": False,
                "deadline": "今天22:00前",
                "action": "参加25届考试",
                "reason": "当天必到考试",
            }
            r_exam = self.client.post(
                "/ingest",
                json=[{
                    "group_name": "示例班级群",
                    "sender": "学生群主",
                    "msg_type": "text",
                    "content": "@所有人 今天25届必须到 考试",
                    "ts": fresh_ts + 30,
                    "at_me": False,
                    "at_all": True,
                }],
                headers={"x-token": self.token},
            )
            self.assertEqual(r_exam.status_code, 200)
            self.assertEqual(r_exam.json()["urgent_alerts_sent"], 2)
            self.assertEqual(mock_llm.call_count, 1)
            self.assertIn("常规训练如未改动时间无需高优", mock_llm.call_args[0][0])

            # Stale backfill (4h old) -> even VIP/@all urgent message must NOT trigger instant alert
            mock_llm.reset_mock()
            FakeSMTPSSL.sent_messages.clear()
            stale_ts = int((OFF_PEAK_DT - timedelta(hours=4)).timestamp())
            r_stale = self.client.post(
                "/ingest",
                json=[
                    {
                        "group_name": "示例班级群",
                        "sender": "学生群主",
                        "msg_type": "text",
                        "content": "@所有人 今天25届必须到 考试补采",
                        "ts": stale_ts,
                        "at_me": False,
                        "at_all": True,
                    },
                    {
                        "group_name": "示例班级群",
                        "sender": "辅导员",
                        "msg_type": "text",
                        "content": "紧急通知：今天18点前签字",
                        "ts": stale_ts + 1,
                        "at_me": False,
                        "at_all": False,
                    },
                ],
                headers={"x-token": self.token},
            )
            self.assertEqual(r_stale.status_code, 200)
            self.assertEqual(r_stale.json()["urgent_alerts_sent"], 0)
            self.assertEqual(mock_llm.call_count, 0)

        with sqlite3.connect(firewall.get_db_path()) as conn:
            row = conn.execute(
                "SELECT at_all, never_drop FROM messages WHERE content='@所有人 今天25届必须到 考试'"
            ).fetchone()
        self.assertEqual(row, (1, 0))

    def test_digest_html_hides_empty_sections_dedups_meta_and_groups_buckets(self):
        html_out = firewall._render_digest_html(
            "2026-12-10",
            4,
            [],
            [
                {
                    "id": 1,
                    "category": "todo",
                    "group_name": "25机器人2班",
                    "sender": "宋梓维",
                    "deadline": "2026-12-11 08:00 早八",
                    "action": "组长携带纸质版机械设计小组报告到课",
                    "attachment": "无",
                },
                {
                    "id": 2,
                    "category": "optional",
                    "group_name": "八号楼学生群",
                    "sender": "辅导员",
                    "deadline": "无硬死线",
                    "action": "（可选）查看反诈提醒",
                    "attachment": "图片2张",
                },
                {
                    "id": 3,
                    "category": "expired",
                    "group_name": "高水平总群",
                    "sender": "李天泽",
                    "deadline": "16:50 点名",
                    "action": "五点训练点名",
                    "attachment": "",
                },
            ],
            [],
            [4],
        )
        # Empty tier_3 section must be hidden completely
        self.assertNotIn("【三级", html_out)
        self.assertNotIn("今日无三级高风险或强制事项", html_out)
        # Groups buckets cleanly and renders attachment only when non-empty
        self.assertIn("📌 近期必办", html_out)
        self.assertIn("💡 可选 / 参考", html_out)
        self.assertIn("⏳ 今日已过时间（仅供知悉）", html_out)
        self.assertIn("📎 图片2张", html_out)
        self.assertNotIn("无硬死线", html_out)
        self.assertNotIn("｜ 无", html_out)
        # Source group + sender appears only once per item
        self.assertEqual(html_out.count("25机器人2班 · 宋梓维"), 1)
        # Correct visual ordering: todo before optional before expired
        self.assertLess(html_out.index("📌 近期必办"), html_out.index("💡 可选 / 参考"))
        self.assertLess(html_out.index("💡 可选 / 参考"), html_out.index("⏳ 今日已过时间（仅供知悉）"))


if __name__ == "__main__":
    unittest.main()
