import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import MagicMock, patch

import collector


class CollectorTests(unittest.TestCase):
    def test_get_server_url_prefers_ssh_local_port(self):
        with patch.dict(
            os.environ,
            {"WX_FW_URL": "", "WX_SSH_LOCAL_PORT": "19090", "WX_FW_PORT": "19999"},
            clear=False,
        ):
            self.assertEqual(collector.get_server_url(), "http://127.0.0.1:19090")

    def test_match_watched_rooms_prevents_substring_false_match_and_supports_chatroom_id(self):
        rooms = {
            "10001@chatroom": "一班",
            "10002@chatroom": "一班家长群",
            "10003@chatroom": "2026级改名后的正式群",
            "10004@chatroom": "学院通知-本科",
        }
        # Exact name "一班" must NOT match "一班家长群"; stable @chatroom ID survives group rename; wildcard works explicitly
        matched = collector.match_watched_rooms(
            rooms, ["一班", "10003@chatroom", "学院通知*"]
        )
        self.assertEqual(
            matched,
            {
                "10001@chatroom": "一班",
                "10003@chatroom": "2026级改名后的正式群",
                "10004@chatroom": "学院通知-本科",
            },
        )
        self.assertNotIn("10002@chatroom", matched)

    def test_state_cursor_corrupt_future_v1_migration_and_atomic_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "collector_state.json"
            now_sec = 1700010000

            # 1. Corrupted JSON recovers safely and writes backup
            state_file.write_text("{bad json", encoding="utf-8")
            st = collector.load_collector_state(state_file, now_sec, since_hours=24)
            self.assertEqual(st["version"], 2)
            self.assertEqual(st["default_last_ts"], now_sec - 24 * 3600)
            self.assertTrue(state_file.with_suffix(".json.corrupt").exists())

            # 2. Future timestamp is clamped safely
            state_file.write_text(
                json.dumps(
                    {
                        "version": 2,
                        "default_last_ts": now_sec + 99999,
                        "shards": {"message_0.db": {"last_ts": now_sec + 99999, "last_local_id": 50}},
                    }
                ),
                encoding="utf-8",
            )
            st2 = collector.load_collector_state(state_file, now_sec, since_hours=12)
            self.assertEqual(st2["default_last_ts"], now_sec - 12 * 3600)
            self.assertEqual(st2["shards"]["message_0.db"]["last_ts"], now_sec - 12 * 3600)
            self.assertEqual(st2["shards"]["message_0.db"]["last_local_id"], 0)

            # 3. Atomic save leaves no leftover .tmp file
            collector.save_collector_state_atomic(state_file, st2)
            self.assertFalse(state_file.with_suffix(".json.tmp").exists())
            reloaded = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(reloaded["version"], 2)

    def test_sync_once_does_not_advance_cursor_on_idle_and_catches_delayed_backfill(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "wxid_me"
            db_dir = root / "db_storage"
            (db_dir / "contact").mkdir(parents=True)
            (db_dir / "message").mkdir(parents=True)
            state_file = Path(tmp) / "collector_state.json"

            room_id = "88888@chatroom"
            tname = "Msg_" + hashlib.md5(room_id.encode("utf-8")).hexdigest()

            contact_db = db_dir / "contact" / "contact.db"
            with closing(sqlite3.connect(contact_db)) as conn:
                conn.execute("CREATE TABLE contact (username TEXT, remark TEXT, nick_name TEXT, alias TEXT)")
                conn.execute("INSERT INTO contact VALUES (?, ?, ?, ?)", (room_id, "测试群", "测试群", ""))
                conn.execute("INSERT INTO contact VALUES (?, ?, ?, ?)", ("wxid_t", "辅导员", "辅导员", ""))
                conn.commit()

            msg_db = db_dir / "message" / "message_0.db"
            base_ts = 1700000000
            with closing(sqlite3.connect(msg_db)) as conn:
                conn.execute("CREATE TABLE Name2Id (user_name TEXT)")
                conn.execute("INSERT INTO Name2Id VALUES (?)", ("wxid_t",))
                conn.execute(
                    f"""
                    CREATE TABLE "{tname}" (
                        local_id INTEGER, server_id INTEGER, local_type INTEGER,
                        real_sender_id INTEGER, create_time INTEGER,
                        message_content TEXT, WCDB_CT_message_content INTEGER,
                        source TEXT, WCDB_CT_source INTEGER
                    )
                    """
                )
                conn.execute(
                    f'INSERT INTO "{tname}" VALUES (10, 50010, 1, 1, ?, ?, 0, ?, 0)',
                    (base_ts, "第一条消息", ""),
                )
                conn.commit()

            # Fake decrypt_db_with_wal simply copies the plaintext sqlite file
            def fake_decrypt(src, _key, dst, retries=3):
                dst.write_bytes(src.read_bytes())

            pushed_batches = []

            def fake_post(url, json=None, headers=None, timeout=None):
                pushed_batches.append(json)
                resp = MagicMock()
                resp.raise_for_status.return_value = None
                resp.json.return_value = {"inserted": len(json), "duplicates": 0, "urgent_alerts_sent": 0}
                return resp

            key_map = {"contact/contact.db": b"k" * 32, "message/message_0.db": b"k" * 32}
            with patch("collector.decrypt_db_with_wal", side_effect=fake_decrypt), patch(
                "collector.requests.post", side_effect=fake_post
            ), patch("collector.time.time", return_value=base_ts + 60):
                # Round 1: collects message lid=10 at base_ts
                m1, c1 = collector.sync_once(
                    db_dir, key_map, state_file, "http://127.0.0.1:19999", "tok", [room_id], 24, False, False
                )
                self.assertEqual((m1, c1), (1, 1))
                self.assertEqual(pushed_batches[0][0]["group_id"], room_id)
                self.assertEqual(pushed_batches[0][0]["message_server_id"], "50010")
                self.assertEqual(pushed_batches[0][0]["shard_name"], "message_0.db")

            saved_r1 = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(saved_r1["shards"]["message_0.db"]["last_ts"], base_ts)
            self.assertEqual(saved_r1["shards"]["message_0.db"]["last_local_id"], 10)
            self.assertIn(f"{room_id}|50010", saved_r1.get("pushed_keys", []))

            # Round 2: within overlap window with NO new messages -> cursor MUST NOT advance AND 0 duplicate POSTs!
            pushed_batches.clear()
            with patch("collector.decrypt_db_with_wal", side_effect=fake_decrypt), patch(
                "collector.requests.post", side_effect=fake_post
            ), patch("collector.time.time", return_value=base_ts + 600):
                m2, c2 = collector.sync_once(
                    db_dir, key_map, state_file, "http://127.0.0.1:19999", "tok", [room_id], 24, False, False, overlap_sec=1800
                )
            self.assertEqual((m2, c2), (1, 0))
            self.assertEqual(len(pushed_batches), 0)
            saved_r2 = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(saved_r2["shards"]["message_0.db"]["last_ts"], base_ts)

            # Round 3: Delayed backfill arrives with OLD timestamp (base_ts - 600, outside 300s overlap!) but NEW local_id=11
            with closing(sqlite3.connect(msg_db)) as conn:
                conn.execute(
                    f'INSERT INTO "{tname}" VALUES (11, 50011, 1, 1, ?, ?, 0, ?, 0)',
                    (base_ts - 600, "延迟回填的重要通知", ""),
                )
                conn.commit()

            pushed_batches.clear()
            with patch("collector.decrypt_db_with_wal", side_effect=fake_decrypt), patch(
                "collector.requests.post", side_effect=fake_post
            ), patch("collector.time.time", return_value=base_ts + 7300):
                collector.sync_once(
                    db_dir, key_map, state_file, "http://127.0.0.1:19999", "tok", [room_id], 24, False, False, overlap_sec=300
                )
            flat_ids = [item["message_server_id"] for batch in pushed_batches for item in batch]
            self.assertIn("50011", flat_ids)
            self.assertNotIn("50010", flat_ids)

    def test_wait_backfill_stable_respects_max_wait_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_dir = Path(tmp)
            msg_dir = db_dir / "message"
            msg_dir.mkdir()
            shard = msg_dir / "message_0.db"
            shard.write_bytes(b"initial")

            # Simulate file changing every poll so it never stabilizes -> must exit on max_wait_sec
            counter = {"n": 0}

            def mutate_on_sleep(_sec):
                counter["n"] += 1
                shard.write_bytes(b"x" * (10 + counter["n"]))

            with patch("collector.time.sleep", side_effect=mutate_on_sleep):
                ok = collector.wait_backfill_stable(db_dir, quiet_sec=5, max_wait_sec=0.05, poll_sec=0.01)
            self.assertFalse(ok)

    def test_decrypt_db_with_wal_rejects_unaligned_corrupt_snapshot_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "message_0.db"
            dst = Path(tmp) / "out.db"
            src.write_bytes(b"corrupt_short_bytes")
            with self.assertRaises(ValueError):
                collector.decrypt_db_with_wal(src, b"\x00" * 32, dst, retries=1)
            self.assertFalse(dst.exists())


if __name__ == "__main__":
    unittest.main()
