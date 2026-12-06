"""Read-only local WeChat 4.2.x DB collector forwarding to wx_firewall."""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import logging
import os
import re
import shutil
import socket
import sqlite3
import struct
import tempfile
import time
import xml.etree.ElementTree as ET
from contextlib import closing
from datetime import datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

import requests
import zstandard as zstd
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BASE_DIR = Path(__file__).resolve().parent


def load_dotenv(env_path: Path) -> None:
    """Load simple KEY=VALUE pairs from a .env file without overriding existing env vars."""
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if not key:
            continue
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
            val = val[1:-1]
        os.environ.setdefault(key, val)


load_dotenv(BASE_DIR / ".env")


def setup_logging() -> logging.Logger:
    log_path = Path(
        os.getenv("WX_COLLECTOR_LOG_FILE", str(BASE_DIR / "logs" / "collector.log"))
    )
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log = logging.getLogger("wx_collector")
    if not log.handlers:
        log.setLevel(os.getenv("LOG_LEVEL", "INFO").upper())
        fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        fh = RotatingFileHandler(
            log_path, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
        )
        fh.setFormatter(fmt)
        sh = logging.StreamHandler()
        sh.setFormatter(fmt)
        log.addHandler(fh)
        log.addHandler(sh)
    return log


logger = setup_logging()

PAGE_SZ = 4096
RESERVE_SZ = 80  # IV(16) + HMAC(64)
SQLITE_HDR = b"SQLite format 3\x00"
ZSTD_DCTX = zstd.ZstdDecompressor()

DEFAULT_KEYS_FILE = Path(os.getenv("WX_KEYS_FILE", str(BASE_DIR / "all_keys.json")))
DEFAULT_STATE_FILE = Path(os.getenv("WX_STATE_FILE", str(BASE_DIR / "collector_state.json")))
DEFAULT_OVERLAP_SEC = max(300, int(os.getenv("WX_OVERLAP_SEC", "1800") or "1800"))
INGEST_HTTP_TIMEOUT = max(30, int(os.getenv("WX_INGEST_TIMEOUT", "95") or "95"))


def get_server_url() -> str:
    url = (os.getenv("WX_FW_URL") or "").strip().rstrip("/")
    if not url:
        # Prefer WX_SSH_LOCAL_PORT when SSH tunnel maps a different local port
        port = (os.getenv("WX_SSH_LOCAL_PORT") or os.getenv("WX_FW_PORT") or "").strip()
        if port:
            url = f"http://127.0.0.1:{port}"
    if not url:
        raise RuntimeError("未配置 WX_FW_URL、WX_SSH_LOCAL_PORT 或 WX_FW_PORT，请在 .env 中填写")
    return url


def get_ingest_token() -> str:
    return (os.getenv("WX_FW_TOKEN") or os.getenv("INGEST_TOKEN") or "").strip()


def auto_find_db_dir(keys_path: Path, explicit_db_dir: str = "") -> Path:
    env_dir = (explicit_db_dir or os.getenv("WX_DB_DIR") or "").strip()
    if env_dir:
        return Path(env_dir)

    if keys_path.is_file():
        try:
            raw = json.loads(keys_path.read_text(encoding="utf-8"))
            db_dir_val = str(raw.get("_db_dir") or "").strip()
            if db_dir_val and Path(db_dir_val).exists():
                return Path(db_dir_val)
        except Exception:
            pass

    for base in [Path.home() / "Documents" / "xwechat_files", Path.home() / "xwechat_files"]:
        if base.exists():
            cands = sorted(base.glob("*/db_storage"), key=lambda p: p.stat().st_mtime, reverse=True)
            if cands:
                return cands[0]
    raise RuntimeError("未自动找到 db_storage，请用 --db-dir 或 WX_DB_DIR 手动指定路径")


def load_key_map(keys_path: Path) -> dict[str, bytes]:
    if not keys_path.is_file():
        raise FileNotFoundError(f"未找到密钥文件: {keys_path}")
    raw = json.loads(keys_path.read_text(encoding="utf-8"))
    out: dict[str, bytes] = {}
    for k, v in raw.items():
        if k.startswith("_") or not isinstance(v, dict) or "enc_key" not in v:
            continue
        norm = k.replace("\\", "/").lower()
        out[norm] = bytes.fromhex(v["enc_key"])
    return out


def decrypt_page(pgno: int, raw_page: bytes, enc_key: bytes) -> bytes:
    if len(raw_page) != PAGE_SZ:
        raise ValueError(f"Invalid page length {len(raw_page)} for page {pgno}")
    iv = raw_page[PAGE_SZ - RESERVE_SZ : PAGE_SZ - RESERVE_SZ + 16]
    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
    dec = cipher.decryptor()
    if pgno == 1:
        body = dec.update(raw_page[16 : PAGE_SZ - RESERVE_SZ]) + dec.finalize()
        page = bytearray(SQLITE_HDR + body + b"\x00" * RESERVE_SZ)
        # Switch to rollback journal mode for standalone plaintext read
        page[18] = 1
        page[19] = 1
        return bytes(page)
    body = dec.update(raw_page[0 : PAGE_SZ - RESERVE_SZ]) + dec.finalize()
    return body + b"\x00" * RESERVE_SZ


def _decrypt_snapshot_once(src_db: Path, enc_key: bytes, dst_db: Path) -> None:
    """Copy DB+WAL+SHM into an isolated temp snapshot before decrypting to avoid torn reads."""
    with tempfile.TemporaryDirectory(prefix="wx_snap_") as snap_str:
        snap_dir = Path(snap_str)
        snap_db = snap_dir / src_db.name
        shutil.copy2(src_db, snap_db)

        wal_src = Path(str(src_db) + "-wal")
        snap_wal = Path(str(snap_db) + "-wal")
        if wal_src.exists():
            try:
                shutil.copy2(wal_src, snap_wal)
            except FileNotFoundError:
                pass

        shm_src = Path(str(src_db) + "-shm")
        if shm_src.exists():
            try:
                shutil.copy2(shm_src, Path(str(snap_db) + "-shm"))
            except FileNotFoundError:
                pass

        db_bytes = snap_db.read_bytes()
        if len(db_bytes) < PAGE_SZ or len(db_bytes) % PAGE_SZ != 0:
            raise ValueError(
                f"Snapshot DB size not page-aligned ({len(db_bytes)} bytes): {src_db.name}"
            )

        total_pages = len(db_bytes) // PAGE_SZ
        pages: dict[int, bytes] = {}
        for i in range(total_pages):
            pgno = i + 1
            raw = db_bytes[i * PAGE_SZ : (i + 1) * PAGE_SZ]
            pages[pgno] = decrypt_page(pgno, raw, enc_key)

        if snap_wal.exists() and snap_wal.stat().st_size > 32:
            wal = snap_wal.read_bytes()
            magic = struct.unpack(">I", wal[0:4])[0]
            if magic in (0x377F0682, 0x377F0683):
                wal_page_sz = struct.unpack(">I", wal[8:12])[0]
                if wal_page_sz != PAGE_SZ:
                    raise ValueError(f"Unsupported WAL page size {wal_page_sz} in {src_db.name}")
                wal_salt = wal[16:24]
                offset = 32
                stride = 24 + PAGE_SZ
                pending_frames: dict[int, bytes] = {}
                while offset + stride <= len(wal):
                    fh = wal[offset : offset + 24]
                    pgno = struct.unpack(">I", fh[0:4])[0]
                    db_size_after = struct.unpack(">I", fh[4:8])[0]
                    if fh[8:16] != wal_salt or pgno == 0:
                        break
                    raw = wal[offset + 24 : offset + stride]
                    pending_frames[pgno] = decrypt_page(pgno, raw, enc_key)
                    if db_size_after > 0:
                        # Only apply frames belonging to committed WAL transactions
                        pages.update(pending_frames)
                        pending_frames.clear()
                    offset += stride

        max_pg = max(pages.keys(), default=0)
        tmp_dst = dst_db.with_suffix(dst_db.suffix + ".tmp")
        with tmp_dst.open("wb") as f:
            for pgno in range(1, max_pg + 1):
                if pgno not in pages:
                    raise ValueError(f"Missing page {pgno} in decrypted snapshot {src_db.name}")
                f.write(pages[pgno])

        # Verify SQLite header & readability before publishing dst_db
        with closing(sqlite3.connect(tmp_dst)) as check_conn:
            check_conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchall()
        os.replace(tmp_dst, dst_db)


def decrypt_db_with_wal(
    src_db: Path, enc_key: bytes, dst_db: Path, retries: int = 3
) -> None:
    last_exc: Exception | None = None
    for attempt in range(1, max(1, retries) + 1):
        try:
            _decrypt_snapshot_once(src_db, enc_key, dst_db)
            return
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            logger.warning(
                "Snapshot decrypt attempt %d/%d failed for %s: %s",
                attempt,
                retries,
                src_db.name,
                exc,
            )
            if attempt < retries:
                time.sleep(0.5 * attempt)
    assert last_exc is not None
    raise last_exc


def wait_backfill_stable(
    db_dir: Path,
    quiet_sec: int = 15,
    max_wait_sec: int = 120,
    poll_sec: float = 3.0,
) -> bool:
    """Wait until message shards stop mutating, with a hard timeout to avoid hanging forever."""
    msg_dir = db_dir / "message"
    if not msg_dir.exists():
        return True
    start = time.time()
    last_sig = None
    stable_since = start
    while True:
        files = [
            f
            for f in sorted(msg_dir.glob("message_*.db*"))
            if re.match(r"^message_\d+\.db(-wal|-shm)?$", f.name, re.IGNORECASE)
        ]
        sig = tuple((f.name, int(f.stat().st_mtime), f.stat().st_size) for f in files)
        now = time.time()
        if sig != last_sig:
            last_sig = sig
            stable_since = now
        elif now - stable_since >= quiet_sec:
            logger.info("Initial backfill stabilized in %.1fs", now - start)
            return True

        if now - start >= max_wait_sec:
            logger.warning(
                "Initial backfill did not stabilize within %ds; proceeding directly to incremental mode",
                max_wait_sec,
            )
            return False
        time.sleep(poll_sec)


def maybe_decompress(val: Any, ct: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, str):
        return val
    data = bytes(val)
    if ct == 4:
        try:
            data = ZSTD_DCTX.decompress(data)
        except Exception:
            pass
    return data.decode("utf-8", errors="replace")


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    raise ValueError("Truncated varint")


def parse_chatroom_ext_buffer(buf: Any) -> dict[str, str]:
    """Extract {wxid: group_display_name} from WeChat 4.x chat_room.ext_buffer protobuf."""
    if not isinstance(buf, (bytes, bytearray, memoryview)) or not buf:
        return {}
    raw = bytes(buf)
    members: dict[str, str] = {}
    pos = 0
    try:
        while pos < len(raw):
            tag, pos = _read_varint(raw, pos)
            fn, wt = tag >> 3, tag & 7
            if wt == 2:
                ln, pos = _read_varint(raw, pos)
                chunk = raw[pos : pos + ln]
                pos += ln
                if fn == 1:
                    p2 = 0
                    wxid = ""
                    disp = ""
                    while p2 < len(chunk):
                        t2, p2 = _read_varint(chunk, p2)
                        f2, w2 = t2 >> 3, t2 & 7
                        if w2 == 2:
                            l2, p2 = _read_varint(chunk, p2)
                            sub = chunk[p2 : p2 + l2]
                            p2 += l2
                            if f2 == 1:
                                wxid = sub.decode("utf-8", errors="ignore").strip()
                            elif f2 == 2:
                                disp = sub.decode("utf-8", errors="ignore").strip()
                        elif w2 == 0:
                            _, p2 = _read_varint(chunk, p2)
                        else:
                            break
                    if wxid and disp:
                        members[wxid] = disp
            elif wt == 0:
                _, pos = _read_varint(raw, pos)
            else:
                break
    except Exception:
        return members
    return members


def match_watched_rooms(
    rooms: dict[str, str],
    watched: list[str],
) -> dict[str, str]:
    """Match rooms prioritizing stable @chatroom ID, then exact display name, then explicit wildcard."""
    rules = [w.strip() for w in watched if w and w.strip()]
    matched: dict[str, str] = {}
    for room_id, display in rooms.items():
        for rule in rules:
            if rule.endswith("@chatroom"):
                if room_id == rule:
                    matched[room_id] = display
                    break
            elif "*" in rule or "?" in rule:
                if fnmatch.fnmatchcase(display, rule):
                    matched[room_id] = display
                    break
            elif display == rule:
                matched[room_id] = display
                break
    return matched


def load_collector_state(
    state_file: Path,
    now_sec: int,
    since_hours: int,
) -> dict[str, Any]:
    """Load per-shard cursor state safely; recover from corrupt JSON or future timestamps."""
    default_ts = max(0, now_sec - since_hours * 3600)
    empty_state = {"version": 2, "default_last_ts": default_ts, "shards": {}, "pushed_keys": []}
    if not state_file.exists():
        return empty_state

    try:
        raw = json.loads(state_file.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("State root is not a JSON object")
    except Exception as exc:  # noqa: BLE001
        logger.warning("Corrupted state file %s (%s); resetting safely", state_file.name, exc)
        try:
            backup = state_file.with_suffix(".json.corrupt")
            shutil.copy2(state_file, backup)
        except Exception:
            pass
        return empty_state

    max_allowed_ts = now_sec + 300
    if raw.get("version") == 2 and isinstance(raw.get("shards"), dict):
        cleaned_shards: dict[str, dict[str, int]] = {}
        for shard_name, info in raw["shards"].items():
            if not isinstance(info, dict):
                continue
            s_ts = int(info.get("last_ts", default_ts))
            s_lid = int(info.get("last_local_id", 0))
            if s_ts > max_allowed_ts or s_ts < 0:
                logger.warning(
                    "Clamping out-of-range cursor for shard %s (last_ts=%s)",
                    shard_name,
                    s_ts,
                )
                s_ts = default_ts
                s_lid = 0
            cleaned_shards[str(shard_name)] = {
                "last_ts": s_ts,
                "last_local_id": max(0, s_lid),
            }
        def_ts = int(raw.get("default_last_ts", default_ts))
        if def_ts > max_allowed_ts or def_ts < 0:
            def_ts = default_ts
        cleaned_pushed: list[str] = []
        seen_pushed: set[str] = set()
        raw_pushed = raw.get("pushed_keys", [])
        if isinstance(raw_pushed, list):
            for k in raw_pushed:
                if isinstance(k, str) and k and k not in seen_pushed:
                    seen_pushed.add(k)
                    cleaned_pushed.append(k)
        return {
            "version": 2,
            "default_last_ts": def_ts,
            "shards": cleaned_shards,
            "pushed_keys": cleaned_pushed[-1000:],
        }

    # Migrate v1 {"last_ts": ...}
    v1_ts = int(raw.get("last_ts", default_ts))
    if v1_ts > max_allowed_ts or v1_ts < 0:
        logger.warning("Clamping out-of-range v1 cursor (last_ts=%s)", v1_ts)
        v1_ts = default_ts
    return {"version": 2, "default_last_ts": v1_ts, "shards": {}, "pushed_keys": []}


def save_collector_state_atomic(state_file: Path, state: dict[str, Any]) -> None:
    state_file.parent.mkdir(parents=True, exist_ok=True)
    tmp_file = state_file.with_suffix(".json.tmp")
    tmp_file.write_text(
        json.dumps(state, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    os.replace(tmp_file, state_file)


def parse_message(
    local_type: int, raw_text: str, source_xml: str, my_wxid: str
) -> tuple[str, str, str, bool, bool]:
    inline_sender = ""
    body = raw_text
    m = re.match(r"^([a-zA-Z0-9_\-]+):\n(.*)$", raw_text, re.S)
    if m and (m.group(1).startswith("wxid_") or len(m.group(1)) <= 40):
        inline_sender, body = m.group(1), m.group(2)

    base_type = local_type & 0xFFFFFFFF
    high_type = (local_type >> 32) & 0xFFFFFFFF

    msg_type = "text"
    content = body.strip()

    if base_type == 1:
        msg_type = "text"
    elif base_type == 3:
        msg_type, content = "image", "[图片]"
    elif base_type == 34:
        msg_type, content = "voice", "[语音]"
    elif base_type == 43:
        msg_type, content = "video", "[视频]"
    elif base_type == 47:
        msg_type, content = "text", "[表情]"
    elif base_type == 49:
        if high_type == 19:
            msg_type, content = "forward", "[聊天记录]"
        else:
            msg_type, content = "link", "[卡片/附件]"
            try:
                root = ET.fromstring(body)
                app_el = root.find("appmsg")
                if app_el is not None:
                    atype = (app_el.findtext("type") or "").strip()
                    title = (app_el.findtext("title") or "").strip()
                    if atype == "6":
                        msg_type, content = "file", f"[文件] {title}"
                    elif atype == "19":
                        msg_type, content = "forward", f"[聊天记录] {title}"
                    elif atype in ("33", "36"):
                        msg_type, content = "miniprogram", f"[小程序] {title}"
                    elif atype == "57":
                        msg_type, content = "text", title or "[引用消息]"
                    elif atype == "5":
                        url = (app_el.findtext("url") or "").strip()
                        msg_type, content = "link", f"[链接] {title} {url}".strip()
                    elif atype == "62":
                        msg_type, content = "ignore", ""
                    elif title:
                        content = f"[附件:{atype}] {title}"
            except Exception:
                pass
    elif base_type == 10000:
        cleaned = re.sub(r"<[^>]+>", "", body).strip()
        if "拍了拍" in cleaned:
            msg_type, content = "ignore", ""
        else:
            msg_type, content = "text", cleaned

    at_me = False
    at_all = False
    if source_xml:
        m_at = re.search(r"<atuserlist>(.*?)</atuserlist>", source_xml, re.S)
        if m_at:
            at_tokens = {
                tok.strip()
                for tok in re.split(r"[,;\s]+", m_at.group(1))
                if tok.strip()
            }
            if my_wxid and my_wxid in at_tokens:
                at_me = True
            if "notify@all" in at_tokens:
                at_all = True
    if not at_all and "@所有人" in content:
        at_all = True

    return inline_sender, msg_type, content, at_me, at_all


def fetch_watched_groups(server_url: str, token: str) -> list[str]:
    if not token:
        raise RuntimeError("未配置 INGEST_TOKEN / WX_FW_TOKEN")
    r = requests.get(f"{server_url}/api/groups", headers={"x-token": token}, timeout=15)
    r.raise_for_status()
    return r.json().get("watched_groups", [])


def send_heartbeat(
    server_url: str,
    token: str,
    *,
    matched_groups: int = 0,
    collected_count: int = 0,
    status: str = "ok",
    last_error: str = "",
) -> None:
    if not token:
        return
    try:
        r = requests.post(
            f"{server_url}/api/heartbeat",
            json={
                "collector_host": socket.gethostname(),
                "matched_groups": matched_groups,
                "collected_count": collected_count,
                "status": status,
                "last_error": last_error[:300],
            },
            headers={"x-token": token},
            timeout=15,
        )
        r.raise_for_status()
    except Exception as exc:  # noqa: BLE001
        logger.warning("Heartbeat upload failed: %s", exc)


def sync_once(
    db_dir: Path,
    key_map: dict[str, bytes],
    state_file: Path,
    server_url: str,
    token: str,
    watched: list[str],
    since_hours: int,
    dry_run: bool,
    stats_only: bool,
    overlap_sec: int = DEFAULT_OVERLAP_SEC,
) -> tuple[int, int]:
    """Run one incremental sync cycle; returns (matched_groups_count, collected_count)."""
    t0 = time.time()
    my_wxid = db_dir.parent.name
    now_sec = int(time.time())
    state = load_collector_state(state_file, now_sec, since_hours)
    shards_state: dict[str, dict[str, int]] = state["shards"]
    default_last_ts = int(state["default_last_ts"])
    pushed_history: list[str] = list(state.get("pushed_keys", []))
    pushed_set: set[str] = set(pushed_history)
    new_pushed_keys: list[str] = []

    collected: list[dict[str, Any]] = []
    shard_updates: dict[str, dict[str, int]] = {}

    with tempfile.TemporaryDirectory(prefix="wx_fw_") as tmp:
        tmp_dir = Path(tmp)

        contact_src = db_dir / "contact" / "contact.db"
        contact_key = key_map.get("contact/contact.db")
        if not contact_key:
            raise RuntimeError("all_keys.json 中缺少 contact/contact.db 的密钥")
        contact_plain = tmp_dir / "contact.db"
        decrypt_db_with_wal(contact_src, contact_key, contact_plain)

        remark_map: dict[str, str] = {}
        nick_map: dict[str, str] = {}
        all_rooms: dict[str, str] = {}
        room_members: dict[str, dict[str, str]] = {}
        with closing(sqlite3.connect(contact_plain)) as conn:
            for uname, remark, nick, alias in conn.execute(
                "SELECT username, remark, nick_name, alias FROM contact"
            ):
                if not uname:
                    continue
                if remark and remark.strip():
                    remark_map[uname] = remark.strip()
                fallback = (nick or alias or uname).strip()
                if fallback:
                    nick_map[uname] = fallback
                display = remark_map.get(uname) or fallback
                if uname.endswith("@chatroom"):
                    all_rooms[uname] = display

            target_rooms = match_watched_rooms(all_rooms, watched)

            if target_rooms:
                c_tables = {
                    r[0]
                    for r in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    )
                }
                if "chat_room" in c_tables:
                    placeholders = ",".join("?" for _ in target_rooms)
                    for room_uname, ext_buf in conn.execute(
                        f"SELECT username, ext_buffer FROM chat_room WHERE username IN ({placeholders})",
                        list(target_rooms.keys()),
                    ):
                        room_members[room_uname] = parse_chatroom_ext_buffer(ext_buf)

        if not target_rooms:
            logger.info("No rooms matched watched list (%d rules)", len(watched))
            return 0, 0

        seen_keys: set[tuple[Any, str]] = set()
        for src_db in sorted((db_dir / "message").glob("message_*.db")):
            if not re.match(r"^message_\d+\.db$", src_db.name, re.IGNORECASE):
                continue
            rel = f"message/{src_db.name}".lower()
            enc_key = key_map.get(rel)
            if not enc_key:
                continue
            plain_db = tmp_dir / src_db.name
            decrypt_db_with_wal(src_db, enc_key, plain_db)

            shard_cur = shards_state.get(
                src_db.name, {"last_ts": default_last_ts, "last_local_id": 0}
            )
            shard_last_ts = int(shard_cur.get("last_ts", default_last_ts))
            shard_last_lid = int(shard_cur.get("last_local_id", 0))
            query_since = max(0, shard_last_ts - overlap_sec)

            shard_max_ts = shard_last_ts
            shard_max_lid = shard_last_lid
            shard_touched = False

            with closing(sqlite3.connect(plain_db)) as conn:
                tables = {
                    r[0]
                    for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
                }
                name2id: dict[int, str] = {}
                if "Name2Id" in tables:
                    for rowid, uname in conn.execute("SELECT rowid, user_name FROM Name2Id"):
                        name2id[rowid] = uname

                for room_id, room_name in target_rooms.items():
                    tname = "Msg_" + hashlib.md5(room_id.encode("utf-8")).hexdigest()
                    if tname not in tables:
                        continue
                    if shard_last_lid > 0:
                        sql = f"""
                        SELECT local_id, server_id, local_type, real_sender_id, create_time,
                               message_content, WCDB_CT_message_content, source, WCDB_CT_source
                        FROM "{tname}"
                        WHERE create_time >= ? OR local_id > ?
                        ORDER BY create_time ASC, local_id ASC
                        """
                        params: tuple[Any, ...] = (query_since, shard_last_lid)
                    else:
                        sql = f"""
                        SELECT local_id, server_id, local_type, real_sender_id, create_time,
                               message_content, WCDB_CT_message_content, source, WCDB_CT_source
                        FROM "{tname}"
                        WHERE create_time >= ?
                        ORDER BY create_time ASC, local_id ASC
                        """
                        params = (query_since,)

                    for lid, sid, ltype, rsid, ctime, mcontent, ct_mc, src_raw, ct_src in conn.execute(
                        sql, params
                    ):
                        dedup_key = (sid if sid else f"{src_db.name}:{lid}", room_id)
                        if dedup_key in seen_keys:
                            continue
                        seen_keys.add(dedup_key)
                        push_key = f"{room_id}|{dedup_key[0]}"
                        if not dry_run and push_key in pushed_set:
                            continue

                        raw_text = maybe_decompress(mcontent, ct_mc)
                        source_xml = maybe_decompress(src_raw, ct_src)
                        inline_wxid, msg_type, content, at_me, at_all = parse_message(
                            ltype or 1, raw_text, source_xml, my_wxid
                        )
                        if not content or msg_type == "ignore":
                            continue

                        sender_wxid = name2id.get(rsid, "") or inline_wxid
                        sender_name = (
                            remark_map.get(sender_wxid)
                            or room_members.get(room_id, {}).get(sender_wxid)
                            or nick_map.get(sender_wxid)
                            or sender_wxid
                            or "未知成员"
                        )
                        ts_str = datetime.fromtimestamp(ctime).strftime("%Y-%m-%d %H:%M:%S")
                        collected.append(
                            {
                                "group_id": room_id,
                                "group_name": room_name,
                                "sender_id": sender_wxid,
                                "sender": sender_name,
                                "message_server_id": str(sid) if sid else None,
                                "local_id": int(lid) if lid is not None else None,
                                "shard_name": src_db.name,
                                "msg_type": msg_type,
                                "content": content,
                                "ts": ts_str,
                                "at_me": at_me,
                                "at_all": at_all,
                            }
                        )
                        if not dry_run:
                            pushed_set.add(push_key)
                            new_pushed_keys.append(push_key)
                        shard_touched = True
                        if ctime > shard_max_ts:
                            shard_max_ts = int(ctime)
                        if lid is not None and int(lid) > shard_max_lid:
                            shard_max_lid = int(lid)

            # Never advance cursor on idle; only update shards where messages were actually observed
            if shard_touched:
                shard_updates[src_db.name] = {
                    "last_ts": shard_max_ts,
                    "last_local_id": shard_max_lid,
                }

    elapsed_ms = int((time.time() - t0) * 1000)
    logger.info(
        "Scan complete: matched_groups=%d collected=%d elapsed_ms=%d",
        len(target_rooms),
        len(collected),
        elapsed_ms,
    )
    if dry_run:
        if not stats_only:
            for item in collected[:10]:
                print(json.dumps(item, ensure_ascii=False))
        return len(target_rooms), len(collected)

    for i in range(0, len(collected), 100):
        batch = collected[i : i + 100]
        r = requests.post(
            f"{server_url}/ingest",
            json=batch,
            headers={"x-token": token},
            timeout=INGEST_HTTP_TIMEOUT,
        )
        r.raise_for_status()
        resp = r.json()
        logger.info(
            "Pushed batch=%d inserted=%s duplicates=%s alerts=%s",
            len(batch),
            resp.get("inserted"),
            resp.get("duplicates"),
            resp.get("urgent_alerts_sent"),
        )

    if shard_updates or new_pushed_keys:
        if shard_updates:
            shards_state.update(shard_updates)
        if new_pushed_keys:
            state["pushed_keys"] = (pushed_history + new_pushed_keys)[-1000:]
        save_collector_state_atomic(state_file, state)

    return len(target_rooms), len(collected)


def main() -> None:
    ap = argparse.ArgumentParser(description="WeChat 4.2.x read-only collector")
    ap.add_argument("--db-dir", default="")
    ap.add_argument("--keys", default=str(DEFAULT_KEYS_FILE))
    ap.add_argument("--state-file", default=str(DEFAULT_STATE_FILE))
    ap.add_argument("--since-hours", type=int, default=24, help="首次运行时回溯小时数")
    ap.add_argument("--no-wait", action="store_true", help="跳过回填静默等待")
    ap.add_argument("--max-wait-sec", type=int, default=120, help="回填静默最大等待秒数")
    ap.add_argument("--dry-run", action="store_true", help="仅本地测试，不推送到云端")
    ap.add_argument("--stats-only", action="store_true", help="dry-run 时只打印统计数量不打印消息内容")
    ap.add_argument("--groups", default="", help="临时指定群名或@chatroom ID（逗号分隔），覆盖云端列表")
    ap.add_argument("--interval", type=int, default=0, help="轮询间隔秒数（0 表示执行一次后退出）")
    args = ap.parse_args()

    keys_path = Path(args.keys)
    state_file = Path(args.state_file)
    db_dir = auto_find_db_dir(keys_path, args.db_dir)
    key_map = load_key_map(keys_path)
    server_url = get_server_url()
    token = get_ingest_token()

    if not args.no_wait:
        logger.info("Waiting for WeChat backfill stability (quiet=15s, max=%ds)...", args.max_wait_sec)
        wait_backfill_stable(db_dir, quiet_sec=15, max_wait_sec=args.max_wait_sec)

    while True:
        matched_groups = 0
        collected_count = 0
        try:
            watched = (
                [g.strip() for g in args.groups.split(",") if g.strip()]
                if args.groups
                else fetch_watched_groups(server_url, token)
            )
            if not watched:
                logger.info("Watched group list is empty.")
            else:
                matched_groups, collected_count = sync_once(
                    db_dir=db_dir,
                    key_map=key_map,
                    state_file=state_file,
                    server_url=server_url,
                    token=token,
                    watched=watched,
                    since_hours=args.since_hours,
                    dry_run=args.dry_run,
                    stats_only=args.stats_only,
                )
            if not args.dry_run:
                send_heartbeat(
                    server_url,
                    token,
                    matched_groups=matched_groups,
                    collected_count=collected_count,
                    status="ok",
                )
        except Exception as exc:  # noqa: BLE001
            logger.error("Sync error: %s", exc)
            if not args.dry_run:
                send_heartbeat(
                    server_url,
                    token,
                    matched_groups=matched_groups,
                    collected_count=collected_count,
                    status="error",
                    last_error=str(exc),
                )
            if args.interval <= 0:
                raise

        if args.interval <= 0:
            break
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
