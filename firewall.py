"""Read-only WeChat group message dehydration & tiered firewall MVP."""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import logging
import os
import re
import smtplib
import sqlite3
import subprocess
import sys
import threading
import uuid
from contextlib import asynccontextmanager, closing
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Optional, Union
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from fastapi import Cookie, Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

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

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("wx_firewall")

try:
    SHANGHAI_TZ: Any = ZoneInfo("Asia/Shanghai")
except ZoneInfoNotFoundError:
    SHANGHAI_TZ = timezone(timedelta(hours=8))

NON_TEXT_TYPES = {"image", "file", "forward", "link", "voice", "video", "miniprogram"}
NON_TEXT_RE = re.compile(r"\[(图片|文件|聊天记录|链接|语音|视频|小程序)\]")
DIGEST_TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
PEAK_WINDOW_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)-([01]\d|2[0-3]):([0-5]\d)$")
DAILY_DIGEST_JOB_ID = "daily_digest"

# DeepSeek official peak hours in Beijing Time (UTC+8), Mon-Fri; weekends & all other hours are 50% off-peak
DEFAULT_PEAK_WINDOWS = ["09:00-12:00", "14:00-18:00"]


def now_shanghai() -> datetime:
    """Return current timezone-aware datetime in Asia/Shanghai."""
    return datetime.now(SHANGHAI_TZ)

DEFAULT_HIGH_RISK_KW = [
    "违纪",
    "处分",
    "通报",
    "警告",
    "记过",
    "取消资格",
    "约谈",
    "退学",
    "留校察看",
    "签字",
    "保证书",
    "检讨",
    "问责",
    "追责",
    "全院通报",
    "严肃处理",
    "后果自负",
    "法律责任",
    "自愿放弃",
    "知情书",
    "承诺书",
    "不签视为",
    "一票否决",
    "末位淘汰",
    "自愿加班",
    "降薪",
    "劝退",
    "待岗",
    "扣款",
    "绩效怎么",
    "敬畏心",
    "负重前行",
    "公开点名",
    "腾位置",
    "混日子",
    "脑子",
    "废物",
    "蠢",
    "滚",
    "请不动",
    "大爷",
]

DEFAULT_URGENT_KW = [
    "紧急",
    "立刻",
    "立即",
    "马上",
    "今天",
    "今日",
    "今晚",
    "点前",
    "小时内",
    "分钟内",
    "截止",
    "逾期",
    "抓紧",
    "务必",
    "最后期限",
    "DDL",
]

_DIGEST_LOCK = threading.Lock()
_OUTBOX_LOCK = threading.Lock()
_LLM_SEMAPHORE = threading.Semaphore(int(os.getenv("LLM_MAX_CONCURRENCY", "2") or "2"))
OUTBOX_WORKER_JOB_ID = "outbox_retry_worker"
WATCHDOG_JOB_ID = "collector_watchdog"
DEFERRED_DIGEST_JOB_ID = "daily_digest_deferred_retry"
ADMIN_COOKIE_NAME = "wx_fw_admin_session"
MAX_INGEST_BATCH_SIZE = 200
MAX_CONTENT_LENGTH = 20000
DEFAULT_DIGEST_TIMES = ["11:50", "17:50", "22:00"]
DEFAULT_WATCHDOG_QUIET_HOURS = "23:00-08:30"
AT_ALL_ACTION_KW = (
    "截止",
    "点前",
    "小时内",
    "分钟内",
    "立刻",
    "立即",
    "马上",
    "紧急",
    "务必",
    "必须",
    "点名",
    "考试",
    "签字",
    "签到",
    "提交",
    "填表",
    "上交",
    "到场",
    "最后期限",
    "ddl",
)


def _get_instant_alert_max_age_sec() -> int:
    raw = os.getenv("INSTANT_ALERT_MAX_AGE_SEC")
    if raw is None or not raw.strip():
        return 1800
    val = int(raw.strip())
    return 0 if val <= 0 else val


def _get_watchdog_quiet_hours() -> str:
    raw = os.getenv("WATCHDOG_QUIET_HOURS")
    return DEFAULT_WATCHDOG_QUIET_HOURS if raw is None else raw.strip()


def get_data_dir() -> Path:
    return Path(os.getenv("WX_FW_DATA_DIR", str(BASE_DIR / "data")))


def get_db_path() -> Path:
    return get_data_dir() / "messages.db"


def get_config_path() -> Path:
    return get_data_dir() / "config.json"


def get_evidence_dir() -> Path:
    return get_data_dir() / "evidence"


def ensure_data_dirs() -> None:
    get_data_dir().mkdir(parents=True, exist_ok=True)
    get_evidence_dir().mkdir(parents=True, exist_ok=True)


def _split_csv_list(raw: Any) -> list[str]:
    if isinstance(raw, list):
        items = [str(x).strip() for x in raw]
    elif isinstance(raw, str):
        items = [x.strip() for x in re.split(r"[,，\n\r]+", raw)]
    else:
        items = []
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _parse_bool(raw: Any, default: bool) -> bool:
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, (int, float)):
        return bool(raw)
    text = str(raw).strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off"}:
        return False
    return default


def default_config() -> dict[str, Any]:
    env_times = _split_csv_list(os.getenv("DIGEST_TIMES", ""))
    digest_times = env_times if env_times else list(DEFAULT_DIGEST_TIMES)
    return {
        "watched_groups": _split_csv_list(os.getenv("WATCHED_GROUPS", "")),
        "vip_senders": _split_csv_list(os.getenv("VIP_SENDERS", "")),
        "high_risk_kw": list(DEFAULT_HIGH_RISK_KW),
        "urgent_kw": list(DEFAULT_URGENT_KW),
        "digest_time": digest_times[-1],
        "digest_times": digest_times,
        "off_peak_only": _parse_bool(os.getenv("OFF_PEAK_ONLY"), True),
        "peak_windows": list(DEFAULT_PEAK_WINDOWS),
        "peak_weekdays_only": True,
        "watchdog_quiet_hours": _split_csv_list(_get_watchdog_quiet_hours()),
        "custom_rules": os.getenv("CUSTOM_RULES", "").strip(),
        "user_email": os.getenv("USER_EMAIL", "").strip(),
        "dida_email": os.getenv("DIDA_EMAIL", "").strip(),
    }


def _normalize_config(raw: dict[str, Any]) -> dict[str, Any]:
    defaults = default_config()
    if "digest_times" in raw and raw["digest_times"] is not None:
        digest_times = _split_csv_list(raw["digest_times"])
    elif "digest_time" in raw and raw["digest_time"] is not None:
        digest_times = [str(raw["digest_time"]).strip()]
    else:
        digest_times = list(defaults["digest_times"])

    if not digest_times:
        raise ValueError("digest_times must contain at least one HH:MM time")
    for dt_str in digest_times:
        if not DIGEST_TIME_RE.match(dt_str):
            raise ValueError(f"digest_time '{dt_str}' must be in HH:MM 24-hour format (e.g. 22:00)")
    digest_time = digest_times[-1]

    peak_windows = _split_csv_list(
        raw["peak_windows"] if "peak_windows" in raw else defaults["peak_windows"]
    )
    for win in peak_windows:
        if not PEAK_WINDOW_RE.match(win):
            raise ValueError(
                f"Invalid peak window '{win}'; expected HH:MM-HH:MM (e.g. 09:00-12:00)"
            )

    watchdog_quiet_hours = _split_csv_list(
        raw["watchdog_quiet_hours"]
        if "watchdog_quiet_hours" in raw and raw["watchdog_quiet_hours"] is not None
        else defaults["watchdog_quiet_hours"]
    )
    for win in watchdog_quiet_hours:
        if not PEAK_WINDOW_RE.match(win):
            raise ValueError(
                f"Invalid watchdog_quiet_hours window '{win}'; expected HH:MM-HH:MM (e.g. 23:00-08:30)"
            )

    custom_rules = str(
        raw["custom_rules"]
        if "custom_rules" in raw and raw["custom_rules"] is not None
        else defaults["custom_rules"]
    ).strip()
    if len(custom_rules) > 2000:
        raise ValueError("custom_rules exceeds max length (2000 chars)")

    return {
        "watched_groups": _split_csv_list(
            raw["watched_groups"] if "watched_groups" in raw else defaults["watched_groups"]
        ),
        "vip_senders": _split_csv_list(
            raw["vip_senders"] if "vip_senders" in raw else defaults["vip_senders"]
        ),
        "high_risk_kw": _split_csv_list(
            raw["high_risk_kw"] if "high_risk_kw" in raw else defaults["high_risk_kw"]
        ),
        "urgent_kw": _split_csv_list(
            raw["urgent_kw"] if "urgent_kw" in raw else defaults["urgent_kw"]
        ),
        "digest_time": digest_time,
        "digest_times": digest_times,
        "off_peak_only": _parse_bool(
            raw.get("off_peak_only"), defaults["off_peak_only"]
        ),
        "peak_windows": peak_windows,
        "peak_weekdays_only": _parse_bool(
            raw.get("peak_weekdays_only"), defaults["peak_weekdays_only"]
        ),
        "watchdog_quiet_hours": watchdog_quiet_hours,
        "custom_rules": custom_rules,
        "user_email": str(raw.get("user_email", defaults["user_email"]) or "").strip(),
        "dida_email": str(raw.get("dida_email", defaults["dida_email"]) or "").strip(),
    }


def compute_next_off_peak_time(
    config: dict[str, Any],
    now: Optional[datetime] = None,
) -> datetime:
    """Compute the earliest future Asia/Shanghai datetime that falls in an off-peak window."""
    current = now or now_shanghai()
    if current.tzinfo is None:
        current = current.replace(tzinfo=SHANGHAI_TZ)
    else:
        current = current.astimezone(SHANGHAI_TZ)

    cand = current.replace(second=0, microsecond=0) + timedelta(minutes=1)
    for _ in range(48 * 60):
        if is_off_peak_time(config, cand):
            return cand
        cand += timedelta(minutes=1)
    return current + timedelta(hours=1)


def is_off_peak_time(config: dict[str, Any], now: Optional[datetime] = None) -> bool:
    """Return True when current Asia/Shanghai time falls in off-peak (low-price) hours."""
    current = now or now_shanghai()
    if current.tzinfo is None:
        current = current.replace(tzinfo=SHANGHAI_TZ)
    else:
        current = current.astimezone(SHANGHAI_TZ)

    if config.get("peak_weekdays_only", True) and current.weekday() >= 5:
        return True

    cur_min = current.hour * 60 + current.minute
    for win in config.get("peak_windows", []):
        match = PEAK_WINDOW_RE.match(str(win).strip())
        if not match:
            continue
        start = int(match.group(1)) * 60 + int(match.group(2))
        end = int(match.group(3)) * 60 + int(match.group(4))
        if start < end and start <= cur_min < end:
            return False
        if start > end and (cur_min >= start or cur_min < end):
            return False
    return True


def save_config(cfg: dict[str, Any]) -> dict[str, Any]:
    ensure_data_dirs()
    normalized = _normalize_config(cfg)
    config_path = get_config_path()
    tmp_path = config_path.with_suffix(".json.tmp")
    tmp_path.write_text(
        json.dumps(normalized, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    os.replace(tmp_path, config_path)
    return normalized


def load_config() -> dict[str, Any]:
    ensure_data_dirs()
    config_path = get_config_path()
    if not config_path.exists():
        return save_config(default_config())
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return save_config(default_config())
    defaults = default_config()
    merged = {**defaults, **raw}
    if "digest_time" in raw and "digest_times" not in raw:
        merged.pop("digest_times", None)
    return _normalize_config(merged)


def get_db_connection() -> sqlite3.Connection:
    ensure_data_dirs()
    conn = sqlite3.connect(get_db_path(), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def init_db() -> None:
    with closing(get_db_connection()) as conn:
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    msg_hash TEXT UNIQUE NOT NULL,
                    group_name TEXT NOT NULL,
                    group_id TEXT NOT NULL DEFAULT '',
                    sender TEXT NOT NULL,
                    sender_id TEXT NOT NULL DEFAULT '',
                    msg_type TEXT NOT NULL,
                    content TEXT NOT NULL,
                    ts TEXT NOT NULL,
                    ts_epoch REAL,
                    message_server_id TEXT NOT NULL DEFAULT '',
                    local_id INTEGER,
                    shard_name TEXT NOT NULL DEFAULT '',
                    external_msg_key TEXT,
                    at_me INTEGER NOT NULL DEFAULT 0,
                    at_all INTEGER NOT NULL DEFAULT 0,
                    is_vip INTEGER NOT NULL DEFAULT 0,
                    is_non_text INTEGER NOT NULL DEFAULT 0,
                    never_drop INTEGER NOT NULL DEFAULT 0,
                    processed INTEGER NOT NULL DEFAULT 0,
                    classification_status TEXT NOT NULL DEFAULT 'pending',
                    digest_batch_id TEXT NOT NULL DEFAULT ''
                )
                """
            )
            cols = {r[1] for r in conn.execute("PRAGMA table_info(messages)").fetchall()}
            migrations = [
                ("at_all", "INTEGER NOT NULL DEFAULT 0"),
                ("group_id", "TEXT NOT NULL DEFAULT ''"),
                ("sender_id", "TEXT NOT NULL DEFAULT ''"),
                ("ts_epoch", "REAL"),
                ("message_server_id", "TEXT NOT NULL DEFAULT ''"),
                ("local_id", "INTEGER"),
                ("shard_name", "TEXT NOT NULL DEFAULT ''"),
                ("external_msg_key", "TEXT"),
                ("classification_status", "TEXT NOT NULL DEFAULT 'pending'"),
                ("digest_batch_id", "TEXT NOT NULL DEFAULT ''"),
            ]
            for col_name, col_def in migrations:
                if col_name not in cols:
                    conn.execute(f"ALTER TABLE messages ADD COLUMN {col_name} {col_def}")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_processed ON messages(processed)"
            )
            conn.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_external_msg_key
                ON messages(external_msg_key)
                WHERE external_msg_key IS NOT NULL AND external_msg_key != ''
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_group_ts ON messages(group_id, group_name, ts_epoch, id)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS delivery_outbox (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    idempotency_key TEXT UNIQUE NOT NULL,
                    message_id INTEGER,
                    digest_batch_id TEXT NOT NULL DEFAULT '',
                    channel TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    body TEXT NOT NULL,
                    subtype TEXT NOT NULL DEFAULT 'plain',
                    status TEXT NOT NULL DEFAULT 'pending',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    max_attempts INTEGER NOT NULL DEFAULT 5,
                    next_retry_at TEXT NOT NULL,
                    last_error TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    sent_at TEXT
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_outbox_pending ON delivery_outbox(status, next_retry_at)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS system_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )


def _set_state(key: str, value: Any, now: Optional[datetime] = None) -> None:
    ts = (now or now_shanghai()).isoformat()
    val_str = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    with closing(get_db_connection()) as conn:
        with conn:
            conn.execute(
                """
                INSERT INTO system_state (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (key, val_str, ts),
            )


def _get_state(key: str) -> Optional[str]:
    try:
        with closing(get_db_connection()) as conn:
            row = conn.execute("SELECT value FROM system_state WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else None
    except Exception:
        return None


def _delete_state(key: str) -> None:
    with closing(get_db_connection()) as conn:
        with conn:
            conn.execute("DELETE FROM system_state WHERE key = ?", (key,))


def _get_ingest_token_expected() -> str:
    expected = os.getenv("INGEST_TOKEN", "").strip()
    if not expected:
        raise HTTPException(status_code=500, detail="INGEST_TOKEN is not configured")
    return expected


def _get_admin_token_expected() -> str:
    admin_tok = os.getenv("ADMIN_TOKEN", "").strip()
    if not admin_tok:
        raise HTTPException(
            status_code=500,
            detail="ADMIN_TOKEN is not configured (refusing fallback to INGEST_TOKEN)",
        )
    return admin_tok


def _get_session_secret() -> bytes:
    secret = (
        os.getenv("ADMIN_SESSION_SECRET", "").strip()
        or os.getenv("ADMIN_TOKEN", "").strip()
    )
    if not secret:
        raise HTTPException(
            status_code=500,
            detail="ADMIN_SESSION_SECRET or ADMIN_TOKEN is not configured",
        )
    return secret.encode("utf-8")


def _sign_admin_session(exp_ts: int) -> str:
    payload = f"admin:{exp_ts}"
    sig = hmac.new(_get_session_secret(), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def _verify_admin_session_cookie(cookie_val: Optional[str]) -> bool:
    if not cookie_val:
        return False
    parts = cookie_val.split(":")
    if len(parts) != 3 or parts[0] != "admin":
        return False
    try:
        exp_ts = int(parts[1])
    except ValueError:
        return False
    if exp_ts < int(now_shanghai().timestamp()):
        return False
    expected = _sign_admin_session(exp_ts)
    return hmac.compare_digest(cookie_val, expected)


def _check_token(candidate: Optional[str]) -> None:
    expected = _get_ingest_token_expected()
    if not candidate or not hmac.compare_digest(candidate.strip(), expected):
        raise HTTPException(status_code=401, detail="Invalid or missing token")


def verify_token(x_token: Optional[str] = Header(default=None, alias="x-token")) -> str:
    _check_token(x_token)
    return x_token or ""


def verify_admin(
    x_admin_token: Optional[str] = Header(default=None, alias="x-admin-token"),
    x_token: Optional[str] = Header(default=None, alias="x-token"),
    session_cookie: Optional[str] = Cookie(default=None, alias=ADMIN_COOKIE_NAME),
) -> str:
    if _verify_admin_session_cookie(session_cookie):
        return "cookie"
    expected = _get_admin_token_expected()
    candidate = x_admin_token if x_admin_token is not None else x_token
    if candidate and hmac.compare_digest(candidate.strip(), expected):
        return "header"
    raise HTTPException(status_code=401, detail="Invalid or missing admin credentials")


def extract_json_object(raw_text: str) -> dict[str, Any]:
    """Parse a JSON object from model output, with markdown fence and brace regex fallbacks."""
    text = (raw_text or "").strip()
    if not text:
        raise ValueError("Model returned empty response")

    candidates = [text]
    fence_match = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", text, re.IGNORECASE)
    if fence_match:
        candidates.append(fence_match.group(1).strip())

    brace_match = re.search(r"\{[\s\S]*\}", text)
    if brace_match:
        candidates.append(brace_match.group(0).strip())

    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue

    raise ValueError(f"Failed to parse JSON object from model output: {text[:240]}")


def resolve_llm_settings() -> dict[str, str]:
    """Resolve OpenAI-compatible LLM settings; defaults to DeepSeek with optional Gemini fallback."""
    explicit_provider = os.getenv("LLM_PROVIDER", "").strip().lower()
    if explicit_provider:
        provider = explicit_provider
    elif (
        os.getenv("GEMINI_API_KEY", "").strip()
        and not os.getenv("LLM_API_KEY", "").strip()
        and not os.getenv("DEEPSEEK_API_KEY", "").strip()
    ):
        provider = "gemini"
    else:
        provider = "deepseek"

    if provider == "gemini":
        api_key = (os.getenv("LLM_API_KEY") or os.getenv("GEMINI_API_KEY") or "").strip()
        base_url = (
            os.getenv("LLM_BASE_URL")
            or "https://generativelanguage.googleapis.com/v1beta/openai/"
        ).strip()
        model = (os.getenv("LLM_MODEL") or os.getenv("GEMINI_MODEL") or "gemini-2.5-flash").strip()
        proxy = (os.getenv("LLM_PROXY") or os.getenv("GEMINI_PROXY") or "").strip()
    else:
        api_key = (os.getenv("LLM_API_KEY") or os.getenv("DEEPSEEK_API_KEY") or "").strip()
        base_url = (os.getenv("LLM_BASE_URL") or "https://api.deepseek.com").strip()
        model = (os.getenv("LLM_MODEL") or os.getenv("DEEPSEEK_MODEL") or "deepseek-flash").strip()
        proxy = (os.getenv("LLM_PROXY") or "").strip()

    return {
        "provider": provider,
        "api_key": api_key,
        "base_url": base_url,
        "model": model,
        "proxy": proxy,
    }


_LLM_SUBPROCESS_SCRIPT = """
import json, sys
import httpx
from openai import OpenAI

payload = json.loads(sys.stdin.read())
cfg = payload["cfg"]
client_kwargs = {"timeout": 60.0}
if cfg.get("proxy"):
    client_kwargs["proxy"] = cfg["proxy"]

with httpx.Client(**client_kwargs) as http_client:
    client = OpenAI(
        api_key=cfg["api_key"],
        base_url=cfg["base_url"],
        http_client=http_client,
    )
    resp = client.chat.completions.create(
        model=cfg["model"],
        temperature=0.1,
        response_format={"type": "json_object"},
        messages=[
            {"role": "system", "content": payload["system_prompt"]},
            {"role": "user", "content": payload["user_prompt"]},
        ],
    )

content = ""
if resp.choices and resp.choices[0].message:
    content = resp.choices[0].message.content or ""
sys.stdout.write(content)
"""


def call_llm_json(system_prompt: str, user_prompt: str) -> dict[str, Any]:
    """Call OpenAI-compatible LLM API in a short-lived worker to keep daemon RSS under 50 MiB."""
    cfg = resolve_llm_settings()
    if not cfg["api_key"]:
        raise RuntimeError(
            f"API key is not configured for provider '{cfg['provider']}' "
            "(set LLM_API_KEY or DEEPSEEK_API_KEY / GEMINI_API_KEY)"
        )

    payload = json.dumps(
        {"cfg": cfg, "system_prompt": system_prompt, "user_prompt": user_prompt},
        ensure_ascii=False,
    )
    with _LLM_SEMAPHORE:
        proc = subprocess.run(
            [sys.executable, "-c", _LLM_SUBPROCESS_SCRIPT],
            input=payload,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=90,
            check=False,
        )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "unknown error").strip()
        raise RuntimeError(f"LLM call failed (exit {proc.returncode}): {err[:400]}")

    return extract_json_object(proc.stdout)


call_gemini_json = call_llm_json


def _sanitize_header_value(value: Any, max_len: int = 180) -> str:
    cleaned = re.sub(r"[\r\n\t]+", " ", str(value or ""))
    cleaned = re.sub(r"\s{2,}", " ", cleaned).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 1].rstrip() + "…"
    return cleaned


def _build_email(
    to_addr: str,
    from_addr: str,
    subject: str,
    body: str,
    subtype: str = "plain",
) -> EmailMessage:
    msg = EmailMessage()
    msg["Subject"] = _sanitize_header_value(subject, max_len=180)
    msg["From"] = _sanitize_header_value(from_addr, max_len=254)
    msg["To"] = _sanitize_header_value(to_addr, max_len=254)
    msg.set_content(body, subtype=subtype, charset="utf-8")
    return msg


def _get_smtp_credentials() -> tuple[str, int, str, str]:
    smtp_host = os.getenv("SMTP_HOST", "").strip()
    smtp_port_raw = os.getenv("SMTP_PORT", "").strip()
    smtp_user = os.getenv("SMTP_USER", "").strip()
    smtp_pass = os.getenv("SMTP_PASS", "").strip()
    if not (smtp_host and smtp_port_raw and smtp_user and smtp_pass):
        raise RuntimeError(
            "SMTP_HOST, SMTP_PORT, SMTP_USER, and SMTP_PASS must be configured to send email"
        )
    return smtp_host, int(smtp_port_raw), smtp_user, smtp_pass


def _send_emails(messages_to_send: list[EmailMessage]) -> int:
    if not messages_to_send:
        return 0
    smtp_host, smtp_port, smtp_user, smtp_pass = _get_smtp_credentials()

    sent_count = 0
    with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=30) as server:
        server.login(smtp_user, smtp_pass)
        for msg in messages_to_send:
            server.send_message(msg)
            sent_count += 1
    return sent_count


def _enqueue_outbox_item(
    conn: sqlite3.Connection,
    *,
    idempotency_key: str,
    channel: str,
    recipient: str,
    subject: str,
    body: str,
    subtype: str = "plain",
    message_id: Optional[int] = None,
    digest_batch_id: str = "",
    max_attempts: int = 5,
    now: Optional[datetime] = None,
) -> bool:
    current = (now or now_shanghai()).isoformat()
    cur = conn.execute(
        """
        INSERT OR IGNORE INTO delivery_outbox (
            idempotency_key, message_id, digest_batch_id, channel, recipient,
            subject, body, subtype, status, attempts, max_attempts,
            next_retry_at, last_error, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?, '', ?)
        """,
        (
            idempotency_key,
            message_id,
            digest_batch_id,
            channel,
            _sanitize_header_value(recipient, max_len=254),
            _sanitize_header_value(subject, max_len=180),
            body,
            subtype,
            max_attempts,
            current,
            current,
        ),
    )
    return cur.rowcount > 0


def _compute_backoff_seconds(attempts: int) -> int:
    return min(3600, 30 * (2 ** max(0, attempts - 1)))


def process_delivery_outbox(
    limit: int = 50,
    now: Optional[datetime] = None,
) -> dict[str, Any]:
    """Deliver due outbox items independently with per-item exponential backoff."""
    if not _OUTBOX_LOCK.acquire(blocking=False):
        return {
            "status": "skipped",
            "reason": "outbox_worker_busy",
            "attempted": 0,
            "sent": 0,
            "failed_retryable": 0,
            "failed_permanent": 0,
            "errors": [],
        }

    try:
        current_dt = now or now_shanghai()
        now_iso = current_dt.isoformat()
        with closing(get_db_connection()) as conn:
            rows = conn.execute(
                """
                SELECT id, idempotency_key, message_id, digest_batch_id, channel,
                       recipient, subject, body, subtype, attempts, max_attempts
                FROM delivery_outbox
                WHERE status = 'pending' AND next_retry_at <= ?
                ORDER BY id ASC
                LIMIT ?
                """,
                (now_iso, limit),
            ).fetchall()

        if not rows:
            return {
                "status": "ok",
                "attempted": 0,
                "sent": 0,
                "failed_retryable": 0,
                "failed_permanent": 0,
                "errors": [],
            }

        sent = 0
        failed_retryable = 0
        failed_permanent = 0
        errors: list[str] = []

        try:
            smtp_host, smtp_port, smtp_user, smtp_pass = _get_smtp_credentials()
        except Exception as exc:  # noqa: BLE001
            err_msg = str(exc)
            with closing(get_db_connection()) as conn:
                with conn:
                    for row in rows:
                        new_attempts = int(row["attempts"]) + 1
                        is_perm = new_attempts >= int(row["max_attempts"])
                        next_retry = (
                            current_dt + timedelta(seconds=_compute_backoff_seconds(new_attempts))
                        ).isoformat()
                        conn.execute(
                            """
                            UPDATE delivery_outbox
                            SET attempts = ?, status = ?, next_retry_at = ?, last_error = ?
                            WHERE id = ?
                            """,
                            (
                                new_attempts,
                                "failed" if is_perm else "pending",
                                next_retry,
                                err_msg[:400],
                                row["id"],
                            ),
                        )
                        if is_perm:
                            failed_permanent += 1
                        else:
                            failed_retryable += 1
            errors.append(err_msg)
            return {
                "status": "error",
                "attempted": len(rows),
                "sent": 0,
                "failed_retryable": failed_retryable,
                "failed_permanent": failed_permanent,
                "errors": errors,
            }

        server_cm = None
        server = None
        try:
            for row in rows:
                email_msg = _build_email(
                    to_addr=row["recipient"],
                    from_addr=smtp_user,
                    subject=row["subject"],
                    body=row["body"],
                    subtype=row["subtype"],
                )
                try:
                    if server is None:
                        server_cm = smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=30)
                        server = server_cm.__enter__()
                        server.login(smtp_user, smtp_pass)
                    server.send_message(email_msg)
                    with closing(get_db_connection()) as conn:
                        with conn:
                            conn.execute(
                                """
                                UPDATE delivery_outbox
                                SET status = 'sent', attempts = attempts + 1,
                                    sent_at = ?, last_error = ''
                                WHERE id = ?
                                """,
                                (now_iso, row["id"]),
                            )
                    sent += 1
                except Exception as exc:  # noqa: BLE001
                    err_msg = str(exc)
                    errors.append(f"outbox#{row['id']}({row['channel']}): {err_msg}")
                    new_attempts = int(row["attempts"]) + 1
                    is_perm = new_attempts >= int(row["max_attempts"])
                    next_retry = (
                        current_dt + timedelta(seconds=_compute_backoff_seconds(new_attempts))
                    ).isoformat()
                    with closing(get_db_connection()) as conn:
                        with conn:
                            conn.execute(
                                """
                                UPDATE delivery_outbox
                                SET attempts = ?, status = ?, next_retry_at = ?, last_error = ?
                                WHERE id = ?
                                """,
                                (
                                    new_attempts,
                                    "failed" if is_perm else "pending",
                                    next_retry,
                                    err_msg[:400],
                                    row["id"],
                                ),
                            )
                    if is_perm:
                        failed_permanent += 1
                    else:
                        failed_retryable += 1
                    # Reset SMTP session so a broken connection does not poison subsequent items
                    if server_cm is not None:
                        try:
                            server_cm.__exit__(None, None, None)
                        except Exception:
                            pass
                        server_cm = None
                        server = None
        finally:
            if server_cm is not None:
                try:
                    server_cm.__exit__(None, None, None)
                except Exception:
                    pass

        return {
            "status": "ok" if (failed_retryable == 0 and failed_permanent == 0) else "partial",
            "attempted": len(rows),
            "sent": sent,
            "failed_retryable": failed_retryable,
            "failed_permanent": failed_permanent,
            "errors": errors,
        }
    finally:
        _OUTBOX_LOCK.release()


def _format_dida_subject(deadline: str, action: str, group_name: str) -> str:
    clean_deadline = str(deadline or "").strip()
    if clean_deadline in {"无", "无明确截止时间", "暂无", "None", "none", "N/A"}:
        clean_deadline = ""
    clean_action = str(action or "").strip() or "查看群通知"
    clean_group = str(group_name or "").strip() or "微信群"
    parts = [p for p in (clean_deadline, clean_action, f"#{clean_group}") if p]
    return " ".join(parts)


def _append_evidence(record: dict[str, Any]) -> None:
    ensure_data_dirs()
    month_name = now_shanghai().strftime("%Y-%m")
    evidence_file = get_evidence_dir() / f"{month_name}.jsonl"
    with evidence_file.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def _enqueue_instant_urgent_alert(
    conn: sqlite3.Connection,
    config: dict[str, Any],
    msg_obj: dict[str, Any],
    verdict: dict[str, Any],
    *,
    message_id: Optional[int] = None,
    failsafe: bool = False,
) -> int:
    user_email = config.get("user_email", "").strip()
    dida_email = config.get("dida_email", "").strip()
    if not (user_email or dida_email):
        raise RuntimeError("no_recipients_configured")

    deadline = str(verdict.get("deadline") or "今日/数小时内").strip()
    action = str(verdict.get("action") or msg_obj["content"][:80]).strip()
    reason = str(verdict.get("reason") or "命中高优紧急条件").strip()
    group_name = msg_obj["group_name"]
    sender = msg_obj["sender"]
    key_prefix = f"urgent:{message_id or msg_obj.get('msg_hash', '')}"
    title_prefix = "[三级紧急·模型降级]" if failsafe else "[三级紧急]"
    heading = "【即时三级告警 · 模型故障降级直推】" if failsafe else "【即时三级告警】硬截止紧急事项"

    enqueued = 0
    if user_email:
        html_body = (
            "<html><body style='font-family:sans-serif;line-height:1.6;color:#111;'>"
            f"<h2 style='color:#c62828;'>{html.escape(heading)}</h2>"
            f"<p><strong>群名：</strong>{html.escape(group_name)}</p>"
            f"<p><strong>发送人：</strong>{html.escape(sender)}</p>"
            f"<p><strong>截止时间：</strong><span style='color:#c62828;font-weight:bold;'>{html.escape(deadline)}</span></p>"
            f"<p><strong>核心动作：</strong>{html.escape(action)}</p>"
            f"<p><strong>判定依据：</strong>{html.escape(reason)}</p>"
            f"<hr><p style='color:#555;font-size:13px;'><strong>原始记录：</strong>{html.escape(msg_obj['content'])}</p>"
            "</body></html>"
        )
        if _enqueue_outbox_item(
            conn,
            idempotency_key=f"{key_prefix}:email_urgent:{user_email}",
            channel="email_urgent",
            recipient=user_email,
            subject=f"{title_prefix} {deadline} {action} #{group_name}",
            body=html_body,
            subtype="html",
            message_id=message_id,
        ):
            enqueued += 1

    if dida_email:
        dida_subject = _format_dida_subject(deadline, action, group_name)
        if failsafe:
            dida_subject = f"[模型降级] {dida_subject}"
        dida_body = (
            f"发送人: {sender}\n"
            f"截止时间: {deadline}\n"
            f"判定依据: {reason}\n"
            f"原始内容: {msg_obj['content']}\n"
        )
        if _enqueue_outbox_item(
            conn,
            idempotency_key=f"{key_prefix}:dida_task:{dida_email}",
            channel="dida_task",
            recipient=dida_email,
            subject=dida_subject,
            body=dida_body,
            subtype="plain",
            message_id=message_id,
        ):
            enqueued += 1

    return enqueued


def _send_instant_urgent_alert(
    config: dict[str, Any],
    msg_obj: dict[str, Any],
    verdict: dict[str, Any],
    *,
    message_id: Optional[int] = None,
    failsafe: bool = False,
) -> int:
    with closing(get_db_connection()) as conn:
        with conn:
            _enqueue_instant_urgent_alert(
                conn,
                config,
                msg_obj,
                verdict,
                message_id=message_id,
                failsafe=failsafe,
            )
    result = process_delivery_outbox()
    return int(result.get("sent", 0))


def _parse_ts_epoch(ts_str: str) -> Optional[float]:
    raw = str(ts_str or "").strip()
    if not raw:
        return None
    try:
        return float(raw)
    except ValueError:
        pass
    try:
        dt = datetime.fromisoformat(raw.replace(" ", "T"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=SHANGHAI_TZ)
        return dt.timestamp()
    except ValueError:
        return None


def _fetch_recent_group_context(
    conn: sqlite3.Connection,
    group_name: str,
    current_msg_id: int,
    current_ts: str,
    limit: int = 10,
    max_age_sec: int = 1800,
    group_id: str = "",
) -> list[dict[str, Any]]:
    """Fetch up to `limit` recent preceding messages in the same group ordered by true timestamp."""
    if not current_msg_id:
        return []
    cur_epoch = _parse_ts_epoch(current_ts)
    group_id_clean = (group_id or "").strip()

    if group_id_clean:
        group_where = "(group_id = ? OR (group_id = '' AND group_name = ?))"
        group_params: list[Any] = [group_id_clean, group_name]
    else:
        group_where = "group_name = ?"
        group_params = [group_name]

    if cur_epoch is not None:
        rows = conn.execute(
            f"""
            SELECT id, sender, msg_type, content, ts, ts_epoch
            FROM messages
            WHERE {group_where}
              AND id != ?
              AND (
                    (ts_epoch IS NOT NULL AND (ts_epoch < ? OR (ts_epoch = ? AND id < ?)))
                    OR (ts_epoch IS NULL AND id < ?)
                  )
            ORDER BY COALESCE(ts_epoch, 0) DESC, id DESC
            LIMIT ?
            """,
            (*group_params, current_msg_id, cur_epoch, cur_epoch, current_msg_id, current_msg_id, limit),
        ).fetchall()
    else:
        rows = conn.execute(
            f"""
            SELECT id, sender, msg_type, content, ts, ts_epoch
            FROM messages
            WHERE {group_where} AND id < ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (*group_params, current_msg_id, limit),
        ).fetchall()

    result: list[dict[str, Any]] = []
    for r in reversed(rows):
        row_epoch = r["ts_epoch"] if r["ts_epoch"] is not None else _parse_ts_epoch(r["ts"])
        if cur_epoch is not None and row_epoch is not None:
            if cur_epoch - row_epoch > max_age_sec or row_epoch > cur_epoch:
                continue
        result.append(dict(r))
    return result


def _verify_instant_tier3(
    msg_obj: dict[str, Any],
    matched_urgent: list[str],
    context_rows: Optional[list[dict[str, Any]]] = None,
    allow_more_context: bool = False,
    custom_rules: str = "",
) -> dict[str, Any]:
    now_str = now_shanghai().strftime("%Y-%m-%d %H:%M %Z")
    expand_rule = (
        "如果当前消息明显引用了更早的通知或文件（如'看上面/按刚才通知'）且所给上下文中仍缺失关键动作或截止时间，"
        "可置 \"needs_more_context\": true 请求扩大上下文复核一次；否则必须置 \"needs_more_context\": false。"
        if allow_more_context
        else "这是完整上下文，请务必给出最终判定，并置 \"needs_more_context\": false。"
    )
    custom_block = (
        f"\n用户补充偏好规则（仅在不违背上述客观判断原则下参考）：\n{custom_rules.strip()}\n"
        if custom_rules and custom_rules.strip()
        else ""
    )
    system_prompt = (
        "你是极度冷静的高校通知筛选防火墙。你的唯一任务是判断一条微信群消息是否属于"
        "『当天或数小时内硬截止的三级紧急事项』（例如今天/今晚/几小时内必须提交、签到、确认、答辩或处理，"
        "否则会错失机会或产生实质后果）。注意：群聊中常有人滥用 @所有人，@所有人 本身不代表紧急，纯寒暄/废话/非当天截止一律判 false。"
        "请剥离情绪化催促、感叹号和官腔，结合前序上下文（如有）仅基于客观时间线判断。"
        f"{expand_rule}"
        f"{custom_block}"
        "必须只输出 JSON 对象，格式为："
        '{"is_urgent_tier3": true/false, "needs_more_context": false, "deadline": "截止时间或无", "action": "去情绪单行具体动作", "reason": "简短客观理由"}'
    )
    ctx_block = ""
    if context_rows:
        ctx_lines = [
            f"- [{r['ts']}] {r['sender']} ({r['msg_type']}): {r['content']}"
            for r in context_rows
        ]
        ctx_block = "同群前序参考消息（仅用于补全前因后果）：\n" + "\n".join(ctx_lines) + "\n\n"
    user_prompt = (
        f"当前时间: {now_str}\n"
        f"{ctx_block}"
        f"当前待判定消息：\n"
        f"群名: {msg_obj['group_name']}\n"
        f"发送人: {msg_obj['sender']} (is_vip={bool(msg_obj['is_vip'])})\n"
        f"单独@我: {bool(msg_obj['at_me'])} | @所有人: {bool(msg_obj.get('at_all', False))}\n"
        f"消息类型: {msg_obj['msg_type']}\n"
        f"命中紧急词: {', '.join(matched_urgent)}\n"
        f"正文: {msg_obj['content']}"
    )
    return call_llm_json(system_prompt, user_prompt)


def _safe_int(val: Any) -> Optional[int]:
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _normalize_digest_meta_text(val: Any, empty_tokens: set[str]) -> str:
    text = str(val or "").strip()
    if text.lower() in empty_tokens:
        return ""
    return text


def _classify_tier2_bucket(item: dict[str, Any]) -> str:
    """Bucket tier_2 items into 'todo', 'optional', or 'expired'."""
    cat = str(item.get("category") or "").strip().lower()
    if cat in {"todo", "optional", "expired"}:
        return cat
    joined = " ".join(
        str(item.get(k) or "") for k in ("deadline", "action", "line")
    )
    if any(tok in joined for tok in ("已过时间", "已过期", "已结束")):
        return "expired"
    action_or_line = f"{item.get('action') or ''} {item.get('line') or ''}".strip()
    if any(action_or_line.startswith(p) for p in ("（可选）", "(可选)", "可选：", "可选:")):
        return "optional"
    if "（可选）" in action_or_line or "(可选)" in action_or_line:
        return "optional"
    return "todo"


def _render_tier2_card(item: dict[str, Any], bucket: str) -> str:
    empty_deadlines = {"无", "无明确截止", "无硬死线", "none", "null", "n/a"}
    empty_attachments = {"无", "无文件", "无附件", "none", "null", "n/a"}

    group_name = str(item.get("group_name") or "").strip()
    sender = str(item.get("sender") or "").strip()
    deadline = _normalize_digest_meta_text(item.get("deadline"), empty_deadlines)
    attachment = _normalize_digest_meta_text(item.get("attachment"), empty_attachments)
    raw_line = str(item.get("line") or "").strip()
    action = str(item.get("action") or "").strip()

    if bucket == "expired":
        card_style = "margin-bottom:8px;padding:8px 10px;border-radius:6px;background:#f9fafb;border-left:3px solid #d1d5db;color:#6b7280;"
        pill_style = "display:inline-block;background:#e5e7eb;color:#4b5563;font-size:12px;font-weight:600;padding:1px 6px;border-radius:4px;margin-right:6px;"
        title_style = "color:#6b7280;"
    elif bucket == "optional":
        card_style = "margin-bottom:8px;padding:8px 10px;border-radius:6px;background:#f9fafb;border-left:3px solid #9ca3af;"
        pill_style = "display:inline-block;background:#e5e7eb;color:#374151;font-size:12px;font-weight:600;padding:1px 6px;border-radius:4px;margin-right:6px;"
        title_style = "color:#374151;"
    else:
        card_style = "margin-bottom:8px;padding:9px 12px;border-radius:6px;background:#f8fafc;border-left:3px solid #2563eb;"
        pill_style = "display:inline-block;background:#dbeafe;color:#1d4ed8;font-size:12px;font-weight:600;padding:1px 6px;border-radius:4px;margin-right:6px;"
        title_style = "color:#111827;font-weight:600;"

    if raw_line:
        body_html = f"<span style='{title_style}'>{html.escape(raw_line)}</span>"
    else:
        pill_html = f"<span style='{pill_style}'>⏰ {html.escape(deadline)}</span>" if deadline else ""
        body_html = f"{pill_html}<span style='{title_style}'>{html.escape(action)}</span>"

    meta_parts = []
    src_text = " · ".join(x for x in (group_name, sender) if x)
    if src_text:
        meta_parts.append(html.escape(src_text))
    if attachment and (not raw_line or attachment not in raw_line):
        meta_parts.append(f"📎 {html.escape(attachment)}")
    meta_html = (
        f"<div style='color:#6b7280;font-size:12px;margin-top:3px;'>{' ｜ '.join(meta_parts)}</div>"
        if meta_parts
        else ""
    )
    return f"<li style='{card_style}'>{body_html}{meta_html}</li>"


def _render_digest_html(
    date_label: str,
    total_count: int,
    tier_3: list[dict[str, Any]],
    tier_2: list[dict[str, Any]],
    fallback_items: list[dict[str, Any]],
    dropped_ids: list[int],
    unclassified_items: Optional[list[dict[str, Any]]] = None,
    failsafe_reason: str = "",
) -> str:
    unclassified_items = unclassified_items or []
    summary_bits = [f"本批处理 {total_count} 条"]
    if tier_3:
        summary_bits.append(f"三级红线 {len(tier_3)} 条")
    if tier_2:
        summary_bits.append(f"二级待办 {len(tier_2)} 条")
    if fallback_items:
        summary_bits.append(f"兜底捞回 {len(fallback_items)} 条")
    if unclassified_items:
        summary_bits.append(f"未分类 {len(unclassified_items)} 条")
    summary_bits.append(f"已过滤噪音 {len(dropped_ids)} 条")

    parts = [
        "<html><body style='font-family:-apple-system,BlinkMacSystemFont,sans-serif;line-height:1.55;color:#1f2937;max-width:720px;margin:0 auto;padding:16px;'>",
        f"<h2 style='margin-bottom:4px;'>微信群消息脱水日报 ({html.escape(date_label)})</h2>",
        f"<p style='color:#6b7280;font-size:13px;margin-top:0;'>{' ｜ '.join(summary_bits)}</p>",
    ]
    if failsafe_reason:
        parts.append(
            "<div style='background:#fef2f2;border:1px solid #fecaca;color:#991b1b;padding:10px 12px;border-radius:8px;margin-bottom:12px;font-size:13px;'>"
            f"<strong>【模型故障降级提示】</strong>大模型调用或校验失败（{html.escape(failsafe_reason)}），已跳过脱水直接推送关键人/非纯文本/@我兜底原文，其余普通消息保留未处理状态等待下次重跑。"
            "</div>"
        )

    if tier_3:
        parts.append("<h3 style='color:#b91c1c;border-bottom:2px solid #fecaca;padding-bottom:4px;'>【三级 · 高风险 / 强制 / @我】</h3>")
        parts.append("<ul style='list-style:none;padding-left:0;margin:8px 0 14px;'>")
        for item in tier_3:
            summary = html.escape(str(item.get("summary") or item.get("action") or ""))
            deadline = _normalize_digest_meta_text(item.get("deadline"), {"无", "无明确截止", "none", "null"})
            attachment = _normalize_digest_meta_text(item.get("attachment"), {"无", "无文件", "无附件", "none", "null"})
            group_name = str(item.get("group_name") or "").strip()
            sender = str(item.get("sender") or "").strip()
            src_text = " · ".join(x for x in (group_name, sender) if x)
            dl_pill = (
                f"<span style='display:inline-block;background:#fee2e2;color:#b91c1c;font-size:12px;font-weight:600;padding:1px 6px;border-radius:4px;margin-right:6px;'>⏰ {html.escape(deadline)}</span>"
                if deadline
                else ""
            )
            meta_pieces = [html.escape(src_text)] if src_text else []
            if attachment:
                meta_pieces.append(f"📎 {html.escape(attachment)}")
            meta_html = (
                f"<div style='color:#7f1d1d;font-size:12px;margin-top:3px;'>{' ｜ '.join(meta_pieces)}</div>"
                if meta_pieces
                else ""
            )
            parts.append(
                "<li style='margin-bottom:8px;padding:9px 12px;border-radius:6px;background:#fef2f2;border-left:3px solid #dc2626;color:#991b1b;'>"
                f"{dl_pill}<strong>{summary}</strong>{meta_html}</li>"
            )
        parts.append("</ul>")

    if tier_2:
        parts.append("<h3 style='color:#1d4ed8;border-bottom:2px solid #bfdbfe;padding-bottom:4px;'>【二级 · 待办与通知】</h3>")
        buckets: dict[str, list[dict[str, Any]]] = {"todo": [], "optional": [], "expired": []}
        for item in tier_2:
            buckets[_classify_tier2_bucket(item)].append(item)
        bucket_headers = [
            ("todo", "📌 近期必办", "#1e40af"),
            ("optional", "💡 可选 / 参考", "#4b5563"),
            ("expired", "⏳ 今日已过时间（仅供知悉）", "#6b7280"),
        ]
        show_subheaders = sum(1 for k, _, _ in bucket_headers if buckets[k]) > 1 or bool(buckets["optional"] or buckets["expired"])
        for bkey, btitle, bcolor in bucket_headers:
            bitems = buckets[bkey]
            if not bitems:
                continue
            if show_subheaders:
                parts.append(
                    f"<div style='font-size:13px;font-weight:600;color:{bcolor};margin:10px 0 6px;'>{btitle}</div>"
                )
            parts.append("<ul style='list-style:none;padding-left:0;margin:4px 0 12px;'>")
            for item in bitems:
                parts.append(_render_tier2_card(item, bkey))
            parts.append("</ul>")

    if fallback_items:
        parts.append(
            "<h3 style='color:#b45309;border-bottom:2px solid #fde68a;padding-bottom:4px;'>【硬底线兜底 · 关键人/非纯文本防漏】</h3>"
        )
        parts.append("<ul style='list-style:none;padding-left:0;margin:8px 0 14px;'>")
        for row in fallback_items:
            reasons = []
            if row["is_vip"]:
                reasons.append("白名单关键人")
            if row["is_non_text"]:
                reasons.append("非纯文本/文件")
            if row["at_me"]:
                reasons.append("@我")
            tag = " / ".join(reasons) or "硬底线"
            parts.append(
                "<li style='margin-bottom:8px;background:#fffbeb;padding:8px 10px;border-radius:6px;border-left:3px solid #f59e0b;'>"
                f"<strong>[{html.escape(row['group_name'])} / {html.escape(row['sender'])}]</strong> "
                f"<span style='color:#92400e;font-size:12px;'>({html.escape(tag)} · #{row['id']})</span><br>"
                f"{html.escape(row['content'])}"
                "</li>"
            )
        parts.append("</ul>")

    if unclassified_items:
        parts.append(
            "<h3 style='color:#7c3aed;border-bottom:2px solid #ddd6fe;padding-bottom:4px;'>【未分类 · 需人工确认】</h3>"
        )
        parts.append("<ul style='list-style:none;padding-left:0;margin:8px 0 14px;'>")
        for row in unclassified_items:
            parts.append(
                "<li style='margin-bottom:8px;background:#f5f3ff;padding:8px 10px;border-radius:6px;border-left:3px solid #7c3aed;'>"
                f"<strong>[{html.escape(row['group_name'])} / {html.escape(row['sender'])}]</strong> "
                f"<span style='color:#5b21b6;font-size:12px;'>(模型未覆盖 · #{row['id']})</span><br>"
                f"{html.escape(row['content'][:240])}"
                "</li>"
            )
        parts.append("</ul>")

    if not (tier_3 or tier_2 or fallback_items or unclassified_items):
        parts.append("<p style='color:#6b7280;font-size:14px;'>本批消息已全部过滤，暂无待办事项。</p>")

    parts.append("</body></html>")
    return "".join(parts)


def validate_digest_classification(
    parsed: Any,
    by_id: dict[int, dict[str, Any]],
) -> dict[str, Any]:
    """Validate LLM digest JSON strictly for schema integrity, non-overlap, and 100% ID coverage."""
    errors: list[str] = []
    if not isinstance(parsed, dict):
        return {
            "errors": ["output_not_dict"],
            "missing_ids": sorted(by_id.keys()),
            "tier_3": [],
            "tier_2": [],
            "fallback_items": [],
            "unclassified_items": [],
            "dropped_ids": [],
            "status_by_id": {},
        }

    for key in ("tier_3", "tier_2", "dropped_ids"):
        if key not in parsed or not isinstance(parsed.get(key), list):
            errors.append(f"invalid_or_missing_field:{key}")

    if errors:
        return {
            "errors": errors,
            "missing_ids": sorted(by_id.keys()),
            "tier_3": [],
            "tier_2": [],
            "fallback_items": [],
            "unclassified_items": [],
            "dropped_ids": [],
            "status_by_id": {},
        }

    tier_3: list[dict[str, Any]] = []
    tier_2: list[dict[str, Any]] = []
    fallback_items: list[dict[str, Any]] = []
    unclassified_items: list[dict[str, Any]] = []
    dropped_ids: list[int] = []
    assigned_tier: dict[int, str] = {}

    def _claim_ids(item_obj: dict[str, Any], tier_name: str, idx: int) -> tuple[Optional[int], list[int]]:
        mid = _safe_int(item_obj.get("id"))
        if mid is None or mid not in by_id:
            errors.append(f"{tier_name}[{idx}]:invalid_or_unknown_id:{item_obj.get('id')}")
            return None, []

        raw_merged = item_obj.get("merged_ids")
        merged_list: list[int] = []
        if raw_merged is None:
            merged_list = [mid]
        elif not isinstance(raw_merged, list):
            errors.append(f"{tier_name}[{idx}]:merged_ids_not_list")
            return None, []
        else:
            seen_local: set[int] = set()
            for raw_extra in raw_merged:
                extra_id = _safe_int(raw_extra)
                if extra_id is None or extra_id not in by_id:
                    errors.append(f"{tier_name}[{idx}]:unknown_merged_id:{raw_extra}")
                    continue
                if extra_id in seen_local:
                    errors.append(f"{tier_name}[{idx}]:duplicate_merged_id:{extra_id}")
                    continue
                seen_local.add(extra_id)
                merged_list.append(extra_id)
            if mid not in seen_local:
                merged_list.insert(0, mid)

        for cid in merged_list:
            if cid in assigned_tier:
                errors.append(
                    f"{tier_name}[{idx}]:duplicate_coverage_id:{cid}(already_in_{assigned_tier[cid]})"
                )
            else:
                assigned_tier[cid] = tier_name
        return mid, merged_list

    for idx, item in enumerate(parsed["tier_3"]):
        if not isinstance(item, dict):
            errors.append(f"tier_3[{idx}]:item_not_dict")
            continue
        mid, merged_list = _claim_ids(item, "tier_3", idx)
        if mid is None:
            continue
        src = by_id[mid]
        group_name = str(item.get("group_name") or src["group_name"] or "").strip()
        sender = str(item.get("sender") or src["sender"] or "").strip()
        deadline = str(item.get("deadline") or "").strip()
        action = str(item.get("action") or item.get("summary") or "").strip()
        summary = str(item.get("summary") or item.get("action") or "").strip()
        attachment = str(item.get("attachment") or "").strip()
        if not group_name:
            errors.append(f"tier_3[{idx}]:empty_group_name")
        if not action:
            errors.append(f"tier_3[{idx}]:empty_action")
        tier_3.append(
            {
                "id": mid,
                "merged_ids": merged_list,
                "group_name": group_name,
                "sender": sender,
                "deadline": deadline,
                "action": action,
                "attachment": attachment,
                "summary": summary,
            }
        )

    for idx, item in enumerate(parsed["tier_2"]):
        if not isinstance(item, dict):
            errors.append(f"tier_2[{idx}]:item_not_dict")
            continue
        mid, merged_list = _claim_ids(item, "tier_2", idx)
        if mid is None:
            continue
        src = by_id[mid]
        group_name = str(item.get("group_name") or src["group_name"] or "").strip()
        sender = str(item.get("sender") or src["sender"] or "").strip()
        deadline = str(item.get("deadline") or "").strip()
        action = str(item.get("action") or "").strip()
        attachment = str(item.get("attachment") or "").strip()
        category = str(item.get("category") or "").strip().lower()
        if category not in {"todo", "optional", "expired"}:
            category = ""
        line = str(item.get("line") or "").strip()
        if not action and line:
            action = line
        if not group_name:
            errors.append(f"tier_2[{idx}]:empty_group_name")
        if not action:
            errors.append(f"tier_2[{idx}]:empty_action")
        tier_2.append(
            {
                "id": mid,
                "merged_ids": merged_list,
                "category": category,
                "group_name": group_name,
                "sender": sender,
                "deadline": deadline,
                "action": action,
                "attachment": attachment,
                "line": line,
            }
        )

    for idx, raw_id in enumerate(parsed["dropped_ids"]):
        mid = _safe_int(raw_id)
        if mid is None or mid not in by_id:
            errors.append(f"dropped_ids[{idx}]:unknown_id:{raw_id}")
            continue
        if mid in assigned_tier:
            errors.append(f"dropped_ids[{idx}]:duplicate_id:{mid}(already_in_{assigned_tier[mid]})")
            continue
        row = by_id[mid]
        if row["never_drop"] == 1:
            # Hard invariant: LLM has no veto power to silently drop never_drop=1 messages
            assigned_tier[mid] = "fallback"
            fallback_items.append(row)
        else:
            assigned_tier[mid] = "dropped"
            dropped_ids.append(mid)

    missing_ids = sorted(set(by_id.keys()) - set(assigned_tier.keys()))
    for mid in missing_ids:
        row = by_id[mid]
        if row["never_drop"] == 1:
            assigned_tier[mid] = "fallback"
            fallback_items.append(row)
        else:
            assigned_tier[mid] = "unclassified"
            unclassified_items.append(row)

    return {
        "errors": errors,
        "missing_ids": missing_ids,
        "tier_3": tier_3,
        "tier_2": tier_2,
        "fallback_items": fallback_items,
        "unclassified_items": unclassified_items,
        "dropped_ids": dropped_ids,
        "status_by_id": assigned_tier,
    }


def _chunk_messages(
    row_dicts: list[dict[str, Any]],
    max_items: Optional[int] = None,
    max_chars: Optional[int] = None,
) -> list[list[dict[str, Any]]]:
    """Split unprocessed messages into context-safe chunks by count and character budget."""
    item_limit = max(1, int(max_items or os.getenv("DIGEST_CHUNK_MAX_ITEMS", "40") or "40"))
    char_limit = max(500, int(max_chars or os.getenv("DIGEST_CHUNK_MAX_CHARS", "12000") or "12000"))

    chunks: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []
    cur_chars = 0
    for row in row_dicts:
        est_chars = len(str(row.get("content") or "")) + len(str(row.get("group_name") or "")) + len(str(row.get("sender") or "")) + 120
        if current and (len(current) >= item_limit or cur_chars + est_chars > char_limit):
            chunks.append(current)
            current = []
            cur_chars = 0
        current.append(row)
        cur_chars += est_chars
    if current:
        chunks.append(current)
    return chunks


def _schedule_deferred_digest(run_at: datetime) -> Optional[str]:
    try:
        if scheduler is None:
            return run_at.isoformat()
        job = scheduler.add_job(
            run_daily_digest,
            trigger="date",
            run_date=run_at,
            id=DEFERRED_DIGEST_JOB_ID,
            replace_existing=True,
            misfire_grace_time=300,
        )
        next_run = getattr(job, "next_run_time", None)
        return next_run.isoformat() if next_run else run_at.isoformat()
    except Exception as exc:  # noqa: BLE001
        logger.warning("Failed to schedule deferred digest retry: %s", exc)
        return run_at.isoformat()


def run_daily_digest(force: bool = False) -> dict[str, Any]:
    """Batch process unprocessed messages through LLM with chunking, strict coverage/fail-safe, and transactional outbox."""
    if not _DIGEST_LOCK.acquire(blocking=False):
        return {"status": "skipped", "reason": "digest_already_running", "processed_count": 0}

    try:
        config = load_config()
        now_dt = now_shanghai()
        if config.get("off_peak_only", True) and not force and not is_off_peak_time(config, now_dt):
            next_off_peak = compute_next_off_peak_time(config, now_dt)
            scheduled_at = _schedule_deferred_digest(next_off_peak)
            return {
                "status": "deferred",
                "reason": "peak_pricing_window",
                "current_time": now_dt.strftime("%Y-%m-%d %H:%M"),
                "peak_windows": config.get("peak_windows", []),
                "scheduled_retry_at": scheduled_at,
                "processed_count": 0,
                "hint": "Use ?force=true to override",
            }

        user_email = config.get("user_email", "").strip()
        dida_email = config.get("dida_email", "").strip()
        if not (user_email or dida_email):
            _set_state("last_digest_status", "error:no_recipients_configured", now_dt)
            _set_state("last_digest_at", now_dt.isoformat(), now_dt)
            return {
                "status": "error",
                "reason": "no_recipients_configured",
                "processed_count": 0,
            }

        with closing(get_db_connection()) as conn:
            rows = conn.execute(
                """
                SELECT id, msg_hash, group_name, group_id, sender, sender_id, msg_type, content, ts,
                       ts_epoch, at_me, at_all, is_vip, is_non_text, never_drop
                FROM messages
                WHERE processed = 0
                ORDER BY COALESCE(ts_epoch, 0) ASC, id ASC
                """
            ).fetchall()

        if not rows:
            return {
                "status": "skipped",
                "reason": "no_unprocessed_messages",
                "processed_count": 0,
            }

        row_dicts = [dict(r) for r in rows]
        chunks = _chunk_messages(row_dicts)
        batch_id = f"digest-{now_dt.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:8]}"
        date_label = now_dt.strftime("%Y-%m-%d")
        now_label = now_dt.strftime("%Y-%m-%d %H:%M")
        custom_rules = str(config.get("custom_rules") or "").strip()
        custom_rules_block = (
            f"\n用户补充偏好规则（仅在不违背硬底线兜底与 JSON 格式前提下参考）：\n{custom_rules}\n"
            if custom_rules
            else ""
        )

        system_prompt = (
            "你是一个冷静、客观、极简的微信群消息『情绪脱水』助手。\n"
            "任务：读取以下未处理的微信群消息列表，彻底剥离所有官腔、感叹号、情绪化施压、威胁催促和寒暄废话，"
            "将其分级压缩为纯客观信息 JSON。\n"
            "分级标准：\n"
            "1. tier_3（高风险/越界/强制/单独@我）：涉及违纪处分通报、强制全员签字、必须本人到场或明确点名 @我(at_me=true) 的硬性要求。\n"
            "2. tier_2（普通事务通知/待办）：输出结构化字段——category 取值为 \"todo\"（近期必做/重要通知）、\"optional\"（自愿/参考）或 \"expired\"（已过时间）；deadline 填具体截止时间（无截止填 \"\"）；action 写一句话纯客观动作指令（禁止在 action 里重复写群名、发送人或「无附件」）；attachment 仅在有文件/图片/视频/链接/压缩包时填写，无附件填 \"\"。\n"
            "3. dropped_ids（纯噪音水群）：如'收到'、'谢谢老师'、拍一拍、寒暄祝福、表情包闲聊等无实质任务信息消息的 id 列表。\n"
            "重要判别与覆盖性硬规则：\n"
            "- 时间感知与已过期降级：请严格对照输入中的「当前汇总时间」判断每条通知的时效。若某活动或截止时间明显早于当前汇总时间且无事后补交或追责风险，严禁放入 tier_3，请放入 tier_2 且设 category=\"expired\"；仅当逾期仍有追责/违纪/需尽快补办时保留高优。\n"
            "- 必做优先与可选区分：在 tier_2 中，将「全员必做 / 涉及考试、学分、成绩、填表、提交材料或证件」的硬性待办设 category=\"todo\" 排在前面；将「自愿参加 / 有需要可去 / 纯参考」的软性通知设 category=\"optional\" 排在后面（可在 action 开头加「（可选）」）。\n"
            "- 输入的每一条消息 id 必须且只能出现在 tier_3、tier_2（含 merged_ids）或 dropped_ids 三者之一中，严禁遗漏、严禁重复、严禁捏造不存在的 id。\n"
            "- 群聊中常有人滥用 @所有人（at_all=true），@所有人 与普通消息同等看待，仅看正文客观内容：若只是寒暄/废话/无明确动作，照常放入 dropped_ids；若确有事务待办，按客观程度放入 tier_2 或 tier_3。\n"
            "- 同群同一发送人对同一件事的连续补充或更正，请合并成 1 条放在 tier_2（或 tier_3），并在该条目里附上 `\"merged_ids\": [相关id列表]`，不要拆成两条重复待办！\n"
            "- 注意：不要遗漏关键人(is_vip=true)、非纯文本(is_non_text=true)或单独 @我(at_me=true) 的重要消息。\n"
            f"{custom_rules_block}"
            "必须只输出严格 JSON 对象，格式如下：\n"
            "{\n"
            '  "tier_3": [{"id": 1, "merged_ids": [1], "group_name": "...", "sender": "...", "deadline": "...", "action": "...", "attachment": "...", "summary": "..."}],\n'
            '  "tier_2": [{"id": 2, "merged_ids": [2, 3], "category": "todo", "group_name": "...", "sender": "...", "deadline": "2026-12-11 08:00", "action": "一句客观动作指令", "attachment": ""}],\n'
            '  "dropped_ids": [4, 5]\n'
            "}"
        )

        all_tier_3: list[dict[str, Any]] = []
        all_tier_2: list[dict[str, Any]] = []
        all_fallback: list[dict[str, Any]] = []
        all_unclassified: list[dict[str, Any]] = []
        all_dropped: list[int] = []
        status_by_id: dict[int, str] = {}
        failsafe_reasons: list[str] = []
        failsafe_never_drop: list[dict[str, Any]] = []
        deferred_ordinary_count = 0

        for chunk in chunks:
            by_id = {r["id"]: r for r in chunk}
            formatted_msgs = [
                {
                    "id": r["id"],
                    "group_name": r["group_name"],
                    "sender": r["sender"],
                    "msg_type": r["msg_type"],
                    "ts": r["ts"],
                    "at_me": bool(r["at_me"]),
                    "at_all": bool(r.get("at_all", 0)),
                    "is_vip": bool(r["is_vip"]),
                    "is_non_text": bool(r["is_non_text"]),
                    "content": r["content"],
                }
                for r in chunk
            ]
            base_user_prompt = (
                f"当前汇总时间（北京时间）：{now_label}\n\n"
                "待处理消息列表：\n"
                + json.dumps(formatted_msgs, ensure_ascii=False, indent=2)
            )

            validation: Optional[dict[str, Any]] = None
            last_llm_error = ""
            retry_hint = ""
            for _attempt in range(2):
                prompt_to_send = (
                    base_user_prompt
                    if not retry_hint
                    else f"{base_user_prompt}\n\n[系统校验修正要求] 上次输出不完整或有错误：{retry_hint}。请重新完整输出覆盖所有输入 id 的合法 JSON。"
                )
                try:
                    parsed = call_llm_json(system_prompt, prompt_to_send)
                except Exception as exc:  # noqa: BLE001
                    last_llm_error = str(exc)
                    retry_hint = f"调用失败({last_llm_error[:120]})"
                    validation = None
                    continue

                validation = validate_digest_classification(parsed, by_id)
                if not validation["errors"] and not validation["missing_ids"]:
                    break
                if validation["errors"]:
                    retry_hint = "; ".join(validation["errors"][:5])
                elif validation["missing_ids"]:
                    retry_hint = f"遗漏了消息 id: {validation['missing_ids']}"

            if validation is None or validation["errors"]:
                reason = (
                    "; ".join(validation["errors"][:5])
                    if (validation is not None and validation["errors"])
                    else (last_llm_error or "llm_unavailable")
                )
                failsafe_reasons.append(reason)
                for row in chunk:
                    if row["never_drop"] == 1:
                        failsafe_never_drop.append(row)
                        all_fallback.append(row)
                        status_by_id[row["id"]] = "failsafe"
                    else:
                        deferred_ordinary_count += 1
            else:
                all_tier_3.extend(validation["tier_3"])
                all_tier_2.extend(validation["tier_2"])
                all_fallback.extend(validation["fallback_items"])
                all_unclassified.extend(validation["unclassified_items"])
                all_dropped.extend(validation["dropped_ids"])
                status_by_id.update(validation["status_by_id"])

        is_degraded = bool(failsafe_reasons)
        failsafe_reason_str = "; ".join(failsafe_reasons[:3])
        enqueued = 0

        if status_by_id:
            with closing(get_db_connection()) as conn:
                with conn:
                    if user_email:
                        digest_html = _render_digest_html(
                            date_label=date_label,
                            total_count=len(status_by_id),
                            tier_3=all_tier_3,
                            tier_2=all_tier_2,
                            fallback_items=all_fallback,
                            dropped_ids=all_dropped,
                            unclassified_items=all_unclassified,
                            failsafe_reason=failsafe_reason_str if is_degraded else "",
                        )
                        if is_degraded and not all_tier_3 and not all_tier_2:
                            subject = f"[模型降级兜底] 微信群消息 {date_label} (兜底:{len(all_fallback)})"
                        else:
                            sub_extra = f" 未分类:{len(all_unclassified)}" if all_unclassified else ""
                            prefix = "[部分降级] " if is_degraded else ""
                            subject = (
                                f"{prefix}微信群脱水日报 {date_label} "
                                f"(三级:{len(all_tier_3)} 二级:{len(all_tier_2)} 兜底:{len(all_fallback)}{sub_extra})"
                            )
                        if _enqueue_outbox_item(
                            conn,
                            idempotency_key=f"{batch_id}:email_digest:{user_email}",
                            channel="email_digest",
                            recipient=user_email,
                            subject=subject,
                            body=digest_html,
                            subtype="html",
                            digest_batch_id=batch_id,
                        ):
                            enqueued += 1

                    if dida_email:
                        for item in all_tier_3 + all_tier_2:
                            dida_subject = _format_dida_subject(
                                item.get("deadline", ""),
                                item.get("action", ""),
                                item.get("group_name", ""),
                            )
                            dida_body = (
                                f"群名: {item.get('group_name', '')}\n"
                                f"发送人: {item.get('sender', '')}\n"
                                f"截止时间: {item.get('deadline', '') or '无'}\n"
                                f"具体动作: {item.get('action', '')}\n"
                                f"文件/链接: {item.get('attachment', '') or '无'}\n"
                            )
                            if _enqueue_outbox_item(
                                conn,
                                idempotency_key=f"{batch_id}:dida_task:{item.get('id')}:{dida_email}",
                                channel="dida_task",
                                recipient=dida_email,
                                subject=dida_subject,
                                body=dida_body,
                                subtype="plain",
                                message_id=item.get("id"),
                                digest_batch_id=batch_id,
                            ):
                                enqueued += 1
                        for row in failsafe_never_drop:
                            dida_sub = _format_dida_subject(
                                "",
                                f"[模型降级核对] {row['content'][:60]}",
                                row["group_name"],
                            )
                            dida_body = (
                                f"群名: {row['group_name']}\n"
                                f"发送人: {row['sender']}\n"
                                f"降级原因: {failsafe_reason_str}\n"
                                f"截断原文: {row['content'][:240]}\n"
                            )
                            if _enqueue_outbox_item(
                                conn,
                                idempotency_key=f"{batch_id}:failsafe_dida:{row['id']}:{dida_email}",
                                channel="dida_task",
                                recipient=dida_email,
                                subject=dida_sub,
                                body=dida_body,
                                subtype="plain",
                                message_id=row["id"],
                                digest_batch_id=batch_id,
                            ):
                                enqueued += 1

                    for mid, cstatus in status_by_id.items():
                        conn.execute(
                            """
                            UPDATE messages
                            SET processed = 1, classification_status = ?, digest_batch_id = ?
                            WHERE id = ?
                            """,
                            (cstatus, batch_id, mid),
                        )

            delivery = process_delivery_outbox()
        else:
            delivery = {"sent": 0, "failed_retryable": 0, "failed_permanent": 0, "errors": []}

        final_status = "degraded_failsafe" if is_degraded else "ok"
        _set_state("last_digest_status", final_status, now_dt)
        _set_state("last_digest_at", now_dt.isoformat(), now_dt)

        res_payload: dict[str, Any] = {
            "status": final_status,
            "digest_batch_id": batch_id,
            "chunks_count": len(chunks),
            "processed_count": len(status_by_id),
            "deferred_unprocessed_count": deferred_ordinary_count,
            "tier_3": all_tier_3,
            "tier_2": all_tier_2,
            "fallback_items": [
                {
                    "id": r["id"],
                    "group_name": r["group_name"],
                    "sender": r["sender"],
                    "content": r["content"],
                }
                for r in all_fallback
            ],
            "unclassified_items": [
                {
                    "id": r["id"],
                    "group_name": r["group_name"],
                    "sender": r["sender"],
                    "content": r["content"],
                }
                for r in all_unclassified
            ],
            "dropped_ids": all_dropped,
            "outbox_enqueued": enqueued,
            "emails_sent": int(delivery.get("sent", 0)),
            "delivery": delivery,
        }
        if is_degraded:
            res_payload["reason"] = failsafe_reason_str
        return res_payload
    finally:
        _DIGEST_LOCK.release()


def _get_heartbeat_timeout_sec() -> int:
    return max(60, int(os.getenv("HEARTBEAT_TIMEOUT_SEC", "1200") or "1200"))


def _get_watchdog_repeat_sec() -> int:
    raw = os.getenv("WATCHDOG_REPEAT_SEC", "0").strip()
    if not raw:
        return 0
    val = int(raw)
    return 0 if val <= 0 else max(300, val)


def _is_in_quiet_hours(dt: datetime, quiet_window: Union[str, list[str]]) -> bool:
    """Return True when Asia/Shanghai time falls inside any configured quiet window."""
    windows = _split_csv_list(quiet_window)
    if not windows:
        return False
    current = dt.replace(tzinfo=SHANGHAI_TZ) if dt.tzinfo is None else dt.astimezone(SHANGHAI_TZ)
    cur_min = current.hour * 60 + current.minute
    for win in windows:
        match = PEAK_WINDOW_RE.match(win)
        if not match:
            continue
        start = int(match.group(1)) * 60 + int(match.group(2))
        end = int(match.group(3)) * 60 + int(match.group(4))
        if start < end and start <= cur_min < end:
            return True
        if start > end and (cur_min >= start or cur_min < end):
            return True
    return False


def _format_offline_duration(mins: int) -> str:
    if mins < 60:
        return f"{mins} 分钟"
    hours, rem = divmod(mins, 60)
    if rem == 0:
        return f"{hours} 小时"
    return f"{hours} 小时 {rem} 分钟"


def check_collector_watchdog(now: Optional[datetime] = None) -> dict[str, Any]:
    """Monitor collector heartbeat staleness and send edge-triggered offline/recovery email alerts."""
    current_dt = now or now_shanghai()
    timeout_sec = _get_heartbeat_timeout_sec()
    repeat_sec = _get_watchdog_repeat_sec()

    last_hb_raw = _get_state("last_heartbeat_at")
    if not last_hb_raw:
        return {"status": "no_heartbeat_yet", "alert_sent": False}

    try:
        last_hb_dt = datetime.fromisoformat(last_hb_raw)
        if last_hb_dt.tzinfo is None:
            last_hb_dt = last_hb_dt.replace(tzinfo=SHANGHAI_TZ)
    except ValueError:
        return {"status": "invalid_heartbeat_ts", "alert_sent": False}

    age_sec = (current_dt - last_hb_dt).total_seconds()
    alerted_raw = _get_state("watchdog_alerted_at")
    cfg = load_config()
    quiet_hours = cfg.get("watchdog_quiet_hours", [])
    in_quiet = _is_in_quiet_hours(current_dt, quiet_hours)
    user_email = cfg.get("user_email", "").strip()

    if age_sec > timeout_sec:
        if alerted_raw:
            if repeat_sec <= 0:
                return {"status": "offline_cooldown", "age_sec": int(age_sec), "alert_sent": False}
            try:
                alerted_dt = datetime.fromisoformat(alerted_raw)
                if alerted_dt.tzinfo is None:
                    alerted_dt = alerted_dt.replace(tzinfo=SHANGHAI_TZ)
                if (current_dt - alerted_dt).total_seconds() < repeat_sec:
                    return {"status": "offline_cooldown", "age_sec": int(age_sec), "alert_sent": False}
            except ValueError:
                pass

        if in_quiet:
            return {"status": "offline_quiet_hours", "age_sec": int(age_sec), "alert_sent": False}

        if user_email:
            mins = int(age_sec // 60)
            dur_text = _format_offline_duration(mins)
            key = f"watchdog:offline:{current_dt.strftime('%Y%m%d%H%M')}"
            body = (
                f"采集端心跳已超时 {dur_text}（上次心跳：{last_hb_raw}）。\n"
                "防火墙当前可能已离线，请临时手动查看微信群，并检查本地采集进程与 SSH 隧道状态。\n"
            )
            with closing(get_db_connection()) as conn:
                with conn:
                    _enqueue_outbox_item(
                        conn,
                        idempotency_key=key,
                        channel="watchdog_alert",
                        recipient=user_email,
                        subject=f"【防火墙离线告警】采集端已失联 {dur_text}，请临时手动看群",
                        body=body,
                        subtype="plain",
                        now=current_dt,
                    )
            _set_state("watchdog_alerted_at", current_dt.isoformat(), current_dt)
            delivery = process_delivery_outbox(now=current_dt)
            return {
                "status": "offline_alerted",
                "age_sec": int(age_sec),
                "alert_sent": int(delivery.get("sent", 0)) > 0,
                "delivery": delivery,
            }
        return {"status": "offline_cooldown", "age_sec": int(age_sec), "alert_sent": False}

    # Collector is online; clear outage lock and send recovery notice if previously alerted
    if alerted_raw:
        _delete_state("watchdog_alerted_at")
        if in_quiet:
            return {"status": "recovered_quiet_hours", "age_sec": int(age_sec), "alert_sent": False}
        if user_email:
            key = f"watchdog:recovery:{current_dt.strftime('%Y%m%d%H%M')}"
            body = f"采集端心跳已恢复正常（最新心跳：{last_hb_raw}）。\n"
            with closing(get_db_connection()) as conn:
                with conn:
                    _enqueue_outbox_item(
                        conn,
                        idempotency_key=key,
                        channel="watchdog_alert",
                        recipient=user_email,
                        subject="【防火墙恢复】采集端心跳已恢复正常",
                        body=body,
                        subtype="plain",
                        now=current_dt,
                    )
            delivery = process_delivery_outbox(now=current_dt)
            return {
                "status": "recovered",
                "age_sec": int(age_sec),
                "alert_sent": int(delivery.get("sent", 0)) > 0,
            }
    return {"status": "online", "age_sec": int(age_sec), "alert_sent": False}


scheduler = BackgroundScheduler(timezone=SHANGHAI_TZ)


def reschedule_daily_digest(digest_times: Union[str, list[str]]) -> Optional[str]:
    times_list = [digest_times] if isinstance(digest_times, str) else list(digest_times)
    if not times_list:
        raise ValueError("digest_times cannot be empty")
    parsed_times: list[tuple[int, int]] = []
    for t_str in times_list:
        match = DIGEST_TIME_RE.match(str(t_str).strip())
        if not match:
            raise ValueError(f"digest_time '{t_str}' must be in HH:MM 24-hour format")
        parsed_times.append((int(match.group(1)), int(match.group(2))))

    # Remove stale extra window jobs if count shrank
    for idx in range(len(parsed_times), 12):
        extra_id = f"{DAILY_DIGEST_JOB_ID}_{idx}"
        if scheduler.get_job(extra_id) is not None and hasattr(scheduler, "remove_job"):
            scheduler.remove_job(extra_id)

    next_runs: list[str] = []
    for idx, (hour, minute) in enumerate(parsed_times):
        job_id = DAILY_DIGEST_JOB_ID if idx == 0 else f"{DAILY_DIGEST_JOB_ID}_{idx}"
        trigger = CronTrigger(hour=hour, minute=minute, timezone=SHANGHAI_TZ)
        existing = scheduler.get_job(job_id)
        if existing is not None:
            job = scheduler.reschedule_job(job_id, trigger=trigger)
        else:
            job = scheduler.add_job(
                run_daily_digest,
                trigger=trigger,
                id=job_id,
                replace_existing=True,
                misfire_grace_time=300,
                coalesce=True,
            )
        nr = getattr(job, "next_run_time", None)
        if nr is not None:
            next_runs.append(nr.isoformat())
    return min(next_runs) if next_runs else None


def start_background_jobs(cfg: dict[str, Any]) -> None:
    reschedule_daily_digest(cfg.get("digest_times") or [cfg["digest_time"]])
    if scheduler.get_job(OUTBOX_WORKER_JOB_ID) is None:
        scheduler.add_job(
            process_delivery_outbox,
            trigger="interval",
            seconds=60,
            id=OUTBOX_WORKER_JOB_ID,
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )
    if scheduler.get_job(WATCHDOG_JOB_ID) is None:
        scheduler.add_job(
            check_collector_watchdog,
            trigger="interval",
            seconds=300,
            id=WATCHDOG_JOB_ID,
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global scheduler
    ensure_data_dirs()
    init_db()
    cfg = load_config()
    if not scheduler.running:
        scheduler = BackgroundScheduler(timezone=SHANGHAI_TZ)
        scheduler.start()
    start_background_jobs(cfg)
    try:
        yield
    finally:
        if scheduler.running:
            scheduler.shutdown(wait=False)


app = FastAPI(title="WeChat Group Dehydration Firewall", lifespan=lifespan)


class IngestMessage(BaseModel):
    group_name: str
    group_id: str = ""
    sender: str
    sender_id: str = ""
    msg_type: str = "text"
    content: str = ""
    ts: Union[int, float, str]
    message_server_id: Optional[Union[int, str]] = None
    local_id: Optional[int] = None
    shard_name: str = ""
    at_me: bool = False
    at_all: bool = False


class ConfigUpdate(BaseModel):
    watched_groups: Optional[Union[list[str], str]] = None
    vip_senders: Optional[Union[list[str], str]] = None
    high_risk_kw: Optional[Union[list[str], str]] = None
    urgent_kw: Optional[Union[list[str], str]] = None
    digest_time: Optional[str] = Field(default=None)
    digest_times: Optional[Union[list[str], str]] = None
    off_peak_only: Optional[bool] = None
    peak_windows: Optional[Union[list[str], str]] = None
    peak_weekdays_only: Optional[bool] = None
    watchdog_quiet_hours: Optional[Union[list[str], str]] = None
    custom_rules: Optional[str] = None
    user_email: Optional[str] = None
    dida_email: Optional[str] = None


class HeartbeatPayload(BaseModel):
    collector_host: str = ""
    matched_groups: int = 0
    collected_count: int = 0
    status: str = "ok"
    last_error: str = ""


class AdminLoginPayload(BaseModel):
    token: str


def _collect_system_status(now: Optional[datetime] = None) -> dict[str, Any]:
    current_dt = now or now_shanghai()
    db_ok = False
    unprocessed_count = 0
    outbox_pending = 0
    outbox_failed = 0
    try:
        with closing(get_db_connection()) as conn:
            conn.execute("SELECT 1").fetchone()
            unprocessed_count = int(
                conn.execute("SELECT COUNT(*) FROM messages WHERE processed = 0").fetchone()[0]
            )
            outbox_pending = int(
                conn.execute("SELECT COUNT(*) FROM delivery_outbox WHERE status = 'pending'").fetchone()[0]
            )
            outbox_failed = int(
                conn.execute("SELECT COUNT(*) FROM delivery_outbox WHERE status = 'failed'").fetchone()[0]
            )
        db_ok = True
    except Exception:
        db_ok = False

    sched_ok = bool(scheduler and scheduler.running)
    llm_cfg = resolve_llm_settings()
    llm_configured = bool(llm_cfg.get("api_key"))
    smtp_configured = all(
        os.getenv(k, "").strip() for k in ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASS")
    )

    last_hb_raw = _get_state("last_heartbeat_at")
    hb_timeout_sec = _get_heartbeat_timeout_sec()
    collector_online: Optional[bool] = None
    heartbeat_age_sec: Optional[int] = None
    if last_hb_raw:
        try:
            hb_dt = datetime.fromisoformat(last_hb_raw)
            if hb_dt.tzinfo is None:
                hb_dt = hb_dt.replace(tzinfo=SHANGHAI_TZ)
            heartbeat_age_sec = int((current_dt - hb_dt).total_seconds())
            collector_online = heartbeat_age_sec <= hb_timeout_sec
        except ValueError:
            collector_online = False

    healthy = db_ok and sched_ok and (collector_online is not False) and outbox_failed == 0
    return {
        "status": "ok" if healthy else "degraded",
        "healthy": healthy,
        "db_ok": db_ok,
        "scheduler_running": sched_ok,
        "llm_configured": llm_configured,
        "smtp_configured": smtp_configured,
        "collector_online": collector_online,
        "last_heartbeat_at": last_hb_raw,
        "heartbeat_age_sec": heartbeat_age_sec,
        "last_ingest_at": _get_state("last_ingest_at"),
        "last_digest_status": _get_state("last_digest_status"),
        "last_digest_at": _get_state("last_digest_at"),
        "unprocessed_count": unprocessed_count,
        "outbox_pending_count": outbox_pending,
        "outbox_failed_count": outbox_failed,
    }


@app.get("/health/live")
def health_live() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/health/ready")
def health_ready() -> JSONResponse:
    st = _collect_system_status()
    ready = bool(st["db_ok"] and st["scheduler_running"])
    return JSONResponse(
        status_code=200 if ready else 503,
        content={
            "status": "ok" if ready else "unhealthy",
            "db_ok": st["db_ok"],
            "scheduler_running": st["scheduler_running"],
            "llm_configured": st["llm_configured"],
            "smtp_configured": st["smtp_configured"],
        },
    )


@app.get("/health")
def health() -> JSONResponse:
    return health_ready()


@app.post("/api/heartbeat")
def record_heartbeat(
    payload: HeartbeatPayload,
    _token: str = Depends(verify_token),
) -> dict[str, Any]:
    now_dt = now_shanghai()
    _set_state("last_heartbeat_at", now_dt.isoformat(), now_dt)
    _set_state(
        "collector_heartbeat_json",
        {
            "collector_host": payload.collector_host[:120],
            "matched_groups": payload.matched_groups,
            "collected_count": payload.collected_count,
            "status": payload.status[:60],
            "last_error": payload.last_error[:300],
            "at": now_dt.isoformat(),
        },
        now_dt,
    )
    wd = check_collector_watchdog(now=now_dt)
    return {"status": "ok", "recorded_at": now_dt.isoformat(), "watchdog": wd}


@app.get("/status")
def system_status(_admin: str = Depends(verify_admin)) -> JSONResponse:
    st = _collect_system_status()
    return JSONResponse(content=st, headers={"Cache-Control": "no-store"})


def _matches_vip_sender(sender: str, sender_id: str, vip_rules: list[str]) -> bool:
    """Match VIP sender by exact case-insensitive sender_id or display-name keyword fallback."""
    sid_lower = sender_id.strip().lower()
    sender_lower = sender.lower()
    for rule in vip_rules:
        r = rule.strip().lower()
        if not r:
            continue
        if sid_lower and sid_lower == r:
            return True
        if sender_lower and r in sender_lower:
            return True
    return False


@app.post("/ingest")
def ingest_messages(
    items: list[IngestMessage],
    _token: str = Depends(verify_token),
) -> dict[str, Any]:
    if len(items) > MAX_INGEST_BATCH_SIZE:
        raise HTTPException(
            status_code=413,
            detail=f"Batch too large: {len(items)} items (max {MAX_INGEST_BATCH_SIZE})",
        )
    for idx, item in enumerate(items):
        if len(item.content) > MAX_CONTENT_LENGTH:
            raise HTTPException(
                status_code=422,
                detail=f"Item {idx} content exceeds max length ({MAX_CONTENT_LENGTH})",
            )

    config = load_config()
    vip_senders = [s.lower() for s in config["vip_senders"] if s.strip()]
    high_risk_kw = [k.strip() for k in config["high_risk_kw"] if k.strip()]
    urgent_kw = [k.strip() for k in config["urgent_kw"] if k.strip()]
    custom_rules = str(config.get("custom_rules") or "").strip()
    max_age_sec = _get_instant_alert_max_age_sec()
    now_epoch = now_shanghai().timestamp()

    inserted = 0
    duplicates = 0
    evidence_saved = 0
    urgent_alerts_sent = 0
    errors: list[str] = []

    with closing(get_db_connection()) as conn:
        for item in items:
            ts_str = str(item.ts)
            ts_epoch = _parse_ts_epoch(ts_str)
            group_id_clean = (item.group_id or "").strip()
            sender_id_clean = (item.sender_id or "").strip()
            shard_clean = (item.shard_name or "").strip()
            srv_id_clean = (
                str(item.message_server_id).strip()
                if item.message_server_id is not None and str(item.message_server_id).strip() not in {"", "0"}
                else ""
            )
            group_key = group_id_clean or item.group_name.strip()
            sender_key = sender_id_clean or item.sender.strip()

            at_me_int = 1 if item.at_me else 0
            at_all_int = 1 if (item.at_all or "@所有人" in item.content) else 0

            external_msg_key: Optional[str] = None
            if srv_id_clean:
                external_msg_key = f"srv:{group_key}:{srv_id_clean}"
            elif shard_clean and item.local_id is not None:
                external_msg_key = f"loc:{group_key}:{shard_clean}:{item.local_id}"

            if external_msg_key:
                msg_hash = hashlib.sha256(external_msg_key.encode("utf-8")).hexdigest()
            else:
                raw_sig = (
                    f"{group_key}|{item.msg_type.strip().lower()}|{sender_key}|"
                    f"{ts_str}|{at_me_int}|{at_all_int}|{item.content}"
                )
                msg_hash = hashlib.sha256(raw_sig.encode("utf-8")).hexdigest()

            content_lower = item.content.lower()

            is_vip = 1 if _matches_vip_sender(item.sender, sender_id_clean, vip_senders) else 0
            is_non_text = (
                1
                if (
                    item.msg_type.strip().lower() in NON_TEXT_TYPES
                    or NON_TEXT_RE.search(item.content) is not None
                )
                else 0
            )
            never_drop = 1 if (is_vip or is_non_text or at_me_int) else 0

            matched_high_risk = [kw for kw in high_risk_kw if kw.lower() in content_lower]
            matched_urgent = [kw for kw in urgent_kw if kw.lower() in content_lower]

            with conn:
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO messages (
                        msg_hash, group_name, group_id, sender, sender_id, msg_type,
                        content, ts, ts_epoch, message_server_id, local_id, shard_name,
                        external_msg_key, at_me, at_all, is_vip, is_non_text, never_drop, processed
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (
                        msg_hash,
                        item.group_name,
                        group_id_clean,
                        item.sender,
                        sender_id_clean,
                        item.msg_type,
                        item.content,
                        ts_str,
                        ts_epoch,
                        srv_id_clean,
                        item.local_id,
                        shard_clean,
                        external_msg_key,
                        at_me_int,
                        at_all_int,
                        is_vip,
                        is_non_text,
                        never_drop,
                    ),
                )

            if cur.rowcount == 0:
                duplicates += 1
                continue

            inserted += 1
            msg_row_id = cur.lastrowid or 0
            msg_record = {
                "recorded_at": now_shanghai().isoformat(),
                "msg_hash": msg_hash,
                "group_name": item.group_name,
                "group_id": group_id_clean,
                "sender": item.sender,
                "sender_id": sender_id_clean,
                "msg_type": item.msg_type,
                "content": item.content,
                "ts": ts_str,
                "message_server_id": srv_id_clean,
                "local_id": item.local_id,
                "shard_name": shard_clean,
                "at_me": bool(at_me_int),
                "at_all": bool(at_all_int),
                "is_vip": bool(is_vip),
                "is_non_text": bool(is_non_text),
                "never_drop": bool(never_drop),
                "matched_high_risk_kw": matched_high_risk,
            }

            if is_vip or at_me_int or matched_high_risk:
                _append_evidence(msg_record)
                evidence_saved += 1

            # @me / VIP + urgent_kw always check (with fail-safe); @all + urgent_kw + action cue also LLM-verified (no fail-safe).
            # Skip instant alerts for stale backfilled messages (> INSTANT_ALERT_MAX_AGE_SEC).
            direct_instant_eligible = bool((at_me_int or is_vip) and matched_urgent)
            at_all_instant_eligible = bool(
                (not direct_instant_eligible)
                and at_all_int
                and matched_urgent
                and any(kw in content_lower for kw in AT_ALL_ACTION_KW)
            )
            if direct_instant_eligible or at_all_instant_eligible:
                is_stale_for_instant = bool(
                    max_age_sec > 0
                    and ts_epoch is not None
                    and (now_epoch - ts_epoch) > max_age_sec
                )
                if is_stale_for_instant:
                    logger.info(
                        "Skipping instant alert for stale message id=%d (age=%ds > max=%ds)",
                        msg_row_id,
                        int(now_epoch - ts_epoch),
                        max_age_sec,
                    )
                    continue
                try:
                    all_ctx = _fetch_recent_group_context(
                        conn,
                        item.group_name,
                        msg_row_id,
                        ts_str,
                        limit=10,
                        max_age_sec=1800,
                        group_id=group_id_clean,
                    )
                    ctx_stage1 = all_ctx[-3:]
                    can_expand = len(all_ctx) > len(ctx_stage1)
                    verdict = _verify_instant_tier3(
                        msg_record,
                        matched_urgent,
                        context_rows=ctx_stage1,
                        allow_more_context=can_expand,
                        custom_rules=custom_rules,
                    )
                    if can_expand and bool(verdict.get("needs_more_context")):
                        verdict = _verify_instant_tier3(
                            msg_record,
                            matched_urgent,
                            context_rows=all_ctx,
                            allow_more_context=False,
                            custom_rules=custom_rules,
                        )
                    if bool(verdict.get("is_urgent_tier3")):
                        urgent_alerts_sent += _send_instant_urgent_alert(
                            config, msg_record, verdict, message_id=msg_row_id
                        )
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Instant Tier-3 check/alert failed: %s", exc)
                    errors.append(f"instant_alert_error: {exc}")
                    if direct_instant_eligible and "no_recipients_configured" not in str(exc):
                        # Fail-Safe: LLM failure on VIP/@me + urgent_kw must push truncated raw text instead of dropping
                        try:
                            fs_verdict = {
                                "deadline": "需人工核对",
                                "action": item.content[:80],
                                "reason": f"LLM复核失败触发故障安全降级: {str(exc)[:120]}",
                            }
                            urgent_alerts_sent += _send_instant_urgent_alert(
                                config,
                                msg_record,
                                fs_verdict,
                                message_id=msg_row_id,
                                failsafe=True,
                            )
                        except Exception as fs_exc:  # noqa: BLE001
                            logger.warning("Instant Tier-3 fail-safe alert failed: %s", fs_exc)
                            errors.append(f"instant_failsafe_error: {fs_exc}")

    _set_state("last_ingest_at", now_shanghai().isoformat())
    return {
        "status": "ok",
        "received": len(items),
        "inserted": inserted,
        "duplicates": duplicates,
        "evidence_saved": evidence_saved,
        "urgent_alerts_sent": urgent_alerts_sent,
        "errors": errors,
    }


@app.post("/digest/run")
def trigger_digest(
    force: bool = Query(default=False),
    _admin: str = Depends(verify_admin),
) -> JSONResponse:
    return JSONResponse(content=run_daily_digest(force=force), headers={"Cache-Control": "no-store"})


@app.get("/api/groups")
def get_watched_groups(_token: str = Depends(verify_token)) -> dict[str, Any]:
    cfg = load_config()
    return {"watched_groups": cfg["watched_groups"]}


@app.post("/api/config")
def update_config(
    payload: ConfigUpdate,
    _admin: str = Depends(verify_admin),
) -> JSONResponse:
    current = load_config()
    incoming = (
        payload.model_dump(exclude_none=True)
        if hasattr(payload, "model_dump")
        else payload.dict(exclude_none=True)
    )
    if "digest_time" in incoming and "digest_times" not in incoming:
        incoming["digest_times"] = [str(incoming["digest_time"]).strip()]
    merged = {**current, **incoming}
    if not (str(merged.get("user_email") or "").strip() or str(merged.get("dida_email") or "").strip()):
        raise HTTPException(
            status_code=422,
            detail="At least one recipient channel (user_email or dida_email) must be configured",
        )
    try:
        saved = save_config(merged)
        next_run = reschedule_daily_digest(saved["digest_times"])
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return JSONResponse(
        content={
            "status": "ok",
            "config": saved,
            "next_run_time": next_run,
            "is_off_peak_now": is_off_peak_time(saved),
        },
        headers={"Cache-Control": "no-store"},
    )


@app.post("/admin/login")
def admin_login(payload: AdminLoginPayload, response: Response) -> dict[str, str]:
    expected = _get_admin_token_expected()
    if not payload.token or not hmac.compare_digest(payload.token.strip(), expected):
        raise HTTPException(status_code=401, detail="Invalid admin token")
    exp_ts = int(now_shanghai().timestamp()) + 7 * 86400
    cookie_val = _sign_admin_session(exp_ts)
    secure_cookie = _parse_bool(os.getenv("ADMIN_COOKIE_SECURE"), False)
    response.set_cookie(
        key=ADMIN_COOKIE_NAME,
        value=cookie_val,
        httponly=True,
        samesite="strict",
        secure=secure_cookie,
        max_age=7 * 86400,
    )
    response.headers["Cache-Control"] = "no-store"
    return {"status": "ok"}


@app.post("/admin/logout")
def admin_logout(response: Response) -> dict[str, str]:
    response.delete_cookie(key=ADMIN_COOKIE_NAME)
    response.headers["Cache-Control"] = "no-store"
    return {"status": "ok"}


def _safe_json_for_script(obj: Any) -> str:
    return (
        json.dumps(obj, ensure_ascii=False)
        .replace("<", "\u003c")
        .replace(">", "\u003e")
        .replace("&", "\u0026")
    )


@app.get("/admin", response_class=HTMLResponse)
def admin_page(
    request: Request,
    session_cookie: Optional[str] = Cookie(default=None, alias=ADMIN_COOKIE_NAME),
) -> HTMLResponse:
    # Reject URL query-string token usage so secrets never leak into logs or Referer headers
    if "token" in request.query_params:
        raise HTTPException(
            status_code=401,
            detail="Token in URL query string is disabled; please sign in via /admin",
        )

    if not _verify_admin_session_cookie(session_cookie):
        login_html = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>微信群情绪脱水防火墙 · 管理登录</title>
  <style>
    body { margin:0; padding:24px; background:#f3f4f6; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; color:#111827; }
    .card { max-width:420px; margin:64px auto; background:#fff; border-radius:12px; padding:24px; box-shadow:0 2px 10px rgba(0,0,0,.06); }
    h1 { font-size:20px; margin:0 0 8px; }
    p { font-size:13px; color:#6b7280; margin:0 0 16px; }
    input { width:100%; padding:10px 12px; border:1px solid #d1d5db; border-radius:8px; font-size:14px; box-sizing:border-box; }
    button { width:100%; margin-top:14px; padding:11px; border:none; border-radius:8px; background:#2563eb; color:#fff; font-size:15px; font-weight:600; cursor:pointer; }
    #err { margin-top:12px; color:#b91c1c; font-size:13px; display:none; }
  </style>
</head>
<body>
  <div class="card">
    <h1>管理面板登录</h1>
    <p>请输入 ADMIN_TOKEN（通过 HttpOnly Cookie 建立会话，不在 URL 或前端暴露令牌）</p>
    <input id="tok" type="password" placeholder="ADMIN_TOKEN" autocomplete="current-password">
    <button type="button" onclick="doLogin()">登录</button>
    <div id="err"></div>
  </div>
  <script>
    async function doLogin() {
      const err = document.getElementById("err");
      err.style.display = "none";
      const res = await fetch("/admin/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: document.getElementById("tok").value.trim() })
      });
      if (res.ok) { location.reload(); return; }
      const d = await res.json().catch(() => ({}));
      err.textContent = d.detail || "登录失败";
      err.style.display = "block";
    }
  </script>
</body>
</html>"""
        return HTMLResponse(content=login_html, headers={"Cache-Control": "no-store"})

    cfg = load_config()
    llm_cfg = resolve_llm_settings()
    st = _collect_system_status()
    off_peak_now = is_off_peak_time(cfg)
    watched_text = "\n".join(cfg["watched_groups"])
    vip_text = "\n".join(cfg["vip_senders"])
    high_risk_text = "\n".join(cfg["high_risk_kw"])
    urgent_text = "\n".join(cfg["urgent_kw"])
    digest_times_text = ", ".join(cfg.get("digest_times") or [cfg["digest_time"]])
    peak_windows_text = ", ".join(cfg["peak_windows"])
    quiet_hours_text = ", ".join(cfg.get("watchdog_quiet_hours", []))
    off_peak_checked = "checked" if cfg["off_peak_only"] else ""
    weekdays_checked = "checked" if cfg["peak_weekdays_only"] else ""
    window_badge = (
        "<span class='badge badge-ok'>当前：低价优惠时段</span>"
        if off_peak_now
        else "<span class='badge badge-warn'>当前：高峰时段 · 日报自动延后补跑</span>"
    )
    if st["collector_online"] is True:
        hb_badge = f"<span class='badge badge-ok'>采集端在线（{st['heartbeat_age_sec']}s 前）</span>"
    elif st["collector_online"] is False:
        hb_badge = f"<span class='badge badge-err'>采集端已失联（{st['heartbeat_age_sec']}s 前）</span>"
    else:
        hb_badge = "<span class='badge badge-warn'>采集端尚未上报心跳</span>"

    outbox_badge = (
        f"<span class='badge badge-err'>发送失败 {st['outbox_failed_count']} / 待重试 {st['outbox_pending_count']}</span>"
        if (st["outbox_failed_count"] > 0 or st["outbox_pending_count"] > 0)
        else "<span class='badge badge-ok'>投递队列正常</span>"
    )

    html_page = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>微信群情绪脱水防火墙 · 热配置</title>
  <style>
    :root {{ --bg:#f3f4f6; --card:#ffffff; --text:#111827; --muted:#6b7280; --primary:#2563eb; --danger:#dc2626; --border:#d1d5db; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; padding:16px; background:var(--bg); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; }}
    .wrap {{ max-width:640px; margin:0 auto; background:var(--card); border-radius:12px; padding:20px; box-shadow:0 2px 10px rgba(0,0,0,.06); }}
    h1 {{ font-size:20px; margin:0 0 6px; }}
    .sub {{ font-size:13px; color:var(--muted); margin:0 0 10px; }}
    .badges {{ display:flex; gap:8px; flex-wrap:wrap; margin-bottom:14px; }}
    .badge {{ display:inline-block; padding:4px 8px; border-radius:6px; font-size:12px; font-weight:600; }}
    .badge-info {{ background:#eff6ff; color:#1d4ed8; }}
    .badge-ok {{ background:#ecfdf5; color:#065f46; }}
    .badge-warn {{ background:#fef3c7; color:#92400e; }}
    .badge-err {{ background:#fef2f2; color:#b91c1c; }}
    label {{ display:block; font-size:14px; font-weight:600; margin:14px 0 6px; }}
    .check-row {{ display:flex; align-items:center; gap:8px; margin-top:12px; font-size:14px; font-weight:600; }}
    .check-row input[type="checkbox"] {{ width:auto; margin:0; }}
    textarea, input[type="text"], input[type="email"] {{ width:100%; padding:10px 12px; border:1px solid var(--border); border-radius:8px; font-size:14px; font-family:inherit; }}
    textarea {{ min-height:76px; resize:vertical; }}
    .actions {{ display:flex; gap:10px; margin-top:20px; flex-wrap:wrap; }}
    button {{ flex:1 1 160px; padding:12px 16px; border:none; border-radius:8px; font-size:15px; font-weight:600; cursor:pointer; color:#fff; }}
    .btn-save {{ background:var(--primary); }}
    .btn-digest {{ background:#059669; }}
    button:disabled {{ opacity:.6; cursor:not-allowed; }}
    #status {{ margin-top:16px; padding:12px; border-radius:8px; font-size:13px; white-space:pre-wrap; word-break:break-word; display:none; }}
    .ok {{ background:#ecfdf5; color:#065f46; border:1px solid #a7f3d0; }}
    .err {{ background:#fef2f2; color:#991b1b; border:1px solid #fecaca; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>微信群情绪脱水防火墙</h1>
    <p class="sub">只读防火墙 · 实时热配置与链路状态（待处理消息：{st['unprocessed_count']} 条）</p>
    <div class="badges">
      <span class="badge badge-info">模型：{html.escape(llm_cfg['provider'])} / {html.escape(llm_cfg['model'])}</span>
      {window_badge}
      {hb_badge}
      {outbox_badge}
    </div>

    <label for="watched_groups">监控群（推荐填稳定 @chatroom ID，也兼容精确群名）</label>
    <textarea id="watched_groups">{html.escape(watched_text)}</textarea>

    <label for="vip_senders">关键人白名单（vip_senders，支持微信 ID 精确匹配与称呼关键词兜底）</label>
    <textarea id="vip_senders">{html.escape(vip_text)}</textarea>

    <label for="high_risk_kw">高风险留证关键词（high_risk_kw）</label>
    <textarea id="high_risk_kw">{html.escape(high_risk_text)}</textarea>

    <label for="urgent_kw">即时告警关键词（urgent_kw）</label>
    <textarea id="urgent_kw">{html.escape(urgent_text)}</textarea>

    <label for="digest_times">批处理汇总窗口（Asia/Shanghai，逗号分隔 HH:MM，默认三段式）</label>
    <input id="digest_times" type="text" value="{html.escape(digest_times_text)}" placeholder="11:50, 17:50, 22:00">

    <label class="check-row">
      <input id="off_peak_only" type="checkbox" {off_peak_checked}>
      仅在低价优惠时段调用大模型（高峰时段自动排程至下一离峰时间补跑）
    </label>
    <label class="check-row">
      <input id="peak_weekdays_only" type="checkbox" {weekdays_checked}>
      周末全天按低价时段处理（仅周一至周五避开高峰）
    </label>

    <label for="peak_windows">高峰避让时段（peak_windows，北京时间 HH:MM-HH:MM）</label>
    <input id="peak_windows" type="text" value="{html.escape(peak_windows_text)}" placeholder="09:00-12:00, 14:00-18:00">

    <label for="watchdog_quiet_hours">离线告警免打扰时段（watchdog_quiet_hours，北京时间 HH:MM-HH:MM，留空关闭）</label>
    <input id="watchdog_quiet_hours" type="text" value="{html.escape(quiet_hours_text)}" placeholder="23:00-08:30">

    <label for="custom_rules">个人补充规则（custom_rules，可选，留空按通用必做优先规则处理）</label>
    <textarea id="custom_rules" placeholder="可选：补充你个人希望特殊处理或降级的说明（默认留空）">{html.escape(str(cfg.get("custom_rules") or ""))}</textarea>

    <label for="user_email">日报接收邮箱（user_email）</label>
    <input id="user_email" type="email" value="{html.escape(cfg['user_email'])}" placeholder="you@example.com">

    <label for="dida_email">滴答清单专属收件箱（dida_email）</label>
    <input id="dida_email" type="email" value="{html.escape(cfg['dida_email'])}" placeholder="todo+xxx@mail.dida365.com">

    <div class="actions">
      <button class="btn-save" id="btnSave" type="button" onclick="saveConfig()">保存并生效</button>
      <button class="btn-digest" id="btnDigest" type="button" onclick="runDigest()">立即测试汇总</button>
    </div>

    <div id="status"></div>
  </div>

  <script>
    function showStatus(ok, text) {{
      const el = document.getElementById("status");
      el.className = ok ? "ok" : "err";
      el.textContent = text;
      el.style.display = "block";
    }}
    function setBusy(busy) {{
      document.getElementById("btnSave").disabled = busy;
      document.getElementById("btnDigest").disabled = busy;
    }}
    async function saveConfig() {{
      setBusy(true);
      try {{
        const payload = {{
          watched_groups: document.getElementById("watched_groups").value,
          vip_senders: document.getElementById("vip_senders").value,
          high_risk_kw: document.getElementById("high_risk_kw").value,
          urgent_kw: document.getElementById("urgent_kw").value,
          digest_times: document.getElementById("digest_times").value.trim(),
          off_peak_only: document.getElementById("off_peak_only").checked,
          peak_weekdays_only: document.getElementById("peak_weekdays_only").checked,
          peak_windows: document.getElementById("peak_windows").value,
          watchdog_quiet_hours: document.getElementById("watchdog_quiet_hours").value.trim(),
          custom_rules: document.getElementById("custom_rules").value.trim(),
          user_email: document.getElementById("user_email").value.trim(),
          dida_email: document.getElementById("dida_email").value.trim()
        }};
        const res = await fetch("/api/config", {{
          method: "POST",
          headers: {{ "Content-Type": "application/json" }},
          body: JSON.stringify(payload)
        }});
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || JSON.stringify(data));
        const qh = (data.config && data.config.watchdog_quiet_hours && data.config.watchdog_quiet_hours.length)
          ? data.config.watchdog_quiet_hours.join(", ")
          : "已关闭";
        showStatus(true, "保存成功！下次汇总时间：" + (data.next_run_time || payload.digest_times) + " ｜ 免打扰时段：" + qh);
      }} catch (err) {{
        showStatus(false, "保存失败：" + err.message);
      }} finally {{
        setBusy(false);
      }}
    }}
    async function runDigest() {{
      setBusy(true);
      try {{
        const res = await fetch("/digest/run", {{
          method: "POST"
        }});
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || JSON.stringify(data));
        showStatus(true, "汇总执行完成：\\n" + JSON.stringify(data, null, 2));
      }} catch (err) {{
        showStatus(false, "汇总失败：" + err.message);
      }} finally {{
        setBusy(false);
      }}
    }}
  </script>
</body>
</html>"""
    return HTMLResponse(content=html_page, headers={"Cache-Control": "no-store"})
