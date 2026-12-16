#!/usr/bin/env python3
"""Tree Unified Signal Layer — Logical-day personal activity aggregator.

Zero external dependencies (Python standard library only).

Design principles:
1. Single Ingestion Protocol:
   Every signal carries `{id, timestamp, time, logical_date, source, actor, kind, title, summary, ref}`.
   - `logical_date` applies a unified day-cutoff (default 04:00 local time) so late-night
     work / midnight auto-distillation never leaks into the next calendar day.
   - `actor` strictly separates `"user"` (real human activity) from `"system"` (cron jobs,
     automated syncs, background distillation).
2. Zero-Config Discovery:
   - Reuses `tree_seed` to read local AI sessions across all supported clients.
   - Discovers active project Git repos from both `03-*/` `location:` metadata AND recent
     AI workspace paths, while strictly excluding the Tree vault itself from work commits.
   - Separates Tree vault's own `01~04` updates into `already_in_tree` (dedup context)
     and ignores `tree(reconcile)` noise.
3. Open Inbox (`.tree/signals/YYYY-MM-DD.jsonl`):
   Any external host or plugin (Eden calendar, Apple Calendar, Keep, browser extensions)
   writes normalized JSONL events via `tree signals ingest` (idempotent dedup by `id`),
   ensuring identical signal visibility across all AI clients.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any, Callable

import tree_seed

DEFAULT_LOGICAL_DAY_CUTOFF_HOUR = 4
MAX_CHAT_SESSIONS_PER_DAY = 10
MAX_BROWSER_SIGNALS_PER_DAY = 15
MAX_BROWSER_PER_HOST = 3
MAX_GIT_REPOS = 8
MAX_COMMITS_PER_REPO = 20

VALID_ACTORS = {"user", "system"}
VALID_KINDS = {"chat", "git", "schedule", "life", "reading", "tree_meta", "other"}

# Generic markers that identify background bot/heartbeat/cron-triggered sessions
# so they are classified as `actor: "system"` rather than real human conversations.
_SYSTEM_SESSION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"/\.orca/bots/", re.IGNORECASE),
    re.compile(r"^\s*\[(?:orca|cron|heartbeat|auto|system)[:\]]", re.IGNORECASE),
    re.compile(r"你正在浏览用户的\s*Eden\s*朋友圈"),
    re.compile(r"^(?:请执行定时任务|定时任务触发|心跳巡检|自动蒸馏)"),
)


def _is_system_triggered_session(title: str, summary: str) -> bool:
    combined = f"{title}\n{summary}"
    return any(p.search(combined) for p in _SYSTEM_SESSION_PATTERNS)


def signals_dir(root: Path) -> Path:
    d = root / ".tree" / "signals"
    d.mkdir(parents=True, exist_ok=True)
    return d


def signals_inbox_file(root: Path, logical_date: str) -> Path:
    return signals_dir(root) / f"{logical_date}.jsonl"


def _local_tz() -> datetime.tzinfo:
    return datetime.datetime.now().astimezone().tzinfo or datetime.timezone.utc


def _load_cutoff_hour(root: Path) -> int:
    cfg_path = root / ".tree" / "config.json"
    if cfg_path.is_file():
        try:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            val = cfg.get("daily_cutoff_hour")
            if isinstance(val, int) and 0 <= val <= 8:
                return val
        except Exception:
            pass
    return DEFAULT_LOGICAL_DAY_CUTOFF_HOUR


def parse_timestamp_local(raw: Any) -> datetime.datetime | None:
    """Parse ISO string or unix timestamp into local-timezone-aware datetime."""
    tz = _local_tz()
    if raw is None or raw == "":
        return None
    if isinstance(raw, (int, float)):
        ts = float(raw)
        if ts > 1e12:
            ts /= 1000.0
        if ts <= 0:
            return None
        try:
            return datetime.datetime.fromtimestamp(ts, tz=tz)
        except Exception:
            return None
    s = str(raw).strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=tz)
        return dt.astimezone(tz)
    except Exception:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            dt = datetime.datetime.strptime(s[: len(fmt) + 2].strip(), fmt)
            return dt.replace(tzinfo=tz)
        except Exception:
            continue
    return None


def logical_date_for_dt(dt: datetime.datetime, cutoff_hour: int = DEFAULT_LOGICAL_DAY_CUTOFF_HOUR) -> str:
    local_dt = dt.astimezone(_local_tz()) if dt.tzinfo else dt.replace(tzinfo=_local_tz())
    d = local_dt.date()
    if local_dt.hour < cutoff_hour:
        d = d - datetime.timedelta(days=1)
    return d.isoformat()


def logical_day_window(
    date_str: str,
    cutoff_hour: int = DEFAULT_LOGICAL_DAY_CUTOFF_HOUR,
) -> tuple[datetime.datetime, datetime.datetime]:
    """Return [start, end) local-timezone bounds for a logical day."""
    tz = _local_tz()
    base = datetime.date.fromisoformat(date_str)
    start = datetime.datetime(base.year, base.month, base.day, cutoff_hour, 0, 0, tzinfo=tz)
    end = start + datetime.timedelta(days=1)
    return start, end


def default_logical_date(cutoff_hour: int = DEFAULT_LOGICAL_DAY_CUTOFF_HOUR) -> str:
    return logical_date_for_dt(datetime.datetime.now().astimezone(), cutoff_hour=cutoff_hour)


def make_signal_id(source: str, kind: str, ref: str, timestamp: str, title: str) -> str:
    key = f"{source}|{kind}|{ref or title}|{timestamp[:16]}"
    return hashlib.sha1(key.encode("utf-8")).hexdigest()[:12]


def normalize_signal(
    raw: dict[str, Any],
    *,
    fallback_date: str = "",
    cutoff_hour: int = DEFAULT_LOGICAL_DAY_CUTOFF_HOUR,
) -> dict[str, Any] | None:
    """Normalize and redact a single signal dict into the canonical protocol."""
    if not isinstance(raw, dict):
        return None
    source = str(raw.get("source") or "external").strip().lower()
    actor = str(raw.get("actor") or "user").strip().lower()
    if actor not in VALID_ACTORS:
        actor = "user"
    kind = str(raw.get("kind") or "other").strip().lower()
    if kind not in VALID_KINDS:
        kind = "other"

    title = tree_seed.redact_all(str(raw.get("title") or "").replace("\n", " ").strip())[:160]
    summary = tree_seed.redact_all(str(raw.get("summary") or "").replace("\n", " ").strip())[:400]
    ref = str(raw.get("ref") or "").strip()[:160]
    if not title and not summary:
        return None

    dt = parse_timestamp_local(raw.get("timestamp"))
    if dt is not None:
        ts_iso = dt.isoformat(timespec="seconds")
        time_hhmm = dt.strftime("%H:%M")
        l_date = str(raw.get("logical_date") or "").strip()[:10] or logical_date_for_dt(dt, cutoff_hour=cutoff_hour)
    else:
        l_date = str(raw.get("logical_date") or fallback_date or default_logical_date(cutoff_hour)).strip()[:10]
        time_hhmm = str(raw.get("time") or "").strip()[:5]
        ts_iso = f"{l_date}T{time_hhmm}:00" if re.match(r"^\d{2}:\d{2}$", time_hhmm) else f"{l_date}T00:00:00"

    sig_id = str(raw.get("id") or "").strip() or make_signal_id(source, kind, ref, ts_iso, title or summary)
    meta = raw.get("meta") if isinstance(raw.get("meta"), dict) else {}

    return {
        "id": sig_id,
        "timestamp": ts_iso,
        "time": time_hhmm,
        "logical_date": l_date,
        "source": source,
        "actor": actor,
        "kind": kind,
        "title": title or summary[:80],
        "summary": summary,
        "ref": ref,
        "meta": meta,
    }


def ingest_signals(
    root: Path,
    items: list[dict[str, Any]],
    *,
    fallback_date: str = "",
) -> dict[str, Any]:
    """Idempotently append normalized signals into `.tree/signals/<logical_date>.jsonl`."""
    cutoff = _load_cutoff_hour(root)
    by_date: dict[str, list[dict[str, Any]]] = {}
    skipped = 0
    for raw in items:
        norm = normalize_signal(raw, fallback_date=fallback_date, cutoff_hour=cutoff)
        if not norm:
            skipped += 1
            continue
        by_date.setdefault(norm["logical_date"], []).append(norm)

    added = 0
    updated = 0
    touched_dates: list[str] = []

    for l_date, new_list in sorted(by_date.items()):
        path = signals_inbox_file(root, l_date)
        existing_by_id: dict[str, dict[str, Any]] = {}
        order: list[str] = []
        if path.is_file():
            for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    sid = str(obj.get("id") or "")
                    if sid:
                        if sid not in existing_by_id:
                            order.append(sid)
                        existing_by_id[sid] = obj
                except Exception:
                    continue

        changed = False
        for sig in new_list:
            sid = sig["id"]
            if sid in existing_by_id:
                if existing_by_id[sid] != sig:
                    existing_by_id[sid] = sig
                    updated += 1
                    changed = True
            else:
                existing_by_id[sid] = sig
                order.append(sid)
                added += 1
                changed = True

        if changed:
            tmp = path.with_suffix(".tmp")
            lines = [json.dumps(existing_by_id[sid], ensure_ascii=False) for sid in order]
            tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
            os.replace(tmp, path)
            touched_dates.append(l_date)

    return {
        "added": added,
        "updated": updated,
        "skipped": skipped,
        "dates": touched_dates,
    }


def _load_inbox_signals(root: Path, date_str: str, cutoff_hour: int) -> list[dict[str, Any]]:
    path = signals_inbox_file(root, date_str)
    if not path.is_file():
        return []
    out: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            raw = json.loads(line)
        except Exception:
            continue
        norm = normalize_signal(raw, fallback_date=date_str, cutoff_hour=cutoff_hour)
        if norm and norm["logical_date"] == date_str:
            out.append(norm)
    return out


def _find_git_root(path: Path) -> Path | None:
    try:
        cur = path.expanduser().resolve()
    except Exception:
        return None
    if cur.is_file():
        cur = cur.parent
    for _ in range(6):
        if (cur / ".git").exists():
            return cur
        if cur.parent == cur:
            break
        cur = cur.parent
    return None


def _extract_workspace_paths_from_chat_files(discovered: dict[str, Any]) -> list[Path]:
    """Zero-config repo discovery from local AI clients' workspace metadata."""
    candidates: list[Path] = []
    seen: set[str] = set()

    def _add(p_str: str) -> None:
        if not p_str:
            return
        if p_str.startswith("file://"):
            p_str = urllib.parse.unquote(urllib.parse.urlparse(p_str).path)
        p = Path(os.path.expanduser(p_str.strip()))
        if not p.exists():
            return
        g_root = _find_git_root(p)
        if g_root:
            key = str(g_root)
            if key not in seen:
                seen.add(key)
                candidates.append(g_root)

    # Trae / Cursor / VSCode workspaceStorage workspace.json
    for app_key in ("cursor", "trae"):
        base = discovered.get(app_key, {}).get("base_path")
        if not base:
            continue
        ws_dir = Path(base) / "User" / "workspaceStorage"
        if not ws_dir.is_dir():
            continue
        try:
            ws_entries = sorted(
                ws_dir.iterdir(),
                key=lambda x: x.stat().st_mtime if x.exists() else 0,
                reverse=True,
            )[:15]
            for ws in ws_entries:
                wj = ws / "workspace.json"
                if wj.is_file():
                    try:
                        obj = json.loads(wj.read_text(encoding="utf-8"))
                        _add(str(obj.get("folder") or ""))
                    except Exception:
                        pass
        except Exception:
            pass

    # Claude Code projects dir (~/.claude/projects/<encoded-path>)
    claude_files = discovered.get("claude", {}).get("chat_files", [])[:15]
    for fp_str in claude_files:
        p = Path(fp_str)
        try:
            with p.open("r", encoding="utf-8", errors="ignore") as f:
                for _ in range(10):
                    line = f.readline()
                    if not line:
                        break
                    if '"cwd"' in line:
                        obj = json.loads(line)
                        if isinstance(obj, dict) and obj.get("cwd"):
                            _add(str(obj["cwd"]))
                            break
        except Exception:
            pass

    # Codex sessions (first line session_meta payload.cwd)
    codex_files = discovered.get("codex", {}).get("chat_files", [])[:15]
    for fp_str in codex_files:
        p = Path(fp_str)
        try:
            with p.open("r", encoding="utf-8", errors="ignore") as f:
                first = f.readline()
                if first and '"cwd"' in first:
                    obj = json.loads(first)
                    cwd = (obj.get("payload") or {}).get("cwd") if isinstance(obj, dict) else ""
                    if cwd:
                        _add(str(cwd))
        except Exception:
            pass

    return candidates


def _discover_project_git_repos(
    root: Path,
    discovered: dict[str, Any],
    extra_cwd: str = "",
) -> list[Path]:
    """Discover tracked + recently active project git repos, excluding Tree vault itself."""
    vault_resolved = root.resolve()
    repos: list[Path] = []
    seen: set[str] = {str(vault_resolved)}

    def _add_repo(p: Path | None) -> None:
        if not p:
            return
        g = _find_git_root(p)
        if not g:
            return
        key = str(g.resolve())
        if key not in seen:
            seen.add(key)
            repos.append(g.resolve())

    # 1. Explicit `location:` fields across active branch pages (e.g. 03-*/)
    for md in root.rglob("*.md"):
        rel = md.relative_to(root)
        if any(part.startswith(".") or part == "outputs" for part in rel.parts):
            continue
        try:
            head = md.read_text(encoding="utf-8", errors="ignore")[:1000]
            for line in head.splitlines():
                if line.strip().startswith("location:"):
                    raw_loc = line.split(":", 1)[1].strip().strip('"').strip("'")
                    for part in raw_loc.split(","):
                        part = part.strip()
                        if part and not part.startswith("http"):
                            _add_repo(Path(part))
        except Exception:
            continue

    # 2. Caller cwd (if provided)
    if extra_cwd:
        _add_repo(Path(extra_cwd))

    # 3. Zero-config discovery from local AI workspaces
    for ws_repo in _extract_workspace_paths_from_chat_files(discovered):
        _add_repo(ws_repo)

    return repos[:MAX_GIT_REPOS]


def _collect_git_signals_for_window(
    repos: list[Path],
    start: datetime.datetime,
    end: datetime.datetime,
    date_str: str,
) -> list[dict[str, Any]]:
    since_str = start.isoformat(timespec="seconds")
    until_str = (end - datetime.timedelta(seconds=1)).isoformat(timespec="seconds")
    signals: list[dict[str, Any]] = []

    for repo in repos:
        try:
            proc = subprocess.run(
                [
                    "git",
                    "-C",
                    str(repo),
                    "log",
                    "--no-merges",
                    f"--since={since_str}",
                    f"--until={until_str}",
                    "--pretty=format:%H%x1f%aI%x1f%s",
                    "-n",
                    str(MAX_COMMITS_PER_REPO),
                ],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                continue
            for line in proc.stdout.strip().splitlines():
                parts = line.split("\x1f", 2)
                if len(parts) != 3:
                    continue
                sha, iso_ts, subject = parts[0].strip(), parts[1].strip(), parts[2].strip()
                if not subject:
                    continue
                dt = parse_timestamp_local(iso_ts)
                hhmm = dt.strftime("%H:%M") if dt else ""
                signals.append(
                    {
                        "id": make_signal_id("git", "git", f"{repo.name}:{sha[:8]}", iso_ts, subject),
                        "timestamp": dt.isoformat(timespec="seconds") if dt else iso_ts,
                        "time": hhmm,
                        "logical_date": date_str,
                        "source": "git",
                        "actor": "user",
                        "kind": "git",
                        "title": f"[{repo.name}] {tree_seed.redact_all(subject)[:120]}",
                        "summary": tree_seed.redact_all(subject)[:240],
                        "ref": f"git:{repo.name}:{sha[:8]}",
                        "meta": {"repo": repo.name, "repo_path": str(repo)},
                    }
                )
        except Exception:
            continue
    return signals


def _collect_tree_meta_updates(
    root: Path,
    start: datetime.datetime,
    end: datetime.datetime,
    date_str: str,
) -> list[dict[str, Any]]:
    """Collect Tree vault's own 01~04 updates as dedup context (NOT user work signals)."""
    if not (root / ".git").exists():
        return []
    since_str = start.isoformat(timespec="seconds")
    until_str = (end - datetime.timedelta(seconds=1)).isoformat(timespec="seconds")
    out: list[dict[str, Any]] = []
    try:
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(root),
                "log",
                "--no-merges",
                f"--since={since_str}",
                f"--until={until_str}",
                "--pretty=format:%H%x1f%aI%x1f%s",
                "-n",
                "30",
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return []
        for line in proc.stdout.strip().splitlines():
            parts = line.split("\x1f", 2)
            if len(parts) != 3:
                continue
            sha, iso_ts, subject = parts[0].strip(), parts[1].strip(), parts[2].strip()
            # Ignore reconcile noise and daily report self-commits
            if subject.startswith("tree(reconcile):") or "outputs/daily/" in subject or "04-daily/" in subject:
                continue
            dt = parse_timestamp_local(iso_ts)
            hhmm = dt.strftime("%H:%M") if dt else ""
            out.append(
                {
                    "id": make_signal_id("tree", "tree_meta", sha[:8], iso_ts, subject),
                    "timestamp": dt.isoformat(timespec="seconds") if dt else iso_ts,
                    "time": hhmm,
                    "logical_date": date_str,
                    "source": "tree",
                    "actor": "system",
                    "kind": "tree_meta",
                    "title": tree_seed.redact_all(subject)[:140],
                    "summary": tree_seed.redact_all(subject)[:260],
                    "ref": f"tree:{sha[:8]}",
                    "meta": {},
                }
            )
    except Exception:
        pass
    return out


def _collect_chat_signals_for_window(
    start: datetime.datetime,
    end: datetime.datetime,
    date_str: str,
    cutoff_hour: int,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Reuse tree_seed to collect local AI client sessions active in the logical day."""
    start_ts = start.timestamp()
    end_ts = end.timestamp()
    signals: list[dict[str, Any]] = []
    active_sources: set[str] = set()

    try:
        recent = tree_seed._list_recent_chats(limit=120)
    except Exception:
        return [], []

    matched = [
        it for it in recent
        if isinstance(it.get("mtime"), (int, float)) and start_ts <= float(it["mtime"]) < end_ts
    ]
    matched.sort(key=lambda x: float(x.get("mtime") or 0))

    for it in matched[:MAX_CHAT_SESSIONS_PER_DAY]:
        src = str(it.get("source") or "ai").strip().lower()
        ref = str(it.get("ref") or "").strip()
        title = str(it.get("title") or "").strip()
        mtime = float(it.get("mtime") or 0)
        dt = parse_timestamp_local(mtime)
        ts_iso = dt.isoformat(timespec="seconds") if dt else f"{date_str}T00:00:00"
        hhmm = dt.strftime("%H:%M") if dt else ""

        # Pull a compact user-intent digest from the session turns (best-effort)
        summary_parts: list[str] = []
        if ":" in ref:
            s_name, s_id = ref.split(":", 1)
            try:
                _hdr, turns = tree_seed._read_session_turns(s_name, s_id, keep_code=False)
                user_msgs = [txt for role, txt in turns if role.lower() == "user" and len(txt.strip()) >= 6]
                if user_msgs:
                    # Pick first + last distinct user messages to capture intent & outcome
                    picked = [user_msgs[0]]
                    if len(user_msgs) > 1 and user_msgs[-1] != user_msgs[0]:
                        picked.append(user_msgs[-1])
                    for m in picked:
                        one_line = " ".join(m.split())[:130]
                        summary_parts.append(one_line)
            except Exception:
                pass

        summary = " → ".join(summary_parts) if summary_parts else title
        clean_title = re.sub(r"^conversation:[0-9a-f-]+\s*\|\s*", "", title, flags=re.IGNORECASE).strip()
        actor = "system" if _is_system_triggered_session(title, summary) else "user"
        if actor == "user":
            active_sources.add(src)
        signals.append(
            {
                "id": make_signal_id(src, "chat", ref, ts_iso, clean_title or title),
                "timestamp": ts_iso,
                "time": hhmm,
                "logical_date": date_str,
                "source": src,
                "actor": actor,
                "kind": "chat",
                "title": tree_seed.redact_all(clean_title or summary)[:120],
                "summary": tree_seed.redact_all(summary)[:320],
                "ref": ref,
                "meta": {"client": src},
            }
        )

    return signals, sorted(active_sources)


_BROWSER_NOISE_PATH_RE = re.compile(
    r"/(?:auth[-_]?success|oauth\d?|callback|signin|sign-in|login|logout|sso|authorize|verify)(?:/|$)",
    re.IGNORECASE,
)


def _collect_chrome_signals_for_window(
    start: datetime.datetime,
    end: datetime.datetime,
    date_str: str,
) -> list[dict[str, Any]]:
    """Collect deduplicated Chrome browsing history within the logical-day window."""
    chrome_dir = tree_seed._chrome_user_data_dir()
    if not chrome_dir:
        return []
    profiles = tree_seed._list_chrome_profiles(chrome_dir)
    if not profiles:
        return []

    start_us = int(start.timestamp() * 1_000_000) + tree_seed.CHROME_EPOCH_OFFSET_US
    end_us = int(end.timestamp() * 1_000_000) + tree_seed.CHROME_EPOCH_OFFSET_US

    # Aggregate by clean_url across profiles: {clean_url: {host, title, count, first_ts, last_ts}}
    by_url: dict[str, dict[str, Any]] = {}

    for prof in profiles[:3]:
        hist_path = prof["dir"] / "History"
        if not hist_path.is_file():
            continue
        tmp_dir = Path(tempfile.mkdtemp(prefix="tree_sig_chrome_"))
        tmp_db = tmp_dir / "History"
        try:
            shutil.copy2(hist_path, tmp_db)
            conn = tree_seed._connect_sqlite_ro(tmp_db)
            try:
                cur = conn.execute(
                    """
                    SELECT u.url, u.title, v.visit_time
                    FROM visits v
                    JOIN urls u ON v.url = u.id
                    WHERE v.visit_time >= ? AND v.visit_time < ? AND u.title != ''
                    ORDER BY v.visit_time ASC
                    LIMIT 600
                    """,
                    (start_us, end_us),
                )
                for url, title, visit_us in cur.fetchall():
                    cleaned = tree_seed._clean_chrome_url(str(url or ""))
                    if not cleaned:
                        continue
                    host, clean_u = cleaned
                    if _BROWSER_NOISE_PATH_RE.search(urllib.parse.urlparse(clean_u).path or ""):
                        continue
                    unix_s = (int(visit_us) - tree_seed.CHROME_EPOCH_OFFSET_US) / 1_000_000.0
                    clean_title = tree_seed.redact_all(str(title or "").replace("\n", " ").strip())[:100]
                    if not clean_title:
                        continue
                    rec = by_url.get(clean_u)
                    if rec is None:
                        by_url[clean_u] = {
                            "host": host,
                            "url": clean_u,
                            "title": clean_title,
                            "count": 1,
                            "first_ts": unix_s,
                            "last_ts": unix_s,
                        }
                    else:
                        rec["count"] += 1
                        if unix_s < rec["first_ts"]:
                            rec["first_ts"] = unix_s
                        if unix_s > rec["last_ts"]:
                            rec["last_ts"] = unix_s
                            rec["title"] = clean_title
            finally:
                conn.close()
        except Exception:
            pass
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    if not by_url:
        return []

    # Rank by visit count (depth of interest) then recency, capping per-host to prevent noise floods
    ranked = sorted(by_url.values(), key=lambda r: (-int(r["count"]), -float(r["last_ts"])))
    host_used: dict[str, int] = {}
    selected: list[dict[str, Any]] = []
    for rec in ranked:
        h = rec["host"]
        if host_used.get(h, 0) >= MAX_BROWSER_PER_HOST:
            continue
        host_used[h] = host_used.get(h, 0) + 1
        selected.append(rec)
        if len(selected) >= MAX_BROWSER_SIGNALS_PER_DAY:
            break

    selected.sort(key=lambda r: float(r["first_ts"]))
    signals: list[dict[str, Any]] = []
    for rec in selected:
        dt = parse_timestamp_local(rec["first_ts"])
        ts_iso = dt.isoformat(timespec="seconds") if dt else f"{date_str}T00:00:00"
        hhmm = dt.strftime("%H:%M") if dt else ""
        cnt_suffix = f"（{rec['count']}次）" if rec["count"] > 1 else ""
        signals.append(
            {
                "id": make_signal_id("browser", "reading", rec["url"], ts_iso, rec["title"]),
                "timestamp": ts_iso,
                "time": hhmm,
                "logical_date": date_str,
                "source": "browser",
                "actor": "user",
                "kind": "reading",
                "title": f"{rec['title']}{cnt_suffix}",
                "summary": f"{rec['host']} — {rec['url']}",
                "ref": rec["url"],
                "meta": {"host": rec["host"], "visits": rec["count"]},
            }
        )
    return signals


def collect_logical_day_signals(
    root: Path,
    date_str: str = "",
    *,
    cwd: str = "",
    include_chats: bool = True,
    include_git: bool = True,
    include_browser: bool = True,
) -> dict[str, Any]:
    """Collect and unify all personal signals for a single logical day."""
    cutoff_hour = _load_cutoff_hour(root)
    target_date = (date_str or default_logical_date(cutoff_hour)).strip()[:10]
    start, end = logical_day_window(target_date, cutoff_hour=cutoff_hour)

    discovered = tree_seed.scan_all_local_sources(None) if (include_chats or include_git) else {}

    all_signals: list[dict[str, Any]] = []
    sources_ok: list[str] = []
    sources_skipped: list[str] = []

    # 1. Local AI client chats
    if include_chats:
        chat_sigs, chat_clients = _collect_chat_signals_for_window(start, end, target_date, cutoff_hour)
        all_signals.extend(chat_sigs)
        if chat_sigs:
            sources_ok.append("chats")
        else:
            sources_skipped.append("chats")
    else:
        chat_clients = []
        sources_skipped.append("chats")

    # 2. Active project Git repos (zero-config + location:, excluding Tree vault)
    tracked_repos: list[str] = []
    if include_git:
        repos = _discover_project_git_repos(root, discovered, extra_cwd=cwd)
        tracked_repos = [r.name for r in repos]
        git_sigs = _collect_git_signals_for_window(repos, start, end, target_date)
        all_signals.extend(git_sigs)
        if git_sigs:
            sources_ok.append("git")
        else:
            sources_skipped.append("git")
    else:
        sources_skipped.append("git")

    # 2.5 Chrome browser history (reading & browsing interests)
    if include_browser:
        browser_sigs = _collect_chrome_signals_for_window(start, end, target_date)
        all_signals.extend(browser_sigs)
        if browser_sigs:
            sources_ok.append("browser")
        else:
            sources_skipped.append("browser")
    else:
        sources_skipped.append("browser")

    # 3. Open inbox signals (`.tree/signals/<date>.jsonl`)
    inbox_sigs = _load_inbox_signals(root, target_date, cutoff_hour)
    if inbox_sigs:
        all_signals.extend(inbox_sigs)
        for s in inbox_sigs:
            src = s.get("source") or "inbox"
            if src not in sources_ok:
                sources_ok.append(src)

    # 4. Tree vault's own 01~04 updates (dedup context only)
    already_in_tree = _collect_tree_meta_updates(root, start, end, target_date)

    # Deduplicate by id while preserving chronological order
    deduped: dict[str, dict[str, Any]] = {}
    for sig in all_signals:
        deduped[sig["id"]] = sig
    ordered = sorted(deduped.values(), key=lambda x: (x.get("timestamp") or "", x.get("id") or ""))

    user_signals = [s for s in ordered if s.get("actor") == "user" and s.get("kind") != "tree_meta"]
    system_signals = [s for s in ordered if s.get("actor") == "system" and s.get("kind") != "tree_meta"]

    return {
        "logical_date": target_date,
        "cutoff_hour": cutoff_hour,
        "window_start": start.isoformat(timespec="seconds"),
        "window_end": end.isoformat(timespec="seconds"),
        "has_user_activity": len(user_signals) > 0,
        "user_signal_count": len(user_signals),
        "system_signal_count": len(system_signals),
        "already_in_tree_count": len(already_in_tree),
        "sources_ok": sources_ok,
        "sources_skipped": sources_skipped,
        "chat_clients": chat_clients,
        "tracked_repos": tracked_repos,
        "user_signals": user_signals,
        "system_signals": system_signals,
        "already_in_tree": already_in_tree,
    }


def format_signals_markdown(packet: dict[str, Any]) -> str:
    """Render a logical-day signal packet into compact, LLM-ready Markdown."""
    d = packet["logical_date"]
    lines = [
        f"# Tree 统一信号包 · {d}",
        f"> 逻辑日窗口: `{packet['window_start']}` ~ `{packet['window_end']}` (0{packet['cutoff_hour']}:00 切日)",
        f"> 有效人类活动: `{'YES' if packet['has_user_activity'] else 'NO'}` "
        f"(用户信号 {packet['user_signal_count']} 条 · 系统自动 {packet['system_signal_count']} 条 · 当日已入树 {packet['already_in_tree_count']} 条)",
        f"> sources_ok: `{json.dumps(packet['sources_ok'], ensure_ascii=False)}` | "
        f"sources_skipped: `{json.dumps(packet['sources_skipped'], ensure_ascii=False)}`",
        "",
    ]

    if not packet["has_user_activity"]:
        lines.append("## 结论")
        lines.append("当日未检测到真实人类活动信号（仅有系统自动化或无记录），建议跳过生成空壳日报。")
        lines.append("")

    user_sigs = packet.get("user_signals") or []
    if user_sigs:
        by_kind: dict[str, list[dict[str, Any]]] = {}
        for s in user_sigs:
            by_kind.setdefault(s.get("kind") or "other", []).append(s)

        kind_labels = [
            ("chat", "跨客户端 AI 会话（思考与探讨）"),
            ("git", "项目代码仓提交（工程产出）"),
            ("schedule", "日程与人工安排"),
            ("reading", "阅读与浏览输入"),
            ("life", "生活与日常记录"),
            ("other", "其他人类信号"),
        ]
        for k, label in kind_labels:
            items = by_kind.get(k) or []
            if not items:
                continue
            lines.append(f"## {label}")
            for s in items:
                t = s.get("time") or "--:--"
                src = s.get("source") or ""
                title = s.get("title") or ""
                summary = s.get("summary") or ""
                ref = s.get("ref") or ""
                body = title if (not summary or summary == title) else f"{title} — {summary}"
                ref_part = f" `{ref}`" if ref else ""
                lines.append(f"- **[{t}]** ({src}) {body}{ref_part}")
            lines.append("")

    already = packet.get("already_in_tree") or []
    if already:
        lines.append("## 当日已沉淀入树（防重参考：请勿再推荐进「候选入树」）")
        for s in already:
            t = s.get("time") or "--:--"
            lines.append(f"- **[{t}]** {s.get('title', '')}")
        lines.append("")

    sys_sigs = packet.get("system_signals") or []
    if sys_sigs:
        lines.append("## 系统后台自动完成（非本人活动，仅作底部附属参考，勿写进主叙事）")
        for s in sys_sigs:
            t = s.get("time") or "--:--"
            src = s.get("source") or ""
            body = s.get("title") or s.get("summary") or ""
            lines.append(f"- **[{t}]** ({src}) {body}")
        lines.append("")

    return "\n".join(lines).strip() + "\n"


def cmd_signals(root: Path, args: Any, log_audit: Callable[..., None]) -> None:
    sub_cmd = getattr(args, "signals_cmd", None)
    if sub_cmd == "ingest":
        items: list[dict[str, Any]] = []
        if getattr(args, "stdin", False) or (not getattr(args, "title", "") and not getattr(args, "summary", "") and not sys.stdin.isatty()):
            raw_text = sys.stdin.read().strip()
            if raw_text:
                if raw_text.startswith("["):
                    parsed = json.loads(raw_text)
                    if isinstance(parsed, list):
                        items.extend(x for x in parsed if isinstance(x, dict))
                elif raw_text.startswith("{") and "\n" not in raw_text:
                    obj = json.loads(raw_text)
                    if isinstance(obj, dict):
                        items.append(obj)
                else:
                    for line in raw_text.splitlines():
                        line = line.strip()
                        if not line:
                            continue
                        obj = json.loads(line)
                        if isinstance(obj, dict):
                            items.append(obj)
        else:
            items.append(
                {
                    "id": getattr(args, "id", "") or "",
                    "timestamp": getattr(args, "timestamp", "") or "",
                    "logical_date": getattr(args, "date", "") or "",
                    "source": getattr(args, "source", "external") or "external",
                    "actor": getattr(args, "actor", "user") or "user",
                    "kind": getattr(args, "kind", "other") or "other",
                    "title": getattr(args, "title", "") or "",
                    "summary": getattr(args, "summary", "") or "",
                    "ref": getattr(args, "ref", "") or "",
                }
            )
        res = ingest_signals(root, items, fallback_date=getattr(args, "date", "") or "")
        log_audit(root, "signals:ingest", ",".join(res["dates"]) or "none", detail=f"added={res['added']},updated={res['updated']}")
        if getattr(args, "format", "md") == "json":
            print(json.dumps(res, ensure_ascii=False))
        else:
            print(f"✅ 信号写入完成：新增 {res['added']} 条，更新 {res['updated']} 条，跳过 {res['skipped']} 条（日期: {', '.join(res['dates']) or '无变更'}）")
        return

    date_str = (getattr(args, "date", "") or "").strip()
    cwd = (getattr(args, "cwd", "") or "").strip()
    fmt = (getattr(args, "format", "md") or "md").strip().lower()
    include_chats = not bool(getattr(args, "no_chats", False))
    include_git = not bool(getattr(args, "no_git", False))
    include_browser = not bool(getattr(args, "no_browser", False))

    packet = collect_logical_day_signals(
        root,
        date_str=date_str,
        cwd=cwd,
        include_chats=include_chats,
        include_git=include_git,
        include_browser=include_browser,
    )
    log_audit(
        root,
        "signals:collect",
        packet["logical_date"],
        detail=f"user={packet['user_signal_count']},sys={packet['system_signal_count']},ok={','.join(packet['sources_ok'])}",
    )
    if fmt == "json":
        print(json.dumps(packet, ensure_ascii=False, indent=2))
    else:
        print(format_signals_markdown(packet))
