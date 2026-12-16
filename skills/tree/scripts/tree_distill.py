#!/usr/bin/env python3
"""Headless daily distillation & fallback scheduler for Tree Personal Context OS.

Strategy:
  1. Host-native scheduling first (Antigravity / Eden / Hermes / OpenClaw).
  2. Local fallback via `tree distill schedule --enable` (macOS launchd / Linux crontab)
     running every 30 minutes with zero-token guards:
       - Not yet past configured HH:MM -> exit 0 (0 tokens)
       - Already distilled today in `.tree/distill_state.json` -> exit 0 (0 tokens)
       - No real human activity in `tree signals` today -> exit 0 (0 tokens)
       - Otherwise invoke the pinned headless CLI agent (`claude` / `codex` / `gemini`).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

import tree_signals

RUNNER_ORDER = ("claude", "codex", "gemini")
DEFAULT_DISTILL_TIME = "21:00"
DEFAULT_CHECK_INTERVAL_SECONDS = 1800  # 30 minutes


def _now_local() -> dt.datetime:
    return dt.datetime.now().astimezone()


def _now_iso() -> str:
    return _now_local().isoformat(timespec="seconds")


def _logical_today() -> str:
    now = _now_local()
    if now.hour < 4:
        return (now.date() - dt.timedelta(days=1)).isoformat()
    return now.date().isoformat()


def _load_json(path: Path) -> dict[str, Any]:
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def _save_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def _distill_state_file(root: Path) -> Path:
    return root / ".tree" / "distill_state.json"


def _distill_config(root: Path) -> dict[str, Any]:
    cfg = _load_json(root / ".tree" / "config.json")
    raw = cfg.get("distill")
    return dict(raw) if isinstance(raw, dict) else {}


def _save_distill_config(root: Path, patch: dict[str, Any]) -> None:
    cfg_path = root / ".tree" / "config.json"
    cfg = _load_json(cfg_path)
    cur = cfg.get("distill") if isinstance(cfg.get("distill"), dict) else {}
    cur.update(patch)
    cfg["distill"] = cur
    _save_json(cfg_path, cfg)


def _ensure_distill_gitignore(root: Path) -> None:
    ig = root / ".gitignore"
    existing = ig.read_text(encoding="utf-8").splitlines() if ig.is_file() else []
    needed = [".tree/distill.log", ".tree/distill_state.json"]
    to_add = [entry for entry in needed if entry not in existing]
    if to_add:
        prefix = ("\n" if existing and existing[-1].strip() else "")
        with ig.open("a", encoding="utf-8") as fh:
            fh.write(prefix + "\n".join(to_add) + "\n")


def detect_cli_runner(preferred: str = "", pinned_path: str = "") -> tuple[str, str]:
    """Resolve an available headless CLI agent `(name, absolute_binary_path)`."""
    pref = (preferred or "").strip().lower()
    if pref and pref != "auto":
        if pinned_path and Path(pinned_path).is_file():
            return pref, pinned_path
        found = shutil.which(pref)
        if found:
            return pref, str(Path(found).resolve())
        return "", ""

    if pinned_path and Path(pinned_path).is_file():
        p_name = Path(pinned_path).name.lower()
        for r in RUNNER_ORDER:
            if r in p_name:
                return r, pinned_path

    extra_dirs = ["/opt/homebrew/bin", "/usr/local/bin", str(Path.home() / ".local" / "bin")]
    search_path = os.environ.get("PATH", "") + os.pathsep + os.pathsep.join(extra_dirs)
    for name in RUNNER_ORDER:
        found = shutil.which(name, path=search_path)
        if found:
            return name, str(Path(found).resolve())
    return "", ""


def _launchd_distill_label_and_plist(root: Path) -> tuple[str, Path]:
    digest = hashlib.sha1(str(root.resolve()).encode("utf-8")).hexdigest()[:8]
    label = f"com.tree.autodistill.{digest}"
    plist = Path.home() / "Library" / "LaunchAgents" / f"{label}.plist"
    return label, plist


def _distill_schedule_status(root: Path) -> tuple[bool, str]:
    dcfg = _distill_config(root)
    t_str = str(dcfg.get("time") or DEFAULT_DISTILL_TIME)
    runner = str(dcfg.get("runner") or "auto")
    bin_path = str(dcfg.get("runner_bin") or "")
    runner_desc = f"{runner} ({bin_path})" if bin_path else runner
    state = _load_json(_distill_state_file(root))
    last_date = str(state.get("last_distilled_date") or "尚未执行")

    if sys.platform == "darwin":
        _, plist_path = _launchd_distill_label_and_plist(root)
        if not plist_path.is_file():
            return False, f"未开启本地兜底定时蒸馏（macOS launchd） | 上次成功: {last_date}"
        return True, (
            f"已开启本地兜底定时蒸馏（每 30 分钟轻检，{t_str} 后触发 | 执行器: {runner_desc} | 上次成功: {last_date}）"
        )
    if sys.platform.startswith("win"):
        return False, "Windows 暂不支持自动注册定时蒸馏，请通过任务计划程序每 30 分钟运行 `tree distill --if-due`"
    res = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
    marker = f"# tree-autodistill:{root}"
    if res.returncode == 0 and marker in res.stdout:
        return True, (
            f"已开启本地兜底定时蒸馏（crontab 每 30 分钟轻检，{t_str} 后触发 | 执行器: {runner_desc} | 上次成功: {last_date}）"
        )
    return False, f"未开启本地兜底定时蒸馏（crontab） | 上次成功: {last_date}"


def build_distill_prompt(root: Path, date_str: str, script_path: Path, signals_md: str) -> str:
    ym = date_str[:7]
    daily_rel = f"04-daily/{ym}/{date_str}.md"
    return (
        f"你正在为 Tree 个人上下文库（`{root}`）执行每日无人值守增量蒸馏，逻辑日期为 `{date_str}`（环境变量 `TREE_HOME` 与 `TREE_AGENT` 已自动注入）。\n\n"
        f"## 执行步骤（严格遵守写权安全边界，所有 CLI 均直接以 `python3 {script_path} ...` 调用）\n"
        f"1. 先运行 `python3 {script_path} rules` 读取最新 `README.md` 宪法完成打卡。\n"
        f"2. 按需阅读 `04-daily/life-calendar-template.md` 与相关已有页面。\n"
        f"3. 根据下方今日跨客户端归一化信号包（必要时可用 `python3 {script_path} chat read <ref> --turns 20` 下钻 1~2 场高价值对话），通过 `python3 {script_path} write ...` 执行写入：\n"
        f"   - **允许直接写入**：\n"
        f"     - 生成或增量更新当日事实日报 `{daily_rel}`；\n"
        f"     - 已有 `02-projects/` 项目的明确进展、拍板或否决更新（原地融合）；\n"
        f"     - 明确的新灵感追加到 `03-knowledge/ideas.md`。\n"
        f"   - **严禁后台擅自修改**：\n"
        f"     - 禁止改动 `01-about-me/` 核心身份与长期目标页、禁止推翻已有旧结论、禁止删除实质页面或新建长期主线；\n"
        f"     - 若发现值得沉淀进 `01-about-me/` 或新建主线的线索，只写进当日日报的「候选入树」供用户下次对话确认。\n"
        f"4. 完成后输出 3 行以内的简短摘要即可。\n\n"
        f"---\n\n{signals_md[:16000]}\n"
    )


def _invoke_headless_runner(
    runner: str,
    bin_path: str,
    root: Path,
    script_path: Path,
    prompt: str,
    timeout: int = 300,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["TREE_HOME"] = str(root)
    env["TREE_AGENT"] = f"distill-{runner}"
    if runner == "claude":
        cmd = [
            bin_path,
            "-p",
            prompt,
            "--allowedTools",
            f"Bash(python3 {script_path}*),Read",
        ]
    elif runner == "codex":
        cmd = [bin_path, "exec", "--full-auto", "-C", str(root), prompt]
    elif runner == "gemini":
        cmd = [bin_path, "-p", prompt, "--yolo"]
    else:
        raise ValueError(f"不支持的无头执行器: {runner}")
    return subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, env=env, timeout=timeout)


def cmd_distill(root: Path, args: Any, log_audit: Callable[..., None]) -> None:
    date_str = (getattr(args, "date", "") or "").strip() or _logical_today()
    if_due = bool(getattr(args, "if_due", False))
    force = bool(getattr(args, "force", False))
    dry_run = bool(getattr(args, "dry_run", False))
    req_runner = (getattr(args, "runner", "") or "").strip()

    dcfg = _distill_config(root)
    target_time = str(dcfg.get("time") or DEFAULT_DISTILL_TIME)
    state_path = _distill_state_file(root)
    state = _load_json(state_path)

    # 1. Zero-token time & idempotency guard when triggered by background interval
    if if_due and not force:
        m = re.match(r"^(\d{1,2}):(\d{2})$", target_time)
        t_h, t_m = (int(m.group(1)), int(m.group(2))) if m else (21, 0)
        now = _now_local()
        # Only run after target HH:MM (or during 00:00-03:59 grace window for previous logical day)
        if now.hour >= 4 and (now.hour, now.minute) < (t_h, t_m):
            return
        if state.get("last_distilled_date") == date_str:
            return

    # 2. Zero-token human activity guard via unified signal layer
    bundle = tree_signals.collect_logical_day_signals(root, date_str)
    has_user_activity = bool(bundle.get("has_user_activity"))
    if not has_user_activity and not force:
        if not if_due:
            print(f"ℹ️ [{date_str}] 今日未检测到新的真实人类活动，跳过蒸馏（0 Token 消耗）。")
        return

    # 3. Resolve headless CLI runner
    runner_pref = req_runner or str(dcfg.get("runner") or "auto")
    pinned_bin = str(dcfg.get("runner_bin") or "") if not req_runner else ""
    runner, bin_path = detect_cli_runner(runner_pref, pinned_bin)
    if not runner or not bin_path:
        print(
            "❌ 未探测到可用的本地无头 CLI 执行器（claude / codex / gemini）。"
            "请先安装并登录其中任意一个，或在支持定时任务的宿主（如 Antigravity / Eden / Hermes）中配置每日蒸馏。",
            file=sys.stderr,
        )
        sys.exit(1)

    signals_md = tree_signals.format_signals_markdown(bundle)
    script_path = Path(__file__).resolve().parent / "tree"

    if dry_run:
        ev_cnt = len(bundle.get("signals") or bundle.get("events") or [])
        print(
            f"[dry-run] 日期: {date_str} | 人类活动: {has_user_activity} | 信号数: {ev_cnt} | "
            f"执行器: {runner} ({bin_path})"
        )
        return

    prompt = build_distill_prompt(root, date_str, script_path, signals_md)
    try:
        res = _invoke_headless_runner(runner, bin_path, root, script_path, prompt)
    except subprocess.TimeoutExpired:
        print(f"❌ [{_now_iso()}] 每日蒸馏超时（runner={runner}）", file=sys.stderr)
        sys.exit(1)

    if res.returncode != 0:
        err_msg = (res.stderr or res.stdout or "").strip()[:400]
        print(f"❌ [{_now_iso()}] 每日蒸馏失败（runner={runner}, code={res.returncode}）:\n{err_msg}", file=sys.stderr)
        sys.exit(1)

    _ensure_distill_gitignore(root)
    state["last_distilled_date"] = date_str
    state["last_run_at"] = _now_iso()
    state["last_runner"] = runner
    _save_json(state_path, state)
    log_audit(root, "distill:run", date_str, detail=f"runner={runner}")
    summary_out = (res.stdout or "").strip()
    print(f"✅ [{_now_iso()}] 已完成 `{date_str}` 增量蒸馏（执行器: {runner}）")
    if summary_out:
        print(summary_out[:600])


def cmd_distill_schedule(root: Path, args: Any, log_audit: Callable[..., None]) -> None:
    if sys.platform.startswith("win"):
        print("ℹ️ Windows 暂不支持自动注册定时蒸馏，请通过 Windows 任务计划程序每 30 分钟运行 `tree distill --if-due`。")
        return

    if getattr(args, "disable", False):
        if (root / ".tree" / "config.json").is_file():
            _save_distill_config(root, {"enabled": False, "updated_at": _now_iso()})
        if sys.platform == "darwin":
            _, plist_path = _launchd_distill_label_and_plist(root)
            uid = os.getuid()
            subprocess.run(["launchctl", "bootout", f"gui/{uid}", str(plist_path)], capture_output=True)
            subprocess.run(["launchctl", "unload", "-w", str(plist_path)], capture_output=True)
            if plist_path.exists():
                plist_path.unlink()
            print("✅ 已关闭本地兜底每日定时蒸馏（macOS launchd）")
            log_audit(root, "distill:schedule", "disable", detail="launchd")
            return
        res = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
        if res.returncode == 0:
            marker = f"# tree-autodistill:{root}"
            kept = [line for line in res.stdout.splitlines() if marker not in line]
            new_cron = "\n".join(kept) + ("\n" if kept else "")
            subprocess.run(["crontab", "-"], input=new_cron, text=True, check=False)
        print("✅ 已关闭本地兜底每日定时蒸馏（crontab）")
        log_audit(root, "distill:schedule", "disable", detail="crontab")
        return

    if getattr(args, "enable", False):
        time_str = (getattr(args, "time", "") or DEFAULT_DISTILL_TIME).strip()
        m = re.match(r"^(\d{1,2}):(\d{2})$", time_str)
        if not m:
            print("❌ 时间格式无效，请使用 HH:MM（例如 21:00）", file=sys.stderr)
            sys.exit(1)
        hour, minute = int(m.group(1)), int(m.group(2))
        if not (0 <= hour <= 23 and 0 <= minute <= 59):
            print("❌ 时间超出范围（小时 0-23，分钟 0-59）", file=sys.stderr)
            sys.exit(1)

        req_runner = (getattr(args, "runner", "") or "auto").strip().lower()
        runner, bin_path = detect_cli_runner(req_runner)
        if not runner or not bin_path:
            print(
                "❌ 未在当前环境探测到可用的无头 CLI 执行器（claude / codex / gemini），无法开启本地兜底定时蒸馏。",
                file=sys.stderr,
            )
            sys.exit(1)

        _ensure_distill_gitignore(root)
        (root / ".tree").mkdir(parents=True, exist_ok=True)
        _save_distill_config(
            root,
            {
                "enabled": True,
                "time": f"{hour:02d}:{minute:02d}",
                "runner": runner,
                "runner_bin": bin_path,
                "updated_at": _now_iso(),
            },
        )
        script_path = Path(__file__).resolve().parent / "tree"
        log_path = root / ".tree" / "distill.log"

        if sys.platform == "darwin":
            import plistlib

            label, plist_path = _launchd_distill_label_and_plist(root)
            plist_path.parent.mkdir(parents=True, exist_ok=True)
            bin_dir = str(Path(bin_path).parent)
            path_env = ":".join(
                dict.fromkeys([bin_dir, "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"])
            )
            plist_data = {
                "Label": label,
                "ProgramArguments": [sys.executable, str(script_path), "distill", "--if-due"],
                "WorkingDirectory": str(root),
                "EnvironmentVariables": {
                    "TREE_HOME": str(root),
                    "PATH": path_env,
                },
                "StartInterval": DEFAULT_CHECK_INTERVAL_SECONDS,
                "StandardOutPath": str(log_path),
                "StandardErrorPath": str(log_path),
            }
            plist_path.write_bytes(plistlib.dumps(plist_data))
            uid = os.getuid()
            subprocess.run(["launchctl", "bootout", f"gui/{uid}", str(plist_path)], capture_output=True)
            boot_res = subprocess.run(
                ["launchctl", "bootstrap", f"gui/{uid}", str(plist_path)],
                capture_output=True,
                text=True,
            )
            if boot_res.returncode != 0:
                load_res = subprocess.run(["launchctl", "load", "-w", str(plist_path)], capture_output=True, text=True)
                if load_res.returncode != 0:
                    err_txt = (load_res.stderr or boot_res.stderr or "").strip()
                    print(f"❌ 注册 launchd 定时蒸馏失败: {err_txt}", file=sys.stderr)
                    sys.exit(1)
            log_audit(root, "distill:schedule", "enable", detail=f"{hour:02d}:{minute:02d} runner={runner}")
            print(
                f"✅ 已开启本地兜底每日定时蒸馏（macOS launchd，每 30 分钟零 Token 轻检，{hour:02d}:{minute:02d} 后有新活动即执行）\n"
                f"   执行器: {runner} ({bin_path})\n"
                f"   日志: `{log_path}`"
            )
            return

        # Linux crontab
        marker = f"# tree-autodistill:{root}"
        bin_dir = str(Path(bin_path).parent)
        cron_cmd = (
            f"*/30 * * * * PATH=\"{bin_dir}:/usr/local/bin:/usr/bin:/bin\" "
            f"TREE_HOME=\"{root}\" \"{sys.executable}\" \"{script_path}\" distill --if-due "
            f">> \"{log_path}\" 2>&1 {marker}"
        )
        res = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
        existing = res.stdout.splitlines() if res.returncode == 0 else []
        kept = [line for line in existing if marker not in line]
        kept.append(cron_cmd)
        subprocess.run(["crontab", "-"], input="\n".join(kept) + "\n", text=True, check=True)
        log_audit(root, "distill:schedule", "enable", detail=f"{hour:02d}:{minute:02d} runner={runner}")
        print(
            f"✅ 已开启本地兜底每日定时蒸馏（crontab，每 30 分钟零 Token 轻检，{hour:02d}:{minute:02d} 后有新活动即执行）\n"
            f"   执行器: {runner} ({bin_path})\n"
            f"   日志: `{log_path}`"
        )
        return

    _, msg = _distill_schedule_status(root)
    print(f"⏱️  {msg}")
