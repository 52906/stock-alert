# -*- coding: utf-8 -*-
"""到价提醒：跌破加仓价、涨到清仓价时通知。只提醒，不下单。"""

from __future__ import annotations

import base64
import json
import os
import queue
import secrets
import subprocess
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CONFIG_PATH = ROOT / "alerts.json"
STATE_PATH = ROOT / "state.json"
LOG_PATH = ROOT / "alert.log"
ENV_PATH = ROOT / "server.env"
PASSWORD_PLACEHOLDER = "请换成一串只有你知道的密码"

DEFAULT_CONFIG = {
    "notify": {
        "desktop": True,
        "sound": True,
        "pushplus_token": "",
        "wecom_webhook": "",
    },
    "rules": [],
}

TOAST_SCRIPT = r"""
$xml = @'
<toast duration="long">
  <visual>
    <binding template="ToastGeneric">
      <text>__TITLE__</text>
      <text>__BODY__</text>
    </binding>
  </visual>
</toast>
'@
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$doc = New-Object Windows.Data.Xml.Dom.XmlDocument
$doc.LoadXml($xml)
$toast = [Windows.UI.Notifications.ToastNotification]::new($doc)
$id = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($id).Show($toast)
"""


def load_server_env() -> None:
    """读取 server.env。已经在系统环境里的值优先，方便本机 start.bat 锁在 127.0.0.1。"""
    if not ENV_PATH.exists():
        return
    for raw in ENV_PATH.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def env_text(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def listen_address() -> tuple[str, list[int]]:
    host = env_text("ALERT_HOST", "127.0.0.1") or "127.0.0.1"
    port_text = env_text("ALERT_PORT")
    if port_text:
        ports = [int(port_text)]
    else:
        ports = list(range(8765, 8775))
    return host, ports


def page_password() -> str:
    return env_text("ALERT_PASSWORD")


def ensure_public_password(host: str) -> None:
    if host in {"127.0.0.1", "localhost", "::1"}:
        return
    password = page_password()
    if password == PASSWORD_PLACEHOLDER or len(password) < 6:
        raise SystemExit(
            "准备监听外网，但 server.env 里的 ALERT_PASSWORD 还没换。"
            "把它换成至少 6 位、只有你知道的密码后再启动。"
        )


def authorized(header: str) -> bool:
    password = page_password()
    if not password:
        return True
    if not header.startswith("Basic "):
        return False
    try:
        decoded = base64.b64decode(header.split(" ", 1)[1].strip(), validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return False
    _user, separator, given = decoded.partition(":")
    if not separator:
        return False
    return secrets.compare_digest(given, password)


def keep_awake(on: bool) -> None:
    if os.name != "nt":
        return
    import ctypes

    continuous = 0x80000000
    system_required = 0x00000001
    flags = continuous | (system_required if on else 0)
    ctypes.windll.kernel32.SetThreadExecutionState(flags)


def dump_json(path: Path, payload: dict) -> None:
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    temp.replace(path)


def load_json(path: Path, fallback: dict) -> dict:
    if not path.exists():
        return json.loads(json.dumps(fallback))
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return json.loads(json.dumps(fallback))
    return data if isinstance(data, dict) else json.loads(json.dumps(fallback))


def to_float(value: str) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def fmt_price(value: float) -> str:
    text = f"{value:.3f}".rstrip("0").rstrip(".")
    whole, _, frac = text.partition(".")
    if not frac:
        return whole + ".00"
    if len(frac) == 1:
        return text + "0"
    return text


def parse_price(value, label: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, str):
        text = value.strip().replace(",", "").replace("，", "").replace("．", ".")
        if text == "":
            return None
        value = text
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label}要填数字") from exc
    if number <= 0 or number >= 100000:
        raise ValueError(f"{label}要大于 0，并且小于 100000")
    return round(number, 3)


def same_price(left, right) -> bool:
    if left is None or right is None:
        return left is right
    return abs(float(left) - float(right)) < 0.0001


def clean_plan(value) -> str:
    text = " ".join(str(value or "").replace("\n", " ").split())
    if len(text) > 80:
        raise ValueError("交易计划最多 80 个字，微信里才看得完")
    return text


def check_prices(buy, sell) -> None:
    if buy is None and sell is None:
        raise ValueError("跌破价和涨到价至少填一个")
    if buy is not None and sell is not None and buy >= sell:
        raise ValueError("加仓价要低于清仓价")


def symbol_from_code(raw: str) -> str:
    text = raw.strip().lower().replace(" ", "").replace("．", "").replace("。", "")
    text = text.translate(str.maketrans("０１２３４５６７８９", "0123456789"))
    for suffix, market in (("sh", "sh"), ("sz", "sz"), ("bj", "bj")):
        dotted = "." + suffix
        if text.endswith(dotted):
            text = market + text[: -len(dotted)]
            break
    text = text.replace(".", "")
    if text.startswith(("sh", "sz", "bj")):
        digits = text[2:]
        if digits.isdigit() and len(digits) == 6:
            return text[:2] + digits
        raise ValueError("代码要是 6 位数字，比如 600519")
    digits = "".join(ch for ch in text if ch.isdigit())
    if len(digits) != 6:
        raise ValueError("先写 6 位代码，或从下拉里点一只股票")
    if digits.startswith(("4", "8", "92")):
        market = "bj"
    elif digits.startswith(("5", "6", "9")):
        market = "sh"
    else:
        market = "sz"
    return market + digits


def phase_of(now: datetime) -> tuple[str, str]:
    if now.weekday() >= 5:
        return "closed", "周末休市"
    minutes = now.hour * 60 + now.minute
    if 9 * 60 + 15 <= minutes <= 11 * 60 + 30 or 13 * 60 <= minutes <= 15 * 60:
        return "open", "交易中"
    if 11 * 60 + 30 < minutes < 13 * 60:
        return "lunch", "午间休市"
    if minutes < 9 * 60 + 15:
        return "pre", "还没开盘"
    return "closed", "已收盘"


def post_json(url: str, payload: dict, timeout: int = 8) -> dict:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json; charset=utf-8", "User-Agent": "stock-alert"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")
        raise RuntimeError(detail or f"通知接口返回 {exc.code}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"通知接口连不上：{exc.reason}") from exc
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError as exc:
        raise RuntimeError("通知接口返回的不是 JSON") from exc
    if not isinstance(parsed, dict):
        raise RuntimeError("通知接口返回异常")
    return parsed


def fetch_quotes(symbols: list[str], now: datetime) -> dict[str, dict]:
    if not symbols:
        return {}
    url = "https://qt.gtimg.cn/q=" + ",".join(symbols)
    request = urllib.request.Request(
        url,
        headers={"Referer": "https://gu.qq.com", "User-Agent": "Mozilla/5.0"},
    )
    try:
        with urllib.request.urlopen(request, timeout=8) as response:
            body = response.read().decode("gbk", "replace")
    except urllib.error.URLError as exc:
        raise RuntimeError(f"行情连不上：{exc.reason}") from exc
    found: dict[str, dict] = {}
    for chunk in body.replace("\r", "").split(";"):
        chunk = chunk.strip()
        if "=" not in chunk:
            continue
        left, right = chunk.split("=", 1)
        symbol = left.strip()
        if symbol.startswith("v_"):
            symbol = symbol[2:]
        symbol = symbol.lower()
        raw = right.strip().strip('"')
        parts = raw.split("~")
        if len(parts) < 35 or not parts[1]:
            continue
        price = to_float(parts[3])
        if price is None or price <= 0:
            continue
        clock = ""
        fresh = False
        try:
            quoted_at = datetime.strptime(parts[30], "%Y%m%d%H%M%S")
            fresh = abs((now - quoted_at).total_seconds()) <= 180
            clock = quoted_at.strftime("%H:%M:%S")
        except ValueError:
            fresh = False
        found[symbol] = {
            "name": parts[1],
            "code": parts[2],
            "price": price,
            "prev_close": to_float(parts[4]),
            "high": to_float(parts[33]),
            "low": to_float(parts[34]),
            "change": to_float(parts[31]),
            "change_pct": to_float(parts[32]),
            "clock": clock,
            "fresh": fresh,
        }
    return found


def suggest_stocks(query: str) -> list[dict]:
    text = query.strip()[:30]
    if not text:
        return []
    url = (
        "https://searchadapter.eastmoney.com/api/suggest/get?input="
        + urllib.parse.quote(text)
        + "&type=14&count=8"
    )
    request = urllib.request.Request(
        url,
        headers={"Referer": "https://www.eastmoney.com", "User-Agent": "Mozilla/5.0"},
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            payload = json.loads(response.read().decode("utf-8", "replace"))
    except (urllib.error.URLError, json.JSONDecodeError, TimeoutError):
        return []
    rows = (payload.get("QuotationCodeTable") or {}).get("Data") or []
    items = []
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        code = str(row.get("Code") or "")
        if not (code.isdigit() and len(code) == 6):
            continue
        board = str(row.get("SecurityTypeName") or "")
        quote_id = str(row.get("QuoteID") or "")
        market_no = quote_id.split(".", 1)[0] if "." in quote_id else ""
        if "京" in board or code.startswith(("4", "8", "92")):
            market = "bj"
        elif market_no == "1":
            market = "sh"
        elif market_no == "0":
            market = "sz"
        else:
            try:
                market = symbol_from_code(code)[:2]
            except ValueError:
                continue
        symbol = market + code
        if symbol in seen:
            continue
        seen.add(symbol)
        items.append(
            {
                "symbol": symbol,
                "code": code,
                "name": str(row.get("Name") or code),
                "board": board,
            }
        )
    return items


def desktop_toast(title: str, body: str) -> None:
    script = TOAST_SCRIPT.replace("__TITLE__", title.replace("]]>", "")).replace(
        "__BODY__", body.replace("]]>", "")
    )
    handle, name = tempfile.mkstemp(suffix=".ps1")
    os.close(handle)
    path = Path(name)
    try:
        path.write_text(script, encoding="utf-8-sig")
        subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(path)],
            check=True,
            timeout=15,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    finally:
        path.unlink(missing_ok=True)


def play_sound(kind: str) -> None:
    import winsound

    winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
    tone = 880 if kind == "sell" else 620
    try:
        winsound.Beep(tone, 180)
        winsound.Beep(tone, 180)
    except RuntimeError:
        pass


def send_pushplus(token: str, title: str, body: str) -> None:
    result = post_json(
        "https://www.pushplus.plus/send",
        {"token": token, "title": title, "content": body, "template": "txt"},
    )
    if str(result.get("code")) != "200":
        raise RuntimeError(result.get("msg") or "PushPlus 没有发送成功")


def send_wecom(url: str, content: str) -> None:
    if not url.startswith("https://qyapi.weixin.qq.com/"):
        raise RuntimeError("机器人地址不像企业微信的 webhook")
    result = post_json(url, {"msgtype": "text", "text": {"content": content[:1800]}})
    if result.get("errcode") not in (0, "0", None):
        raise RuntimeError(result.get("errmsg") or "企业微信没有发送成功")


class PopupHub:
    def __init__(self) -> None:
        self._queue: queue.Queue = queue.Queue()
        self.failed = ""
        thread = threading.Thread(target=self._run, name="popup", daemon=True)
        thread.start()

    def push(self, title: str, body: str) -> None:
        if self.failed:
            raise RuntimeError(self.failed)
        self._queue.put((title, body))

    def _run(self) -> None:
        try:
            import tkinter as tk
        except Exception as exc:
            self.failed = f"弹窗不可用：{exc}"
            return
        root = tk.Tk()
        root.withdraw()

        def poll() -> None:
            try:
                while True:
                    title, body = self._queue.get_nowait()
                    show(title, body)
            except queue.Empty:
                pass
            root.after(200, poll)

        current = {"win": None, "after": None}

        def show(title: str, body: str) -> None:
            if current["win"] is not None:
                try:
                    if current["after"] is not None:
                        current["win"].after_cancel(current["after"])
                    current["win"].destroy()
                except tk.TclError:
                    pass
            win = tk.Toplevel(root)
            current["win"] = win
            win.title("到价提醒")
            win.configure(bg="#221c16")
            win.attributes("-topmost", True)
            win.geometry("440x190+36+36")
            win.resizable(False, False)
            tk.Label(
                win,
                text=title,
                fg="#fffaf3",
                bg="#221c16",
                font=("Microsoft YaHei UI", 16, "bold"),
                anchor="w",
            ).pack(fill="x", padx=18, pady=(16, 6))
            tk.Label(
                win,
                text=body,
                fg="#f3eadf",
                bg="#221c16",
                font=("Microsoft YaHei UI", 12),
                justify="left",
                anchor="w",
                wraplength=400,
            ).pack(fill="x", padx=18)
            tk.Button(win, text="知道了", command=win.destroy).pack(anchor="e", padx=18, pady=14)
            current["after"] = win.after(20000, win.destroy)

        poll()
        root.mainloop()


class Engine:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.popup = PopupHub() if os.name == "nt" else None
        stored = load_json(CONFIG_PATH, DEFAULT_CONFIG)
        notify = dict(DEFAULT_CONFIG["notify"])
        if isinstance(stored.get("notify"), dict):
            notify.update(stored["notify"])
        env_token = env_text("PUSHPLUS_TOKEN")
        if env_token:
            notify["pushplus_token"] = env_token
        if os.name != "nt":
            notify["desktop"] = False
            notify["sound"] = False
        rules = stored.get("rules") if isinstance(stored.get("rules"), list) else []
        self.config = {"notify": notify, "rules": rules}
        self.state = load_json(STATE_PATH, {})
        self.quotes: dict[str, dict] = {}
        self.events: list[str] = []
        self.save_config()

    def log(self, text: str) -> None:
        line = datetime.now().strftime("%H:%M:%S ") + text
        with self.lock:
            self.events.append(line)
            del self.events[:-40]
        with LOG_PATH.open("a", encoding="utf-8") as handle:
            handle.write(datetime.now().strftime("%Y-%m-%d %H:%M:%S ") + text + "\n")

    def save_config(self) -> None:
        dump_json(CONFIG_PATH, self.config)

    def save_state(self) -> None:
        dump_json(STATE_PATH, self.state)

    def snapshot(self) -> dict:
        with self.lock:
            now = datetime.now()
            phase, label = phase_of(now)
            rules = []
            fresh = []
            for rule in self.config["rules"]:
                quote = self.quotes.get(rule["symbol"]) or {}
                remembered = self.state.get(rule["id"]) or {}
                if quote:
                    fresh.append(bool(quote.get("fresh")))
                rules.append(
                    {
                        "id": rule["id"],
                        "symbol": rule["symbol"],
                        "code": rule["code"],
                        "name": rule.get("name") or rule["code"],
                        "board": rule.get("board") or "",
                        "buy_below": rule.get("buy_below"),
                        "sell_above": rule.get("sell_above"),
                        "plan": rule.get("plan") or "",
                        "enabled": bool(rule.get("enabled", True)),
                        "quote": public_quote(quote),
                        "buy_latched": bool(remembered.get("buy_latched")),
                        "sell_latched": bool(remembered.get("sell_latched")),
                        "last_alert": remembered.get("last_alert") or "",
                    }
                )
            status = label
            if phase == "open" and rules and fresh and not any(fresh):
                status = "交易时段，行情暂时没更新"
            notify = self.config["notify"]
            return {
                "phase": phase,
                "status": status,
                "server_time": now.strftime("%H:%M:%S"),
                "notify": {
                    "desktop": bool(notify.get("desktop")),
                    "sound": bool(notify.get("sound")),
                    "pushplus_token": notify.get("pushplus_token") or "",
                    "wecom_webhook": notify.get("wecom_webhook") or "",
                },
                "rules": rules,
                "events": list(self.events),
            }

    def add_rule(self, payload: dict) -> dict:
        raw_symbol = str(payload.get("symbol") or "").strip().lower()
        if raw_symbol:
            symbol = symbol_from_code(raw_symbol)
        else:
            symbol = symbol_from_code(str(payload.get("code") or payload.get("name") or ""))
        buy = parse_price(payload.get("buy_below"), "跌破加仓价")
        sell = parse_price(payload.get("sell_above"), "涨到清仓价")
        check_prices(buy, sell)
        try:
            quotes = fetch_quotes([symbol], datetime.now())
        except RuntimeError as exc:
            raise ValueError(str(exc)) from exc
        quote = quotes.get(symbol)
        if not quote:
            raise ValueError("没查到这只股票，代码是不是写错了")
        with self.lock:
            if any(item["symbol"] == symbol for item in self.config["rules"]):
                raise ValueError("这只已经在列表里，直接改价格就行")
            rule = {
                "id": uuid.uuid4().hex[:8],
                "symbol": symbol,
                "code": quote["code"] or symbol[2:],
                "name": quote["name"] or str(payload.get("name") or symbol[2:]),
                "board": str(payload.get("board") or ""),
                "buy_below": buy,
                "sell_above": sell,
                "plan": clean_plan(payload.get("plan")),
                "enabled": True,
            }
            self.config["rules"].insert(0, rule)
            self.quotes[symbol] = quote
            self.save_config()
        self.log(f"开始监控 {rule['name']} {rule['code']}")
        return rule

    def update_rule(self, payload: dict) -> None:
        rule_id = str(payload.get("id") or "")
        with self.lock:
            rule = next((item for item in self.config["rules"] if item["id"] == rule_id), None)
            if rule is None:
                raise ValueError("这条监控已经不在了")
            if "enabled" in payload:
                rule["enabled"] = bool(payload["enabled"])
            if "buy_below" in payload or "sell_above" in payload:
                buy = (
                    parse_price(payload.get("buy_below"), "跌破加仓价")
                    if "buy_below" in payload
                    else rule.get("buy_below")
                )
                sell = (
                    parse_price(payload.get("sell_above"), "涨到清仓价")
                    if "sell_above" in payload
                    else rule.get("sell_above")
                )
                check_prices(buy, sell)
                remembered = self.state.setdefault(rule_id, {})
                if not same_price(buy, rule.get("buy_below")):
                    remembered["buy_latched"] = False
                if not same_price(sell, rule.get("sell_above")):
                    remembered["sell_latched"] = False
                rule["buy_below"] = buy
                rule["sell_above"] = sell
            if "plan" in payload:
                rule["plan"] = clean_plan(payload.get("plan"))
            self.save_config()
            self.save_state()

    def delete_rule(self, payload: dict) -> None:
        rule_id = str(payload.get("id") or "")
        with self.lock:
            kept = []
            removed = None
            for rule in self.config["rules"]:
                if rule["id"] == rule_id:
                    removed = rule
                else:
                    kept.append(rule)
            if removed is None:
                raise ValueError("这条监控已经不在了")
            self.config["rules"] = kept
            self.state.pop(rule_id, None)
            self.save_config()
            self.save_state()
        self.log(f"停止监控 {removed['name']} {removed['code']}")

    def update_settings(self, payload: dict) -> None:
        with self.lock:
            notify = self.config["notify"]
            if "desktop" in payload:
                notify["desktop"] = bool(payload["desktop"])
            if "sound" in payload:
                notify["sound"] = bool(payload["sound"])
            if "pushplus_token" in payload:
                token = str(payload.get("pushplus_token") or "").strip()
                if len(token) > 200:
                    raise ValueError("token 太长了")
                notify["pushplus_token"] = token
            if "wecom_webhook" in payload:
                hook = str(payload.get("wecom_webhook") or "").strip()
                if hook and not hook.startswith("https://qyapi.weixin.qq.com/"):
                    raise ValueError("企业微信地址要以 https://qyapi.weixin.qq.com/ 开头")
                notify["wecom_webhook"] = hook
            self.save_config()

    def loop(self) -> None:
        while not self.stop.is_set():
            try:
                wait = self.tick()
            except Exception as exc:
                self.log(f"轮询出错：{exc}")
                wait = 20
            self.stop.wait(wait)

    def tick(self) -> int:
        with self.lock:
            symbols = [rule["symbol"] for rule in self.config["rules"]]
        now = datetime.now()
        phase, _label = phase_of(now)
        if not symbols:
            return 15 if phase == "open" else 30
        try:
            fetched = fetch_quotes(symbols, now)
            error = ""
        except RuntimeError as exc:
            fetched = {}
            error = str(exc)
        pending = []
        with self.lock:
            before = json.dumps(self.state, sort_keys=True, ensure_ascii=False)
            for rule in self.config["rules"]:
                symbol = rule["symbol"]
                if symbol in fetched:
                    quote = fetched[symbol]
                    if quote.get("name") and rule.get("name") != quote["name"]:
                        rule["name"] = quote["name"]
                        self.save_config()
                    self.quotes[symbol] = quote
                elif error:
                    self.quotes[symbol] = {"error": error}
                else:
                    self.quotes[symbol] = {"error": "没有这只股票的行情"}
                if phase != "open" or not rule.get("enabled", True):
                    continue
                quote = self.quotes.get(symbol) or {}
                if quote.get("error") or not quote.get("fresh"):
                    continue
                pending.extend(self.collect_alerts(rule, quote, now))
            if json.dumps(self.state, sort_keys=True, ensure_ascii=False) != before:
                self.save_state()
            notify = dict(self.config["notify"])
        for item in pending:
            threading.Thread(target=self.send, args=(item, notify), daemon=True).start()
        if phase == "open":
            return 5
        if phase == "lunch":
            return 20
        return 45

    def collect_alerts(self, rule: dict, quote: dict, now: datetime) -> list[dict]:
        price = quote["price"]
        buffer = max(0.02, round(price * 0.0005, 2))
        remembered = self.state.setdefault(rule["id"], {})
        name = quote.get("name") or rule.get("name") or rule["code"]
        alerts = []
        buy = rule.get("buy_below")
        sell = rule.get("sell_above")
        if buy is not None:
            if price <= buy:
                if not remembered.get("buy_latched"):
                    alerts.append(make_alert(name, rule["code"], "buy", price, buy, rule.get("plan") or ""))
                    remembered["buy_latched"] = True
                    remembered["last_alert"] = now.strftime("%H:%M") + " 已提醒加仓"
            elif price >= buy + buffer:
                remembered["buy_latched"] = False
        if sell is not None:
            if price >= sell:
                if not remembered.get("sell_latched"):
                    alerts.append(make_alert(name, rule["code"], "sell", price, sell, rule.get("plan") or ""))
                    remembered["sell_latched"] = True
                    remembered["last_alert"] = now.strftime("%H:%M") + " 已提醒清仓"
            elif price <= sell - buffer:
                remembered["sell_latched"] = False
        return alerts

    def send(self, item: dict, notify: dict) -> list[str]:
        title = item["title"]
        body = item["body"]
        if item.get("kind") != "test":
            self.log(f"{title}。{body}")
        errors = []
        if os.name == "nt" and notify.get("sound", True):
            try:
                play_sound(item.get("kind") or "buy")
            except Exception as exc:
                errors.append(f"声音失败：{exc}")
        if os.name == "nt" and notify.get("desktop", True) and self.popup is not None:
            try:
                self.popup.push(title, body)
            except Exception as exc:
                errors.append(f"弹窗失败：{exc}")
            try:
                desktop_toast(title, body)
            except Exception as exc:
                errors.append(f"系统通知失败：{exc}")
        token = str(notify.get("pushplus_token") or "").strip()
        if token:
            try:
                send_pushplus(token, title, body)
            except Exception as exc:
                errors.append(f"微信失败：{exc}")
        hook = str(notify.get("wecom_webhook") or "").strip()
        if hook:
            try:
                send_wecom(hook, f"{title}\n{body}")
            except Exception as exc:
                errors.append(f"企业微信失败：{exc}")
        for error in errors:
            self.log(error)
        return errors

    def test_notify(self) -> dict:
        with self.lock:
            notify = dict(self.config["notify"])
        if not any(
            [
                notify.get("desktop"),
                notify.get("sound"),
                str(notify.get("pushplus_token") or "").strip(),
                str(notify.get("wecom_webhook") or "").strip(),
            ]
        ):
            raise ValueError("先勾选电脑提醒，或填一个微信渠道")
        errors = self.send(
            {
                "kind": "test",
                "title": "到价提醒测试",
                "body": "这是一条测试。真正跌破加仓价或涨到清仓价时，也是这样叫你。",
            },
            notify,
        )
        wechat = bool(str(notify.get("pushplus_token") or "").strip() or str(notify.get("wecom_webhook") or "").strip())
        if errors:
            return {"ok": False, "message": "；".join(errors)}
        if wechat:
            return {"ok": True, "message": "已发送。看一下电脑和微信。"}
        return {"ok": True, "message": "电脑这边已发送。微信还没填，人离开电脑就收不到。"}


def make_alert(name: str, code: str, kind: str, price: float, line: float, plan: str = "") -> dict:
    if kind == "buy":
        title = f"{name} 跌破 {fmt_price(line)}"
        body = f"{name}（{code}）现价 {fmt_price(price)}，已经到加仓价 {fmt_price(line)}。"
    else:
        title = f"{name} 涨到 {fmt_price(line)}"
        body = f"{name}（{code}）现价 {fmt_price(price)}，已经到清仓价 {fmt_price(line)}。"
    if plan:
        body += f"计划：{plan}"
    return {"kind": kind, "title": title, "body": body}


def public_quote(quote: dict) -> dict | None:
    if not quote:
        return None
    if quote.get("error") and "price" not in quote:
        return {"error": quote["error"], "fresh": False}
    return {
        "price": quote.get("price"),
        "prev_close": quote.get("prev_close"),
        "high": quote.get("high"),
        "low": quote.get("low"),
        "change": quote.get("change"),
        "change_pct": quote.get("change_pct"),
        "clock": quote.get("clock") or "",
        "fresh": bool(quote.get("fresh")),
        "error": quote.get("error") or "",
    }


PAGE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>到价提醒</title>
<style>
  :root {
    color-scheme: light;
    --bg: #efe8dc;
    --ink: #221c16;
    --muted: #74685b;
    --card: #fffaf3;
    --line: #e3d8c8;
    --up: #d23b2f;
    --down: #1b7a45;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    font-family: "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
    background: radial-gradient(900px 280px at 8% -10%, #f7e7cf, transparent 55%), var(--bg);
    color: var(--ink);
  }
  .wrap { width: min(880px, calc(100% - 32px)); margin: 0 auto; padding: 36px 0 72px; }
  .eyebrow { margin: 0 0 8px; color: var(--muted); letter-spacing: 0.14em; font-size: 12px; }
  h1 { margin: 0; font-size: 40px; line-height: 1.05; letter-spacing: -0.045em; }
  .lead { max-width: 40em; color: #4e453c; line-height: 1.65; }
  .status {
    display: inline-flex; gap: 8px; align-items: center;
    padding: 6px 12px; border-radius: 999px; background: #fff;
    border: 1px solid var(--line); font-size: 13px;
  }
  .status i { width: 8px; height: 8px; border-radius: 50%; background: var(--down); display: block; }
  .status.wait i { background: #b9a58c; }
  .status.bad i { background: var(--up); }
  .banner {
    margin: 14px 0 0; padding: 12px 14px; background: #fff4df;
    border: 1px solid #efd7a8; border-radius: 12px; color: #6a4b16; line-height: 1.5;
  }
  form, .settings, .card, .log {
    background: var(--card); border: 1px solid var(--line); border-radius: 18px;
  }
  form {
    margin-top: 18px; padding: 16px;
    display: grid; grid-template-columns: minmax(0, 1.5fr) minmax(110px, 0.8fr) minmax(110px, 0.8fr) auto;
    gap: 12px; align-items: end;
  }
  label { display: flex; flex-direction: column; gap: 6px; font-size: 13px; color: var(--muted); }
  input[type="text"], input[type="number"], input[type="search"] {
    width: 100%; border: 1px solid #ddd2c3; background: #fff; border-radius: 10px;
    padding: 10px 12px; font: inherit; color: var(--ink);
  }
  input:focus { outline: 2px solid #221c16; border-color: #221c16; }
  button, .btn {
    border: 0; background: var(--ink); color: #fffaf3; border-radius: 10px;
    padding: 11px 16px; font: inherit; cursor: pointer;
  }
  button.ghost { background: transparent; color: var(--ink); border: 1px solid #cfc3b2; }
  button.link { background: transparent; color: var(--muted); padding: 6px 0; }
  button:disabled { opacity: 0.45; cursor: default; }
  .field { position: relative; }
  .suggest {
    position: absolute; z-index: 3; left: 0; right: 0; top: calc(100% + 4px);
    background: #fff; border: 1px solid var(--line); border-radius: 12px; overflow: hidden;
    box-shadow: 0 12px 30px rgba(60, 40, 10, 0.08);
  }
  .suggest button {
    display: flex; justify-content: space-between; width: 100%; text-align: left;
    background: #fff; color: var(--ink); border-radius: 0; padding: 9px 12px;
  }
  .suggest button:hover { background: #f6efe4; }
  .error { grid-column: 1 / -1; margin: 0; min-height: 1.2em; color: var(--up); }
  #list { margin-top: 14px; }
  .card { padding: 16px 18px 14px; margin-top: 12px; }
  .card.off { opacity: 0.62; }
  .card.hot-buy { box-shadow: inset 4px 0 0 var(--down); }
  .card.hot-sell { box-shadow: inset 4px 0 0 var(--up); }
  .card-top, .card-foot, .price-row { display: flex; justify-content: space-between; gap: 12px; align-items: baseline; }
  .name { margin: 0; font-size: 18px; }
  .meta, .quiet, .hint, .card-foot { color: var(--muted); font-size: 13px; }
  .price-row { justify-content: flex-start; align-items: baseline; margin: 8px 0 4px; }
  .price { font-size: 34px; letter-spacing: -0.04em; font-variant-numeric: tabular-nums; font-family: Consolas, "Segoe UI", monospace; }
  .chg { font-variant-numeric: tabular-nums; font-weight: 650; }
  .up { color: var(--up); }
  .down { color: var(--down); }
  .lines { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-top: 10px; }
  .line { background: #f6f0e6; border-radius: 12px; padding: 10px; }
  .line b { display: block; font-size: 12px; font-weight: 650; color: var(--muted); }
  .line input { margin-top: 6px; }
  .sub { margin: 6px 0 0; font-size: 13px; }
  .card-error { margin: 8px 0 0; color: var(--up); font-size: 13px; min-height: 1em; }
  .settings, .log { margin-top: 18px; padding: 16px 18px 18px; }
  h2 { margin: 0 0 8px; font-size: 16px; }
  .settings p, .hint { line-height: 1.55; }
  .checks { display: flex; gap: 18px; margin: 8px 0 12px; }
  .check { flex-direction: row; align-items: center; color: var(--ink); }
  .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
  .row { display: flex; gap: 8px; align-items: center; margin-top: 12px; }
  #settings-msg { margin: 8px 0 0; min-height: 1.2em; }
  #log { list-style: none; padding: 0; margin: 8px 0 0; }
  #log li { padding: 7px 0; border-top: 1px solid var(--line); font-size: 13px; color: #4e453c; }
  .note-field { grid-column: 1 / -1; }
  .plan { margin-top: 10px; }
  .empty { padding: 8px 2px 0; color: var(--muted); }
  a { color: #8a4b12; }
  @media (max-width: 800px) {
    form, .grid, .lines { grid-template-columns: 1fr; }
    h1 { font-size: 32px; }
  }
</style>
</head>
<body>
<div class="wrap">
  <p class="eyebrow">只提醒，不下单</p>
  <h1>到价提醒</h1>
  <p class="lead">跌破加仓价、涨到清仓价时发微信，交易计划会写在同一条消息里。这个页面可以关掉，程序在服务器上跑。</p>
  <div id="status" class="status wait"><i></i><span>正在连接</span></div>
  <div id="away" class="banner" hidden></div>

  <form id="add">
    <div class="field">
      <label for="code">股票</label>
      <input id="code" type="search" placeholder="代码或名称，如 600519 / 茅台" autocomplete="off" spellcheck="false">
      <div id="suggest" class="suggest" hidden></div>
    </div>
    <label>跌破加仓
      <input id="buy" type="text" inputmode="decimal" placeholder="价格" autocomplete="off">
    </label>
    <label>涨到清仓
      <input id="sell" type="text" inputmode="decimal" placeholder="价格" autocomplete="off">
    </label>
    <button type="submit" id="add-btn">开始监控</button>
    <label class="note-field">交易计划
      <input id="plan" type="text" maxlength="80" placeholder="到价时发给你，例如：只加 100 股，加完关掉软件" autocomplete="off">
    </label>
    <p id="form-error" class="error"></p>
  </form>

  <div id="list"></div>

  <section class="settings">
    <h2>人离开电脑时怎么叫你</h2>
    <p class="hint">电脑弹窗只在这台机器上有用。个人微信用 <a href="https://www.pushplus.plus" target="_blank" rel="noopener">PushPlus</a> 的 token，实名后每天 200 条免费。放到云服务器时，token 和页面密码写在同目录的 server.env，改完重启程序。</p>
    <div class="checks">
      <label class="check"><input id="desktop" type="checkbox" checked> 电脑弹窗</label>
      <label class="check"><input id="sound" type="checkbox" checked> 声音</label>
    </div>
    <div class="grid">
      <label>PushPlus token
        <input id="token" type="text" placeholder="微信登录后复制的 token" autocomplete="off" spellcheck="false">
      </label>
      <label>企业微信机器人
        <input id="wecom" type="text" placeholder="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=..." autocomplete="off" spellcheck="false">
      </label>
    </div>
    <div class="row">
      <button type="button" id="save">保存通知方式</button>
      <button type="button" id="test" class="ghost">发一条测试</button>
    </div>
    <p id="settings-msg" class="hint"></p>
  </section>

  <section class="log">
    <h2>记录</h2>
    <ul id="log"></ul>
  </section>
</div>
<script>
const codeInput = document.querySelector("#code");
const buyInput = document.querySelector("#buy");
const sellInput = document.querySelector("#sell");
const planInput = document.querySelector("#plan");
const suggestBox = document.querySelector("#suggest");
const formError = document.querySelector("#form-error");
const list = document.querySelector("#list");
const statusBox = document.querySelector("#status");
const away = document.querySelector("#away");
const tokenInput = document.querySelector("#token");
const wecomInput = document.querySelector("#wecom");
const desktopInput = document.querySelector("#desktop");
const soundInput = document.querySelector("#sound");
const settingsMsg = document.querySelector("#settings-msg");
const logBox = document.querySelector("#log");
const cards = new Map();
let settingsDirty = false;
let suggestTimer = 0;

function fmt(value) {
  if (value == null || Number.isNaN(Number(value))) return "--";
  let text = Number(value).toFixed(3).replace(/0+$/, "").replace(/\.$/, "");
  if (!text.includes(".")) text += ".00";
  else if (text.split(".")[1].length < 2) text += "0";
  return text;
}
function fmtPct(value) {
  if (value == null || Number.isNaN(Number(value))) return "--";
  const number = Number(value);
  return (number > 0 ? "+" : "") + number.toFixed(2) + "%";
}
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text != null) node.textContent = text;
  return node;
}
async function post(url, payload) {
  const response = await fetch(url, {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(payload)
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "没保存成功");
  return data;
}

function describe(price, line, side, fresh) {
  if (line == null) return "没设";
  if (price == null) return "等行情";
  const distance = side === "buy" ? price - line : line - price;
  const hit = side === "buy" ? price <= line : price >= line;
  if (!fresh) {
    return hit ? "上次行情已经到线，开盘后才会提醒" : "距线 " + fmt(distance);
  }
  if (side === "buy") return hit ? "已经跌破，看加仓" : "还要跌 " + fmt(distance);
  return hit ? "已经涨到，看清仓" : "还要涨 " + fmt(distance);
}

function buildCard(rule) {
  const card = el("article", "card");
  card.dataset.id = rule.id;
  const top = el("div", "card-top");
  const heading = el("div");
  heading.append(el("h2", "name", rule.name), el("div", "meta"));
  const del = el("button", "link", "移除");
  del.type = "button";
  top.append(heading, del);
  const priceRow = el("div", "price-row");
  priceRow.append(el("div", "price"), el("div", "chg"));
  const quiet = el("div", "quiet");
  const lines = el("div", "lines");
  lines.append(lineBox("跌破加仓", "buy"), lineBox("涨到清仓", "sell"));
  const plan = el("label", "plan");
  const planInputCard = document.createElement("input");
  planInputCard.type = "text";
  planInputCard.maxLength = 80;
  planInputCard.dataset.role = "plan";
  planInputCard.placeholder = "到价时发给你，例如：只加 100 股，加完关掉软件";
  planInputCard.autocomplete = "off";
  plan.append(el("b", "", "交易计划"), planInputCard);
  const foot = el("div", "card-foot");
  const watch = el("label", "check");
  const enabled = document.createElement("input");
  enabled.type = "checkbox";
  enabled.dataset.role = "enabled";
  watch.append(enabled, document.createTextNode(" 监控中"));
  foot.append(watch, el("span", "last"));
  const cardError = el("p", "card-error");
  card.append(top, priceRow, quiet, lines, plan, foot, cardError);
  del.addEventListener("click", async () => {
    del.disabled = true;
    try {
      await post("/api/rules/delete", {id: rule.id});
    } catch (error) {
      cardError.textContent = error.message;
      del.disabled = false;
    }
  });
  card.querySelectorAll("input").forEach((input) => {
    input.addEventListener("change", () => commit(card));
  });
  return card;
}
function lineBox(label, role) {
  const box = el("div", "line");
  const input = document.createElement("input");
  input.type = "text";
  input.inputMode = "decimal";
  input.dataset.role = role;
  input.autocomplete = "off";
  box.append(el("b", "", label), input, el("p", "sub"));
  return box;
}
async function commit(card) {
  const errorNode = card.querySelector(".card-error");
  try {
    await post("/api/rules/update", {
      id: card.dataset.id,
      buy_below: card.querySelector('[data-role="buy"]').value.trim(),
      sell_above: card.querySelector('[data-role="sell"]').value.trim(),
      plan: card.querySelector('[data-role="plan"]').value.trim(),
      enabled: card.querySelector('[data-role="enabled"]').checked
    });
    errorNode.textContent = "";
  } catch (error) {
    errorNode.textContent = error.message;
  }
}
function fillCard(card, rule) {
  card.querySelector(".name").textContent = rule.name;
  const board = rule.board ? rule.board + " " : "";
  card.querySelector(".meta").textContent = board + rule.code;
  const quote = rule.quote;
  const priceNode = card.querySelector(".price");
  const changeNode = card.querySelector(".chg");
  const quiet = card.querySelector(".quiet");
  if (!quote) {
    priceNode.textContent = "--";
    changeNode.textContent = "正在取行情";
    changeNode.className = "chg";
    quiet.textContent = "";
  } else if (quote.error && quote.price == null) {
    priceNode.textContent = "--";
    changeNode.textContent = quote.error;
    changeNode.className = "chg up";
    quiet.textContent = "";
  } else {
    priceNode.textContent = fmt(quote.price);
    changeNode.textContent = fmtPct(quote.change_pct);
    changeNode.className = "chg" + (quote.change_pct > 0 ? " up" : quote.change_pct < 0 ? " down" : "");
    const bits = ["昨收 " + fmt(quote.prev_close), "高 " + fmt(quote.high), "低 " + fmt(quote.low)];
    if (quote.clock) bits.push(quote.clock);
    if (!quote.fresh) bits.push("不是刚刚的行情");
    quiet.textContent = bits.join(" · ");
  }
  const price = quote && quote.price != null ? quote.price : null;
  const fresh = !!(quote && quote.fresh);
  fillLine(card, "buy", rule.buy_below, describe(price, rule.buy_below, "buy", fresh));
  fillLine(card, "sell", rule.sell_above, describe(price, rule.sell_above, "sell", fresh));
  const planField = card.querySelector('[data-role="plan"]');
  if (document.activeElement !== planField) planField.value = rule.plan || "";
  const enabled = card.querySelector('[data-role="enabled"]');
  if (document.activeElement !== enabled) enabled.checked = !!rule.enabled;
  card.classList.toggle("off", !rule.enabled);
  const hotBuy = fresh && rule.buy_below != null && price != null && price <= rule.buy_below;
  const hotSell = fresh && rule.sell_above != null && price != null && price >= rule.sell_above;
  card.classList.toggle("hot-buy", hotBuy && !hotSell);
  card.classList.toggle("hot-sell", hotSell);
  const last = card.querySelector(".last");
  last.textContent = rule.last_alert || (rule.buy_latched || rule.sell_latched ? "这条线已经提醒过" : "还没触发");
}
function fillLine(card, role, value, text) {
  const input = card.querySelector('[data-role="' + role + '"]');
  if (document.activeElement !== input) input.value = value == null ? "" : String(value);
  input.parentElement.querySelector(".sub").textContent = text;
}

function render(data) {
  statusBox.className = "status" + (data.phase === "open" ? "" : " wait");
  statusBox.querySelector("span").textContent = data.status + " · " + data.server_time;
  const wechat = !!(data.notify.pushplus_token || data.notify.wecom_webhook);
  away.hidden = wechat;
  away.textContent = wechat ? "" : "微信还没接上，到价时收不到消息。下面填 PushPlus token。";
  if (document.activeElement !== tokenInput && !settingsDirty) tokenInput.value = data.notify.pushplus_token || "";
  if (document.activeElement !== wecomInput && !settingsDirty) wecomInput.value = data.notify.wecom_webhook || "";
  if (document.activeElement !== desktopInput && !settingsDirty) desktopInput.checked = !!data.notify.desktop;
  if (document.activeElement !== soundInput && !settingsDirty) soundInput.checked = !!data.notify.sound;
  const alive = new Set(data.rules.map((rule) => rule.id));
  for (const [id, card] of cards) {
    if (!alive.has(id)) {
      card.remove();
      cards.delete(id);
    }
  }
  if (!data.rules.length) {
    if (!list.querySelector(".empty")) {
      list.append(el("p", "empty", "还没有监控。比如茅台跌破 1400 加仓，涨到 1600 清仓。"));
    }
  } else {
    const empty = list.querySelector(".empty");
    if (empty) empty.remove();
  }
  for (const rule of data.rules) {
    let card = cards.get(rule.id);
    if (!card) {
      card = buildCard(rule);
      cards.set(rule.id, card);
      list.append(card);
    }
    fillCard(card, rule);
  }
  logBox.replaceChildren();
  const events = data.events && data.events.length ? data.events.slice().reverse() : ["还没有记录"];
  for (const line of events) logBox.append(el("li", "", line));
}

async function refresh() {
  try {
    const response = await fetch("/api/state", {cache: "no-store"});
    if (!response.ok) throw new Error();
    render(await response.json());
  } catch (error) {
    statusBox.className = "status bad";
    statusBox.querySelector("span").textContent = "连不上监控程序";
  }
}

document.querySelector("#add").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = document.querySelector("#add-btn");
  button.disabled = true;
  formError.textContent = "";
  try {
    await post("/api/rules", {
      code: codeInput.value.trim(),
      symbol: codeInput.dataset.symbol || "",
      name: codeInput.dataset.name || "",
      board: codeInput.dataset.board || "",
      buy_below: buyInput.value.trim(),
      sell_above: sellInput.value.trim(),
      plan: planInput.value.trim()
    });
    codeInput.value = "";
    delete codeInput.dataset.symbol;
    delete codeInput.dataset.name;
    delete codeInput.dataset.board;
    buyInput.value = "";
    sellInput.value = "";
    planInput.value = "";
    suggestBox.hidden = true;
    refresh();
  } catch (error) {
    formError.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

codeInput.addEventListener("input", () => {
  delete codeInput.dataset.symbol;
  delete codeInput.dataset.name;
  delete codeInput.dataset.board;
  window.clearTimeout(suggestTimer);
  const query = codeInput.value.trim();
  if (!query) {
    suggestBox.hidden = true;
    return;
  }
  suggestTimer = window.setTimeout(async () => {
    try {
      const response = await fetch("/api/suggest?q=" + encodeURIComponent(query));
      const data = await response.json();
      suggestBox.replaceChildren();
      for (const item of data.items || []) {
        const button = document.createElement("button");
        button.type = "button";
        button.append(el("span", "", item.name), el("span", "meta", (item.board ? item.board + " " : "") + item.code));
        button.addEventListener("mousedown", (event) => {
          event.preventDefault();
          codeInput.value = item.name + " " + item.code;
          codeInput.dataset.symbol = item.symbol;
          codeInput.dataset.name = item.name;
          codeInput.dataset.board = item.board || "";
          suggestBox.hidden = true;
        });
        suggestBox.append(button);
      }
      suggestBox.hidden = !(data.items || []).length;
    } catch (error) {
      suggestBox.hidden = true;
    }
  }, 180);
});
codeInput.addEventListener("blur", () => {
  window.setTimeout(() => { suggestBox.hidden = true; }, 150);
});

for (const input of [tokenInput, wecomInput, desktopInput, soundInput]) {
  input.addEventListener("input", () => { settingsDirty = true; });
  input.addEventListener("change", () => { settingsDirty = true; });
}
document.querySelector("#save").addEventListener("click", async () => {
  settingsMsg.textContent = "正在保存";
  try {
    await post("/api/settings", {
      desktop: desktopInput.checked,
      sound: soundInput.checked,
      pushplus_token: tokenInput.value.trim(),
      wecom_webhook: wecomInput.value.trim()
    });
    settingsDirty = false;
    settingsMsg.textContent = "通知方式已保存";
    refresh();
  } catch (error) {
    settingsMsg.textContent = error.message;
  }
});
document.querySelector("#test").addEventListener("click", async () => {
  settingsMsg.textContent = "正在发送测试";
  try {
    await post("/api/settings", {
      desktop: desktopInput.checked,
      sound: soundInput.checked,
      pushplus_token: tokenInput.value.trim(),
      wecom_webhook: wecomInput.value.trim()
    });
    settingsDirty = false;
    const result = await post("/api/test", {});
    settingsMsg.textContent = result.message;
  } catch (error) {
    settingsMsg.textContent = error.message;
  }
});
refresh();
window.setInterval(refresh, 2000);
</script>
</body>
</html>
"""


def make_handler(engine: Engine):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            if not authorized(self.headers.get("Authorization", "")):
                self.reject_auth()
                return
            parsed = urllib.parse.urlparse(self.path)
            try:
                if parsed.path == "/":
                    self.respond(200, PAGE.encode("utf-8"), "text/html; charset=utf-8")
                elif parsed.path == "/api/state":
                    self.respond_json(200, engine.snapshot())
                elif parsed.path == "/api/suggest":
                    query = (urllib.parse.parse_qs(parsed.query).get("q") or [""])[0]
                    self.respond_json(200, {"items": suggest_stocks(query)})
                else:
                    self.respond_json(404, {"error": "没有这个地址"})
            except Exception as exc:
                self.respond_json(500, {"error": str(exc)})

        def do_POST(self) -> None:
            if not authorized(self.headers.get("Authorization", "")):
                self.reject_auth()
                return
            parsed = urllib.parse.urlparse(self.path)
            try:
                payload = self.read_json()
                if parsed.path == "/api/rules":
                    engine.add_rule(payload)
                elif parsed.path == "/api/rules/update":
                    engine.update_rule(payload)
                elif parsed.path == "/api/rules/delete":
                    engine.delete_rule(payload)
                elif parsed.path == "/api/settings":
                    engine.update_settings(payload)
                elif parsed.path == "/api/test":
                    self.respond_json(200, engine.test_notify())
                    return
                else:
                    self.respond_json(404, {"error": "没有这个地址"})
                    return
                self.respond_json(200, {"ok": True})
            except ValueError as exc:
                self.respond_json(400, {"error": str(exc)})
            except Exception as exc:
                self.respond_json(500, {"error": str(exc)})

        def read_json(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            if length > 100_000:
                raise ValueError("内容太大")
            raw = self.rfile.read(length) if length else b""
            if not raw:
                return {}
            try:
                payload = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError as exc:
                raise ValueError("请求不是 JSON") from exc
            if not isinstance(payload, dict):
                raise ValueError("请求格式不对")
            return payload

        def reject_auth(self) -> None:
            body = "需要密码".encode("utf-8")
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="stock-alert"')
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def respond(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def respond_json(self, status: int, payload: dict) -> None:
            self.respond(status, json.dumps(payload, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

        def log_message(self, fmt: str, *args) -> None:
            return

    return Handler


def bind_server(handler) -> tuple[ThreadingHTTPServer, int]:
    host, ports = listen_address()
    ensure_public_password(host)
    last_error = None
    for port in ports:
        try:
            server = ThreadingHTTPServer((host, port), handler)
            server.daemon_threads = True
            return server, port
        except OSError as exc:
            last_error = exc
    span = str(ports[0]) if len(ports) == 1 else f"{ports[0]} 到 {ports[-1]}"
    raise RuntimeError(f"{host} 的 {span} 端口被占用了：{last_error}")


def main() -> None:
    load_server_env()
    host, _ports = listen_address()
    ensure_public_password(host)
    engine = Engine()
    keep_awake(True)
    server, port = bind_server(make_handler(engine))
    threading.Thread(target=engine.loop, name="quotes", daemon=True).start()
    shown_host = "127.0.0.1" if host in {"0.0.0.0", "::"} else host
    url = f"http://{shown_host}:{port}"
    print(f"到价提醒已启动：{url}", flush=True)
    if host in {"127.0.0.1", "localhost", "::1"}:
        print("这个窗口别关。关掉之后，跌破和涨到都不会再叫你。", flush=True)
    else:
        print("正在监听外网。打开页面时，用户名随便填，密码是 server.env 里的 ALERT_PASSWORD。", flush=True)
        print("微信 token 以 server.env 里的 PUSHPLUS_TOKEN 为准，改完要重启。", flush=True)
    if env_text("ALERT_OPEN_BROWSER", "1") != "0" and host in {"127.0.0.1", "localhost", "::1"}:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("已停止")
    finally:
        engine.stop.set()
        keep_awake(False)
        server.server_close()


if __name__ == "__main__":
    main()
