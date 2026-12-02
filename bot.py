import asyncio
import io
import json
import os
import re
import socket
import struct
import threading
import time
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import a2s
import discord
import matplotlib.dates as mdates
from discord.ext import tasks
from dotenv import load_dotenv
from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.figure import Figure
from matplotlib.ticker import FuncFormatter

load_dotenv()

TOKEN = os.getenv("DISCORD_TOKEN")
CHANNEL_ID = int(os.getenv("CHANNEL_ID", "0"))
INTERVAL = int(os.getenv("UPDATE_INTERVAL", "60"))
HISTORY_HOURS = int(os.getenv("HISTORY_HOURS", "24"))
TZ = ZoneInfo(os.getenv("TIMEZONE", "Asia/Jakarta"))
DATA_FILE = Path(os.getenv("DATA_FILE", "data.json"))


MAX_SERVERS = 4  # hard limit: only the first 4 entries of SERVERS are used


def parse_servers() -> list[tuple[str, int]]:
    """SERVERS="host:port,host:port,..." (max. MAX_SERVERS servers)."""
    raw = os.getenv("SERVERS", "").strip()
    if not raw:  # backwards compatible with the single-server version
        raw = f"{os.getenv('SERVER_IP', '127.0.0.1')}:{os.getenv('SERVER_PORT', '27015')}"
    servers = []
    for item in raw.split(","):
        item = item.strip()
        if item:
            host, _, port = item.partition(":")
            servers.append((host, int(port or 27015)))
    if len(servers) > MAX_SERVERS:
        print(f"WARNING: SERVERS has {len(servers)} entries, only the first "
              f"{MAX_SERVERS} are monitored.", flush=True)
    return servers[:MAX_SERVERS]


SERVERS = parse_servers()


# RCON password per server: RCON_PASSWORD_<n> (n = position in SERVERS, starting
# at 1) overrides the shared RCON_PASSWORD. Empty = RCON disabled for that server.
RCON_PASSWORDS = [
    os.getenv(f"RCON_PASSWORD_{n}") or os.getenv("RCON_PASSWORD") or None
    for n in range(1, len(SERVERS) + 1)
]

# Maintenance mode per server: MAINTENANCE_<n> (n = position in SERVERS, starting
# at 1) = true/false. While true, the server is not queried and its card shows
# "Maintenance" instead of Online/Offline.
MAINTENANCE = [
    os.getenv(f"MAINTENANCE_{n}", "").strip().lower() in ("1", "true", "yes", "on")
    for n in range(1, len(SERVERS) + 1)
]

# File with bot names, one per line (re-read automatically when it changes).
# Default: bot_names.txt next to data.json.
BOT_NAMES_FILE = Path(os.getenv("BOT_NAMES_FILE", str(DATA_FILE.parent / "bot_names.txt")))

# Graph colors (readable on both Discord light and dark themes)
MUTED, RED, ACCENT = "#8b94a8", "#ff5d5d", "#4da3ff"


# ---------------------------------------------------------------- data
def new_state(addr: str) -> dict:
    return {"history": [], "name": addr, "map": "-", "max_players": 32}


def load_data() -> dict:
    default = {"message_id": None, "servers": {}}
    if DATA_FILE.exists():
        try:
            data = json.loads(DATA_FILE.read_text())
            if "servers" in data:
                return data
        except Exception:
            pass
    return default


def save_data(data: dict) -> None:
    DATA_FILE.write_text(json.dumps(data))


# ---------------------------------------------------------------- RCON (Source protocol)
def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("RCON connection closed")
        buf += chunk
    return buf


def rcon_command(host: str, port: int, password: str, command: str, timeout: float = 3.0) -> str:
    """Run one RCON command over TCP and return its full output (blocking)."""
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)

        def send(pid: int, ptype: int, body: str) -> None:
            payload = struct.pack("<ii", pid, ptype) + body.encode("utf-8") + b"\x00\x00"
            s.sendall(struct.pack("<i", len(payload)) + payload)

        def recv() -> tuple[int, int, str]:
            (size,) = struct.unpack("<i", _recv_exact(s, 4))
            if size < 10 or size > 16384:
                raise ValueError("bad RCON packet size")
            data = _recv_exact(s, size)
            pid, ptype = struct.unpack("<ii", data[:8])
            return pid, ptype, data[8:-2].decode("utf-8", "replace")

        send(1, 3, password)  # SERVERDATA_AUTH
        for _ in range(5):
            pid, ptype, _body = recv()
            if ptype == 2:  # SERVERDATA_AUTH_RESPONSE
                if pid == -1:
                    raise PermissionError("RCON authentication failed (wrong password?)")
                break
        else:
            raise ConnectionError("no RCON auth response")

        send(2, 2, command)  # SERVERDATA_EXECCOMMAND
        send(3, 0, "")       # empty packet: the server echoes it back after the output
        out = []
        for _ in range(100):
            pid, _ptype, body = recv()
            if pid == 3:
                break
            out.append(body)
        return "".join(out)


# "# userid [index] "name" uniqueid connected ping loss ..."  (bots: '# 3 "Dave" BOT active')
STATUS_RE = re.compile(
    r'^#\s*(\d+)\s+(?:\d+\s+)?"(.*)"\s+(\S+)'
    r'(?:\s+(\d+:\d+(?::\d+)?)\s+(\d+)\s+(\d+))?',
    re.M,
)


def parse_connected(text: str | None) -> int:
    """'05:12' or '1:02:33' -> seconds."""
    if not text:
        return 0
    parts = [int(x) for x in text.split(":")]
    if len(parts) == 2:
        parts = [0] + parts
    h, m, s = parts
    return h * 3600 + m * 60 + s


def rcon_players(host: str, port: int, password: str) -> list[dict]:
    """Real players (no bots, no SourceTV) with time on server and ping, via `status`."""
    text = rcon_command(host, port, password, "status")
    candidates = [l for l in text.splitlines() if l.startswith("#") and '"' in l]
    matches = list(STATUS_RE.finditer(text))
    if len(candidates) != len(matches):
        raise ValueError("could not parse RCON status output")
    players = []
    for m in matches:
        _userid, name, uid, connected, ping, _loss = m.groups()
        if uid.upper() in ("BOT", "HLTV") or is_bot_name(name):
            continue
        players.append({
            "name": name,
            "seconds": parse_connected(connected),
            "ping": int(ping) if ping else None,
            "kills": None,  # filled in from the A2S player list
        })
    return players


# ---------------------------------------------------------------- query
_bot_cache = {"mtime": None, "names": {"sourcetv"}, "warned": False}
_bot_lock = threading.Lock()


def _norm(name: str) -> str:
    return " ".join(name.split()).casefold()


def load_bot_names() -> set[str]:
    """Bot names from BOT_NAMES_FILE (case-insensitive, extra spaces ignored)."""
    with _bot_lock:
        try:
            mtime = BOT_NAMES_FILE.stat().st_mtime
        except OSError:
            if not _bot_cache["warned"]:
                print(f"WARNING: {BOT_NAMES_FILE} not found, bot names are not filtered.", flush=True)
                _bot_cache["warned"] = True
            return _bot_cache["names"]
        if mtime != _bot_cache["mtime"]:
            lines = BOT_NAMES_FILE.read_text(encoding="utf-8-sig").splitlines()
            _bot_cache["names"] = {_norm(l) for l in lines if l.strip()} | {"sourcetv"}
            _bot_cache["mtime"] = mtime
            _bot_cache["warned"] = False
            print(f"Loaded {len(_bot_cache['names'])} bot names from {BOT_NAMES_FILE}", flush=True)
        return _bot_cache["names"]


def is_bot_name(name: str) -> bool:
    return _norm(name) in load_bot_names()


def a2s_players(info, raw) -> tuple[list[dict], int, bool]:
    """Fallback without RCON. Returns (player list, human count, list_may_contain_bots)."""
    # 1) A2S_INFO already reports how many of the players are bots
    humans = max(info.player_count - info.bot_count, 0)
    # 2) Cross-check with the player list, in case bots are reported as players
    players = [
        {"name": p.name or "(connecting)", "seconds": p.duration, "ping": None, "kills": p.score}
        for p in raw if not is_bot_name(p.name)
    ]
    if not raw:
        return [], humans, False
    count = min(humans, len(players))
    return players, count, len(players) > count


def query_server(host: str, port: int, rcon_pw: str | None = None) -> dict | None:
    """Query the server (blocking). Returns None if it is down / times out."""
    addr = (host, port)
    try:
        info = a2s.info(addr, timeout=3)
    except Exception:
        return None
    try:
        raw = a2s.players(addr, timeout=3)  # name, score (kills), time
    except Exception:
        raw = []

    players, count, mixed, rcon_state = None, 0, False, "off"
    if rcon_pw:
        try:
            players = rcon_players(host, port, rcon_pw)
            kills = {_norm(p.name): p.score for p in raw}
            for p in players:
                p["kills"] = kills.get(_norm(p["name"]))
            count, rcon_state = len(players), "ok"
        except Exception:
            rcon_state = "failed"
    if players is None:
        players, count, mixed = a2s_players(info, raw)

    return {
        "name": info.server_name,
        "map": info.map_name,
        "players": count,
        "max_players": info.max_players,
        "player_list": players,
        "rcon": rcon_state,   # "ok" | "off" | "failed"
        "mixed": mixed,       # list might still contain bots (no RCON)
    }


# ---------------------------------------------------------------- player list text
def fmt_duration(seconds: float) -> str:
    s = int(seconds)
    h, rest = divmod(s, 3600)
    m, s = divmod(rest, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def clean_name(name: str, width: int = 16) -> str:
    name = re.sub(r"[`\r\n\t]", " ", name).strip() or "(unnamed)"
    return name if len(name) <= width else name[: width - 1] + "…"


def players_field(srv: dict | None, maintenance: bool = False,
                  limit: int = 1000) -> tuple[str, str]:
    """Embed field of a server card: table of players (name, kills, time, ping).
    Discord allows max 1024 characters per field value."""
    if maintenance:
        return "Players online", "Server is under maintenance."
    if srv is None:
        return "Players online", "Server is offline."

    name = f"Players online ({srv['players']})"
    if srv["rcon"] == "off":
        note = "\n*Ping and exact bot filtering need RCON (set RCON_PASSWORD).*"
    elif srv["rcon"] == "failed":
        note = "\n*RCON failed, so ping is unavailable. Check RCON_PASSWORD.*"
    else:
        note = ""
    if srv["mixed"] and srv["rcon"] != "off":
        note += "\n*Bots may appear in this list.*"

    plist = srv["player_list"]
    if not plist:
        text = "No players online" if srv["players"] == 0 else "Player list unavailable"
        return name, f"{text}{note}"

    # scoreboard order: most kills first, then longest on the server
    plist = sorted(plist, key=lambda p: (-(p["kills"] if p["kills"] is not None else -1), -p["seconds"]))
    head = f"{'#':>2}  {'Name':<14}  {'Kills':>5}  {'Time':<8}  {'Ping':>5}"
    lines = [head]
    used = len(note) + len(head) + 12  # code fence + spare
    for i, p in enumerate(plist, 1):
        kills = str(p["kills"]) if p["kills"] is not None else "-"
        ping = f"{p['ping']}ms" if p["ping"] is not None else "-"
        row = (f"{i:>2}  {clean_name(p['name'], 14):<14}  {kills:>5}  "
               f"{fmt_duration(p['seconds'])}  {ping:>5}")
        if used + len(row) + 1 > limit - 20:  # keep room for the "+N more" line
            lines.append(f"... +{len(plist) - (i - 1)} more")
            break
        lines.append(row)
        used += len(row) + 1
    table = "\n".join(lines)
    return name, f"```\n{table}\n```{note}"


def footer_time() -> str:
    """'Today at 2:52 PM GMT+7' in the configured TIMEZONE."""
    now = datetime.now(TZ)
    total = int(now.utcoffset().total_seconds() // 60)
    sign = "+" if total >= 0 else "-"
    h, m = divmod(abs(total), 60)
    gmt = f"GMT{sign}{h}" + (f":{m:02d}" if m else "")
    clock = now.strftime("%I:%M %p").lstrip("0")
    return f"Today at {clock} {gmt}"


# ---------------------------------------------------------------- graph + cards
def time_axis(ax, span: float) -> None:
    """Detailed time axis: HH:MM labels on clock-aligned steps, small ticks in
    between, and the date under the label at midnight. The step follows the span."""
    # (label step, small tick step) in minutes, by time span in seconds
    table = [(1200, (2, 1)), (3600, (10, 5)), (3 * 3600, (15, 5)), (6 * 3600, (30, 10)),
             (12 * 3600, (60, 15)), (30 * 3600, (120, 60)), (3 * 86400, (360, 60)),
             (8 * 86400, (720, 180))]
    major, minor = next((m for limit, m in table if span <= limit), (1440, 360))

    def locator(step: int):
        if step < 60:
            return mdates.MinuteLocator(byminute=range(0, 60, step), tz=TZ)
        if step < 1440:
            return mdates.HourLocator(byhour=range(0, 24, step // 60), tz=TZ)
        return mdates.HourLocator(byhour=[0], tz=TZ)

    def label(x, pos=None):
        dt = mdates.num2date(x, TZ)
        text = dt.strftime("%H:%M")
        return text + "\n" + dt.strftime("%d %b") if dt.hour == 0 and dt.minute == 0 else text

    ax.xaxis.set_major_locator(locator(major))
    ax.xaxis.set_minor_locator(locator(minor))
    ax.xaxis.set_major_formatter(FuncFormatter(label))


def render_graph(st: dict) -> bytes:
    """Transparent PNG with only the player graph."""
    hist = st["history"]
    maxp = st["max_players"]

    fig = Figure(figsize=(10, 5.6), dpi=110)
    fig.patch.set_alpha(0)
    FigureCanvasAgg(fig)

    ax = fig.add_axes([0.06, 0.13, 0.925, 0.77])
    ax.patch.set_alpha(0)
    if len(hist) >= 2:
        xs = [datetime.fromtimestamp(h[0], TZ) for h in hist]
        ys = [h[1] for h in hist]
        ax.fill_between(xs, ys, color=ACCENT, alpha=0.25, step="post")
        ax.step(xs, ys, color=ACCENT, linewidth=2.6, where="post")
        ax.set_xlim(xs[0], xs[-1])
        time_axis(ax, (xs[-1] - xs[0]).total_seconds())
    else:
        ax.text(0.5, 0.5, "Collecting data...", color=MUTED, ha="center",
                va="center", transform=ax.transAxes, fontsize=15)
    # Dynamic scale in steps of 5: 0-10 while quiet, then 15, 20, 25 ... up to max players
    peak = max((h[1] for h in hist), default=0)
    top = max(1, min(maxp, max(10, -(-peak // 5) * 5 + 5)))
    ticks = list(range(0, top + 1, 5))
    if top == maxp and maxp % 5:
        ticks.append(maxp)
    ax.set_yticks(ticks)
    ax.set_ylim(0, top * 1.04)
    if top >= maxp:  # the dashed max line is only drawn once the scale reaches it
        ax.axhline(maxp, color=RED, linestyle="--", linewidth=1.2, alpha=0.6)
    ax.text(0.995, 1.015, f"Max {maxp} players", transform=ax.transAxes,
            ha="right", va="bottom", color=RED, fontsize=11, alpha=0.9)
    ax.set_title(f"Players — last {HISTORY_HOURS} hours", color=MUTED,
                 fontsize=13, loc="left", pad=10)
    ax.grid(color=MUTED, alpha=0.2, linewidth=0.8)
    ax.grid(which="minor", axis="x", color=MUTED, alpha=0.08, linewidth=0.6)
    ax.tick_params(which="both", colors=MUTED)
    ax.tick_params(axis="y", labelsize=11)
    ax.tick_params(axis="x", which="major", labelsize=12, length=6, width=1.2)
    ax.tick_params(axis="x", which="minor", length=3, width=0.8)
    for sp in ax.spines.values():
        sp.set_visible(False)

    buf = io.BytesIO()
    fig.savefig(buf, format="png", transparent=True)
    return buf.getvalue()


def server_embed(addr: str, srv: dict | None, st: dict, filename: str,
                 maintenance: bool = False) -> discord.Embed:
    online = srv is not None
    if maintenance:
        color, status = discord.Color.orange(), "🟠 Maintenance"
    elif online:
        color, status = discord.Color.green(), "🟢 Online"
    else:
        color, status = discord.Color.red(), "🔴 Offline"
    embed = discord.Embed(
        title=st["name"][:100],
        description=f"**Server IP:**\n```\n{addr}\n```",
        color=color,
    )
    embed.add_field(name="Players", value=f"{st['history'][-1][1]}/{st['max_players']}")
    embed.add_field(name="Map", value=st["map"])
    embed.add_field(name="Status", value=status)
    fname, fvalue = players_field(srv, maintenance)
    embed.add_field(name=fname, value=fvalue, inline=False)
    embed.set_image(url=f"attachment://{filename}")
    return embed


# ---------------------------------------------------------------- bot
class MonitorBot(discord.Client):
    def __init__(self):
        super().__init__(intents=discord.Intents.default())
        self.data = load_data()

    async def setup_hook(self):
        self.update_status.change_interval(seconds=INTERVAL)
        self.update_status.start()

    async def on_ready(self):
        listing = ", ".join(f"{h}:{p}" for h, p in SERVERS)
        print(f"Logged in as {self.user} | monitoring {len(SERVERS)} server(s): {listing}")

    @tasks.loop(seconds=60)
    async def update_status(self):
        # Query all servers in parallel
        async def no_query():
            return None

        results = await asyncio.gather(*(
            no_query() if maint else asyncio.to_thread(query_server, h, p, pw)
            for (h, p), pw, maint in zip(SERVERS, RCON_PASSWORDS, MAINTENANCE)
        ))
        now = time.time()
        cutoff = now - HISTORY_HOURS * 3600

        embeds, images = [], []
        for n, ((host, port), srv, maint) in enumerate(zip(SERVERS, results, MAINTENANCE), start=1):
            addr = f"{host}:{port}"
            online = srv is not None
            st = self.data["servers"].setdefault(addr, new_state(addr))
            if online:
                st.update(name=srv["name"], map=srv["map"], max_players=srv["max_players"])
            st["history"].append([now, srv["players"] if online else 0, online])
            st["history"] = [h for h in st["history"] if h[0] >= cutoff]

            filename = f"server{n}.png"
            images.append((filename, await asyncio.to_thread(render_graph, st)))
            embeds.append(server_embed(addr, srv, st, filename, maint))

        # Discord's own embed timestamp can't show a timezone label, so the time is
        # written into the footer text instead.
        embeds[-1].set_footer(text=f"Updates every {INTERVAL} seconds • {footer_time()}")

        def make_files():
            return [discord.File(io.BytesIO(png), filename=fn) for fn, png in images]

        channel = self.get_channel(CHANNEL_ID) or await self.fetch_channel(CHANNEL_ID)
        # older versions of this bot used 1-2 messages (or text)
        ids = self.data.get("message_ids") or (
            [self.data["message_id"]] if self.data.get("message_id") else [])

        async def delete_ids(old_ids):
            for old in old_ids:
                try:
                    await channel.get_partial_message(old).delete()
                except discord.HTTPException:
                    pass  # already deleted / no permission

        # Edits never mark a channel unread, a new message does. Send the new card
        # first, then delete the old one so the channel is never empty and shows
        # as unread (white dot + white channel name) on every update.
        msg = await channel.send(embeds=embeds, files=make_files())
        await delete_ids(ids)
        self.data["message_id"] = msg.id
        self.data.pop("message_ids", None)
        save_data(self.data)

    @update_status.before_loop
    async def before_update(self):
        await self.wait_until_ready()


if __name__ == "__main__":
    if not TOKEN or not CHANNEL_ID:
        raise SystemExit("Set DISCORD_TOKEN and CHANNEL_ID in the .env file")
    MonitorBot().run(TOKEN)
