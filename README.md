# Server Monitoring Discord Bot

Discord bot that monitors multiple Source Engine game servers (CS:S, CS:GO, etc.) using A2S queries and optional RCON for player latency, displaying server status cards and player-count history graphs in a single auto-updated Discord message.

## Setup

1. Copy `.env.example` to `.env` and fill in your `DISCORD_TOKEN`, `CHANNEL_ID`, `SERVERS`, and optional `RCON_PASSWORD_*` / `MAINTENANCE_*` values.
2. Adjust `bot_names.txt` if you want to filter out specific bot names from player counts.
3. Run with Python or Docker:

```bash
pip install -r requirements.txt
python bot.py
```

```bash
docker compose up -d --build
```
