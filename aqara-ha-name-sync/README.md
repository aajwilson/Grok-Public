# aqara-ha-name-sync

Copy the device names (and, optionally, the rooms) you have set in the **Aqara** app into **Home Assistant**, so your Home Assistant device names and areas match Aqara.

- Python **3.9 or newer**, **standard library only** — nothing to \`pip install\`.
- **Dry-run by default.** Nothing in Home Assistant changes unless you add \`--apply\`.
- Works over plain \`http://\`/\`ws://\` on your LAN, and over encrypted \`https://\`/\`wss://\` with normal certificate checking.
- Talks only to the Home Assistant URL you give it. It never contacts Aqara or any other server.

## What it changes (and what it doesn't)

For each Home Assistant device that belongs to Aqara, the script looks for the matching Aqara device by serial number / device ID and then:

- sets the Home Assistant device's **user name** (\`name_by_user\`) to the Aqara \`deviceName\`;
- sets the Home Assistant device's **area** (\`area_id\`) to the Home Assistant area whose name matches the Aqara room (only if you supply the rooms file, and only if an area with that name exists).

It does **not**:

- delete or add devices or integrations;
- change entity IDs;
- change automations, scripts, dashboards or helpers;
- restart Home Assistant;
- overwrite anything when a match is ambiguous — those devices are skipped and reported as \`AMBIGUOUS\`.

> **Back up Home Assistant first.** Before running with \`--apply\`, take a Home Assistant backup (Settings → System → Backups). Device names and areas can be edited back by hand, but a backup is the easy undo.

## Requirements

- Python 3.9+ (\`python3 --version\`)
- A Home Assistant long-lived access token for an **admin** user (device registry changes need admin rights)
- Two JSON exports from Aqara (devices, and optionally rooms) — see below

## 1. Export your Aqara devices and rooms

Export your device list and room (position) list from the **Aqara Developer Platform / Open API** (for example with the "query device info" and "query position info" API calls, or with a tool you already use to call the Aqara Open API) and save the results as JSON files.

The script only reads these fields:

| File | Fields used |
| --- | --- |
| \`aqara_devices.json\` | \`did\`, \`serial\` (optional), \`deviceName\`, \`positionId\` |
| \`aqara_rooms.json\` | \`positionId\`, \`positionName\` |

Both files should be a JSON list of objects. A wrapper such as \`{"result": {"data": [...]}}\`, as returned directly by the Open API, is also accepted.

See [examples/aqara_devices.example.json](examples/aqara_devices.example.json) and [examples/aqara_rooms.example.json](examples/aqara_rooms.example.json) for the expected shape. Those examples are **made-up dummy data**.

> ⚠️ **Never commit or share your real Aqara JSON exports publicly.** They contain your real device IDs, serial numbers and room names, which describe your home. Keep them out of Git (this folder's examples are the only JSON that belongs in a public repository).

## 2. Create a Home Assistant long-lived access token

1. In Home Assistant, click your user profile (bottom left).
2. Open the **Security** tab.
3. Under **Long-lived access tokens**, click **Create token**, give it a name, and copy the token.
4. Put it in an environment variable — don't paste it into the script or a file you might share:

\`\`\`bash
export HA_TOKEN='paste-your-token-here'
\`\`\`

On Windows PowerShell:

\`\`\`powershell
$env:HA_TOKEN = 'paste-your-token-here'
\`\`\`

If you keep the token in a differently named variable, point the script at it with \`--token-env MY_VARIABLE\`. The token is never printed and never written to the report.

### Home Assistant URL

The default URL is \`http://homeassistant.local:8123\`. Change it with \`--url\` or the \`HA_URL\` environment variable.

- \`http://\` and \`ws://\` → plain connection, default port **8123**
- \`https://\` and \`wss://\` → TLS encrypted, default port **443**

Use \`https://\`/\`wss://\` whenever you connect remotely or through a TLS reverse proxy (such as Nabu Casa), so the token is encrypted in transit. Certificates are verified normally. \`--insecure\` turns verification off; use it **only** for a self-signed certificate on your own trusted LAN.

## 3. Dry-run, review, then apply

**Dry-run** (no changes are written) and save the plan for review:

\`\`\`bash
python3 aqara_ha_name_sync.py aqara_devices.json --rooms aqara_rooms.json --report plan.json
\`\`\`

The rooms file is optional. Without it, only names are synced:

\`\`\`bash
python3 aqara_ha_name_sync.py aqara_devices.json
\`\`\`

Each line shows what would change, for example:

\`\`\`text
DRY-RUN: 'Motion Sensor' -> 'Living Room Motion Sensor' (area=Living Room)
AMBIGUOUS (skipped): 'Door Sensor' matches 2 Aqara devices: 'Back Door', 'Front Door'

Summary (dry-run, no changes written):
  HA Aqara devices scanned : 12
  Proposed updates         : 5
  Already up to date       : 6
  Ambiguous (skipped)      : 1
  Unmatched HA devices     : 0
  Aqara devices not in HA  : 2
\`\`\`

**Review** the output and \`plan.json\`. Check that every proposed name and area is what you expect. \`AMBIGUOUS\` means two or more Aqara devices share the same identifier (or one Home Assistant device matched more than one Aqara device); the script never guesses in that case, so rename those devices by hand.

**Apply** once you are happy (after taking a backup):

\`\`\`bash
python3 aqara_ha_name_sync.py aqara_devices.json --rooms aqara_rooms.json --apply --report applied.json
\`\`\`

Lines are then marked \`OK\` or \`FAIL\`, and the summary shows applied and failed counts. The exit code is \`0\` on success, \`1\` if any update failed, and \`2\` for connection, authentication, input or API errors.

### Room names that differ from Home Assistant area names

If an Aqara room is called something different from the Home Assistant area (for example Aqara "Master Bedroom" vs Home Assistant "Bedroom 1"), supply an aliases file:

\`\`\`json
{
  "master bedroom": ["bedroom 1"]
}
\`\`\`

Keys are lowercase Aqara room names; values are a list of lowercase Home Assistant area names to try, in order. See [examples/room_aliases.example.json](examples/room_aliases.example.json).

\`\`\`bash
python3 aqara_ha_name_sync.py aqara_devices.json --rooms aqara_rooms.json --aliases room_aliases.json --report plan.json
\`\`\`

If no area matches a room, the name is still synced and a note tells you the room could not be matched.

## Options

| Option | Meaning |
| --- | --- |
| \`--rooms FILE\` | Aqara rooms JSON (can also be given as a second positional argument) |
| \`--aliases FILE\` | Room-name → area-name mapping JSON |
| \`--report FILE\` | Write the full plan / results as JSON |
| \`--apply\` | Actually write the changes (default is dry-run) |
| \`--url URL\` | Home Assistant URL (overrides \`HA_URL\`) |
| \`--token-env NAME\` | Environment variable holding the token (default \`HA_TOKEN\`) |
| \`--timeout SECONDS\` | Socket timeout (default 30) |
| \`--insecure\` | Skip TLS certificate verification (self-signed LAN certificates only) |
| \`--version\` | Print version |

## How matching works

Aqara \`did\` values carry a prefix such as \`lumi.\`, \`lumi1.\`, \`lumi3.\` or \`matt.\`; Home Assistant usually stores the bare serial, sometimes as \`serial_<serial>\` in the device identifiers. The script normalises both sides (lower-case, prefix removed, \`virtual.\` handled) and matches on the result. Every Aqara device that carries an identifier is indexed, so duplicates are detected instead of silently picking the first one.

## Tests

\`\`\`bash
python3 -m unittest discover -v
\`\`\`

The tests start small mock Home Assistant WebSocket servers on localhost (plain and TLS) and never touch a real Home Assistant.

## Licence

MIT.
