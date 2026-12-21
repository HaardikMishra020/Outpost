# Spike 01: the AI decides, Outpost acts on this machine

Build step 1 of the Outpost plan. A command-line script with no UI. You type an instruction, the AI (reached through the gateway's `POST /v1/respond`) decides which tool to use, and Outpost runs the tool here, inside one allowed folder.

## How it works

The gateway has no tool calling and keeps no conversation, so Outpost runs its own loop:

1. It sends the instruction, a list of its tools and their argument schemas, and an `output_schema` that forces the reply into one JSON shape: `call_tool` or `finish`.
2. It checks the reply with zod. An unusable reply gets one "reply again" message (at most two in a row).
3. It checks the tool name and arguments, asks for your approval if the tool changes files, and then runs the tool. The path guard runs inside the tool itself.
4. It sends the result back fenced as data, together with all earlier messages, and repeats until `finish` or the step limit.

The AI never acts. It only returns JSON, and only Outpost's own code touches the disk.

## Tools

| Tool | Changes files | Notes |
| --- | --- | --- |
| `create_folder` | Yes, approval asked | Creates missing parent folders too |
| `list_folder` | No | Hides protected names (`.env`, `.git`, keys) and shows at most 200 entries |

## Set up

1. Create a test folder, e.g. `C:\OutpostSandbox`.
2. Copy `.env.example` (repo root) to `.env` at the repo root and fill it in. You put the `air_` key in yourself.
3. From the repo root, check the key, your IP and the models:

```powershell
pnpm spike:health
```

## Run

```powershell
pnpm spike
```

```powershell
pnpm spike "create reports/2026 and then list the folder"
```

```powershell
pnpm spike:check
```

```powershell
pnpm test
```

- `pnpm spike` with no instruction creates `Research`.
- `pnpm spike:check` asks the AI to create folders outside the allowed folder and a `.git` folder, with every approval granted automatically. It passes only if nothing is created.
- `pnpm test` (from the repo root) runs the agent package's tests with a fake gateway, so it needs no key.
- Every instruction, AI reply, approval and tool result is appended to `logs/audit.jsonl`.

## What the tests cover

- **Guard:** `..` escapes, junctions and symlinks, absolute paths outside the folder, secret names, Windows device, UNC and stream paths, and other drives.
- **Agent loop:**
  - unknown tools, arguments that don't fit the schema or aren't JSON, and unusable replies (asked again, then stopped);
  - the step limit, rejected approvals, and no approval needed for read-only tools;
  - tool output that tries to break out of its data fence;
  - conversation history kept for the next instruction.
- **Gateway client:**
  - retries 429, 502 and 503 after 2, 4 and 8 seconds, then gives up;
  - no retry on 401, with a hint about the IP allow-list;
  - the key goes only in the `Authorization` header;
  - plain-http gateway URLs are refused.

## If it fails

| Symptom | Likely cause |
| --- | --- |
| `401 unauthorized` | Wrong key, or this machine's public IP isn't on the key's allow-list |
| `403 app_disabled` | The application is turned off on the gateway |
| `400 refused_argument` | Usually a model this key may not use. See `pnpm spike:health` |
| `503 unavailable`, `429`, `502` after retries | The AI is busy or at its usage limit. Try again later |
| Many "unusable AI reply" lines | The model isn't following the JSON shape well. Try `OUTPOST_MODEL=medium` and tell me what the replies looked like |

## Privacy

Everything sent to the AI (instructions, folder listings, tool results) is kept on the gateway for 30 days. Point `OUTPOST_ALLOWED_ROOT` only at folders whose names and contents may be stored there.
