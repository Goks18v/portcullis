# Engineering decisions

Each choice has a reason and a cost.

## The server

| Decision | Why |
|---|---|
| FastAPI | Checks the type and length of every field before our code runs |
| Listens on 127.0.0.1 | Only this computer can reach it |
| Host header check | Stops **DNS rebinding**, where a web page points its own name at your computer |
| JSON only for changes | Stops **CSRF**: a hostile page cannot send JSON to us without permission we never give |
| Size limit before reading | A huge body is refused early |
| Rate limit with a fixed memory size | The limiter itself must not become the weak point |
| Errors give a type, not details | Details help attackers |
| Closed on failure | If the model fails, the user gets an error, never an unchecked reply |

## Content Security Policy

The browser may run scripts only from this server, and no inline scripts. If someone finds an XSS hole, their script still does not run. This is why fonts and the 3D library are stored locally and not loaded from another site.

## The audit log

File: `portcullis/audit.py`

Each record stores an **HMAC**, a seal made from the record, the previous seal and a secret key.

- **Why not a plain hash?** Anyone who edits the file can recalculate plain hashes. Without the key they cannot make a valid HMAC.
- **Why include the previous seal?** Changing record 5 then breaks 5 and everything that depends on it. Blockchains use the same link, without needing one here.
- **The limit.** Removing the newest records leaves a shorter chain that is still valid. The answer is to copy the latest seal to a separate system regularly.
- **The key** is created on first run in `var/audit.key`, readable only by its owner. In production it belongs in a key vault.

## The interface

- The 3D scene is built from code with three.js. There are no downloaded models.
- It is not decoration only: the message you send stops at the gate that really stopped it.
- It lowers its resolution on slow computers and respects the "reduce motion" setting. Everything still works without 3D.
- Decisions are shown in words as well as colour.

## Using a real model

The default target is a script. To put a real model behind the gate, use any server with the OpenAI chat format. For example, with Ollama and a model you have downloaded:

```
PORTCULLIS_LLM_URL=http://localhost:11434 \
PORTCULLIS_LLM_MODEL=your-model \
./start.sh
```

Existing apps can use the gate by changing their base address to `http://localhost:8787/v1`. Client system messages are ignored, streaming is not supported yet, and tool calls from a real model are not connected.

## Before using this for real

1. Add login, and take the role from the session.
2. Put HTTPS in front, and set `PORTCULLIS_API_KEY` and `PORTCULLIS_HOSTS`. The key protects `/v1/`, but the dashboard's `/api/` has no login.
3. Move the audit key and copies of the latest seal to other systems.
4. Retrain with your own normal messages, and measure again.
5. Check the resolved IP address inside the tool that fetches pages.
