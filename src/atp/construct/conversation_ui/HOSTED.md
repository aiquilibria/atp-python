# The conversation page of a hosted Construct

The files of this folder are two things: the window of AIquilibria Desktop (`index.html`, which
the app serves with its bound actions, `../../README.md`, "The bridge"), and the page a hosted
Construct serves for its conversations (`hosted.html`), which talks to the Construct's
conversation API over HTTP. One interface, two transports: `app.js` renders both, and calls
nothing but its transport, an object with the bridge's names. This file is the contract
between the page and the Construct that serves it: the Python SDK vendors these files and
implements the server side from it.

Version 1 of the contract (`"contract": 1` in the state).

- **The page shows the conversation and one line of trust.** The record (the Task tree,
  hashes, signatures) is on the platform's web console, which the page links to ("View the
  record on the platform ↗", "Settings ↗", "Platform ↗"). Content flows only between the
  principal's browser and the Construct; the platform's servers handle none of it. The page
  makes no request outside the Construct's own origin: the Construct verifies every record
  against the commits it reads from the Exchange, and the page shows its result (below, "Who
  verifies").
- **One source of truth.** These files live here, in `aiquilibria-desktop/app/ui/app`. The SDK
  copies them unchanged (with a record of the commit and the SHA-256 of each file, and a check
  that they are unchanged); a change is made here and synced there.

## Files

| File | Desktop window | Hosted page | What it is |
|---|---|---|---|
| `index.html` | yes | no | The desktop's document: `app.js` starts itself with the bound actions |
| `hosted.html` | no | yes (the page, served at `<aud>/conversation/`) | The hosted document: `<meta name="aiquilibria-transport" content="http">` and `hosted.js` |
| `hosted.js` | no | yes | Starts `app.js` with `transport-http.js` |
| `app.js` | yes | yes | The interface: a pure render of the model, and the actions over the transport |
| `transport-http.js` | no | yes | The transport of this contract |
| `markdown.js` | yes | yes | The answer's Markdown renderer (elements and text nodes only) |
| `icons.js`, `theme.js`, `app.css` | yes | yes | The console's icons, light or dark before anything is drawn, the style sheet |
| `fonts/*.woff2`, `fonts/OFL.txt` | yes | yes | The console's font (Inter) and its license |
| `HOSTED.md` | no | no (vendored as the contract, not served) | This file |
| `*.test.mjs`, `testdata/` | no | no | Tests (Node's test runner) |

**How the page selects its transport.** No inline script: `app.js` starts itself only when the
document has no `<meta name="aiquilibria-transport" content="http">` (the desktop's
`index.html`); `hosted.html` has it, and loads `hosted.js`, which starts `app.js` with
`httpTransport({window})`. The desktop's binary does not bundle the hosted files and never
serves them.

## Addresses

`<aud>` is the Construct's ATP address, `https://<host>/<construct-id>`, without a trailing
slash (the `aud` of the grant).

| Address | What |
|---|---|
| `<aud>/conversation/` | `hosted.html` (with a trailing slash; `<aud>/conversation` answers 308 to it) |
| `<aud>/conversation/<file>` | The files above that the page loads: `app.js`, `app.css`, `hosted.js`, `transport-http.js`, `markdown.js`, `icons.js`, `theme.js`, `fonts/…`. Nothing else is served there |
| `<aud>/conversation/api/…` | The API below. The page resolves it as `api/` beside itself |

Every page response carries `Content-Security-Policy: default-src 'none'; script-src 'self';
style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none';
form-action 'none'; frame-ancestors 'none'`, `Referrer-Policy:
no-referrer`, and `X-Content-Type-Options: nosniff`. No file needs `'unsafe-inline'` or
`'unsafe-eval'` (`hosted.test.mjs` holds every file to it: no inline script or style, no
style attribute, no inline handler, no markup made of text, no `eval`). Every API answer
carries `Cache-Control: no-store`, `Content-Type: application/json` (or `text/event-stream`),
`X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.

## The page session

1. The console opens `<aud>/conversation/#grant=<grant>` in a new tab. The grant (the
   platform's signed, single-use credential of 120 seconds: its format and the Construct's
   checks are the integrator's decision D3) is in the fragment, which no server receives.
2. The page reads it (`grantOf`: `#grant=` and base64url characters and dots), removes it from
   the address at once with `history.replaceState` (it is never in the history), and sends it
   once: `POST api/session` with `{"grant": "<grant>"}`.
3. The Construct verifies the grant and answers `204` with its page-session cookie:
   `atp_conversation=<256 random bits, base64url>; Path=/<construct-id>/; HttpOnly; Secure;
   SameSite=Strict; Max-Age=<at most 28800>`. It stores only a hash of the value, in the
   organization's own storage, with an absolute lifetime of at most 8 hours and an idle
   lifetime of 1 hour (each authenticated call renews the idle time).
4. Every API call carries the cookie (`credentials: "same-origin"`) and the header
   `X-Aiquilibria-Conversation: 1`. The Construct refuses a call without that header with `403`
   `csrf` (a form or a cross-site script cannot set it without a preflight that the Construct
   does not answer), and, when the request has an `Origin`, one whose `Origin` is not the
   Construct's own, also `403` `csrf`. It answers no CORS preflight.
5. **Fail closed.** Without a valid page session every API call answers `401` with
   `{"error": {"code": "no_session", "message": "…"}, "console": {…}}` (the console's
   addresses, below, so that the page can link back), and the page shows only "Open this
   conversation from the platform", why ("This page shows a conversation only when it is
   opened from the platform, with "Open conversation"", or, after a grant was refused, "The
   link that opened this page has expired or was already used."), and "Platform ↗". When a
   page session ends while the page is open (the next call answers `401`), the page shows the
   same.
6. `DELETE api/session` ends the page session ("Sign out" in the page's menu): `204`, the
   cookie cleared (`Max-Age=0`) and its hash deleted.

The grant and the cookie never appear in a URL's query, a log, or an answer body.

## Errors

Every error answer is JSON: `{"error": {"code": "<code>", "message": "<the page's words>"}}`.
The page shows `message` (a sentence for the principal: no hash, id, or internal name), and
acts on `code`:

| Status | `code` | When |
|---|---|---|
| 400 | `invalid` | A body that is not the JSON this contract states, or an id that is not one |
| 401 | `no_session` | No page session, or it expired (with `console`) |
| 401 | `grant_invalid`, `grant_expired`, `grant_replayed`, `grant_audience`, `not_allowed` | `POST api/session`: the grant's signature, time, single use, `aud`, or principal is refused (with `console`) |
| 403 | `csrf` | The custom header is missing, or the `Origin` is another |
| 404 | `not_found` | No such conversation (or not the principal's) |
| 409 | `busy` | A turn of the conversation is under way |
| 409 | `closing` | The conversation's session is being closed |
| 413 | `too_long` | A request of more than 100 000 characters |
| 429 | `rate_limited`, `limit_commits` | A limit of the organization (the page adds "Plans and limits ↗") |
| 402 | `limit_systems` | Idem |
| 502 | `agent_unreachable` | The agent could not be reached; nothing was recorded for the turn |
| 503 | `not_serving` | The Construct is suspended, or the organization's hosting is not active |

## The API

All paths are under `<aud>/conversation/api/`. Ids are the Construct's own (a conversation's id
is an opaque string of at most 128 characters `[A-Za-z0-9_-]`); the page never shows one.

### `GET state`

```json
{
  "contract": 1,
  "construct": {"id": "<construct id>", "name": "Support desk", "agent": "Helpdesk agent",
                "status": "ready" | "suspended" | "not_serving",
                "model_conversation": "agent" | "observed", "tools": "carried"},
  "user": {"name": "…", "email": "…"} | null,
  "organization": {"name": "…"} | null,
  "conversations": [{"id": "…", "title": "…", "at": "<RFC 3339>", "working": false}],
  "console": {"platform": "https://platform.example/",
              "settings": "<the Construct's page on the console>",
              "limits": "<the organization's usage and quotas>",
              "construct": "<the Construct's Tasks on the console>"}
}
```

- `agent` is the agent's name as the principal knows it. `model_conversation` is `observed`
  only when the Construct carries the agent's model calls (and records each); otherwise
  `agent` ("Model conversation: the agent's"). `tools` is `carried`.
- `conversations` are the principal's conversations with this Construct, most recent first;
  `title` is the first request, shortened; `working` is true while a turn is under way (the
  page opened again shows that conversation).
- `console` is the web console's addresses. `platform` is the console's base; every other
  address, here and in a view, must be of its origin: the page opens no other (it opens the
  Construct's page, `construct`, in its place). `user` and `organization` are shown in the
  page's footer when given.

### `GET conversations/{id}?known=<version>`

The conversation's current view (below). A long poll: the Construct answers as soon as the
view's `version` differs from `known`, or after at most 20 seconds with the view as it is (the
same version). `known=-1` answers at once. Under a per-request host the handler reads the
conversation's state from the organization's storage, at most once a second, until it changes
or the 20 seconds pass. This is how a page that was reloaded, or whose turn's stream ended,
follows a conversation.

### `POST turns`

`{"conversation_id": "<id>" | null, "text": "<the request>"}`, with `Accept:
text/event-stream`. `null` begins a new conversation. The turn runs inside this request: the
answer is `200` with `Content-Type: text/event-stream` (no buffering, `Cache-Control:
no-store`), the turn's stream of views until it is complete:

```
event: view
data: {<the whole view, as GET conversations/{id} answers it>}

: keepalive

event: view
data: {…}

event: end
data: {"conversation_id": "<id>", "version": 7}
```

- The first `view` comes as soon as the turn is accepted (its `status` `working`, the turn
  with its `request`); it names the conversation (`id`), new or not. Then a `view` at each
  change: a tool that starts, a tool's commit, the answer as it grows (`preview`), and the
  turn complete with its recorded `answer`. The Construct sends at most one view per 40 ms and
  a comment line at least every 15 seconds.
- `end` follows the last view, once the turn is recorded and committed (or its commit is
  pending, which the view's icons say). The stream then ends.
- `error` (`{"code", "status", "message"}`, as the error answers above) ends a stream when the
  turn could not begin; once a view was sent, a turn that fails says so in the view (the
  turn's `error`) and the stream ends with `end`.
- A refusal before the turn begins is an ordinary error answer (`409` `busy`, `413`, `401`, …),
  not a stream.
- `version` increases with each change of the conversation's view and is the same number in
  the stream and in `GET conversations/{id}`.

**A stream that ends early.** The page treats a stream that ends without `end` as the end of
its live view and follows the conversation with `GET conversations/{id}`. Closing the stream
(the tab closed, the page reloaded, the connection lost) does not stop the turn: the Construct
lets it run to its end in its request where its host allows, and otherwise (the host ended
the request, the instance stopped) finishes it from the turn's journal as an interrupted turn,
as it does for any run (the SDK's recovery). Only `stop` stops a turn.

### `POST conversations/{id}/stop`

`{}`. Stops the turn under way: the Construct notes the stop in the organization's storage,
and the request that runs the turn sees it (between the agent's messages, and at least once a
second) and ends the turn: the agent is asked to cancel in its protocol, what was done stays,
and the turn is recorded and committed with the error "The turn was stopped." Answers `202
{}` (also when no turn is under way). The turn's stream, if still open, carries the final view
and `end`.

### `POST conversations/{id}/close`

`{}`. Closes the conversation's session now ("Close conversation" in the page's menu): its
Task `R` is committed (held, as the Construct holds it, until every turn's `proof_hash` is
known). `202 {}`.

## The view

As close as possible to the desktop's view (`../../README.md`, "The bridge"; design §10), so
that one render serves both.

```json
{"id": "…", "construct_id": "…", "version": 7, "title": "…", "status": "idle" | "working" | "closing",
 "flagged": false, "record_only": false, "notice": null, "notice_code": "limit_commits",
 "record_url": "<the conversation's latest session on the console>",
 "items": [
   {"kind": "divider", "at": "<RFC 3339>"},
   {"kind": "turn", "n": 1, "at": "…", "request": "…", "working": false,
    "tools": [{"name": "lookup_order", "detail": "A-1001", "server": "Orders", "at": "…",
               "state": "running" | "committed" | "done" | "failed",
               "request": "…", "result": "…" | null, "note": "…" | null,
               "kind": "carried" | "reported"}],
    "answer": "…Markdown…" | null, "error": "…" | null, "error_code": "limit_commits",
    "preview": "…" | null, "started_ms": 1797000000000, "seconds": 12 | null,
    "commit": "amber" | "green" | "none", "integrity": "amber" | "green" | "red" | "none",
    "uncommitted": false, "turn": 1 | null,
    "record_url": "<this turn's session on the console>"}]}
```

| Member | Supplied, omitted, or adapted |
|---|---|
| `id`, `construct_id`, `version`, `title`, `status`, `items`, `notice`, `notice_code` | Supplied, as on the desktop (`notice_code` only for the limits of the organization) |
| `flagged` | Supplied: true when the Construct found a record that does not match its commit |
| `record_only` | Supplied: true when the conversation's content is no longer kept; only the record remains |
| `record_url` (view and turn) | Added: the console's page of the record, of the console's origin. The page opens it for "View the record on the platform ↗" |
| A divider | Supplied: where one session was committed and the next began |
| A turn's `request`, `working`, `tools`, `answer`, `error`, `preview`, `started_ms`, `seconds`, `commit`, `integrity` | Supplied, with the desktop's meaning. `answer` is the recorded answer: when the agent Task's `outcome.result.response` is a string, `answer` is that string (the page compares them). `preview` is the answer as it is written, display only and in no record; a view read with `GET` may carry it when the Construct keeps it, else `null`. `commit` is green once the turn's agent Task is committed (for an agent with token access, or a turn the agent did not commit, once the session's Task that records the answer is); `integrity` green once the Construct verified it (§8.2, §7.8, §9.5), red when a record does not match or the agent did not commit its Task. Both are `none`, a final state, when the turn ended before the agent answered (stopped, unreachable, interrupted): nothing to commit |
| A turn's `uncommitted` | Added (also on the desktop): true when the agent answered and did not commit its Task, and the Construct recorded the answer in its own Task (spec §8.5, "An agent Task that is not committed"). The integrity icon is red: the record is intact, but the agent broke the protocol's rule. The conversation is not flagged for it |
| A turn's `turn` | Added (also on the desktop): the turn's number in its session's record, as the platform's Task tree numbers the agent's Tasks (for an agent with token access, its answers); `null` for a turn with none (one with nothing to commit, or still working). Shown in the icons' explanation |
| A turn's `error_code` | Only the limits of the organization |
| A tool's `kind` | `carried` for a use the Construct carried (its `state` `committed` once committed: the tool's commit icon); `reported` for a tool the agent reports in its own messages, if its protocol carries them (`state` `done`) |
| `questions`, `asks`, `folder`, `add_dirs`, `model`, `effort`, `commands`, `runs`, `queued`, `background`, `live` | Omitted (the desktop's: Claude Code's permission prompts and questions, folders, slash commands, the model's choice, messages during a turn, tasks in the background) |
| A turn's `images`, `sent`, `begun_by`, `command`, `system`, `quiet`, `credential`; a tool's `provider`, `agent`, `tools`, `text`, `background` | Omitted |

The view holds no hash, no Task id, no signature, and no event as recorded; the page shows
none.

## What the page shows

The desktop's conversation, as the console styles it (light or dark as the system is):

- The left column lists the conversations ("Conversations"), "+ New conversation", and at the
  foot the principal and "Platform ↗"; the account's menu has "Sign out" (ends the page
  session).
- The header: the Construct's name and agent, "Model conversation: the agent's" (or
  "observed"), "Tools: carried", each explained on a click, "Settings ↗", and the menu with
  "Close conversation".
- Each turn: the request, the tools as they run (each with its commit icon once committed),
  the answer as it is written rendered as Markdown (a preview, replaced by the recorded
  answer), then "▸ N tools · 0:12" with the commit and integrity icons, expandable to each
  tool's request and result. Dividers between sessions. "Stop" in place of "Send" while the
  agent works.
- The icons' explanation adds, on this page: "Your Construct checked this turn's record and
  signatures against the platform's commits." For a turn the agent did not commit: "The agent
  did not commit this turn; the Construct recorded its answer."; for a turn with nothing to
  commit: "Nothing to commit: the turn ended before the agent answered. Tools it used are
  committed." (both also on the desktop).

### What the page leaves out

Absent on a hosted Construct's page: the folders of a conversation (choosing, adding, the
folder line); Claude Code's permission questions and its questions to the principal; the
permission setting and the mode (Permissive, Strict); slash commands and the app's own
commands (`/status`, `/help`, …: what is typed goes to the agent as it is); the model and
effort choice and "What the agent runs with"; images (attach, paste, drop); messages into a
turn under way and "Send after this turn" (a hosted agent is sent one request per turn; Enter
while it works says "The agent is working on this turn. Wait for its answer, or stop it.");
tasks in the background; connecting Claude Code, creating, setting up, or removing a
Construct; keychain and credential prompts ("Replace key", "Use my subscription"); "Copy raw
record"; signing in (the page session comes from the platform's grant). Adapted: "Model
conversation" (`agent` or `observed`, never `reported`), "Sign out" (ends the page session),
the links (the Construct's console addresses).

## Who verifies

The Construct is the verifier of record, as the runner is on the desktop: it verifies each
turn when it ends (the agent's outcome against its commit, §8.2; a streamed answer, §7.8;
signatures; the omission check, §9.5) and again each time it reads a turn back, against what
it reads from the Exchange. The principal relies on their own Construct. The page takes no
part in ATP: it reads nothing from the Exchange, hashes nothing, and shows the Construct's
result (the icons, `flagged`).
