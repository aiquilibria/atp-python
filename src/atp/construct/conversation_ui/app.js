// The window of AIquilibria Desktop: conversations with agents on this
// computer, through local Constructs. Everything else is on the platform's
// web app, which the app opens in the browser.
//
// The same files are the page a hosted Construct serves for its
// conversations (HOSTED.md): one interface, two transports. The script
// calls nothing but its transport, one object with the bridge's names:
// in the app, the bound actions (window.go.main.Desktop.*, bridgeOf); on a
// hosted Construct's page, its conversation API over HTTP
// (transport-http.js, started by hosted.js from hosted.html). A transport
// with `hosted` set is a hosted Construct's: the window then shows what is
// true of one, and leaves out what only the desktop has (HOSTED.md, "What
// the page leaves out"). A test puts another object in its place. What is
// shown is a pure function of the model (render: model → a plain tree of
// {tag, attrs, children}); mount turns a tree into elements. No markup is
// ever read from a string, and no element gets a style attribute or an
// inline handler: the page runs under script-src 'self' and style-src
// 'self'.
//
// data-test hooks (for the app's self-test):
//
//   not-in-app            the page was opened outside the app
//   no-session            a hosted Construct's page without a page session: "Open this conversation from the
//                         platform" (data-reason), with open-from-platform
//   browser-check         in a turn's icons popover on a hosted Construct's page, what this browser found of the
//                         turn's record against the platform (data-status checking|verified|mismatch|pending)
//   signed-out            the screen of a signed-out app
//   sign-in               its one action; sign-in-error, the reason it failed
//   construct             a Construct in the left column (data-id, data-selected)
//   conversation          a conversation under it (data-id, data-selected)
//   new-conversation      "+ New conversation" under the selected Construct
//   new-construct         "+ New Construct"
//   account               the account in the footer; sign-out in its menu
//   platform              "Platform ↗"
//   header                the conversation's header; settings, "Settings ↗"
//   model-conversation    "Model conversation: …" (data-kind observed|reported)
//   model-popover         its explanation; view-record inside it
//   mode                  "Permissive" or "Strict" (data-mode); mode-popover, its explanation, with
//                         switch-mode, which makes the Construct the other
//   tools-kind            "Tools: carried", "Tools: reported by the agent", or "Tools: carried and reported"
//                         (data-kind); tools-popover, its explanation
//   permissions           who answers the agent's permission questions (data-value); permissions-popover,
//                         the mode's choices, each a permission-choice (data-value, data-selected)
//   question              a question of the agent whether it may use a tool (data-id), with
//                         question-allow, question-always, and question-deny
//   menu                  "⋯"; copy-record and close-conversation in it
//   conversation-view     the scrolling conversation
//   empty-conversation    the hint of a conversation without a turn
//   divider               the time of a request asked after a long pause (a mark of time only)
//   turn                  a turn (data-n, data-working); pending, a request sent and not yet shown by the app
//   turn-request          the user's message
//   turn-answer           the agent's answer, as Markdown
//   turn-error            the error a turn ended with
//   working               "● Working…" while the agent works
//   turn-preview          the message the agent is writing, or its last complete one, while it works (rendered as the answer is)
//   tools-line            "▸ N tools", then " · " and the turn's time (data-expanded)
//   turn-time             the time the turn has taken: ticking while the agent works (data-started, data-fixed false),
//                         fixed once it is complete (data-fixed true); alone on the line when the turn used no tool
//   tool                  one tool (data-i, data-state running|committed|done|failed, data-expanded)
//   tool-kind             how its use is recorded: "carried", "reported", or, of a tool the model provider runs,
//                         "observed" or "reported" (data-provider true) (data-kind carried|reported|observed)
//   tool-commit           its commit icon, once its use is committed: a carried tool's (a tool of the agent's
//                         own has none; it is committed with the turn)
//   tool-integrity        its integrity icon, only for a call made with a token on a hosted Construct's page
//                         (the tool's integrity "neutral"; data-color neutral, gray): recorded by the Construct
//                         for an agent outside ATP, which no other party can verify (TOKEN_CALL, its label).
//                         Neutral is not a problem: it never changes the request's icons or flags the conversation
//   tool-io               its request and result
//   icons                 the two icons of a turn (a button)
//   icon-commit           the commit icon (data-color green|amber|red|none: none when the turn has nothing
//                         to commit)
//   icon-integrity        the integrity icon (data-color green|amber|red|none|neutral: neutral, gray, for a
//                         request served for an agent with token access on a hosted Construct's page, which
//                         the Construct recorded for an agent outside ATP: TOKEN_CALL. Not a problem)
//   icons-popover         their explanation; view-record inside it ("View record ↗": the Construct's Task of
//                         that request on the platform)
//   view-record           "View the record on the platform ↗" (of the conversation: its latest Task)
//   flagged               the banner of a flagged conversation
//   record-only           a conversation of which only the record remains
//   notice                the app's notice above the request box (data-code when it is of a limit of the organization)
//   limits-link           "Plans and limits ↗", in a notice of a limit: opens the organization's usage and quotas in the web app
//   error                 what went wrong with the last action
//   request-box           the request (a textarea); send, "Send" or "Stop" (data-action send|stop); while the agent
//                         works Enter sends into the turn under way, and send-menu opens send-now and send-later
//                         ("Send after this answer"); attach, "Attach images"; attachment, a chip of an image to send
//                         (data-i) with attachment-remove
//   turn-images           the images of a request (turn-image each); turn-sent, a message sent while the agent
//                         worked (data-after, the tools used by then); turn-begun, a turn the agent began on its
//                         own (data-by agent|session_close) in place of a request
//   queued                a message that waits for the turn under way (queued-item each)
//   background            the strip of the agent's tasks in the background: background-task (data-id, data-kind),
//                         background-stop
//   replace-key, use-subscription   the actions of a turn whose API key Anthropic refused (data-code model_key_refused)
//   state-line            a Construct that cannot be talked to now (data-state setting_up|failed|suspended|key_missing)
//   setup-key             "Set up on this computer"; remove-construct, "Remove"
//   new-construct-form    the sheet "New Construct on this computer"
//   nc-name               its name
//   nc-add-folder         "+ Folder"; nc-folder, a folder chosen (data-i), nc-remove-folder
//   nc-add-shell          "+ Shell"; nc-shell, the shell's folder, nc-remove-shell
//   nc-add-server         "+ Other server"; nc-server-name, nc-server-command, nc-server-args,
//                         nc-server-cwd, nc-server-pick, nc-server-add; nc-server, a server added (data-i), nc-remove-server
//   nc-mode-permissive    "Permissive"; nc-mode-strict, "Strict" (each data-selected)
//   nc-search-none        "No web search"; nc-search-brave, "Brave Search" (a strict Construct's; each data-selected)
//   nc-permission         a permission setting of the mode (data-value, data-selected)
//   nc-agent              the agent found (data-i); nc-no-agent when there is none
//   nc-sign-in-api-key    "Your API key"; nc-sign-in-subscription, "Your subscription" (each data-selected)
//   nc-create, nc-cancel  the sheet's actions; nc-error, what is wrong with the form
//   connect               the steps "Connecting to Claude Code" (data-step 1..3): wz-step, a step (data-n, data-state
//                         done|now|later); wz-found, what was found; wz-install, the link to Claude Code's install page;
//                         wz-check, "Check again"; wz-sign-in, how it signs in (data-signed-in); wz-own and wz-api-key,
//                         the two sign-ins (each data-selected); wz-runs, what will run; wz-continue, wz-allow, wz-close;
//                         wz-error; wz-limit, the notice that the organization has no room
//   connect-claude-code   "Connect Claude Code", in the account's menu when no Construct for it is here
//   choose-folder         where a new conversation of a permissive Construct works: cf-pick, "Choose a folder…";
//                         cf-recent, a recent folder (data-path); connected, the line of the last step
//   conversation-folder   a conversation's folder in the left column; header-folder, in the header;
//                         folder-line, the line in the conversation that states it; add-folder, in the menu
//   picked-model          "Model: …" in the header (data-value, data-effort); picked-model-popover, with model-option
//                         (data-value, data-selected), effort-option (data-value, data-selected), and runs-with
//   slash-menu            what a request can begin with: slash-group (data-group commands|skills|app|terminal),
//                         slash-item (data-name, data-group, data-selected)
//   status-panel          "What the agent runs with" (status-row, data-k); help-panel; panel-close
//   local-note            what the app says of a command it answers itself
//   turn-system           the short line of a command that printed nothing; turn-quiet, a quiet notice
//   tool-background       "running in the background", on a subagent's entry (data-state)
//   subagent              a subagent's own tools and text, under its entry; subagent-text
//   ask                   questions the agent puts to the user (data-id): ask-question (data-i), ask-option
//                         (data-label, data-selected), ask-other (its free text), ask-submit, ask-skip

import { h, parse, stream } from './markdown.js';
import { ICONS, ICON_BOX } from './icons.js';

export { h };

// The platform's icons (icons.js: the console's components/ui/Icons.tsx),
// with the TrustBadge colors for the commit and integrity icons: green,
// amber, red.
export const COMMIT_PATH = ICONS.commit;
export const INTEGRITY_PATH = ICONS.integrity;

const ERROR_PREFIX = 'aiquilibria-desktop-error:';

// messageOf is what a failed action says, in the app's words.
export function messageOf(err) {
  let text = err && typeof err === 'object' && 'message' in err ? String(err.message) : String(err === undefined || err === null ? '' : err);
  const at = text.indexOf(ERROR_PREFIX);
  if (at >= 0) {
    try {
      const coded = JSON.parse(text.slice(at + ERROR_PREFIX.length));
      if (coded && typeof coded.message === 'string') text = coded.message;
    } catch (_) { text = text.slice(at + ERROR_PREFIX.length); }
  }
  text = text.trim();
  if (!text) return 'Something went wrong.';
  return text[0].toUpperCase() + text.slice(1) + (/[.!?]$/.test(text) ? '' : '.');
}

// codeOf is the code of a refusal the app names (bridge.Error.Code), or ''.
export function codeOf(err) {
  const text = err && typeof err === 'object' && 'message' in err ? String(err.message) : String(err === undefined || err === null ? '' : err);
  const at = text.indexOf(ERROR_PREFIX);
  if (at < 0) return '';
  try {
    const coded = JSON.parse(text.slice(at + ERROR_PREFIX.length));
    return coded && typeof coded.code === 'string' ? coded.code : '';
  } catch (_) { return ''; }
}

// The limits of the user's organization at the platform: what the app says
// of one (the bridge's words) is shown as a notice, with the page of the
// web app where the organization's plan and limits are.
export const LIMIT_CODES = ['limit_systems', 'limit_constructs', 'limit_commits', 'rate_limited'];
export const LIMITS_LINK = 'Plans and limits ↗';
const isLimit = (code) => LIMIT_CODES.includes(code);

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const two = (n) => String(n).padStart(2, '0');
const sameDay = (a, b) => a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();
const clock = (d) => two(d.getHours()) + ':' + two(d.getMinutes());

// relativeTime: "now", "14:02", "Mon", "Dec 12". working: a request is in
// progress ("now").
export function relativeTime(at, now, working) {
  const d = new Date(at);
  if (Number.isNaN(d.getTime())) return '';
  const age = now.getTime() - d.getTime();
  if (working || (age >= 0 && age < 60 * 1000)) return 'now';
  if (sameDay(d, now)) return clock(d);
  if (age > 0 && age < 6 * 24 * 60 * 60 * 1000) return DAYS[d.getDay()];
  return MONTHS[d.getMonth()] + ' ' + d.getDate() + (d.getFullYear() === now.getFullYear() ? '' : ', ' + d.getFullYear());
}

// dividerTime: the time, with the date when it is not today.
export function dividerTime(at, now) {
  const d = new Date(at);
  if (Number.isNaN(d.getTime())) return '';
  if (sameDay(d, now)) return clock(d);
  return MONTHS[d.getMonth()] + ' ' + d.getDate() + (d.getFullYear() === now.getFullYear() ? '' : ', ' + d.getFullYear()) + ', ' + clock(d);
}

// What a request's icons say. Each request is a Task of the Construct,
// committed with the agent's Task once the agent's answer is verified.
// UNCOMMITTED: the agent answered without committing its Task, the
// protocol's rule broken (integrity red). AGENT_COMMIT: the agent tried to
// commit and the platform could not take it (amber, never red for it);
// after the protocol's wait the Construct recorded the answer and filed the
// finding all the same, as it must. COMMITTED_LATE: the agent's Task was
// committed once the platform could be reached again.
export const UNCOMMITTED = 'The agent answered without committing its Task. Your Construct recorded the answer in its own Task and filed a finding.';
export const RECORDED_AFTER_WAIT = 'Your Construct waited as long as the protocol allows, then recorded the answer in its own Task and filed a finding, as it must when a commit cannot be read.';
export const AGENT_COMMIT = {
  unreachable: 'Not committed yet: the platform could not be reached; it will be committed when it can. ' + RECORDED_AFTER_WAIT,
  refused: 'Not committed: the platform refused the commit (a limit of your organization). ' + RECORDED_AFTER_WAIT,
};
export const COMMITTED_LATE = 'This Task is committed and verified. It was committed once the platform could be reached again; until then your Construct had recorded the answer in its own Task and filed a finding, as the protocol requires.';
export const NOT_COMMITTED_YET = 'Not committed yet: the platform could not be reached; it will be committed when it can. What is committed is verified.';
export const NOTHING_TO_COMMIT = 'Nothing to commit: the request ended before the agent answered. Tools it used are committed.';

// TOKEN_CALL: what the integrity icon of a call made with a token says (a
// tool with integrity "neutral", HOSTED.md), and what the icons of a request
// served for an agent with token access say (its integrity "neutral": the
// Construct recorded the request and its calls, and nothing in them comes
// from another party). The Construct recorded the call
// for an agent outside ATP: its Task names the Construct's own Task of the
// request, which lists it, so no other party can verify it. Neither amber
// (nothing is waiting) nor green (no one else verified it); and not a
// problem: the request's icons and the conversation's flag are the
// Construct's own result for the request, whatever its tools are.
export const TOKEN_CALL = 'Recorded by the Construct for an agent outside ATP; no other party can verify it.';

// explain says what the two icons of a request mean, in plain words.
// item, when given, is the request (uncommitted, agent_commit,
// committed_late).
export function explain(commit, integrity, item) {
  if (commit === 'none') return NOTHING_TO_COMMIT;
  if (item && item.uncommitted && integrity !== 'red' && item.committed_late && commit === 'green') return COMMITTED_LATE;
  if (item && item.uncommitted && AGENT_COMMIT[item.agent_commit] && integrity !== 'red') return AGENT_COMMIT[item.agent_commit];
  if (item && item.uncommitted && !item.agent_commit) return UNCOMMITTED;
  if (integrity === 'red') return 'A record does not match what was committed. The conversation is flagged, and the record on the platform shows where.';
  if (integrity === 'neutral') return commit === 'green' ? TOKEN_CALL : 'Not committed yet. ' + TOKEN_CALL;
  if (commit === 'green' && integrity === 'green') return 'This Task is committed and verified.';
  if (commit === 'green') return 'This Task is committed. It is not yet verified against the platform\'s record.';
  if (integrity === 'green') return NOT_COMMITTED_YET;
  return 'The agent is working. Tools the Construct carries are committed as they run; the request, with the agent\'s own tools, when the agent answers.';
}

export const MODEL_CONVERSATION = {
  observed: {
    label: 'Model conversation: observed',
    title: 'Model conversation observed',
    text: 'Every model call went through your Construct and was recorded before the agent saw the result. A tool the model provider runs itself, such as its web search, is part of that conversation.',
  },
  reported: {
    label: 'Model conversation: reported by the agent',
    title: 'Model conversation reported',
    text: 'The model conversation is recorded as the agent reported it, because the agent is signed in with a subscription. Use an API key to have the Construct observe it.',
  },
  // A hosted Construct that does not carry the agent's model calls.
  agent: {
    label: 'Model conversation: the agent\'s',
    title: 'Model conversation kept by the agent',
    text: 'The agent calls its model itself; this Construct does not carry those calls. What the agent answered is in its own record, which the Construct checked against the platform\'s record.',
  },
};

// What a hosted Construct's page says of the checks: the Construct's, as
// the desktop window shows the runner's.
export const HOSTED_CHECKS = 'Your Construct checked this request\'s record and signatures against the platform\'s commits.';
export const NO_SESSION = 'Open this conversation from the platform';
export const NO_SESSION_WHY = {
  '': 'This page shows a conversation only when it is opened from the platform, with "Open conversation".',
  grant_refused: 'The link that opened this page has expired or was already used.',
  grant_failed: 'The Construct could not take the link that opened this page.',
};
export const HOSTED_EMPTY = 'Every use of the tools this Construct carries is recorded and verified.';
export const HOSTED_BUSY = 'The agent is working on this request. Wait for its answer, or stop it.';

// The two modes of a Construct.
export const MODES = {
  permissive: {
    label: 'Permissive',
    text: 'Claude Code runs as it does in your terminal: with its own tools (files, shell, web, subagents, skills) and your Claude Code settings, servers, plugins, and skills. Each use of its own tools is recorded as the agent reports it.',
    other: 'Switch to Strict',
  },
  strict: {
    label: 'Strict',
    text: 'The agent has only what this Construct carries: its folders, shell, web access, and servers. Claude Code\'s own tools and your own servers are off. Every use goes through the Construct.',
    other: 'Switch to Permissive',
  },
};
export const MODE_SWITCH = 'The change takes effect with your next message: you confirm what will start, and the Construct and the agent start anew with it.';

// How the agent's tools are recorded.
export const TOOLS = {
  carried: {
    label: 'Tools: carried',
    title: 'Tools carried by the Construct',
    text: 'Every tool call goes through your Construct, which records and commits it before the agent sees the result.',
  },
  reported: {
    label: 'Tools: reported by the agent',
    title: 'Tools reported by the agent',
    text: 'The agent uses its own tools; your Construct does not carry them. Each call and its result are recorded as the agent reports them in its messages, and committed with the agent\'s Task when it answers.',
  },
  carried_and_reported: {
    label: 'Tools: carried and reported',
    title: 'Tools carried and reported',
    text: 'The servers of this Construct are carried: each call goes through the Construct and is committed before the agent sees the result. The agent\'s own tools are reported: each call and its result are recorded as the agent reports them in its messages, and committed with the agent\'s Task when it answers.',
  },
};

// What the tools' explanation adds when the Construct observes the model
// conversation: a tool's request is in a model call before the tool runs.
export const TOOLS_OBSERVED = 'Your Construct observes the model conversation, so the request of each of the agent\'s own tools is committed in the model\'s answer before the tool runs, and its result in the next model call.';

// What the mark of one tool says.
export const TOOL_KINDS = {
  carried: { label: 'carried', text: 'Carried by the Construct: the call went through it and was committed before the agent saw the result.' },
  reported: { label: 'reported', text: 'Reported by the agent: its own tool, which the Construct does not carry. The call and its result are in the agent\'s messages, committed with the agent\'s Task.' },
  provider_observed: { label: 'observed', text: 'Run by the model provider, as part of the model conversation, which the Construct observed.' },
  provider_reported: { label: 'reported', text: 'Run by the model provider, as part of the model conversation, which is recorded as the agent reported it.' },
};

// Who answers when the agent asks whether it may use a tool.
export const PERMISSIONS = {
  ask: { label: 'Ask', text: 'Claude Code asks you here, in the conversation, before it uses a tool that needs your permission.' },
  auto: { label: 'Auto-approve', text: 'The tools this Construct carries are approved beforehand. Nothing is asked.' },
  accept_edits: { label: 'Accept edits', text: 'Claude Code creates and edits files in its folders without asking, and asks you before other actions that need your permission.' },
  plan: { label: 'Plan', text: 'Claude Code researches and proposes a plan, and asks you before it changes anything.' },
  bypass: { label: 'Bypass permissions', text: 'Claude Code uses every tool without asking. Your own deny rules in Claude Code still apply.' },
};
export const PERMISSIONS_NOTE = 'A change takes effect with your next message. Your own allow and deny rules in Claude Code keep applying.';

export const STATE_LINES = {
  setting_up: 'Setting up record storage for your organization. This takes a few minutes the first time.',
  failed: 'Setup failed. Open Settings on the platform to retry.',
  suspended: 'This Construct is suspended. Open Settings on the platform.',
};

export const KEY_MISSING = 'This Construct\'s key is not on this computer. It was created on another computer or by an earlier version of the app.';
export const KEY_MISSING_REGISTERED = 'It has already run with that key, so it cannot be set up again here. Remove it and create a new Construct.';
export const RECORD_ONLY = 'This conversation is no longer kept on this computer. Its record remains.';
export const FLAGGED = 'A record of this conversation does not match what was committed.';
export const VIEW_RECORD = 'View the record on the platform ↗';
// The record of one request: the Construct's Task for it.
export const VIEW_TASK = 'View record ↗';

// duration: the time a turn took, "0:14", "12:05", "1:02:07".
export function duration(seconds) {
  const s = Math.max(0, Math.floor(Number(seconds) || 0));
  const hours = Math.floor(s / 3600);
  const minutes = Math.floor((s % 3600) / 60);
  return (hours ? hours + ':' + two(minutes) : String(minutes)) + ':' + two(s % 60);
}

// elapsed: the seconds since a turn was asked.
export function elapsed(startedMs, now) {
  return Math.max(0, Math.floor((now.getTime() - Number(startedMs)) / 1000));
}

export function toolsLabel(n, expanded) {
  return (expanded ? '▾ ' : '▸ ') + n + (n === 1 ? ' tool' : ' tools');
}

// countTools counts the tools of a turn: each tool the agent called, a
// tool call that started a subagent as one, and each tool its subagent
// called.
export function countTools(tools) {
  let n = 0;
  for (const t of tools || []) n += 1 + countTools(t.tools);
  return n;
}

// ── Commands ────────────────────────────────────────────────────────────────

// The commands the app answers itself, without sending anything to the
// agent: its own equivalents of what Claude Code has only in a terminal.
export const APP_COMMANDS = [
  { name: 'permissions', text: 'Who answers when the agent needs your permission' },
  { name: 'resume', text: 'Go to the list of conversations' },
  { name: 'status', text: 'What the agent runs with' },
  { name: 'help', text: 'What you can do here' },
  { name: 'add-dir', text: 'Add a folder to this conversation' },
  { name: 'login', text: 'How Claude Code signs in' },
];
// Those that exist only in Claude Code's own terminal, each in a line.
export const TERMINAL_ONLY = {
  memory: 'It opens the files Claude Code keeps its memory in, in an editor.',
  export: 'It saves a conversation of the terminal as a file. Here, "Copy raw record" in the menu copies the record.',
  hooks: 'It shows the hooks Claude Code is set up with.',
  skills: 'It lists Claude Code\'s skills. Here, type / to see those of this conversation\'s folder.',
};
// What the commands of Claude Code that work here do, where that is known;
// any other is listed by its name.
export const KNOWN_COMMANDS = {
  clear: 'Clear Claude Code\'s context', compact: 'Summarize the conversation so far, to free context',
  context: 'How the context is used', usage: 'Your plan\'s usage', cost: 'Your plan\'s usage', mcp: 'The status of Claude Code\'s servers',
  model: 'Choose the model: /model <name>', effort: 'Choose the effort level: /effort <level>',
  rename: 'Name Claude Code\'s conversation', recap: 'A summary of the conversation so far',
};
export const SLASH_GROUPS = { commands: 'Commands', skills: 'Skills', app: 'AIquilibria Desktop', terminal: 'Only in the terminal' };

// The model aliases Claude Code documents (its "Model configuration" page),
// and the effort levels of its --effort.
export const MODEL_ALIASES = [
  { name: 'default', text: 'The default of your account' },
  { name: 'best', text: 'The same model as opus' },
  { name: 'fable', text: 'For the hardest and longest-running tasks' },
  { name: 'opus', text: 'For most coding and other complex, multi-step work' },
  { name: 'sonnet', text: 'For lighter, well-scoped tasks' },
  { name: 'haiku', text: 'Fast and efficient, for simple tasks' },
  { name: 'sonnet[1m]', text: 'Sonnet with a context window of a million tokens' },
  { name: 'opus[1m]', text: 'Opus with a context window of a million tokens' },
  { name: 'opusplan', text: 'Opus while planning, then sonnet' },
];
export const EFFORT_LEVELS = ['low', 'medium', 'high', 'xhigh', 'max'];
export const MODEL_NOTE = 'A change takes effect with your next message, and each request\'s record states what it ran with. Typing /model or /effort does the same.';

// commandOf reads a request that is a command: its name and what follows.
export function commandOf(text) {
  const found = /^\/([A-Za-z0-9_:.-]+)(?:\s+([\s\S]*))?$/.exec(String(text || '').trim());
  return found ? { name: found[1], rest: (found[2] || '').trim() } : null;
}

// slashQuery is what is typed of a command's name while it is typed: the
// request is "/" and part of a name, and nothing after it yet.
export function slashQuery(draft) {
  const found = /^\/([^\s]*)$/.exec(String(draft || ''));
  return found ? found[1].toLowerCase() : null;
}

// slashItems are what a request can begin with in a conversation, as far
// as what is typed fits: the commands and the skills of the agent's
// program in the conversation's folder (as it last stated them), then the
// app's own. A name that begins with what is typed comes before one that
// only holds it.
export function slashItems(view, draft) {
  const q = slashQuery(draft);
  if (q === null) return [];
  const offered = (view && view.commands) || { commands: [], skills: [] };
  const all = [];
  const seen = new Set();
  const add = (group, name, text) => { if (!seen.has(name)) { seen.add(name); all.push({ group, name, text: text || '' }); } };
  const own = new Set(APP_COMMANDS.map((c) => c.name).concat(Object.keys(TERMINAL_ONLY)));
  for (const name of offered.commands || []) if (!own.has(name)) add('commands', name, KNOWN_COMMANDS[name]);
  for (const name of offered.skills || []) if (!own.has(name)) add('skills', name, '');
  for (const c of APP_COMMANDS) add('app', c.name, c.text);
  for (const name of Object.keys(TERMINAL_ONLY)) add('terminal', name, 'Only in Claude Code\'s own terminal');
  const begins = all.filter((i) => i.name.toLowerCase().startsWith(q));
  const holds = all.filter((i) => !i.name.toLowerCase().startsWith(q) && i.name.toLowerCase().includes(q));
  const order = ['commands', 'skills', 'app', 'terminal'];
  return begins.concat(holds).sort((x, y) => order.indexOf(x.group) - order.indexOf(y.group)).slice(0, 80);
}

export const HELP = [
  'Ask in plain words. A request that begins with / is a command: type / to see what this conversation\'s folder offers.',
  'Claude Code\'s own commands, your custom commands, and your skills go to Claude Code as they are, and each is a request in the record. /clear clears Claude Code\'s context and /compact summarizes it; the conversation shown here stays.',
  '/model <name> and /effort <level> choose the model and the effort level for this conversation; so does "Model" in the header.',
  '/permissions, /status, /add-dir, /resume, and /login are answered by the app, and nothing of them is sent to the agent.',
  '/memory, /export, /hooks, and /skills exist only in Claude Code\'s own terminal.',
  'A question of the agent appears above the request box: whether it may use a tool, or a question it puts to you.',
];

// splitArgs splits the arguments of a command as typed: at spaces, with
// single and double quotes holding a part together.
export function splitArgs(text) {
  const out = [];
  let cur = '';
  let quote = '';
  let any = false;
  for (const c of String(text || '')) {
    if (quote) {
      if (c === quote) quote = ''; else cur += c;
    } else if (c === '"' || c === "'") {
      quote = c; any = true;
    } else if (/\s/.test(c)) {
      if (cur || any) out.push(cur);
      cur = ''; any = false;
    } else cur += c;
  }
  if (cur || any) out.push(cur);
  return out;
}

export function newForm() {
  return {
    name: '', folders: [], shell: '', servers: [], other: null,
    agents: null, agent: 0, sign_in: 'api_key', error: null, busy: false,
    mode: 'permissive', permissions: 'ask', search: '',
  };
}

function serverOf(o) {
  const name = (o.name || '').trim();
  const command = (o.command || '').trim();
  const cwd = (o.cwd || '').trim();
  if (!name) return { error: 'Give the other server a name.' };
  if (!command) return { error: 'Give the command that starts ' + name + '.' };
  if (!cwd) return { error: 'Choose the folder ' + name + ' starts in.' };
  return { server: { name, command, args: splitArgs(o.args), cwd } };
}

const blank = (o) => !o || !['name', 'command', 'args', 'cwd'].some((k) => (o[k] || '').trim());

// specOf makes what CreateConstruct is given of the form, or says what is
// missing.
export function specOf(form) {
  const name = (form.name || '').trim();
  if (!name) return { error: 'Give the Construct a name.' };
  const servers = form.servers.slice();
  if (!blank(form.other)) {
    const made = serverOf(form.other);
    if (made.error) return { error: made.error };
    servers.push(made.server);
  }
  const permissive = form.mode !== 'strict';
  if (!permissive && !form.folders.length && !form.shell && !servers.length) {
    return { error: 'Choose at least one thing the agent can use: a folder, a shell, or another server.' };
  }
  const names = new Set();
  for (const s of servers) {
    if (names.has(s.name)) return { error: 'Two servers are named ' + s.name + '. Give each its own name.' };
    names.add(s.name);
  }
  const agent = form.agents && form.agents[form.agent];
  if (!agent) return { error: 'No agent was found on this computer. Install Claude Code, then try again.' };
  const signedIn = (agent.sign_in || []).includes('subscription');
  if (form.sign_in === 'subscription' && !signedIn) {
    return { error: agent.name + ' is not signed in with a subscription on this computer.' };
  }
  return {
    spec: {
      name, folders: permissive ? [] : form.folders.slice(), shell: permissive ? '' : form.shell || '', servers,
      agent: agent.program, sign_in: form.sign_in === 'subscription' ? 'subscription' : 'api_key',
      mode: permissive ? 'permissive' : 'strict',
      permissions: (permissive ? ['ask', 'accept_edits', 'plan', 'bypass'] : ['ask', 'auto']).includes(form.permissions) ? form.permissions : 'ask',
      search: permissive ? '' : form.search || '',
    },
  };
}

export function initialModel() {
  return {
    inApp: true, loaded: false, state: null, error: null, signingIn: false,
    constructId: '', conversationId: '', view: null,
    pending: null, draft: '', sending: false, acting: false,
    open: { turns: {}, tools: {} }, popover: null, menu: null, form: null,
    copied: false, now: new Date(),
    // wizard: the steps of connecting Claude Code, when they are shown;
    // connected: the Construct they just made; slash: the entry of the
    // commands' list that is marked, and the request for which the list
    // was closed; panel: "status" or "help"; note: what the app says of a
    // command it answered; answers: the answers being given to the agent's
    // questions, by their id.
    wizard: null, connected: '', slash: { index: 0, closed: null }, panel: null, note: null, answers: {},
    // attachments: the images to send with the request, each {media_type,
    // data (base64)}; thumbs: the images of the conversation's messages by
    // id, as data URLs once fetched (false while being fetched).
    attachments: [], thumbs: {},
    // hosted: the page of a hosted Construct (its transport is).
    hosted: false,
  };
}

// ── The tree ────────────────────────────────────────────────────────────────

const noop = () => {};
const NO_ACTIONS = new Proxy({}, { get: () => noop });

// icon is a commit or integrity icon; label, when given, is what it says
// (its accessible name and title) in place of its kind and color.
function icon(kind, color, test, label) {
  const what = kind === 'commit' ? 'Commit' : 'Integrity';
  return h('span', { class: 'ic ' + color, 'data-test': test, 'data-color': color, role: 'img', 'aria-label': label || what + ': ' + color, title: label || null }, [
    h('svg', { viewBox: ICON_BOX, fill: 'currentColor', 'aria-hidden': 'true' }, [
      h('path', { d: kind === 'commit' ? COMMIT_PATH : INTEGRITY_PATH }),
    ]),
  ]);
}

// glyph is one of the console's icons beside a word that says the same:
// it is hidden from a reader of the page.
function glyph(name, cls) {
  return h('span', { class: 'i' + (cls ? ' ' + cls : ''), 'data-icon': name, 'aria-hidden': 'true' }, [
    h('svg', { viewBox: ICON_BOX, fill: 'currentColor' }, [h('path', { d: ICONS[name] })]),
  ]);
}

// problem is a notice of what went wrong. One of a limit of the
// organization (code) says so in its data-code and ends with the link to
// the organization's plan and limits.
function problem(test, text, cls, code, a, more) {
  const limit = isLimit(code);
  const keyRefused = code === KEY_REFUSED && more && more.construct;
  const act = a || NO_ACTIONS;
  return h('div', { class: (cls ? cls + ' ' : '') + 'err', 'data-test': test, 'data-code': limit || keyRefused ? code : null }, [
    glyph('warning', 's'), h('span', null, text),
    limit ? h('button', { class: 'link', 'data-test': 'limits-link', 'data-keep': '1', on: { click: () => act.openWeb({ page: 'limits' }) } }, LIMITS_LINK) : null,
    keyRefused ? h('span', { class: 'act' }, [
      more.credential ? h('button', { class: 'btn sm', 'data-test': 'replace-key', on: { click: () => act.replaceKey(more.construct, more.credential) } }, 'Replace key') : null,
      h('button', { class: 'btn ghost sm', 'data-test': 'use-subscription', on: { click: () => act.useSubscription(more.construct) } }, 'Use my subscription'),
    ]) : null,
  ]);
}

// KEY_REFUSED is the code of a turn whose API key Anthropic refused
// (bridge.CodeModelKeyRefused).
export const KEY_REFUSED = 'model_key_refused';

// What a turn without a request of the user's says in its place.
const BEGUN_WORDS = { agent: 'The agent continued on its own', session_close: 'What the agent did after its last answer' };

// thumbsOf shows images of a message, from the app's own copy of them.
function thumbsOf(m, refs, test) {
  if (!refs || !refs.length) return null;
  return h('div', { class: 'thumbs', 'data-test': test }, refs.map((ref) => {
    const url = m.thumbs[ref.id];
    return url ? h('img', { class: 'thumb', src: url, alt: 'An image you attached', 'data-test': 'turn-image' })
      : h('span', { class: 'thumb wait', 'data-test': 'turn-image', 'aria-label': 'An image you attached' }, '…');
  }));
}

// sentOf is a message the user sent while the agent worked on the turn.
function sentOf(m, sent) {
  return h('div', { class: 'you sent', 'data-test': 'turn-sent', 'data-after': String(sent.after_tools || 0) }, [
    h('small', null, 'Sent while the agent worked'), sent.text ? h('span', null, sent.text) : null, thumbsOf(m, sent.images, 'turn-images'),
  ]);
}

// withSent puts the messages sent during a turn among its tools, after the
// tools it had used when each was sent.
function withSent(m, item, rows) {
  const sent = item.sent || [];
  if (!sent.length) return rows;
  const out = [];
  rows.forEach((row, i) => {
    for (const s of sent) if ((s.after_tools || 0) === i) out.push(sentOf(m, s));
    out.push(row);
  });
  for (const s of sent) if ((s.after_tools || 0) >= rows.length) out.push(sentOf(m, s));
  return out;
}

// initials: of a name, as the console's avatar makes them.
export function initials(name) {
  const parts = String(name || '').trim().split(/\s+/).filter(Boolean);
  if (!parts.length) return '';
  if (parts.length >= 2) return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
  return parts[0].slice(0, 2).toUpperCase();
}

// timeOf is the time a turn has taken: ticking from when it was asked while
// the agent works, fixed once it is complete; nothing when it is not known.
function timeOf(m, working, startedMs, seconds) {
  if (working) {
    if (!startedMs) return null;
    return h('span', { class: 'time', 'data-test': 'turn-time', 'data-started': String(startedMs), 'data-fixed': 'false' }, duration(elapsed(startedMs, m.now)));
  }
  if (seconds === null || seconds === undefined) return null;
  return h('span', { class: 'time', 'data-test': 'turn-time', 'data-fixed': 'true' }, duration(seconds));
}

function viewRecord(a, target) {
  return h('button', { class: 'link', 'data-test': 'view-record', 'data-keep': '1', on: { click: () => a.openWeb(target) } }, target.turn ? VIEW_TASK : VIEW_RECORD);
}

function signedOut(m, a) {
  return h('div', { class: 'empty login', 'data-test': 'signed-out' }, [
    h('h4', null, 'Work with agents on this computer'),
    h('div', null, 'Every use of your files and tools is recorded and verified.'),
    h('button', { class: 'btn login', 'data-test': 'sign-in', disabled: m.signingIn, on: { click: () => a.signIn() } },
      m.signingIn ? 'Waiting for your browser…' : 'Sign in with your browser'),
    m.error ? problem('sign-in-error', m.error) : null,
  ]);
}

// noSession is a hosted Construct's page without a page session: it shows
// nothing of the conversation, and leads back to the platform (fail closed).
function noSession(m, a) {
  const reason = NO_SESSION_WHY[m.state && m.state.reason] ? m.state.reason : '';
  const known = !!(m.state && m.state.console && m.state.console.platform);
  return h('div', { class: 'empty login', 'data-test': 'no-session', 'data-reason': reason || null }, [
    h('h4', null, NO_SESSION),
    h('div', null, NO_SESSION_WHY[reason]),
    known ? h('button', { class: 'btn login', 'data-test': 'open-from-platform', on: { click: () => a.openWeb({ page: 'platform' }) } }, 'Platform ↗') : null,
  ]);
}

function sidebar(m, a) {
  const s = m.state;
  const list = [];
  for (const c of s.constructs || []) {
    const on = c.id === m.constructId;
    list.push(h('button', {
      class: 'cons' + (on ? ' on' : ''), 'data-test': 'construct', 'data-id': c.id, 'data-selected': String(on),
      on: { click: () => a.selectConstruct(c.id) },
    }, [
      glyph('construct'),
      h('span', { class: 'w' }, [
        h('span', { class: 'n' }, c.name),
        h('span', { class: 's' }, [c.agent, c.where].filter(Boolean).join(' · ')),
      ]),
    ]));
    for (const t of c.conversations || []) {
      const sel = on && t.id === m.conversationId;
      list.push(h('button', {
        class: 'thr' + (sel ? ' on' : ''), 'data-test': 'conversation', 'data-id': t.id, 'data-selected': String(sel),
        on: { click: () => a.selectConversation(c.id, t.id) },
      }, [
        h('span', { class: 'w' }, [
          h('span', { class: 't' }, t.title || (t.folder ? 'New conversation' : 'Conversation')),
          t.folder ? h('span', { class: 'f', 'data-test': 'conversation-folder' }, t.folder) : null,
        ]),
        h('small', null, relativeTime(t.at, m.now, t.working)),
      ]));
    }
    if (on) {
      list.push(h('button', {
        class: 'thr new' + (m.conversationId ? '' : ' on'), 'data-test': 'new-conversation',
        on: { click: () => a.newConversation(c.id) },
      }, h('span', { class: 't' }, '+ New conversation')));
    }
  }
  const who = [s.user && (s.user.name || s.user.email), s.organization && s.organization.name].filter(Boolean).join(' · ');
  return h('div', { class: 'side' }, [
    h('h3', null, m.hosted ? 'Conversations' : 'On this computer'),
    h('div', { class: 'side-list', 'data-scroll': 'side' }, [
      list,
      m.hosted ? null : h('div', { class: 'side-add' }, h('button', { class: 'btn ghost sm', 'data-test': 'new-construct', on: { click: () => a.openForm() } }, '+ New Construct')),
    ]),
    h('div', { class: 'foot' }, [
      h('button', { class: 'who', 'data-test': 'account', 'data-keep': '1', on: { click: () => a.toggleMenu('account') } }, [
        h('span', { class: 'avatar', 'data-initials': initials(s.user && (s.user.name || s.user.email)) || 'A', 'aria-hidden': 'true' }),
        h('span', { class: 't' }, who || 'Account'),
      ]),
      h('button', { class: 'link', 'data-test': 'platform', on: { click: () => a.openWeb({ page: 'platform' }) } }, 'Platform ↗'),
      m.menu === 'account' ? h('div', { class: 'menu', 'data-keep': '1' }, [
        !m.hosted && canConnect(s) ? h('button', { 'data-test': 'connect-claude-code', on: { click: () => a.openWizard(1) } }, [glyph('agent', 's'), 'Connect Claude Code']) : null,
        h('button', { class: 'out', 'data-test': 'sign-out', on: { click: () => a.signOut() } }, [glyph('signout', 's'), 'Sign out']),
      ]) : null,
    ]),
  ]);
}

// canConnect: no Construct for Claude Code is on this computer, so the
// steps that connect it are offered.
export function canConnect(state) {
  return !((state && state.constructs) || []).some((c) => c.program === 'claude-code' && c.key !== 'missing');
}

function header(m, c, a) {
  const kind = MODEL_CONVERSATION[c.model_conversation] ? c.model_conversation : 'reported';
  const info = MODEL_CONVERSATION[kind];
  const mode = c.mode === 'permissive' ? 'permissive' : 'strict';
  const tools = TOOLS[c.tools] ? c.tools : 'carried';
  const permission = PERMISSIONS[c.permissions] ? c.permissions : 'ask';
  const record = { page: 'record', construct_id: c.id, conversation_id: m.conversationId };
  const shown = m.popover && m.popover.kind;
  const v = m.view && m.view.id === m.conversationId && m.conversationId ? m.view : null;
  const folder = v && v.folder ? v.folder : '';
  const picked = (v && v.model) || 'default';
  const effort = (v && v.effort) || '';
  const chip = (test, attrs, popover, label) => h('button', Object.assign({
    class: 'hl', 'data-test': test, 'data-keep': '1', on: { click: () => a.togglePopover({ kind: popover }) },
  }, attrs), label);
  let popover = null;
  if (shown === 'model') {
    popover = h('div', { class: 'pop', 'data-test': 'model-popover', 'data-keep': '1' }, [
      h('b', null, info.title), h('p', null, info.text), m.conversationId ? viewRecord(a, record) : null,
    ]);
  } else if (shown === 'mode') {
    popover = h('div', { class: 'pop', 'data-test': 'mode-popover', 'data-keep': '1' }, [
      h('b', null, MODES[mode].label), h('p', null, MODES[mode].text), h('p', { class: 'why' }, MODE_SWITCH),
      h('button', { class: 'btn ghost sm', 'data-test': 'switch-mode', disabled: m.acting, on: { click: () => a.setMode(c.id, mode === 'permissive' ? 'strict' : 'permissive') } }, MODES[mode].other),
    ]);
  } else if (shown === 'tools') {
    popover = h('div', { class: 'pop', 'data-test': 'tools-popover', 'data-keep': '1' }, [
      h('b', null, TOOLS[tools].title), h('p', null, TOOLS[tools].text),
      tools !== 'carried' && kind === 'observed' ? h('p', { 'data-test': 'tools-observed' }, TOOLS_OBSERVED) : null,
    ]);
  } else if (shown === 'permissions') {
    popover = h('div', { class: 'pop', 'data-test': 'permissions-popover', 'data-keep': '1', role: 'radiogroup' }, [
      h('b', null, 'When Claude Code needs your permission'),
      (c.permission_choices || []).filter((p) => PERMISSIONS[p]).map((p) => h('button', {
        class: 'opt' + (p === permission ? ' on' : ''), 'data-test': 'permission-choice', 'data-value': p, 'data-selected': String(p === permission),
        role: 'radio', 'aria-checked': String(p === permission), disabled: m.acting, on: { click: () => a.setPermissions(c.id, p) },
      }, [h('span', { class: 'radio' }), h('span', null, [h('span', { class: 't' }, PERMISSIONS[p].label), h('small', null, PERMISSIONS[p].text)])])),
      h('p', { class: 'why' }, PERMISSIONS_NOTE),
    ]);
  } else if (shown === 'picked-model' && v) {
    const ran = v.runs && v.runs.turn && v.runs.model ? 'The last request ran on ' + v.runs.model + '.' : null;
    const listed = MODEL_ALIASES.some((x) => x.name === picked);
    popover = h('div', { class: 'pop wide', 'data-test': 'picked-model-popover', 'data-keep': '1' }, [
      h('b', null, 'Model'),
      ran ? h('p', null, ran) : null,
      h('div', { class: 'picks', role: 'radiogroup' }, [
        listed ? null : h('button', { class: 'opt on', 'data-test': 'model-option', 'data-value': picked, 'data-selected': 'true', role: 'radio', 'aria-checked': 'true', disabled: true },
          [h('span', { class: 'radio' }), h('span', null, [h('span', { class: 't' }, picked), h('small', null, 'Chosen with /model')])]),
        MODEL_ALIASES.map((x) => h('button', {
          class: 'opt' + (x.name === picked ? ' on' : ''), 'data-test': 'model-option', 'data-value': x.name, 'data-selected': String(x.name === picked),
          role: 'radio', 'aria-checked': String(x.name === picked), disabled: m.acting, on: { click: () => a.setModel(x.name, effort) },
        }, [h('span', { class: 'radio' }), h('span', null, [h('span', { class: 't' }, x.name), h('small', null, x.text)])])),
      ]),
      h('b', null, 'Effort'),
      h('div', { class: 'levels', role: 'radiogroup' }, [''].concat(EFFORT_LEVELS).map((level) => h('button', {
        class: 'btn ghost sm' + (level === effort ? ' on' : ''), 'data-test': 'effort-option', 'data-value': level, 'data-selected': String(level === effort),
        role: 'radio', 'aria-checked': String(level === effort), disabled: m.acting, on: { click: () => a.setModel(picked, level) },
      }, level || 'default'))),
      h('p', { class: 'why' }, MODEL_NOTE),
      h('button', { class: 'link', 'data-test': 'runs-with', on: { click: () => a.showPanel('status') } }, 'What the agent runs with'),
    ]);
  }
  return h('div', { class: 'head', 'data-test': 'header' }, [
    glyph('construct', 'mark'),
    h('div', { class: 'who' }, [
      h('div', { class: 'ti' }, c.name),
      h('div', { class: 'ag' }, [glyph('agent', 's'), h('span', { class: 't' }, [
        [c.agent, folder ? null : c.where].filter(Boolean).join(' · '),
        folder ? [c.agent ? ' · ' : null, h('span', { 'data-test': 'header-folder', title: (v.add_dirs || []).length ? 'Also: ' + v.add_dirs.join(', ') : null }, folder)] : null,
      ])]),
    ]),
    // A hosted Construct's page states what is true of one: its tools are
    // carried, and how the model conversation is recorded. The agent's
    // program, its mode, and its permissions are the desktop's.
    h('div', { class: 'hls' }, [
      v && !m.hosted ? chip('picked-model', { 'data-value': picked, 'data-effort': effort }, 'picked-model', 'Model: ' + picked + (effort ? ' · ' + effort : '')) : null,
      m.hosted ? null : chip('mode', { 'data-mode': mode }, 'mode', MODES[mode].label),
      chip('model-conversation', { 'data-kind': kind }, 'model', info.label),
      chip('tools-kind', { 'data-kind': tools }, 'tools', TOOLS[tools].label),
      m.hosted ? null : chip('permissions', { 'data-value': permission }, 'permissions', 'Permissions: ' + PERMISSIONS[permission].label),
    ]),
    h('button', { class: 'link', 'data-test': 'settings', on: { click: () => a.openWeb({ page: 'settings', construct_id: c.id }) } }, [glyph('settings', 's'), 'Settings ↗']),
    m.conversationId && !m.hosted ? h('button', { class: 'dots', 'data-test': 'menu', 'data-keep': '1', 'aria-label': 'Conversation menu', on: { click: () => a.toggleMenu('conversation') } }, '⋯') : null,
    popover,
    m.menu === 'conversation' && m.conversationId && !m.hosted ? h('div', { class: 'menu', 'data-keep': '1' }, [
      folder ? h('button', { 'data-test': 'add-folder', on: { click: () => a.addFolder() } }, 'Add folder…') : null,
      m.hosted ? null : h('button', { 'data-test': 'copy-record', on: { click: () => a.copyRecord() } }, m.copied ? 'Copied' : 'Copy raw record'),
      // Closing stops the agent's program and the Construct's servers kept
      // running for the conversation (a request in progress is stopped and
      // recorded); nothing of the record is open. A hosted Construct keeps
      // nothing running: its page has nothing to close.
      m.hosted ? null : h('button', { 'data-test': 'close-conversation', on: { click: () => a.closeConversation() } }, 'Close conversation'),
    ]) : null,
  ]);
}

// kindOf is the mark of one tool: how its use is recorded.
export function kindOf(tool) {
  if (tool.provider) return { kind: tool.kind === 'observed' ? 'observed' : 'reported', info: tool.kind === 'observed' ? TOOL_KINDS.provider_observed : TOOL_KINDS.provider_reported };
  if (tool.kind === 'reported') return { kind: 'reported', info: TOOL_KINDS.reported };
  return { kind: 'carried', info: TOOL_KINDS.carried };
}

// toolRow is one tool of a turn: path is its place ("2"; of a subagent's
// tool, "2.0"). A tool call that started a subagent is one entry, by the
// subagent's kind and what it was to do; expanded, it shows the subagent's
// own tools, each with its own mark and commit icon, and what it wrote.
function toolRow(m, item, tool, path, a) {
  const key = m.conversationId + ':' + item.n + ':' + path;
  const open = !!m.open.tools[key];
  const mark = kindOf(tool);
  const under = tool.tools || [];
  const rows = [h('button', {
    class: 'step' + (tool.state === 'failed' ? ' failed' : ''), 'data-test': 'tool', 'data-i': String(path),
    'data-state': tool.state, 'data-expanded': String(open), 'data-agent': tool.agent || null, on: { click: () => a.toggleTool(item.n, path) },
  }, [
    open ? '▾' : '▸',
    tool.agent ? h('b', null, tool.agent + ':') : h('b', null, tool.name),
    tool.agent ? h('span', { class: 'what' }, tool.detail || '') : (tool.detail ? h('code', null, tool.detail) : null),
    h('span', {
      class: 'kind', 'data-test': 'tool-kind', 'data-kind': mark.kind,
      'data-provider': tool.provider ? 'true' : null, title: mark.info.text,
    }, mark.info.label),
    tool.background === 'running' ? h('span', { class: 'kind', 'data-test': 'tool-background', 'data-state': 'running' }, 'running in the background') : null,
    tool.agent && under.length && !open ? h('span', { class: 'tw' }, under.length + (under.length === 1 ? ' tool' : ' tools')) : null,
    open ? h('span', { class: 'tw' }, [tool.server, tool.at ? clockOf(tool.at) : ''].filter(Boolean).join(' · ')) : null,
    tool.state === 'committed' ? icon('commit', 'green', 'tool-commit') : null,
    tool.integrity === 'neutral' ? icon('integrity', 'neutral', 'tool-integrity', TOKEN_CALL) : null,
    tool.state === 'failed' && !open ? h('span', { class: 'tw' }, 'failed') : null,
  ])];
  if (open) {
    let io = 'recorded  ' + indent(mark.info.text) + '\nrequest   ' + indent(tool.request || '');
    if (tool.result !== null && tool.result !== undefined) io += '\nresult    ' + indent(tool.result);
    else if (tool.state === 'running') io += '\nresult    (running)';
    if (tool.note) io += '\n          ' + tool.note;
    rows.push(h('div', { class: 'io', 'data-test': 'tool-io' }, io));
    if (tool.agent && (under.length || tool.text)) {
      rows.push(h('div', { class: 'steps sub', 'data-test': 'subagent' }, [
        under.map((t, j) => toolRow(m, item, t, path + '.' + j, a)),
        tool.text ? h('div', { class: 'ans md', 'data-test': 'subagent-text' }, parse(tool.text).children) : null,
      ]));
    }
  }
  return rows;
}

const indent = (text) => String(text).replace(/\n/g, '\n          ');

function clockOf(at) {
  const d = new Date(at);
  return Number.isNaN(d.getTime()) ? '' : clock(d) + ':' + two(d.getSeconds());
}

function turn(m, c, item, a) {
  const key = m.conversationId + ':' + item.n;
  const tools = item.tools || [];
  const integrity = item.integrity;
  const icons = h('button', {
    class: 'icons', 'data-test': 'icons', 'data-keep': '1', title: explain(item.commit, integrity, item),
    on: { click: () => a.togglePopover({ kind: 'icons', n: item.n }) },
  }, [icon('commit', item.commit, 'icon-commit'), icon('integrity', integrity, 'icon-integrity')]);
  const popover = m.popover && m.popover.kind === 'icons' && m.popover.n === item.n
    ? h('div', { class: 'pop', 'data-test': 'icons-popover', 'data-keep': '1' }, [
      h('p', null, explain(item.commit, integrity, item)),
      m.hosted && item.commit !== 'none' ? h('p', { class: 'why' }, HOSTED_CHECKS) : null,
      viewRecord(a, { page: 'record', construct_id: c.id, conversation_id: m.conversationId, turn: item.n }),
    ]) : null;
  const agent = [];
  const time = timeOf(m, item.working, item.started_ms, item.seconds);
  // The line of a turn: the count of its tools and the time it has taken
  // (the time alone when it used none), and at the right the two icons.
  const line = (expanded, toggle) => {
    const label = tools.length ? [toolsLabel(countTools(tools), expanded), time ? ' · ' : null, time] : null;
    let count = time;
    if (label) {
      count = toggle
        ? h('button', { class: 'tools', 'data-test': 'tools-line', 'data-expanded': String(expanded), on: { click: toggle } }, label)
        : h('span', { class: 'tools', 'data-test': 'tools-line', 'data-expanded': String(expanded) }, label);
    }
    return h('div', { class: 'trow' }, [count, icons, popover]);
  };
  if (item.working) {
    // The tools as they run, each with its commit icon once its use is
    // committed; then the message the agent is writing, rendered as it
    // grows: a preview, which the recorded answer replaces when the turn
    // is closed.
    agent.push(line(true, null));
    agent.push(h('div', { class: 'steps' }, [
      withSent(m, item, tools.map((t, i) => toolRow(m, item, t, String(i), a))),
      h('div', { class: 'step work', 'data-test': 'working' }, '● Working…'),
    ]));
    if (item.preview) agent.push(previewOf(key, item.preview));
  } else {
    const expanded = !!m.open.turns[key];
    agent.push(line(expanded, () => a.toggleTools(item.n)));
    if (expanded && tools.length) {
      agent.push(h('div', { class: 'steps' }, withSent(m, item, tools.map((t, i) => toolRow(m, item, t, String(i), a)))));
    } else {
      for (const s of item.sent || []) agent.push(sentOf(m, s));
    }
    // A command that printed nothing leaves a short line, and one Claude
    // Code has only in its terminal a quiet notice, in place of an answer.
    if (item.system) agent.push(h('div', { class: 'sysline', 'data-test': 'turn-system' }, item.system));
    else if (item.quiet) agent.push(h('div', { class: 'quiet', 'data-test': 'turn-quiet' }, item.quiet));
    else if (item.answer !== null && item.answer !== undefined && item.answer !== '') {
      agent.push(answerOf(item.answer));
    }
    if (item.error) agent.push(problem('turn-error', item.error, null, item.error_code, a, { construct: c.id, credential: item.credential }));
  }
  const asked = item.begun_by
    ? h('div', { class: 'begun', 'data-test': 'turn-begun', 'data-by': item.begun_by, 'data-n': String(item.n) }, BEGUN_WORDS[item.begun_by] || BEGUN_WORDS.agent)
    : h('div', { class: 'you', 'data-test': 'turn-request', 'data-n': String(item.n) }, [item.request, thumbsOf(m, item.images, 'turn-images')]);
  return [
    asked,
    h('div', { class: 'agent', 'data-test': 'turn', 'data-n': String(item.n), 'data-working': String(!!item.working) }, agent),
  ];
}

// The answers as they were read, so that a window drawn again (each time
// the answer being written grows) reads no answer twice: a complete answer
// by its text, the one being written by its turn, from its last blocks on
// (markdown.js, stream).
const READ = new Map();
const READ_MOST = 256;
let writing = { key: '', read: null };

function answerOf(text) {
  let blocks = READ.get(text);
  if (!blocks) {
    blocks = parse(text).children;
    if (READ.size >= READ_MOST) READ.delete(READ.keys().next().value);
    READ.set(text, blocks);
  }
  return h('div', { class: 'ans md', 'data-test': 'turn-answer' }, blocks);
}

// previewOf is the answer being written, rendered as the recorded answer
// will be, in an element of the same classes: nothing moves when the one
// replaces the other.
function previewOf(key, text) {
  if (writing.key !== key) writing = { key, read: stream() };
  return h('div', { class: 'ans md preview', 'data-test': 'turn-preview' }, writing.read(text).children);
}

// pendingShown: a request that was sent and that the app's view does not
// show yet.
export function pendingShown(m) {
  if (!m.pending || m.pending.conversation !== m.conversationId || m.pending.construct !== m.constructId) return false;
  const turns = m.view && m.view.id === m.conversationId ? (m.view.items || []).filter((i) => i.kind === 'turn').length : 0;
  return turns <= m.pending.turns;
}

function conversation(m, c, a) {
  const v = m.view && m.view.id === m.conversationId ? m.view : null;
  const record = { page: 'record', construct_id: c.id, conversation_id: m.conversationId };
  const out = [];
  if (v && v.flagged) {
    out.push(h('div', { class: 'banner', 'data-test': 'flagged' }, [glyph('warning', 's'), FLAGGED, viewRecord(a, record)]));
  }
  if (v && v.record_only) {
    out.push(h('div', { class: 'state', 'data-test': 'record-only' }, [h('p', null, RECORD_ONLY), viewRecord(a, record)]));
    return out;
  }
  const items = [];
  for (const item of (v && v.items) || []) {
    if (item.kind === 'divider') items.push(h('div', { class: 'sep', 'data-test': 'divider' }, dividerTime(item.at, m.now)));
    else if (item.kind === 'turn') items.push(turn(m, c, item, a));
  }
  const pending = pendingShown(m);
  if (pending) {
    items.push(h('div', { class: 'you', 'data-test': 'turn-request' }, m.pending.text));
    items.push(h('div', { class: 'agent', 'data-test': 'pending' }, [
      h('div', { class: 'trow' }, timeOf(m, true, m.pending.at, null)),
      h('div', { class: 'steps' }, h('div', { class: 'step work', 'data-test': 'working' }, '● Working…')),
    ]));
  }
  const turns = ((v && v.items) || []).some((i) => i.kind === 'turn') || pending;
  if (!items.length) {
    items.push(h('div', { class: 'state', 'data-test': 'empty-conversation' }, m.conversationId && !v
      ? h('p', null, 'Opening the conversation…')
      : [h('p', null, v && v.folder ? ['Ask ' + (c.agent || 'the agent') + ' to work in ', h('code', null, v.folder), '.']
        : 'Ask ' + (c.agent || 'the agent') + ' to work with what this Construct can use.'),
      h('p', { class: 'why' }, m.hosted ? HOSTED_EMPTY : 'Every use of your files and tools is recorded and verified.')]));
  }
  if (v && v.folder) {
    // Where the agent works in this conversation, said plainly.
    const also = v.add_dirs || [];
    items.unshift(h('div', { class: 'fline', 'data-test': 'folder-line' }, [
      (c.agent || 'The agent') + ' works in ', h('code', null, v.folder), ' for this conversation.',
      also.length ? [' It may also work in ', also.map((d, i) => [i ? ', ' : null, h('code', null, d)]), '.'] : null,
    ]));
  }
  out.push(h('div', { class: 'conv', 'data-test': 'conversation-view', 'data-scroll': 'conversation' }, items));
  // A notice of a limit of the organization is a notice in the console's
  // style, with where the limits are shown; any other is a line of text.
  if (v && v.notice) {
    out.push(isLimit(v.notice_code) ? problem('notice', v.notice, 'notice', v.notice_code, a)
      : h('div', { class: 'notice', 'data-test': 'notice' }, v.notice));
  }
  for (const q of (v && v.questions) || []) {
    // The question in words; what is between backticks is the command or
    // the file, shown as code.
    const words = String(q.ask || '').split('`').map((part, i) => (i % 2 ? h('code', null, part) : part));
    out.push(h('div', { class: 'ask', 'data-test': 'question', 'data-id': q.id, role: 'group', 'aria-label': 'Permission' }, [
      h('p', null, words),
      h('div', { class: 'act' }, [
        h('button', { class: 'btn sm', 'data-test': 'question-allow', on: { click: () => a.answerQuestion(q.id, 'allow') } }, 'Allow'),
        h('button', { class: 'btn ghost sm', 'data-test': 'question-always', on: { click: () => a.answerQuestion(q.id, 'always') } }, 'Always allow for this conversation'),
        h('button', { class: 'btn ghost sm', 'data-test': 'question-deny', on: { click: () => a.answerQuestion(q.id, 'deny') } }, 'Deny'),
      ]),
    ]));
  }
  for (const q of (v && v.asks) || []) out.push(askOf(m, q, a));
  if (m.panel === 'status') out.push(statusPanel(m, c, v, a));
  if (m.panel === 'help') out.push(helpPanel(a));
  if (m.note) out.push(h('div', { class: 'notice', 'data-test': 'local-note' }, m.note));
  if (m.error) out.push(problem('error', m.error, 'notice', m.errorCode, a));
  const working = !!(v && v.status === 'working');
  const stop = working && !!m.conversationId;
  // What a request can begin with, while a command's name is typed.
  // (A hosted Construct's page has no commands of its own: what is typed
  // goes to the agent as it is.)
  const offered = m.hosted || m.slash.closed === m.draft ? [] : slashItems(v, m.draft);
  const marked = offered.length ? Math.min(Math.max(m.slash.index, 0), offered.length - 1) : -1;
  let menu = null;
  if (offered.length) {
    const rows = [];
    let group = '';
    offered.forEach((item, i) => {
      if (item.group !== group) {
        group = item.group;
        rows.push(h('div', { class: 'lab', 'data-test': 'slash-group', 'data-group': group }, SLASH_GROUPS[group]));
      }
      rows.push(h('button', {
        class: 'cmd' + (i === marked ? ' on' : ''), 'data-test': 'slash-item', 'data-name': item.name, 'data-group': item.group,
        'data-selected': String(i === marked), role: 'option', 'aria-selected': String(i === marked), tabindex: '-1',
        on: { mousedown: (e) => { if (e && e.preventDefault) e.preventDefault(); }, click: () => a.slashChoose(item) },
      }, [h('code', null, '/' + item.name), item.text ? h('small', null, item.text) : null]));
    });
    menu = h('div', { class: 'slash', 'data-test': 'slash-menu', 'data-keep': '1', 'data-scroll': 'slash', role: 'listbox', 'aria-label': 'Commands' }, rows);
  }
  // What waits for the turn under way, and the agent's tasks in the
  // background, each with Stop.
  if (v && (v.queued || []).length) {
    out.push(h('div', { class: 'strip', 'data-test': 'queued' }, [
      h('span', { class: 'lab' }, 'Sends after this answer'),
      v.queued.map((q) => h('span', { class: 'chipline', 'data-test': 'queued-item' }, [q.text || 'An image', (q.images || []).length ? ' (' + q.images.length + ' image' + (q.images.length === 1 ? ')' : 's)') : null])),
    ]));
  }
  if (v && (v.background || []).length) {
    out.push(h('div', { class: 'strip', 'data-test': 'background' }, v.background.map((t) => h('span', { class: 'chipline', 'data-test': 'background-task', 'data-id': t.id, 'data-kind': t.kind }, [
      h('span', { class: 'dot' }, '●'), ' ', t.description || (t.kind === 'shell' ? 'A command' : 'A subagent'), h('span', { class: 'tw' }, ' running in the background'),
      h('button', { class: 'btn ghost sm', 'data-test': 'background-stop', on: { click: () => a.stopTask(t.id) } }, 'Stop'),
    ]))));
  }
  const chips = m.attachments.length ? h('div', { class: 'thumbs chips' }, m.attachments.map((at, i) => h('span', { class: 'chip', 'data-test': 'attachment', 'data-i': String(i) }, [
    h('img', { class: 'thumb', src: 'data:' + at.media_type + ';base64,' + at.data, alt: 'An image to send' }),
    h('button', { class: 'x', 'data-test': 'attachment-remove', 'aria-label': 'Remove the image', on: { click: () => a.unattach(i) } }, '×'),
  ]))) : null;
  const sendMenu = m.menu === 'send' ? h('div', { class: 'menu up', 'data-test': 'send-menu-items', 'data-keep': '1' }, [
    h('button', { 'data-test': 'send-now', on: { click: () => a.send(false) } }, 'Send now, into this request'),
    h('button', { 'data-test': 'send-later', on: { click: () => a.send(true) } }, 'Send after this answer'),
  ]) : null;
  if (chips) out.push(chips);
  // Images, and messages into a turn under way, are the desktop's: a
  // hosted Construct's agent is sent text, one turn at a time.
  out.push(h('div', { class: 'comp', on: m.hosted ? undefined : { dragover: (e) => { if (e.preventDefault) e.preventDefault(); }, drop: (e) => a.dropped(e) } }, [
    menu,
    m.hosted ? null : h('button', { class: 'btn ghost sm attach', 'data-test': 'attach', title: 'Attach images', 'aria-label': 'Attach images', on: { click: () => a.attach() } }, '+'),
    h('textarea', {
      class: 'inp', 'data-test': 'request-box', rows: '1', value: m.draft,
      placeholder: turns ? 'Ask a follow-up…' : 'Ask the agent…', 'aria-label': 'Request',
      on: {
        input: (e) => a.draft(e.target.value, !!e.isComposing),
        paste: (e) => a.pasted(e),
        keydown: (e) => {
          if (e.isComposing) return;
          if (offered.length) {
            if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); a.slashMove(e.key === 'ArrowDown' ? 1 : -1, offered.length); return; }
            if (e.key === 'Escape') { e.preventDefault(); if (e.stopPropagation) e.stopPropagation(); a.slashClose(); return; }
            if ((e.key === 'Enter' && !e.shiftKey) || e.key === 'Tab') { e.preventDefault(); a.slashChoose(offered[marked]); return; }
          }
          // While the agent works, Enter sends into the turn under way.
          if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); a.send(); }
        },
      },
    }),
    stop && !m.hosted ? h('span', { class: 'split' }, [
      h('button', {
        class: 'btn ghost sm', 'data-test': 'send-menu', 'data-keep': '1', title: 'Send…', 'aria-label': 'Send…',
        on: { click: () => a.toggleMenu('send') },
      }, '▾'),
      sendMenu,
    ]) : null,
    h('button', {
      class: 'btn', 'data-test': 'send', 'data-action': stop ? 'stop' : 'send',
      disabled: !stop && (m.sending || !!(v && v.status === 'closing')),
      on: { click: () => (stop ? a.stop() : a.send()) },
    }, stop ? 'Stop' : 'Send'),
  ]));
  return out;
}

// askOf is questions the agent puts to the user: each with its options as
// buttons and a field for an answer in the user's own words (the agent's
// tool always allows one). One question with one choice is answered by its
// button at once; several questions, or several choices, with "Send".
function askOf(m, q, a) {
  const given = m.answers[q.id] || {};
  const questions = q.questions || [];
  const direct = questions.length === 1 && !questions[0].multi_select;
  return h('div', { class: 'ask asks', 'data-test': 'ask', 'data-id': q.id, role: 'group', 'aria-label': 'Question' }, [
    questions.map((one, i) => {
      const mine = given[one.question] || { picked: [], other: '' };
      return h('div', { class: 'q', 'data-test': 'ask-question', 'data-i': String(i) }, [
        h('p', null, [one.header ? h('span', { class: 'kind' }, one.header) : null, ' ', one.question]),
        h('div', { class: 'act' }, [
          (one.options || []).map((o) => {
            const on = mine.picked.includes(o.label);
            return h('button', {
              class: 'btn ghost sm' + (on ? ' on' : ''), 'data-test': 'ask-option', 'data-label': o.label, 'data-selected': String(on), title: o.description || null,
              on: { click: () => (direct ? a.answerAsk(q, { [one.question]: o.label }) : a.askPick(q.id, one, o.label)) },
            }, o.label);
          }),
          h('input', {
            class: 'field', type: 'text', 'data-test': 'ask-other', 'data-i': String(i), value: mine.other, placeholder: 'Something else…', autocomplete: 'off',
            'aria-label': 'Your own answer', on: {
              input: (e) => a.askOther(q.id, one, e.target.value),
              keydown: (e) => { if (e.key === 'Enter' && !e.isComposing && direct) { e.preventDefault(); a.askSubmit(q); } },
            },
          }),
        ]),
      ]);
    }),
    h('div', { class: 'act' }, [
      h('button', { class: 'btn sm', 'data-test': 'ask-submit', on: { click: () => a.askSubmit(q) } }, direct ? 'Answer' : 'Send answers'),
      h('button', { class: 'btn ghost sm', 'data-test': 'ask-skip', on: { click: () => a.answerAsk(q, null) } }, 'Skip'),
    ]),
  ]);
}

// answersOf makes the answers to an agent's questions of what was chosen
// and typed: for each question the labels chosen and the user's own words,
// joined with ", "; null when a question has none.
export function answersOf(q, given) {
  const out = {};
  for (const one of q.questions || []) {
    const mine = (given || {})[one.question] || { picked: [], other: '' };
    const parts = mine.picked.slice();
    if ((mine.other || '').trim()) parts.push(mine.other.trim());
    if (!parts.length) return null;
    out[one.question] = parts.join(', ');
  }
  return out;
}

// statusPanel is "What the agent runs with": what the agent's program
// stated when the last turn began, or, before a first turn, when it was
// asked about the conversation's folder. Read only.
function statusPanel(m, c, v, a) {
  const r = v && v.runs;
  const names = (list) => ((list || []).length ? list.length + ': ' + list.join(', ') : 'none');
  const rows = r ? [
    ['version', c.agent || 'Agent', r.version || 'not stated'],
    ['model', 'Model', (r.model || 'not stated') + (v.model ? ' (you chose ' + v.model + ')' : '') + (v.effort ? ', effort ' + v.effort : '')],
    ['permission-mode', 'Permission mode', r.permission_mode || 'not stated'],
    ['tools', 'Tools', String(r.tools || 0)],
    ['servers', 'Servers', (r.servers || []).length ? r.servers.map((x) => x.name + (x.status ? ' (' + x.status + ')' : '')).join(', ') : 'none'],
    ['plugins', 'Plugins', names(r.plugins)],
    ['skills', 'Skills', names(r.skills)],
    ['agents', 'Agents', names(r.agents)],
    ['folder', 'Working folder', r.folder || 'not stated'],
    (r.add_dirs || []).length ? ['add-dirs', 'Added folders', r.add_dirs.join(', ')] : null,
  ].filter(Boolean) : [];
  return h('div', { class: 'panel', 'data-test': 'status-panel', 'data-keep': '1' }, [
    h('div', { class: 'panel-head' }, [h('b', null, 'What the agent runs with'), h('button', { class: 'link', 'data-test': 'panel-close', on: { click: () => a.showPanel(null) } }, 'Close')]),
    r ? rows.map(([k, label, value]) => h('div', { class: 'kv', 'data-test': 'status-row', 'data-k': k }, [h('span', { class: 'k' }, label), h('span', { class: 'v' }, value)]))
      : h('p', null, (c.agent || 'The agent') + ' states it when a request begins.'),
    r ? h('p', { class: 'why' }, r.turn ? 'As ' + (c.agent || 'the agent') + ' stated when the last request began.' : 'As ' + (c.agent || 'the agent') + ' states for this folder, before a first request.') : null,
  ]);
}

function helpPanel(a) {
  return h('div', { class: 'panel', 'data-test': 'help-panel', 'data-keep': '1' }, [
    h('div', { class: 'panel-head' }, [h('b', null, 'What you can do here'), h('button', { class: 'link', 'data-test': 'panel-close', on: { click: () => a.showPanel(null) } }, 'Close')]),
    h('ul', null, HELP.map((line) => h('li', null, line))),
  ]);
}

// chooser asks where a new conversation of a permissive Construct works:
// the system's folder dialog, or a folder chosen for this Construct
// before, most recent first. No folder is offered that the user did not
// choose once.
function chooser(m, c, a) {
  const recent = c.recent_folders || [];
  const agent = c.agent || 'the agent';
  return h('div', { class: 'state choose', 'data-test': 'choose-folder' }, [
    m.connected === c.id ? h('p', { class: 'done', 'data-test': 'connected' }, [icon('commit', 'green', 'connected-icon'), ' ' + agent + ' is connected.']) : null,
    h('h4', null, 'Where should ' + agent + ' work?'),
    h('p', { class: 'why' }, 'Each conversation works in one folder. ' + agent + ' uses its own tools there, and each use is recorded.'),
    h('button', { class: 'btn', 'data-test': 'cf-pick', disabled: m.acting, on: { click: () => a.beginConversation(c.id, { pick: true }) } }, 'Choose a folder…'),
    recent.length ? h('div', { class: 'recent' }, [
      h('div', { class: 'lab' }, 'Recent folders'),
      recent.map((f) => h('button', { class: 'opt', 'data-test': 'cf-recent', 'data-path': f.path, disabled: m.acting, on: { click: () => a.beginConversation(c.id, { folder: f.path }) } }, h('code', null, f.shown))),
    ]) : null,
    m.error ? problem('error', m.error, null, m.errorCode, a) : null,
  ]);
}

// The steps of connecting Claude Code, shown in place of an empty list.
export const CONNECT = {
  title: 'Connecting to Claude Code',
  lead: 'AIquilibria Desktop runs the Claude Code on this computer and records what it does.',
  steps: ['Found', 'How it signs in', 'What will run', 'Connected'],
  own: 'Claude Code\'s own sign-in',
  ownText: 'Claude Code talks to its provider itself, as in your terminal. The app reads no credential of it.',
  key: 'Use an API key instead',
  keyText: 'The model conversation is observed by your Construct rather than reported by the agent. You enter the key before the first message; it stays in this computer\'s keychain.',
  signIn: 'Run `claude` once in a terminal to sign in.',
  runsLead: 'AIquilibria Desktop will start these for each request of a conversation:',
  runsEnd: 'Allow this only if you set it up yourself.',
};

function methodWords(plan) {
  if (plan.method === 'claude.ai') return 'Claude Code is signed in with your Claude subscription.';
  return 'Claude Code is signed in' + (plan.method ? ' (' + plan.method + ').' : '.');
}

function wizard(m, a) {
  const w = m.wizard;
  const plan = w.plan;
  const stepOf = (n, body) => {
    const state = n < w.step ? 'done' : n === w.step ? 'now' : 'later';
    return h('div', { class: 'wz ' + state, 'data-test': 'wz-step', 'data-n': String(n), 'data-state': state }, [
      h('div', { class: 'wz-head' }, [h('span', { class: 'num' }, state === 'done' ? '✓' : String(n)), h('b', null, CONNECT.steps[n - 1])]),
      state === 'later' ? null : h('div', { class: 'wz-body' }, body),
    ]);
  };
  const words = (text) => String(text).split('`').map((part, i) => (i % 2 ? h('code', null, part) : part));
  const again = h('button', { class: 'btn ghost sm', 'data-test': 'wz-check', disabled: w.busy, on: { click: () => a.wizardCheck() } }, w.busy ? 'Checking…' : 'Check again');
  const next = (ok) => h('button', { class: 'btn sm', 'data-test': 'wz-continue', disabled: !ok || w.busy, on: { click: () => a.wizardStep(w.step + 1) } }, 'Continue');
  // 1. Found.
  let found;
  if (!plan) found = [h('p', { 'data-test': 'wz-found', 'data-found': 'unknown' }, w.error ? null : 'Looking for Claude Code on this computer…')];
  else if (plan.found) {
    found = [h('p', { 'data-test': 'wz-found', 'data-found': 'true' }, 'Claude Code ' + (plan.version || '') + ' is installed on this computer.'), w.step === 1 ? h('div', { class: 'act' }, next(true)) : null];
  } else {
    found = [
      h('p', { 'data-test': 'wz-found', 'data-found': 'false' }, 'Claude Code was not found on this computer.'),
      w.step === 1 ? h('div', { class: 'act' }, [
        h('button', { class: 'link', 'data-test': 'wz-install', on: { click: () => a.openWeb({ page: 'install' }) } }, 'Install Claude Code ↗'), again,
      ]) : null,
    ];
  }
  // 2. How it signs in.
  const signedIn = !!(plan && plan.signed_in);
  const choice = (kind, test, title, text, off) => h('button', {
    class: 'opt' + (w.signIn === kind ? ' on' : ''), 'data-test': test, 'data-selected': String(w.signIn === kind), role: 'radio', 'aria-checked': String(w.signIn === kind),
    disabled: off || w.busy || w.step !== 2 || !!plan.connected, on: { click: () => a.wizardSignIn(kind) },
  }, [h('span', { class: 'radio' }), h('span', null, [h('span', { class: 't' }, title), h('small', null, text)])]);
  const signs = plan ? [
    h('p', { 'data-test': 'wz-sign-in', 'data-signed-in': String(signedIn), 'data-method': plan.method || null },
      signedIn ? methodWords(plan) : ['Claude Code is not signed in. ', words(CONNECT.signIn)]),
    h('div', { role: 'radiogroup' }, [
      choice('subscription', 'wz-own', CONNECT.own, CONNECT.ownText, !signedIn),
      choice('api_key', 'wz-api-key', CONNECT.key, CONNECT.keyText, false),
    ]),
    // With Claude Code connected already (the steps were opened to see how
    // it signs in), there is nothing more to connect.
    w.step !== 2 ? null : plan.connected
      ? h('div', { class: 'act' }, [signedIn ? null : again, h('span', { class: 'why', 'data-test': 'wz-connected' }, 'Claude Code is connected on this computer.')])
      : h('div', { class: 'act' }, [signedIn ? null : again, next(w.signIn === 'api_key' || (w.signIn === 'subscription' && signedIn))]),
  ] : [];
  // 3. What will run.
  const runs = plan && w.signIn ? (plan.runs || {})[w.signIn] || '' : '';
  const will = plan ? [
    h('p', null, ['A Construct named ', h('b', { class: 'inline' }, plan.name), ' is created on this computer. ' + CONNECT.runsLead]),
    h('div', { class: 'io', 'data-test': 'wz-runs' }, runs),
    h('p', { class: 'why' }, CONNECT.runsEnd),
    plan.limit ? problem('wz-limit', plan.limit.message, null, plan.limit.code, a) : null,
    w.step === 3 ? h('div', { class: 'act' }, h('button', {
      class: 'btn', 'data-test': 'wz-allow', disabled: w.busy || !runs || !!plan.limit, on: { click: () => a.wizardConnect() },
    }, w.busy ? 'Connecting…' : 'Allow and connect')) : null,
  ] : [];
  const some = ((m.state && m.state.constructs) || []).length > 0;
  return h('div', { class: 'connect', 'data-test': 'connect', 'data-step': String(w.step) }, [
    h('div', { class: 'connect-head' }, [
      h('h4', null, CONNECT.title),
      h('p', null, CONNECT.lead),
      some ? h('button', { class: 'link', 'data-test': 'wz-close', on: { click: () => a.closeWizard() } }, 'Close') : null,
    ]),
    stepOf(1, found), stepOf(2, signs), stepOf(3, will), stepOf(4, []),
    w.error ? problem('wz-error', w.error, null, w.errorCode, a) : null,
  ]);
}

function stateLine(m, c, a) {
  if (c.key === 'missing') {
    return h('div', { class: 'state', 'data-test': 'state-line', 'data-state': 'key_missing' }, [
      glyph('key'),
      h('p', null, KEY_MISSING),
      c.registered ? h('p', { class: 'why', 'data-test': 'remove-reason' }, KEY_MISSING_REGISTERED) : null,
      h('div', { class: 'row' }, [
        c.registered ? null : h('button', { class: 'btn', 'data-test': 'setup-key', disabled: m.acting, on: { click: () => a.setUpKey(c.id) } }, 'Set up on this computer'),
        h('button', { class: 'btn danger', 'data-test': 'remove-construct', disabled: m.acting, on: { click: () => a.removeConstruct(c.id) } }, 'Remove'),
      ]),
      m.error ? problem('error', m.error) : null,
    ]);
  }
  return h('div', { class: 'state', 'data-test': 'state-line', 'data-state': c.status }, [
    h('p', null, STATE_LINES[c.status] || 'This Construct cannot run now. Open Settings on the platform.'),
    m.error ? problem('error', m.error) : null,
  ]);
}

function main(m, a) {
  if (m.wizard) return h('div', { class: 'main' }, wizard(m, a));
  const c = (m.state.constructs || []).find((x) => x.id === m.constructId);
  if (!c && m.hosted) {
    return h('div', { class: 'main' }, h('div', { class: 'empty', 'data-test': 'no-construct' }, h('h4', null, 'This Construct is not available.')));
  }
  if (!c) {
    return h('div', { class: 'main' }, h('div', { class: 'empty', 'data-test': 'no-construct' }, [
      h('h4', null, 'Work with agents on this computer'),
      h('div', null, 'A Construct gives an agent access to what you choose and records each use.'),
      h('button', { class: 'btn', 'data-test': 'connect-first', on: { click: () => a.openWizard(1) } }, 'Connect Claude Code'),
    ]));
  }
  const ready = c.key !== 'missing' && c.status === 'ready';
  // A new conversation of a permissive Construct begins with its folder.
  const choosing = ready && c.mode === 'permissive' && !m.conversationId;
  return h('div', { class: 'main' }, [header(m, c, a), !ready ? stateLine(m, c, a) : choosing ? chooser(m, c, a) : conversation(m, c, a)]);
}

function field(label, test, value, set, placeholder) {
  return h('div', { class: 'row' }, [
    h('label', null, label),
    h('input', { class: 'field', type: 'text', 'data-test': test, value, placeholder: placeholder || '', autocomplete: 'off', spellcheck: 'false', on: { input: (e) => set(e.target.value) } }),
  ]);
}

function form(m, a) {
  const f = m.form;
  const agent = f.agents && f.agents[f.agent];
  const subscription = !!agent && (agent.sign_in || []).includes('subscription');
  const uses = [];
  if (f.mode === 'strict') {
    f.folders.forEach((p, i) => uses.push(h('div', { class: 'field', 'data-test': 'nc-folder', 'data-i': String(i) }, [
      h('span', null, ['Files in ', h('code', null, p)]),
      h('button', { class: 'link', 'data-test': 'nc-remove-folder', on: { click: () => a.formRemoveFolder(i) } }, 'Remove'),
    ])));
  }
  if (f.shell && f.mode === 'strict') {
    uses.push(h('div', { class: 'field', 'data-test': 'nc-shell' }, [
      h('span', null, ['Shell in ', h('code', null, f.shell)]),
      h('button', { class: 'link', 'data-test': 'nc-remove-shell', on: { click: () => a.formRemoveShell() } }, 'Remove'),
    ]));
  }
  f.servers.forEach((s, i) => uses.push(h('div', { class: 'field', 'data-test': 'nc-server', 'data-i': String(i) }, [
    h('span', null, [s.name + ': ', h('code', null, [s.command].concat(s.args).join(' ')), ' in ', h('code', null, s.cwd)]),
    h('button', { class: 'link', 'data-test': 'nc-remove-server', on: { click: () => a.formRemoveServer(i) } }, 'Remove'),
  ])));
  let agents;
  if (f.agents === null) {
    agents = h('div', { class: 'field' }, h('span', { class: 'dimmed' }, 'Looking for agents on this computer…'));
  } else if (!f.agents.length) {
    agents = h('div', { class: 'field', 'data-test': 'nc-no-agent' }, h('span', null, 'No agent was found on this computer. Install Claude Code, then try again.'));
  } else {
    agents = f.agents.map((g, i) => h(f.agents.length > 1 ? 'button' : 'div', {
      class: f.agents.length > 1 ? 'opt' + (i === f.agent ? ' on' : '') : 'field', 'data-test': 'nc-agent', 'data-i': String(i),
      'data-selected': String(i === f.agent), on: f.agents.length > 1 ? { click: () => a.formAgent(i) } : undefined,
    }, [
      f.agents.length > 1 ? h('span', { class: 'radio' }) : null,
      h('span', null, [[g.name, g.version].filter(Boolean).join(' ') + ' ', h('span', { class: 'dimmed' }, 'found on this computer')]),
    ]));
  }
  const permissive = f.mode !== 'strict';
  const choice = (on, test, title, text, click, attrs) => h('button', Object.assign({
    class: 'opt' + (on ? ' on' : ''), 'data-test': test, 'data-selected': String(on), role: 'radio', 'aria-checked': String(on), on: { click },
  }, attrs), [h('span', { class: 'radio' }), h('span', null, [h('span', { class: 't' }, title), h('small', null, text)])]);
  const option = (kind, test, title, text, extra, disabled) => h('button', {
    class: 'opt' + (f.sign_in === kind ? ' on' : ''), 'data-test': test, 'data-selected': String(f.sign_in === kind), disabled,
    role: 'radio', 'aria-checked': String(f.sign_in === kind), on: { click: () => a.formSignIn(kind) },
  }, [h('span', { class: 'radio' }), h('span', null, [h('span', { class: 't' }, title), extra ? ' ' : null, extra, h('small', null, text)])]);
  return h('div', { class: 'veil', 'data-keep': '1' }, h('div', { class: 'sheet', 'data-test': 'new-construct-form', role: 'dialog', 'aria-label': 'New Construct' }, [
    h('div', { class: 'sheet-head' }, [
      h('h4', null, 'New Construct on this computer'),
      h('p', null, 'A Construct gives an agent access to what you choose and records each use.'),
    ]),
    h('div', { class: 'sheet-body' }, [
    field('Name', 'nc-name', f.name, (v) => a.formSet('name', v), 'Research notes'),
    h('div', { class: 'row', role: 'radiogroup' }, [
      h('div', { class: 'lab' }, 'Mode'),
      choice(permissive, 'nc-mode-permissive', 'Permissive',
        'Claude Code runs with its own tools and your Claude Code setup, as in your terminal, in the folder you choose for each conversation. Each use of its tools is recorded as reported by the agent.',
        () => a.formMode('permissive')),
      choice(!permissive, 'nc-mode-strict', 'Strict',
        'The agent has only what this Construct carries: folders, a shell, web fetch, and servers you add. Every use goes through the Construct.',
        () => a.formMode('strict')),
    ]),
    h('div', { class: 'row' }, [
      h('div', { class: 'lab' }, permissive ? 'Where Claude Code works' : 'What the agent can use'),
      permissive ? h('p', { class: 'hint', 'data-test': 'nc-folder-hint' }, 'You choose the folder for each conversation, when it begins. Servers you add here are carried by the Construct in every conversation.') : null,
      uses,
      h('div', { class: 'adds' }, [
        permissive ? null : h('button', { class: 'btn ghost sm', 'data-test': 'nc-add-folder', on: { click: () => a.formAddFolder() } }, '+ Folder'),
        permissive ? null : h('button', { class: 'btn ghost sm', 'data-test': 'nc-add-shell', disabled: !!f.shell, on: { click: () => a.formAddShell() } }, '+ Shell'),
        h('button', { class: 'btn ghost sm', 'data-test': 'nc-add-server', on: { click: () => a.formToggleServer() } }, '+ Other server'),
      ]),
      f.other ? h('div', { class: 'other', 'data-test': 'nc-other' }, [
        field('Name', 'nc-server-name', f.other.name, (v) => a.formServerSet('name', v), 'notes-search'),
        field('Command', 'nc-server-command', f.other.command, (v) => a.formServerSet('command', v), '/usr/local/bin/my-mcp-server'),
        field('Arguments', 'nc-server-args', f.other.args, (v) => a.formServerSet('args', v), '--stdio'),
        h('div', { class: 'row' }, [
          h('label', null, 'Folder it starts in'),
          h('div', { class: 'pick' }, [
            h('input', { class: 'field', type: 'text', 'data-test': 'nc-server-cwd', value: f.other.cwd, autocomplete: 'off', spellcheck: 'false', on: { input: (e) => a.formServerSet('cwd', e.target.value) } }),
            h('button', { class: 'btn ghost sm', 'data-test': 'nc-server-pick', on: { click: () => a.formServerPick() } }, 'Choose…'),
          ]),
        ]),
        h('div', { class: 'act' }, h('button', { class: 'btn ghost sm', 'data-test': 'nc-server-add', on: { click: () => a.formAddServer() } }, 'Add server')),
      ]) : null,
    ]),
    permissive ? null : h('div', { class: 'row', role: 'radiogroup' }, [
      h('div', { class: 'lab' }, 'Web search'),
      h('p', { class: 'hint' }, 'A strict Construct can fetch public web pages. Searching the web needs a provider and your API key for it.'),
      choice(!f.search, 'nc-search-none', 'No web search', 'The agent can fetch pages whose address it knows, and cannot search.', () => a.formSet('search', '', true)),
      choice(f.search === 'brave', 'nc-search-brave', 'Brave Search', 'You enter your Brave Search API key before the first message. It is kept in this computer\'s keychain.', () => a.formSet('search', 'brave', true)),
    ]),
    h('div', { class: 'row' }, [h('div', { class: 'lab' }, 'Agent'), agents]),
    h('div', { class: 'row', role: 'radiogroup' }, [
      h('div', { class: 'lab' }, 'How the agent signs in'),
      option('api_key', 'nc-sign-in-api-key', 'Your API key',
        'The Construct carries every model call and records it. The key stays in this computer\'s keychain.',
        h('span', { class: 'rec' }, 'recommended'), false),
      option('subscription', 'nc-sign-in-subscription', 'Your subscription',
        'The agent talks to its provider directly. Its tools are recorded; the model conversation is recorded as the agent reports it.',
        agent && !subscription ? h('span', { class: 'off' }, 'not signed in') : null, !!agent && !subscription),
    ]),
    h('div', { class: 'row', role: 'radiogroup' }, [
      h('div', { class: 'lab' }, 'Permissions'),
      (permissive ? ['ask', 'accept_edits', 'plan', 'bypass'] : ['ask', 'auto']).map((p) => choice(f.permissions === p, 'nc-permission',
        PERMISSIONS[p].label, PERMISSIONS[p].text, () => a.formSet('permissions', p, true), { 'data-value': p })),
    ]),
    f.error ? problem('nc-error', f.error, 'formerr', f.errorCode, a) : null,
    ]),
    h('div', { class: 'sheet-foot act' }, [
      h('button', { class: 'btn ghost', 'data-test': 'nc-cancel', disabled: f.busy, on: { click: () => a.closeForm() } }, 'Cancel'),
      h('button', { class: 'btn', 'data-test': 'nc-create', disabled: f.busy || !agent, on: { click: () => a.formCreate() } }, f.busy ? 'Creating…' : 'Create'),
    ]),
  ]));
}

// render is the whole window as a tree, for a model.
export function render(m, actions) {
  const a = actions || NO_ACTIONS;
  if (!m.inApp) return h('div', { class: 'empty', 'data-test': 'not-in-app' }, 'This page runs inside AIquilibria Desktop.');
  if (!m.loaded || !m.state) {
    return h('div', { class: 'empty', 'data-test': 'loading' }, m.error ? problem('error', m.error) : null);
  }
  if (!m.state.signed_in) return m.hosted ? noSession(m, a) : signedOut(m, a);
  return h('div', { class: 'app' }, [sidebar(m, a), main(m, a), m.form ? form(m, a) : null]);
}

// ── Tree → elements ─────────────────────────────────────────────────────────

const SVG = 'http://www.w3.org/2000/svg';

export function mount(node, doc) {
  if (typeof node === 'string') return doc.createTextNode(node);
  const el = node.tag === 'svg' || node.tag === 'path' ? doc.createElementNS(SVG, node.tag) : doc.createElement(node.tag);
  for (const [k, v] of Object.entries(node.attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'on') {
      for (const [name, fn] of Object.entries(v)) el.addEventListener(name, fn);
    } else if (/^style$/i.test(k) || (/^on[a-z]+$/i.test(k) && k !== 'open')) {
      // Never an inline style or handler: the policy would refuse them.
      throw new Error('mount: no ' + k + ' attribute');
    } else if (k === 'value') {
      el.value = v;
    } else if (v === true) {
      el.setAttribute(k, '');
    } else {
      el.setAttribute(k, String(v));
    }
  }
  if (node.tag === 'button' && !('type' in (node.attrs || {}))) el.setAttribute('type', 'button');
  for (const c of node.children) el.appendChild(mount(c, doc));
  return el;
}

// The images a message may carry: their types, how many, and how large in
// all (agent.MaxImageBytes: what a turn's record can hold).
export const IMAGE_TYPES = ['image/png', 'image/jpeg', 'image/gif', 'image/webp'];
export const MAX_IMAGES = 8;

// imageFiles are the image files of a paste or a drop.
export function imageFiles(transfer) {
  const out = [];
  const files = (transfer && transfer.files) || [];
  for (let i = 0; i < files.length; i++) if (IMAGE_TYPES.includes(files[i].type)) out.push(files[i]);
  return out;
}

// readImages reads files as {media_type, data (base64)}.
export function readImages(files) {
  return Promise.all(files.map((file) => file.arrayBuffer().then((buf) => {
    const bytes = new Uint8Array(buf);
    let binary = '';
    for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return { media_type: file.type, data: btoa(binary) };
  })));
}

// ── The app ─────────────────────────────────────────────────────────────────

// bridgeOf wraps the app's bound actions; null outside the app.
export function bridgeOf(win) {
  const d = win && win.go && win.go.main && win.go.main.Desktop;
  if (!d) return null;
  const names = ['State', 'SignIn', 'SignOut', 'ListAgents', 'PickFolder', 'CreateConstruct', 'SetUpKey', 'RemoveConstruct',
    'Conversation', 'Send', 'Stop', 'Close', 'CopyRecord', 'OpenWeb', 'SetMode', 'SetPermissions', 'AnswerPermission',
    'ConnectPlan', 'Connect', 'NewConversation', 'AddFolder', 'SetModel', 'AnswerQuestion',
    'SendMessage', 'PickImages', 'Attachment', 'StopTask', 'SetCredential', 'UseSubscription'];
  const bridge = {};
  for (const name of names) bridge[name] = (...args) => d[name](...args);
  return bridge;
}

// start shows the app in root and returns its controls (for tests: the
// model, the actions, and a promise of the first state).
export function start(root, bridge, options) {
  const o = options || {};
  const doc = o.document || root.ownerDocument;
  const sleep = o.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
  const now = o.now || (() => new Date());
  const m = initialModel();
  m.inApp = !!bridge;
  m.hosted = !!(bridge && bridge.hosted);
  let first = true;
  let watching = 0;
  let stateTimer = null;
  let stopped = false;

  function paint() {
    if (stopped) return;
    m.now = now();
    const active = doc.activeElement;
    const focus = active && active.getAttribute ? active.getAttribute('data-test') : null;
    const from = focus && 'selectionStart' in active ? [active.selectionStart, active.selectionEnd] : null;
    // Which of several elements of that kind had the focus (the fields of
    // the agent's questions).
    let focusIndex = 0;
    if (focus && root.querySelectorAll) {
      const same = root.querySelectorAll('[data-test="' + focus + '"]');
      for (let i = 0; i < same.length; i++) if (same[i] === active) focusIndex = i;
    }
    const scrolls = {};
    if (root.querySelectorAll) {
      for (const el of root.querySelectorAll('[data-scroll]')) {
        scrolls[el.getAttribute('data-scroll')] = { top: el.scrollTop, end: el.scrollHeight - el.scrollTop - el.clientHeight < 40 };
      }
    }
    root.replaceChildren(mount(render(m, actions), doc));
    if (root.querySelectorAll) {
      for (const el of root.querySelectorAll('[data-scroll]')) {
        const was = scrolls[el.getAttribute('data-scroll')];
        const conv = el.getAttribute('data-scroll') === 'conversation';
        if (conv && (!was || was.end)) el.scrollTop = el.scrollHeight;
        else if (was) el.scrollTop = was.top;
      }
      // What is to have the focus after this drawing (once), else what
      // had it before.
      // (What is asked for and not on the page yet, such as the folder's
      // choice of a Construct still being set up, is given it when it is.)
      const asked = m.focus && root.querySelectorAll('[data-test="' + m.focus + '"]').length ? m.focus : null;
      const want = asked || focus;
      const index = asked ? null : focusIndex;
      const caretEnd = !!asked;
      if (asked) m.focus = null;
      if (want) {
        const found = root.querySelectorAll('[data-test="' + want + '"]');
        const again = found[index || 0] || found[0];
        if (again && again.focus && !again.disabled) {
          again.focus();
          if (again.setSelectionRange) {
            try {
              if (caretEnd && typeof again.value === 'string') again.setSelectionRange(again.value.length, again.value.length);
              else if (from) again.setSelectionRange(from[0], from[1]);
            } catch (_) { /* not a text field */ }
          }
        }
      }
      // The marked entry of the commands' list stays in sight.
      for (const item of root.querySelectorAll('[data-test="slash-item"]')) {
        if (item.getAttribute('data-selected') === 'true' && item.scrollIntoView) item.scrollIntoView({ block: 'nearest' });
      }
    }
  }

  // tick sets the time of each turn under way, once a second: the text of
  // those elements only, so that nothing else on the page is disturbed.
  function tick() {
    if (stopped || !root.querySelectorAll) return;
    const at = now();
    for (const el of root.querySelectorAll('[data-started]')) {
      const text = duration(elapsed(el.getAttribute('data-started'), at));
      if (el.textContent !== text) el.textContent = text;
    }
  }

  const construct = (id) => ((m.state && m.state.constructs) || []).find((c) => c.id === id);

  // fail keeps what a failed action says, and its code when the app named
  // the refusal.
  function fail(e) { m.error = messageOf(e); m.errorCode = codeOf(e); }

  function take(state) {
    m.state = state;
    m.loaded = true;
    if (!state || !state.signed_in) {
      watching++;
      m.constructId = ''; m.conversationId = ''; m.view = null; m.form = null; m.pending = null; m.wizard = null; m.connected = '';
    } else {
      const list = state.constructs || [];
      if (!construct(m.constructId)) {
        m.constructId = list.length ? list[0].id : '';
        if (m.conversationId || m.view) { m.conversationId = ''; watch(); }
      }
      // With no Construct on this computer the steps that connect Claude
      // Code are shown in place of an empty list.
      if (!list.length && !m.wizard && !m.form && !m.hosted) actions.openWizard(1, true);
      // A hosted Construct's page opened again (a reload) shows the
      // conversation whose turn is under way.
      const busy = m.hosted && first && !m.conversationId && list.length ? (list[0].conversations || []).find((t) => t.working) : null;
      if (busy) { m.conversationId = busy.id; watch(); }
      first = false;
    }
    clearTimeout(stateTimer);
    stateTimer = null;
    // A Construct that is being set up is asked after until it is ready.
    if (state && state.signed_in && (state.constructs || []).some((c) => c.status === 'setting_up')) {
      stateTimer = setTimeout(() => { refresh(); }, o.poll || 3000);
    }
  }

  // take_ adds images to those to send.
  function take_(images) {
    const known = new Set(m.attachments.map((x) => x.data));
    for (const image of images || []) {
      if (image && IMAGE_TYPES.includes(image.media_type) && !known.has(image.data)) m.attachments.push({ media_type: image.media_type, data: image.data });
    }
    if (m.attachments.length > MAX_IMAGES) { m.attachments.length = MAX_IMAGES; m.error = 'A message carries at most ' + MAX_IMAGES + ' images.'; }
    m.focus = 'request-box';
    paint();
  }

  // thumbs fetches the images of the conversation's messages once each.
  function thumbs(v) {
    if (!v || !v.items) return;
    const wanted = [];
    for (const item of v.items) {
      for (const ref of item.images || []) wanted.push(ref.id);
      for (const s of item.sent || []) for (const ref of s.images || []) wanted.push(ref.id);
    }
    for (const id of wanted) {
      if (id in m.thumbs) continue;
      m.thumbs[id] = false;
      Promise.resolve(bridge.Attachment(v.id, id)).then((url) => {
        if (typeof url === 'string' && url.startsWith('data:image/')) { m.thumbs[id] = url; paint(); }
      }).catch(() => {});
    }
  }

  async function refresh() {
    try {
      take(await bridge.State());
    } catch (e) {
      if (!m.loaded) fail(e);
    }
    paint();
  }

  // watch follows the conversation shown: it asks for the view again each
  // time the app answers, saying which version it has.
  function watch() {
    const token = ++watching;
    const c = m.constructId;
    const id = m.conversationId;
    if (m.view && m.view.id !== id) m.view = null;
    if (!id) return;
    (async () => {
      let known = -1;
      let shape = '';
      while (token === watching && !stopped) {
        const began = Date.now();
        try {
          const v = await bridge.Conversation(c, id, known);
          if (token !== watching || stopped) return;
          const same = v.version === known;
          m.view = v;
          known = v.version;
          thumbs(v);
          const turns = (v.items || []).filter((i) => i.kind === 'turn').length;
          if (m.pending && m.pending.conversation === id && turns > m.pending.turns && !m.sending) m.pending = null;
          const is = v.status + ':' + turns + ':' + v.title;
          if (!same) paint();
          if (is !== shape) { shape = is; refresh(); }
          if (same && Date.now() - began < 200) await sleep(500);
        } catch (e) {
          if (token !== watching || stopped) return;
          // A page session that ended: the page shows only the way back to
          // the platform.
          if (m.hosted && codeOf(e) === 'no_session') { watching++; refresh(); return; }
          fail(e);
          paint();
          await sleep(2000);
        }
      }
    })();
  }

  async function act(fn) {
    m.error = null;
    m.acting = true;
    paint();
    try { await fn(); } catch (e) { fail(e); }
    m.acting = false;
    paint();
  }

  // runOwn answers a command of the app's own: nothing is sent to the agent.
  function runOwn(command) {
    m.error = null; m.note = null; m.panel = null; m.popover = null; m.menu = null;
    const c = construct(m.constructId);
    switch (command.name) {
      case 'permissions': m.popover = { kind: 'permissions' }; break;
      case 'resume': m.focus = 'conversation'; break;
      case 'status': m.panel = 'status'; break;
      case 'help': m.panel = 'help'; break;
      case 'add-dir': actions.addFolder(); return;
      case 'login': actions.openWizard(2); return;
      default:
        if (TERMINAL_ONLY[command.name]) m.note = '/' + command.name + ' works only in ' + ((c && c.agent) || 'the agent') + '\'s own terminal. ' + TERMINAL_ONLY[command.name];
    }
    paint();
  }

  const actions = {
    async signIn() {
      if (m.signingIn) return;
      m.signingIn = true; m.error = null; paint();
      try { take(await bridge.SignIn()); } catch (e) { fail(e); }
      m.signingIn = false; paint();
    },
    async signOut() {
      m.menu = null;
      try { take(await bridge.SignOut()); } catch (e) { fail(e); }
      paint();
    },
    selectConstruct(id) {
      if (id === m.constructId && !m.wizard) return;
      m.wizard = null; m.panel = null; m.note = null; m.focus = null;
      m.constructId = id; m.conversationId = ''; m.error = null; m.popover = null; m.menu = null; m.draft = '';
      watch(); paint();
    },
    selectConversation(constructId, id) {
      if (constructId === m.constructId && id === m.conversationId && !m.wizard) return;
      m.wizard = null; m.panel = null; m.note = null; m.focus = null;
      m.constructId = constructId; m.conversationId = id; m.error = null; m.popover = null; m.menu = null;
      watch(); paint();
    },
    newConversation(constructId) {
      m.constructId = constructId; m.conversationId = ''; m.error = null; m.popover = null; m.menu = null; m.wizard = null; m.panel = null; m.note = null;
      watch(); paint();
    },
    // beginConversation begins a conversation of a permissive Construct in
    // a folder: the one the system's dialog gives ({pick: true}) or a
    // recent one ({folder}). Then the request box has the focus.
    async beginConversation(constructId, where) {
      if (m.acting) return;
      m.error = null; m.acting = true;
      paint();
      try {
        const made = await bridge.NewConversation(constructId, where);
        if (made && made.conversation_id) {
          take(await bridge.State());
          m.constructId = constructId; m.conversationId = made.conversation_id; m.connected = ''; m.draft = '';
          m.focus = 'request-box';
          watch();
        }
      } catch (e) { fail(e); }
      m.acting = false;
      paint();
    },
    addFolder() {
      m.menu = null;
      const id = m.conversationId;
      const c = construct(m.constructId);
      if (!id || !m.view || !m.view.folder) {
        m.note = c && c.mode === 'strict' ? 'A strict Construct works in the folders it was created with.' : 'Begin a conversation in a folder first.';
        paint();
        return;
      }
      act(async () => {
        const added = await bridge.AddFolder(id);
        if (added) m.note = 'From your next message on, the agent may also work in ' + added + '.';
      });
    },
    setModel(model, effort) {
      const id = m.conversationId;
      if (!id) return;
      m.popover = null;
      act(async () => { await bridge.SetModel(id, model === 'default' ? '' : model, effort || ''); });
    },
    showPanel(which) { m.panel = which; m.popover = null; m.menu = null; paint(); },
    draft(value, composing) {
      const was = slashQuery(m.draft) !== null;
      m.draft = value;
      if (m.note) { m.note = null; if (!composing) paint(); return; }
      // The list of commands follows what is typed of a command's name.
      if ((was || slashQuery(value) !== null) && !composing) { m.slash.index = 0; paint(); }
    },
    slashMove(by, count) { m.slash.index = (Math.min(Math.max(m.slash.index, 0), count - 1) + by + count) % count; paint(); },
    slashClose() { m.slash.closed = m.draft; paint(); },
    // slashChoose takes an entry of the list: a command of the app's own
    // is answered at once; any other is written into the request, for what
    // follows it to be typed.
    slashChoose(item) {
      if (!item) return;
      m.slash.index = 0;
      if (item.group === 'app' || item.group === 'terminal') {
        m.draft = '';
        runOwn({ name: item.name, rest: '' });
        return;
      }
      m.draft = '/' + item.name + ' ';
      m.focus = 'request-box';
      paint();
    },
    async send(later) {
      const text = m.draft.trim();
      const images = m.attachments;
      // While the agent works a message goes into the turn (or after it),
      // also while the request that began the turn is still being sent.
      const busy = !!(m.view && m.view.id === m.conversationId && m.view.status === 'working');
      if ((!text && !images.length) || (m.sending && !busy)) return;
      m.menu = null;
      // On a hosted Construct's page a turn takes no message while it runs.
      if (m.hosted && busy) { m.note = HOSTED_BUSY; paint(); return; }
      // A command the app answers itself: nothing is sent to the agent.
      const command = m.hosted ? null : commandOf(text);
      if (command && (APP_COMMANDS.some((x) => x.name === command.name) || TERMINAL_ONLY[command.name])) {
        m.draft = '';
        runOwn(command);
        return;
      }
      m.note = null; m.panel = null;
      const c = m.constructId;
      const id = m.conversationId;
      const turns = m.view && m.view.id === id ? (m.view.items || []).filter((i) => i.kind === 'turn').length : 0;
      // A message while the agent works is shown by the turn it goes into,
      // or among those that wait: no pending turn of its own.
      const working = !!(m.view && m.view.id === id && m.view.status === 'working');
      if (!working) m.pending = { text, construct: c, conversation: id, turns, at: now().getTime() };
      m.draft = ''; m.attachments = []; m.sending = true; m.error = null;
      paint();
      try {
        const sent = images.length || later || working
          ? await bridge.SendMessage(c, id, { text, images, later: !!later })
          : await bridge.Send(c, id, text);
        const made = sent && sent.conversation_id;
        if (made && m.pending) m.pending.conversation = made;
        if (made && m.constructId === c && m.conversationId === id && made !== id) {
          m.conversationId = made;
          watch();
        }
      } catch (e) {
        fail(e);
        m.pending = null;
        if (m.constructId === c && m.conversationId === id && !m.draft) { m.draft = text; m.attachments = images; }
      }
      m.sending = false;
      await refresh();
    },
    stop() { if (m.conversationId) act(() => bridge.Stop(m.conversationId)); },
    stopTask(id) { if (m.conversationId) act(() => bridge.StopTask(m.conversationId, id)); },
    replaceKey(construct, name) { act(() => bridge.SetCredential(construct, name)); },
    useSubscription(construct) { act(async () => { await bridge.UseSubscription(construct); await refresh(); }); },
    // Images: picked in the system's dialog, pasted, or dropped.
    attach() {
      if (m.hosted) return;
      act(async () => { take_(await bridge.PickImages()); });
    },
    pasted(e) {
      if (m.hosted) return;
      const files = imageFiles(e && e.clipboardData);
      if (!files.length) return;
      if (e.preventDefault) e.preventDefault();
      readImages(files).then(take_).catch((err) => { fail(err); paint(); });
    },
    dropped(e) {
      if (m.hosted) return;
      if (e && e.preventDefault) e.preventDefault();
      readImages(imageFiles(e && e.dataTransfer)).then(take_).catch((err) => { fail(err); paint(); });
    },
    unattach(i) { m.attachments.splice(i, 1); paint(); },
    toggleTools(n) {
      const key = m.conversationId + ':' + n;
      m.open.turns[key] = !m.open.turns[key];
      paint();
    },
    toggleTool(n, i) {
      const key = m.conversationId + ':' + n + ':' + i;
      m.open.tools[key] = !m.open.tools[key];
      paint();
    },
    togglePopover(p) {
      const same = m.popover && m.popover.kind === p.kind && m.popover.n === p.n;
      m.popover = same ? null : p;
      m.menu = null;
      paint();
    },
    toggleMenu(which) {
      m.menu = m.menu === which ? null : which;
      m.popover = null; m.copied = false;
      paint();
    },
    dismiss() {
      if (!m.popover && !m.menu) return;
      m.popover = null; m.menu = null;
      paint();
    },
    async copyRecord() {
      try {
        m.copied = !!(await bridge.CopyRecord(m.conversationId));
        if (!m.copied) m.menu = null;
      } catch (e) { fail(e); m.menu = null; }
      paint();
    },
    closeConversation() {
      m.menu = null;
      const id = m.conversationId;
      act(async () => { await bridge.Close(id); await refresh(); });
    },
    openWeb(target) {
      m.popover = null; m.menu = null;
      Promise.resolve(bridge.OpenWeb(target)).catch((e) => { fail(e); paint(); });
      paint();
    },
    setUpKey(id) { act(async () => { await bridge.SetUpKey(id); await refresh(); }); },
    removeConstruct(id) { act(async () => { if (await bridge.RemoveConstruct(id)) await refresh(); }); },

    async openForm() {
      m.form = newForm(); m.menu = null; m.popover = null; m.focus = null;
      paint();
      const f = m.form;
      try {
        const agents = await bridge.ListAgents();
        f.agents = Array.isArray(agents) ? agents : [];
      } catch (e) { f.agents = []; f.error = messageOf(e); f.errorCode = codeOf(e); }
      if (m.form === f) paint();
    },
    closeForm() {
      m.form = null;
      // Back to the steps that connect Claude Code when nothing else is there.
      if (m.state && m.state.signed_in && !(m.state.constructs || []).length && !m.wizard) { actions.openWizard(1, true); }
      paint();
    },
    formSet(key, value, repaint) { if (m.form) m.form[key] = value; if (repaint) paint(); },
    formMode(mode) {
      const f = m.form;
      if (!f) return;
      f.mode = mode;
      if (!(mode === 'strict' ? ['ask', 'auto'] : ['ask', 'accept_edits', 'plan', 'bypass']).includes(f.permissions)) f.permissions = 'ask';
      paint();
    },
    // The mode and the permission setting of a Construct, from its next turn.
    setMode(id, mode) { m.popover = null; act(async () => { await bridge.SetMode(id, mode); await refresh(); }); },
    setPermissions(id, value) { m.popover = null; act(async () => { await bridge.SetPermissions(id, value); await refresh(); }); },
    // The agent's questions to the user.
    askPick(id, question, label) {
      const mine = ((m.answers[id] = m.answers[id] || {})[question.question] = m.answers[id][question.question] || { picked: [], other: '' });
      if (question.multi_select) mine.picked = mine.picked.includes(label) ? mine.picked.filter((x) => x !== label) : mine.picked.concat([label]);
      else mine.picked = mine.picked.includes(label) ? [] : [label];
      paint();
    },
    askOther(id, question, value) {
      const mine = ((m.answers[id] = m.answers[id] || {})[question.question] = m.answers[id][question.question] || { picked: [], other: '' });
      mine.other = value;
    },
    askSubmit(q) {
      const answers = answersOf(q, m.answers[q.id]);
      if (!answers) { m.error = 'Answer each question, or skip them.'; m.errorCode = null; paint(); return; }
      actions.answerAsk(q, answers);
    },
    async answerAsk(q, answers) {
      const conversation = m.conversationId;
      if (m.view && m.view.asks) m.view.asks = m.view.asks.filter((x) => x.id !== q.id);
      delete m.answers[q.id];
      m.error = null;
      paint();
      try { await bridge.AnswerQuestion(conversation, q.id, answers); } catch (e) { fail(e); paint(); }
    },
    // The steps of connecting Claude Code.
    openWizard(step, auto) {
      m.wizard = { step: step || 1, plan: null, signIn: null, busy: false, error: null, errorCode: null, auto: !!auto };
      m.menu = null; m.popover = null; m.form = null; m.panel = null;
      if (!auto) paint();
      return actions.wizardCheck(step);
    },
    closeWizard() { m.wizard = null; paint(); },
    async wizardCheck(step) {
      const w = m.wizard;
      if (!w || w.busy) return;
      w.busy = true; w.error = null; w.errorCode = null;
      paint();
      try {
        w.plan = await bridge.ConnectPlan();
        if (w.signIn === null || (w.signIn === 'subscription' && !w.plan.signed_in)) w.signIn = w.plan.signed_in ? 'subscription' : null;
        // A step is reached only through those before it.
        const most = !w.plan.found ? 1 : w.plan.connected ? 2 : 3;
        w.step = Math.min(Math.max(step || w.step, 1), most);
      } catch (e) { w.error = messageOf(e); w.errorCode = codeOf(e); }
      w.busy = false;
      if (m.wizard === w) paint();
    },
    wizardStep(n) {
      const w = m.wizard;
      if (!w || !w.plan || !w.plan.found) return;
      if (n >= 3 && (w.plan.connected || !(w.signIn === 'api_key' || (w.signIn === 'subscription' && w.plan.signed_in)))) n = 2;
      w.step = Math.min(Math.max(n, 1), 3); w.error = null;
      paint();
    },
    wizardSignIn(kind) { if (m.wizard) { m.wizard.signIn = kind; paint(); } },
    async wizardConnect() {
      const w = m.wizard;
      if (!w || w.busy || !w.plan || !w.signIn) return;
      w.busy = true; w.error = null; w.errorCode = null;
      paint();
      try {
        const created = await bridge.Connect({ sign_in: w.signIn, shown: (w.plan.runs || {})[w.signIn] || '' });
        take(await bridge.State());
        if (m.wizard === w) m.wizard = null;
        if (created && created.id && construct(created.id)) {
          m.constructId = created.id; m.conversationId = ''; m.connected = created.id; m.draft = '';
          m.focus = 'cf-pick';
          watch();
        }
      } catch (e) { w.busy = false; w.error = messageOf(e); w.errorCode = codeOf(e); }
      paint();
    },
    async answerQuestion(id, decision) {
      const conversation = m.conversationId;
      // Answered: it is gone from the page at once, and the app's view follows.
      if (m.view && m.view.questions) m.view.questions = m.view.questions.filter((q) => q.id !== id);
      m.error = null;
      paint();
      try { await bridge.AnswerPermission(conversation, id, decision); } catch (e) { fail(e); paint(); }
    },
    async formAddFolder() {
      const f = m.form;
      try {
        const path = await bridge.PickFolder();
        if (path && m.form === f && !f.folders.includes(path)) f.folders.push(path);
        f.error = null;
      } catch (e) { f.error = messageOf(e); f.errorCode = codeOf(e); }
      paint();
    },
    formRemoveFolder(i) { m.form.folders.splice(i, 1); paint(); },
    async formAddShell() {
      const f = m.form;
      try {
        const path = await bridge.PickFolder();
        if (path && m.form === f) f.shell = path;
        f.error = null;
      } catch (e) { f.error = messageOf(e); f.errorCode = codeOf(e); }
      paint();
    },
    formRemoveShell() { m.form.shell = ''; paint(); },
    formToggleServer() {
      m.form.other = m.form.other ? null : { name: '', command: '', args: '', cwd: '' };
      paint();
    },
    formServerSet(key, value) { if (m.form && m.form.other) m.form.other[key] = value; },
    async formServerPick() {
      const f = m.form;
      try {
        const path = await bridge.PickFolder();
        if (path && m.form === f && f.other) f.other.cwd = path;
      } catch (e) { f.error = messageOf(e); f.errorCode = codeOf(e); }
      paint();
    },
    formAddServer() {
      const f = m.form;
      const made = serverOf(f.other || {});
      if (made.error) f.error = made.error;
      else if (f.servers.some((s) => s.name === made.server.name)) f.error = 'A server named ' + made.server.name + ' is there already.';
      else { f.servers.push(made.server); f.other = null; f.error = null; }
      paint();
    },
    formRemoveServer(i) { m.form.servers.splice(i, 1); paint(); },
    formAgent(i) {
      const f = m.form;
      f.agent = i;
      if (f.sign_in === 'subscription' && !(f.agents[i].sign_in || []).includes('subscription')) f.sign_in = 'api_key';
      paint();
    },
    formSignIn(kind) { m.form.sign_in = kind; paint(); },
    async formCreate() {
      const f = m.form;
      if (!f || f.busy) return;
      const made = specOf(f);
      if (made.error) { f.error = made.error; f.errorCode = null; paint(); return; }
      f.busy = true; f.error = null; f.errorCode = null;
      paint();
      try {
        const created = await bridge.CreateConstruct(made.spec);
        if (m.form === f) m.form = null;
        take(await bridge.State());
        if (created && created.id && construct(created.id)) {
          m.constructId = created.id; m.conversationId = ''; m.wizard = null; watch();
        }
      } catch (e) {
        f.busy = false;
        f.error = messageOf(e); f.errorCode = codeOf(e);
      }
      paint();
    },
  };

  if (!bridge) { paint(); return { model: m, actions, ready: Promise.resolve(), stop() { stopped = true; } }; }

  const ticker = setInterval(tick, o.tick || 1000);
  if (ticker && ticker.unref) ticker.unref();

  if (root.addEventListener) {
    // A click anywhere else closes what is open above the page.
    root.addEventListener('click', (e) => {
      const t = e.target;
      if (t && t.closest && t.closest('[data-keep]')) return;
      actions.dismiss();
    });
  }
  if (doc.addEventListener) {
    doc.addEventListener('keydown', (e) => {
      if (e.key !== 'Escape') return;
      if (m.popover || m.menu) actions.dismiss();
      else if (m.form && !m.form.busy) actions.closeForm();
    });
  }
  paint();
  const ready = refresh();
  // The list is read again when the window comes to the front: a Construct
  // may have been changed or removed on the platform meanwhile.
  const win = doc.defaultView;
  if (win && win.addEventListener) win.addEventListener('focus', () => { if (m.loaded && !m.form) refresh(); });
  return {
    model: m, actions, ready, paint, refresh, tick,
    stop() { stopped = true; watching++; clearTimeout(stateTimer); clearInterval(ticker); },
  };
}

// hostedPage: the document is a hosted Construct's page (hosted.html, which
// names its transport in a meta element; hosted.js starts it).
export function hostedPage(doc) {
  const meta = doc && doc.querySelector ? doc.querySelector('meta[name="aiquilibria-transport"]') : null;
  return !!(meta && meta.getAttribute('content') === 'http');
}

if (typeof window !== 'undefined' && typeof document !== 'undefined' && document.getElementById && !window.__AIQ_DESKTOP_NO_AUTOSTART__ && !hostedPage(document)) {
  const boot = () => {
    const root = document.getElementById('app');
    if (root) window.__aiqDesktop = start(root, bridgeOf(window));
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
}
