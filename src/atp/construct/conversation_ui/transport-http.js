// The transport of the page a hosted Construct serves (HOSTED.md): the
// same interface as the desktop's window (app.js), with the conversation
// API of the Construct over HTTP in place of the app's bound actions. It
// answers the calls app.js makes of its bridge (State, Conversation, Send,
// Stop, Close, OpenWeb, SignOut) and refuses the desktop's others, whose
// controls the page does not show.
//
// The Construct serves the page and its API at the same origin:
// <Construct address>/conversation/ and <Construct address>/conversation/api/.
// Every call carries the page session's cookie (set by the Construct when
// the page hands it the platform's grant) and the header CSRF_HEADER.

import { parseJSON, checkTurn, Pending } from './verify.js';

export const CSRF_HEADER = 'X-Aiquilibria-Conversation';
export const CONTRACT = 1;

const ERROR_PREFIX = 'aiquilibria-desktop-error:';

// failure is an error app.js reads (messageOf, codeOf) as it reads the
// app's refusals.
export function failure(code, status, message) {
  return new Error(ERROR_PREFIX + JSON.stringify({ code: code || '', status: status || 0, message: message || '' }));
}

const NOT_HERE = 'This is not available in a conversation on the platform.';

// The bound actions of the desktop that a hosted Construct has no
// counterpart of.
const DESKTOP_ONLY = ['SignIn', 'ListAgents', 'PickFolder', 'CreateConstruct', 'SetUpKey', 'RemoveConstruct', 'CopyRecord',
  'SetMode', 'SetPermissions', 'AnswerPermission', 'ConnectPlan', 'Connect', 'NewConversation', 'AddFolder', 'SetModel',
  'AnswerQuestion', 'SendMessage', 'PickImages', 'Attachment', 'StopTask', 'SetCredential', 'UseSubscription'];

// grantOf reads the platform's grant from the address's fragment.
export function grantOf(hash) {
  const found = /(?:^#|&)grant=([A-Za-z0-9_\-.]+)(?:&|$)/.exec(String(hash || ''));
  return found ? found[1] : '';
}

// readEvents reads a text/event-stream body: it calls each(event, data)
// for each event, until the stream ends.
export async function readEvents(body, each) {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let event = '';
  let data = [];
  const line = (text) => {
    if (text === '') {
      if (data.length) each(event || 'message', data.join('\n'));
      event = ''; data = [];
      return;
    }
    if (text[0] === ':') return;
    const colon = text.indexOf(':');
    const field = colon < 0 ? text : text.slice(0, colon);
    let value = colon < 0 ? '' : text.slice(colon + 1);
    if (value[0] === ' ') value = value.slice(1);
    if (field === 'event') event = value;
    else if (field === 'data') data.push(value);
  };
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let at;
    while ((at = buffer.search(/\r\n|\r|\n/)) >= 0) {
      const sep = buffer[at] === '\r' && buffer[at + 1] === '\n' ? 2 : 1;
      line(buffer.slice(0, at));
      buffer = buffer.slice(at + sep);
    }
  }
  buffer += decoder.decode();
  if (buffer) line(buffer);
  line('');
}

// safeURL is an address of the web console: absolute, https (or http on
// this computer), and of the console's origin when that is known.
function safeURL(text, origin) {
  let u;
  try { u = new URL(String(text)); } catch (_) { return ''; }
  const local = u.hostname === 'localhost' || u.hostname.endsWith('.localhost') || u.hostname === '127.0.0.1';
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && local)) return '';
  if (origin && u.origin !== origin) return '';
  return u.href;
}

// httpTransport makes the transport. o: window (location, history, open),
// fetch, base (the API's address; default "api/" beside the page), sleep,
// recheck (milliseconds before a turn whose commit could not be read yet is
// checked again).
export function httpTransport(options) {
  const o = options || {};
  const win = o.window || (typeof window !== 'undefined' ? window : {});
  const doFetch = o.fetch || ((...args) => win.fetch(...args));
  const base = o.base || new URL('api/', win.location.href).href;
  const recheck = o.recheck || 5000;
  const now = o.now || (() => Date.now());
  let console_ = null; // {platform, settings, limits, construct}
  let exchange = ''; // the Exchange's API base
  let handed = false;
  let lastView = null;

  async function request(method, path, body, init) {
    const headers = { [CSRF_HEADER]: '1', Accept: 'application/json' };
    if (body !== undefined && body !== null) headers['Content-Type'] = 'application/json';
    let res;
    try {
      res = await doFetch(base + path, Object.assign({
        method, headers, credentials: 'same-origin', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer',
        body: body === undefined || body === null ? undefined : JSON.stringify(body),
      }, init || {}));
    } catch (e) {
      if (e && e.name === 'AbortError') throw e;
      throw failure('unreachable', 0, 'The Construct could not be reached');
    }
    return res;
  }

  async function errorOf(res) {
    let code = '';
    let message = '';
    let more = null;
    try {
      more = await res.json();
      const err = (more && more.error) || {};
      code = typeof err.code === 'string' ? err.code : '';
      message = typeof err.message === 'string' ? err.message : '';
    } catch (_) { /* no JSON */ }
    if (more && more.console) take(more.console, null);
    if (res.status === 401) code = 'no_session';
    return failure(code || 'http_' + res.status, res.status, message || 'The Construct answered ' + res.status);
  }

  async function call(method, path, body, init) {
    const res = await request(method, path, body, init);
    if (!res.ok) throw await errorOf(res);
    if (res.status === 204) return null;
    return res.json();
  }

  function take(c, ex) {
    if (c && typeof c === 'object') {
      const platform = safeURL(c.platform, '');
      if (platform) {
        const origin = new URL(platform).origin;
        console_ = {
          platform, origin,
          settings: safeURL(c.settings, origin), limits: safeURL(c.limits, origin), construct: safeURL(c.construct, origin),
        };
      }
    }
    if (ex && typeof ex === 'object' && typeof ex.api === 'string') {
      const api = safeURL(ex.api, '');
      if (api) exchange = api.replace(/\/+$/, '');
    }
  }

  // The state as app.js reads the desktop's: one Construct, its
  // conversations, and what the page needs of the platform.
  function signedOut(reason) {
    return { signed_in: false, hosted: true, reason: reason || '', console: console_ };
  }

  async function handOff() {
    if (handed) return '';
    handed = true;
    const grant = grantOf(win.location && win.location.hash);
    if (!grant) return '';
    // The grant leaves the address at once: it is never in the history,
    // and never sent anywhere but to the Construct.
    if (win.history && win.history.replaceState) win.history.replaceState(null, '', win.location.pathname + win.location.search);
    const res = await request('POST', 'session', { grant });
    if (res.ok) return '';
    const err = await errorOf(res);
    // The page says why in its own words (app.js, NO_SESSION_WHY).
    return JSON.parse(err.message.slice(err.message.indexOf(':') + 1)).code === 'no_session' ? 'grant_refused' : 'grant_failed';
  }

  async function State() {
    const refused = await handOff();
    const res = await request('GET', 'state');
    if (res.status === 401) {
      await errorOf(res);
      return signedOut(refused);
    }
    if (!res.ok) throw await errorOf(res);
    const s = await res.json();
    take(s.console, s.exchange);
    const c = s.construct || {};
    return {
      signed_in: true, hosted: true, contract: s.contract,
      user: s.user || null, organization: s.organization || null, console: console_,
      constructs: [{
        id: c.id, name: c.name, agent: c.agent || '', where: '', program: '',
        model_conversation: c.model_conversation === 'observed' ? 'observed' : 'agent',
        mode: 'hosted', tools: 'carried', permissions: '', permission_choices: [],
        status: c.status || 'ready', key: 'present', registered: true,
        // A conversation whose turn is under way reads "now" in the list, as
        // an open one does on the desktop.
        conversations: (Array.isArray(s.conversations) ? s.conversations : []).map((t) => ({
          id: t.id, title: t.title || '', at: t.at, open: !!t.working, working: !!t.working,
        })),
      }],
    };
  }

  async function SignOut() {
    try { await call('DELETE', 'session'); } catch (_) { /* gone already */ }
    return signedOut('');
  }

  // feeds: the views of a turn's stream, by conversation, while it runs;
  // polls: the long polls under way, by conversation.
  const feeds = new Map();
  const polls = new Map();

  function feedOf(id) {
    let f = feeds.get(id);
    if (!f) {
      f = { view: null, active: true, waiters: [] };
      feeds.set(id, f);
    }
    return f;
  }
  function wake(f) {
    const waiters = f.waiters;
    f.waiters = [];
    waiters.forEach((w) => w());
  }

  async function Conversation(constructId, id, known) {
    for (;;) {
      const f = feeds.get(id);
      if (f && f.view && f.view.version !== known) { lastView = f.view; return f.view; }
      if (f && f.active) {
        await new Promise((resolve) => f.waiters.push(resolve));
        continue;
      }
      const ctl = typeof AbortController !== 'undefined' ? new AbortController() : null;
      polls.set(id, ctl);
      try {
        const v = await call('GET', 'conversations/' + encodeURIComponent(id) + '?known=' + encodeURIComponent(String(known)), null, ctl ? { signal: ctl.signal } : null);
        if (feeds.has(id)) continue; // a turn's stream began: its views come first
        lastView = v;
        return v;
      } catch (e) {
        if (e && e.name === 'AbortError') continue;
        throw e;
      } finally {
        if (polls.get(id) === ctl) polls.delete(id);
      }
    }
  }

  // Send asks one turn: the request's answer is the turn's stream of views
  // until it is complete. It resolves with the first view (its
  // conversation), and the stream goes on feeding Conversation.
  function Send(constructId, id, text) {
    return new Promise((resolve, reject) => {
      let settled = false;
      let f = null;
      const done = (fn, value) => { if (!settled) { settled = true; fn(value); } };
      (async () => {
        const res = await request('POST', 'turns', { conversation_id: id || null, text }, { headers: { [CSRF_HEADER]: '1', 'Content-Type': 'application/json', Accept: 'text/event-stream' } });
        if (!res.ok) throw await errorOf(res);
        await readEvents(res.body, (event, data) => {
          if (event === 'view') {
            let v;
            try { v = JSON.parse(data); } catch (_) { return; }
            if (!v || typeof v.id !== 'string') return;
            if (!f) {
              f = feedOf(v.id);
              const poll = polls.get(v.id);
              if (poll) poll.abort();
            }
            f.view = v;
            wake(f);
            done(resolve, { conversation_id: v.id });
          } else if (event === 'error') {
            let e = {};
            try { e = JSON.parse(data) || {}; } catch (_) { /* as is */ }
            done(reject, failure(e.code, e.status, e.message));
          }
        });
      })().catch((e) => done(reject, e)).finally(() => {
        if (f) {
          f.active = false;
          wake(f);
          if (feeds.get(f.view && f.view.id) === f) feeds.delete(f.view.id);
        }
        done(reject, failure('stream_ended', 0, 'The turn ended without an answer from the Construct'));
      });
    });
  }

  const Stop = (id) => call('POST', 'conversations/' + encodeURIComponent(id) + '/stop', {});
  const Close = (id) => call('POST', 'conversations/' + encodeURIComponent(id) + '/close', {});

  // OpenWeb opens a page of the web console in a new tab: the addresses
  // come from the Construct, and only those of the console's origin open.
  function OpenWeb(target) {
    const t = target || {};
    let url = '';
    const c = console_ || {};
    const v = lastView && (!t.conversation_id || lastView.id === t.conversation_id) ? lastView : null;
    if (t.page === 'platform') url = c.platform;
    else if (t.page === 'limits') url = c.limits || c.platform;
    else if (t.page === 'settings') url = c.settings || c.construct || c.platform;
    else if (t.page === 'record') {
      const item = v && t.turn ? (v.items || []).find((i) => i.kind === 'turn' && i.n === t.turn) : null;
      url = safeURL((item && item.record_url) || (v && v.record_url) || '', c.origin) || c.construct || c.platform;
    }
    if (!url) return Promise.reject(failure('no_address', 0, 'The platform\'s address is not known'));
    if (win.open) win.open(url, '_blank', 'noopener,noreferrer');
    return Promise.resolve(null);
  }

  // The page's own check of each complete turn (verify.js), once per turn,
  // again later while a commit cannot be read yet.
  const checks = new Map();
  async function commitOf(systemId, taskId) {
    if (!exchange) throw new Pending('the platform\'s address is not known');
    let res;
    try {
      res = await doFetch(exchange + '/public/systems/' + encodeURIComponent(systemId) + '/tasks/' + encodeURIComponent(taskId) + '/commit', {
        method: 'GET', credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer', mode: 'cors',
      });
    } catch (_) {
      throw new Pending('the platform could not be reached');
    }
    if (res.status === 404) throw new Pending('not committed yet');
    if (!res.ok) throw new Pending('the platform answered ' + res.status);
    return parseJSON(await res.text());
  }
  function VerifyTurns(view, report) {
    if (!view || !Array.isArray(view.items)) return;
    for (const item of view.items) {
      if (item.kind !== 'turn' || item.working || item.commit !== 'green') continue;
      const key = view.id + ':' + item.n;
      const was = checks.get(key);
      if (was && (was.running || was.status === 'verified' || was.status === 'mismatch' || now() - was.at < recheck)) continue;
      checks.set(key, { running: true, at: now() });
      if (!was) report(key, { status: 'checking', detail: '' });
      (async () => {
        let result;
        try {
          const res = await request('GET', 'conversations/' + encodeURIComponent(view.id) + '/turns/' + item.n + '/records');
          if (!res.ok) throw await errorOf(res);
          result = await checkTurn(item, parseJSON(await res.text()), commitOf);
        } catch (e) {
          result = { status: 'pending', detail: 'the records could not be read' };
          if (e && e.name === 'CanonicalError') result = { status: 'mismatch', detail: 'a record has no canonical form' };
        }
        checks.set(key, { status: result.status, at: now() });
        report(key, result);
      })();
    }
  }

  const transport = {
    hosted: true, State, SignOut, Conversation, Send, Stop, Close, OpenWeb, VerifyTurns,
    // For tests: what the page knows of the platform.
    get console() { return console_; }, get exchange() { return exchange; },
  };
  for (const name of DESKTOP_ONLY) transport[name] = () => Promise.reject(failure('not_available', 0, NOT_HERE));
  return transport;
}
