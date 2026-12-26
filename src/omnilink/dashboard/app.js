// OmniLink management dashboard (Phase 3c), in the Modernist design of the Claude Design
// handoff: built only from live API data, with no sample data anywhere.
//
// A client of the management API (/api/v1) and nothing else: it has no privileged
// path, never touches the registry database, and every action it offers is an API
// call the server authorizes, audits and may refuse.
//
// Security rules this file keeps (tests check them):
// - The administrator token lives only in a session object in this closure's memory.
//   It is never written to localStorage, sessionStorage, IndexedDB, cookies, the URL
//   or the console, and it is sent only as an Authorization header to this origin.
//   Reloading the page, leaving it or signing out forgets it.
// - Everything the API returns is rendered as text (textContent, createTextNode). No
//   HTML is ever parsed from data: upstream metadata is untrusted.
// - No inline script or style, no third-party resources (the Content-Security-Policy
//   enforces both).
//
// Concurrency rules:
// - Sessions. Each sign-in creates a session object holding its token and an
//   AbortController. Every operation captures its session and checks, after every
//   await, that it is still the current one: an operation of an ended session never
//   touches the page, never sends another request (with its own or a newer token)
//   and never signs a newer session out. Signing out aborts its requests; a change
//   the server already committed stays committed (aborting is not a rollback).
// - Renders. Each render has an epoch and builds its view off-page; only the latest
//   render of the current session is put on the page. Later continuations (metadata,
//   filters) check the same epoch before they touch the page.
// - Changes. One change at a time: while it is pending every control on the page is
//   disabled. The lock belongs to the operation that took it: only that operation
//   releases it, and an ended session's operation can never release a newer one's.
//   A transport failure is reported as an unknown outcome, never retried.
// - Leaving the page (pagehide, including into the back-forward cache) ends the
//   session and abandons a sign-in still waiting for its answer.
// - Secrets. A client token returned by a change is shown only if its session is
//   still current when the page is rebuilt; otherwise it is discarded and never shown.
// - OAuth sign-in (4a-2), when the gateway offers it (/dashboard/sign-in.json):
//   authorization code with PKCE in a popup. The verifier and the state stay in this
//   closure; the callback page hands back only the code and the state, over a
//   same-origin BroadcastChannel, and a code is used only if its state is the one
//   this page is waiting for. The access and refresh tokens live in the session like
//   an administrator token; the refresh token renews the access token before it
//   expires and is revoked when the session ends. Tokens go only to the API and to
//   the authorization server's token and revocation endpoints.
// - OmniLink Vault (5b): the owner's backend sign-in (password and TOTP code) goes once
//   to /api/v1/vault/session and is cleared from the form at once; neither is kept. The
//   page then holds only an opaque management-session id, in the session object like
//   the token, sent only in the X-OmniLink-Vault-Session header of /vault/ requests.
//   The backend token never reaches the browser. Ending the dashboard session (sign-out,
//   401, leaving the page) also ends the management session.
'use strict';

(() => {
  const API = '/api/v1';
  let session = null;          // {token, me, controller, health}: the current session only
  let signInAttempt = 0;       // the latest sign-in attempt; older ones are discarded
  let renderEpoch = 0;         // the latest render; older ones are discarded
  let view = 'overview';
  let change_ = null;          // the pending change ({session}), owned by the operation that set it
  let candidate = null;        // the pending sign-in's {controller}, until it completes
  let pendingSecret = null;    // {session, client, secret}: shown by the next render, if still current
  let oauthConfig = null;      // the gateway's OAuth sign-in settings, or null when it offers none
  let oauthPending = null;     // the OAuth sign-in waiting for its callback: {attempt, state, verifier, channel}
  let pkce = null;             // a verifier and challenge prepared ahead, so the popup opens on the click itself
  const SIGN_IN_CONFIG = '/dashboard/sign-in.json';

  class Stale extends Error {}

  const VAULT_HEADER = 'X-OmniLink-Vault-Session';
  // The vault endpoints' fixed outcomes (5b), in words.
  const VAULT_ERRORS = {
    denied: 'The backend refused the sign-in: the password or the code is wrong, or the backend user is not the ' +
      'dashboard\'s management identity.',
    rate_limited: 'Too many failed backend sign-ins: sign-in is locked until OmniLink is restarted.',
    sealed: 'The backend is sealed.', unavailable: 'The backend could not be reached.',
    not_configured: 'No vault management sign-in is configured.',
    ended: 'That management session belonged to another sign-in and has been ended.',
    invalid: 'Refused: not a valid request (check the path, value and version).',
    no_session: 'Sign in to the backend on the Vault page first.',
    step_up: 'This needs a fresh backend sign-in (within 5 minutes): sign in again on the Vault page.',
    cas_mismatch: 'The secret changed since this page was loaded: nothing was written. Reload and try again.',
    not_found: 'No such secret.',
    multi_field: 'This secret has more than one field: manage it on the CLI, so no field is lost.',
    read_only: 'File mode: the Vault tab is read-only.',
    reveal_off: 'Reveal is turned off in the vault configuration.',
    no_entity: 'The backend has no entity principal-<backend name> for this principal: provision it with vault_admin first.',
  };

  const ERROR_CODES = {
    not_synced: 'No configuration has been applied yet.',
    configuration_invalid: 'The configuration file is not valid. Fix the file; the gateway applies it as soon as it is valid.',
    configuration_unreadable: 'The configuration file cannot be read or is not valid JSON. Fix the file; the gateway retries.',
    sync_failed: 'Applying the configuration failed. The gateway retries; see the local log for the cause.',
    superseded: 'The configuration file changed during a sync; the newer file is applied next.',
    discovery_failed: 'At least one upstream could not be discovered. Repair or replace it under Upstreams, or delete it; the gateway retries discovery and becomes ready once every upstream is discovered.',
    tools_not_exposable: 'An upstream offers a tool whose name MCP clients cannot carry. Replace or delete that upstream under Upstreams.',
  };

  // -- DOM helpers: text only ----------------------------------------------------------------

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs || {})) {
      if (value === undefined || value === null || value === false) continue;
      if (key === 'class') node.className = value;
      else if (key === 'text') node.textContent = String(value);
      else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
      else if (key === 'disabled' || key === 'hidden' || key === 'required') node[key] = Boolean(value);
      else node.setAttribute(key, String(value));
    }
    for (const child of children.flat(Infinity)) {
      if (child === undefined || child === null || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  // A form control with its visible label above it (the label element also names it).
  function field(text, control) {
    return el('label', {class: 'field'}, el('span', {class: 'field-label', text}), control);
  }

  // A labelled group of checkboxes, each with its own label.
  function fieldGroup(text, id, ...controls) {
    return el('div', {class: 'field', role: 'group', 'aria-labelledby': id},
      el('span', {class: 'field-label', id, text}), el('div', {class: 'field-checks'}, controls));
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
    return node;
  }

  function notify(message, ok) {
    const box = document.getElementById('notice');
    box.textContent = message;
    box.className = `notice ${ok ? 'ok' : 'bad'}`;
    box.hidden = false;
  }

  function quiet() {
    const box = document.getElementById('notice');
    box.hidden = true;
    box.textContent = '';
  }

  function main() {
    return document.getElementById('main');
  }

  function namespaceOf(capability) {
    const rest = String(capability).split(':', 2)[1] || '';
    return rest.split('/', 1)[0];
  }

  // ``ctx`` is a rendering context, {session, epoch}: the session and render an
  // operation belongs to. It is live while both are still the current ones.
  function live(ctx) {
    return ctx.session !== null && ctx.session === session && ctx.epoch === renderEpoch;
  }

  function can(ctx, permission) {
    return Boolean(ctx.session && ctx.session.me && ctx.session.me.permissions.includes(permission));
  }

  function registryMode(ctx) {
    return Boolean(ctx.session && ctx.session.health && ctx.session.health.configuration_mode === 'registry');
  }

  // -- the API -------------------------------------------------------------------------------

  // A request on behalf of session ``s``. Throws Stale if ``s`` is not (or no longer)
  // the current session, so a continuation of an ended session stops there.
  async function api(s, method, path, body) {
    if (s === null || s !== session) throw new Stale();
    const init = {
      method,
      headers: {Authorization: `Bearer ${s.token}`, Accept: 'application/json'},
      credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer',
      signal: s.controller.signal,
    };
    if (s.vaultSession && path.startsWith('/vault/')) init.headers[VAULT_HEADER] = s.vaultSession;
    if (body !== undefined) {
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    let response;
    try {
      response = await fetch(API + path, init);
    } catch (error) {
      if (s !== session) throw new Stale();
      throw error;
    }
    let data = null;
    try {
      data = await response.json();
    } catch (_) {
      data = null;
    }
    if (s !== session) throw new Stale();
    if (response.status === 401) {
      signOut('Your token is no longer valid (expired, rotated, disabled or revoked). Sign in again.');
      throw new Stale();
    }
    return {status: response.status, ok: response.ok, data};
  }

  function failure(result) {
    const code = result.data && typeof result.data.error === 'string' ? result.data.error : null;
    if (code !== null && Object.prototype.hasOwnProperty.call(VAULT_ERRORS, code)) return VAULT_ERRORS[code];
    const message = code !== null ? code : `HTTP ${result.status}`;
    const committed = result.data && result.data.committed ? ' (the change was committed)' : '';
    return `Refused: ${message}${committed}`;
  }

  function changing() {
    return change_ !== null;
  }

  function busy(on) {
    const controls = [...main().querySelectorAll('button, input, select, textarea'),
                      ...document.getElementById('dialog-root').querySelectorAll('button, input, select, textarea')];
    for (const control of controls) {
      if (on) {
        if (control.disabled) control.dataset.wasDisabled = '1';
        control.disabled = true;
      } else if (!control.dataset.wasDisabled) {
        control.disabled = false;
      }
      if (!on) delete control.dataset.wasDisabled;
    }
  }

  // One change at a time, for session ``ctx.session``. Returns the response data, or
  // null if the change was refused, failed, or its session ended.
  async function change(ctx, method, path, body, success) {
    if (changing() || !live(ctx)) return null;
    const op = {session: ctx.session};          // only this operation may release the lock
    change_ = op;
    quiet();
    busy(true);
    let result;
    try {
      result = await api(ctx.session, method, path, body);
    } catch (error) {
      if (!(error instanceof Stale) && ctx.session === session) {
        notify('The connection failed: this change may or may not have been applied. Reload this view to see ' +
          'the current state before trying again (a token rotation in particular must not be repeated blindly).', false);
      }
      return null;
    } finally {
      if (change_ === op) {                     // never a lock a newer session took meanwhile
        change_ = null;
        if (ctx.session === session) busy(false);
      }
    }
    if (!result.ok) {
      notify(failure(result), false);
      return null;
    }
    if (success) notify(success, true);
    return result.data;
  }

  // Several changes as one operation under one lock (the lock is held from the first
  // request to the last). They are not atomic: each is its own request, so the result
  // lists what was done and where it stopped. Returns {done, stopped} or null if the
  // operation could not start or its session ended.
  async function changeBatch(ctx, steps) {
    if (changing() || !live(ctx)) return null;
    const op = {session: ctx.session};
    change_ = op;
    quiet();
    busy(true);
    const done = [];
    let stopped = null;
    try {
      for (const step of steps) {
        let result;
        try {
          result = await api(ctx.session, step.method, step.path, step.body);
        } catch (error) {
          if (error instanceof Stale) return null;
          stopped = `${step.label}: the connection failed, so its outcome is unknown`;
          break;
        }
        if (!result.ok) {
          stopped = `${step.label}: ${failure(result)}`;
          break;
        }
        done.push(step.label);
      }
    } finally {
      if (change_ === op) {
        change_ = null;
        if (ctx.session === session) busy(false);
      }
    }
    return {done, stopped, notAttempted: steps.slice(done.length + (stopped ? 1 : 0)).map(s => s.label)};
  }

  // -- sign-in -------------------------------------------------------------------------------

  function chrome(signedIn) {
    document.getElementById('app').classList.toggle('signed-out', !signedIn);
    for (const id of ['side', 'head', 'strip']) document.getElementById(id).hidden = !signedIn;
    if (!signedIn) {
      for (const id of ['banner', 'fileband']) document.getElementById(id).hidden = true;
      clear(document.getElementById('nav'));
      clear(document.getElementById('who'));
      clear(document.getElementById('strip'));
    }
  }

  function brand() {
    return el('div', {class: 'brand'},
      el('div', {class: 'mark', 'aria-hidden': 'true'}, el('span'), el('span'), el('span'), el('span')),
      el('div', {class: 'brand-name'}, el('b', {text: 'OmniLink'}), el('small', {text: 'Control plane'})));
  }

  function signInForm(message) {
    closeDialog();
    chrome(false);
    const input = el('input', {type: 'password', id: 'token', class: 'input', autocomplete: 'off', spellcheck: 'false',
                                placeholder: 'omla_…', 'aria-label': 'Administrator token', required: true});
    const form = el('form', {class: 'signin', id: 'signin', autocomplete: 'off', onsubmit: async (event) => {
      event.preventDefault();
      const value = input.value.trim();
      input.value = '';
      if (!value) return;
      await signIn(value);
    }},
      brand(),
      el('h1', {text: 'Sign in'}),
      el('p', {class: 'muted', text: 'Paste an administrator token (created with omnilink-admin create-admin). ' +
        'It is kept only in this page\'s memory: reloading or leaving the page, or signing out, forgets it.'}),
      input,
      el('div', {}, el('button', {type: 'submit', class: 'btn btn-primary', text: 'Sign in →'})),
      oauthConfig ? el('div', {class: 'oauth-signin'},
        el('p', {class: 'muted', text: 'Or sign in with your administrator passphrase and authenticator code. ' +
          'The access it gives is kept only in this page\'s memory too.'}),
        el('button', {type: 'button', id: 'oauth-signin', class: 'btn', text: 'Sign in with passphrase and code',
                      onclick: () => { oauthSignIn(); }})) : null,
      message ? el('p', {class: 'callout', id: 'signin-error', text: message}) : null);
    clear(main()).append(form);
    main().removeAttribute('data-ready');
    input.focus();
    if (oauthConfig && pkce === null) preparePkce();
  }

  async function signIn(value, oauth) {
    const attempt = ++signInAttempt;
    if (session !== null) endSession();
    if (candidate !== null) candidate.controller.abort();   // an earlier attempt still waiting is abandoned
    if (!oauth) abandonOAuth();
    const pending = {token: value, me: null, health: null, controller: new AbortController(), oauth: oauth || null};
    candidate = pending;
    let me = null;
    try {
      const response = await fetch(`${API}/whoami`, {
        headers: {Authorization: `Bearer ${value}`, Accept: 'application/json'},
        credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer',
        signal: pending.controller.signal,
      });
      me = response.ok ? await response.json() : null;
    } catch (_) {
      me = null;
    }
    if (candidate === pending) candidate = null;
    if (attempt !== signInAttempt) {
      pending.controller.abort();               // a newer sign-in attempt (or leaving the page) decides
      forgetOAuth(pending);
      return;
    }
    if (session !== null) endSession();         // the latest attempt replaces any session
    if (me === null) {
      pending.controller.abort();
      forgetOAuth(pending);
      signInForm(oauth ? 'The sign-in was not accepted by the management API.' : 'That token was not accepted.');
      return;
    }
    pending.me = me;
    session = pending;
    if (pending.oauth) scheduleRefresh(pending);
    view = 'overview';
    auditBefore = 0;
    selected = null;
    quiet();
    await render();
  }

  // End the current session: forget its token, abort its requests, and discard
  // anything it was about to show.
  function endSession() {
    clearReveal();
    if (session !== null) {
      endVaultSession(session);
      session.controller.abort();
      forgetOAuth(session);
    }
    session = null;
    renderEpoch += 1;
    change_ = null;                             // the ended session's change no longer holds the page
    view = 'overview';
    auditBefore = 0;
    selected = null;
    grantFilter = 'all';
    auditVault = false;
  }

  // Ends the backend management session of dashboard session ``s`` (5b), even while
  // the page is being left; the backend token expires on its own if this is lost.
  function endVaultSession(s) {
    const id = s.vaultSession;
    s.vaultSession = null;
    if (!id) return;
    fetch(API + '/vault/session/end', {
      method: 'POST', body: '{}', keepalive: true, credentials: 'omit', cache: 'no-store', redirect: 'error',
      referrerPolicy: 'no-referrer',
      headers: {Authorization: `Bearer ${s.token}`, 'Content-Type': 'application/json', [VAULT_HEADER]: id},
    }).catch(() => {});
  }

  function signOut(message) {
    const discarded = pendingSecret !== null && pendingSecret.session === session;
    pendingSecret = null;
    endSession();
    quiet();
    signInForm(discarded
      ? `${message || ''} A new client token was issued but is not shown, because the session ended first. ` +
        'The change is committed: rotate that client again from a valid session to get a token.'
      : message);
  }

  // -- OAuth sign-in (4a-2) --------------------------------------------------------------------

  function base64Url(bytes) {
    let text = '';
    for (const b of bytes) text += String.fromCharCode(b);
    return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function randomText(length) {
    return base64Url(crypto.getRandomValues(new Uint8Array(length)));
  }

  async function preparePkce() {
    const verifier = randomText(48);
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
    pkce = {verifier, challenge: base64Url(new Uint8Array(digest))};
  }

  async function loadOAuthConfig() {
    try {
      const response = await fetch(SIGN_IN_CONFIG, {credentials: 'omit', cache: 'no-store', redirect: 'error',
                                                    referrerPolicy: 'no-referrer'});
      oauthConfig = response.ok ? await response.json() : null;
    } catch (_) {
      oauthConfig = null;
    }
  }

  // An abandoned OAuth sign-in: its callback, if it ever comes, is ignored.
  function abandonOAuth() {
    if (oauthPending !== null) {
      oauthPending.channel.close();
      oauthPending = null;
    }
  }

  function oauthSignIn() {
    if (!oauthConfig) return;
    abandonOAuth();
    if (pkce === null) {
      notify('The sign-in is not ready yet; try again in a moment.', false);
      preparePkce();
      return;
    }
    const {verifier, challenge} = pkce;
    pkce = null;                                // a verifier is used for one attempt only
    const attempt = ++signInAttempt;
    const state = randomText(24);
    const channel = new BroadcastChannel('omnilink-oauth');
    const pending = {attempt, state, verifier, channel};
    oauthPending = pending;
    channel.onmessage = (event) => { oauthCallback(pending, event.data); };
    const url = new URL(oauthConfig.authorization_endpoint);
    for (const [key, value] of Object.entries({
      response_type: 'code', client_id: oauthConfig.client_id, redirect_uri: oauthConfig.redirect_uri,
      scope: oauthConfig.scope, resource: oauthConfig.resource, state,
      code_challenge: challenge, code_challenge_method: 'S256'})) url.searchParams.set(key, value);
    const popup = window.open(url.toString(), 'omnilink-signin', 'popup,width=560,height=780');
    if (!popup) notify('The sign-in window was blocked. Allow pop-ups for this page and try again.', false);
    preparePkce();
  }

  async function oauthCallback(pending, data) {
    // Only the answer to the sign-in this page is waiting for, matched by its state.
    if (pending !== oauthPending || !data || data.type !== 'omnilink-oauth' || data.state !== pending.state) return;
    abandonOAuth();
    if (pending.attempt !== signInAttempt) return;          // a newer sign-in (or leaving the page) decides
    if (!data.code) {
      signInForm('The sign-in was refused or cancelled.');
      return;
    }
    let tokens = null;
    try {
      const response = await fetch(oauthConfig.token_endpoint, {
        method: 'POST', body: new URLSearchParams({grant_type: 'authorization_code', code: data.code,
          redirect_uri: oauthConfig.redirect_uri, client_id: oauthConfig.client_id, code_verifier: pending.verifier}),
        credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer'});
      tokens = response.ok ? await response.json() : null;
    } catch (_) {
      tokens = null;
    }
    if (pending.attempt !== signInAttempt) {
      if (tokens) revokeRefresh(tokens.refresh_token);      // obtained for a sign-in no longer wanted
      return;
    }
    if (!tokens || !tokens.access_token) {
      signInForm('The sign-in could not be completed.');
      return;
    }
    await signIn(tokens.access_token, {refresh: tokens.refresh_token || null,
                                       expiresIn: Number(tokens.expires_in) || 600, timer: null});
  }

  // Renew the access token before it expires; a session that ended meanwhile, or a
  // failed renewal, ends here (the latter signs out).
  function scheduleRefresh(s) {
    if (!s.oauth || !s.oauth.refresh) return;
    const delay = Math.max(5, s.oauth.expiresIn * 0.8) * 1000;
    s.oauth.timer = setTimeout(() => { refreshSession(s); }, delay);
  }

  async function refreshSession(s) {
    if (s !== session || !s.oauth) return;
    let tokens = null;
    try {
      const response = await fetch(oauthConfig.token_endpoint, {
        method: 'POST', body: new URLSearchParams({grant_type: 'refresh_token', refresh_token: s.oauth.refresh,
                                                   client_id: oauthConfig.client_id}),
        credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer',
        signal: s.controller.signal});
      tokens = response.ok ? await response.json() : null;
    } catch (_) {
      tokens = null;
    }
    if (s !== session) {
      if (tokens) revokeRefresh(tokens.refresh_token);
      return;
    }
    if (!tokens || !tokens.access_token) {
      s.oauth.refresh = null;                               // already retired or revoked
      signOut('The sign-in has expired. Sign in again.');
      return;
    }
    s.token = tokens.access_token;
    s.oauth.refresh = tokens.refresh_token || null;
    s.oauth.expiresIn = Number(tokens.expires_in) || 600;
    scheduleRefresh(s);
  }

  // Revoke what an ended session (or a discarded sign-in) still holds: the refresh
  // token revokes its whole grant. Sent even while the page is being left.
  function forgetOAuth(s) {
    if (!s || !s.oauth) return;
    if (s.oauth.timer !== null) clearTimeout(s.oauth.timer);
    revokeRefresh(s.oauth.refresh);
    s.oauth = null;
  }

  function revokeRefresh(token) {
    if (!token || !oauthConfig) return;
    fetch(oauthConfig.revocation_endpoint, {
      method: 'POST', body: new URLSearchParams({token, client_id: oauthConfig.client_id}),
      credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer', keepalive: true,
    }).catch(() => {});
  }

  // -- the shell -----------------------------------------------------------------------------

  // Endpoints (incoming: how clients reach OmniLink) and Delegations (outgoing: what
  // OmniLink may do upstream for each principal) are separate pages (7a).
  const NAV = [
    ['Control', [['overview', '01', 'Overview'], ['endpoints', '02', 'Endpoints']]],
    ['Registry', [['clients', '03', 'Clients'], ['upstreams', '04', 'Upstreams'], ['capabilities', '05', 'Capabilities'],
                  ['grants', '06', 'Grants']]],
    ['Governance', [['delegations', '07', 'Delegations'], ['approvals', '08', 'Approvals'], ['audit', '09', 'Audit'],
                    ['admins', '10', 'Administrators'], ['oauth', '11', 'OAuth access']]],
    // OmniLink Vault (5b); page 14 (Access) is 5c.4's.
    ['Vault', [['vault', '12', 'Vault'], ['secrets', '13', 'Secrets'], ['vault-access', '14', 'Access'],
               ['bindings', '15', 'Bindings'],
               ['vault-health', '16', 'Health'], ['vault-backend', '17', 'Backend']]],
    // After Vault, whose page numbers its documents refer to.
    ['Missions', [['profiles', '18', 'Mission profiles']]],
  ];
  const ADMIN_VIEWS = new Set(['secrets', 'vault-access', 'bindings', 'vault-health', 'vault-backend']);
  const TITLES = {overview: ['Control plane', 'Overview'], endpoints: ['Control plane', 'Endpoints'],
                  clients: ['Registry', 'Clients'],
                  upstreams: ['Registry', 'Upstreams'], capabilities: ['Registry', 'Capabilities'],
                  grants: ['Registry', 'Grants'], delegations: ['Governance', 'Delegations'],
                  profiles: ['Missions', 'Mission profiles'],
                  approvals: ['Governance', 'Approvals'],
                  audit: ['Governance', 'Audit'], admins: ['Governance', 'Administrators'],
                  oauth: ['Governance', 'OAuth access'], vault: ['Vault', 'Vault'], secrets: ['Vault', 'Secrets'],
                  'vault-access': ['Vault', 'Access'], bindings: ['Vault', 'Bindings'], 'vault-health': ['Vault', 'Health'], 'vault-backend': ['Vault', 'Backend']};
  // Only milestones on the approved roadmap. OmniLink governs and routes; it never runs
  // the engines behind it.
  const PROTOCOLS = [['MCP', 'Live', true], ['A2A', '4b', false], ['REST', '4c', false], ['gRPC', '4d', false]];
  const PERMS = [['read', 'VIEW'], ['write', 'WRITE'], ['approve', 'APPR'], ['revoke', 'REVK'], ['migrate', 'MIGR']];

  function go(key) {
    return async () => {
      if (changing()) return;
      view = key;
      quiet();
      await render();
    };
  }

  function glyph(state) {
    return el('span', {class: `g g-${state}`, 'aria-hidden': 'true'});
  }

  function shell(ctx, target, pendingCount) {
    const s = ctx.session, health = s.health;
    document.getElementById('side-mode').textContent = health ? health.configuration_mode : '—';
    const nav = clear(document.getElementById('nav'));
    for (const [label, all] of NAV) {
      // Viewers see the Vault status page only; the other Vault pages need the admin role (5b).
      const items = all.filter(([key]) => !ADMIN_VIEWS.has(key) || can(ctx, 'write'));
      nav.append(el('div', {class: 'nav-group'}, el('div', {class: 'kicker', text: label}),
        items.map(([key, n, text]) => el('button', {class: 'nav-item', 'data-view': key,
                                                     'aria-current': key === target ? 'page' : null, onclick: go(key)},
          el('span', {class: 'n', text: n}), el('span', {class: 'label', text}),
          key === 'approvals' && pendingCount ? el('span', {class: 'count', text: String(pendingCount)}) : null))));
    }
    nav.append(el('div', {class: 'nav-group'}, el('div', {class: 'kicker', text: 'Protocols'}),
      PROTOCOLS.map(([label, status, liveNow]) => el('div', {class: `protocol${liveNow ? '' : ' planned'}`},
        glyph(liveNow ? 'held' : 'off'), el('span', {class: 'label', text: label}), el('span', {class: 'status', text: status})))));
    const theme = el('div', {class: 'seg full', role: 'radiogroup', 'aria-label': 'Theme'},
      ['light', 'dark'].map(t => el('label', {class: 'seg-opt'},
        el('input', {type: 'radio', name: 'theme', value: t, checked: currentTheme() === t ? 'checked' : null,
                     onchange: () => setTheme(t)}),
        t === 'light' ? 'Light' : 'Dark')));
    clear(document.getElementById('who')).append(
      el('div', {class: 'who-line'}, el('b', {id: 'identity', text: s.me.id}), el('span', {class: 'tag', id: 'role', text: s.me.role})),
      el('div', {class: 'perms'}, PERMS.map(([perm, label]) => {
        const held = s.me.permissions.includes(perm);
        return el('div', {class: `perm${held ? ' on' : ''}`, title: `${perm}: ${held ? 'held' : 'not held'}`, text: label});
      })),
      theme,
      el('button', {class: 'btn btn-secondary', id: 'signout', text: 'Sign out', onclick: () => signOut('Signed out.')}));
    const [kicker, title] = TITLES[target];
    document.getElementById('view-kicker').textContent = kicker;
    document.getElementById('view-title').textContent = title;
    document.getElementById('read-at').textContent =
      `Management API v1 · ${location.host} · read at ${new Date().toTimeString().slice(0, 5)}`;
    strip(ctx);
    chrome(true);
  }

  function currentTheme() {
    return document.documentElement.getAttribute('data-theme') ||
      (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  }

  function setTheme(theme) {                    // page memory only, like everything else
    document.documentElement.setAttribute('data-theme', theme);
  }

  function stripItem(id, label, value, state) {
    return el('div', {id}, el('div', {class: 'kicker', text: label}),
      el('div', {class: 'value'}, state ? glyph(state) : null, el('span', {class: 'text', text: value})));
  }

  // The health strip, degraded banner and file-mode band, on every view.
  function strip(ctx) {
    const h = ctx.session.health;
    const box = clear(document.getElementById('strip'));
    const banner = clear(document.getElementById('banner'));
    const band = clear(document.getElementById('fileband'));
    if (h === null) {
      box.append(stripItem('health-status', 'Data plane', 'Unknown', 'off'));
      banner.hidden = band.hidden = true;
      return;
    }
    const registry = h.configuration_mode === 'registry';
    box.append(
      stripItem('health-status', 'Data plane', h.ready ? 'Ready' : 'Fail-closed', h.ready ? 'held' : 'stale'),
      stripItem('health-mode', 'Configuration', registry ? 'Registry mode' : 'File mode', 'held'),
      stripItem('health-generation', 'Generation', String(h.generation)),
      stripItem('health-policy', 'Policy revision', String(h.policy_revision)),
      stripItem('health-stale', 'Stale namespaces', h.stale_namespaces.length ? h.stale_namespaces.join(', ') : 'None',
                h.stale_namespaces.length ? 'stale' : null),
      vaultStripItem(ctx.session.vaultStatus), killSwitchItem(ctx.session.vaultStatus));
    banner.hidden = h.ready;
    if (!h.ready) {
      banner.append(el('div', {class: 'text', id: 'diagnosis'},
        el('div', {class: 'title', text: 'Data plane fail-closed — every MCP client is refused'}),
        el('div', {}, 'error_code ', el('b', {id: 'health-error', text: h.error_code || 'unknown'}),
          h.stale_namespaces.length ? ` · stale namespace${h.stale_namespaces.length > 1 ? 's' : ''} ` : '',
          h.stale_namespaces.length ? el('b', {text: h.stale_namespaces.join(', ')}) : '',
          '. ', ERROR_CODES[h.error_code] || 'See the local log for the cause.')),
        el('button', {class: 'btn', text: 'Open upstreams →', onclick: go('upstreams')}));
    }
    band.hidden = registry;
    if (!registry) {
      band.append(glyph('off'), el('span', {},
        el('b', {text: 'File mode. '}),
        'The configuration file owns every registry change: those are read-only here, and their API writes return ' +
        '409. OAuth access and delegations live in the database and are managed here in either mode. ' +
        'Review grants offline with ', el('b', {text: 'omnilink-admin'}), ', or migrate to registry mode from the Overview.'));
    }
  }

  // OmniLink Vault's item in the status strip (5b).
  const VAULT_STATE = {unsealed: ['Unsealed', 'held'], sealed: ['Sealed', 'stale'], uninitialized: ['Uninitialized', 'stale'],
                       unreachable: ['Unreachable', 'stale'], not_configured: ['Not configured', 'off']};

  function vaultStripItem(status) {
    const [label, state] = status && VAULT_STATE[status.state] ? VAULT_STATE[status.state] : ['Unknown', 'off'];
    return stripItem('health-vault', 'Vault', label, state);
  }

  // The kill switch (5c.4): engaged stops every principal's secret operations.
  function killSwitchItem(status) {
    if (!status || typeof status.kill_switch !== 'boolean') return null;
    return stripItem('health-kill-switch', 'Kill switch', status.kill_switch ? 'Engaged' : 'Released',
                     status.kill_switch ? 'stale' : 'held');
  }

  const VIEW_BUILDERS = {};

  // Build the current view off-page; put it on the page only if this is still the
  // latest render of the current session.
  async function render() {
    const s = session;
    if (s === null) return;
    const ctx = {session: s, epoch: ++renderEpoch};
    const target = view;
    closeDialog();
    clearReveal();
    main().removeAttribute('data-ready');      // what is on the page is being replaced
    let health = null, pendingCount = 0, vaultStatus = null;
    try {
      const [h, p, v, held] = await Promise.all([api(s, 'GET', '/health'), api(s, 'GET', '/pending'),
                                                 api(s, 'GET', '/vault/status'), api(s, 'GET', '/vault/approvals')]);
      health = h.ok ? h.data : null;
      pendingCount = (p.ok && p.data && p.data.entries ? p.data.entries.length : 0) +
                     (held.ok && held.data && held.data.entries ? held.data.entries.length : 0);
      vaultStatus = v.ok ? v.data : null;
      // Ended (expired, signed out elsewhere, or presented by another sign-in): forgotten.
      if ((v.ok && !v.data.session) || v.status === 409) s.vaultSession = null;
    } catch (_) {
      return;                                   // stale, or signed out by a 401
    }
    if (!live(ctx)) return;
    s.health = health;
    s.vaultStatus = vaultStatus;
    const content = el('div', {class: 'content-inner section'});
    try {
      await VIEW_BUILDERS[target](ctx, content);
    } catch (error) {
      if (!live(ctx)) return;
      content.append(el('p', {class: 'callout', text: 'This view could not be loaded.'}));
    }
    if (!live(ctx)) return;                     // a newer render or session took over
    shell(ctx, target, pendingCount);
    const page = clear(main());
    page.append(content);
    if (pendingSecret !== null) {
      const secret = pendingSecret;
      pendingSecret = null;
      if (secret.session === s) page.prepend(secretCard(secret.client, secret.secret));
    }
    page.setAttribute('data-ready', target);    // rendered (tests and assistive tools)
  }

  // -- shared data ---------------------------------------------------------------------------

  // Each result is the response data, or null when the request did not succeed: an
  // unavailable source is never shown as an empty one.
  async function load(ctx, ...paths) {
    const results = await Promise.all(paths.map(p => api(ctx.session, 'GET', p)));
    return results.map(r => (r.ok ? r.data : null));
  }

  function unavailable(what) {
    return el('div', {class: 'callout', 'data-unavailable': what, text: `Could not load ${what}. Nothing is shown in ` +
      'its place; reload the view to try again.'});
  }

  function short(value, n = 8) {
    return value === null || value === undefined ? '—' : String(value).slice(0, n);
  }

  function grantState(g) {
    return g.state === 'active' ? 'held' : g.state === 'suspended' ? 'suspended' : 'revoked';
  }

  const STATE_LABEL = {held: 'Held', suspended: 'Suspended', needs: 'Needs approval', revoked: 'Revoked',
                       stale: 'Stale', off: 'Disabled', idle: 'No access'};

  function principalGrants(grants, id) {
    return grants.filter(g => g.subject_kind === 'principal' && g.subject_id === id && g.effect === 'allow');
  }

  // What a client can do, as far as the registry shows it: being enabled is not
  // access. ``grants`` is null when the grants could not be loaded.
  function clientAccess(c, grants) {
    if (!c.enabled) return {state: 'off', label: 'Disabled'};
    if (!c.has_token) return {state: 'idle', label: 'Enabled · no token'};
    if (c.expires_at && new Date(c.expires_at).getTime() <= Date.now()) return {state: 'idle', label: 'Enabled · expired'};
    if (grants === null) return {state: 'idle', label: 'Enabled · grants unavailable'};
    const mine = principalGrants(grants, c.id);
    if (mine.some(g => g.state === 'suspended')) return {state: 'suspended', label: 'Suspended'};
    if (mine.some(g => g.state === 'active' && g.target_kind === 'capability')) return {state: 'held', label: 'Held'};
    return {state: 'idle', label: 'Enabled · no grants'};
  }

  function clientState(c, grants) {
    return clientAccess(c, grants).state;
  }

  function touches(g, ns) {
    return g.target_kind === 'upstream' ? g.target === ns : g.target_kind === 'capability' && namespaceOf(g.target) === ns;
  }

  // ``grants`` is null when the grants could not be loaded: then whether grants on the
  // upstream are suspended is unknown, and the label says so.
  function upstreamState(u, grants) {
    if (u.stale) return 'stale';
    if (grants !== null && grants.some(g => g.state === 'suspended' && touches(g, u.namespace))) return 'suspended';
    return u.current_snapshot_id ? 'held' : 'needs';
  }

  const UP_LABEL = {held: 'Discovered', suspended: 'Grants suspended', stale: 'discovery_failed', needs: 'No catalogue'};

  function upstreamLabel(u, grants) {
    const label = UP_LABEL[upstreamState(u, grants)];
    return grants === null && !u.stale ? `${label} · grant state unknown` : label;
  }

  // Capabilities per namespace, or null when the capabilities could not be loaded.
  function capabilityCounts(caps) {
    if (caps === null) return null;
    const by = {};
    for (const c of caps) by[namespaceOf(c.capability_id)] = (by[namespaceOf(c.capability_id)] || 0) + 1;
    return by;
  }

  function capsText(capsBy, ns) {
    return capsBy === null ? 'caps unavailable' : `${capsBy[ns] || 0} caps`;
  }

  function table(headers, rows, empty = 'Nothing here.') {
    return el('div', {class: 'table-wrap'}, el('table', {class: 'table'},
      el('thead', {}, el('tr', {}, headers.map(h => el('th', {text: h})))),
      el('tbody', {}, rows.length ? rows : [el('tr', {}, el('td', {colspan: headers.length, class: 'muted', text: empty}))])));
  }

  function stateCell(state, label) {
    return el('td', {}, el('span', {class: 'state'}, glyph(state), label || STATE_LABEL[state]));
  }

  function lede(text) {
    return el('p', {class: 'lede', text});
  }

  function panel(title, ...children) {
    return el('section', {class: 'panel'}, el('h2', {text: title}), ...children);
  }

  // -- overview ------------------------------------------------------------------------------

  let selected = null;                          // 'c:<id>' or 'u:<namespace>' on the interaction map
  const MAP_NODES = 8;                          // nodes per side; the rest are counted

  VIEW_BUILDERS.overview = async (ctx, content) => {
    const [clients, grants, upstreams, caps, pending, audit] = await load(ctx, '/clients', '/grants', '/upstreams',
      '/capabilities', '/pending', '/audit?order=desc&limit=5');
    // null is an unavailable source: shown as unavailable, never as zero or empty.
    const allGrants = grants || [], ups = upstreams || [], cls = clients || [], entries = (pending && pending.entries) || [];
    const h = ctx.session.health;
    const capsBy = capabilityCounts(caps);
    const healthy = ups.filter(u => upstreamState(u, allGrants) === 'held').length;
    const enabled = cls.filter(c => c.enabled).length;
    const withAccess = grants === null ? null : cls.filter(c => clientAccess(c, allGrants).state === 'held' ||
                                                             clientAccess(c, allGrants).state === 'suspended').length;
    const held = allGrants.filter(g => g.state === 'active' && g.target_kind === 'capability').length;
    const susp = allGrants.filter(g => g.state === 'suspended').length;
    const stat = (k, v, sub, target, alert) => el('button', {class: 'stat', 'data-stat': target, onclick: go(target)},
      el('span', {class: 'k', text: k}), el('span', {class: `v${alert ? ' alert' : ''}`, text: v === null ? '—' : String(v)}),
      el('span', {class: 'sub', text: v === null ? 'unavailable' : sub}));
    const known = (...sources) => sources.every(x => x !== null);
    content.append(el('div', {class: 'stats'},
      stat('Upstreams', known(upstreams, grants) ? ups.length : null,
           `${healthy} healthy · ${ups.length - healthy} need attention`, 'upstreams'),
      stat('Enabled clients', known(clients) ? enabled : null,
           `${cls.length - enabled} disabled · ${withAccess === null ? 'access unknown' : `${enabled - withAccess} without access`}`,
           'clients'),
      stat('Capabilities', known(caps) ? caps.length : null, 'across 1 protocol', 'capabilities'),
      stat('Grants held', known(grants) ? held : null, `${susp} suspended`, 'grants'),
      stat('Pending approvals', known(pending) && pending.available ? entries.length : null,
           entries.length ? 'review tokens issued' : 'nothing to review', 'approvals', entries.length > 0)));

    if (h && h.stale_namespaces.length) {
      content.append(el('div', {class: 'section', id: 'stale'},
        el('h2', {text: 'Stale catalogues'}),
        lede('Discovery of these upstreams failed. Their reviewed catalogue is kept, but nothing in them can be ' +
             'granted or approved until discovery succeeds.'),
        table(['Namespace', ''], h.stale_namespaces.map(ns => el('tr', {},
          el('td', {class: 'strong', text: ns}),
          el('td', {class: 'actions'}, registryMode(ctx) && can(ctx, 'write')
            ? el('button', {class: 'btn btn-ghost', text: 'Retry discovery', 'data-refresh': ns,
                            onclick: () => refreshUpstream(ctx, ns)}) : null))))));
    }

    content.append(clients === null || upstreams === null || grants === null
      ? el('div', {class: 'section', id: 'map'}, el('h2', {text: 'Interaction map'}), unavailable('the interaction map'))
      : interactionMap(ctx, cls, ups, allGrants, capsBy));

    const pendingRows = entries.map(p => el('div', {class: 'list-row'},
      glyph(p.state === 'suspended' ? 'suspended' : 'needs'),
      el('div', {class: 'main'}, el('b', {text: p.capability}),
        el('span', {text: `${p.client} · ${p.state} · ${p.reason || 'authority changed'}`})),
      el('button', {class: 'btn btn-secondary', text: 'Review', onclick: go('approvals')})));
    const auditRows = ((audit && audit.events) || []).map(e => {
      const a = auditFacts(e);
      return el('div', {class: 'audit-row'}, el('span', {class: 't', text: timeOf(e.at)}), glyph(a.state),
        el('span', {class: 'line'}, el('b', {text: e.kind}), ` · ${a.actor} → ${a.target}`));
    });
    content.append(el('div', {class: 'pair'},
      el('div', {class: 'section'}, el('div', {class: 'list-head'}, el('h2', {text: 'Awaiting review'}),
        el('button', {class: 'btn btn-ghost', text: 'All approvals →', onclick: go('approvals')})),
        el('div', {class: 'list', id: 'awaiting'}, pending === null ? unavailable('the pending approvals')
          : !pending.available ? el('div', {class: 'empty', text: 'Not available until a configuration has been applied.'})
          : pendingRows.length ? pendingRows : el('div', {class: 'empty', text: 'Nothing to review.'}))),
      el('div', {class: 'section'}, el('div', {class: 'list-head'}, el('h2', {text: 'Recent audit'}),
        el('button', {class: 'btn btn-ghost', text: 'Full log →', onclick: go('audit')})),
        el('div', {class: 'list', id: 'recent-audit'}, audit === null ? unavailable('the recent audit events')
          : auditRows.length ? auditRows : el('div', {class: 'empty', text: 'No events yet.'})))));

    if (h && h.configuration_mode === 'file' && can(ctx, 'migrate')) content.append(migrateCard(ctx));
  };

  const SVG = 'http://www.w3.org/2000/svg';

  function links(ys, height, flip, classes) {
    const svg = document.createElementNS(SVG, 'svg');
    svg.setAttribute('viewBox', `0 0 100 ${height}`);
    svg.setAttribute('preserveAspectRatio', 'none');
    svg.setAttribute('class', 'links');
    svg.setAttribute('height', String(height));
    svg.setAttribute('aria-hidden', 'true');
    ys.forEach((y, i) => {
      const [x0, y0, x1, y1] = flip ? [0, height / 2, 100, y] : [0, y, 100, height / 2];
      const path = document.createElementNS(SVG, 'path');
      path.setAttribute('d', `M${x0} ${y0} C50 ${y0} 50 ${y1} ${x1} ${y1}`);
      path.setAttribute('class', `link link-${classes[i]}`);
      path.setAttribute('vector-effect', 'non-scaling-stroke');
      svg.append(path);
    });
    return svg;
  }

  function interactionMap(ctx, cls, ups, grants, capsBy) {
    const h = ctx.session.health;
    const shownClients = cls.slice(0, MAP_NODES), shownUps = ups.slice(0, MAP_NODES);
    const rows = Math.max(shownClients.length, shownUps.length, 6);
    const height = rows * 52 - 8;
    const facts = el('div', {class: 'selected', id: 'map-selected'});
    const nodes = [];
    const pick = (key) => () => {
      if (!live(ctx)) return;
      selected = key;
      for (const n of nodes) n.classList.toggle('sel', n.dataset.key === key);
      fill();
    };
    const node = (key, state, title, meta, proto) => {
      const b = el('button', {class: `node${state === 'off' ? ' off' : ''}${selected === key ? ' sel' : ''}`,
                              'data-key': key, onclick: pick(key)},
        glyph(state), el('span', {class: 'body'}, el('span', {class: 'id', text: title}), el('span', {class: 'meta', text: meta})),
        proto ? el('span', {class: 'proto', text: proto}) : null);
      nodes.push(b);
      return b;
    };
    const cStates = shownClients.map(c => clientState(c, grants));
    const uStates = shownUps.map(u => upstreamState(u, grants));
    const lineClass = (st, key) => (selected === key ? 'sel' : st);
    const clientNodes = shownClients.map((c, i) => node(`c:${c.id}`, cStates[i], c.id,
      `${clientAccess(c, grants).label} · ${principalGrants(grants, c.id).filter(g => g.state === 'active' && g.target_kind === 'capability').length} held`));
    const upNodes = shownUps.map((u, i) => node(`u:${u.namespace}`, uStates[i], u.namespace,
      `r${u.revision} · ${capsText(capsBy, u.namespace)} · ${UP_LABEL[uStates[i]]}`, 'mcp'));
    const core = el('div', {class: 'core'},
      el('div', {class: 'core-head'}, el('b', {text: 'OmniLink core'}), el('span', {text: 'MCP front'})),
      [['Identity', 'per-client bearer', true], ['Policy', h ? `rev ${h.policy_revision}` : '—', true],
       ['Audit', 'sanitized', true], ['Task ledger', 'core', true], ['Registry', 'SQLite', true],
       ['Guardrails', '5a · planned', false]].map(([label, meta, on]) =>
        el('div', {class: `core-row${on ? '' : ' planned'}`}, el('b', {text: label}), el('span', {text: meta}))));
    core.style.height = `${height}px`;            // CSSOM, not an inline style attribute (CSP)
    const fill = () => {
      clear(facts);
      let title = 'Nothing selected', list = [['Select', 'a client or an upstream on the map']];
      if (selected && selected.startsWith('c:')) {
        const c = cls.find(x => `c:${x.id}` === selected);
        if (c) {
          const mine = principalGrants(grants, c.id);
          title = c.id;
          list = [['State', clientAccess(c, grants).label],
                  ['Held', String(mine.filter(g => g.state === 'active').length)],
                  ['Suspended', String(mine.filter(g => g.state === 'suspended').length)],
                  ['Expiry', c.expires_at || 'never']];
        }
      } else if (selected && selected.startsWith('u:')) {
        const u = ups.find(x => `u:${x.namespace}` === selected);
        if (u) {
          title = `mcp:${u.namespace}`;
          list = [['Discovery', UP_LABEL[upstreamState(u, grants)]], ['Authority', `${short(u.id)} · r${u.revision}`],
                  ['Transport', u.transport || '?'],
                  ['Grants suspended', String(grants.filter(g => g.state === 'suspended' && touches(g, u.namespace)).length)]];
        }
      }
      facts.append(el('div', {}, el('span', {class: 'kicker accent', text: 'Selected'}), el('span', {class: 'title', text: title})),
        ...list.map(([k, v]) => el('div', {}, el('span', {class: 'kicker', text: k}), el('span', {class: 'fact', text: v}))));
    };
    fill();
    const legend = el('div', {class: 'legend'}, ['held', 'suspended', 'needs', 'revoked', 'stale', 'idle'].map(k =>
      el('span', {}, glyph(k), STATE_LABEL[k])));
    const more = (n, what) => (n > 0 ? el('div', {class: 'more', text: `+${n} more ${what}`}) : null);
    return el('div', {class: 'section', id: 'map'},
      el('div', {class: 'map-head'}, el('h2', {text: 'Interaction map'}), legend),
      el('div', {class: 'map-scroll'}, el('div', {class: 'map'},
        el('div', {class: 'nodes'}, clientNodes, clientNodes.length ? null : el('div', {class: 'empty', text: 'No clients.'}),
           more(cls.length - shownClients.length, 'clients')),
        links(shownClients.map((_, i) => i * 52 + 22), height, false, cStates.map((st, i) => lineClass(st, `c:${shownClients[i].id}`))),
        core,
        links(shownUps.map((_, i) => i * 52 + 22), height, true, uStates.map((st, i) => lineClass(st, `u:${shownUps[i].namespace}`))),
        el('div', {class: 'nodes'}, upNodes, upNodes.length ? null : el('div', {class: 'empty', text: 'No upstreams.'}),
           more(ups.length - shownUps.length, 'upstreams')),
        el('div', {class: 'map-caption left', text: 'Principals · bearer token per client'}),
        el('div', {class: 'map-caption', text: 'Routes and governs · never executes'}),
        el('div', {class: 'lanes'}, [['A2A', '4b'], ['REST', '4c · OpenAPI'], ['gRPC', '4d']].map(([label, ms]) =>
          el('div', {class: 'lane'}, el('b', {text: label}), el('span', {text: ms})))))),
      facts);
  }

  function migrateCard(ctx) {
    const input = el('input', {id: 'migrate-confirm', class: 'input', autocomplete: 'off', placeholder: 'type MIGRATE'});
    return panel('Move to registry mode',
      lede('The configuration file is synced one last time, a verified backup is written next to the database, and the ' +
           'registry becomes the only source of truth. This cannot be undone: the file is never read again and ' +
           'changes are made here or through the API.'),
      el('form', {class: 'inline', autocomplete: 'off', onsubmit: async (event) => {
        event.preventDefault();
        if (input.value !== 'MIGRATE') {
          notify('Type MIGRATE to confirm.', false);
          return;
        }
        const data = await change(ctx, 'POST', '/migrate', {});
        if (data) {
          notify(data.migrated ? `Registry mode. Verified backup: ${data.backup}` : 'Already in registry mode.', true);
          await render();
        }
      }}, input, el('button', {type: 'submit', class: 'btn btn-primary', id: 'migrate', text: 'Migrate'})));
  }

  // -- clients -------------------------------------------------------------------------------

  function secretCard(client, secret) {
    const value = el('pre', {id: 'new-token', text: secret});
    const box = el('section', {class: 'panel secret', id: 'secret-card'},
      el('h2', {text: `New token for ${client}`}),
      el('p', {text: 'Store it now. It is shown only once, and only its hash is kept.'}),
      value,
      el('div', {}, el('button', {class: 'btn btn-primary', id: 'dismiss-token', text: 'I have stored it',
                                  onclick: () => { value.textContent = ''; box.remove(); }})));
    return box;
  }

  // A client token returned by a change: shown by the next render, only if the session
  // that made the change is still current then.
  async function revealAfter(ctx, data) {
    pendingSecret = {session: ctx.session, client: data.id, secret: data.token};
    await render();
    if (pendingSecret !== null && pendingSecret.session !== session) pendingSecret = null;
  }

  function expiryForm(ctx, client) {
    const input = el('input', {type: 'datetime-local', 'aria-label': `Expiry of ${client}`});
    return el('form', {class: 'inline', autocomplete: 'off', onsubmit: async (event) => {
      event.preventDefault();
      // datetime-local is local time; it is sent with an explicit offset (UTC).
      const expires = input.value ? new Date(input.value).toISOString() : null;
      const data = await change(ctx, 'PUT', `/clients/${encodeURIComponent(client)}/expiry`, {expires_at: expires},
        expires ? `Set the expiry of ${client}.` : `Cleared the expiry of ${client}.`);
      if (data) await render();
    }}, input, el('button', {type: 'submit', class: 'btn btn-ghost', text: 'Set expiry'}));
  }

  // The display name is a label; the id under it stays the client's identity.
  function renameButton(ctx, client) {
    return el('button', {class: 'btn btn-ghost', text: 'Rename', 'data-action': 'rename', onclick: async () => {
      if (!live(ctx) || changing()) return;
      const typed = window.prompt(`Display name for ${client.id} (empty to clear it). The client id does not change.`,
                                  client.display_name || '');
      if (typed === null) return;
      const name = typed.trim() || null;
      const data = await change(ctx, 'PUT', `/clients/${encodeURIComponent(client.id)}/display-name`, {display_name: name},
        name ? `${client.id} is now shown as “${name}”.` : `Cleared the display name of ${client.id}.`);
      if (data) await render();
    }});
  }

  VIEW_BUILDERS.clients = async (ctx, content) => {
    const [clients, grants] = await load(ctx, '/clients', '/grants');
    if (clients === null) {
      content.append(unavailable('the clients'));
      return;
    }
    const allGrants = grants || [];
    const editable = registryMode(ctx);
    const write = editable && can(ctx, 'write');
    content.append(el('div', {class: 'row-between'},
      el('span', {class: 'lede', text: 'Clients are data-plane principals. Their tokens are shown once at creation or ' +
        'rotation; only the hash is kept. A display name is only a label: the client id under it never changes. ' +
        'Signed-in apps are named by the apps themselves.'})));
    const rows = (clients || []).map(c => {
      const mine = principalGrants(allGrants, c.id);
      const susp = mine.filter(g => g.state === 'suspended').length;
      const access = clientAccess(c, grants);
      return el('tr', {'data-client': c.id},
        el('td', {class: 'strong'}, c.display_name ? [el('div', {text: c.display_name}),
          el('div', {class: 'muted', text: c.id})] : el('div', {text: c.id})),
        el('td', {text: (c.apps || []).join(', ') || '—'}),
        stateCell(access.state, access.label),
        el('td', {text: grants === null ? '—' : String(mine.filter(g => g.state === 'active').length)}),
        el('td', {class: susp ? 'strong' : null, text: grants === null ? '—' : String(susp)}),
        el('td', {text: c.has_token ? 'set' : 'none'}),
        el('td', {text: c.expires_at || 'never'}),
        el('td', {class: 'actions'}, el('button', {class: 'btn btn-ghost', text: 'Permissions', 'data-open': c.id,
          onclick: () => showPermissions(ctx, c.id, clients)}), editable ? [
          can(ctx, 'write') ? renameButton(ctx, c) : null,
          can(ctx, 'write') ? el('button', {class: 'btn btn-ghost', text: 'Rotate', 'data-action': 'rotate', onclick: async () => {
            if (!live(ctx) || changing()) return;
            if (!window.confirm(`Rotate the token of ${c.id}? The current token stops working at once.`)) return;
            const data = await change(ctx, 'POST', `/clients/${encodeURIComponent(c.id)}/rotate`, {});
            if (data) await revealAfter(ctx, data);
          }}) : null,
          c.enabled && can(ctx, 'revoke') ? el('button', {class: 'btn btn-ghost', text: 'Disable', 'data-action': 'disable',
            onclick: async () => {
              const data = await change(ctx, 'POST', `/clients/${encodeURIComponent(c.id)}/disable`, {}, `Disabled ${c.id}.`);
              if (data) await render();
            }}) : null,
          !c.enabled && can(ctx, 'write') ? el('button', {class: 'btn btn-ghost', text: 'Enable', 'data-action': 'enable',
            onclick: async () => {
              const data = await change(ctx, 'POST', `/clients/${encodeURIComponent(c.id)}/enable`, {}, `Enabled ${c.id}.`);
              if (data) await render();
            }}) : null,
          can(ctx, 'write') ? expiryForm(ctx, c.id) : null,
        ] : null));
    });
    content.append(table(['Client', 'Signed-in apps', 'State', 'Grants held', 'Suspended', 'Token', 'Expiry', ''], rows));
    if (write) {
      const id = el('input', {id: 'new-client', class: 'input', autocomplete: 'off', placeholder: 'client id',
                              pattern: '[a-z][a-z0-9-]{0,63}'});
      content.append(panel('Add client',
        lede('The client gets a new token, shown once. It holds no grant until one is made.'),
        el('form', {class: 'inline', autocomplete: 'off', onsubmit: async (event) => {
          event.preventDefault();
          const data = await change(ctx, 'POST', '/clients', {id: id.value.trim()});
          if (data) await revealAfter(ctx, data);
        }}, id, el('button', {type: 'submit', class: 'btn btn-primary', text: 'Add client'}))));
    }
  };

  // -- upstreams -----------------------------------------------------------------------------

  async function refreshUpstream(ctx, namespace) {
    const data = await change(ctx, 'POST', `/upstreams/${encodeURIComponent(namespace)}/refresh`, {});
    if (data) {
      notify(data.catalogue_refreshed ? `Discovered ${namespace}.`
        : `Discovery of ${namespace} failed (${data.discovery_failed}).`, Boolean(data.catalogue_refreshed));
      await render();
    }
  }

  // A definition can name credential sources: the editor never autofills, and it is
  // cleared after a successful change, on sign-out and on navigation (re-render).
  function definitionEditor(id, label, onSubmit) {
    const area = el('textarea', {id, spellcheck: 'false', autocomplete: 'off', 'aria-label': label,
      placeholder: '{"namespace": "docs", "transport": "http", "url": "…"}'});
    return el('form', {class: 'section', autocomplete: 'off', onsubmit: async (event) => {
      event.preventDefault();
      let body;
      try {
        body = JSON.parse(area.value);
      } catch (_) {
        notify('The definition must be a JSON object.', false);
        return;
      }
      if (body === null || typeof body !== 'object' || Array.isArray(body)) {
        notify('The definition must be a JSON object.', false);
        return;
      }
      if (await onSubmit(body)) area.value = '';
    }}, area, el('div', {}, el('button', {type: 'submit', class: 'btn btn-primary', text: label})));
  }

  VIEW_BUILDERS.upstreams = async (ctx, content) => {
    const [upstreams, grants, caps] = await load(ctx, '/upstreams', '/grants', '/capabilities');
    if (upstreams === null) {
      content.append(unavailable('the upstreams'));
      return;
    }
    const capsBy = capabilityCounts(caps);
    const editable = registryMode(ctx) && can(ctx, 'write');
    content.append(lede('A material change to an upstream bumps its revision and suspends its grants for review. ' +
      'Destinations, commands and credentials are never returned: a change shows only as a new revision.'));
    const rows = (upstreams || []).map(u => {
      const st = upstreamState(u, grants);
      return el('tr', {'data-namespace': u.namespace},
        el('td', {class: 'strong', text: u.namespace}), el('td', {text: 'MCP'}), el('td', {text: u.transport || '?'}),
        el('td', {class: 'mono', title: u.id, text: short(u.id)}), el('td', {text: `r${u.revision}`}),
        el('td', {text: capsBy === null ? '—' : String(capsBy[u.namespace] || 0)}), stateCell(st, upstreamLabel(u, grants)),
        el('td', {text: u.has_credential ? 'set' : 'none'}),
        el('td', {class: 'actions'}, editable ? [
          el('button', {class: 'btn btn-ghost', text: 'Refresh', 'data-action': 'refresh', onclick: () => refreshUpstream(ctx, u.namespace)}),
          el('button', {class: 'btn btn-ghost', text: 'Replace', 'data-action': 'replace', onclick: () => replaceUpstream(ctx, u)}),
          el('button', {class: 'btn btn-ghost', text: 'Delete', 'data-action': 'delete', onclick: async () => {
            if (!live(ctx) || !window.confirm(`Delete upstream ${u.namespace}? Its grants stop working.`)) return;
            const data = await change(ctx, 'DELETE', `/upstreams/${encodeURIComponent(u.namespace)}`,
              {expected_upstream_id: u.id, expected_revision: u.revision}, `Deleted ${u.namespace}.`);
            if (data) await render();
          }}),
        ] : null));
    });
    content.append(table(['Namespace', 'Protocol', 'Transport', 'Upstream ID', 'Revision', 'Capabilities', 'Discovery',
                          'Credential', ''], rows));
    if (editable) {
      content.append(panel('Register upstream',
        lede('The definition uses the servers[] format of the configuration file. It is discovered at once; nothing ' +
             'in it is granted until an administrator grants it.'),
        definitionEditor('new-upstream', 'Register', async (body) => {
          const data = await change(ctx, 'POST', '/upstreams', body);
          if (!data) return false;
          notify(data.catalogue_refreshed ? `Registered and discovered ${data.namespace}.`
            : `Registered ${data.namespace}; discovery failed (${data.discovery_failed}).`, Boolean(data.catalogue_refreshed));
          await render();
          return true;
        })));
    }
  };

  function replaceUpstream(ctx, upstream) {
    if (!live(ctx)) return;
    const existing = document.getElementById('replace-card');
    if (existing) existing.remove();
    const box = panel(`Replace ${upstream.namespace} (revision ${upstream.revision})`,
      lede('Enter the complete new definition. The change is applied only if the upstream is still exactly the one ' +
           'listed (the same ID and revision); otherwise it is refused and you can reload. A changed destination or ' +
           'credential suspends the grants bound to it until they are approved again.'),
      definitionEditor('replace-upstream', 'Replace', async (body) => {
        const data = await change(ctx, 'PUT', `/upstreams/${encodeURIComponent(upstream.namespace)}`,
          {...body, expected_upstream_id: upstream.id, expected_revision: upstream.revision});
        if (!data) return false;
        notify(`Replaced ${upstream.namespace}: revision ${data.revision}` +
          (data.catalogue_refreshed ? ', discovered.' : `, discovery failed (${data.discovery_failed}).`),
          Boolean(data.catalogue_refreshed));
        await render();
        return true;
      }));
    box.id = 'replace-card';
    main().append(box);
  }

  // -- capabilities --------------------------------------------------------------------------

  function grantForm(ctx, capability, authority, clients) {
    if (!registryMode(ctx) || !can(ctx, 'approve') || !authority) return null;
    const select = el('select', {'aria-label': 'Client', class: 'grant-client'},
      clients.map(id => el('option', {value: id, text: id})));
    return el('form', {class: 'inline', autocomplete: 'off', onsubmit: async (event) => {
      event.preventDefault();
      const data = await change(ctx, 'POST', '/grants', {client: select.value, capability, authority},
        `Granted ${capability} to ${select.value}.`);
      if (data) await render();
    }}, select, el('button', {type: 'submit', class: 'btn btn-secondary', text: 'Grant'}));
  }

  function authorityText(a) {
    return a ? `upstream ${a.upstream_id}, upstream revision ${a.upstream_revision}, capability revision ` +
      `${a.capability_revision}, activation ${a.activation}` : 'none';
  }

  function sameAuthority(a, b) {
    return Boolean(a && b) && ['upstream_id', 'upstream_revision', 'capability_revision', 'activation']
      .every(k => a[k] === b[k]);
  }

  VIEW_BUILDERS.capabilities = async (ctx, content) => {
    const granting = registryMode(ctx) && can(ctx, 'approve');
    const [caps, grants, clients] = await load(ctx, '/capabilities', '/grants', '/clients');
    if (caps === null) {
      content.append(unavailable('the capabilities'));
      return;
    }
    const ids = granting ? (clients || []).map(c => c.id) : [];
    const stale = new Set(ctx.session.health ? ctx.session.health.stale_namespaces : []);
    const allGrants = grants || [];
    content.append(lede('Protocol-qualified IDs with content-hash revisions. Newly discovered tools stay unauthorized ' +
      'until granted. A grant binds to the authority shown (upstream revision, capability revision, activation) and ' +
      'is refused if it changed; granting from a metadata review binds it to exactly what was reviewed and is preferred. ' +
      'Raw upstream metadata is admin-only and labelled untrusted.'));
    const rows = (caps || []).map(c => {
      const ns = namespaceOf(c.capability_id);
      // Recorded active allow grants on this capability (not effective access: the data
      // plane also checks the upstream grant, denies, the token and its expiry).
      const holders = grants === null ? null : new Set(allGrants.filter(g => g.state === 'active' && g.effect === 'allow' &&
        g.target_kind === 'capability' && g.target === c.capability_id).map(g => `${g.subject_kind}:${g.subject_id}`)).size;
      return el('tr', {'data-capability': c.capability_id},
        el('td', {class: 'strong', text: c.capability_id}), el('td', {text: ns}),
        el('td', {class: 'mono', title: c.revision, text: short(c.revision, 12)}),
        el('td', {text: stale.has(ns) ? 'stale catalogue' : c.authority ? `activation ${c.authority.activation}` : '—'}),
        el('td', {class: holders ? null : 'muted', text: holders === null ? 'grants unavailable'
          : holders ? `${holders} subject${holders > 1 ? 's' : ''}` : 'no allow grant recorded'}),
        el('td', {class: 'actions'},
          can(ctx, 'metadata.read') ? el('button', {class: 'btn btn-ghost', text: 'Review metadata', 'data-action': 'metadata',
                                                    onclick: () => showMetadata(ctx, c.capability_id, ids)}) : null,
          stale.has(ns) ? null : grantForm(ctx, c.capability_id, c.authority, ids)));
    });
    content.append(table(['Capability', 'Namespace', 'Revision', 'Activation', 'Allow grants recorded', ''], rows));
  };

  async function fetchMetadata(ctx, capabilityId) {
    const result = await api(ctx.session, 'GET', `/capabilities/metadata?id=${encodeURIComponent(capabilityId)}`);
    if (!result.ok) {
      if (live(ctx)) notify(failure(result), false);
      return null;
    }
    return result.data;
  }

  function metadataBlock(m) {
    return [
      el('div', {class: 'untrusted', text: 'Untrusted upstream content. It is shown exactly as the upstream ' +
        'published it, as text, and may contain anything the upstream holds, including instructions or secrets.'}),
      el('pre', {id: 'metadata', text: JSON.stringify(m.untrusted_upstream_metadata, null, 2)}),
      el('p', {class: 'muted', id: 'metadata-authority', text: `Authority: ${authorityText(m.authority)}`}),
    ];
  }

  function placeCard(ctx, id, box) {
    if (!live(ctx)) return false;               // a newer render or session took over
    const existing = document.getElementById(id);
    if (existing) existing.remove();
    box.id = id;
    main().prepend(box);
    return true;
  }

  async function showMetadata(ctx, capabilityId, clients) {
    let m;
    try {
      m = await fetchMetadata(ctx, capabilityId);
    } catch (_) {
      return;
    }
    if (m === null) return;
    placeCard(ctx, 'metadata-card', panel(`Metadata: ${m.capability_id}`, ...metadataBlock(m),
      el('p', {class: 'muted', text: 'Granting from here binds the grant to exactly the metadata shown above.'}),
      grantForm(ctx, m.capability_id, m.authority, clients)));
  }

  // -- grants --------------------------------------------------------------------------------

  let grantFilter = 'all';

  VIEW_BUILDERS.grants = async (ctx, content) => {
    const subject = el('input', {id: 'grant-subject', class: 'input', autocomplete: 'off', placeholder: 'client (optional)'});
    const body = el('div', {id: 'grant-list', class: 'section'});
    let filterEpoch = 0;
    const seg = el('div', {class: 'seg', role: 'radiogroup', 'aria-label': 'Grant state'});
    let grants = [];
    const draw = () => {
      const editable = registryMode(ctx);
      const counts = {all: grants.length, held: 0, suspended: 0, revoked: 0};
      for (const g of grants) counts[grantState(g)] += 1;
      clear(seg).append(...['all', 'held', 'suspended', 'revoked'].map(k => el('label', {class: 'seg-opt'},
        el('input', {type: 'radio', name: 'grant-filter', value: k, checked: grantFilter === k ? 'checked' : null,
                     onchange: () => { grantFilter = k; draw(); }}),
        k === 'all' ? null : glyph(k), `${k === 'all' ? 'All' : STATE_LABEL[k]} · ${counts[k]}`)));
      const rows = grants.filter(g => grantFilter === 'all' || grantState(g) === grantFilter).map(g => {
        const st = grantState(g);
        const bound = g.target_kind === 'capability'
          ? `r${g.upstream_revision} · ${short(g.capability_revision)} · activation ${g.capability_activation}`
          : `${short(g.upstream_id)} r${g.upstream_revision}`;
        return el('tr', {'data-grant': String(g.id), class: st === 'revoked' ? 'dim' : null},
          el('td', {text: `#${g.id}`}), el('td', {class: 'strong', text: `${g.subject_id}`}),
          el('td', {text: `${g.target_kind}${g.effect === 'deny' ? ' (deny)' : ''}`}), el('td', {text: g.target}),
          stateCell(st), el('td', {class: 'muted', text: bound}),
          el('td', {class: 'muted', text: g.suspended_reason || ''}),
          el('td', {class: 'actions'}, editable && g.state !== 'revoked' ? [
            can(ctx, 'revoke') ? el('button', {class: 'btn btn-ghost', text: 'Revoke', 'data-action': 'revoke', onclick: async () => {
              if (!live(ctx) || !window.confirm(`Revoke grant ${g.id}?`)) return;
              const data = await change(ctx, 'DELETE', `/grants/${g.id}`, {}, `Revoked grant #${g.id}.`);
              if (data) await render();
            }}) : null,
            g.state === 'suspended' && can(ctx, 'approve') ? el('button', {class: 'btn btn-ghost', text: 'Reject',
              'data-action': 'reject', onclick: async () => {
                const data = await change(ctx, 'POST', `/grants/${g.id}/reject`, {}, `Recorded the rejection of grant #${g.id}.`);
                if (data) await render();
              }}) : null,
          ] : null));
      });
      clear(body).append(table(['ID', 'Principal', 'Kind', 'Target', 'State', 'Bound authority', 'Reason', ''], rows));
    };
    const loadGrants = async () => {
      const mine = ++filterEpoch;               // only the latest filter request is shown
      const params = new URLSearchParams();
      if (subject.value.trim()) params.set('subject', subject.value.trim());
      const query = params.toString();
      let result;
      try {
        result = await api(ctx.session, 'GET', `/grants${query ? `?${query}` : ''}`);
      } catch (_) {
        return;
      }
      if (mine !== filterEpoch || ctx.session !== session || (body.isConnected && !live(ctx))) return;
      body.setAttribute('data-filter', query);
      if (!result.ok) {
        clear(seg);
        clear(body).append(unavailable('the grants'));
        return;
      }
      grants = result.data;
      draw();
      body.setAttribute('data-filter', query);
    };
    content.append(el('div', {class: 'row-between'}, seg,
      el('form', {class: 'inline', autocomplete: 'off', onsubmit: async (event) => { event.preventDefault(); await loadGrants(); }},
        subject, el('button', {type: 'submit', class: 'btn btn-secondary', id: 'grant-filter', text: 'Filter'}))),
      el('span', {class: 'muted', text: 'Grants bind to exact authority: upstream ID and revision, capability revision, activation.'}),
      body);
    await loadGrants();
  };

  // -- approvals -----------------------------------------------------------------------------

  VIEW_BUILDERS.approvals = async (ctx, content) => {
    const [pending, held] = await load(ctx, '/pending', '/vault/approvals');
    content.append(heldPanel(ctx, held));
    if (pending === null) {
      content.append(unavailable('the pending approvals'));
      return;
    }
    const data = pending;
    const ready = Boolean(ctx.session.health && ctx.session.health.ready);
    content.append(lede('A sync never re-approves. Each entry carries a review token: a digest of the principal, the ' +
      'capability and the full authority being bound. Review shows the capability\'s current metadata and offers ' +
      'approval only if it is exactly the authority listed; an approval re-binds existing suspended grants and creates nothing.'));
    if (!data.available) {
      content.append(el('div', {class: 'empty', text: 'Not available until a configuration has been applied.'}));
      return;
    }
    const rows = data.entries.map(p => el('div', {class: 'approval', 'data-pending': `${p.client} ${p.capability}`},
      el('div', {class: 'who'}, glyph(p.state === 'suspended' ? 'suspended' : 'needs'),
        el('div', {}, el('div', {class: 'cap', text: p.capability}), el('div', {class: 'for', text: `for ${p.client}`}))),
      el('div', {class: 'fact'}, el('span', {class: 'kicker', text: 'State'}),
        el('span', {class: 'v accent', text: p.stale ? `${p.state} · stale catalogue` : p.state})),
      el('div', {class: 'fact'}, el('span', {class: 'kicker', text: 'Authority'}),
        el('span', {class: 'v mono', text: `upstream r${p.upstream_revision} · cap ${short(p.revision, 12)} · activation ${p.authority ? p.authority.activation : '—'}`})),
      el('div', {class: 'fact'}, el('span', {class: 'kicker', text: 'Re-binds'}),
        el('span', {class: 'v', text: p.grant_ids.length ? p.grant_ids.map(n => `#${n}`).join(', ') : 'none'})),
      can(ctx, 'metadata.read')
        ? el('button', {class: 'btn btn-primary', text: 'Review →', 'data-action': 'review', disabled: p.stale || !ready,
                        title: p.stale ? 'Discovery of this upstream failed; retry it first.' : null,
                        onclick: () => reviewPending(ctx, p)}) : null));
    content.append(el('div', {class: 'list'}, rows.length ? rows
      : el('div', {class: 'empty', text: 'Nothing to review. Every grant is bound to current authority.'})));
  };

  function closeDialog() {
    clear(document.getElementById('dialog-root'));
  }

  const HELD_OPERATION = {write: 'Write', delete: 'Delete', read: 'Read', list: 'List', meta: 'Metadata'};

  // Held vault operations (5c.4): approving releases exactly the operation shown (its
  // review token), once; the principal retries it. A held write is bound to its value,
  // which is never shown here.
  function heldPanel(ctx, held) {
    if (held === null) return panel('Vault operations', unavailable('the held vault operations'));
    const allowed = registryMode(ctx) && can(ctx, 'approve');
    const blocked = allowed ? null : registryMode(ctx) ? 'The approve permission is not held: the API would refuse it.'
      : 'File mode: decide offline with omnilink-admin vault-approve ID --review TOKEN, or vault-deny ID.';
    const decide = (e, decision) => async () => {
      const what = `${HELD_OPERATION[e.operation] || e.operation} ${e.target} for ${e.principal}`;
      if (!live(ctx) || !window.confirm(decision === 'approve'
        ? `Approve ${what}? It runs once, when ${e.principal} retries it.` : `Deny ${what}?`)) return;
      const body = decision === 'approve' ? {id: e.id, decision, review: e.review} : {id: e.id, decision};
      const done = await change(ctx, 'POST', '/vault/approvals/decide', body,
        decision === 'approve' ? `Approved ${what}: it runs once, on retry.` : `Denied ${what}.`);
      if (done) await render();
    };
    const rows = held.entries.map(e => el('tr', {'data-held': e.id},
      el('td', {class: 'strong', text: e.principal}),
      el('td', {text: HELD_OPERATION[e.operation] || e.operation}),
      el('td', {class: 'mono', text: e.target}),
      el('td', {text: e.cas === null || e.cas === undefined ? '—' : `version ${e.cas}`}),
      el('td', {text: `${e.interface} · ${e.route}`}),
      el('td', {text: `${timeOf(e.created_at)} → ${timeOf(e.expires_at)}`}),
      el('td', {class: 'mono', text: short(e.review, 12)}),
      el('td', {},
        el('button', {class: 'btn btn-primary', 'data-action': 'approve', text: 'Approve', disabled: Boolean(blocked),
                      title: blocked, onclick: decide(e, 'approve')}),
        el('button', {class: 'btn btn-secondary', 'data-action': 'deny', text: 'Deny', disabled: Boolean(blocked),
                      title: blocked, onclick: decide(e, 'deny')}))));
    return panel('Vault operations',
      el('span', {class: 'muted', text: 'Operations a grant holds for the owner. Approving binds to the review token ' +
        'shown (the principal, operation, target, version and times) and releases the operation once, after every ' +
        'other check; a held write also only runs with the value it was held with. Held entries expire after 24 hours.'}),
      el('div', {id: 'vault-held'}, table(['Principal', 'Operation', 'Target', 'Expects', 'Via', 'Held → expires',
                                           'Review', ''], rows, 'No vault operation is held.')));
  }

  async function reviewPending(ctx, p) {
    let m, before;
    try {
      [m, before] = await Promise.all([fetchMetadata(ctx, p.capability),
        api(ctx.session, 'GET', `/grants?subject=${encodeURIComponent(p.client)}&state=suspended`)]);
    } catch (_) {
      return;
    }
    if (m === null || !live(ctx)) return;
    if (!sameAuthority(m.authority, p.authority)) {
      notify('The capability changed since this list was loaded: its current metadata is not the authority ' +
        'pending approval. The list has been reloaded; review it again.', false);
      await render();
      return;
    }
    const a = p.authority;
    // Each re-bound grant with the authority it was approved against, as recorded. A
    // history that could not be read is said to be unknown, never "unchanged".
    const records = before.ok ? before.data : null;
    const previous = p.grant_ids.map(id => {
      const g = records === null ? undefined : records.find(r => r.id === id);
      const head = g ? `#${id} · ${g.target_kind} ${g.target}` : `#${id}`;
      let was;
      if (records === null) was = 'previous authority unknown (the grants could not be read)';
      else if (!g) was = 'previous authority unknown (no record of this grant was returned)';
      else if (g.target_kind === 'upstream') was = `was upstream ${g.upstream_id} r${g.upstream_revision}`;
      else was = `was upstream ${g.upstream_id} r${g.upstream_revision}, capability ${g.capability_revision}, ` +
                 `activation ${g.capability_activation}`;
      return el('li', {'data-grant': String(id)}, el('b', {text: head}), el('div', {class: 'mono', text: was}));
    });
    const allowed = registryMode(ctx) && can(ctx, 'approve');
    const blocked = !allowed ? (registryMode(ctx) ? 'The approve permission is not held: the API would refuse it.'
      : `File mode: approve offline with omnilink-admin approve ${p.client} ${p.capability} --review <token>.`) : null;
    const approve = el('button', {class: 'btn btn-primary', id: 'approve-reviewed', text: 'Approve with review token',
      disabled: Boolean(blocked), onclick: async () => {
        if (!live(ctx) || !window.confirm(`Approve ${p.capability} for ${p.client} at the authority shown?`)) return;
        const done = await change(ctx, 'POST', '/approvals', {client: p.client, capability: p.capability, review: p.review},
          `Approved ${p.capability} for ${p.client}.`);
        if (done) await render();
      }});
    const reject = el('button', {class: 'btn btn-secondary', id: 'reject-reviewed', text: 'Reject',
      disabled: Boolean(blocked) || !p.grant_ids.length, onclick: async () => {
        if (!live(ctx) || !window.confirm(`Record the rejection of grants ${p.grant_ids.map(n => `#${n}`).join(', ')}? ` +
          'Each grant is rejected by its own request: this is not atomic.')) return;
        const result = await changeBatch(ctx, p.grant_ids.map(id => ({
          method: 'POST', path: `/grants/${id}/reject`, body: {}, label: `#${id}`})));
        if (result === null) return;
        if (result.stopped) {
          notify(`Partly done (not atomic). Rejected: ${result.done.join(', ') || 'none'}. Stopped at ${result.stopped}.` +
            (result.notAttempted.length ? ` Not attempted: ${result.notAttempted.join(', ')}.` : ''), false);
        } else {
          notify(`Rejected ${result.done.join(', ')} for ${p.client}; the grants stay suspended.`, true);
        }
        await render();
      }});
    if (!live(ctx)) return;
    const dialog = el('div', {class: 'backdrop', onclick: (event) => { if (event.target === event.currentTarget) closeDialog(); }},
      el('div', {class: 'dialog', id: 'review-card', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'review-title'},
        el('div', {class: 'kicker', text: `${p.state} · ${p.reason || 'authority changed'}`}),
        el('div', {class: 'dialog-title', id: 'review-title', text: p.capability}),
        el('div', {}, 'for principal ', el('b', {text: p.client})),
        el('div', {class: 'kicker', text: 'Authority this approval binds to'}),
        el('div', {class: 'facts', id: 'review-authority'},
          [['Upstream ID', a.upstream_id], ['Upstream revision', a.upstream_revision],
           ['Capability revision', a.capability_revision], ['Activation', a.activation],
           ['Review token', p.review]].map(([k, v]) => [el('div', {text: k}), el('div', {class: 'mono', text: String(v)})])),
        el('div', {class: 'kicker', text: 'Grants re-bound, each with its previous authority'}),
        p.grant_ids.length ? el('ul', {class: 'rebinds', id: 'review-grants'}, previous)
          : el('div', {class: 'muted', id: 'review-grants', text: 'none'}),
        ...metadataBlock(m),
        blocked ? el('div', {class: 'untrusted', text: blocked}) : null,
        el('div', {class: 'dialog-actions'},
          el('button', {class: 'btn btn-secondary', text: 'Cancel', onclick: closeDialog}), reject, approve)));
    quiet();                                    // an earlier notice does not belong to this review
    clear(document.getElementById('dialog-root')).append(dialog);
    approve.focus();
  }

  // -- audit and administrators --------------------------------------------------------------

  let auditBefore = 0;                          // newest first; 0 is the newest page
  let auditVault = false;                       // only OmniLink Vault events (5b.2)

  function timeOf(at) {
    const d = new Date(at);
    return Number.isNaN(d.getTime()) ? String(at).slice(11, 16) : d.toTimeString().slice(0, 5);
  }

  function auditFacts(e) {
    const d = e.detail || {};
    const actor = d.admin_id || e.principal_id || (e.kind.startsWith('admin.') ? 'administrator' : 'registry');
    const target = e.capability_id || d.target || d.namespace || d.path || d.action || '';
    const outcome = e.outcome || d.status || d.state || d.action || '';
    const state = /denied|auth_failed/.test(e.kind) || e.outcome === 'deny' ? 'stale'
      : /suspend/.test(e.kind) ? 'suspended' : /revoke/.test(e.kind) ? 'revoked' : 'held';
    return {actor, target: target || '—', outcome, state};
  }

  VIEW_BUILDERS.audit = async (ctx, content) => {
    const [data] = await load(ctx, `/audit?order=desc&limit=100${auditBefore ? `&before=${auditBefore}` : ''}` +
      (auditVault ? '&kind=vault' : ''));
    if (data === null) {
      content.append(unavailable('the audit events'));
      return;
    }
    const page = data;
    content.append(lede('Sanitized per-field export, newest first. Values that are not a known enumeration, integer or ' +
      'registry identifier are dropped; free-form reasons are never exported.'));
    const rows = page.events.map(e => {
      const a = auditFacts(e);
      return el('tr', {},
        el('td', {class: 'mono', title: e.at, text: `${String(e.at).slice(0, 10)} ${timeOf(e.at)}`}),
        el('td', {}, glyph(a.state)), el('td', {class: 'strong', text: e.kind}),
        el('td', {text: a.actor}), el('td', {text: a.target}), el('td', {text: a.outcome}),
        // The export's detail is already validated field by field (free text never leaves the API).
        el('td', {class: 'mono muted', text: Object.entries(e.detail || {}).map(([k, v]) => `${k}=${JSON.stringify(v)}`).join(' ')}),
        el('td', {class: 'muted', text: `#${e.id}`}));
    });
    content.append(el('form', {class: 'inline', onsubmit: (event) => event.preventDefault()},
      el('button', {type: 'button', class: 'btn btn-secondary', id: 'audit-vault', 'aria-pressed': String(auditVault),
                    text: auditVault ? 'All events' : 'Vault events only', onclick: async () => {
                      if (!live(ctx)) return;
                      auditVault = !auditVault;
                      auditBefore = 0;
                      await render();
                    }}),
      el('button', {type: 'button', class: 'btn btn-secondary', id: 'audit-newest', text: 'Newest', disabled: !auditBefore,
                    onclick: async () => { if (!live(ctx)) return; auditBefore = 0; await render(); }}),
      el('button', {type: 'button', class: 'btn btn-secondary', id: 'audit-next', text: 'Older →',
                    disabled: page.events.length < 100, onclick: async () => {
                      if (!live(ctx)) return;
                      auditBefore = page.next;
                      await render();
                    }})),
      table(['Time', '', 'Event', 'Actor', 'Target', 'Outcome', 'Detail', 'ID'], rows, 'No events.'));
  };

  // OAuth access (4a): who can reach OmniLink through its authorization server. A
  // grant binds a client either to a principal (the MCP data plane) or to an
  // administrator (the management API). Client names and redirect URIs are what the
  // client registered: untrusted text, shown as text. Revocation is final and ends
  // every token of the grant; it is offered in both configuration modes.
  VIEW_BUILDERS.oauth = async (ctx, content) => {
    const [grants, clients] = await load(ctx, '/oauth/grants', '/oauth/clients');
    content.append(lede('Clients approved with an administrator\'s passphrase and authenticator code. A grant ' +
      'acts as a principal on the MCP endpoint, or as an administrator on this API. Tokens are never shown.'));
    if (grants === null) {
      content.append(unavailable('the OAuth grants'));
    } else {
      const names = new Map((clients || []).map(c => [c.client_id, c.client_name]));
      const rows = grants.map(g => {
        const active = g.state === 'active';
        const name = names.get(g.client_id);
        return el('tr', {'data-oauth-grant': g.id, class: active ? null : 'dim'},
          el('td', {class: 'strong', text: name ? `${name}` : g.client_id}),
          el('td', {text: g.principal_id ? `principal ${g.principal_id}` : `administrator ${g.admin_id}`}),
          el('td', {text: (g.scopes || []).join(' ')}), el('td', {text: g.approved_by}),
          stateCell(active ? 'held' : 'revoked', active ? 'Active' : `Revoked${g.revoked_reason ? ` · ${g.revoked_reason}` : ''}`),
          el('td', {class: 'muted', text: g.created_at}),
          el('td', {class: 'actions'}, active && can(ctx, 'revoke') ? el('button', {class: 'btn btn-ghost',
            text: 'Revoke', 'data-action': 'revoke-oauth', onclick: async () => {
              if (!live(ctx) || !window.confirm('Revoke this OAuth grant and every token it issued?')) return;
              const data = await change(ctx, 'POST', `/oauth/grants/${g.id}/revoke`, {}, 'Revoked the OAuth grant.');
              if (data) await render();
            }}) : null));
      });
      content.append(table(['Client', 'Acts as', 'Scopes', 'Approved by', 'State', 'Created', ''], rows,
                           'No OAuth grants.'));
    }
    if (clients === null) content.append(unavailable('the OAuth clients'));
    else {
      content.append(el('div', {class: 'section'}, el('h2', {text: 'Registered clients'})));
      content.append(table(['Client', 'Name', 'Redirects', 'Registered'], clients.map(c => el('tr', {},
        el('td', {class: 'muted', text: c.client_id}), el('td', {text: c.client_name || '—'}),
        el('td', {text: (c.redirect_uris || []).join(' ')}), el('td', {class: 'muted', text: c.created_at}))),
        'No registered clients.'));
    }
  };

  // -- endpoints (7a) ------------------------------------------------------------------------

  // Where AI clients reach this gateway, and the upstream gateways it fronts. Read only:
  // every address here is already public, or on loopback.
  function addresses(rows) {
    return table(['', 'Address'], rows.filter(([, v]) => v).map(([k, v]) =>
      el('tr', {}, el('td', {class: 'strong', text: k}), el('td', {class: 'mono', text: v}))), 'None.');
  }

  VIEW_BUILDERS.endpoints = async (ctx, content) => {
    const [data] = await load(ctx, '/endpoints');
    if (data === null) {
      content.append(unavailable('the endpoints'));
      return;
    }
    content.append(lede('How AI clients reach OmniLink (incoming authentication, approved under OAuth access) and ' +
      'which upstream gateways it fronts. What OmniLink may do upstream for each principal is under Delegations.'));
    const p = data.public;
    if (p) {
      content.append(panel('Public endpoints',
        lede(p.public_host ? 'Served under the public name remote clients use.'
          : 'No public name is configured (--public-host): these addresses answer on this host only.'),
        addresses([['MCP', p.mcp], ['A2A', p.a2a], ['REST', p.rest],
                   ['Authorization server metadata', p.authorization_server_metadata],
                   ['Protected resource metadata', p.protected_resource_metadata],
                   ['Delegation callback', p.delegation_callback]])));
    } else {
      content.append(el('p', {class: 'callout', id: 'endpoints-no-oauth', text: 'No OAuth listener: remote clients ' +
        'cannot connect, and delegations can only be linked offline (omnilink-admin delegate). Start the gateway ' +
        'with --oauth-port, and --public-host for remote clients.'}));
    }
    const l = data.local;
    content.append(panel('Local listeners', lede('Loopback only: clients on this host, and this dashboard.'),
      addresses([['MCP', l.mcp], ['Management API', l.management], ['Dashboard', l.dashboard], ['gRPC', l.grpc]])));
    if (p) {
      content.append(panel('Connecting a client',
        el('ol', {class: 'steps'},
          el('li', {}, 'In the client, add a custom connector (a remote MCP server) with the address ',
            el('span', {class: 'mono', text: p.mcp}), '.'),
          el('li', {text: 'The client opens OmniLink\'s consent page: sign in as an administrator, choose the ' +
            'principal it acts as, and approve.'}),
          el('li', {text: 'Grant that principal its tools (Capabilities), and link its upstream delegations ' +
            '(Delegations).'}),
          el('li', {text: 'After grants change, refresh the client\'s tool list (in ChatGPT: Settings → Apps → the ' +
            'connector → Refresh tools).'})),
        lede('A client\'s redirect host must be allowed with --oauth-redirect-host; a hint preselects its principal ' +
             'on the consent page (--oauth-principal-hint).'),
        table(['Allowed redirect host', 'Principal preselected'], data.redirect_hosts.map(h => {
          const hint = data.principal_hints.find(x => x.host === h);
          return el('tr', {}, el('td', {class: 'mono', text: h}), el('td', {text: hint ? hint.principal : '—'}));
        }), 'Only loopback redirects are allowed.')));
    }
    content.append(el('div', {class: 'section'}, el('h2', {text: 'Upstream gateways'})));
    content.append(table(['Upstream', 'Kind', 'Public resource', 'Revision', 'Active delegations', ''],
      data.upstream_gateways.map(g => el('tr', {'data-gateway': g.namespace},
        el('td', {class: 'strong', text: g.namespace}),
        el('td', {text: g.kind === 'contextbridge' ? 'ContextBridge' : g.kind}),
        el('td', {class: 'mono', text: g.resource || '—'}), el('td', {text: `r${g.revision}`}),
        el('td', {text: String(g.active_delegations)}),
        el('td', {class: 'actions'}, el('button', {class: 'btn btn-ghost', text: 'Manage delegations →',
                                                   onclick: go('delegations')})))),
      'OmniLink fronts no upstream gateway.'));
  };

  // -- delegations (7a) ----------------------------------------------------------------------

  // What OmniLink may do upstream for each principal. A link is completed only by the
  // upstream owner's consent (passphrase and authenticator code there); this page can
  // start one, never complete it. Nothing here is a secret: the approval address is
  // shown to the administrator who started the link and kept nowhere.
  const DELEGATION_LABEL = {active: 'Active', unreachable: 'Unreachable', outdated: 'Outdated', broken: 'Broken',
                            revoked: 'Revoked', revoked_upstream: 'Revoked upstream', not_linked: 'Not linked'};
  const DELEGATION_GLYPH = {active: 'held', unreachable: 'stale', outdated: 'suspended', broken: 'stale',
                            revoked: 'revoked', revoked_upstream: 'revoked', not_linked: 'idle'};
  const REMEDIATION = {
    unreachable: 'The upstream could not be reached at the last refresh. Check that it runs and that OmniLink ' +
      'reaches it, then check again; the delegation is kept.',
    outdated: 'The upstream changed since this was approved. Link again to re-approve it for the current revision.',
    broken: 'Its token file is missing or damaged. Link again; the new delegation replaces it.',
    revoked: 'Revoked in OmniLink. Link again if this principal still needs the upstream.',
    revoked_upstream: 'The upstream no longer accepts it: its owner revoked it there, or it expired. Link again and ' +
      'approve in the upstream\'s consent.',
    not_linked: 'Not linked: this principal cannot use the upstream\'s tools.',
  };
  const STATIC_REMEDIATION = {
    outdated: 'The upstream changed. Set the credential again offline (omnilink-admin set-credential … --stdin).',
    revoked: 'Revoked. Set a new credential offline (omnilink-admin set-credential … --stdin).',
    not_linked: 'Not set. Set it offline: omnilink-admin set-credential <principal> <namespace> --stdin.',
  };
  const REASON_LABEL = {replaced: 'replaced by a newer link', administrator: 'revoked by an administrator',
                        revoked_upstream: 'refused by the upstream', other: 'revoked'};
  const CHECK_TEXT = {ok: 'the upstream still honours it.', unreachable: 'the upstream could not be reached; the ' +
    'delegation is kept.', revoked_upstream: 'the upstream no longer accepts it, so it is revoked here too. Link again.',
    broken: 'its token file is missing or damaged. Link again.', outdated: 'it was approved for an earlier upstream ' +
    'revision. Link again.'};
  const REQUEST_TEXT = {pending: 'Waiting for the owner\'s approval in the upstream…',
    completing: 'Approved in the upstream; completing the link…', connected: 'Connected.',
    refused: 'Not approved in the upstream. Nothing was granted.',
    failed: 'It could not be completed. Nothing was granted; start it again.',
    expired: 'It expired before it was approved. Nothing was granted.',
    superseded: 'A newer request replaced it.', unknown: 'Unknown or expired.'};
  // ContextBridge's scopes; its owner decides at consent which of the requested ones it allows.
  // Its administrative scopes (admin:write, logs:read, logs:security, registry:read, diagnostics:crash) are left
  // out on purpose: they are first requested offline, with omnilink-admin delegate --scope.
  const SCOPES = ['computer:read', 'computer:write', 'computer:execute', 'computer:process', 'desktop:observe',
                  'desktop:app_capture', 'desktop:consent_request', 'desktop:lock', 'browser:observe', 'browser:act',
                  'media:discover'];

  function at(value) {
    return value ? `${String(value).slice(0, 10)} ${timeOf(value)}` : '—';
  }

  VIEW_BUILDERS.delegations = async (ctx, content) => {
    const [data] = await load(ctx, '/delegations');
    if (data === null) {
      content.append(unavailable('the delegations'));
      return;
    }
    content.append(lede('What OmniLink may do upstream for each principal: its own authorization, approved by the ' +
      'upstream\'s owner. This is separate from OAuth access, which decides which AI client acts as which principal ' +
      'here. A delegation grants no tool: grants still decide what a principal may call.'));
    const linking = data.linking;
    if (!linking.available) {
      content.append(el('p', {class: 'callout', id: 'linking-unavailable', text: 'Linking from here needs the OAuth ' +
        'listener (--oauth-port), whose callback receives the upstream\'s answer. Until then, link offline with ' +
        'omnilink-admin delegate.'}));
    } else if (linking.local_only) {
      content.append(el('p', {class: 'callout', id: 'linking-local', text: 'No public name is configured, so the ' +
        'upstream answers on this host\'s loopback: approve from a browser on this host.'}));
    }
    content.append(el('p', {class: 'callout', text: 'Never delegate a device whose agent runs on OmniLink\'s own host ' +
      'with access to its database or omnilink-admin: a client that can run commands there can change OmniLink\'s own ' +
      'authorizations.'}));
    if (!data.upstreams.length) {
      content.append(el('p', {class: 'muted', id: 'no-delegation-upstreams',
                              text: 'No upstream takes a per-principal authorization.'}));
      return;
    }
    for (const up of data.upstreams) content.append(delegationPanel(ctx, up, linking));
  };

  function delegationPanel(ctx, up, linking) {
    const oauth = up.kind === 'oauth_delegation';
    const canLink = oauth && linking.available && can(ctx, 'approve');
    const box = panel(`${up.namespace} · ${oauth ? 'OAuth delegation' : 'static credential'} · revision ${up.revision}`,
      table(['Principal', 'State', 'Devices', 'Scopes approved', 'Last refresh', 'Token expires', 'Last check',
             'What to do', ''], up.entries.map(e => delegationRow(ctx, up, e, canLink)), 'No principals.'));
    box.dataset.upstream = up.namespace;
    if (up.pending.length) {
      box.append(el('h3', {text: 'Waiting for approval'}),
        table(['Principal', 'Devices', 'Scopes requested', 'Expires', 'Request'], up.pending.map(r =>
          el('tr', {'data-pending-link': r.request}, el('td', {class: 'strong', text: r.principal}),
            el('td', {text: r.devices.join(', ')}), el('td', {text: r.scopes.join(' ') || '—'}),
            el('td', {class: 'mono', text: at(r.expires_at)}), el('td', {class: 'mono muted', text: short(r.request)})))));
    }
    const history = up.entries.flatMap(e => e.history.map(h => ({principal: e.principal, ...h})))
      .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
    if (history.length) {
      box.append(el('h3', {text: 'History'}),
        table(['Principal', 'ID', 'State', 'Reason', 'Revision', 'Devices', 'Upstream client', 'Created', 'Updated'],
          history.map(h => el('tr', {class: h.state === 'active' ? null : 'dim', 'data-history': h.id},
            el('td', {class: 'strong', text: h.principal}), el('td', {class: 'mono', title: h.id, text: short(h.id)}),
            stateCell(h.state === 'active' ? 'held' : 'revoked', h.state === 'active' ? 'Active' : 'Revoked'),
            el('td', {text: h.reason_code ? REASON_LABEL[h.reason_code] || h.reason_code : '—'}),
            el('td', {text: `r${h.upstream_revision}`}), el('td', {text: h.devices.join(', ') || '—'}),
            el('td', {class: 'mono', text: h.client_hint || '—'}),
            el('td', {class: 'mono', text: at(h.created_at)}), el('td', {class: 'mono', text: at(h.updated_at)})))));
    }
    return box;
  }

  function delegationRow(ctx, up, e, canLink) {
    const d = e.delegation, oauth = up.kind === 'oauth_delegation';
    const advice = [(oauth ? REMEDIATION : STATIC_REMEDIATION)[e.state] || '',
                    e.granted ? '' : 'No grants on this upstream.', e.principal_enabled ? '' : 'The client is disabled.'];
    const actions = [];
    if (canLink && e.principal_enabled) {
      actions.push(el('button', {class: 'btn btn-ghost', text: d ? 'Re-link' : 'Link', 'data-action': 'link',
                                 onclick: () => linkForm(ctx, up, e)}));
    }
    if (d && oauth && can(ctx, 'write')) {
      actions.push(el('button', {class: 'btn btn-ghost', text: 'Check', 'data-action': 'check', onclick: async () => {
        const data = await change(ctx, 'POST', `/delegations/${encodeURIComponent(d.id)}/check`, {});
        if (!data) return;
        notify(`Check for ${e.principal}: ${CHECK_TEXT[data.outcome] || data.outcome}`, data.outcome === 'ok');
        await render();
      }}));
    }
    if (d && can(ctx, 'revoke')) {
      actions.push(el('button', {class: 'btn btn-ghost', text: 'Revoke', 'data-action': 'revoke-delegation',
                                 onclick: async () => {
        if (!live(ctx) || !window.confirm(`Revoke ${e.principal}'s authorization on ${up.namespace}? Its calls to the ` +
                                          'upstream stop at once.')) return;
        const data = await change(ctx, 'POST', `/delegations/${encodeURIComponent(d.id)}/revoke`, {});
        if (!data) return;
        const where = `revoke the client "OmniLink for ${e.principal}" in the upstream's own dashboard too.`;
        notify(data.upstream_revocation === 'not_sent'
          ? 'Revoked in OmniLink. The upstream changed since this was approved, so its token was not sent to the ' +
            `upstream as it is now: ${where}`
          : data.upstream_confirmed === false
            ? `Revoked in OmniLink. The upstream did not confirm revoking its grant: ${where}`
            : `Revoked ${e.principal}'s authorization on ${up.namespace}.`, data.upstream_confirmed !== false);
        await render();
      }}));
    }
    return el('tr', {'data-delegation': `${up.namespace} ${e.principal}`, 'data-state': e.state,
                     class: (!e.granted && !d) || !e.principal_enabled ? 'dim' : null},
      el('td', {class: 'strong', text: e.principal}),
      stateCell(DELEGATION_GLYPH[e.state] || 'idle', DELEGATION_LABEL[e.state] || e.state),
      el('td', {text: d && d.devices.length ? d.devices.join(', ') : '—'}),
      el('td', {text: d && d.scopes.length ? d.scopes.join(' ') : '—'}),
      el('td', {class: 'mono', text: d ? at(d.refreshed_at) : '—'}),
      el('td', {class: 'mono', text: d ? at(d.access_expires_at) : '—'}),
      el('td', {text: e.last_check ? `${e.last_check.outcome} · ${timeOf(e.last_check.at)}` : '—'}),
      el('td', {class: 'muted', text: advice.filter(Boolean).join(' ') || '—'}),
      el('td', {class: 'actions'}, actions));
  }

  // Start a link or re-link: devices and scopes, prefilled from the current delegation.
  function linkForm(ctx, up, entry) {
    if (!live(ctx)) return;
    const existing = document.getElementById('link-card');
    if (existing) existing.remove();
    const current = entry.delegation;
    const devices = el('input', {type: 'text', id: 'link-devices', 'aria-label': 'Devices', required: true,
                                 placeholder: 'desktop, workstation',
                                 value: current && current.devices.length ? current.devices.join(', ') : null});
    const wanted = new Set(current && current.scopes.length ? current.scopes : ['computer:read']);
    // Every scope the delegation holds is offered, listed above or not, so a re-link never drops one silently.
    const offered = [...new Set([...SCOPES, ...wanted])];
    // An unreadable token file leaves the scopes unknown: say so, as what is ticked is then only the default.
    const unknown = current && !current.scopes.length ? el('p', {class: 'callout', id: 'link-scopes-unknown',
      text: 'OmniLink cannot tell which scopes the current delegation holds, for example because its token file is ' +
            'missing or damaged. Only the default, computer:read, is ticked: tick every scope this principal still ' +
            'needs, as the approval replaces the current delegation. An administrative scope not listed here is ' +
            'requested with omnilink-admin delegate --scope.'}) : null;
    const result = el('div', {id: 'link-result'});
    const form = el('form', {class: 'inline', id: 'link-form', autocomplete: 'off', onsubmit: async (event) => {
      event.preventDefault();
      const scopes = [...form.querySelectorAll('input[name=scope]:checked')].map(i => i.value);
      const data = await change(ctx, 'POST', '/delegations', {principal: entry.principal, namespace: up.namespace,
        devices: devices.value.split(/[\s,]+/).filter(Boolean), scopes});
      if (data) showLink(ctx, data, result);
    }}, el('label', {}, 'Devices ', devices),
      offered.map(s => el('label', {class: 'scope'}, el('input', {type: 'checkbox', name: 'scope', value: s,
                                                                  checked: wanted.has(s) ? 'checked' : null}), s)),
      el('button', {type: 'submit', class: 'btn btn-secondary', text: 'Start link'}));
    const box = panel(`${current ? 'Re-link' : 'Link'} ${entry.principal} to ${up.namespace}`,
      lede('OmniLink lets this principal name only these devices. The upstream\'s owner then approves in the ' +
           'upstream\'s consent page, choosing what the upstream allows; the approval replaces the current ' +
           'delegation, if any. Nothing is granted until then.'),
      unknown, form, result);
    box.id = 'link-card';
    main().append(box);
  }

  let linkFollowed = 0;                         // only the latest link started here is followed

  function showLink(ctx, data, box) {
    const url = String(data.authorization_url || '');
    let safe = false;                           // only a web address is ever made a link
    try {
      safe = ['https:', 'http:'].includes(new URL(url).protocol);
    } catch (_) {
      safe = false;
    }
    clear(box).append(
      el('p', {text: 'Open the approval page as the upstream\'s owner and approve with the owner passphrase and ' +
                     'authenticator code:'}),
      safe ? el('p', {}, el('a', {href: url, target: '_blank', rel: 'noopener noreferrer', id: 'link-address',
                                  text: 'Open the approval page ↗'})) : el('p', {text: 'The address was not usable.'}),
      data.local_only ? el('p', {class: 'muted', text: 'Approve from a browser on this host.'}) : null,
      el('p', {id: 'link-status', 'data-status': 'pending', text: REQUEST_TEXT.pending}));
    pollLink(ctx, data.request, Number(data.expires_in) || 900, ++linkFollowed);
  }

  // Follow a link request until it ends, while this render is still the current one.
  async function pollLink(ctx, request, seconds, followed) {
    const deadline = Date.now() + (seconds + 30) * 1000;
    const current = () => live(ctx) && followed === linkFollowed;
    while (current() && Date.now() < deadline) {
      await new Promise(resolve => setTimeout(resolve, 2000));
      if (!current()) return;
      let result;
      try {
        result = await api(ctx.session, 'GET', `/delegations/requests/${encodeURIComponent(request)}`);
      } catch (_) {
        return;
      }
      const line = document.getElementById('link-status');
      if (!current() || !result.ok || !line) return;
      const status = result.data.status;
      line.textContent = REQUEST_TEXT[status] || status;
      line.dataset.status = status;
      if (status === 'pending' || status === 'completing') continue;
      if (status === 'connected' && !changing()) {
        notify(`Linked ${result.data.principal || 'the principal'}.`, true);
        await render();
      }
      return;
    }
  }

  // -- mission profiles ----------------------------------------------------------------------
  //
  // Profiles, assignments, restrictions and mirroring are all API calls. A change that
  // could give a client anything is first previewed (/permissions/preview,
  // /mirror/preview): the plan dialog shows exactly what it adds, takes away and
  // conflicts with, and applying sends the plan's review token, which the server checks
  // against the plan it recomputes. A change that only restricts needs no token.

  let openProfile = null;                       // the profile shown in detail on the Profiles view

  const SKIP_TEXT = {not_current: 'the source\'s grant is bound to authority that changed',
    denied_for_target: 'the target explicitly denies it', suspended_for_target: 'the target\'s grant is suspended ' +
    '(review it under Approvals)', not_held_by_source: 'the source does not hold it',
    profile_retired: 'the profile is retired', assigned_differently_to_target: 'the target holds this profile ' +
    'at another version or with other restrictions'};
  const DELEGATION_STATE = {not_required: 'not needed', linked: 'linked', missing: 'missing: link it under Delegations'};

  function targetText(a) {
    return `${a.kind} ${a.target}`;
  }

  function planChange(a) {
    if (a.change === 'devices') {
      return `devices on ${a.namespace}: ${a.devices === null ? 'no limit' : a.devices.join(', ') || 'none permitted'}`;
    }
    const scopes = a.scopes && a.scopes.length ? ` · scopes ${a.scopes.join(' ')}` : '';
    const from = a.sources && a.sources.length ? ` · from ${a.sources.join(', ')}` : '';
    return {allow: `allow ${targetText(a)}${scopes}${from}`, scopes: `more scopes on ${targetText(a)}${scopes}`,
            deny_removed: `deny lifted on ${targetText(a)}`, allow_removed: `no longer allowed: ${targetText(a)}`,
            scopes_removed: `fewer scopes on ${targetText(a)}${scopes}`, deny: `deny ${targetText(a)}${from}`}[a.change]
      || `${a.change} ${targetText(a)}`;
  }

  function conflictText(c) {
    if (c.conflict === 'explicit_deny') {
      return `${c.target}: allowed by ${c.allowed_by.join(', ')}, denied by ${c.denied_by.join(', ')}. The deny wins.`;
    }
    if (c.conflict === 'device_limits_differ') {
      return `devices on ${c.namespace} are limited differently by ${c.limited_by.join(', ')}; only ` +
             `${c.devices.join(', ') || 'none'} remain.`;
    }
    if (c.conflict === 'no_device_permitted') return `no device on ${c.namespace} is permitted (${c.limited_by.join(', ')}).`;
    if (c.conflict === 'device_limit_not_applied') {
      return `the device limit on ${c.namespace} (${c.limited_by.join(', ')}) limits nothing: no ContextBridge upstream ` +
             'has that name.';
    }
    return c.conflict;
  }

  function staleText(e) {
    return `${e.kind} ${e.target} from ${e.source}: its authority is no longer current, so it gives nothing.`;
  }

  function bullets(id, items, empty) {
    return items.length ? el('ul', {class: 'rebinds', 'data-list': id}, items.map(t => el('li', {text: t})))
      : el('div', {class: 'muted', 'data-list': id, text: empty});
  }

  function effectiveTable(effective) {
    return table(['Capability', 'Local decision', 'Delegation'], effective.capabilities.map(c => el('tr', {},
      el('td', {class: 'strong', text: c.capability}),
      stateCell(c.allowed ? 'held' : 'idle', c.allowed ? 'Allowed' : c.reason),
      el('td', {text: c.delegation === null ? '—' : DELEGATION_STATE[c.delegation] || c.delegation}))),
      'No capability.');
  }

  function principalPlan(client, entry) {
    return el('div', {class: 'section', 'data-plan-client': client},
      el('h3', {text: client}),
      el('div', {class: 'kicker', text: 'Gives'}), bullets('additions', entry.additions.map(planChange), 'Nothing.'),
      el('div', {class: 'kicker', text: 'Takes away'}), bullets('restrictions', entry.restrictions.map(planChange), 'Nothing.'),
      el('div', {class: 'kicker', text: 'Conflicts'}), bullets('conflicts', entry.conflicts.map(conflictText), 'None.'),
      entry.stale.length ? [el('div', {class: 'kicker', text: 'Stale'}), bullets('stale', entry.stale.map(staleText), '')]
        : null,
      el('div', {class: 'kicker', text: 'What the client could call afterwards'}), effectiveTable(entry.effective));
  }

  // The plan dialog. ``apply(review)`` makes the change; it is offered only where the
  // API would accept it (registry mode, the approve permission).
  function showPlan(ctx, title, plan, apply) {
    if (!live(ctx)) return;
    const allowed = registryMode(ctx) && can(ctx, 'approve');
    const clients = Object.keys(plan.principals);
    const button = el('button', {class: 'btn btn-primary', id: 'apply-plan', disabled: !allowed,
      text: plan.expands ? 'Apply with review token' : 'Apply', onclick: async () => {
        if (!live(ctx) || !window.confirm(plan.expands
          ? `Apply this change? It gives ${clients.join(', ')} the permissions listed, and nothing else.`
          : 'Apply this change? It only takes permissions away.')) return;
        await apply(plan.review);
      }});
    const mirrored = plan.mirrored ? [
      el('div', {class: 'kicker', text: 'Mirrored'}),
      bullets('mirrored', plan.mirrored.map(m => m.mirror === 'profile' ? `profile ${m.profile} at version ${m.version}`
        : m.mirror === 'restrictions' ? 'the source\'s restrictions, added to the target\'s'
          : `${m.mirror} ${m.kind} ${m.target}`), 'Nothing.'),
      el('div', {class: 'kicker', text: 'Skipped'}),
      bullets('skipped', plan.skipped.map(k => `${k.profile ? `profile ${k.profile}` : `${k.kind} ${k.target}`}: ` +
        (SKIP_TEXT[k.reason] || k.reason)), 'Nothing.')] : [];
    const dialog = el('div', {class: 'backdrop', onclick: (event) => { if (event.target === event.currentTarget) closeDialog(); }},
      el('div', {class: 'dialog', id: 'plan-card', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'plan-title',
                 'data-expands': plan.expands ? 'true' : 'false'},
        el('div', {class: 'kicker', text: plan.expands ? 'Expands permissions · review required'
                                                       : 'Restricts only · no review needed'}),
        el('div', {class: 'dialog-title', id: 'plan-title', text: title}),
        el('p', {class: 'muted', text: 'Computed by the server and rolled back: nothing has changed yet. Applying ' +
          'recomputes the plan; if anything it depends on changed meanwhile, it is refused and must be previewed again.'}),
        ...mirrored,
        clients.map(c => principalPlan(c, plan.principals[c])),
        el('div', {class: 'facts'}, el('div', {text: 'Review token'}), el('div', {class: 'mono', id: 'plan-review', text: plan.review})),
        allowed ? null : el('div', {class: 'untrusted', text: registryMode(ctx)
          ? 'The approve permission is not held: the API would refuse it.' : 'File mode: profiles need registry mode.'}),
        el('div', {class: 'dialog-actions'}, el('button', {class: 'btn btn-secondary', text: 'Cancel', onclick: closeDialog}),
          button)));
    quiet();
    clear(document.getElementById('dialog-root')).append(dialog);
    button.focus();
  }

  // Preview ``changes`` and show the plan; applying sends them with its review token.
  async function previewChanges(ctx, title, changes, success) {
    const plan = await change(ctx, 'POST', '/permissions/preview', {changes});
    if (!plan || !live(ctx)) return;
    showPlan(ctx, title, plan, async (review) => {
      const body = plan.expands ? {changes, review} : {changes};
      const done = await change(ctx, 'POST', '/permissions/apply', body, success);
      if (done) await render();
    });
  }

  function jsonOrNull(text, what) {
    if (!text.trim()) return {};
    try {
      const value = JSON.parse(text);
      if (value !== null && typeof value === 'object' && !Array.isArray(value)) return value;
    } catch (_) {
      // reported below
    }
    notify(`${what} must be a JSON object.`, false);
    return null;
  }

  function listOf(text) {
    return text.split(/[\s,]+/).filter(Boolean);
  }

  VIEW_BUILDERS.profiles = async (ctx, content) => {
    const [profiles, clients, caps, upstreams] = await load(ctx, '/profiles', '/clients', '/capabilities', '/upstreams');
    if (profiles === null) {
      content.append(unavailable('the mission profiles'));
      return;
    }
    content.append(lede('A mission profile is a reusable set of permissions, each bound to the authority it was ' +
      'reviewed against. Assigning one is previewed and applied with its review token; editing one only ever takes ' +
      'away from the clients that hold it, until each is approved for the new version.'));
    if (!registryMode(ctx)) {
      content.append(el('p', {class: 'callout', id: 'profiles-file-mode',
                              text: 'Mission profiles are managed in registry mode. Migrate from the Overview first.'}));
    }
    if (openProfile !== null && !profiles.some(p => p.name === openProfile)) openProfile = null;
    content.append(table(['Profile', 'State', 'Version', 'Assigned to', 'Description', ''], profiles.map(p =>
      el('tr', {'data-profile': p.name, class: p.state === 'active' ? null : 'dim'},
        el('td', {class: 'strong', text: p.name}),
        stateCell(p.state === 'active' ? 'held' : 'revoked', p.state === 'active' ? 'Active' : 'Retired'),
        el('td', {text: `v${p.current_version}`}), el('td', {text: String(p.assignments)}),
        el('td', {class: 'muted', text: p.description || '—'}),
        el('td', {class: 'actions'}, el('button', {class: 'btn btn-ghost', 'data-open': p.name,
          text: openProfile === p.name ? 'Shown below' : 'Open', onclick: async () => {
            if (changing()) return;
            openProfile = p.name;
            await render();
          }})))), 'No mission profiles yet.'));
    if (openProfile !== null) content.append(await profileDetail(ctx, openProfile, clients || []));
    if (registryMode(ctx) && can(ctx, 'write')) {
      content.append(caps === null || upstreams === null ? unavailable('the capabilities and upstreams to build a profile from')
        : createProfile(ctx, caps, upstreams.filter(u => u.transport === 'contextbridge').map(u => u.namespace)));
    }
  };

  // Device limits and a delegation template for one ContextBridge upstream. A limit only
  // narrows what a delegation lets a holder name; a template only fills in the request
  // for a delegation, which the upstream's owner still approves (or not).
  function contextBridgeFields(namespace) {
    const mode = el('select', {'data-limit-mode': namespace, 'aria-label': `Device limit on ${namespace}`},
      el('option', {value: 'none', text: 'No device limit'}), el('option', {value: 'only', text: 'Only these devices'}));
    const limit = el('input', {class: 'input', 'data-limit-devices': namespace, autocomplete: 'off',
                               placeholder: 'laptop, desk (empty: no device)', 'aria-label': `Devices allowed on ${namespace}`});
    const devices = el('input', {class: 'input', 'data-template-devices': namespace, autocomplete: 'off',
                                 placeholder: 'devices to request', 'aria-label': `Devices to request on ${namespace}`});
    return el('div', {class: 'section', 'data-contextbridge': namespace},
      el('h3', {text: `${namespace} (ContextBridge)`}),
      el('div', {class: 'inline'}, mode, limit),
      el('div', {class: 'muted', text: 'Delegation template: what to request when linking a holder. The owner still ' +
                                       'approves it in the upstream.'}),
      el('div', {class: 'inline'}, SCOPES.map(sc => el('label', {class: 'scope'},
        el('input', {type: 'checkbox', 'data-template-scope': namespace, value: sc}), sc))),
      el('div', {class: 'inline'}, devices));
  }

  // ``{devices, contextbridge}`` from the fields above; a namespace left alone adds nothing.
  function contextBridgeValues(form, namespaces) {
    const devices = {}, contextbridge = {};
    for (const ns of namespaces) {
      const pick = (attr) => form.querySelector(`[${attr}="${ns}"]`);
      if (pick('data-limit-mode').value === 'only') devices[ns] = listOf(pick('data-limit-devices').value);
      const scopes = [...form.querySelectorAll(`[data-template-scope="${ns}"]:checked`)].map(i => i.value);
      const wanted = listOf(pick('data-template-devices').value);
      if (scopes.length || wanted.length) contextbridge[ns] = {scopes, devices: wanted};
    }
    return {devices, contextbridge};
  }

  function createProfile(ctx, caps, bridges) {
    const name = el('input', {id: 'new-profile', class: 'input', autocomplete: 'off', placeholder: 'profile name',
                              pattern: '[a-z][a-z0-9-]{0,63}', required: true});
    const description = el('input', {id: 'new-profile-description', class: 'input', autocomplete: 'off',
                                     placeholder: 'description', maxlength: '500'});
    const deny = el('input', {id: 'new-profile-deny', class: 'input', autocomplete: 'off',
                              placeholder: 'deny: namespaces or capability IDs'});
    const reviewable = caps.filter(c => c.authority !== null);
    const picks = reviewable.map(c => el('label', {class: 'scope'},
      el('input', {type: 'checkbox', name: 'profile-capability', value: c.capability_id}), c.capability_id));
    return panel('Create a profile',
      lede('Each capability is bound to the authority shown under Capabilities now. A new profile is assigned to no one.'),
      el('form', {class: 'section', id: 'create-profile', autocomplete: 'off', onsubmit: async (event) => {
        event.preventDefault();
        const chosen = new Set([...event.target.querySelectorAll('input[name=profile-capability]:checked')].map(i => i.value));
        const allow = reviewable.filter(c => chosen.has(c.capability_id))
          .map(c => ({capability: c.capability_id, authority: c.authority}));
        const data = await change(ctx, 'POST', '/profiles', {name: name.value.trim(), description: description.value,
          allow, deny: listOf(deny.value), ...contextBridgeValues(event.target, bridges)},
          `Created profile ${name.value.trim()}.`);
        if (data) {
          openProfile = data.name;
          await render();
        }
      }}, el('div', {class: 'inline'}, name, description, deny),
        el('div', {class: 'inline'}, picks.length ? picks : el('span', {class: 'muted', text: 'No reviewable capability.'})),
        bridges.length ? bridges.map(contextBridgeFields)
          : el('p', {class: 'muted', id: 'no-contextbridge', text: 'No ContextBridge upstream is registered, so there are ' +
                                                                   'no device limits or templates to set.'}),
        el('div', {}, el('button', {type: 'submit', class: 'btn btn-primary', text: 'Create profile'}))));
  }

  // What GET /profiles/{name} shows, in the form PUT takes (the read-only marks dropped).
  function editable(definition) {
    return {description: definition.description,
            allow: definition.allow.map(a => a.kind === 'upstream'
              ? {upstream: a.target, authority: a.authority, scopes: a.scopes}
              : {capability: a.target, authority: a.authority, scopes: a.scopes}),
            deny: definition.deny.map(d => d.target), devices: definition.devices, contextbridge: definition.contextbridge};
  }

  async function profileDetail(ctx, name, clients) {
    const result = await api(ctx.session, 'GET', `/profiles/${encodeURIComponent(name)}`);
    if (!result.ok) return unavailable(`profile ${name}`);
    const p = result.data, d = p.definition;
    const active = p.state === 'active', registry = registryMode(ctx);
    const path = `/profiles/${encodeURIComponent(p.name)}`;
    const box = panel(`${p.name} · version ${p.current_version} · ${active ? 'active' : 'retired'}`,
      d.description ? lede(d.description) : null,
      p.duplicated_from ? el('p', {class: 'muted', text: `Duplicated from ${p.duplicated_from.profile || 'a profile'} ` +
                                                         `version ${p.duplicated_from.version}.`}) : null,
      el('h3', {text: 'Allows'}),
      table(['Kind', 'Target', 'Bound to', 'Scopes', 'Authority'], d.allow.map(a => el('tr', {'data-allow': a.target},
        el('td', {text: a.kind}), el('td', {class: 'strong', text: a.target}),
        el('td', {class: 'mono', title: authorityText(a.authority),
                  text: `${short(a.authority.upstream_id)} r${a.authority.upstream_revision}` +
                        (a.authority.capability_revision ? ` · ${short(a.authority.capability_revision)}` : '')}),
        el('td', {text: a.scopes.join(' ') || '—'}),
        stateCell(a.current ? 'held' : 'stale', a.current ? 'Current' : 'Stale: gives nothing'))), 'None.'),
      el('h3', {text: 'Denies'}), bullets('denies', d.deny.map(x => x.target), 'None.'),
      el('h3', {text: 'Device limits'}), bullets('devices', Object.entries(d.devices).map(([ns, ds]) =>
        `${ns}: ${ds.join(', ') || 'no device'}` + (p.device_limits_not_applied.includes(ns)
          ? ' (limits nothing: no ContextBridge upstream has that name)' : '')), 'None.'),
      el('h3', {text: 'ContextBridge templates'}), bullets('templates', Object.entries(d.contextbridge).map(([ns, t]) =>
        `${ns}: scopes ${t.scopes.join(' ') || '—'} · devices ${t.devices.join(', ') || '—'}`), 'None.'),
      el('h3', {text: 'Assignments'}),
      table(['Client', 'Approved version', 'Restrictions', 'Assigned by', ''], p.assignments.map(a => {
        const r = a.restrictions, parts = [];
        if (r.exclude.length) parts.push(`excludes ${r.exclude.join(', ')}`);
        if (r.namespaces !== null) parts.push(`only ${r.namespaces.join(', ') || 'no namespace'}`);
        for (const [ns, ds] of Object.entries(r.devices)) parts.push(`devices on ${ns}: ${ds.join(', ') || 'none'}`);
        const actions = registry && can(ctx, 'approve') ? [
          a.behind && active ? el('button', {class: 'btn btn-ghost', text: `Approve v${p.current_version}`,
            'data-action': 'upgrade', onclick: () => previewChanges(ctx, `Approve ${p.name} v${p.current_version} for ${a.client}`,
              [{op: 'upgrade', profile: p.name, client: a.client}], `Approved ${p.name} v${p.current_version} for ${a.client}.`)})
            : null,
          el('button', {class: 'btn btn-ghost', text: 'Unassign', 'data-action': 'unassign',
            onclick: () => previewChanges(ctx, `Unassign ${p.name} from ${a.client}`,
              [{op: 'unassign', profile: p.name, client: a.client}], `Unassigned ${p.name} from ${a.client}.`)}),
        ] : null;
        return el('tr', {'data-assignment': a.client},
          el('td', {class: 'strong', text: a.client}),
          stateCell(a.behind ? 'needs' : 'held', a.behind ? `v${a.approved_version} · v${p.current_version} awaits approval`
                                                          : `v${a.approved_version}`),
          el('td', {class: 'muted', text: parts.join(' · ') || 'none'}),
          el('td', {text: a.assigned_by || '—'}), el('td', {class: 'actions'}, actions));
      }), 'Assigned to no one.'),
      el('h3', {text: 'Versions'}),
      table(['Version', 'Digest', 'By', 'At'], p.versions.slice().reverse().map(v => el('tr', {},
        el('td', {text: `v${v.version}`}), el('td', {class: 'mono', title: v.digest, text: short(v.digest, 12)}),
        el('td', {text: v.created_by || '—'}), el('td', {class: 'mono', text: at(v.created_at)})))));
    box.id = 'profile-detail';
    box.dataset.profile = p.name;
    if (!registry || !active) return box;
    if (can(ctx, 'approve')) {
      const target = el('select', {id: 'assign-client', 'aria-label': 'Client'},
        clients.filter(c => !p.assignments.some(a => a.client === c.id)).map(c => el('option', {value: c.id, text: c.id})));
      const restrictions = el('textarea', {id: 'assign-restrictions', spellcheck: 'false', 'aria-label': 'Restrictions',
        placeholder: '{"exclude": ["mcp:docs/delete"], "namespaces": ["docs"], "devices": {"cb": ["laptop"]}}'});
      box.append(el('h3', {text: 'Assign'}), el('form', {class: 'section', id: 'assign-form', onsubmit: async (event) => {
        event.preventDefault();
        const r = jsonOrNull(restrictions.value, 'The restrictions');
        if (r === null || !target.value) return;
        await previewChanges(ctx, `Assign ${p.name} to ${target.value}`,
          [{op: 'assign', profile: p.name, client: target.value, restrictions: r}], `Assigned ${p.name} to ${target.value}.`);
      }}, el('div', {class: 'inline'}, el('label', {}, 'Client ', target)),
        el('label', {class: 'muted', for: 'assign-restrictions',
                     text: 'Restrictions for this client only (optional, JSON): exclude, namespaces, devices'}),
        restrictions,
        el('div', {}, el('button', {type: 'submit', class: 'btn btn-primary', text: 'Preview assignment'}))));
    }
    if (can(ctx, 'write')) {
      const area = el('textarea', {id: 'edit-profile', spellcheck: 'false', 'aria-label': 'Definition'});
      area.value = JSON.stringify(editable(d), null, 2);
      const read = () => {
        const body = jsonOrNull(area.value, 'The definition');
        return body === null ? null : {...body, expected_version: p.current_version};
      };
      const copy = el('input', {id: 'duplicate-name', class: 'input', autocomplete: 'off', placeholder: 'new profile name'});
      box.append(el('h3', {text: 'Edit (a new version)'}),
        lede('A new version takes away at once from every client that holds the profile; what it adds reaches none ' +
             'until each is approved for it. Allows must name current authority.'),
        el('form', {class: 'section', id: 'edit-form', onsubmit: async (event) => {
          event.preventDefault();
          const body = read();
          if (body === null) return;
          const impact = await change(ctx, 'POST', `${path}/preview`, body);
          if (!impact || !live(ctx)) return;
          const lines = Object.entries(impact.principals).flatMap(([client, e]) =>
            e.restrictions.map(r => `${client}: ${planChange(r)}`));
          if (!window.confirm(lines.length ? `Saving version ${impact.version} takes away:\n${lines.join('\n')}`
                                           : `Save version ${impact.version}? It takes nothing away from anyone.`)) return;
          const data = await change(ctx, 'PUT', path, body, `Saved ${p.name} version ${impact.version}.`);
          if (data) await render();
        }}, area, el('div', {}, el('button', {type: 'submit', class: 'btn btn-primary', text: 'Preview and save'}))),
        el('h3', {text: 'Duplicate'}),
        el('form', {class: 'inline', id: 'duplicate-form', onsubmit: async (event) => {
          event.preventDefault();
          const data = await change(ctx, 'POST', `${path}/duplicate`, {name: copy.value.trim()},
                                    `Duplicated ${p.name} as ${copy.value.trim()}.`);
          if (data) {
            openProfile = data.name;
            await render();
          }
        }}, copy, el('button', {type: 'submit', class: 'btn btn-secondary', text: 'Duplicate'})));
    }
    if (can(ctx, 'revoke')) {
      box.append(el('div', {}, el('button', {class: 'btn btn-secondary', id: 'retire-profile', text: 'Retire profile',
        onclick: async () => {
          if (!live(ctx) || !window.confirm(`Retire ${p.name} for good? Its allows stop at once for every client that ` +
            'holds it; its denies stay until each assignment is removed. It cannot be brought back.')) return;
          const data = await change(ctx, 'POST', `${path}/retire`, {}, `Retired ${p.name}.`);
          if (data) await render();
        }})));
    }
    return box;
  }

  // A client's permissions with their sources, its own restrictions, and mirroring.
  async function showPermissions(ctx, client, clients) {
    let result;
    try {
      result = await api(ctx.session, 'GET', `/clients/${encodeURIComponent(client)}/permissions`);
    } catch (_) {
      return;
    }
    if (!live(ctx)) return;
    if (!result.ok) {
      notify(failure(result), false);
      return;
    }
    const s = result.data;
    const allowed = registryMode(ctx) && can(ctx, 'approve');
    const parts = [
      el('div', {class: 'kicker', text: 'Holds'}),
      table(['Kind', 'Target', 'Scopes', 'From'], s.allows.map(a => el('tr', {'data-holds': a.target},
        el('td', {text: a.kind}), el('td', {class: 'strong', text: a.target}), el('td', {text: a.scopes.join(' ') || '—'}),
        el('td', {text: a.sources.join(', ')}))), 'Nothing.'),
      el('div', {class: 'kicker', text: 'Explicit denies (they win)'}),
      bullets('denies', s.denies.map(d => `${d.target} · from ${d.sources.join(', ')}`), 'None.'),
      el('div', {class: 'kicker', text: 'Device limits'}),
      bullets('devices', Object.entries(s.devices).map(([ns, v]) =>
        `${ns}: ${v.devices.join(', ') || 'no device'} · from ${v.limited_by.join(', ')}`), 'None.'),
      el('div', {class: 'kicker', text: 'Conflicts'}), bullets('conflicts', s.conflicts.map(conflictText), 'None.'),
      s.stale.length ? [el('div', {class: 'kicker', text: 'Stale'}), bullets('stale', s.stale.map(staleText), '')] : null,
      el('div', {class: 'kicker', text: 'What it can call'}), effectiveTable(s.effective),
      el('p', {class: 'callout', id: 'vault-separate', text: 'Vault access is not shown or limited here. Secrets are ' +
        'granted, suspended and revoked on the Vault Access page: denying or restricting a client here does not ' +
        'end its access to secrets.'})];
    if (allowed) {
      const own = el('textarea', {id: 'restrictions', spellcheck: 'false', 'aria-label': 'Restrictions'});
      own.value = JSON.stringify(s.restrictions || {deny: [], devices: {}}, null, 2);
      parts.push(el('div', {class: 'kicker', text: 'Own restrictions (over everything it holds)'}),
        el('form', {class: 'section', id: 'restrict-form', onsubmit: async (event) => {
          event.preventDefault();
          const r = jsonOrNull(own.value, 'The restrictions');
          if (r === null) return;
          await previewChanges(ctx, `Restrictions of ${client}`, [{op: 'restrict', client, restrictions: r}],
                               `Changed the restrictions of ${client}.`);
        }}, own, el('div', {}, el('button', {type: 'submit', class: 'btn btn-secondary', text: 'Preview restrictions'}))));
      const target = el('select', {id: 'mirror-target', 'aria-label': 'Mirror to'},
        clients.filter(c => c.id !== client).map(c => el('option', {value: c.id, text: c.id})));
      const namespaces = el('input', {id: 'mirror-namespaces', class: 'input', autocomplete: 'off',
                                      placeholder: 'namespaces (all if empty)'});
      const flag = (key, label, checked) => el('label', {class: 'scope'},
        el('input', {type: 'checkbox', name: 'mirror-option', value: key, checked: checked ? 'checked' : null}), label);
      parts.push(el('div', {class: 'kicker', text: 'Mirror to another client'}),
        el('form', {class: 'inline', id: 'mirror-form', onsubmit: async (event) => {
          event.preventDefault();
          const on = new Set([...event.target.querySelectorAll('input[name=mirror-option]:checked')].map(i => i.value));
          const body = {source: client, target: target.value, grants: on.has('grants'), profiles: on.has('profiles'),
                        restrictions: on.has('restrictions')};
          if (listOf(namespaces.value).length) body.namespaces = listOf(namespaces.value);
          const plan = await change(ctx, 'POST', '/mirror/preview', body);
          if (!plan || !live(ctx)) return;
          showPlan(ctx, `Mirror ${client} to ${body.target}`, plan, async (review) => {
            const done = await change(ctx, 'POST', '/mirror', plan.expands ? {...body, review} : body,
                                      `Mirrored ${client}'s permissions to ${body.target}.`);
            if (done) await render();
          });
        }}, target, namespaces, flag('grants', 'grants', true), flag('profiles', 'profiles', true),
          flag('restrictions', 'restrictions', false),
          el('button', {type: 'submit', class: 'btn btn-secondary', text: 'Preview mirror'})),
        el('p', {class: 'muted', text: 'Mirroring copies permissions only: never credentials, tokens, delegations or ' +
                                       'identities. The target links its own delegations.'}));
    }
    const dialog = el('div', {class: 'backdrop', onclick: (event) => { if (event.target === event.currentTarget) closeDialog(); }},
      el('div', {class: 'dialog', id: 'permissions-card', role: 'dialog', 'aria-modal': 'true',
                 'aria-labelledby': 'permissions-title'},
        el('div', {class: 'kicker', text: 'Permissions and their sources'}),
        el('div', {class: 'dialog-title', id: 'permissions-title', text: client}),
        ...parts.flat(),
        el('div', {class: 'dialog-actions'}, el('button', {class: 'btn btn-secondary', text: 'Close', onclick: closeDialog}))));
    quiet();
    clear(document.getElementById('dialog-root')).append(dialog);
  }

  VIEW_BUILDERS.admins = async (ctx, content) => {
    if (!can(ctx, 'admins.read')) {             // the API would refuse it; nothing is requested
      content.append(el('div', {class: 'denied', id: 'admins-denied'},
        el('span', {class: 'code', text: '403'}), el('span', {class: 'what', text: 'Requires the admin role'}),
        el('span', {class: 'muted', text: 'Viewers can read health, registry and audit — not administrator identities.'})));
      return;
    }
    const [admins] = await load(ctx, '/admins');
    if (admins === null) {
      content.append(unavailable('the administrators'));
      return;
    }
    content.append(lede('Administrator identities are managed offline with omnilink-admin under the instance lock. ' +
      'Tokens and hashes are never shown.'));
    content.append(table(['Administrator', 'Role', 'State', 'Token', 'Expires'], (admins || []).map(a => el('tr', {},
      el('td', {class: 'strong', text: a.id}), el('td', {text: a.role}),
      stateCell(a.enabled ? 'held' : 'off', a.enabled ? 'Enabled' : 'Disabled'),
      el('td', {text: a.has_token ? 'token set' : 'no token'}), el('td', {text: a.expires_at || 'never'})))));
  };

  document.addEventListener('DOMContentLoaded', async () => {
    await loadOAuthConfig();
    if (session === null && candidate === null) signInForm(null);
  });
  // -- OmniLink Vault (5b) --------------------------------------------------------------------

  const VAULT_PRODUCT = {openbao: 'OpenBao', vault: 'HashiCorp Vault'};

  function duration(seconds) {
    const s = Math.max(0, Number(seconds) || 0);
    return s >= 60 ? `${Math.floor(s / 60)} min ${s % 60} s` : `${s} s`;
  }

  VIEW_BUILDERS.vault = async (ctx, content) => {
    const v = ctx.session.vaultStatus;
    content.append(lede('OmniLink Vault: the backend that holds the gateway\'s secrets, and your management session ' +
      'with it. The backend token stays in OmniLink\'s memory, for this sign-in only; this page holds an opaque id. ' +
      'Unsealing, recovery and policies stay on the administrator CLI.'));
    if (v === null) {
      content.append(unavailable('the vault status'));
      return;
    }
    if (v.state === 'not_configured') {
      content.append(el('div', {class: 'empty', id: 'vault-not-configured',
        text: 'No vault is configured: start the gateway with --vault FILE to use OmniLink Vault.'}));
      return;
    }
    const [label, state] = VAULT_STATE[v.state] || ['Unknown', 'off'];
    content.append(panel('Backend', table(['Item', 'Value'], [
      el('tr', {}, el('td', {text: 'Product'}), el('td', {id: 'vault-backend', text: VAULT_PRODUCT[v.backend] || '—'})),
      el('tr', {}, el('td', {text: 'Version'}), el('td', {class: 'mono', id: 'vault-version', text: v.version || '—'})),
      el('tr', {}, el('td', {text: 'Address'}), el('td', {class: 'mono', id: 'vault-address', text: v.address || '—'})),
      el('tr', {'data-vault-state': v.state}, el('td', {text: 'State'}), stateCell(state, label)),
    ])));
    const s = v.session;
    const rows = [];
    let action = null;
    if (!v.management) {
      rows.push(el('div', {class: 'muted', id: 'vault-session-none', text: can(ctx, 'write')
        ? 'No management sign-in is configured: add a "management" block to the vault file.'
        : 'Signing in to the backend needs the admin role.'}));
    } else if (!s) {
      rows.push(el('div', {class: 'muted', id: 'vault-session-none',
        text: 'Not signed in to the backend. Signing in needs the dashboard user\'s password and an authenticator code.'}));
      action = el('button', {class: 'btn btn-primary', id: 'vault-sign-in', text: 'Sign in to the backend →',
                             disabled: v.state !== 'unsealed', onclick: () => vaultSignInDialog(ctx)});
    } else {
      rows.push(table(['Item', 'Value'], [
        el('tr', {}, el('td', {text: 'Signed in'}), el('td', {id: 'vault-signed-in', text: `${timeOf(s.signed_in_at)} · ${duration(s.age_seconds)} ago`})),
        el('tr', {}, el('td', {text: 'Fresh login'}),
          stateCell(s.fresh ? 'held' : 'off', s.fresh ? 'Yes: writes and Reveal allowed' : 'No: writes and Reveal ask for a new sign-in')),
        el('tr', {}, el('td', {text: 'Token renewed until'}), el('td', {text: `in ${duration(s.expires_in)}`})),
        el('tr', {}, el('td', {text: 'Session ends at the latest'}), el('td', {text: `in ${duration(s.ends_in)}`})),
      ]));
      action = el('button', {class: 'btn btn-secondary', id: 'vault-sign-out', text: 'Sign out of the backend',
        onclick: async () => {
          const done = await change(ctx, 'POST', '/vault/session/end', {}, 'Signed out of the backend; its token is revoked.');
          if (done !== null && ctx.session === session) ctx.session.vaultSession = null;
          if (done !== null) await render();
        }});
    }
    content.append(panel('Management session', el('div', {id: 'vault-session'}, ...rows), action));
  };

  // Secrets (5b.2): one area per configured project under secret/, and human/.
  let revealTimer = null;

  function clearReveal() {
    if (revealTimer !== null) clearTimeout(revealTimer);
    revealTimer = null;
    const card = document.getElementById('reveal-card');
    if (card) card.remove();
  }

  VIEW_BUILDERS.secrets = async (ctx, content) => {
    clearReveal();
    const v = ctx.session.vaultStatus;
    content.append(lede('Secrets under each project and the human-only mount: names, versions and times, never values. ' +
      'Every write is check-and-set against the version shown, so nothing written meanwhile is lost; a secret with ' +
      'more than one field is managed on the CLI. Writes, deletes and Reveal need a sign-in less than 5 minutes old.'));
    if (!can(ctx, 'write')) {
      content.append(el('div', {class: 'empty', id: 'secrets-denied', text: 'The Secrets page needs the admin role.'}));
      return;
    }
    if (v === null || !v.management || !v.session) {
      content.append(el('div', {class: 'empty', id: 'secrets-signed-out'},
        'Sign in to the backend first. ', el('button', {class: 'btn btn-secondary', text: 'Open the Vault page →',
                                                        onclick: go('vault')})));
      return;
    }
    const writable = registryMode(ctx);
    const areas = [...v.projects.map(p => ({mount: 'secret', project: p, label: `secret/${p}`})),
                   {mount: 'human', project: null, label: 'human (owner only)'}];
    const results = await Promise.all(areas.map(a => api(ctx.session, 'GET',
      `/vault/secrets?mount=${a.mount}${a.project ? `&project=${encodeURIComponent(a.project)}` : ''}`)));
    if (!live(ctx)) return;
    const path = el('input', {class: 'input', id: 'secret-path', placeholder: 'app/api-key', spellcheck: 'false',
                              autocomplete: 'off', 'aria-label': 'Secret path'});
    const value = el('input', {type: 'password', class: 'input', id: 'secret-value', autocomplete: 'off',
                               spellcheck: 'false', 'aria-label': 'Secret value'});
    const area = el('select', {id: 'secret-area', 'aria-label': 'Secret mount'},
      areas.map((a, i) => el('option', {value: String(i), text: a.label})));
    content.append(panel('New secret', el('form', {class: 'inline', id: 'secret-create', onsubmit: async (event) => {
      event.preventDefault();
      const a = areas[Number(area.value)];
      const body = {mount: a.mount, project: a.project, path: path.value.trim(), value: value.value, cas: 0};
      value.value = '';                         // never kept in the page
      if (!body.path || !body.value) return;
      const done = await change(ctx, 'POST', '/vault/secrets/write', body, `Created ${a.label}/${body.path} (version 1).`);
      if (done !== null) await render();
    }}, field('Secret mount', area), field('Secret path', path), field('Secret value', value),
      el('button', {type: 'submit', class: 'btn btn-primary', text: 'Create', disabled: !writable})),
      writable ? null : el('div', {class: 'muted', text: 'File mode: read-only here.'})));
    areas.forEach((a, i) => {
      const r = results[i];
      if (!r.ok) {
        content.append(panel(a.label, el('div', {class: 'callout', text: failure(r)})));
        return;
      }
      const rows = r.data.entries.map(e => el('tr', {'data-secret': `${a.label}/${e.path}`},
        el('td', {class: 'mono', text: e.path}),
        el('td', {text: e.deleted ? `v${e.version} (deleted)` : `v${e.version}`}),
        el('td', {class: 'mono', text: e.updated ? `${String(e.updated).slice(0, 10)} ${timeOf(e.updated)}` : '—'}),
        el('td', {text: e.written_by || 'outside the dashboard'}),
        el('td', {},
          el('button', {class: 'btn btn-secondary', 'data-action': 'new-version', text: 'New version',
                        disabled: !writable || e.deleted, onclick: () => newVersionDialog(ctx, a, e)}),
          v.reveal ? el('button', {class: 'btn btn-secondary', 'data-action': 'reveal', text: 'Reveal',
                                   disabled: e.deleted, onclick: () => reveal(ctx, a, e)}) : null,
          el('button', {class: 'btn btn-secondary', 'data-action': 'delete', text: 'Delete', disabled: !writable || e.deleted,
                        onclick: async () => {
                          if (!live(ctx) || !window.confirm(`Soft-delete ${a.label}/${e.path} (version ${e.version})? ` +
                            'It can be undeleted on the CLI.')) return;
                          const done = await change(ctx, 'POST', '/vault/secrets/delete',
                            {mount: a.mount, project: a.project, path: e.path}, `Deleted ${a.label}/${e.path}.`);
                          if (done !== null) await render();
                        }}))));
      content.append(panel(a.label, table(['Path', 'Version', 'Updated', 'Written by', ''], rows, 'No secrets.')));
    });
  };

  function newVersionDialog(ctx, a, e) {
    if (!live(ctx)) return;
    const value = el('input', {type: 'password', id: 'secret-new-value', class: 'input', autocomplete: 'off',
                               spellcheck: 'false', 'aria-label': 'New secret value', required: true});
    const form = el('form', {class: 'dialog', id: 'new-version-card', role: 'dialog', 'aria-modal': 'true',
                             autocomplete: 'off', onsubmit: async (event) => {
      event.preventDefault();
      const body = {mount: a.mount, project: a.project, path: e.path, value: value.value, cas: e.version};
      value.value = '';
      if (!body.value) return;
      const done = await change(ctx, 'POST', '/vault/secrets/write', body,
        `Wrote ${a.label}/${e.path} version ${e.version + 1}.`);
      body.value = '';
      if (done === null) return;
      closeDialog();
      await render();
    }},
      el('div', {class: 'kicker', text: `${a.label} · version ${e.version}`}),
      el('div', {class: 'dialog-title', text: `New version of ${e.path}`}),
      el('p', {class: 'muted', text: 'Replaces the value; earlier versions stay for rollback on the CLI. Written only ' +
        `if the secret is still at version ${e.version}.`}),
      field('New secret value', value),
      el('div', {class: 'dialog-actions'},
        el('button', {type: 'button', class: 'btn btn-secondary', text: 'Cancel', onclick: closeDialog}),
        el('button', {type: 'submit', class: 'btn btn-primary', id: 'new-version-submit', text: 'Write'})));
    quiet();
    clear(document.getElementById('dialog-root')).append(
      el('div', {class: 'backdrop', onclick: (ev) => { if (ev.target === ev.currentTarget) closeDialog(); }}, form));
    value.focus();
  }

  // Reveal: one value, shown only if its session and render are still current, in a
  // card on the page (never in storage, the URL or the console), cleared after the
  // server's limit (30 seconds), on Hide, and on any render, navigation or sign-out.
  async function reveal(ctx, a, e) {
    const done = await change(ctx, 'POST', '/vault/secrets/reveal', {mount: a.mount, project: a.project, path: e.path});
    if (done === null || !live(ctx)) return;
    clearReveal();
    const card = el('section', {class: 'panel secret', id: 'reveal-card'},
      el('h2', {text: `${a.label}/${e.path} · ${done.field} · v${done.version}`}),
      el('pre', {id: 'reveal-value', text: done.value}),
      el('p', {class: 'muted', text: `Hidden in ${done.hide_after} seconds.`}),
      el('button', {class: 'btn btn-secondary', id: 'reveal-hide', text: 'Hide', onclick: clearReveal}));
    done.value = '';
    main().prepend(card);
    revealTimer = setTimeout(clearReveal, Math.min(30, Number(done.hide_after) || 30) * 1000);
  }

  // Bindings, Health and Backend (5b.3): read with OmniLink's own identity and files.
  function adminOnly(ctx, content, page) {
    if (can(ctx, 'metadata.read')) return false;
    content.append(el('div', {class: 'empty', id: `${page}-denied`, text: 'This page needs the admin role.'}));
    return true;
  }

  function resolvesCell(code) {
    return code === 'ok' ? stateCell('held', 'Resolves') : stateCell('stale', code);
  }

  function referenceDialog(ctx, title, current, submit) {
    if (!live(ctx)) return;
    const input = el('input', {class: 'input mono', id: 'reference-input', spellcheck: 'false', autocomplete: 'off',
                               value: current || '', 'aria-label': 'Vault reference', required: true});
    const form = el('form', {class: 'dialog', id: 'reference-card', role: 'dialog', 'aria-modal': 'true',
                             onsubmit: async (event) => {
      event.preventDefault();
      const value = input.value.trim();
      if (!value) return;
      if (await submit(value)) {
        closeDialog();
        await render();
      }
    }},
      el('div', {class: 'kicker', text: 'Vault reference'}),
      el('div', {class: 'dialog-title', text: title}),
      el('p', {class: 'muted', text: 'Only the reference is checked (its own path), never the value. Format: ' +
        'omnilink/upstreams/<namespace>/shared#<field> or …/principals/<principal>#<field>.'}),
      field('Vault reference', input),
      el('div', {class: 'dialog-actions'},
        el('button', {type: 'button', class: 'btn btn-secondary', text: 'Cancel', onclick: closeDialog}),
        el('button', {type: 'submit', class: 'btn btn-primary', id: 'reference-submit', text: 'Set reference'})));
    quiet();
    clear(document.getElementById('dialog-root')).append(
      el('div', {class: 'backdrop', onclick: (ev) => { if (ev.target === ev.currentTarget) closeDialog(); }}, form));
    input.focus();
  }

  VIEW_BUILDERS.bindings = async (ctx, content) => {
    content.append(lede('The gateway\'s vault references: upstreams\' shared credentials and principals\' own bindings. ' +
      '"Resolves" is checked now with OmniLink\'s runtime identity: yes or a reason code, never the value. Changing an ' +
      'upstream\'s reference is a new revision of it, so its grants are approved again.'));
    if (adminOnly(ctx, content, 'bindings')) return;
    const [data] = await load(ctx, '/vault/bindings');
    if (data === null) {
      content.append(unavailable('the vault references'));
      return;
    }
    if (!data.configured) content.append(el('div', {class: 'callout', text: 'No vault is configured: references cannot resolve.'}));
    const upstreamWrites = registryMode(ctx) && can(ctx, 'write');
    content.append(panel('Upstreams\' shared credentials', table(['Upstream', 'Reference', 'Header', 'Resolves', ''],
      data.shared.map(e => el('tr', {'data-binding': `shared ${e.namespace}`},
        el('td', {class: 'strong', text: e.namespace}), el('td', {class: 'mono', text: e.reference}),
        el('td', {class: 'mono', text: e.scheme ? `${e.header}: ${e.scheme} …` : e.header}), resolvesCell(e.resolves),
        el('td', {}, el('button', {class: 'btn btn-secondary', 'data-action': 'change', text: 'Change', disabled: !upstreamWrites,
          title: upstreamWrites ? null : 'Registry mode and the write permission are needed.',
          onclick: () => referenceDialog(ctx, `Shared credential of ${e.namespace}`, e.reference, async (value) =>
            (await change(ctx, 'POST', '/vault/bindings/upstream', {namespace: e.namespace, reference: value},
              `Changed ${e.namespace}'s reference: a new revision, its grants to be approved again.`)) !== null)})))),
      'No upstream uses a vault credential.')));
    const approve = can(ctx, 'approve');
    const principal = el('input', {class: 'input', id: 'bind-principal', placeholder: 'principal', spellcheck: 'false',
                                   'aria-label': 'Principal'});
    const namespace = el('input', {class: 'input', id: 'bind-namespace', placeholder: 'upstream', spellcheck: 'false',
                                   'aria-label': 'Upstream'});
    content.append(panel('Principals\' own bindings',
      el('form', {class: 'inline', id: 'bind-form', onsubmit: (event) => {
        event.preventDefault();
        const p = principal.value.trim(), n = namespace.value.trim();
        if (!p || !n) return;
        referenceDialog(ctx, `${p}'s credential on ${n}`, `omnilink/upstreams/${n}/principals/${p}#token`, async (value) =>
          (await change(ctx, 'POST', '/vault/bindings/principal', {principal: p, namespace: n, reference: value},
            `Bound ${p} on ${n} to the vault.`)) !== null);
      }}, field('Principal', principal), field('Upstream', namespace),
        el('button', {type: 'submit', class: 'btn btn-primary', text: 'Bind…', disabled: !approve})),
      table(['Principal', 'Upstream', 'Reference', 'Revision', 'Resolves', ''],
        data.principals.map(e => el('tr', {'data-binding': `principal ${e.principal} ${e.namespace}`},
          el('td', {class: 'strong', text: e.principal}), el('td', {text: e.namespace}),
          el('td', {class: 'mono', text: e.reference}), el('td', {text: e.current ? 'current' : 'outdated'}),
          resolvesCell(e.resolves),
          el('td', {}, el('button', {class: 'btn btn-secondary', 'data-action': 'change', text: 'Change', disabled: !approve,
            onclick: () => referenceDialog(ctx, `${e.principal}'s credential on ${e.namespace}`, e.reference, async (value) =>
              (await change(ctx, 'POST', '/vault/bindings/principal',
                {principal: e.principal, namespace: e.namespace, reference: value},
                `Changed ${e.principal}'s binding on ${e.namespace}.`)) !== null)})))),
        'No principal is bound to the vault.')));
  };

  // -- Access (5c.4) ---------------------------------------------------------------------------------------

  const OPERATIONS = ['list', 'read', 'write', 'delete'];
  const APPROVAL_MODES = [['none', 'No approval'], ['writes', 'Writes and deletes held'], ['reads', 'Everything held']];

  // What an Access change needs: registry mode and its permission (the API decides).
  function accessBlocked(ctx, permission) {
    if (!registryMode(ctx)) return 'File mode: access changes are made offline with omnilink-admin vault-grant and its kin.';
    return can(ctx, permission) ? null : `The ${permission} permission is needed: the API would refuse it.`;
  }

  function accessButton(ctx, permission, attrs, run) {
    const blocked = accessBlocked(ctx, permission);
    return el('button', {class: 'btn btn-secondary', ...attrs, disabled: Boolean(blocked), title: blocked, onclick: run});
  }

  function useText(used, limit) {
    return `${used} / ${limit}`;
  }

  VIEW_BUILDERS['vault-access'] = async (ctx, content) => {
    content.append(lede('Which principals may use which secrets, through jarvis-secret and the MCP vault tools: their ' +
      'grants (the most specific prefix decides), hourly limits, suspension, the kill switch and the name map. Grants ' +
      'may hold operations for your approval (Governance › Approvals). Group membership on the backend follows the ' +
      'grants: read it and sync it with your management session. No login file or secret value is shown here.'));
    if (adminOnly(ctx, content, 'vault-access')) return;
    const [data] = await load(ctx, '/vault/access');
    if (data === null) {
      content.append(unavailable('the vault access'));
      return;
    }
    // The kill switch.
    const engaged = data.suspended;
    const flip = (on) => async () => {
      if (!live(ctx) || !window.confirm(on ? 'Engage the kill switch? Every principal\'s secret operations stop now.'
        : 'Release the kill switch? Principals\' grants apply again.')) return;
      const done = await change(ctx, 'POST', on ? '/vault/access/suspend' : '/vault/access/resume', {principal: null},
        on ? 'Kill switch engaged: every secret operation is refused.' : 'Kill switch released.');
      if (done) await render();
    };
    content.append(panel('Kill switch',
      el('div', {class: 'state', id: 'kill-switch-state', 'data-engaged': String(engaged)},
        glyph(engaged ? 'stale' : 'held'),
        engaged ? 'Engaged: every principal\'s secret operations are refused.' : 'Released: grants apply.'),
      engaged ? accessButton(ctx, 'approve', {id: 'kill-switch-release', text: 'Release the kill switch'}, flip(false))
        : accessButton(ctx, 'revoke', {id: 'kill-switch-engage', class: 'btn btn-danger', text: 'Engage the kill switch'},
                       flip(true))));

    // Principals: identity, state, limits and use, held operations.
    const switchOne = (p, on) => async () => {
      if (!live(ctx) || !window.confirm(on ? `Suspend ${p.principal}? Its secret operations stop now.`
        : `Resume ${p.principal}?`)) return;
      const done = await change(ctx, 'POST', on ? '/vault/access/suspend' : '/vault/access/resume',
        {principal: p.principal}, on ? `Suspended ${p.principal}.` : `Resumed ${p.principal}.`);
      if (done) await render();
    };
    const signedIn = Boolean(ctx.session.vaultSession);
    content.append(panel('Principals', table(['Principal', 'Identity', 'State', 'Reads / hour', 'Writes / hour',
                                              'Last use', 'Held', ''],
      data.principals.map(p => {
        const ident = p.identity;
        const state = !p.enabled ? ['off', 'Disabled'] : !ident ? ['idle', 'No identity']
          : ident.suspended ? ['suspended', 'Suspended'] : engaged ? ['stale', 'Kill switch'] : ['held', 'Active'];
        return el('tr', {'data-principal': p.principal},
          el('td', {class: 'strong', text: p.principal}),
          el('td', {class: 'mono', text: ident ? `${ident.mount} · principal-${ident.backend_name}` : '—'}),
          stateCell(state[0], state[1]),
          el('td', {text: useText(p.use.reads_used, p.limits.reads_per_hour)}),
          el('td', {text: useText(p.use.writes_used, p.limits.writes_per_hour)}),
          el('td', {text: p.last_use ? timeOf(p.last_use) : 'never'}),
          el('td', {text: String(p.held)}),
          el('td', {},
            ident ? (ident.suspended
              ? accessButton(ctx, 'approve', {'data-action': 'resume', text: 'Resume'}, switchOne(p, false))
              : accessButton(ctx, 'revoke', {'data-action': 'suspend', text: 'Suspend'}, switchOne(p, true))) : null,
            ident ? el('button', {class: 'btn btn-ghost', 'data-action': 'membership', text: 'Membership…',
                                  disabled: !signedIn, title: signedIn ? null : 'Sign in to the backend on the Vault page first.',
                                  onclick: () => membershipDialog(ctx, p.principal)}) : null));
      }), 'No principal has a vault identity or grant. Set an identity with omnilink-admin vault-identity.')));

    // Limits.
    const withIdentity = data.principals.filter(p => p.identity);
    const limitWho = el('select', {class: 'input', id: 'limits-principal', 'aria-label': 'Principal'},
      withIdentity.map(p => el('option', {value: p.principal, text: p.principal})));
    const reads = el('input', {class: 'input', id: 'limits-reads', type: 'number', min: '0', 'aria-label': 'Reads per hour'});
    const writes = el('input', {class: 'input', id: 'limits-writes', type: 'number', min: '0', 'aria-label': 'Writes per hour'});
    const fillLimits = () => {
      const p = withIdentity.find(x => x.principal === limitWho.value);
      if (p) { reads.value = p.limits.reads_per_hour; writes.value = p.limits.writes_per_hour; }
    };
    limitWho.addEventListener('change', fillLimits);
    fillLimits();
    const limitsBlocked = accessBlocked(ctx, 'write') || (withIdentity.length ? null : 'No principal has an identity.');
    content.append(panel('Hourly limits',
      el('form', {class: 'inline', id: 'limits-form', onsubmit: async (event) => {
        event.preventDefault();
        const r = Number(reads.value), w = Number(writes.value);
        if (!Number.isInteger(r) || !Number.isInteger(w)) return;
        const done = await change(ctx, 'PUT', '/vault/access/limits',
          {principal: limitWho.value, reads_per_hour: r, writes_per_hour: w},
          `Set ${limitWho.value}'s limits: ${r} reads and ${w} writes an hour.`);
        if (done) await render();
      }}, field('Principal', limitWho), field('Reads per hour', reads), field('Writes per hour', writes),
        el('button', {type: 'submit', class: 'btn btn-primary', id: 'limits-submit', text: 'Set limits',
                      disabled: Boolean(limitsBlocked), title: limitsBlocked}))));

    // Grants.
    const grants = data.principals.flatMap(p => p.grants.map(g => ({principal: p.principal, ...g})));
    const revoke = (g) => async () => {
      if (!live(ctx) || !window.confirm(`Revoke ${g.principal}'s grant on ${g.prefix}?`)) return;
      const done = await change(ctx, 'POST', '/vault/access/grants/revoke', {principal: g.principal, prefix: g.prefix},
        `Revoked ${g.principal}'s grant on ${g.prefix}. Sync its membership to match.`);
      if (done) await render();
    };
    const gWho = el('input', {class: 'input', id: 'grant-principal', placeholder: 'principal', spellcheck: 'false',
                              'aria-label': 'Principal'});
    const gPrefix = el('input', {class: 'input mono', id: 'grant-prefix', placeholder: 'secret/<project>/…/',
                                 spellcheck: 'false', 'aria-label': 'Prefix'});
    const gOps = OPERATIONS.map(op => el('label', {class: 'check'},
      el('input', {type: 'checkbox', name: 'grant-op', value: op, checked: op === 'read' || op === 'list' ? 'checked' : null}),
      op));
    const gApproval = el('select', {class: 'input', id: 'grant-approval', 'aria-label': 'Approval'},
      APPROVAL_MODES.map(([v, label]) => el('option', {value: v, text: label})));
    const gPublic = el('input', {type: 'checkbox', id: 'grant-public'});
    const grantBlocked = accessBlocked(ctx, 'approve');
    content.append(panel('Grants',
      el('form', {class: 'inline', id: 'grant-form', onsubmit: async (event) => {
        event.preventDefault();
        const operations = gOps.map(l => l.querySelector('input')).filter(i => i.checked).map(i => i.value);
        const principal = gWho.value.trim(), prefix = gPrefix.value.trim();
        if (!principal || !prefix || !operations.length) return;
        if (gPublic.checked && !window.confirm(`Let ${principal} use ${prefix} over the public route too?`)) return;
        const done = await change(ctx, 'PUT', '/vault/access/grants',
          {principal, prefix, operations, approval: gApproval.value, public_route: gPublic.checked},
          `Granted ${principal} ${operations.join(', ')} on ${prefix}. Sync its membership to match.`);
        if (done) await render();
      }}, field('Principal', gWho), field('Prefix', gPrefix), fieldGroup('Operations', 'grant-ops-label', gOps),
        field('Approval', gApproval), fieldGroup('Route', 'grant-route-label', el('label', {class: 'check'}, gPublic, 'Also public')),
        el('button', {type: 'submit', class: 'btn btn-primary', id: 'grant-submit', text: 'Grant',
                      disabled: Boolean(grantBlocked), title: grantBlocked})),
      table(['Principal', 'Prefix', 'Operations', 'Approval', 'Route', ''],
        grants.map(g => el('tr', {'data-grant': `${g.principal} ${g.prefix}`},
          el('td', {class: 'strong', text: g.principal}), el('td', {class: 'mono', text: g.prefix}),
          el('td', {text: g.operations.join(', ')}),
          el('td', {text: (APPROVAL_MODES.find(([v]) => v === g.approval) || [null, g.approval])[1]}),
          el('td', {text: g.public_route ? 'private and public' : 'private'}),
          el('td', {}, accessButton(ctx, 'revoke', {'data-action': 'revoke', text: 'Revoke'}, revoke(g))))),
        'No vault grant.')));

    // The name map.
    const nName = el('input', {class: 'input mono', id: 'name-name', placeholder: 'NAME', spellcheck: 'false',
                               'aria-label': 'Name'});
    const nTarget = el('input', {class: 'input mono', id: 'name-target', placeholder: 'secret/<project>/<path>#<field>',
                                 spellcheck: 'false', 'aria-label': 'Target'});
    const unname = (n) => async () => {
      if (!live(ctx) || !window.confirm(`Remove the name ${n.name}?`)) return;
      const done = await change(ctx, 'POST', '/vault/access/names/remove', {name: n.name}, `Removed ${n.name}.`);
      if (done) await render();
    };
    const nameBlocked = accessBlocked(ctx, 'approve');
    content.append(panel('Names',
      el('form', {class: 'inline', id: 'name-form', onsubmit: async (event) => {
        event.preventDefault();
        const name = nName.value.trim(), target = nTarget.value.trim();
        if (!name || !target) return;
        const done = await change(ctx, 'PUT', '/vault/access/names', {name, target}, `Named ${target} ${name}.`);
        if (done) await render();
      }}, field('Name', nName), field('Target', nTarget), el('button', {type: 'submit', class: 'btn btn-primary', id: 'name-submit', text: 'Set name',
                                        disabled: Boolean(nameBlocked), title: nameBlocked})),
      table(['Name', 'Target', ''], data.names.map(n => el('tr', {'data-name': n.name},
        el('td', {class: 'strong mono', text: n.name}), el('td', {class: 'mono', text: n.target}),
        el('td', {}, accessButton(ctx, 'write', {'data-action': 'remove', text: 'Remove'}, unname(n))))),
      'No name.')));
  };

  // A principal's g-* memberships against what its grants need, read and synced with
  // the administrator's management session (never OmniLink's own identity).
  async function membershipDialog(ctx, principal) {
    let result;
    try {
      result = await api(ctx.session, 'GET', `/vault/access/membership?principal=${encodeURIComponent(principal)}`);
    } catch (_) {
      return;
    }
    if (!live(ctx)) return;
    if (!result.ok) {
      notify(failure(result), false);
      return;
    }
    const m = result.data;
    const projects = Object.entries(m.projects);
    const blocked = can(ctx, 'write') ? null : 'The write permission is needed: the API would refuse it.';
    const card = el('div', {class: 'dialog', id: 'membership-card', role: 'dialog', 'aria-modal': 'true',
                            'aria-labelledby': 'membership-title'},
      el('div', {class: 'kicker', text: 'Group membership'}),
      el('div', {class: 'dialog-title', id: 'membership-title', text: `${principal} on the backend`}),
      el('div', {class: 'state', id: 'membership-drift', 'data-drift': String(m.drift)}, glyph(m.drift ? 'needs' : 'held'),
        m.drift ? 'Drift: the memberships are not what the grants need.' : 'In step with the grants.'),
      table(['Project', 'Needs', 'Member of', 'Missing groups'], projects.map(([project, e]) =>
        el('tr', {'data-project': project, 'data-drift': String(e.drift)},
          el('td', {class: 'strong', text: project}), el('td', {text: e.needed || 'none'}),
          el('td', {text: e.member_of.length ? e.member_of.join(', ') : 'none'}),
          el('td', {class: 'mono', text: e.no_group.length ? e.no_group.join(', ') : '—'}))), 'No project.'),
      m.other_groups ? el('p', {class: 'muted', id: 'membership-other',
        text: `Also a member of ${m.other_groups} other group(s) outside these projects (not named, not changed).`}) : null,
      el('div', {class: 'dialog-actions'},
        el('button', {type: 'button', class: 'btn btn-secondary', text: 'Close', onclick: closeDialog}),
        el('button', {type: 'button', class: 'btn btn-primary', id: 'membership-sync', text: 'Sync to the grants',
                      disabled: Boolean(blocked) || !m.drift, title: blocked, onclick: async () => {
          if (!live(ctx) || !window.confirm(`Set ${principal}'s g-* memberships to what its grants need?`)) return;
          const done = await change(ctx, 'POST', '/vault/access/membership/sync', {principal});
          if (done === null) return;
          const missing = done.no_group.length ? ` No such group: ${done.no_group.join(', ')}.` : '';
          const conflict = (done.conflict || []).length
            ? ` Changed by someone else at the same time: ${done.conflict.join(', ')}. Check those groups.` : '';
          closeDialog();
          await membershipDialog(ctx, principal);
          if (!live(ctx)) return;
          notify((done.changed.length ? `Synced ${principal}: changed ${done.changed.join(', ')}.`
            : `Nothing to change for ${principal}.`) + missing + conflict, !missing && !conflict);
        }})));
    quiet();
    clear(document.getElementById('dialog-root')).append(
      el('div', {class: 'backdrop', onclick: (ev) => { if (ev.target === ev.currentTarget) closeDialog(); }}, card));
  }

  VIEW_BUILDERS['vault-health'] = async (ctx, content) => {
    content.append(lede('The backend host\'s local monitor (monitor.py): its last result, as it wrote it. The monitor also ' +
      'pushes a heartbeat to the external alerting service; this page is a view, not the alarm.'));
    if (adminOnly(ctx, content, 'vault-health')) return;
    const [h] = await load(ctx, '/vault/health');
    if (h === null) {
      content.append(unavailable('the monitor status'));
      return;
    }
    if (!h.configured) {
      content.append(el('div', {class: 'empty', id: 'health-not-configured',
        text: 'No monitor status file is configured (management.health_file in the vault file).'}));
      return;
    }
    if (!h.readable) {
      content.append(el('div', {class: 'callout', id: 'health-unreadable',
        text: 'The monitor status file cannot be read: the monitor may not have run yet, or the file is not readable by OmniLink.'}));
      return;
    }
    const yes = (v, good, bad) => v === null ? el('td', {class: 'muted', text: 'not reported'}) : stateCell(v ? 'held' : 'stale', v ? good : bad);
    content.append(panel('Last check', table(['Item', 'Value'], [
      el('tr', {'data-health': 'checked'}, el('td', {text: 'Checked'}),
        stateCell(h.stale ? 'stale' : 'held', h.checked_at ? `${timeOf(h.checked_at)} · ${duration(h.age_seconds)} ago${h.stale ? ' (stale: the monitor stopped?)' : ''}` : 'unknown')),
      el('tr', {}, el('td', {text: 'Check'}), el('td', {text: h.mode || '—'})),
      el('tr', {'data-health': 'result'}, el('td', {text: 'Result'}), stateCell(h.ok ? 'held' : 'stale', h.ok ? 'OK' : 'Problem')),
      el('tr', {}, el('td', {text: 'Audit log writable'}), yes(h.audit_writable, 'Yes', 'No')),
      el('tr', {}, el('td', {text: 'Certificate (30 days)'}), yes(h.certificate_ok_30_days, 'Valid', 'Expires soon')),
      el('tr', {}, el('td', {text: 'Last snapshot'}),
        el('td', {text: h.snapshot_age_hours === null ? 'not reported' : `${h.snapshot_age_hours} hours ago`})),
      ...Object.entries(h.volumes).map(([path, pct]) => el('tr', {}, el('td', {class: 'mono', text: path}),
        stateCell(pct >= 90 ? 'stale' : pct >= 75 ? 'needs' : 'held', `${pct}% used`))),
    ])));
    content.append(panel('Problems', h.problems.length
      ? el('ul', {id: 'health-problems'}, h.problems.map(t => el('li', {text: t})))
      : el('div', {class: 'muted', text: 'None.'})));
    if (h.notes.length) content.append(panel('Notes', el('ul', {}, h.notes.map(t => el('li', {text: t})))));
  };

  VIEW_BUILDERS['vault-backend'] = async (ctx, content) => {
    content.append(lede('The backend this gateway is configured for. It is changed offline, in the vault file, never ' +
      'from here.'));
    if (adminOnly(ctx, content, 'vault-backend')) return;
    const [b] = await load(ctx, '/vault/backend');
    if (b === null) {
      content.append(unavailable('the backend identity'));
      return;
    }
    if (!b.configured) {
      content.append(el('div', {class: 'empty', id: 'backend-not-configured', text: 'No vault is configured.'}));
      return;
    }
    const m = b.management;
    content.append(panel('Backend', table(['Item', 'Value'], [
      ['Product', VAULT_PRODUCT[b.backend] || '—'], ['Version', b.version || '—'], ['Address', b.address],
      ['Server name (TLS)', b.server_name], ['Cluster', b.cluster_name ? `${b.cluster_name} · ${b.cluster_id}` : (b.cluster_id || '—')],
      ['Pinned CA (SHA-256)', b.ca_sha256.length ? b.ca_sha256.join(' ') : 'unreadable'],
      ['Runtime AppRole mount', b.runtime_mount],
      ['Dashboard sign-in', m ? `${m.user} on ${m.mount} (policy ${m.policy})` : 'not configured'],
      ['Projects', m && m.projects.length ? m.projects.join(', ') : '—'],
      ['Reveal', m ? (m.reveal ? 'on' : 'off') : '—'],
    ].map(([k, v]) => el('tr', {}, el('td', {text: k}), el('td', {class: 'mono', 'data-backend': k, text: v}))))));
  };

  function vaultSignInDialog(ctx) {
    if (!live(ctx)) return;
    const password = el('input', {type: 'password', id: 'vault-password', class: 'input', autocomplete: 'off',
                                  spellcheck: 'false', 'aria-label': 'Dashboard user password', required: true});
    const code = el('input', {type: 'text', id: 'vault-code', class: 'input', autocomplete: 'one-time-code',
                              inputmode: 'numeric', maxlength: '8', pattern: '[0-9]{6,8}', spellcheck: 'false',
                              'aria-label': 'Authenticator code (TOTP)', required: true});
    const form = el('form', {class: 'dialog', id: 'vault-sign-in-card', role: 'dialog', 'aria-modal': 'true',
                             'aria-labelledby': 'vault-sign-in-title', autocomplete: 'off', onsubmit: async (event) => {
      event.preventDefault();
      const body = {password: password.value, code: code.value.trim()};
      password.value = '';                       // never kept: sent once, then gone from the page
      code.value = '';
      if (!body.password || !body.code) return;
      const done = await change(ctx, 'POST', '/vault/session', body, 'Signed in to the backend.');
      body.password = '';
      if (done === null) return;
      if (ctx.session === session && typeof done.session === 'string') ctx.session.vaultSession = done.session;
      closeDialog();
      await render();
    }},
      el('div', {class: 'kicker', text: 'OmniLink Vault'}),
      el('div', {class: 'dialog-title', id: 'vault-sign-in-title', text: 'Sign in to the backend'}),
      el('p', {class: 'muted', text: 'The dashboard user\'s password and the current code from your authenticator. ' +
        'They are sent once to OmniLink, which signs in to the backend; neither is kept.'}),
      field('Password', password), field('Authenticator code (TOTP)', code),
      el('div', {class: 'dialog-actions'},
        el('button', {type: 'button', class: 'btn btn-secondary', text: 'Cancel', onclick: closeDialog}),
        el('button', {type: 'submit', class: 'btn btn-primary', id: 'vault-sign-in-submit', text: 'Sign in →'})));
    const dialog = el('div', {class: 'backdrop', onclick: (event) => { if (event.target === event.currentTarget) closeDialog(); }},
      form);
    quiet();
    clear(document.getElementById('dialog-root')).append(dialog);
    password.focus();
  }

  // While a management session is open and the page is visible, tell OmniLink the
  // dashboard is active (it renews the backend token only then), and notice an ended one.
  setInterval(async () => {
    const s = session;
    if (s === null || !s.vaultSession || document.visibilityState !== 'visible') return;
    try {
      const v = await api(s, 'GET', '/vault/status');
      if ((v.ok && !v.data.session) || v.status === 409) {
        s.vaultSession = null;
        if (view === 'vault' && !changing()) await render();
      }
    } catch (_) {
      // stale or failed: the next tick tries again
    }
  }, 60000);

  // Leaving the page (including into the back-forward cache) ends the session, so a
  // restored page never holds a token. A sign-in still waiting for its answer is
  // abandoned too.
  window.addEventListener('pagehide', () => {
    signInAttempt += 1;
    abandonOAuth();
    if (candidate !== null) {
      candidate.controller.abort();
      candidate = null;
    }
    if (session !== null) signOut(null);
  });
})();
