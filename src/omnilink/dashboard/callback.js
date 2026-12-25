// OmniLink dashboard: the OAuth sign-in's callback (4a-2).
//
// The authorization server sends the browser here with ?code=…&state=… (or
// ?error=…). This page hands them to the dashboard that started the sign-in, over
// a same-origin BroadcastChannel, and closes. It never exchanges the code itself:
// only the page holding the PKCE verifier can, and that verifier never leaves its
// memory. The code is removed from the address bar at once, and nothing is stored.
'use strict';

(() => {
  const params = new URLSearchParams(window.location.search);
  window.history.replaceState(null, '', window.location.pathname);   // the code leaves the address bar
  const message = {type: 'omnilink-oauth', state: params.get('state') || '',
                   code: params.get('code') || '', error: params.get('error') || ''};
  const status = document.getElementById('callback-status');
  try {
    const channel = new BroadcastChannel('omnilink-oauth');
    channel.postMessage(message);
    channel.close();
    status.textContent = 'Signed in. You can close this window.';
  } catch (_) {
    status.textContent = 'This browser cannot complete the sign-in. Close this window.';
  }
  window.close();
})();
