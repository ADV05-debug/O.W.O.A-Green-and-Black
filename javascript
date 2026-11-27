(function () {
  'use strict';

  // Capture origFetch up-front so the token-refresh path can use the original
  // implementation regardless of any later wrapping. Bare-function call would
  // be `this=undefined` under strict mode, so we always invoke with .call(window).
  var origFetch = (typeof window.fetch === 'function') ? window.fetch : null;

  function getToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    if (meta) return meta.getAttribute('content');
    // iframe modals: read from parent (same-origin only)
    try {
      if (window.parent && window.parent !== window) {
        var pmeta = window.parent.document.querySelector('meta[name="csrf-token"]');
        if (pmeta) return pmeta.getAttribute('content');
      }
    } catch (e) {}
    return null;
  }

  // Mirror getToken's parent-fallback so iframe modals see the refreshed value.
  function setToken(newToken) {
    var meta = document.querySelector('meta[name="csrf-token"]');
    if (meta) meta.setAttribute('content', newToken);
    try {
      if (window.parent && window.parent !== window) {
        var pmeta = window.parent.document.querySelector('meta[name="csrf-token"]');
        if (pmeta) pmeta.setAttribute('content', newToken);
      }
    } catch (e) {}
  }

  // Single-flight refresh: concurrent 422s coalesce to one /csrf_token GET.
  // We do NOT retry the original failing request â€” subsequent mutating
  // requests pick up the fresh meta tag. Engine saves are full-state, so a
  // cascade of failed in-flight commands self-recovers once the next save
  // catches up.
  //
  // Cooldown after a failed refresh prevents endpoint spam when the refresh
  // GET itself is broken (5xx, network down): without it, every queued
  // failing save would fire another refresh attempt.
  var pendingRefresh = null;
  var lastRefreshFailedAt = 0;
  var REFRESH_FAIL_COOLDOWN_MS = 5000;
  function refreshCsrfToken() {
    if (pendingRefresh) return pendingRefresh;
    if (!origFetch) return null;
    if (Date.now() - lastRefreshFailedAt < REFRESH_FAIL_COOLDOWN_MS) return null;
    pendingRefresh = origFetch.call(window, '/csrf_token', { credentials: 'same-origin' })
      .then(function (response) {
        if (!response.ok) throw new Error('csrf refresh status ' + response.status);
        return response.json();
      })
      .then(function (data) {
        if (data && data.token) setToken(data.token);
        return data && data.token;
      })
      .catch(function (e) {
        lastRefreshFailedAt = Date.now();
        try { console.warn('[flowlab] csrf token refresh failed:', e); } catch (e2) {}
        return null;
      })
      .then(function (token) {
        pendingRefresh = null;
        return token;
      });
    return pendingRefresh;
  }

  function isSameOrigin(url) {
    if (!url) return true;
    if (/^https?:\/\//i.test(url) === false) return true;
    try {
      var a = document.createElement('a');
      a.href = url;
      return a.origin === window.location.origin;
    } catch (e) {
      return false;
    }
  }

  function needsToken(method) {
    if (!method) return false;
    var m = method.toUpperCase();
    return m !== 'GET' && m !== 'HEAD' && m !== 'OPTIONS' && m !== 'TRACE';
  }

  var origOpen = XMLHttpRequest.prototype.open;
  var origSend = XMLHttpRequest.prototype.send;
  var origSetRequestHeader = XMLHttpRequest.prototype.setRequestHeader;

  XMLHttpRequest.prototype.open = function (method, url) {
    this.__csrfMethod = method;
    this.__csrfUrl = url;
    this.__csrfHeaderSet = false;
    return origOpen.apply(this, arguments);
  };

  XMLHttpRequest.prototype.setRequestHeader = function (name, value) {
    if (name && name.toLowerCase() === 'x-csrf-token') {
      this.__csrfHeaderSet = true;
    }
    return origSetRequestHeader.apply(this, arguments);
  };

  XMLHttpRequest.prototype.send = function () {
    if (needsToken(this.__csrfMethod) && isSameOrigin(this.__csrfUrl)) {
      if (!this.__csrfHeaderSet) {
        var token = getToken();
        if (token) {
          try {
            this.setRequestHeader('X-CSRF-Token', token);
          } catch (e) {}
        }
      }
      // 422 on a mutating same-origin request means the token didn't match
      // the session (typically a long-lived tab whose session rotated).
      // Fire a single-flight refresh so the meta tag is current for the
      // engine's retry. The original 422 is passed through unchanged.
      this.addEventListener('load', function () {
        if (this.status === 422) refreshCsrfToken();
        else if (this.status === 401) maybePromptReauth();
      });
    }
    return origSend.apply(this, arguments);
  };

  // --- Re-auth on save 401 -------------------------------------------------
  // A 401 on a mutating same-origin request means the session is gone (cookie
  // and auth_token both invalid). Unlike a 422 (CSRF) we can't refresh it from
  // the client â€” the user must re-prove identity. We surface a small modal that
  // opens the correct login (server-computed reauth_url, role/domain aware) in
  // a popup, then poll the perms oracle until they're back and dismiss. Engine
  // saves are full-state, so the next save after re-auth captures everything.
  var reauthInProgress = false;

  function bootParam(name, fallback) {
    try {
      var v = window.flowlabInitObj && flowlabInitObj.parameters && flowlabInitObj.parameters[name];
      return (v == null || v === '') ? fallback : v;
    } catch (e) { return fallback; }
  }

  // Only prompt users who were signed in at page load. Anonymous viewers have
  // nothing to re-auth to, and the engine already greys out their save UI.
  function bootedLoggedIn() {
    return String(bootParam('uid', '')).length > 0;
  }

  // True only when the running engine supports the re-auth replay flow, i.e.
  // it exposes retrySaves on the embed element (lime.embed target "builder").
  // This is the gate that keeps the modal dormant on the production engine
  // (Lychee): page_init.js ships with flowlab-site (daily) well ahead of the
  // engine (slow release), so without this the modal would fire for Lychee
  // users, double up with the engine's own "couldn't save" alert, and promise
  // an automatic save the engine can't perform. With the gate it does nothing
  // until the engine that registers retrySaves ships, then lights up on its
  // own with no page change.
  function engineSupportsReauth() {
    try {
      var el = document.getElementById('builder');
      return !!(el && typeof el.retrySaves === 'function');
    } catch (e) { return false; }
  }

  // Ask the engine to replay any saves it held on a 401. Gated identically;
  // safe to call unconditionally since it checks for the method too.
  function retryEngineSaves() {
    try {
      var el = document.getElementById('builder');
      if (el && typeof el.retrySaves === 'function') el.retrySaves();
    } catch (e) {}
  }

  function maybePromptReauth() {
    if (reauthInProgress || !bootedLoggedIn() || !engineSupportsReauth()) return;
    reauthInProgress = true;
    showReauthModal();
  }

  // In-place login for the save-status element (anonymous sessions, the
  // escalation sheet): same popup + watch mechanics as re-auth, but the
  // caller supplies the UI and MUST invoke this from a click handler so
  // transient activation carries the popup past the blocker. The perms
  // oracle treats any reason other than "not logged in" as success, so
  // this resolves even when the new account gains no save permission on
  // the current game. Returns { blocked: true } when the popup was
  // hard-blocked (caller should fall back to a real link).
  //
  // WHY A POPUP, not a modal/iframe (decided 2026-08-25; do not revisit
  // without new evidence): school SSO (Clever/LTI/Google) forbids
  // running in iframes (X-Frame-Options / frame-ancestors; Google
  // rejects framed OAuth outright), and browser storage partitioning
  // breaks IdP session cookies inside frames (silent login loops). An
  // iframed credential form is also the phishing anti-pattern (no
  // address bar to verify) and password managers distrust it. Popups
  // opened inside a click gesture are rarely blocked; the anchor
  // fallback covers the rest. The only viable alternative is a
  // first-party embedded form with SSO still popping up - duplicated
  // login surface for password users only; hold unless popup friction
  // shows up in real usage.
  // Center the popup over the editor window: without left/top the
  // browser picks an OS-dependent default that lands in odd places.
  // Browsers clamp these to the visible screen, so off-screen math is
  // safe.
  function loginPopupFeatures() {
    var w = 480, h = 640;
    var left = Math.round((window.screenX || 0) + ((window.outerWidth || w) - w) / 2);
    var top = Math.round((window.screenY || 0) + ((window.outerHeight || h) - h) / 2);
    return 'width=' + w + ',height=' + h + ',left=' + left + ',top=' + top;
  }

  // Single-flight: one login popup, one watch. Named-window reuse is NOT
  // enough - the Cloudflare challenge on /users/sign_in (deliberate:
  // that page is the DDoS bots' first target) sets COOP, which severs
  // the popup and CLEARS its window name, so every further click opened
  // a fresh window and each fresh sign_in load made CF more suspicious.
  // A severed handle also lies: closed === true, focus() dead. So:
  // reuse by handle while it's honest, and a cooldown caps reopening
  // when it isn't.
  var loginPopup = null;
  var loginPopupOpenedAt = 0;
  var loginWatchCancel = null;
  var LOGIN_REOPEN_COOLDOWN_MS = 8000;

  window.flowlabOpenLoginPopup = function (onSignedIn, onGaveUp, url) {
    var now = Date.now();
    if (loginPopup) {
      var alive = false;
      try { alive = !loginPopup.closed; } catch (e) {}
      if (alive) {
        // honest handle: bring the existing popup forward, never
        // re-navigate it (each navigation is another CF-suspicious load)
        try { loginPopup.focus(); } catch (e) {}
        return { blocked: false };
      }
      if (now - loginPopupOpenedAt < LOGIN_REOPEN_COOLDOWN_MS) {
        // closed may be a COOP-severance lie; inside the cooldown assume
        // the popup is still out there rather than spawning another
        return { blocked: false };
      }
    }
    var popup = window.open(url || bootParam('reauth_url', '/users/sign_in'),
      'flowlab_login', loginPopupFeatures());
    if (!popup || popup.closed || typeof popup.closed === 'undefined') {
      return { blocked: true };
    }
    loginPopup = popup;
    loginPopupOpenedAt = now;
    if (loginWatchCancel) loginWatchCancel(); // exactly one watch
    loginWatchCancel = startReauthWatch(popup,
      function () {
        try { if (popup && !popup.closed) popup.close(); } catch (e) {}
        loginPopup = null;
        loginWatchCancel = null;
        retryEngineSaves();
        if (onSignedIn) onSignedIn();
      },
      function () {
        loginPopup = null;
        loginWatchCancel = null;
        if (onGaveUp) onGaveUp();
      });
    return { blocked: false };
  };
  window.flowlabLoginUrl = function () { return bootParam('reauth_url', '/users/sign_in'); };

  // One-time stylesheet for the re-auth modal. Consumes the shared editor
  // design tokens (tokens.css) when the page provides them, with Nord-palette
  // fallbacks so it still looks right anywhere page_init.js runs.
  function ensureReauthStyles() {
    if (document.getElementById('flowlab-reauth-styles')) return;
    var css =
      // Declare the face from the same-origin copy: tokens.css points at the
      // cross-origin flowlab.io URL, which lacks CORS headers and so fails to
      // load as a web font off the production host. This keeps the modal in
      // D-DIN regardless of which (or whether a) stylesheet defines it.
      "@font-face{font-family:'D-DIN';font-style:normal;font-weight:400;font-display:swap;" +
        "src:url('/html5/bin/assets/D-DIN.woff2') format('woff2')," +
        "url('/html5/bin/assets/D-DIN.woff') format('woff');}" +
      "#flowlab-reauth-overlay{position:fixed;inset:0;z-index:2147483647;display:flex;" +
        "align-items:center;justify-content:center;background:rgba(9,23,38,0.62);" +
        "-webkit-backdrop-filter:blur(3px);backdrop-filter:blur(3px);" +
        "font-family:var(--font-ui,'D-DIN',system-ui,sans-serif);animation:flrx-fade 160ms ease-out;}" +
      "#flowlab-reauth-overlay .flrx-panel{width:min(380px,92vw);background:var(--surface-panel,#2e3440);" +
        "color:var(--fg-2,#eceff4);border:1px solid rgba(255,255,255,0.05);border-radius:var(--r-panel,10px);" +
        "box-shadow:0 18px 48px rgba(0,0,0,0.5),0 0 0 1px rgba(0,0,0,0.35);overflow:hidden;" +
        "animation:flrx-rise 200ms cubic-bezier(0.16,1,0.3,1);}" +
      "#flowlab-reauth-overlay .flrx-titlebar{display:flex;align-items:center;gap:9px;padding:12px 16px;" +
        "background:var(--modal-titlebar-bg,#262b35);border-bottom:1px solid var(--modal-titlebar-bdr,#1b2028);}" +
      "#flowlab-reauth-overlay .flrx-titlebar svg{width:17px;height:17px;flex:0 0 auto;stroke:var(--accent-warm,#fdcb6e);}" +
      "#flowlab-reauth-overlay .flrx-title{font-size:14px;font-weight:600;letter-spacing:0.02em;color:var(--fg-1,#fff);}" +
      "#flowlab-reauth-overlay .flrx-body{padding:18px 20px 20px;}" +
      "#flowlab-reauth-overlay .flrx-msg{font-size:13px;line-height:1.55;color:var(--fg-2,#eceff4);margin:0 0 18px;}" +
      "#flowlab-reauth-overlay .flrx-hint{font-size:12px;line-height:1.4;color:var(--accent-error,#e17055);margin:0 0 12px;}" +
      "#flowlab-reauth-overlay .flrx-actions{display:flex;align-items:center;gap:16px;}" +
      "#flowlab-reauth-overlay .flrx-btn,#flowlab-reauth-overlay .flrx-link{display:inline-block;" +
        "background:var(--accent-primary,#74b9ff);color:var(--surface-app,#091726);border:0;" +
        "border-radius:var(--r-button,8px);padding:9px 22px;font-family:inherit;font-size:13.5px;font-weight:600;" +
        "text-decoration:none;cursor:pointer;transition:filter 120ms ease,transform 80ms ease;}" +
      "#flowlab-reauth-overlay .flrx-btn:hover,#flowlab-reauth-overlay .flrx-link:hover{filter:brightness(1.08);}" +
      "#flowlab-reauth-overlay .flrx-btn:active,#flowlab-reauth-overlay .flrx-link:active{transform:translateY(1px);}" +
      "#flowlab-reauth-overlay .flrx-btn:disabled{opacity:0.55;cursor:default;filter:none;}" +
      "#flowlab-reauth-overlay .flrx-dismiss{font-size:12px;color:var(--modal-tpl-desc-fg,#88a0b8);cursor:pointer;" +
        "user-select:none;transition:color 120ms ease;}" +
      "#flowlab-reauth-overlay .flrx-dismiss:hover{color:var(--fg-2,#eceff4);}" +
      "@keyframes flrx-fade{from{opacity:0;}to{opacity:1;}}" +
      "@keyframes flrx-rise{from{opacity:0;transform:translateY(10px) scale(0.985);}to{opacity:1;transform:none;}}";
    var style = document.createElement('style');
    style.id = 'flowlab-reauth-styles';
    style.textContent = css;
    (document.head || document.documentElement).appendChild(style);
  }

  function showReauthModal() {
    ensureReauthStyles();

    var overlay = document.createElement('div');
    overlay.id = 'flowlab-reauth-overlay';

    var box = document.createElement('div');
    box.className = 'flrx-panel';

    var titlebar = document.createElement('div');
    titlebar.className = 'flrx-titlebar';
    // key glyph â€” ties the warning to the "sign in" action
    titlebar.innerHTML =
      '<svg viewBox="0 0 24 24" fill="none" stroke-width="2" stroke-linecap="round" ' +
      'stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="15" r="4"></circle>' +
      '<path d="M10.85 12.15 19 4"></path><path d="m18 5 2 2"></path><path d="m15 8 2 2"></path></svg>';
    var title = document.createElement('span');
    title.className = 'flrx-title';
    title.textContent = 'Session expired';
    titlebar.appendChild(title);

    var body = document.createElement('div');
    body.className = 'flrx-body';
    var msg = document.createElement('div');
    msg.className = 'flrx-msg';
    msg.textContent = 'Sign back in to keep saving. Your changes are still here and ' +
      'will save automatically once you are signed in.';
    var actions = document.createElement('div');
    actions.className = 'flrx-actions';
    var btn = document.createElement('button');
    btn.className = 'flrx-btn';
    btn.type = 'button';
    btn.textContent = 'Sign in';
    var dismiss = document.createElement('span');
    dismiss.className = 'flrx-dismiss';
    dismiss.textContent = 'Not now';
    actions.appendChild(btn);
    actions.appendChild(dismiss);
    body.appendChild(msg);
    body.appendChild(actions);

    box.appendChild(titlebar);
    box.appendChild(body);
    overlay.appendChild(box);
    (document.body || document.documentElement).appendChild(overlay);

    var cancelPoll = null;
    function removeOverlay() {
      try { if (overlay.parentNode) overlay.parentNode.removeChild(overlay); } catch (e) {}
    }
    // Tear down everything and re-arm, so a later failed save prompts again
    // rather than silently dropping. Used by both dismiss and success.
    function teardown() {
      if (cancelPoll) { cancelPoll(); cancelPoll = null; }
      removeOverlay();
      reauthInProgress = false;
    }
    // Dismiss leaves editing possible (e.g. to copy work).
    dismiss.addEventListener('click', teardown);

    function startWatch(popup) {
      cancelPoll = startReauthWatch(popup,
        function onSignedBackIn() {
          try { if (popup && !popup.closed) popup.close(); } catch (e) {}
          retryEngineSaves(); // replay the save(s) that 401'd, now authenticated
          teardown();
        },
        function onGaveUp() {           // popup closed without login, or timed out
          if (cancelPoll) { cancelPoll(); cancelPoll = null; }
          btn.disabled = false;
          btn.textContent = 'Sign in';
        });
    }

    // Rare hard-blocked popup: swap the button for a real anchor. An actual
    // link click opening a new tab is the least-blockable option, and the
    // focus-based watcher detects the return without needing a window handle.
    var fallbackShown = false;
    function showBlockedFallback() {
      if (fallbackShown) return;
      fallbackShown = true;
      btn.style.display = 'none';
      var hint = document.createElement('div');
      hint.className = 'flrx-hint';
      hint.textContent = 'Your browser blocked the sign-in popup. Use this link instead:';
      var link = document.createElement('a');
      link.className = 'flrx-link';
      link.href = bootParam('reauth_url', '/users/sign_in');
      link.target = '_blank';
      link.rel = 'noopener';
      link.textContent = 'Sign in';
      body.insertBefore(hint, actions);
      actions.insertBefore(link, dismiss);
    }

    btn.addEventListener('click', function () {
      // Open synchronously in the click handler so transient activation carries
      // it past the popup blocker. window.open returns null (or an already-
      // closed window) when hard-blocked -> fall back to the anchor.
      var popup = window.open(bootParam('reauth_url', '/users/sign_in'),
        'flowlab_reauth', loginPopupFeatures());
      if (!popup || popup.closed || typeof popup.closed === 'undefined') {
        showBlockedFallback();
        startWatch(null); // focus-based detection; no popup handle to track
        return;
      }
      btn.disabled = true;
      btn.textContent = 'Waiting for sign in...';
      startWatch(popup);
    });
  }

  // Watch for the user signing back in, then call onSignedBackIn. Primarily
  // event-driven: we re-check the perms oracle when the editor tab regains
  // focus (i.e. the user returned from the login popup) and when the popup
  // closes, with a slow interval as a fallback. Returns a cancel function.
  // Bounded by a hard deadline so it can never poll forever.
  function startReauthWatch(popup, onSignedBackIn, onGaveUp) {
    var gameId = bootParam('game', '');
    var done = false;
    var deadline = Date.now() + 5 * 60 * 1000; // 5 min backstop

    function stop() {
      if (done) return true;
      done = true;
      clearInterval(timer);
      window.removeEventListener('focus', onFocus);
      return false;
    }
    // onMiss runs only when we positively learn the user is still signed out.
    function check(onMiss) {
      if (done) return;
      if (!gameId || !origFetch) { if (onMiss) onMiss(); return; }
      origFetch.call(window, '/game/perms/' + encodeURIComponent(gameId),
        { credentials: 'same-origin' })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (data) {
          if (done) return;
          if (data && data.reason !== 'not logged in') { stop(); onSignedBackIn(); }
          else if (onMiss) onMiss();
        })
        .catch(function () {}); // network blip: let the next tick retry
    }
    function onFocus() { check(null); }

    var timer = setInterval(function () {
      if (done) return;
      if (Date.now() > deadline) { stop(); onGaveUp(); return; }
      // popup.closed is NOT trustworthy: a COOP-severed popup (the CF
      // challenge page severs) reports closed while the real window
      // lives on - stopping here orphaned exactly that window, and a
      // login completed in it was never noticed. The perms poll is
      // cookie-based on THIS page, severance-immune, and cheap, so on
      // "closed" we just keep polling to the deadline.
      check(null);
    }, 3000);

    window.addEventListener('focus', onFocus);
    return function cancel() { stop(); };
  }

  if (origFetch) {
    window.fetch = function (input, init) {
      init = init || {};
      var method = init.method || (input && input.method) || 'GET';
      var url = (typeof input === 'string') ? input : (input && input.url);
      var mutating = needsToken(method) && isSameOrigin(url);
      if (mutating) {
        var token = getToken();
        if (token) {
          var headers = new Headers(init.headers || (input && input.headers) || {});
          if (!headers.has('X-CSRF-Token')) {
            headers.set('X-CSRF-Token', token);
          }
          init.headers = headers;
        }
      }
      var p = origFetch.call(this, input, init);
      if (mutating) {
        p = p.then(function (response) {
          if (response && response.status === 422) refreshCsrfToken();
          else if (response && response.status === 401) maybePromptReauth();
          return response;
        });
      }
      return p;
    };
  }
})();

/* Restrict window.open() to http/https targets. */
(function () {
  'use strict';

  // The lowercased scheme the browser will actually use for this url, or "".
  function scheme(rawUrl) {
    try {
      return new URL(String(rawUrl), document.baseURI).protocol.toLowerCase();
    } catch (e) {
      try {
        var a = document.createElement('a'); // fallback for browsers without URL()
        a.href = String(rawUrl);
        return (a.protocol || '').toLowerCase();
      } catch (e2) {
        return '';
      }
    }
  }

  function openAllowed(rawUrl) {
    if (rawUrl == null || rawUrl === '') return true; // window.open() -> about:blank, harmless
    var p = scheme(rawUrl);
    if (p === 'about:') return true;                   // explicit about:blank, harmless
    return p === 'http:' || p === 'https:';            // allowlist; everything else fails closed
  }

  var nativeOpen = window.open;
  window.open = function (url) {
    if (!openAllowed(url)) {
      try { console.warn('[flowlab] blocked window.open to disallowed scheme:', String(url)); } catch (e) {}
      return null; // popup-blocked semantics; the engine ignores the return value
    }
    return nativeOpen.apply(this, arguments);
  };
})();

/* Confirm "offline" against our own server before the page sees it. Some
   devices report offline (navigator.onLine false, 'offline' events) while
   the network works, and the editor pauses on that signal. */
(function () {
  'use strict';

  var nativeOnLine = Object.getOwnPropertyDescriptor(Navigator.prototype, 'onLine');
  if (typeof window.fetch !== 'function' || !nativeOnLine || !nativeOnLine.get) return;

  var PROBE_TIMEOUT_MS = 5000;
  var RECHECK_MS = 5000;
  var online = true;      // what the page sees
  var probing = false;
  var passing = false;    // our own re-dispatched events go through

  // Any HTTP response proves the network works; only a network error or
  // timeout counts as offline.
  function probe(done) {
    var finished = false;
    var ctrl = (typeof AbortController === 'function') ? new AbortController() : null;
    function finish(ok) { if (!finished) { finished = true; clearTimeout(timer); done(ok); } }
    var timer = setTimeout(function () { if (ctrl) ctrl.abort(); finish(false); }, PROBE_TIMEOUT_MS);
    window.fetch('/robots.txt?connectivity=' + Date.now(),
      { method: 'HEAD', cache: 'no-store', credentials: 'omit', signal: ctrl ? ctrl.signal : undefined })
      .then(function () { finish(true); }, function () { finish(false); });
  }

  function announce(type) {
    passing = true;
    try { window.dispatchEvent(new Event(type)); } finally { passing = false; }
  }

  function check() {
    if (probing || !online) return;
    probing = true;
    probe(function (ok) {
      probing = false;
      if (ok || !online) return;
      online = false;
      announce('offline');
      recheck();
    });
  }

  // The browser that misreported offline may never send 'online'.
  function recheck() {
    setTimeout(function () {
      if (online) return;
      probe(function (ok) {
        if (online) return;
        if (ok) { online = true; announce('online'); } else { recheck(); }
      });
    }, RECHECK_MS);
  }

  try {
    Object.defineProperty(navigator, 'onLine', { configurable: true, get: function () { return online; } });
  } catch (e) {
    return; // can't control what the page reads, so don't filter events either
  }

  // Registered before any page or engine listener, so stopping it here
  // stops it for everyone.
  window.addEventListener('offline', function (e) {
    if (passing) return;
    e.stopImmediatePropagation();
    check();
  }, true);
  window.addEventListener('online', function () {
    if (!passing) online = true;
  }, true);

  if (!nativeOnLine.get.call(navigator)) check();
})();
