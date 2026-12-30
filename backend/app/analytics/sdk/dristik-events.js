/**
 * Dristik First-Party Behavioral & Conversion Event SDK (v4.2 - Patched)
 * Performance budget: < 15 KB gzipped, async non-blocking, zero dependencies.
 * Privacy invariants:
 *  - Respects explicit consent categories (analytics, replay, experimentation) & withdrawal.
 *  - Never mints/persists IDs before analytics consent is granted; clears both storages on withdrawal.
 *  - Never transmits password, payment/card, CVV, SSN, email, phone, or query-string PII.
 *  - Preserves arrays in sanitization, persists seq in sessionStorage, and falls back to fetch.
 */
(function (w, d) {
  "use strict";
  var t0 = w.performance && w.performance.now ? w.performance.now() : Date.now();
  var cfg = w.DRISTIK_CONFIG || {};
  var endpoint = cfg.endpoint || "/api/v1/enterprise/ingest/events";
  var siteKey = cfg.siteKey || "";
  var domain = cfg.domain || (w.location ? w.location.hostname : "");
  var consent = Object.assign(
    { analytics: false, replay: false, experimentation: false },
    w.__dristikConsent || {}
  );

  var visitorId = null;
  var sessionId = null;
  var seq = 0;
  var loadEpoch = randomToken(6);

  function randomToken(len) {
    if (w.crypto && typeof w.crypto.getRandomValues === "function") {
      var arr = new Uint8Array(Math.ceil(len / 2));
      w.crypto.getRandomValues(arr);
      return Array.prototype.map.call(arr, function (b) { return b.toString(16).padStart(2, "0"); }).join("").slice(0, len);
    }
    return Math.random().toString(36).slice(2, 2 + len);
  }

  function loadSeq() {
    if (!consent.analytics) return 0;
    try {
      if (w.sessionStorage) {
        var raw = w.sessionStorage.getItem("dristik_seq");
        var parsed = raw ? parseInt(raw, 10) : 0;
        if (!isNaN(parsed) && parsed >= 0) return parsed;
      }
    } catch (_) {}
    return seq;
  }

  function saveSeq(nextSeq) {
    seq = nextSeq;
    if (!consent.analytics) return;
    try {
      if (w.sessionStorage) w.sessionStorage.setItem("dristik_seq", String(nextSeq));
    } catch (_) {}
  }

  function nextSeq() {
    var current = Math.max(seq, loadSeq());
    var updated = current + 1;
    saveSeq(updated);
    return updated;
  }

  function loadOrInitIds() {
    if (!consent.analytics) {
      visitorId = null;
      sessionId = null;
      seq = 0;
      return;
    }
    try {
      visitorId = (w.localStorage && w.localStorage.getItem("dristik_vid")) || ("v_" + randomToken(16));
      sessionId = (w.sessionStorage && w.sessionStorage.getItem("dristik_sid")) || ("s_" + randomToken(16));
      if (w.localStorage) w.localStorage.setItem("dristik_vid", visitorId);
      if (w.sessionStorage) w.sessionStorage.setItem("dristik_sid", sessionId);
    } catch (_) {
      visitorId = visitorId || ("v_" + randomToken(16));
      sessionId = sessionId || ("s_" + randomToken(16));
    }
    seq = loadSeq();
  }

  loadOrInitIds();

  var SENSITIVE_RE = /(pass|pwd|card|cc-|cvv|cvc|ssn|aadhaar|pan|email|phone|tel|secret|token|auth)/i;
  var PII_TEXT_RE = /([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|\b(?:\+?\d[\d -]{7,15}\d)\b|\b(?:\d[ -]*?){13,19}\b)/g;

  function scrubUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") return "";
    try {
      var parsed = new URL(rawUrl, w.location ? w.location.origin : "https://localhost");
      return parsed.origin + parsed.pathname;
    } catch (_) {
      return rawUrl.split(/[?#]/)[0];
    }
  }

  function deviceCategory() {
    var width = w.innerWidth || 1280;
    if (width < 768) return "mobile";
    if (width < 1024) return "tablet";
    return "desktop";
  }

  function isBot() {
    var ua = (w.navigator && w.navigator.userAgent) || "";
    return /bot|crawler|spider|headlesschrome|playwright|puppeteer/i.test(ua) || Boolean(w.navigator && w.navigator.webdriver);
  }

  function maskValue(key, val) {
    if (typeof val !== "string") return val;
    if (SENSITIVE_RE.test(String(key || ""))) return "[MASKED]";
    return val.replace(PII_TEXT_RE, "[MASKED]");
  }

  function sanitizeObject(obj, keyHint) {
    if (obj === null || typeof obj !== "object") return maskValue(keyHint, obj);
    if (Array.isArray(obj)) {
      return obj.map(function (item) { return sanitizeObject(item, keyHint); });
    }
    var out = {};
    for (var k in obj) {
      if (!Object.prototype.hasOwnProperty.call(obj, k)) continue;
      out[k] = SENSITIVE_RE.test(k) ? "[MASKED]" : sanitizeObject(obj[k], k);
    }
    return out;
  }

  function stableEventId(name, sid, counter, epoch) {
    return "ev_" + (sid || "anon") + "_" + (epoch || "0") + "_" + counter + "_" + name.replace(/[^a-zA-Z0-9_]/g, "").slice(0, 12);
  }

  function cssSelector(el) {
    if (!el || !el.tagName) return "";
    var tag = el.tagName.toLowerCase();
    if (el.id && !SENSITIVE_RE.test(el.id)) return "#" + el.id;
    return tag;
  }

  function postPayload(body) {
    var beaconSent = false;
    if (w.navigator && typeof w.navigator.sendBeacon === "function") {
      try {
        beaconSent = w.navigator.sendBeacon(endpoint, new Blob([body], { type: "text/plain;charset=UTF-8" }));
      } catch (_) {
        beaconSent = false;
      }
    }
    if (!beaconSent && typeof w.fetch === "function") {
      w.fetch(endpoint, {
        method: "POST",
        mode: "no-cors",
        headers: { "Content-Type": "text/plain;charset=UTF-8" },
        body: body,
        keepalive: true
      }).catch(function () {});
    }
    return beaconSent;
  }

  function send(eventName, extra) {
    if (!consent.analytics || isBot()) return null;
    if (!visitorId || !sessionId) loadOrInitIds();

    var counter = nextSeq();
    var nowMs = w.performance && w.performance.now ? w.performance.now() : Date.now();
    var payload = sanitizeObject(Object.assign({
      event_id: (extra && extra.event_id) || stableEventId(eventName, sessionId, counter, loadEpoch),
      site_key: siteKey,
      domain: domain,
      visitor_id: visitorId,
      session_id: sessionId,
      event_seq: counter,
      event_name: eventName,
      page_url: scrubUrl(w.location ? w.location.href : ""),
      http_referrer: scrubUrl(d.referrer || ""),
      device_category: deviceCategory(),
      viewport_w: w.innerWidth || 0,
      viewport_h: w.innerHeight || 0,
      consent_granted: true,
      consent_categories: {
        analytics: Boolean(consent.analytics),
        replay: Boolean(consent.replay),
        experimentation: Boolean(consent.experimentation)
      },
      sdk_load_ms: Math.round((nowMs - t0) * 100) / 100,
      event_ts_utc: new Date().toISOString()
    }, extra || {}));

    var body = JSON.stringify(payload);
    postPayload(body);
    return payload;
  }

  var recentClicks = [];
  if (d && d.addEventListener) {
    d.addEventListener("click", function (e) {
      var now = Date.now();
      recentClicks = recentClicks.filter(function (c) { return now - c.t < 1000; });
      recentClicks.push({ x: e.clientX, y: e.clientY, t: now });
      var rage = recentClicks.filter(function (c) {
        return Math.abs(c.x - e.clientX) < 30 && Math.abs(c.y - e.clientY) < 30;
      }).length >= 3;
      var target = e.target;
      var interactive = Boolean(target && target.closest && target.closest("a,button,input,select,textarea,[role=button]"));
      send("click", {
        click_x: w.innerWidth ? Math.round((e.clientX / w.innerWidth) * 1000) / 1000 : 0,
        click_y: w.innerHeight ? Math.round((e.clientY / w.innerHeight) * 1000) / 1000 : 0,
        dom_selector: cssSelector(target),
        is_rage_click: rage,
        is_dead_click: !interactive
      });
    }, { passive: true });

    var sentScroll = {};
    w.addEventListener("scroll", function () {
      var docH = Math.max(d.documentElement.scrollHeight - w.innerHeight, 1);
      var pct = Math.min(100, Math.round((w.scrollY / docH) * 100));
      [25, 50, 75, 90, 100].forEach(function (m) {
        if (pct >= m && !sentScroll[m]) {
          sentScroll[m] = true;
          send("scroll_depth", { scroll_depth_pct: m });
        }
      });
    }, { passive: true });

    d.addEventListener("focusin", function (e) {
      var el = e.target;
      if (!el || !el.form) return;
      var fname = el.name || el.id || el.type || "field";
      send("form_field_focus", {
        form_id: el.form.id || el.form.name || "form",
        form_field_name: SENSITIVE_RE.test(fname) || el.type === "password" ? "[MASKED_FIELD]" : fname
      });
    }, { passive: true });
  }

  var pageViewSent = false;
  function sendPageView() {
    if (pageViewSent || !consent.analytics) return;
    if (send("page_view", {})) pageViewSent = true;
  }

  w.DristikSDK = {
    track: send,
    pageView: sendPageView,
    trackBackendFormResult: function (formId, httpStatus) {
      return send("form_submit_result", { form_id: formId, backend_submit_status: httpStatus });
    },
    setConsent: function (next) {
      consent = Object.assign({}, consent, next || {});
      w.__dristikConsent = consent;
      loadOrInitIds();
      sendPageView();
    },
    withdrawConsent: function () {
      consent = { analytics: false, replay: false, experimentation: false };
      w.__dristikConsent = consent;
      visitorId = null;
      sessionId = null;
      seq = 0;
      try {
        if (w.localStorage) w.localStorage.removeItem("dristik_vid");
        if (w.sessionStorage) {
          w.sessionStorage.removeItem("dristik_sid");
          w.sessionStorage.removeItem("dristik_seq");
        }
      } catch (_) {}
    },
    sanitizeObject: sanitizeObject
  };
  sendPageView();
})(typeof window !== "undefined" ? window : globalThis, typeof document !== "undefined" ? document : {});
