//! Owner requests (work #267), interface: the one owner page (`GET /owner`, only with the flag
//! on). Static HTML with one fixed inline script and no form: its button calls the preview and
//! confirm routes from the script, which writes every server value with `textContent` only, keeps
//! the preview token in a variable only (never a URL, a cookie or storage) and polls the task
//! route every 5 s for at most 15 minutes. The page's own policy allows exactly that script (by its
//! SHA-256) and connections to this origin; every other route keeps the Desk's global policy.
//!
//! This is the only source file that may name a button, an input or a fetch call.

use sha2::{Digest, Sha256};

/// The fixed script (no templating).
pub const SCRIPT: &str = r#"(function () {
  'use strict';
  var token = null, csrf = null, timer = null, polls = 0;
  function el(id) { return document.getElementById(id); }
  function say(id, text) { el(id).textContent = text; }
  function list(id, items) {
    var ul = el(id);
    while (ul.firstChild) { ul.removeChild(ul.firstChild); }
    (items || []).forEach(function (t) { var li = document.createElement('li'); li.textContent = String(t); ul.appendChild(li); });
  }
  function send(path, body, extra) {
    var h = { 'Content-Type': 'application/json' };
    if (extra) { h['X-Desk-Csrf'] = extra; }
    return fetch(path, { method: 'POST', headers: h, body: JSON.stringify(body), credentials: 'same-origin', cache: 'no-store', redirect: 'error' })
      .then(function (r) { return r.json().then(function (j) { return { status: r.status, body: j }; }); });
  }
  function failed(r) {
    var e = (r.body && r.body.error) || {};
    say('state', 'refused (' + String(r.status) + '): ' + String(e.message || 'no answer'));
  }
  function poll(path) {
    if (timer) { clearInterval(timer); }
    polls = 0;
    var tick = function () {
      polls += 1;
      if (polls > 180) { clearInterval(timer); say('state', 'stopped polling; reload to look again'); return; }
      fetch(path, { credentials: 'same-origin', cache: 'no-store', redirect: 'error' })
        .then(function (r) { return r.json(); })
        .then(function (j) {
          var t = (j && j.task) || {};
          say('state', String(t.state || 'unknown') + ' (' + String(t.reason || '') + ')');
          list('lines', t.output_lines || []);
          if (t.state === 'verified_ok' || t.state === 'failed' || t.state === 'refused') { clearInterval(timer); }
        })
        .catch(function () { say('state', 'unknown (no answer)'); });
    };
    tick();
    timer = setInterval(tick, 5000);
  }
  el('preview').addEventListener('click', function () {
    token = null; csrf = null; el('confirm').disabled = true;
    send('/api/v1/owner/preview', { phrase: el('phrase').value }).then(function (r) {
      if (r.status !== 200) { failed(r); return; }
      var d = r.body;
      say('template', String(d.template || ''));
      say('hash', String(d.request_hash || ''));
      say('prompt', String(d.prompt || ''));
      say('origin', String(d.origin || ''));
      list('effects', d.effects);
      list('readback', d.readback);
      if (d.confirm_required) {
        token = d.token; csrf = d.csrf; el('confirm').disabled = false;
        say('state', 'previewed; nothing is queued until you confirm');
      } else {
        var t = d.task || {};
        say('state', String(t.state || 'unknown') + ' (' + String(t.reason || '') + ')');
      }
    }).catch(function () { say('state', 'unknown (no answer)'); });
  });
  el('confirm').addEventListener('click', function () {
    if (!token) { return; }
    var body = { token: token };
    var s = el('stepup').value;
    if (s) { body.step_up = s; }
    el('confirm').disabled = true;
    send('/api/v1/owner/confirm', body, csrf).then(function (r) {
      token = null;
      if (r.status === 200 || r.status === 202) {
        say('task', String(r.body.task_id || ''));
        say('state', r.status === 200 ? 'queued' : 'uncertain: check the task status before trying again');
        poll(String(r.body.readback || ''));
      } else { failed(r); }
    }).catch(function () { say('state', 'unknown (no answer); check the task status before trying again'); });
  });
}());"#;

const PAGE_HEAD: &str = "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Endora Desk: owner request</title>\
<style>body{font:15px/1.45 system-ui,sans-serif;max-width:46rem;margin:1.5rem auto;padding:0 1rem;color:#222}\
label{display:block;margin:.6rem 0 .2rem}code,pre{font:13px ui-monospace,monospace}pre{white-space:pre-wrap;background:#f4f4f4;padding:.5rem}\
.meta{color:#555}</style></head><body>\
<h1>Owner request</h1>\
<p class=\"meta\">One bounded repair task for an allowlisted profile, or a status read. You see exactly what will happen before anything is queued; nothing is applied to your repository.</p>\
<label for=\"phrase\">Request (for example: repair LABEL/VERIFIER, or status TASK_ID)</label>\
<input id=\"phrase\" type=\"text\" maxlength=\"200\" autocomplete=\"off\" spellcheck=\"false\" size=\"60\">\
<p><button id=\"preview\" type=\"button\">Preview</button></p>\
<h2>What will happen</h2>\
<p>Template: <code id=\"template\"></code> Request hash: <code id=\"hash\"></code> Origin: <code id=\"origin\"></code></p>\
<pre id=\"prompt\"></pre><ul id=\"effects\"></ul><ul id=\"readback\"></ul>\
<label for=\"stepup\">Step-up secret (only when the Desk requires one)</label>\
<input id=\"stepup\" type=\"password\" autocomplete=\"off\" size=\"40\">\
<p><button id=\"confirm\" type=\"button\" disabled>Confirm</button></p>\
<h2>State</h2><p>Task: <code id=\"task\"></code></p><p id=\"state\">nothing previewed</p><ul id=\"lines\"></ul>\
<script>";

const PAGE_TAIL: &str = "</script></body></html>\n";

/// The page.
#[must_use]
pub fn page() -> String {
    format!("{PAGE_HEAD}{SCRIPT}{PAGE_TAIL}")
}

/// Standard base64 (with padding).
#[must_use]
pub fn base64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18u32, 12, 6, 0].iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(A[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The page's route-scoped policy: the global one plus the script's digest and this origin.
#[must_use]
pub fn csp() -> String {
    format!(
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{}'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        base64(&Sha256::digest(SCRIPT.as_bytes()))
    )
}
