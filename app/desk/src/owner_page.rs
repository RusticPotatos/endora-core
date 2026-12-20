//! Owner requests (work #267), interface: the one owner page (`GET /owner`, only with the flag
//! on). Static HTML with one fixed inline script and no form: its button calls the preview and
//! confirm routes from the script, which writes every server value with `textContent` only, keeps
//! the preview token in a variable only (never a URL, a cookie or storage) and polls the task
//! route every 5 s for at most 15 minutes. The page's own policy allows exactly that script (by its
//! SHA-256) and connections to this origin; every other route keeps the Desk's global policy.
//!
//! Work #336 made it readable on a phone: a viewport, full-width 16px inputs, tap-to-fill chips for
//! the allowlisted profiles (the only values rendered into the markup, escaped, with no inline
//! handler), and Steps 1, 2 and 3 that appear in turn. The script itself holds no templated value,
//! so its digest in the policy stays fixed for a given build.
//!
//! This is the only source file that may name a button, an input or a fetch call.

use sha2::{Digest, Sha256};

/// The fixed script (no templating).
pub const SCRIPT: &str = r#"(function () {
  'use strict';
  var token = null, csrf = null, timer = null, polls = 0;
  var HINTS = {
    403: 'The Desk refused this. Check the request, the profile and the step-up secret.',
    409: 'That preview was already used or has expired. Tap Preview again.',
    429: 'Too many tries in a minute. Wait a moment, then try again.'
  };
  function el(id) { return document.getElementById(id); }
  function say(id, text) { el(id).textContent = text; }
  function show(id, on) { el(id).hidden = !on; }
  function banner(id, kind, text) {
    var b = el(id);
    b.className = 'banner ' + kind;
    b.textContent = text;
    b.hidden = false;
  }
  function clear(id) { var b = el(id); b.textContent = ''; b.hidden = true; }
  function list(id, items) {
    var ul = el(id);
    while (ul.firstChild) { ul.removeChild(ul.firstChild); }
    if (!items || !items.length) { items = ['none']; }
    items.forEach(function (t) { var li = document.createElement('li'); li.textContent = String(t); ul.appendChild(li); });
  }
  function shortOf(h) {
    var hex = h.indexOf(':') >= 0 ? h.slice(h.indexOf(':') + 1) : h;
    return hex.length >= 24 ? hex.slice(0, 8) + ' ... ' + hex.slice(-8) : hex;
  }
  function kindOf(state) {
    if (state === 'verified_ok') { return 'ok'; }
    if (state === 'failed' || state === 'refused') { return 'err'; }
    return 'info';
  }
  function taskLine(t) {
    var reason = t.reason ? ' (' + String(t.reason) + ')' : '';
    return String(t.state || 'unknown') + reason;
  }
  function send(path, body, extra) {
    var h = { 'Content-Type': 'application/json' };
    if (extra) { h['X-Desk-Csrf'] = extra; }
    return fetch(path, { method: 'POST', headers: h, body: JSON.stringify(body), credentials: 'same-origin', cache: 'no-store', redirect: 'error' })
      .then(function (r) { return r.json().then(function (j) { return { status: r.status, body: j }; }); });
  }
  function failed(id, r, tail) {
    var e = (r.body && r.body.error) || {};
    var hint = HINTS[r.status] ? HINTS[r.status] + ' ' : '';
    banner(id, 'err', hint + 'Refused (' + String(r.status) + '): ' + String(e.message || 'no answer') + (tail || ''));
  }
  function poll(path) {
    if (timer) { clearInterval(timer); }
    polls = 0;
    var tick = function () {
      polls += 1;
      if (polls > 180) { clearInterval(timer); banner('state', 'info', 'Stopped polling. Reload to look again.'); return; }
      fetch(path, { credentials: 'same-origin', cache: 'no-store', redirect: 'error' })
        .then(function (r) { return r.json(); })
        .then(function (j) {
          var t = (j && j.task) || {};
          banner('state', kindOf(t.state), taskLine(t));
          list('lines', t.output_lines || []);
          if (t.state === 'verified_ok' || t.state === 'failed' || t.state === 'refused') { clearInterval(timer); }
        })
        .catch(function () { banner('state', 'err', 'unknown (no answer)'); });
    };
    tick();
    timer = setInterval(tick, 5000);
  }
  Array.prototype.forEach.call(document.querySelectorAll('.chip'), function (c) {
    c.addEventListener('click', function () { el('phrase').value = c.getAttribute('data-phrase') || ''; });
  });
  el('phrase').addEventListener('keydown', function (e) {
    if (e.key === 'Enter') { e.preventDefault(); el('preview').click(); }
  });
  el('preview').addEventListener('click', function () {
    token = null; csrf = null; el('confirm').disabled = true;
    if (timer) { clearInterval(timer); timer = null; }
    show('step2', false); show('step3', false); show('result', false);
    clear('msg'); clear('msg3');
    el('preview').disabled = true;
    send('/api/v1/owner/preview', { phrase: el('phrase').value }).then(function (r) {
      el('preview').disabled = false;
      if (r.status !== 200) { failed('msg', r); return; }
      var d = r.body;
      var h = String(d.request_hash || '');
      say('template', String(d.template || ''));
      say('hash', String(d.request_hash || ''));
      say('hashshort', shortOf(h));
      say('prompt', String(d.prompt || ''));
      show('promptrow', !!d.prompt);
      say('origin', String(d.origin || ''));
      list('effects', d.effects);
      list('readback', d.readback);
      show('step2', true);
      if (d.confirm_required) {
        token = d.token; csrf = d.csrf; el('confirm').disabled = false;
        show('step3', true);
        banner('msg', 'info', 'Preview ready. Nothing is queued until you confirm in Step 3.');
      } else {
        var t = d.task || {};
        say('task', String(t.task_id || ''));
        banner('state', kindOf(t.state), taskLine(t));
        show('result', true);
        banner('msg', 'info', 'This is a read, so there is nothing to confirm.');
      }
      el('step2').scrollIntoView();
    }).catch(function () { el('preview').disabled = false; banner('msg', 'err', 'unknown (no answer)'); });
  });
  el('confirm').addEventListener('click', function () {
    if (!token) { return; }
    var body = { token: token };
    var su = el('stepup');
    if (su && su.value) { body.step_up = su.value; }
    clear('msg3');
    el('confirm').disabled = true;
    send('/api/v1/owner/confirm', body, csrf).then(function (r) {
      token = null;
      if (r.status === 200) {
        say('task', String(r.body.task_id || ''));
        show('step3', false);
        banner('msg', 'ok', 'Queued. The task is below.');
        show('result', true);
        poll(String(r.body.readback || ''));
        el('result').scrollIntoView();
      } else if (r.status === 202) {
        say('task', String(r.body.task_id || ''));
        banner('msg3', 'info', 'Uncertain: check the task status before trying again.');
        show('result', true);
        poll(String(r.body.readback || ''));
      } else {
        failed('msg3', r, ' Tap Preview again to get a new confirmation.');
      }
    }).catch(function () { banner('msg3', 'err', 'unknown (no answer); check the task status before trying again'); });
  });
}());"#;

const STYLE: &str = r#"<style>
:root{color-scheme:light dark;--fg:#1a1a1a;--bg:#f3f4f6;--card:#fff;--line:#6b7480;--muted:#4a5260;--accent:#0b4fc4;--on-accent:#fff;--code:#eceff3;--ok:#0a5c2b;--okbg:#e2f5e8;--err:#8c1111;--errbg:#fde8e8;--info:#12306b;--infobg:#e6eefc}
@media (prefers-color-scheme:dark){:root{--fg:#f1f3f5;--bg:#0f1115;--card:#1a1e24;--line:#8b95a3;--muted:#b9c1cc;--accent:#8ab4ff;--on-accent:#06122b;--code:#10131a;--ok:#9be8b2;--okbg:#0f3320;--err:#ffbcbc;--errbg:#431616;--info:#c7d8ff;--infobg:#172544}}
*,*::before,*::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,-apple-system,sans-serif}
main{max-width:40rem;margin:0 auto;padding:1rem}
a{color:var(--accent);display:inline-block;padding:.5rem 0;min-height:44px}
h1{font-size:1.6rem;margin:.2rem 0 .4rem}
h2{font-size:1.15rem;margin:0 0 .6rem}
code,pre{font:15px ui-monospace,SFMono-Regular,Menlo,monospace}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--code);padding:.6rem;border-radius:8px;margin:.2rem 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:1rem;margin:1rem 0}
.muted,.meta{color:var(--muted)}
label{display:block;font-weight:600;margin:.6rem 0 .3rem}
input{display:block;width:100%;max-width:100%;min-height:44px;padding:.6rem .75rem;font:16px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--fg);background:var(--card);border:2px solid var(--line);border-radius:8px}
input:focus,button:focus-visible,a:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
button{min-height:44px;font:16px/1.2 system-ui,-apple-system,sans-serif;cursor:pointer}
button.primary{display:block;width:100%;max-width:100%;padding:.7rem 1rem;font-weight:700;color:var(--on-accent);background:var(--accent);border:2px solid var(--accent);border-radius:8px}
button:disabled{opacity:.45;cursor:not-allowed}
.chips{list-style:none;padding:0;margin:.4rem 0 1rem;display:flex;flex-wrap:wrap;gap:.5rem}
.chip{max-width:100%;padding:.5rem .9rem;font:15px ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere;color:var(--fg);background:transparent;border:2px solid var(--accent);border-radius:999px}
dl.rows{margin:0}
dl.rows dt{margin:.9rem 0 .2rem;font-size:.8rem;font-weight:700;letter-spacing:.04em;text-transform:uppercase;color:var(--muted)}
dl.rows dd{margin:0;overflow-wrap:anywhere}
ul{margin:.2rem 0;padding-left:1.2rem}
.hashbox{padding:.7rem;background:var(--code);border:2px solid var(--line);border-radius:8px;font:15px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere;word-break:break-all}
.banner{padding:.7rem .9rem;margin:.8rem 0;border-radius:8px;border:2px solid;font-weight:600;overflow-wrap:anywhere}
.banner.ok{color:var(--ok);background:var(--okbg);border-color:var(--ok)}
.banner.err{color:var(--err);background:var(--errbg);border-color:var(--err)}
.banner.info{color:var(--info);background:var(--infobg);border-color:var(--info)}
[hidden]{display:none!important}
</style>"#;

/// Escape text for an HTML attribute or element body.
fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// One tap-to-fill chip per allowlisted profile: plain escaped text, a `data-phrase` the one
/// script copies into the request box, and no inline handler.
fn chips(profiles: &[String]) -> String {
    if profiles.is_empty() {
        return "<p class=\"muted\">No repair profiles are allowlisted on this Desk, so only status requests work.</p>".to_owned();
    }
    let mut out = String::from("<ul class=\"chips\" id=\"profiles\">");
    for p in profiles {
        let phrase = esc(&format!("repair {p}"));
        out.push_str(&format!(
            "<li><button type=\"button\" class=\"chip\" data-phrase=\"{phrase}\">{phrase}</button></li>"
        ));
    }
    out.push_str("</ul>");
    out
}

/// The step-up part of Step 3: the field only when the Desk requires one, a plain sentence either way.
fn step_up(required: bool) -> &'static str {
    if required {
        "<p>A step-up secret is required to confirm on this Desk.</p>\
<label for=\"stepup\">Step-up secret</label>\
<input id=\"stepup\" type=\"password\" autocomplete=\"off\">"
    } else {
        "<p class=\"muted\">No step-up secret is needed on this Desk.</p>"
    }
}

/// The page: the profiles the Desk allows (chips and placeholder) and whether Step 3 asks for the
/// step-up secret. Steps 2 and 3 and the result start hidden; the script shows them in turn.
#[must_use]
pub fn page(profiles: &[String], step_up_required: bool) -> String {
    let placeholder = profiles.first().map_or_else(
        || "status TASK_ID".to_owned(),
        |p| esc(&format!("repair {p}")),
    );
    let mut out = String::from(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<meta name=\"color-scheme\" content=\"light dark\">\
<title>Endora Desk: owner request</title>",
    );
    out.push_str(STYLE);
    out.push_str(
        "</head><body><main>\
<a href=\"/\">&larr; Desk overview</a>\
<h1>Owner request</h1>\
<p class=\"meta\">Ask the Desk for one bounded repair task on an allowlisted profile, or read the status of a task. \
You see exactly what will happen first. Nothing is queued until you confirm, and nothing is applied to your repository.</p>\
<section class=\"card\" id=\"step1\"><h2>Step 1: Ask</h2>\
<label for=\"phrase\">Your request</label>\
<input id=\"phrase\" type=\"text\" maxlength=\"200\" autocomplete=\"off\" autocapitalize=\"none\" spellcheck=\"false\" enterkeyhint=\"go\" placeholder=\"",
    );
    out.push_str(&placeholder);
    out.push_str(
        "\">\
<p class=\"muted\">Type <code>repair LABEL/VERIFIER</code> or <code>status TASK_ID</code>, or tap a profile to fill it in:</p>",
    );
    out.push_str(&chips(profiles));
    out.push_str(
        "<button id=\"preview\" type=\"button\" class=\"primary\">Preview</button>\
<div id=\"msg\" class=\"banner info\" role=\"alert\" hidden></div></section>\
<section class=\"card\" id=\"step2\" hidden><h2>Step 2: Review what will happen</h2><dl class=\"rows\">\
<dt>Template</dt><dd><code id=\"template\"></code></dd>\
<dt>Request hash</dt><dd><div class=\"hashbox\"><code id=\"hash\"></code></div>\
<p class=\"muted\">Short form to compare by eye (first 8 and last 8 characters): <code id=\"hashshort\"></code></p></dd>\
<dt>Origin</dt><dd><code id=\"origin\"></code></dd>\
<div id=\"promptrow\" hidden><dt>Prompt</dt><dd><pre id=\"prompt\"></pre></dd></div>\
<dt>Effects</dt><dd><ul id=\"effects\"></ul></dd>\
<dt>Read-back</dt><dd><ul id=\"readback\"></ul></dd>\
</dl></section>\
<section class=\"card\" id=\"step3\" hidden><h2>Step 3: Confirm</h2>",
    );
    out.push_str(step_up(step_up_required));
    out.push_str(
        "<button id=\"confirm\" type=\"button\" class=\"primary\" disabled>Confirm</button>\
<div id=\"msg3\" class=\"banner err\" role=\"alert\" hidden></div></section>\
<section class=\"card\" id=\"result\" hidden><h2>Result</h2>\
<dl class=\"rows\"><dt>Task ID</dt><dd><code id=\"task\"></code></dd></dl>\
<div id=\"state\" class=\"banner info\" role=\"status\"></div><ul id=\"lines\"></ul></section>\
</main><script>",
    );
    out.push_str(SCRIPT);
    out.push_str("</script></body></html>\n");
    out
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
