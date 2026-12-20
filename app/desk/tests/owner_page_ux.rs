//! The owner page on a phone (work #336): what the page itself says before any script runs. The
//! owner opened `/owner` on an iPhone and asked "what do I do here?", so these tests pin the
//! mobile viewport, the readable full-width inputs, the tap-to-fill profile chips (escaped, no
//! inline handler), the Step 1, 2, 3 order with Steps 2 and 3 hidden until a preview succeeds,
//! the stacked preview rows with a wrapping hash box, and the step-up note. Every value is
//! synthetic.

use endora_desk::owner_page::{SCRIPT, csp, page};

fn profiles(list: &[&str]) -> Vec<String> {
    list.iter().map(|p| (*p).to_owned()).collect()
}

/// Everything before the one inline script: markup and style only.
fn markup(html: &str) -> &str {
    html.split("<script>").next().unwrap()
}

fn at(html: &str, needle: &str) -> usize {
    html.find(needle)
        .unwrap_or_else(|| panic!("the page does not contain `{needle}`"))
}

#[test]
fn the_page_is_built_for_a_phone() {
    let html = page(&profiles(&["lab1/check"]), false);
    assert!(
        html.contains("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
    );
    let css = html
        .split("<style>")
        .nth(1)
        .unwrap()
        .split("</style>")
        .next()
        .unwrap();
    assert!(
        css.contains("box-sizing:border-box"),
        "inputs must not overflow the screen"
    );
    assert!(
        css.contains("max-width:100%"),
        "inputs are capped at the screen width"
    );
    assert!(
        css.contains("font:16px") || css.contains("font-size:16px"),
        "16px stops iOS Safari from zooming into a field"
    );
    assert!(
        css.contains("min-height:44px"),
        "touch targets are at least 44px"
    );
    assert!(
        css.contains("prefers-color-scheme:dark"),
        "a dark theme exists"
    );
    assert!(
        css.contains("[hidden]{display:none"),
        "hidden steps stay hidden"
    );
    assert!(
        css.contains("border:2px solid"),
        "the input border is visible, not a faint hairline"
    );
}

#[test]
fn the_page_links_back_to_the_desk_overview() {
    let html = page(&profiles(&[]), false);
    assert!(markup(&html).contains("<a href=\"/\">"), "a back link to /");
    assert!(
        at(&html, "<a href=\"/\">") < at(&html, "<h1>"),
        "the back link comes first"
    );
}

#[test]
fn the_request_box_is_visible_and_explains_itself() {
    let html = page(&profiles(&["lab1/check", "lab2/py-unittest"]), false);
    assert!(html.contains("id=\"phrase\""));
    assert!(
        html.contains("placeholder=\"repair lab1/check\""),
        "the placeholder is a real configured request"
    );
    assert!(html.contains("autocapitalize=\"none\""));
    assert!(
        !html.contains("size=\"60\""),
        "no fixed character width that overflows a phone"
    );
    assert!(
        markup(&html).contains("status TASK_ID"),
        "the other kind of request is explained"
    );
}

#[test]
fn every_allowlisted_profile_is_a_tap_to_fill_chip_without_an_inline_handler() {
    let html = page(&profiles(&["lab1/check", "lab2/py-unittest"]), false);
    for p in ["lab1/check", "lab2/py-unittest"] {
        let chip = format!(
            "<button type=\"button\" class=\"chip\" data-phrase=\"repair {p}\">repair {p}</button>"
        );
        assert!(html.contains(&chip), "no chip for {p}");
    }
    assert_eq!(html.matches("class=\"chip\"").count(), 2);
    assert!(
        SCRIPT.contains("data-phrase"),
        "the one script wires the chips"
    );
    assert!(SCRIPT.contains("addEventListener"));
    assert!(!html.contains("No repair profiles"));
}

#[test]
fn a_hostile_profile_label_cannot_break_out_of_the_markup() {
    let evil = "a\"><script>alert(1)</script>/b";
    let amp = "x&y/'z<";
    let html = page(&profiles(&[evil, amp]), true);
    assert_eq!(
        html.matches("<script").count(),
        1,
        "only the page's own script"
    );
    assert!(!html.contains("alert(1)</script>"), "{html}");
    assert!(!html.contains("\"><script"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(html.contains("a&quot;&gt;"));
    assert!(html.contains("x&amp;y/&#39;z&lt;"));
    assert!(!markup(&html).contains("data-phrase=\"repair a\">"));
}

#[test]
fn no_profiles_says_so_instead_of_showing_an_empty_row() {
    let html = page(&profiles(&[]), false);
    assert!(!html.contains("class=\"chip\""));
    assert!(html.contains("No repair profiles are allowlisted on this Desk"));
    assert!(html.contains("id=\"phrase\""));
}

#[test]
fn the_steps_come_in_order_and_two_and_three_start_hidden() {
    let html = page(&profiles(&["lab1/check"]), true);
    let (s1, s2, s3) = (
        at(&html, "Step 1"),
        at(&html, "Step 2"),
        at(&html, "Step 3"),
    );
    assert!(s1 < s2 && s2 < s3, "Step 1, Step 2, Step 3");
    assert!(
        html.contains("id=\"step2\" hidden"),
        "Step 2 is hidden until a preview"
    );
    assert!(
        html.contains("id=\"step3\" hidden"),
        "Step 3 is hidden until a preview"
    );
    assert!(!html.contains("id=\"step1\" hidden"));
    assert!(html.contains("Review what will happen"));
    assert!(html.contains("<button id=\"confirm\" type=\"button\" class=\"primary\" disabled>"));
    assert!(
        html.contains("Nothing is queued until you confirm"),
        "the first screen says nothing happens yet"
    );
    assert!(at(&html, "id=\"preview\"") < at(&html, "id=\"step2\""));
    assert!(at(&html, "id=\"step2\"") < at(&html, "id=\"confirm\""));
}

#[test]
fn the_preview_is_stacked_rows_not_a_run_on_line() {
    let html = page(&profiles(&["lab1/check"]), false);
    for label in ["Template", "Request hash", "Origin", "Effects", "Read-back"] {
        assert!(
            html.contains(&format!("<dt>{label}</dt>")),
            "no row for {label}"
        );
    }
    assert!(
        !html.contains("Template: <code"),
        "the old smashed-together line is gone"
    );
    assert!(!html.contains("Request hash: <code"));
    for id in [
        "template", "hash", "origin", "prompt", "effects", "readback",
    ] {
        assert!(
            html.contains(&format!("id=\"{id}\"")),
            "the DOM contract keeps #{id}"
        );
    }
    assert!(at(&html, "<dt>Template</dt>") < at(&html, "<dt>Request hash</dt>"));
    assert!(at(&html, "<dt>Request hash</dt>") < at(&html, "<dt>Origin</dt>"));
    assert!(at(&html, "<dt>Origin</dt>") < at(&html, "<dt>Effects</dt>"));
    assert!(at(&html, "<dt>Effects</dt>") < at(&html, "<dt>Read-back</dt>"));
}

#[test]
fn the_request_hash_wraps_in_a_high_contrast_box_and_keeps_its_full_text() {
    let html = page(&profiles(&[]), false);
    assert!(html.contains("class=\"hashbox\""));
    let css = html
        .split("<style>")
        .nth(1)
        .unwrap()
        .split("</style>")
        .next()
        .unwrap();
    assert!(css.contains("overflow-wrap:anywhere") && css.contains("word-break:break-all"));
    assert!(
        html.contains("id=\"hashshort\""),
        "a short form to compare by eye"
    );
    assert!(
        SCRIPT.contains("say('hash', String(d.request_hash"),
        "the full sha256:... text goes into #hash unchanged"
    );
}

#[test]
fn step_up_is_stated_as_required_or_not_and_the_field_exists_only_when_needed() {
    let required = page(&profiles(&["lab1/check"]), true);
    assert!(required.contains("<input id=\"stepup\" type=\"password\""));
    assert!(required.contains("A step-up secret is required"));
    assert!(!required.contains("No step-up secret is needed"));
    let not = page(&profiles(&["lab1/check"]), false);
    assert!(
        !not.contains("id=\"stepup\""),
        "no field to fill when none is needed"
    );
    assert!(not.contains("No step-up secret is needed"));
    assert!(
        SCRIPT.contains("el('stepup')") && SCRIPT.contains("if (su"),
        "the script copes with no field"
    );
}

#[test]
fn the_result_shows_the_task_id_a_status_banner_and_errors_as_banners() {
    let html = page(&profiles(&["lab1/check"]), false);
    assert!(
        html.contains("id=\"result\" hidden"),
        "no result until something is queued"
    );
    assert!(html.contains("<dt>Task ID</dt>") && html.contains("id=\"task\""));
    assert!(html.contains("id=\"state\"") && html.contains("role=\"status\""));
    assert!(html.contains("id=\"msg\"") && html.contains("role=\"alert\""));
    assert!(SCRIPT.contains("banner("), "failures are shown in a banner");
    let css = html
        .split("<style>")
        .nth(1)
        .unwrap()
        .split("</style>")
        .next()
        .unwrap();
    assert!(css.contains(".banner.err") && css.contains(".banner.ok"));
}

#[test]
fn the_page_keeps_the_strict_policy_no_external_url_no_handler_one_script() {
    let html = page(&profiles(&["lab1/check", "lab2/py-unittest"]), true);
    let m = markup(&html);
    for banned in [
        "http://", "https://", " src=", "@import", "url(", "<link", "<iframe", "<form",
    ] {
        assert!(!m.contains(banned), "the markup contains `{banned}`");
    }
    for tok in m.split(|c: char| c.is_whitespace() || c == '<') {
        let attr = tok.split('=').next().unwrap_or("");
        assert!(
            !(tok.contains('=')
                && attr.len() > 2
                && attr.starts_with("on")
                && attr.chars().all(|c| c.is_ascii_lowercase())),
            "inline event handler `{tok}`"
        );
    }
    assert_eq!(html.matches("<script").count(), 1);
    for banned in [
        "innerHTML",
        "outerHTML",
        "eval(",
        "document.write",
        "localStorage",
        "sessionStorage",
        "document.cookie",
        "insertAdjacentHTML",
    ] {
        assert!(!SCRIPT.contains(banned), "the script contains `{banned}`");
    }
    let c = csp();
    assert!(c.starts_with("default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-"));
    assert!(c.ends_with(
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ));
}
