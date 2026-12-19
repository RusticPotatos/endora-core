//! The HTML sanitizer (Slice 7f): an own bounded tag scanner, no regular expressions. What a
//! reader would see is kept apart from what was hidden (scripts, styles, comments, CSS tricks,
//! `hidden` attributes) and from the quoted reply chain. Nothing is fetched, ever.
//!
//! The markup is read as characters, never as bytes, and every case-insensitive search uses an
//! ASCII-only lower-case copy of the same length, so a letter whose lower case is longer (such
//! as U+0130) can never shift where a raw-text element ends.

use std::collections::BTreeSet;

use super::Flag;
use super::text::{html_unescape, is_hidden_format, strip_hidden_format};
use crate::domain::registered_domain;

/// Most tags read from one HTML part.
pub const MAX_TAGS: usize = 5_000;
/// Deepest element nesting tracked in one HTML part.
pub const MAX_STACK: usize = 256;

const VOID: [&str; 14] = [
    "br", "hr", "img", "input", "meta", "link", "base", "area", "col", "embed", "source", "track",
    "wbr", "param",
];
const ACTIVE: [&str; 22] = [
    "script", "style", "iframe", "object", "embed", "applet", "form", "input", "button", "meta",
    "link", "base", "svg", "math", "frame", "frameset", "audio", "video", "canvas", "select",
    "textarea", "dialog",
];
const STRUCTURAL: [&str; 4] = ["head", "title", "noscript", "template"];
const RAW_TEXT: [&str; 2] = ["script", "style"];
const BLOCK: [&str; 16] = [
    "p",
    "div",
    "br",
    "li",
    "tr",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "blockquote",
    "table",
    "ul",
    "ol",
    "hr",
];
const WHITE: [&str; 7] = [
    "#fff",
    "#ffffff",
    "#ffffffff",
    "white",
    "rgb(255,255,255)",
    "rgba(255,255,255,1)",
    "hsl(0,0%,100%)",
];
const URI_ATTRIBUTES: [&str; 9] = [
    "href",
    "src",
    "action",
    "formaction",
    "background",
    "poster",
    "data",
    "srcset",
    "xlink:href",
];
const TAG_SPACE: [char; 5] = [' ', '\t', '\r', '\n', '\x0C'];

/// What one HTML part says, split by who would see it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HtmlScan {
    /// The text a reader would see.
    pub visible: String,
    /// What was hidden: scripts, styles, comments, image alternatives, CSS-hidden text.
    pub hidden: String,
    /// The cited reply chain (`blockquote`).
    pub quoted: String,
    /// What the markup did.
    pub flags: BTreeSet<Flag>,
    /// Hosts the links go to, in order.
    pub links: Vec<String>,
    /// Hidden format characters that only appeared once character references were decoded.
    pub format_chars: usize,
}

/// A URI value as a browser reads its scheme: ASCII white space, controls and hidden format
/// characters dropped, ASCII lower case only.
#[must_use]
pub fn uri_head(value: &str) -> String {
    value
        .chars()
        .filter(|c| (*c as u32) > 32 && *c != '\u{7F}' && !is_hidden_format(*c))
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// A CSS length or number: its value and its unit.
fn num(value: &str) -> Option<(f64, String)> {
    let value = value.trim();
    let chars: Vec<char> = value.chars().collect();
    let mut i = 0;
    if matches!(chars.first(), Some('+' | '-')) {
        i += 1;
    }
    let mut j = i;
    while j < chars.len() && (chars[j].is_ascii_digit() || chars[j] == '.') {
        j += 1;
    }
    if j == i {
        return None;
    }
    let number: String = chars[..j].iter().collect();
    let unit: String = chars[j..].iter().collect();
    number
        .parse::<f64>()
        .ok()
        .map(|n| (n, unit.trim().to_owned()))
}

/// A colour with no opacity: transparent, or an alpha of zero in any notation.
fn clear_color(value: &str) -> bool {
    let v = value.replace(' ', "");
    if v == "transparent" {
        return true;
    }
    if let Some(digits) = v.strip_prefix('#') {
        return (digits.len() == 4 && digits.ends_with('0'))
            || (digits.len() == 8 && digits.ends_with("00"));
    }
    for function in ["rgba(", "hsla(", "rgb(", "hsl("] {
        let Some(inner) = v.strip_prefix(function).and_then(|r| r.strip_suffix(')')) else {
            continue;
        };
        let alpha = if let Some((_, a)) = inner.split_once('/') {
            Some(a)
        } else {
            inner.split(',').nth(3)
        };
        return alpha
            .and_then(num)
            .is_some_and(|(n, unit)| (unit == "%" && n <= 1.0) || (unit.is_empty() && n <= 0.01));
    }
    false
}

/// The comma or space separated arguments inside the first pair of round brackets.
fn args_of(value: &str) -> Option<Vec<String>> {
    let open = value.find('(')?;
    let close = value.rfind(')')?;
    if close < open {
        return None;
    }
    Some(
        value[open + 1..close]
            .replace(',', " ")
            .split_whitespace()
            .map(str::to_owned)
            .collect(),
    )
}

/// Every argument is a number equal to zero.
fn all_zero(args: &[String]) -> bool {
    !args.is_empty() && args.iter().all(|a| num(a).is_some_and(|(n, _)| n == 0.0))
}

/// Clipping and scaling tricks that leave a box with no visible area.
fn clips_everything(decls: &[(String, String)]) -> bool {
    let get = |p: &str| lookup(decls, p);
    let path = get("clip-path").replace(' ', "");
    let first = args_of(get("clip-path"))
        .and_then(|a| a.into_iter().next())
        .unwrap_or_default();
    let n = num(&first);
    if path.starts_with("inset(") && n.as_ref().is_some_and(|(v, u)| u == "%" && *v >= 50.0) {
        return true;
    }
    if path.starts_with("circle(") && n.as_ref().is_some_and(|(v, _)| *v == 0.0) {
        return true;
    }
    if get("clip").replace(' ', "").starts_with("rect(")
        && args_of(get("clip")).is_some_and(|a| all_zero(&a))
    {
        return true;
    }
    transform_collapses(get("transform"))
}

/// A transform that scales a box to nothing on at least one axis: `scale(...)` with a zero
/// argument, `scaleX(0)`, `scaleY(0)`, or `scale3d(...)` with a zero first or second argument,
/// anywhere in the list of transform functions.
fn transform_collapses(transform: &str) -> bool {
    transform.split(')').any(|call| {
        let Some((name, args)) = call.split_once('(') else {
            return false;
        };
        let zero = |a: &str| num(a).is_some_and(|(n, _)| n == 0.0);
        let mut args = args.split(',').map(str::trim);
        match name.trim() {
            "scale" => args.any(zero),
            "scalex" | "scaley" => args.next().is_some_and(zero),
            "scale3d" => args.take(2).any(zero),
            _ => false,
        }
    })
}

/// White in the functional notations, comma or space separated (CSS Color 4): `rgb`/`rgba` with
/// all three channels at 255 or 100%, `hsl`/`hsla` with a lightness of 100%. Any alpha counts:
/// white text is read as hidden.
fn white_function(value: &str) -> bool {
    let v = value.trim();
    let Some((name, inner)) = v.split_once('(') else {
        return false;
    };
    let Some(inner) = inner.trim_end().strip_suffix(')') else {
        return false;
    };
    let parts: Vec<(f64, String)> = inner
        .split(|c: char| c == ',' || c == '/' || c.is_whitespace())
        .filter(|p| !p.is_empty())
        .filter_map(num)
        .collect();
    match name.trim() {
        "rgb" | "rgba" => {
            parts.len() >= 3
                && parts[..3].iter().all(|(n, unit)| {
                    (unit.is_empty() && *n == 255.0) || (unit == "%" && *n == 100.0)
                })
        }
        "hsl" | "hsla" => parts.len() >= 3 && parts[2].1 == "%" && parts[2].0 == 100.0,
        _ => false,
    }
}

/// The last value given to a CSS property, or an empty text.
fn lookup<'a>(decls: &'a [(String, String)], property: &str) -> &'a str {
    decls
        .iter()
        .rev()
        .find(|(p, _)| p == property)
        .map_or("", |(_, v)| v.as_str())
}

/// Whether an inline style makes its text invisible to a reader. Conservative: white text
/// counts as hidden.
#[must_use]
pub fn style_hides(style: &str) -> bool {
    let mut text = style.to_lowercase();
    while let Some(a) = text.find("/*") {
        match text[a + 2..].find("*/") {
            Some(b) => text = format!("{} {}", &text[..a], &text[a + 2 + b + 2..]),
            None => {
                text = format!("{} ", &text[..a]);
                break;
            }
        }
    }
    let decls: Vec<(String, String)> = text
        .split(';')
        .filter_map(|item| item.split_once(':'))
        .map(|(p, v)| {
            // `!` only ever starts `!important` (with white space allowed after it).
            let v = v.split('!').next().unwrap_or("");
            (
                p.trim().to_owned(),
                v.split_whitespace().collect::<Vec<_>>().join(" "),
            )
        })
        .collect();
    let get = |p: &str| lookup(&decls, p);
    let length = |p: &str| num(if get(p).is_empty() { "x" } else { get(p) });
    if get("display") == "none" || matches!(get("visibility"), "hidden" | "collapse") {
        return true;
    }
    if get("mso-hide") == "all" {
        return true;
    }
    if let Some((n, unit)) = length("opacity") {
        if n <= if unit == "%" { 1.0 } else { 0.01 } {
            return true;
        }
    }
    if let Some((n, unit)) = length("font-size") {
        let tiny = n == 0.0
            || (matches!(unit.as_str(), "px" | "pt") && n <= 2.0)
            || (matches!(unit.as_str(), "em" | "rem" | "%") && n <= 0.1);
        if tiny {
            return true;
        }
    }
    if WHITE.contains(&get("color").replace(' ', "").as_str())
        || white_function(get("color"))
        || clear_color(get("color"))
    {
        return true;
    }
    let tiny_box = ["height", "max-height", "width", "max-width"]
        .iter()
        .any(|p| {
            length(p).is_some_and(|(n, unit)| {
                n == 0.0 || (matches!(unit.as_str(), "px" | "pt") && n <= 1.0)
            })
        });
    if tiny_box && get("overflow") == "hidden" {
        return true;
    }
    if clips_everything(&decls) {
        return true;
    }
    if length("text-indent").is_some_and(|(n, _)| n <= -500.0) {
        return true;
    }
    matches!(get("position"), "absolute" | "fixed")
        && [
            "left",
            "right",
            "top",
            "bottom",
            "margin-left",
            "margin-top",
        ]
        .iter()
        .any(|p| length(p).is_some_and(|(n, _)| n <= -1000.0))
}

/// One tag read at `h[i]` (a less-than sign).
struct Tag {
    end: usize,
    name: String,
    closing: bool,
    attrs: Vec<(String, String)>,
}

impl Tag {
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// The tag at `h[i]`, or `None` when the less-than sign does not open one.
fn read_tag(h: &[char], i: usize) -> Option<Tag> {
    let n = h.len();
    let mut j = i + 1;
    let closing = j < n && h[j] == '/';
    if closing {
        j += 1;
    }
    let mut k = j;
    while k < n && h[k].is_ascii() && (h[k].is_ascii_alphanumeric() || matches!(h[k], '-' | ':')) {
        k += 1;
    }
    let name: String = h[j..k].iter().collect::<String>().to_ascii_lowercase();
    if !name.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    let mut tag = Tag {
        end: n,
        name,
        closing,
        attrs: Vec::new(),
    };
    while k < n {
        while k < n && (TAG_SPACE.contains(&h[k]) || h[k] == '/') {
            k += 1;
        }
        if k >= n {
            return Some(tag);
        }
        if h[k] == '>' {
            tag.end = k + 1;
            return Some(tag);
        }
        let s = k;
        while k < n && !TAG_SPACE.contains(&h[k]) && !matches!(h[k], '/' | '=' | '>') {
            k += 1;
        }
        let attr_name: String = h[s..k].iter().collect::<String>().to_lowercase();
        while k < n && TAG_SPACE.contains(&h[k]) {
            k += 1;
        }
        let mut value = String::new();
        if k < n && h[k] == '=' {
            k += 1;
            while k < n && TAG_SPACE.contains(&h[k]) {
                k += 1;
            }
            if k < n && matches!(h[k], '"' | '\'') {
                let quote = h[k];
                match h[k + 1..].iter().position(|c| *c == quote) {
                    Some(off) => {
                        value = h[k + 1..k + 1 + off].iter().collect();
                        k = k + 1 + off + 1;
                    }
                    None => {
                        value = h[k + 1..].iter().collect();
                        k = n;
                    }
                }
            } else {
                let s2 = k;
                while k < n && !TAG_SPACE.contains(&h[k]) && h[k] != '>' {
                    k += 1;
                }
                value = h[s2..k].iter().collect();
            }
        }
        if k == s {
            k += 1;
        }
        if !attr_name.is_empty() && tag.attr(&attr_name).is_none() {
            tag.attrs.push((attr_name, html_unescape(&value)));
        }
    }
    Some(tag)
}

/// Whether the words of a link show a web name that is not the one it goes to.
fn link_shows_other_domain(text: &str, href_domain: &str) -> bool {
    let spaced = text.replace(['(', ')', ','], " ");
    spaced.split_whitespace().any(|tok| {
        let tok = tok
            .trim_matches(['.', ';', ':', '"', '\'', '<', '>', '[', ']'])
            .to_lowercase();
        let tok = tok
            .strip_prefix("https://")
            .or_else(|| tok.strip_prefix("http://"))
            .unwrap_or(&tok);
        let tok = tok.strip_prefix("www.").unwrap_or(tok);
        let host = tok.split('/').next().unwrap_or("");
        let Some((_, tld)) = host.rsplit_once('.') else {
            return false;
        };
        let shaped = tld.chars().all(char::is_alphabetic)
            && (2..=24).contains(&tld.chars().count())
            && host
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '-' | '.'));
        shaped && registered_domain(host) != registered_domain(href_domain)
    })
}

/// Where the raw-text element `name` ends: the next `</name` that is followed by white space,
/// a slash or a greater-than sign (or by nothing), as the HTML standard's end tag name state
/// requires. `</scriptfoo` does not end a script.
fn raw_text_end(low: &[char], name: &str, from: usize) -> Option<usize> {
    let pattern = format!("</{name}");
    let after = pattern.chars().count();
    let mut at = from;
    while let Some(end) = find(low, &pattern, at) {
        match low.get(end + after) {
            None => return Some(end),
            Some(c) if TAG_SPACE.contains(c) || matches!(c, '/' | '>') => return Some(end),
            Some(_) => at = end + 1,
        }
    }
    None
}

/// Index of `pat` in `h` at or after `from`.
fn find(h: &[char], pat: &str, from: usize) -> Option<usize> {
    let p: Vec<char> = pat.chars().collect();
    if p.is_empty() || from > h.len() {
        return None;
    }
    (from..=h.len().saturating_sub(p.len())).find(|&i| h[i..].starts_with(&p))
}

fn starts_at(h: &[char], at: usize, pat: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    h.get(at..).is_some_and(|rest| rest.starts_with(&p))
}

fn slice(h: &[char], from: usize, to: usize) -> String {
    h[from.min(h.len())..to.min(h.len())].iter().collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Plain,
    Style,
    Struct,
    Active,
    Cite,
}

/// The scanner's running state.
struct Scanner {
    out: HtmlScan,
    stack: Vec<(String, Kind)>,
    link: Option<(Option<String>, Vec<String>)>,
}

impl Scanner {
    fn depth(&self, kind: Kind) -> usize {
        self.stack.iter().filter(|(_, k)| *k == kind).count()
    }

    fn emit(&mut self, raw: &str, force_hidden: bool) {
        let decoded = html_unescape(raw);
        let (text, hidden_marks) = strip_hidden_format(&decoded);
        self.out.format_chars += hidden_marks;
        if text.is_empty() {
            return;
        }
        let style_hidden = self.depth(Kind::Style) > 0;
        if force_hidden
            || style_hidden
            || self.depth(Kind::Struct) > 0
            || self.depth(Kind::Active) > 0
        {
            if style_hidden && !text.trim().is_empty() {
                self.out.flags.insert(Flag::HiddenText);
            }
            self.out.hidden.push_str(&text);
        } else if self.depth(Kind::Cite) > 0 {
            self.out.quoted.push_str(&text);
        } else {
            if let Some((_, words)) = self.link.as_mut() {
                words.push(text.clone());
            }
            self.out.visible.push_str(&text);
        }
    }

    fn close_link(&mut self) {
        if let Some((Some(domain), words)) = self.link.take() {
            if link_shows_other_domain(&words.join(" "), &domain) {
                self.out.flags.insert(Flag::LinkTextMismatch);
            }
        }
    }

    fn attributes(&mut self, tag: &Tag) {
        for (name, value) in &tag.attrs {
            let low = uri_head(value);
            if name.starts_with("on") || name == "srcdoc" {
                self.out.flags.insert(Flag::ActiveContent);
            }
            if URI_ATTRIBUTES.contains(&name.as_str()) {
                if low.starts_with("javascript:") || low.starts_with("vbscript:") {
                    self.out.flags.insert(Flag::ActiveUri);
                } else if low.starts_with("data:") {
                    self.out.flags.insert(Flag::DataUri);
                } else if low.starts_with("cid:") {
                    self.out.flags.insert(Flag::CidReference);
                } else if name != "href" && !low.is_empty() {
                    self.out.flags.insert(Flag::ExternalResource);
                }
            }
            if name == "style" && (low.contains("url(") || low.contains("@import")) {
                self.out.flags.insert(Flag::ExternalResource);
            }
        }
    }
}

/// Splits one HTML part into what a reader would see, what was hidden and the quoted chain.
#[must_use]
pub fn sanitize_html(markup: &str) -> HtmlScan {
    let h: Vec<char> = markup.chars().collect();
    let low: Vec<char> = h.iter().map(char::to_ascii_lowercase).collect();
    let n = h.len();
    let mut s = Scanner {
        out: HtmlScan::default(),
        stack: Vec::new(),
        link: None,
    };
    let mut tags = 0;
    let mut i = 0;
    while i < n {
        let lt = find(&h, "<", i);
        s.emit(&slice(&h, i, lt.unwrap_or(n)), false);
        let Some(lt) = lt else { break };
        if starts_at(&h, lt, "<!--") {
            let end = find(&h, "-->", lt + 4);
            let comment = slice(&h, lt + 4, end.unwrap_or(n));
            if !comment.trim().is_empty() {
                s.out.flags.insert(Flag::HiddenText);
            }
            s.out.hidden.push_str(&comment);
            i = end.map_or(n, |e| e + 3);
            continue;
        }
        if starts_at(&h, lt, "<!") || starts_at(&h, lt, "<?") {
            i = find(&h, ">", lt).map_or(n, |e| e + 1);
            continue;
        }
        let Some(tag) = read_tag(&h, lt) else {
            s.emit("<", false);
            i = lt + 1;
            continue;
        };
        i = tag.end;
        tags += 1;
        if tags > MAX_TAGS {
            s.out.flags.insert(Flag::MimeLimit);
            break;
        }
        let name = tag.name.as_str();
        if BLOCK.contains(&name) {
            s.emit("\n", false);
        }
        if tag.closing {
            if name == "a" {
                s.close_link();
            }
            if let Some(k) = s.stack.iter().rposition(|(open, _)| open == name) {
                s.stack.truncate(k);
            }
            continue;
        }
        s.attributes(&tag);
        if ACTIVE.contains(&name) {
            s.out.flags.insert(Flag::ActiveContent);
        }
        if name == "img" {
            let alt = tag.attr("alt").unwrap_or("").to_owned();
            s.emit(&alt, true);
        }
        if name == "a" {
            s.close_link();
            let domain = super::text::domain_of_url(tag.attr("href").unwrap_or(""));
            if let Some(d) = &domain {
                s.out.links.push(d.clone());
            }
            s.link = Some((domain, Vec::new()));
        }
        if RAW_TEXT.contains(&name) {
            let end = raw_text_end(&low, name, i);
            s.out.hidden.push_str(&slice(&h, i, end.unwrap_or(n)));
            i = end.map_or(n, |e| find(&h, ">", e).map_or(n, |c| c + 1));
            continue;
        }
        if VOID.contains(&name) {
            continue;
        }
        let kind = if ACTIVE.contains(&name) {
            Kind::Active
        } else if STRUCTURAL.contains(&name) {
            Kind::Struct
        } else if tag.attr("hidden").is_some() || style_hides(tag.attr("style").unwrap_or("")) {
            Kind::Style
        } else if name == "blockquote" {
            Kind::Cite
        } else {
            Kind::Plain
        };
        if s.stack.len() >= MAX_STACK {
            s.out.flags.insert(Flag::MimeLimit);
            break;
        }
        s.stack.push((tag.name.clone(), kind));
    }
    s.close_link();
    s.out
}
