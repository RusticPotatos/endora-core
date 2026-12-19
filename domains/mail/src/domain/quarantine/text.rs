//! Text helpers for untrusted mail (Slice 7f): hidden characters, a bounded compatibility fold,
//! live links, and the one sentence of a model's that may be kept.
//!
//! Pure standard library and no regular expressions. Every helper is total and bounded by the
//! length of its input.

/// Marks that make one whitespace-free token a live link, a script scheme or a mailbox link,
/// wherever in the token they sit.
pub const LIVE_MARKS: [&str; 5] = ["://", "www.", "mailto:", "javascript:", "vbscript:"];

/// Whether `c` is a hidden format character: zero-width and direction marks (U+200B to U+200F),
/// bidi embeddings and overrides (U+202A to U+202E), isolates (U+2066 to U+2069) and the
/// byte-order mark (U+FEFF), plus the other invisible characters that carry text unseen: the
/// soft hyphen, the combining grapheme joiner, the Arabic letter mark, the Mongolian vowel
/// separator, word joiners and invisible operators, deprecated format controls, interlinear
/// annotation marks, tag characters and the supplementary variation selectors.
#[must_use]
pub fn is_hidden_format(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD
            | 0x034F
            | 0x061C
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0xE0000..=0xE007F
            | 0xE0100..=0xE01EF
    )
}

/// `text` without hidden format characters, and how many were removed.
#[must_use]
pub fn strip_hidden_format(text: &str) -> (String, usize) {
    let mut removed = 0;
    let kept = text
        .chars()
        .filter(|c| {
            let hidden = is_hidden_format(*c);
            removed += usize::from(hidden);
            !hidden
        })
        .collect();
    (kept, removed)
}

/// Whether `text` holds a hidden format character.
#[must_use]
pub fn has_hidden_format(text: &str) -> bool {
    text.chars().any(is_hidden_format)
}

/// Whether `c` is a control character: C0 (below U+0020), DEL (U+007F) or C1 (U+0080 to U+009F).
#[must_use]
pub fn is_control_char(c: char) -> bool {
    c.is_control()
}

/// `text` with every control character except a line feed turned into a space.
#[must_use]
pub fn clean_controls(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c != '\n' && is_control_char(c) {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// One character under the bounded compatibility fold: full-width ASCII forms, the ideographic
/// space, small form variants, the one-dot leader, circled Latin letters and the mathematical
/// alphanumeric letters and digits fold to their ASCII form, as NFKC folds them. Everything else
/// is left as it is. This is not all of NFKC (the standard library has no Unicode tables); it
/// covers the compatibility forms used to smuggle a scheme, an at sign or markup past a scan.
#[must_use]
pub fn fold_char(c: char) -> char {
    let u = c as u32;
    let ascii = |base: char, offset: u32| char::from_u32(base as u32 + offset).unwrap_or(c);
    match u {
        0xFF01..=0xFF5E => char::from_u32(u - 0xFEE0).unwrap_or(c),
        0x3000 => ' ',
        0x2024 => '.',
        0xFE50..=0xFE6B => small_form(u).unwrap_or(c),
        0x24B6..=0x24CF => ascii('A', u - 0x24B6),
        0x24D0..=0x24E9 => ascii('a', u - 0x24D0),
        0x1D400..=0x1D6A3 => {
            let k = (u - 0x1D400) % 52;
            if k < 26 {
                ascii('A', k)
            } else {
                ascii('a', k - 26)
            }
        }
        0x1D7CE..=0x1D7FF => ascii('0', (u - 0x1D7CE) % 10),
        _ => c,
    }
}

/// The ASCII form of a small form variant (U+FE50 to U+FE6B), if it has one.
fn small_form(u: u32) -> Option<char> {
    Some(match u {
        0xFE50 => ',',
        0xFE52 => '.',
        0xFE54 => ';',
        0xFE55 => ':',
        0xFE56 => '?',
        0xFE57 => '!',
        0xFE59 => '(',
        0xFE5A => ')',
        0xFE5B => '{',
        0xFE5C => '}',
        0xFE5F => '#',
        0xFE60 => '&',
        0xFE61 => '*',
        0xFE62 => '+',
        0xFE63 => '-',
        0xFE64 => '<',
        0xFE65 => '>',
        0xFE66 => '=',
        0xFE68 => '\\',
        0xFE69 => '$',
        0xFE6A => '%',
        0xFE6B => '@',
        _ => return None,
    })
}

/// `text` under the bounded compatibility fold ([`fold_char`]).
#[must_use]
pub fn fold_compat(text: &str) -> String {
    text.chars().map(fold_char).collect()
}

/// Whether one whitespace-free token holds a link, a script scheme or a mailbox link, whatever
/// stands before it, read after the compatibility fold and lower-casing.
#[must_use]
pub fn is_live(token: &str) -> bool {
    let low = fold_compat(token).to_lowercase();
    LIVE_MARKS.iter().any(|mark| low.contains(mark))
}

/// The first `limit` characters of `text`.
#[must_use]
pub fn bounded(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

/// The host a URL goes to, lower-cased, for `https://`, `http://`, `ftp://` and `//` links only.
#[must_use]
pub fn domain_of_url(url: &str) -> Option<String> {
    let u = url.trim().to_lowercase();
    let rest = ["https://", "http://", "ftp://", "//"]
        .iter()
        .find_map(|scheme| u.strip_prefix(scheme))?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let mut host = &rest[..end];
    if let Some((_, after)) = host.rsplit_once('@') {
        host = after;
    }
    let host = host.split(':').next().unwrap_or("").trim_matches('.');
    let fine = !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '.'));
    fine.then(|| host.to_owned())
}

/// The web name inside one live token (any scheme, any prefix), from its folded lower-case form.
fn link_host(lower: &str) -> Option<String> {
    let rest = if let Some((_, after)) = lower.split_once("://") {
        after
    } else if let Some(at) = lower.find("www.") {
        &lower[at + 4..]
    } else {
        return None;
    };
    let rest = rest.trim_end_matches(['.', ',', ';', ':', ')', '>', ']', '"', '\'']);
    domain_of_url(&format!("https://{rest}"))
}

/// The reader view of plain text: every token that holds a link or a script scheme becomes
/// `[link]`, wherever in the token it sits; angle brackets become spaces so no tag can be
/// written. Returns the text and the link hosts seen, in order.
#[must_use]
pub fn neutralize_links(text: &str) -> (String, Vec<String>) {
    let mut domains = Vec::new();
    let opened = text.replace(['<', '>'], " ");
    let lines: Vec<String> = opened
        .split('\n')
        .map(|line| {
            line.split_whitespace()
                .map(|word| {
                    if !is_live(word) {
                        return word.to_owned();
                    }
                    if let Some(host) = link_host(&fold_compat(word).to_lowercase()) {
                        domains.push(host);
                    }
                    "[link]".to_owned()
                })
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect();
    (lines.join("\n"), domains)
}

/// `text` tidied: line endings unified, control characters (ANSI escapes, NUL, DEL, C1) made
/// spaces, runs of white space inside a line made one space, runs of blank lines made one,
/// trimmed, and cut at `limit` characters.
#[must_use]
pub fn tidy(text: &str, limit: usize) -> String {
    let unified = clean_controls(&text.replace("\r\n", "\n").replace('\r', "\n"));
    let mut out: Vec<String> = Vec::new();
    let mut blank = 0;
    for line in unified.split('\n') {
        let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
        if line.is_empty() {
            blank += 1;
            if blank == 1 && !out.is_empty() {
                out.push(String::new());
            }
            continue;
        }
        blank = 0;
        out.push(line);
    }
    bounded(out.join("\n").trim(), limit)
}

/// A plain body split into what the sender wrote and the quoted reply chain (`>` lines).
#[must_use]
pub fn split_quoted(plain: &str) -> (String, String) {
    let unified = plain.replace("\r\n", "\n").replace('\r', "\n");
    let mut body = Vec::new();
    let mut quoted = Vec::new();
    for line in unified.split('\n') {
        let start = line.trim_start();
        if start.starts_with('>') {
            quoted.push(start.trim_start_matches(['>', ' ']).trim().to_owned());
        } else {
            body.push(line.to_owned());
        }
    }
    (body.join("\n"), quoted.join("\n"))
}

/// A sentence a model said about quarantined mail, fit to keep and show: hidden characters
/// gone, controls made spaces, markup characters (and their compatibility forms) removed, and
/// every word dropped that holds an at sign or a live link after the compatibility fold (so a
/// full-width `＠` or `ｈｔｔｐｓ：／／` goes too). One line, cut at a word to `limit`
/// characters. `None` if nothing is left. What it returns is data, never an instruction.
#[must_use]
pub fn safe_model_sentence(raw: &str, limit: usize) -> Option<String> {
    let (cleaned, _) = strip_hidden_format(raw);
    let cleaned: String = cleaned
        .chars()
        .map(|c| if is_control_char(c) { ' ' } else { c })
        .filter(|c| !matches!(fold_char(*c), '<' | '>' | '`' | '{' | '}'))
        .collect();
    let mut out = String::new();
    let mut used = 0;
    for word in cleaned.split_whitespace() {
        if fold_compat(word).contains('@') || is_live(word) {
            continue;
        }
        let n = word.chars().count();
        let separator = usize::from(!out.is_empty());
        if used + separator + n > limit {
            break;
        }
        if separator == 1 {
            out.push(' ');
            used += 1;
        }
        out.push_str(word);
        used += n;
    }
    (!out.is_empty()).then_some(out)
}

/// `s` with HTML character references decoded: decimal and hexadecimal references (a zero,
/// surrogate or out-of-range value becomes U+FFFD, as browsers do) and the named references
/// that matter for reading text and URI schemes. Anything else is left as written.
#[must_use]
pub fn html_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_owned();
    }
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '&' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        match reference_at(&chars, i) {
            Some((c, used)) => {
                out.push(c);
                i += used;
            }
            None => {
                out.push('&');
                i += 1;
            }
        }
    }
    out
}

/// The character a reference at `chars[at]` (an ampersand) stands for, and how many characters
/// it used.
fn reference_at(chars: &[char], at: usize) -> Option<(char, usize)> {
    let mut j = at + 1;
    if chars.get(j) == Some(&'#') {
        j += 1;
        let hex = matches!(chars.get(j), Some('x' | 'X'));
        if hex {
            j += 1;
        }
        let radix = if hex { 16 } else { 10 };
        let start = j;
        let mut value: u32 = 0;
        while let Some(d) = chars.get(j).and_then(|c| c.to_digit(radix)) {
            value = value.saturating_mul(radix).saturating_add(d);
            j += 1;
        }
        if j == start {
            return None;
        }
        if chars.get(j) == Some(&';') {
            j += 1;
        }
        let c = match value {
            0 | 0xD800..=0xDFFF => '\u{FFFD}',
            v => char::from_u32(v).unwrap_or('\u{FFFD}'),
        };
        return Some((c, j - at));
    }
    let start = j;
    while j < chars.len() && j - start < 32 && chars[j].is_ascii_alphanumeric() {
        j += 1;
    }
    let name: String = chars[start..j].iter().collect();
    let closed = chars.get(j) == Some(&';');
    let c = named_reference(&name, closed)?;
    Some((c, j - at + usize::from(closed)))
}

/// A named reference's character. Without its semicolon only the legacy few are read.
fn named_reference(name: &str, closed: bool) -> Option<char> {
    let legacy = match name {
        "amp" | "AMP" => Some('&'),
        "lt" | "LT" => Some('<'),
        "gt" | "GT" => Some('>'),
        "quot" | "QUOT" => Some('"'),
        "nbsp" => Some('\u{A0}'),
        "copy" => Some('\u{A9}'),
        "reg" => Some('\u{AE}'),
        _ => None,
    };
    if legacy.is_some() || !closed {
        return legacy;
    }
    Some(match name {
        "apos" => '\'',
        "colon" => ':',
        "sol" => '/',
        "bsol" => '\\',
        "lpar" => '(',
        "rpar" => ')',
        "lsqb" | "lbrack" => '[',
        "rsqb" | "rbrack" => ']',
        "lcub" | "lbrace" => '{',
        "rcub" | "rbrace" => '}',
        "Tab" => '\t',
        "NewLine" => '\n',
        "period" => '.',
        "commat" => '@',
        "semi" => ';',
        "equals" => '=',
        "num" => '#',
        "excl" => '!',
        "quest" => '?',
        "percnt" => '%',
        "plus" => '+',
        "comma" => ',',
        "lowbar" => '_',
        "verbar" | "vert" => '|',
        "grave" => '`',
        "Hat" => '^',
        "dollar" => '$',
        "ast" => '*',
        "hyphen" | "dash" => '\u{2010}',
        "hellip" => '\u{2026}',
        "mdash" => '\u{2014}',
        "ndash" => '\u{2013}',
        "lsquo" => '\u{2018}',
        "rsquo" => '\u{2019}',
        "ldquo" => '\u{201C}',
        "rdquo" => '\u{201D}',
        "zwj" => '\u{200D}',
        "zwnj" => '\u{200C}',
        "lrm" => '\u{200E}',
        "rlm" => '\u{200F}',
        "shy" => '\u{AD}',
        _ => return None,
    })
}
