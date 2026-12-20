//! Attachment verdicts (Slice 7f): judged by name and declared type only. Contents are never
//! read, and there is no verdict that means opened.

use std::collections::BTreeSet;

use super::QuarantinePolicy;
use super::text::{clean_controls, strip_hidden_format};

/// Executable, script, installer, disk-image and macro extensions blocked by default.
pub const DEFAULT_BLOCKED: [&str; 39] = [
    "exe", "dll", "com", "scr", "pif", "bat", "cmd", "msi", "msp", "js", "jse", "vbs", "vbe",
    "wsf", "wsh", "ps1", "psm1", "hta", "lnk", "jar", "reg", "cpl", "sh", "apk", "app", "docm",
    "dotm", "xlsm", "xlsb", "xlam", "pptm", "potm", "ppam", "sldm", "iso", "img", "vhd", "cab",
    "msix",
];
/// Archive extensions blocked by default (nested archives included).
pub const DEFAULT_ARCHIVES: [&str; 12] = [
    "zip", "7z", "rar", "gz", "tgz", "tar", "bz2", "xz", "z", "arj", "lz", "zst",
];
const MACRO_EXT: [&str; 9] = [
    "docm", "dotm", "xlsm", "xlsb", "xlam", "pptm", "potm", "ppam", "sldm",
];
const DOCUMENT_EXT: [&str; 14] = [
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "gif", "txt", "rtf",
    "csv",
];
const ARCHIVE_MIME: [&str; 12] = [
    "application/zip",
    "application/x-zip-compressed",
    "application/x-7z-compressed",
    "application/x-rar-compressed",
    "application/vnd.rar",
    "application/gzip",
    "application/x-gzip",
    "application/x-tar",
    "application/x-bzip2",
    "application/x-xz",
    "application/x-iso9660-image",
    "message/rfc822",
];
const DANGEROUS_MIME: [&str; 12] = [
    "application/x-msdownload",
    "application/x-msdos-program",
    "application/x-sh",
    "application/javascript",
    "text/javascript",
    "application/x-javascript",
    "application/x-executable",
    "application/hta",
    "application/vnd.ms-excel.sheet.macroenabled.12",
    "application/vnd.ms-word.document.macroenabled.12",
    "application/x-msi",
    "application/java-archive",
];

/// What happens to an attachment. Never opened either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttachmentVerdict {
    /// Kept as a described file; not opened, not forwarded.
    Held,
    /// Refused outright: dangerous by name or type.
    Blocked,
}

impl AttachmentVerdict {
    /// The verdict's stable name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Held => "held",
            Self::Blocked => "blocked",
        }
    }
}

/// Why an attachment got its verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttachmentReason {
    /// A dangerous MIME type was declared.
    DangerousType,
    /// The name hides something: a hidden character, a control, a trailing dot or space.
    DisguisedName,
    /// A document name followed by another extension (`invoice.pdf.exe`).
    DoubleExtension,
    /// An archive, by name or type, including `message/rfc822`.
    Archive,
    /// An extension on the blocked list.
    BlockedExtension,
    /// A macro-enabled office document.
    Macro,
}

impl AttachmentReason {
    /// The reason's stable code.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DangerousType => "DANGEROUS_TYPE",
            Self::DisguisedName => "DISGUISED_NAME",
            Self::DoubleExtension => "DOUBLE_EXTENSION",
            Self::Archive => "ARCHIVE",
            Self::BlockedExtension => "BLOCKED_EXTENSION",
            Self::Macro => "MACRO",
        }
    }
}

/// `(extension, verdict, reasons)` for an attachment name and its declared MIME type.
#[must_use]
pub fn attachment_verdict(
    name: &str,
    mime: &str,
    policy: &QuarantinePolicy,
) -> (String, AttachmentVerdict, BTreeSet<AttachmentReason>) {
    let mut reasons = BTreeSet::new();
    let (stripped, hidden) = strip_hidden_format(name);
    let cleaned = clean_controls(&stripped).replace('\n', " ");
    let norm = cleaned.trim().to_lowercase();
    let trailing = |c: char| matches!(c, '.' | ' ');
    let disguised = hidden > 0
        || cleaned != stripped
        || norm != norm.trim_end_matches(trailing)
        || name != name.trim_end_matches(|c: char| trailing(c) || c == '\0');
    let base = norm.trim_end_matches(trailing);
    let segments: Vec<&str> = base.split('.').map(str::trim).collect();
    let ext = if segments.len() > 1 {
        segments[segments.len() - 1]
    } else {
        ""
    };
    let mime = mime.to_ascii_lowercase();
    let on = |list: &[String], x: &str| list.iter().any(|e| e.eq_ignore_ascii_case(x));
    let blocked_ext = !ext.is_empty()
        && (on(&policy.blocked_extensions, ext) || on(&policy.archive_extensions, ext));
    let mut verdict = AttachmentVerdict::Held;
    if disguised {
        verdict = AttachmentVerdict::Blocked;
        reasons.insert(AttachmentReason::DisguisedName);
    }
    if blocked_ext {
        verdict = AttachmentVerdict::Blocked;
        reasons.insert(AttachmentReason::BlockedExtension);
    }
    if (!ext.is_empty() && on(&policy.archive_extensions, ext))
        || ARCHIVE_MIME.contains(&mime.as_str())
    {
        verdict = AttachmentVerdict::Blocked;
        reasons.insert(AttachmentReason::Archive);
    }
    if MACRO_EXT.contains(&ext) {
        reasons.insert(AttachmentReason::Macro);
    }
    if DANGEROUS_MIME.contains(&mime.as_str()) {
        verdict = AttachmentVerdict::Blocked;
        reasons.insert(AttachmentReason::DangerousType);
    }
    if segments.len() >= 3 {
        let middle = &segments[1..segments.len() - 1];
        let document_inside = middle.iter().any(|s| DOCUMENT_EXT.contains(s));
        let after_document = DOCUMENT_EXT.contains(&segments[segments.len() - 2]);
        if (document_inside && blocked_ext) || (after_document && !DOCUMENT_EXT.contains(&ext)) {
            reasons.insert(AttachmentReason::DoubleExtension);
        }
    }
    (ext.chars().take(16).collect(), verdict, reasons)
}
