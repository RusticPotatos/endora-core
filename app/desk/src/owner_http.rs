//! Owner requests (work #267), interface: where the owner routes join the existing server. Only
//! with the flag on, and only after the existing login check: the owner page, then the owner API
//! namespace (raw header reading, the gate on the head alone, the body read only after the gate
//! passed, then the use case). Everything else, and everything with the flag off, is the existing
//! method gate and read routes, byte for byte.

use crate::desk::Desk;
use crate::http::Response;
use crate::owner_page;
use crate::owner_policy::{OwnerReq, PATH_PAGE, Route, declared_length, gate_head, is_owner_path};
use crate::owner_request::bad;
use crate::owner_submit::{Reply, error_reply};
use crate::owner_wire::{Head, legacy_login_ok, owner_headers};

/// What the server does next with a parsed head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerStep {
    /// Not an owner request: the existing code answers.
    NotOwner,
    /// The answer, without reading a body.
    Answer(Response),
    /// The head passed the gate: read exactly this many body bytes, then [`with_body`].
    NeedBody(usize),
}

/// A use-case reply as a response.
#[must_use]
pub fn response_of(reply: &Reply) -> Response {
    let mut r = Response {
        status: reply.status,
        content_type: "application/json",
        body: reply.body.to_string().into_bytes(),
        extra: Vec::new(),
    };
    if let Some(allow) = reply.allow {
        r.extra.push(("Allow", allow.to_owned()));
    }
    r
}

/// `400 length_mismatch`: more bytes arrived than the declared length.
#[must_use]
pub fn length_mismatch() -> Response {
    response_of(&error_reply(bad("length_mismatch")))
}

fn page(profiles: &[String], step_up_required: bool) -> Response {
    Response {
        status: 200,
        content_type: "text/html; charset=utf-8",
        body: owner_page::page(profiles, step_up_required).into_bytes(),
        extra: vec![("Content-Security-Policy", owner_page::csp())],
    }
}

fn owner_req(head: &Head, peer_loopback: bool, body: Vec<u8>) -> Result<OwnerReq, Response> {
    let headers = owner_headers(&head.raw_headers).map_err(|r| response_of(&error_reply(r)))?;
    Ok(OwnerReq {
        method: head.method.clone(),
        path: head.target.clone(),
        headers,
        peer_loopback,
        body,
    })
}

/// The decision before any body byte is read.
#[must_use]
pub fn before_body(desk: &Desk, head: &Head, peer_loopback: bool) -> OwnerStep {
    let Some(owner) = desk.owner().filter(|o| o.policy().enabled) else {
        return OwnerStep::NotOwner;
    };
    // The existing login check runs first and answers itself.
    if !legacy_login_ok(head, &desk.settings().allow_logins) {
        return OwnerStep::NotOwner;
    }
    if head.target == PATH_PAGE && (head.method == "GET" || head.method == "HEAD") {
        let policy = owner.policy();
        return OwnerStep::Answer(page(&policy.profiles, policy.step_up_sha256.is_some()));
    }
    if !is_owner_path(&head.target) {
        return OwnerStep::NotOwner;
    }
    let req = match owner_req(head, peer_loopback, Vec::new()) {
        Ok(r) => r,
        Err(resp) => return OwnerStep::Answer(resp),
    };
    match gate_head(owner.policy(), &req) {
        Err(r) => OwnerStep::Answer(response_of(&error_reply(r))),
        Ok((Route::Task, _)) => OwnerStep::Answer(response_of(&owner.handle(&req))),
        Ok(_) => OwnerStep::NeedBody(declared_length(&req)),
    }
}

/// The answer once exactly the declared body arrived (the whole gate runs again on it).
#[must_use]
pub fn with_body(desk: &Desk, head: &Head, peer_loopback: bool, body: Vec<u8>) -> Response {
    let Some(owner) = desk.owner() else {
        return response_of(&error_reply(bad("owner_off")));
    };
    match owner_req(head, peer_loopback, body) {
        Ok(req) => response_of(&owner.handle(&req)),
        Err(resp) => resp,
    }
}
