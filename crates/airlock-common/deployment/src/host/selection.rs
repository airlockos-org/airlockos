//! Bind a verified deployment to a host boot entry. The storage adapter supplies
//! the snapshot acknowledged by the durable write while the machine lock is held.

use super::{CheckedGeneration, HostPlan, Observation, receipt};
use crate::{
    completion::VerifiedGuests,
    operation::{DurableOperation, ExecutionContext},
};
use vstd::prelude::*;

verus! {

/// Permission to save one deployment's host and guest generations.
pub struct BindingRequest<'a> {
    // Keep the same executing operation borrowed through the final selection.
    _gate: &'a DurableOperation,
    // Storage command captured from the approved plan.
    service: &'a str,
    // Complete authenticated host generation used for both commands.
    host: &'a Observation,
    // Journal attempt that produced the guest observations.
    attempt: String,
    // Canonical release path and fingerprint.
    target: String,
    // Complete original observations, including the verified guest generation pins.
    verified: &'a VerifiedGuests,
}

impl View for BindingRequest<'_> {
    type V = (Observation, Seq<char>, Seq<char>, Seq<(Seq<char>, u64)>, Seq<char>);

    closed spec fn view(&self) -> Self::V {
        (*self.host, self.attempt@, self.target@, self.verified.guest_pins(), self.service@)
    }
}

impl HostPlan {
    /// Require matching verified guests and an authenticated host from the same live deployment.
    pub fn bind_verified<'a>(
        &'a self,
        gate: &'a DurableOperation,
        context: &ExecutionContext,
        host: &'a CheckedGeneration,
        verified: &'a VerifiedGuests,
        target: &str,
        boot: &str,
    ) -> (out: Option<BindingRequest<'a>>)
        ensures
            out.is_some() == (self@.1 == context.plan@ && crate::operation::executing(gate, context)
                && receipt::matches_context(*host, self@.0, *context) && verified.covers_starts(
                gate@.authority.scope.targets,
            ) && crate::completion::bound(*verified, *context, target@, boot@) && verified@.3
                == self@.0.host@),
            out.is_some() ==> out.unwrap()@ == (
                host@.0,
                context.attempt@,
                target@,
                verified.guest_pins(),
                self@.0.service@,
            ),
    {
        if !self.generation_matches(gate, context, host) || !verified.checked_starts(
            gate.start_targets(),
        ) {
            return None;
        }
        if !verified.matches_context(context, target, boot) || verified.admitted_host()
            != self.definition.host.as_str() {
            return None;
        }
        Some(
            BindingRequest {
                _gate: gate,
                service: self.definition.service.as_str(),
                host: host.observation(),
                attempt: context.attempt.as_str().to_string(),
                target: target.to_string(),
                verified,
            },
        )
    }
}

/// Only a matching successful binding response can be used to select a deployment boot entry.
///
/// ```compile_fail
/// use airlock_deployment_core::host::{BindingRequest, BoundBoot};
/// fn choose(bound: BoundBoot<'_>) { let _ = bound.arguments(); }
/// fn before_save(request: BindingRequest<'_>) { choose(request); }
/// ```
pub struct BoundBoot<'a> {
    // Exact verified deployment whose binding the storage helper acknowledged.
    request: BindingRequest<'a>,
    // Canonical digest of the same acknowledged snapshot supplied by the storage adapter.
    digest: String,
}

impl View for BoundBoot<'_> {
    type V = (Observation, Seq<char>, Seq<char>, Seq<(Seq<char>, u64)>, Seq<char>);

    closed spec fn view(&self) -> Self::V {
        self.request@
    }
}

/// Exact storage arguments for the authenticated host and requested boot operation.
pub open spec fn command(host: Observation, verb: Seq<char>) -> Seq<Seq<char>> {
    seq![
        "storage"@,
        "host"@,
        verb,
        host.system@,
        "--expected-system"@,
        host.system@,
        "--expected-generation"@,
        host.generation@,
        "--expected-record"@,
        host.record@,
    ]
}

impl<'a> BindingRequest<'a> {
    fn command_args(&self, verb: &str) -> (args: Vec<String>)
        ensures
            args.deep_view() == command(self@.0, verb@),
    {
        vec!["storage".to_string(), "host".to_string(), verb.to_string(), self.host.system.clone(),
            "--expected-system".to_string(), self.host.system.clone(), "--expected-generation".to_string(),
            self.host.generation.clone(), "--expected-record".to_string(), self.host.record.clone()]
    }

    /// Return the fixed storage helper from the approved release.
    pub fn program(&self) -> (s: &str)
        ensures
            s@ == self@.4,
    {
        self.service
    }

    /// Dispatch only the binding write before its result has been acknowledged.
    pub fn arguments(&self) -> (args: Vec<String>)
        ensures
            args.deep_view() == command(self@.0, "bind-machine"@).push("--pending"@),
    {
        let mut args = self.command_args("bind-machine");
        args.push("--pending".to_string());
        args
    }

    /// Match the actual saved snapshot to this request, including the full guest generation map.
    pub fn saved(
        self,
        host: &Observation,
        attempt: &str,
        target: &str,
        guests: &[(String, u64)],
        digest: String,
    ) -> (out: Option<BoundBoot<'a>>)
        ensures
            out.is_some() == (receipt::same(self@.0, *host) && attempt@ == self@.1 && target@
                == self@.2 && guests.deep_view() == self@.3 && digest@.len() > 0),
            out.is_some() ==> out.unwrap()@ == self@ && out.unwrap().binding_digest() == digest@,
    {
        if !receipt::equal(self.host, host) || self.attempt.as_str() != attempt
            || self.target.as_str() != target || !self.verified.matches_pins(guests) || digest.is_empty() {
            return None;
        }
        Some(BoundBoot { request: self, digest })
    }
}

impl BoundBoot<'_> {
    /// Canonical identity shared by the journal and the storage command.
    pub closed spec fn binding_digest(&self) -> Seq<char> { self.digest@ }

    /// Only the attempt and fingerprinted target that produced this binding may journal it.
    pub fn digest_for(&self, attempt: &str, target: &str) -> (out: Option<&str>)
        ensures
            out.is_some() == (attempt@ == self@.1 && target@ == self@.2),
            out.is_some() ==> out.unwrap()@ == self.binding_digest(),
    {
        if self.request.attempt.as_str() == attempt && self.request.target.as_str() == target {
            Some(self.digest.as_str())
        } else {
            None
        }
    }

    /// Return the same approved storage helper that acknowledged the binding.
    pub fn program(&self) -> (s: &str)
        ensures
            s@ == self@.4,
    {
        self.request.program()
    }

    /// Select exactly the host entry whose binding was saved.
    pub fn arguments(&self) -> (args: Vec<String>)
        ensures
            args.deep_view() == command(self@.0, "select"@).push("--binding"@).push(self.binding_digest()),
    {
        let mut args = self.request.command_args("select");
        args.push("--binding".to_string());
        args.push(self.digest.clone());
        args
    }
}

} // verus!
