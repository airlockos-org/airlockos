//! Check offers against protected inputs before asking for any bytes.

use super::*;

/// A probe may finish immediately. Only an incremental inventory can pin existing data.
pub(super) enum Offer {
    /// All payloads must be supplied.
    Full,
    /// Sender owes exactly the negotiated fragments.
    Incremental(Negotiated),
    /// A verified retained generation answered the probe.
    Reuse(Box<AdmissionReceipt>),
}

pub(super) struct Negotiated {
    /// Exact ordered offer the final manifest must match.
    pub(super) inventory: Box<Manifest<'static>>,
    /// Allowed members after excluding reusable objects.
    pub(super) requested: BTreeSet<String>,
    /// Saved object identities and root held by the pool lock.
    pub(super) pins: Pins,
}

pub(super) fn negotiate(
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    pool: &Path,
    domain: &str,
    approved_by: &str,
    incremental: bool,
    expectation: &Expectation<'_>,
) -> Result<Offer> {
    ensure!(
        incremental || matches!(expectation, Expectation::Guest(_)),
        "build publication requires negotiation"
    );
    let offer: Option<SenderOffer> = incremental.then(|| read_message(input)).transpose()?;
    let inventory = match offer {
        Some(SenderOffer::Probe(probe)) => {
            let Expectation::Guest(identity) = *expectation else {
                anyhow::bail!("build publication cannot probe guest generations");
            };
            check_probe(&probe.source, identity, domain)?;
            if let Some(retained) = reuse(pool, &probe.source, domain, approved_by)? {
                let receipt = retained.receipt;
                if let Some(identity) = identity {
                    ensure!(
                        receipt.root_artifact.as_ref() == Some(&identity.root_artifact),
                        "reused root differs from candidate"
                    );
                }
                return Ok(Offer::Reuse(Box::new(receipt)));
            }
            write_message(
                output,
                &ProbeMiss {
                    schema: Schema::Probe,
                    reuse: false,
                },
            )?;
            Box::new(read_message(input)?)
        }
        Some(SenderOffer::Inventory(inventory)) => inventory,
        None => return Ok(Offer::Full),
    };
    let negotiated = request(pool, output, inventory, domain, expectation)?;
    Ok(Offer::Incremental(negotiated))
}

fn request(
    pool: &Path,
    output: &mut dyn Write,
    inventory: Box<Manifest<'static>>,
    domain: &str,
    expectation: &Expectation<'_>,
) -> Result<Negotiated> {
    let mut reused = BTreeMap::new();
    let mut root_reused = false;
    let header = &inventory.identity;
    ensure!(
        header.schema == Schema::Incremental,
        "unsupported incremental inventory"
    );
    match expectation {
        Expectation::Guest(identity) => {
            ensure!(
                header.build_registration.is_none(),
                "build registration requires protected build admission"
            );
            check_offer(&inventory, *identity, domain)?;
        }
        Expectation::Build(_) => check_offer(&inventory, None, domain)?,
    }
    let objects = objects(&inventory, domain, true)?;
    if let Expectation::Build(expected) = expectation {
        build_candidate(&inventory, expected, &objects)?;
    }

    let mut requested = BTreeSet::new();
    let mut missing = Vec::new();

    for (path, object) in objects {
        ensure!(
            object.fragment_size.is_none() && object.fragment_sha256.is_none(),
            "inventory contains transfer evidence"
        );
        if let Some(existing) = segments::reusable(pool, &path)? {
            let hash = existing.tree_hash().clone();
            ensure!(
                object
                    .tree_hash
                    .as_ref()
                    .is_none_or(|offered| offered == &hash),
                "existing object hash mismatch"
            );
            reused.insert(object.identity.path.clone(), hash);
        } else {
            requested.insert(object.identity.fragment.clone());
            missing.push(object.identity.path.clone());
        }
    }
    if let Some(descriptor) = &header.root_artifact {
        root_reused = root::reusable(pool, descriptor)?.is_some();
        if !root_reused {
            let available = rustix::fs::statvfs(pool)?;
            let needed = descriptor
                .payload_bytes()
                .checked_mul(2)
                .and_then(|bytes| bytes.checked_add(64 * 1024 * 1024))
                .context("root admission space overflow")?;
            ensure!(
                available.f_bavail.saturating_mul(available.f_frsize) >= needed,
                "insufficient pool space for root artifact admission"
            );
            requested.insert("root.sparse".into());
        }
    }
    let reply = MissingObjects {
        schema: Schema::Request,
        missing,
        missing_root: header.root_artifact.is_some() && !root_reused,
        reused_tree_hashes: reused,
    };
    write_message(output, &reply)?;
    Ok(Negotiated {
        inventory,
        requested,
        pins: Pins {
            objects: reply.reused_tree_hashes,
            root: root_reused,
        },
    })
}

/// Bind the ordinary missing-object protocol to one protected build preparation.
fn build_candidate(
    inventory: &Manifest<'_>,
    expected: &airlock_nix_core::build_cache::Request,
    objects: &BTreeMap<String, &Object>,
) -> Result<()> {
    use airlock_nix_core::build_cache::DOMAIN;
    let header = &inventory.identity;
    let offer = &header.source;
    ensure!(
        header.schema == Schema::Incremental
            && offer.domain.as_str() == DOMAIN
            && offer.system == expected.derivation
            && offer.closure_source.as_ref() == expected.derivation.as_str()
            && offer.root_source.is_empty()
            && header.root_artifact.is_none()
            && offer.kernel_name.is_empty()
            && offer.source_revision.as_ref() == expected.revision.as_str()
            && offer.lock_hash == expected.lock_hash,
        "artifact differs from prepared build publication"
    );
    ensure!(
        objects.len() == expected.paths.len(),
        "build object inventory changed"
    );
    for object in objects.values() {
        let identity = &object.identity;
        ensure!(
            expected.paths.get(&identity.path) == Some(&identity.nar_size),
            "build object metadata changed"
        );
    }
    let registration = header
        .build_registration
        .as_deref()
        .context("missing build registration")?;
    expected.check_registration(registration)?;
    crate::registration::verify_inventory(registration, objects)?;
    Ok(())
}

/// Match the typed probe to protected candidate coordinates before consulting retained generations.
fn check_probe(
    probe: &OfferedSource<'_>,
    expected: Option<&ExpectedAdmission>,
    domain: &str,
) -> Result<()> {
    ensure!(probe.domain.as_str() == domain, "artifact target mismatch");
    artifact::validate_provenance(&probe.source_revision, probe.lock_hash.as_str())?;
    if let Some(expected) = expected {
        expected.root_artifact.validate()?;
        ensure!(
            probe.domain == expected.domain
                && probe.system == expected.system
                && probe.closure_source == expected.closure_source.as_str()
                && probe.root_source == expected.root_source.as_str()
                && probe.kernel_name == expected.kernel_name
                && probe.source_revision == expected.source_revision.as_str()
                && probe.lock_hash == expected.lock_hash,
            "artifact probe differs from prepared candidate"
        );
    }
    Ok(())
}

/// Require the final offer to bind the root descriptor as well as the source coordinates.
pub(super) fn check_offer(
    manifest: &Manifest<'_>,
    expected: Option<&ExpectedAdmission>,
    domain: &str,
) -> Result<()> {
    let identity = &manifest.identity;
    check_probe(&identity.source, expected, domain)?;
    if let Some(expected) = expected {
        ensure!(
            identity.root_artifact.as_ref() == Some(&expected.root_artifact),
            "artifact root differs from prepared candidate"
        );
    }
    Ok(())
}
