// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Immutable, generation-tagged dynamic upstream snapshots.
//!
//! A host that owns upstream configuration outside Praxis builds a
//! [`DynamicUpstreamSnapshot`] from validated [`Cluster`] definitions and
//! supplies it through the request extension container. A load balancer
//! configured with `cluster_source: dynamic_snapshot` resolves the router's
//! opaque cluster ID only from that snapshot. It never falls back to the
//! static `clusters:` list for an unknown dynamic ID.
//!
//! Snapshots are immutable and cheap to clone. The first dynamic consumer
//! pins the request to one snapshot identity and generation; a later attempt
//! to use a different or missing snapshot fails closed. Retry reselection
//! uses the cluster entry captured from that same snapshot.
//!
//! [`Cluster`]: praxis_core::config::Cluster

use std::{collections::BTreeMap, fmt, sync::Arc};

use praxis_core::config::{Cluster, Endpoint, InsecureOptions, UpstreamAuthority};

use crate::{
    FilterError,
    builtins::http::{ClusterEntry, build_cluster_entry},
    extensions::RequestExtensions,
};

/// Opaque application protocol and provider tags for a cluster.
#[cfg(feature = "upstream-binding")]
pub(crate) type ApplicationMetadata = (Option<Arc<str>>, Option<Arc<str>>);

// -----------------------------------------------------------------------------
// DynamicClusterDefinition
// -----------------------------------------------------------------------------

/// One opaque cluster ID and its transport configuration.
///
/// The ID is a routing key, not a static `clusters:` name: it may be any
/// non-empty, bounded, control-free string. [`Self::new`] copies it into
/// [`Cluster::name`] so validation messages and logs name the same ID.
#[derive(Clone, Debug)]
pub struct DynamicClusterDefinition {
    /// Opaque cluster ID used by the route decision.
    id: Arc<str>,
    /// Transport configuration for the cluster.
    cluster: Cluster,
}

impl DynamicClusterDefinition {
    /// Pair `id` with `cluster`, using the ID as the cluster's internal name.
    #[must_use]
    pub fn new(id: impl Into<Arc<str>>, mut cluster: Cluster) -> Self {
        let id = id.into();
        cluster.name = Arc::clone(&id);
        Self { id, cluster }
    }

    /// Use the cluster's own name as the opaque ID.
    #[must_use]
    pub fn from_cluster(cluster: Cluster) -> Self {
        let id = Arc::clone(&cluster.name);
        Self { id, cluster }
    }

    /// The opaque cluster ID.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Normalize the transport configuration for a sealed dynamic snapshot.
    ///
    /// A dynamic cluster never forwards the client's `Host` by default: an
    /// unset authority becomes `authority: { from: endpoint }`, so both `Host`
    /// and TLS SNI come from the selected endpoint or the fixed authority.
    fn normalize(&mut self) {
        self.cluster.name = Arc::clone(&self.id);
        if self.cluster.http.authority.is_none() {
            self.cluster.http.authority = Some(UpstreamAuthority::Derived {
                from: praxis_core::config::AuthoritySource::Endpoint,
            });
        }
    }
}

impl From<Cluster> for DynamicClusterDefinition {
    fn from(cluster: Cluster) -> Self {
        Self::from_cluster(cluster)
    }
}

impl From<(&str, Cluster)> for DynamicClusterDefinition {
    fn from((id, cluster): (&str, Cluster)) -> Self {
        Self::new(id, cluster)
    }
}

impl From<(String, Cluster)> for DynamicClusterDefinition {
    fn from((id, cluster): (String, Cluster)) -> Self {
        Self::new(id, cluster)
    }
}

impl From<(Arc<str>, Cluster)> for DynamicClusterDefinition {
    fn from((id, cluster): (Arc<str>, Cluster)) -> Self {
        Self::new(id, cluster)
    }
}

// -----------------------------------------------------------------------------
// DynamicCluster
// -----------------------------------------------------------------------------

/// Validated, immutable dynamic cluster entry.
///
/// Built only by [`DynamicUpstreamSnapshot`], so every value has passed the
/// same endpoint, TLS, timeout, strategy, and application-metadata validation
/// as a static cluster. The opaque ID is independent of endpoint addresses.
#[derive(Clone)]
pub struct DynamicCluster {
    /// Opaque cluster ID used as the snapshot key.
    id: Arc<str>,
    /// Validated endpoint definitions.
    endpoints: Arc<[Endpoint]>,
    /// Opaque application protocol, if declared.
    application_protocol: Option<Arc<str>>,
    /// Opaque application provider, if declared.
    application_provider: Option<Arc<str>>,
    /// Normalized upstream base path, if any.
    base_path: Option<Arc<str>>,
    /// Fixed or endpoint-derived upstream authority.
    authority: Option<UpstreamAuthority>,
    /// TLS SNI, when explicitly configured.
    tls_sni: Option<Arc<str>>,
    /// Whether upstream TLS is enabled.
    uses_tls: bool,
    /// Resolved strategy, transport, retry, and TLS state.
    entry: Arc<ClusterEntry>,
}

impl DynamicCluster {
    /// Build a validated entry from a normalized definition.
    fn build(definition: DynamicClusterDefinition) -> Result<Self, DynamicUpstreamError> {
        let DynamicClusterDefinition { id, cluster } = definition;
        let endpoints: Arc<[Endpoint]> = Arc::from(cluster.endpoints.clone());
        let application_protocol = cluster.http.application_protocol.clone();
        let application_provider = cluster.http.application_provider.clone();
        let base_path = cluster.http.normalized_base_path().map(Arc::from);
        let authority = cluster.http.authority.clone();
        let tls_sni = cluster.tls.as_ref().and_then(|tls| tls.sni.as_deref()).map(Arc::from);
        let uses_tls = cluster.tls.is_some();
        let entry = Arc::new(
            build_cluster_entry(&cluster).map_err(|error| DynamicUpstreamError::ClusterBuild {
                cluster: Arc::clone(&id),
                reason: error.to_string(),
            })?,
        );
        Ok(Self {
            id,
            endpoints,
            application_protocol,
            application_provider,
            base_path,
            authority,
            tls_sni,
            uses_tls,
            entry,
        })
    }

    /// The opaque cluster ID.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Validated endpoint definitions for this cluster.
    #[must_use]
    pub fn endpoints(&self) -> &[Endpoint] {
        &self.endpoints
    }

    /// Iterate over the validated endpoint addresses.
    pub fn endpoint_addresses(&self) -> impl Iterator<Item = &str> {
        self.endpoints.iter().map(Endpoint::address)
    }

    /// Whether `address` is a member of this cluster's validated endpoints.
    #[must_use]
    pub fn contains_endpoint(&self, address: &str) -> bool {
        self.endpoints.iter().any(|endpoint| endpoint.address() == address)
    }

    /// Opaque application protocol, if the cluster declares one.
    #[must_use]
    pub fn application_protocol(&self) -> Option<&str> {
        self.application_protocol.as_deref()
    }

    /// Opaque application provider, if the cluster declares one.
    #[must_use]
    pub fn application_provider(&self) -> Option<&str> {
        self.application_provider.as_deref()
    }

    /// Normalized upstream base path, if any.
    #[must_use]
    pub fn base_path(&self) -> Option<&str> {
        self.base_path.as_deref()
    }

    /// Fixed or endpoint-derived upstream authority.
    ///
    /// Dynamic snapshots always carry one: an unset authority is normalized
    /// to the selected endpoint so a request header cannot choose the
    /// upstream `Host`.
    #[must_use]
    pub fn authority(&self) -> Option<&UpstreamAuthority> {
        self.authority.as_ref()
    }

    /// Explicitly configured TLS SNI, if any.
    #[must_use]
    pub fn tls_sni(&self) -> Option<&str> {
        self.tls_sni.as_deref()
    }

    /// Whether this cluster uses TLS for upstream connections.
    #[must_use]
    pub fn uses_tls(&self) -> bool {
        self.uses_tls
    }

    /// The resolved load-balancer state for this entry.
    pub(crate) fn entry(&self) -> &Arc<ClusterEntry> {
        &self.entry
    }

    /// The interned opaque ID.
    pub(crate) fn id_arc(&self) -> &Arc<str> {
        &self.id
    }

    /// Cloned application protocol tag, for binding metadata.
    #[cfg(feature = "upstream-binding")]
    pub(crate) fn application_protocol_arc(&self) -> Option<Arc<str>> {
        self.application_protocol.clone()
    }

    /// Cloned application provider tag, for binding metadata.
    #[cfg(feature = "upstream-binding")]
    pub(crate) fn application_provider_arc(&self) -> Option<Arc<str>> {
        self.application_provider.clone()
    }
}

impl fmt::Debug for DynamicCluster {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamicCluster")
            .field("id", &self.id)
            .field("endpoints", &self.endpoints)
            .field("application_protocol", &self.application_protocol)
            .field("application_provider", &self.application_provider)
            .field("base_path", &self.base_path)
            .field("authority", &self.authority)
            .field("tls_sni", &self.tls_sni)
            .field("uses_tls", &self.uses_tls)
            .finish_non_exhaustive()
    }
}

// -----------------------------------------------------------------------------
// DynamicUpstreamSnapshot
// -----------------------------------------------------------------------------

/// Immutable, generation-tagged map of opaque cluster IDs to validated entries.
///
/// Construct one with [`Self::new`] (strict validation defaults) or
/// [`Self::with_insecure_options`] (the same explicit security posture as the
/// static config). Construction either validates and builds every entry or
/// returns an error; there is no partially valid snapshot.
#[derive(Clone)]
pub struct DynamicUpstreamSnapshot {
    /// Shared immutable state, so clones keep the same identity.
    inner: Arc<SnapshotInner>,
}

/// Shared snapshot state.
struct SnapshotInner {
    /// Host-assigned generation for this immutable map.
    generation: u64,
    /// Opaque cluster ID to validated entry.
    clusters: BTreeMap<Arc<str>, Arc<DynamicCluster>>,
}

impl DynamicUpstreamSnapshot {
    /// Build a snapshot using strict validation defaults.
    ///
    /// # Errors
    ///
    /// Returns [`DynamicUpstreamError`] when an ID is duplicated or any
    /// cluster fails validation or entry construction.
    pub fn new<Items, Item>(generation: u64, clusters: Items) -> Result<Self, DynamicUpstreamError>
    where
        Items: IntoIterator<Item = Item>,
        Item: Into<DynamicClusterDefinition>,
    {
        Self::with_insecure_options(generation, clusters, &InsecureOptions::default())
    }

    /// Build a snapshot with the host's explicit insecure-options posture.
    ///
    /// `insecure_options` has the same meaning as for static clusters: it is
    /// an explicit operator decision, not a property of the snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`DynamicUpstreamError`] when an ID is duplicated or any
    /// cluster fails validation or entry construction.
    pub fn with_insecure_options<Items, Item>(
        generation: u64,
        clusters: Items,
        insecure_options: &InsecureOptions,
    ) -> Result<Self, DynamicUpstreamError>
    where
        Items: IntoIterator<Item = Item>,
        Item: Into<DynamicClusterDefinition>,
    {
        let definitions = normalize_definitions(clusters)?;
        let configs: Vec<Cluster> = definitions
            .iter()
            .map(|definition| definition.cluster.clone())
            .collect();
        praxis_core::config::validate_dynamic_clusters(&configs, insecure_options).map_err(|error| {
            DynamicUpstreamError::Validation {
                generation,
                reason: error.to_string(),
            }
        })?;
        let mut map = BTreeMap::new();
        for definition in definitions {
            let id = Arc::clone(&definition.id);
            let entry = Arc::new(DynamicCluster::build(definition)?);
            map.insert(id, entry);
        }
        Ok(Self {
            inner: Arc::new(SnapshotInner {
                generation,
                clusters: map,
            }),
        })
    }

    /// Build a snapshot using strict validation defaults.
    ///
    /// Alias for [`Self::new`].
    ///
    /// # Errors
    ///
    /// Returns [`DynamicUpstreamError`] when an ID is duplicated or any
    /// cluster fails validation or entry construction.
    pub fn from_clusters<Items, Item>(generation: u64, clusters: Items) -> Result<Self, DynamicUpstreamError>
    where
        Items: IntoIterator<Item = Item>,
        Item: Into<DynamicClusterDefinition>,
    {
        Self::new(generation, clusters)
    }

    /// The host-assigned generation of this immutable map.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.inner.generation
    }

    /// Number of clusters in the snapshot.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.clusters.len()
    }

    /// Whether the snapshot contains no clusters.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.clusters.is_empty()
    }

    /// Look up a validated cluster by opaque ID.
    #[must_use]
    pub fn get(&self, cluster_id: &str) -> Option<&DynamicCluster> {
        self.inner.clusters.get(cluster_id).map(Arc::as_ref)
    }

    /// Iterate over the validated clusters in stable ID order.
    pub fn clusters(&self) -> impl Iterator<Item = &DynamicCluster> {
        self.inner.clusters.values().map(Arc::as_ref)
    }

    /// Iterate over the opaque cluster IDs in stable order.
    pub fn cluster_ids(&self) -> impl Iterator<Item = &str> {
        self.inner.clusters.keys().map(Arc::as_ref)
    }

    /// Whether two handles name the same immutable snapshot allocation.
    pub(crate) fn same_instance(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }
}

impl fmt::Debug for DynamicUpstreamSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamicUpstreamSnapshot")
            .field("generation", &self.generation())
            .field("cluster_ids", &self.cluster_ids().collect::<Vec<_>>())
            .finish()
    }
}

/// Normalize and duplicate-check definitions before validation.
fn normalize_definitions<Items, Item>(clusters: Items) -> Result<Vec<DynamicClusterDefinition>, DynamicUpstreamError>
where
    Items: IntoIterator<Item = Item>,
    Item: Into<DynamicClusterDefinition>,
{
    let mut definitions: Vec<DynamicClusterDefinition> = clusters
        .into_iter()
        .map(Into::into)
        .map(|mut definition| {
            definition.normalize();
            definition
        })
        .collect();
    definitions.sort_by(|left, right| left.id.cmp(&right.id));
    for pair in definitions.windows(2) {
        if let [left, right] = pair
            && left.id == right.id
        {
            return Err(DynamicUpstreamError::DuplicateCluster {
                cluster: Arc::clone(&left.id),
            });
        }
    }
    Ok(definitions)
}

// -----------------------------------------------------------------------------
// DynamicUpstreamError
// -----------------------------------------------------------------------------

/// Why a dynamic upstream snapshot could not be built or pinned.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum DynamicUpstreamError {
    /// The complete candidate snapshot failed validation.
    #[error("dynamic upstream snapshot generation {generation} is invalid: {reason}")]
    Validation {
        /// Generation the host assigned to the rejected candidate.
        generation: u64,
        /// Validation failure.
        reason: String,
    },

    /// Two definitions used the same opaque ID.
    #[error("dynamic cluster id '{cluster}' appears more than once")]
    DuplicateCluster {
        /// The duplicated ID.
        cluster: Arc<str>,
    },

    /// A validated cluster could not become load-balancer state.
    #[error("dynamic cluster '{cluster}' could not be prepared: {reason}")]
    ClusterBuild {
        /// The offending ID.
        cluster: Arc<str>,
        /// Construction failure.
        reason: String,
    },

    /// The request has no dynamic upstream snapshot extension.
    #[error("request has no dynamic upstream snapshot")]
    MissingSnapshot,

    /// The request already carries a different snapshot.
    #[error(
        "request is pinned to dynamic upstream snapshot generation {pinned}, but generation {presented} was supplied"
    )]
    GenerationMismatch {
        /// Generation pinned earlier in the request.
        pinned: u64,
        /// Generation of the conflicting snapshot.
        presented: u64,
    },

    /// Both supported extension forms were present with different snapshots.
    #[error("request carries conflicting dynamic upstream snapshot extensions")]
    ConflictingExtensions,

    /// An earlier dynamic consumer could not pin the snapshot.
    #[error("dynamic upstream snapshot pinning failed earlier in the request: {reason}")]
    PinFailed {
        /// The original pinning failure.
        reason: String,
    },
}

// -----------------------------------------------------------------------------
// Terminal dynamic destination failures
// -----------------------------------------------------------------------------

/// A dynamic destination failure that must abort the request.
///
/// `failure_mode: open` may downgrade ordinary filter errors, but a request
/// must never continue after the dynamic destination could not be resolved:
/// a later static load balancer or endpoint selector could otherwise send the
/// request, and any credential bound for the routed cluster, somewhere else.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("{reason}")]
pub(crate) struct DynamicDestinationError {
    /// Human-readable failure.
    reason: String,
}

/// Build a terminal dynamic destination error.
pub(crate) fn dynamic_destination_error(reason: impl Into<String>) -> FilterError {
    Box::new(DynamicDestinationError { reason: reason.into() })
}

/// Whether `error` must bypass `failure_mode: open`.
pub(crate) fn is_dynamic_destination_error(error: &(dyn std::error::Error + Send + Sync + 'static)) -> bool {
    error.is::<DynamicDestinationError>()
}

/// Whether a dynamic load balancer has already sealed this exchange's
/// destination.
pub(crate) fn dynamic_destination_is_sealed(extensions: &RequestExtensions) -> bool {
    extensions.get::<DynamicUpstreamSeal>().is_some()
}

// -----------------------------------------------------------------------------
// Request pinning
// -----------------------------------------------------------------------------

/// Private request-extension pin installed on first dynamic use.
#[derive(Clone, Debug)]
pub(crate) struct PinnedDynamicUpstreamSnapshot {
    /// The one snapshot this request may use.
    snapshot: DynamicUpstreamSnapshot,
}

/// Records a dynamic snapshot pinning failure for the rest of the request.
///
/// A built-in router can read dynamic metadata while binding the logical
/// upstream. If that first pinning attempt fails, the marker makes every
/// later dynamic consumer fail closed even if another filter repairs the
/// extension before the load balancer runs.
#[derive(Clone, Debug)]
pub(crate) struct DynamicUpstreamPinFailure {
    /// Why the first dynamic pin failed.
    reason: String,
}

/// Destination seal installed after dynamic endpoint selection.
///
/// Later built-in endpoint selectors must not replace the validated
/// load-balancer choice.
#[derive(Clone, Debug)]
pub(crate) struct DynamicUpstreamSeal {
    /// Snapshot generation that selected the endpoint.
    pub(crate) generation: u64,
    /// Opaque cluster ID that selected the endpoint.
    pub(crate) cluster: Arc<str>,
    /// Selected endpoint address.
    pub(crate) endpoint: Arc<str>,
}

/// Read the current snapshot extension without installing a pin.
///
/// Both a plain [`DynamicUpstreamSnapshot`] and an
/// `Arc<DynamicUpstreamSnapshot>` are accepted so a host can keep its
/// published snapshot shared. Two different values fail closed.
pub(crate) fn current_dynamic_snapshot(
    extensions: &RequestExtensions,
) -> Result<Option<DynamicUpstreamSnapshot>, DynamicUpstreamError> {
    let direct = extensions.get::<DynamicUpstreamSnapshot>();
    let shared = extensions.get::<Arc<DynamicUpstreamSnapshot>>().map(Arc::as_ref);
    match (direct, shared) {
        (Some(left), Some(right)) if !left.same_instance(right) => Err(DynamicUpstreamError::ConflictingExtensions),
        (Some(snapshot), _) | (None, Some(snapshot)) => Ok(Some(snapshot.clone())),
        (None, None) => Ok(None),
    }
}

/// Pin `snapshot` for this request, rejecting a different existing pin.
pub(crate) fn pin_snapshot_value(
    extensions: &mut RequestExtensions,
    snapshot: DynamicUpstreamSnapshot,
) -> Result<DynamicUpstreamSnapshot, DynamicUpstreamError> {
    if let Some(failure) = extensions.get::<DynamicUpstreamPinFailure>() {
        return Err(DynamicUpstreamError::PinFailed {
            reason: failure.reason.clone(),
        });
    }
    if let Some(pin) = extensions.get::<PinnedDynamicUpstreamSnapshot>() {
        if !pin.snapshot.same_instance(&snapshot) {
            return Err(DynamicUpstreamError::GenerationMismatch {
                pinned: pin.snapshot.generation(),
                presented: snapshot.generation(),
            });
        }
        return Ok(pin.snapshot.clone());
    }
    extensions.insert(PinnedDynamicUpstreamSnapshot {
        snapshot: snapshot.clone(),
    });
    Ok(snapshot)
}

/// Pin the current request snapshot, failing when it is absent.
pub(crate) fn pin_dynamic_snapshot(
    extensions: &mut RequestExtensions,
) -> Result<DynamicUpstreamSnapshot, DynamicUpstreamError> {
    let snapshot = current_dynamic_snapshot(extensions)?.ok_or(DynamicUpstreamError::MissingSnapshot)?;
    pin_snapshot_value(extensions, snapshot)
}

/// Pin the current snapshot after a routing decision read it, recording a
/// failure marker if no single snapshot can be pinned.
///
/// This is the built-in router's best-effort pinning hook: routing itself
/// keeps its existing error contract, and the marker makes the dynamic load
/// balancer fail closed before it can use a different generation.
#[cfg(feature = "upstream-binding")]
pub(crate) fn pin_snapshot_for_dynamic_use(extensions: &mut RequestExtensions) {
    let result = current_dynamic_snapshot(extensions).and_then(|snapshot| match snapshot {
        Some(snapshot) => pin_snapshot_value(extensions, snapshot).map(drop),
        None => Ok(()),
    });
    if let Err(error) = result {
        extensions.insert(DynamicUpstreamPinFailure {
            reason: error.to_string(),
        });
    }
}

/// Application metadata for `cluster` from whichever snapshot extension is
/// present.
///
/// This read does not install a pin. Callers that select or bind a dynamic
/// cluster must still pin the snapshot; a conflict or replacement is caught
/// by that pinning step.
#[cfg(feature = "upstream-binding")]
pub(crate) fn dynamic_cluster_metadata(extensions: &RequestExtensions, cluster: &str) -> Option<ApplicationMetadata> {
    let snapshot = extensions
        .get::<DynamicUpstreamSnapshot>()
        .or_else(|| extensions.get::<Arc<DynamicUpstreamSnapshot>>().map(Arc::as_ref))?;
    let entry = snapshot.get(cluster)?;
    Some((entry.application_protocol_arc(), entry.application_provider_arc()))
}

/// Seal the selected endpoint for a dynamic request.
pub(crate) fn seal_dynamic_endpoint(
    extensions: &mut RequestExtensions,
    generation: u64,
    cluster: Arc<str>,
    endpoint: Arc<str>,
) {
    extensions.insert(DynamicUpstreamSeal {
        generation,
        cluster,
        endpoint,
    });
}

/// Reject an endpoint override after dynamic selection sealed the destination.
pub(crate) fn ensure_endpoint_not_sealed(extensions: &RequestExtensions) -> Result<(), FilterError> {
    if let Some(seal) = extensions.get::<DynamicUpstreamSeal>() {
        return Err(dynamic_destination_error(format!(
            "endpoint selection is sealed to dynamic cluster '{}' generation {} endpoint '{}'; \
             a later endpoint selector cannot override it",
            seal.cluster, seal.generation, seal.endpoint
        )));
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "tests"
)]
mod tests {
    use praxis_core::config::{AuthoritySource, ClusterHttpOptions};

    use super::*;

    #[test]
    fn snapshot_builds_from_opaque_ids_and_exposes_typed_entries() {
        let cluster = Cluster {
            http: ClusterHttpOptions {
                application_protocol: Some(Arc::from("openai_chat")),
                application_provider: Some(Arc::from("openai")),
                ..ClusterHttpOptions::default()
            },
            ..Cluster::with_defaults("ignored", vec!["10.0.0.1:8080".into()])
        };

        let snapshot = DynamicUpstreamSnapshot::new(7, [("tenant/model-a", cluster)]).unwrap();

        assert_eq!(snapshot.generation(), 7, "generation must be exposed");
        assert_eq!(snapshot.len(), 1, "one cluster must be present");
        assert!(!snapshot.is_empty(), "a non-empty snapshot must not report empty");
        assert_eq!(
            snapshot.cluster_ids().collect::<Vec<_>>(),
            ["tenant/model-a"],
            "opaque IDs must be preserved verbatim"
        );
        let entry = snapshot.get("tenant/model-a").expect("cluster present");
        assert_eq!(entry.id(), "tenant/model-a", "entry must carry the opaque ID");
        assert_eq!(
            entry.endpoint_addresses().collect::<Vec<_>>(),
            ["10.0.0.1:8080"],
            "typed endpoints must be exposed"
        );
        assert_eq!(entry.application_protocol(), Some("openai_chat"), "protocol tag");
        assert_eq!(entry.application_provider(), Some("openai"), "provider tag");
        assert!(
            entry.contains_endpoint("10.0.0.1:8080"),
            "membership must cover a configured endpoint"
        );
        assert!(
            !entry.contains_endpoint("10.0.0.2:8080"),
            "membership must reject an unconfigured endpoint"
        );
        assert!(entry.authority().is_some(), "dynamic authority must be sealed");
    }

    #[test]
    fn dynamic_defaults_derive_authority_from_endpoint() {
        let snapshot = DynamicUpstreamSnapshot::new(
            1,
            [("model", Cluster::with_defaults("model", vec!["10.0.0.1:8080".into()]))],
        )
        .unwrap();
        let entry = snapshot.get("model").unwrap();

        assert_eq!(
            entry.authority(),
            Some(&UpstreamAuthority::Derived {
                from: AuthoritySource::Endpoint
            }),
            "an unset authority must not fall back to the client Host"
        );
    }

    #[test]
    fn fixed_authority_is_preserved() {
        let cluster = Cluster {
            http: ClusterHttpOptions {
                authority: Some(UpstreamAuthority::from("api.example.com")),
                ..ClusterHttpOptions::default()
            },
            ..Cluster::with_defaults("model", vec!["10.0.0.1:443".into()])
        };
        let snapshot = DynamicUpstreamSnapshot::new(1, [("model", cluster)]).unwrap();

        assert_eq!(
            snapshot.get("model").unwrap().authority(),
            Some(&UpstreamAuthority::from("api.example.com")),
            "an explicit fixed authority must survive normalization"
        );
    }

    #[test]
    fn duplicate_ids_are_rejected() {
        let result = DynamicUpstreamSnapshot::new(
            1,
            [
                ("model", Cluster::with_defaults("a", vec!["10.0.0.1:80".into()])),
                ("model", Cluster::with_defaults("b", vec!["10.0.0.2:80".into()])),
            ],
        );

        assert!(
            matches!(result, Err(DynamicUpstreamError::DuplicateCluster { .. })),
            "duplicate IDs must reject the whole candidate"
        );
    }

    #[test]
    fn invalid_cluster_rejects_the_whole_candidate() {
        let result = DynamicUpstreamSnapshot::new(
            1,
            [
                ("good", Cluster::with_defaults("good", vec!["10.0.0.1:80".into()])),
                ("bad", Cluster::with_defaults("bad", vec![])),
            ],
        );

        assert!(
            matches!(result, Err(DynamicUpstreamError::Validation { generation: 1, .. })),
            "one invalid cluster must reject the whole snapshot"
        );
    }

    #[test]
    fn empty_snapshot_is_valid_and_resolves_nothing() {
        let snapshot = DynamicUpstreamSnapshot::new(3, std::iter::empty::<Cluster>()).unwrap();

        assert!(
            snapshot.is_empty(),
            "empty snapshots model deletion of the last cluster"
        );
        assert!(snapshot.get("missing").is_none(), "empty snapshots resolve nothing");
    }

    #[test]
    fn snapshot_clones_share_identity_and_direct_extensions_pin() {
        let snapshot = DynamicUpstreamSnapshot::new(
            11,
            [("model", Cluster::with_defaults("model", vec!["10.0.0.1:80".into()]))],
        )
        .unwrap();
        let clone = snapshot.clone();
        let mut extensions = RequestExtensions::new();
        extensions.insert(snapshot);

        let pinned = pin_dynamic_snapshot(&mut extensions).unwrap();
        assert_eq!(pinned.generation(), 11, "the pin must retain the generation");
        assert!(
            pinned.same_instance(&clone),
            "the pin must retain the original snapshot allocation"
        );
    }

    #[test]
    fn shared_arc_extensions_are_accepted() {
        let snapshot = Arc::new(
            DynamicUpstreamSnapshot::new(
                12,
                [("model", Cluster::with_defaults("model", vec!["10.0.0.1:80".into()]))],
            )
            .unwrap(),
        );
        let mut extensions = RequestExtensions::new();
        extensions.insert(Arc::clone(&snapshot));

        let pinned = pin_dynamic_snapshot(&mut extensions).unwrap();

        assert_eq!(pinned.generation(), 12, "Arc-wrapped snapshots must pin");
    }

    #[test]
    fn pin_rejects_a_different_generation_or_snapshot() {
        let first = DynamicUpstreamSnapshot::new(
            1,
            [("model", Cluster::with_defaults("model", vec!["10.0.0.1:80".into()]))],
        )
        .unwrap();
        let second = DynamicUpstreamSnapshot::new(
            2,
            [("model", Cluster::with_defaults("model", vec!["10.0.0.2:80".into()]))],
        )
        .unwrap();
        let mut extensions = RequestExtensions::new();
        extensions.insert(first);
        pin_dynamic_snapshot(&mut extensions).unwrap();
        extensions.insert(second);

        let error = pin_dynamic_snapshot(&mut extensions).unwrap_err();

        assert!(
            matches!(
                error,
                DynamicUpstreamError::GenerationMismatch {
                    pinned: 1,
                    presented: 2
                }
            ),
            "a later generation must not join the request: {error}"
        );
    }

    #[test]
    fn pin_rejects_missing_snapshot_even_after_a_pin() {
        let snapshot = DynamicUpstreamSnapshot::new(
            1,
            [("model", Cluster::with_defaults("model", vec!["10.0.0.1:80".into()]))],
        )
        .unwrap();
        let mut extensions = RequestExtensions::new();
        extensions.insert(snapshot);
        pin_dynamic_snapshot(&mut extensions).unwrap();
        extensions.remove::<DynamicUpstreamSnapshot>();

        let error = pin_dynamic_snapshot(&mut extensions).unwrap_err();

        assert!(
            matches!(error, DynamicUpstreamError::MissingSnapshot),
            "removing the host snapshot must fail closed: {error}"
        );
    }

    #[test]
    fn direct_and_arc_extensions_must_agree() {
        let first = DynamicUpstreamSnapshot::new(
            1,
            [("model", Cluster::with_defaults("model", vec!["10.0.0.1:80".into()]))],
        )
        .unwrap();
        let second = DynamicUpstreamSnapshot::new(
            2,
            [("model", Cluster::with_defaults("model", vec!["10.0.0.2:80".into()]))],
        )
        .unwrap();
        let mut extensions = RequestExtensions::new();
        extensions.insert(first);
        extensions.insert(Arc::new(second));

        let error = pin_dynamic_snapshot(&mut extensions).unwrap_err();

        assert!(
            matches!(error, DynamicUpstreamError::ConflictingExtensions),
            "two different extension values must fail closed: {error}"
        );
    }

    #[test]
    fn loopback_endpoint_is_rejected_by_default_egress_validation() {
        let result = DynamicUpstreamSnapshot::new(
            1,
            [("model", Cluster::with_defaults("model", vec!["127.0.0.1:8080".into()]))],
        );

        assert!(
            matches!(result, Err(DynamicUpstreamError::Validation { .. })),
            "loopback must be rejected unless the host explicitly opts into private endpoints"
        );
    }

    #[cfg(feature = "upstream-binding")]
    #[test]
    fn pin_failure_marker_survives_extension_repair() {
        let first = DynamicUpstreamSnapshot::new(
            1,
            [("model", Cluster::with_defaults("model", vec!["10.0.0.1:80".into()]))],
        )
        .unwrap();
        let second = DynamicUpstreamSnapshot::new(
            2,
            [("model", Cluster::with_defaults("model", vec!["10.0.0.2:80".into()]))],
        )
        .unwrap();
        let mut extensions = RequestExtensions::new();
        extensions.insert(first);
        extensions.insert(Arc::new(second));
        pin_snapshot_for_dynamic_use(&mut extensions);

        extensions.remove::<DynamicUpstreamSnapshot>();
        extensions.remove::<Arc<DynamicUpstreamSnapshot>>();
        let replacement = DynamicUpstreamSnapshot::new(
            3,
            [("model", Cluster::with_defaults("model", vec!["10.0.0.3:80".into()]))],
        )
        .unwrap();
        extensions.insert(replacement);
        let error = pin_dynamic_snapshot(&mut extensions).unwrap_err();

        assert!(
            matches!(error, DynamicUpstreamError::PinFailed { .. }),
            "repairing the extension must not hide the earlier pinning failure: {error}"
        );
    }
}
