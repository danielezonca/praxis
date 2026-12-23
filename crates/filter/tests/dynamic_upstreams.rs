// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Public host-facing contract for dynamic upstream snapshots.

#![cfg(feature = "dynamic-upstreams")]
#![allow(
    clippy::allow_attributes_without_reason,
    clippy::expect_used,
    clippy::tests_outside_test_module
)]

use std::sync::Arc;

use praxis_core::config::{Cluster, ClusterHttpOptions};
use praxis_filter::{DynamicClusterDefinition, DynamicUpstreamError, DynamicUpstreamSnapshot, RequestExtensions};

#[test]
fn host_can_build_and_publish_an_opaque_snapshot() {
    let cluster = Cluster {
        http: ClusterHttpOptions {
            application_protocol: Some(Arc::from("openai_chat")),
            application_provider: Some(Arc::from("openai")),
            ..ClusterHttpOptions::default()
        },
        ..Cluster::with_defaults("ignored", vec!["10.0.0.1:8080".into()])
    };
    let snapshot = DynamicUpstreamSnapshot::new(42, [DynamicClusterDefinition::new("tenant/model-a", cluster)])
        .expect("valid dynamic cluster");

    assert_eq!(snapshot.generation(), 42, "generation must round-trip");
    assert_eq!(
        snapshot.cluster_ids().collect::<Vec<_>>(),
        ["tenant/model-a"],
        "opaque IDs must not be restricted to static cluster-name syntax"
    );
    let entry = snapshot.get("tenant/model-a").expect("cluster present");
    assert_eq!(entry.endpoint_addresses().collect::<Vec<_>>(), ["10.0.0.1:8080"]);
    assert_eq!(entry.application_protocol(), Some("openai_chat"));

    let mut extensions = RequestExtensions::new();
    extensions.insert(snapshot);
    assert!(
        extensions.get::<DynamicUpstreamSnapshot>().is_some(),
        "the host must be able to publish the snapshot as a request extension"
    );
}

#[test]
fn duplicate_opaque_ids_reject_the_candidate() {
    let first = Cluster::with_defaults("first", vec!["10.0.0.1:80".into()]);
    let second = Cluster::with_defaults("second", vec!["10.0.0.2:80".into()]);

    let error = DynamicUpstreamSnapshot::new(1, [("same/id", first), ("same/id", second)])
        .expect_err("duplicate IDs must reject the whole candidate");

    assert!(
        matches!(error, DynamicUpstreamError::DuplicateCluster { .. }),
        "the error must identify the duplicate ID: {error}"
    );
}

#[test]
fn invalid_cluster_rejects_the_candidate() {
    let invalid = Cluster::with_defaults("model", Vec::new());

    let error = DynamicUpstreamSnapshot::new(1, [("model", invalid)])
        .expect_err("an empty endpoint list must reject the whole candidate");

    assert!(
        matches!(error, DynamicUpstreamError::Validation { .. }),
        "validation errors must be reported: {error}"
    );
}
