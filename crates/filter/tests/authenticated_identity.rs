// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Public construction contract for downstream authenticated filters.

#![allow(
    clippy::allow_attributes_without_reason,
    clippy::expect_used,
    clippy::tests_outside_test_module
)]

use praxis_filter::{AuthenticatedIdentity, RequestExtensions};

#[test]
fn downstream_filters_can_publish_an_authenticated_identity() {
    let identity = AuthenticatedIdentity::from_trusted_parts(
        "alice".to_owned(),
        ["writer".to_owned(), "admin".to_owned()],
        ["platform".to_owned()],
        [("region".to_owned(), "us-east".to_owned())],
    )
    .expect("non-empty subject");

    let mut extensions = RequestExtensions::new();
    extensions.insert(identity);
    let identity = extensions
        .get::<AuthenticatedIdentity>()
        .expect("published identity should be retrievable");

    assert_eq!(identity.subject_id(), "alice", "subject should read back");
    assert_eq!(
        identity.roles().iter().map(String::as_str).collect::<Vec<_>>(),
        ["admin", "writer"],
        "roles should be preserved",
    );
    assert_eq!(
        identity.teams().iter().map(String::as_str).collect::<Vec<_>>(),
        ["platform"],
        "teams should be preserved",
    );
    assert_eq!(
        identity.custom_claims().get("region").map(String::as_str),
        Some("us-east"),
        "custom claims should be preserved",
    );
}

#[test]
fn downstream_filters_cannot_publish_an_empty_subject() {
    assert!(
        AuthenticatedIdentity::from_trusted_parts(
            String::new(),
            ["admin".to_owned()],
            ["platform".to_owned()],
            [("region".to_owned(), "us-east".to_owned())],
        )
        .is_none(),
        "the public constructor must enforce the non-empty subject rule",
    );
}
