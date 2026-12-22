// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use axum::{
    routing::{get, post},
    Router,
};
use fastcrypto_zkp::bn254::zk_login::{fetch_jwks, JwkId, OIDCProvider, JWK};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use tracing::{info, warn};
use zklogin_verifier::{verify, AppState};

/// Atomically reconciles one OIDC provider's JWK set inside `jwks`, inserting new keys,
/// updating rotated values, and pruning any `JwkId` previously published by the same
/// provider that is no longer present in `fresh_keys`.
///
/// If `fresh_keys` is empty, existing keys are preserved so an empty upstream glitch
/// cannot wipe out active JWKs.
fn reconcile_provider_jwks(
    jwks: &mut HashMap<JwkId, JWK>,
    previous_ids: &mut HashSet<JwkId>,
    provider: &OIDCProvider,
    fresh_keys: Vec<(JwkId, JWK)>,
) {
    if fresh_keys.is_empty() {
        warn!(
            "Provider {:?} returned an empty JWK set; keeping existing cached keys",
            provider
        );
        return;
    }

    let mut fresh_ids = HashSet::with_capacity(fresh_keys.len());
    for (jwk_id, jwk) in fresh_keys {
        fresh_ids.insert(jwk_id.clone());
        match jwks.get(&jwk_id) {
            Some(existing) if existing == &jwk => {}
            _ => {
                info!("{:?} JWK updated: {:?}", &jwk_id, jwk);
                jwks.insert(jwk_id, jwk);
            }
        }
    }

    for stale_id in previous_ids.difference(&fresh_ids) {
        if jwks.remove(stale_id).is_some() {
            info!("{:?} pruned retired JWK: {:?}", provider, stale_id);
        }
    }

    *previous_ids = fresh_ids;
}

#[tokio::main]
async fn main() {
    tracing_subscriber::FmtSubscriber::builder()
        .try_init()
        .expect("setting default subscriber failed");

    let state = Arc::new(AppState {
        jwks: Default::default(),
    });

    let state_clone = state.clone();

    tokio::task::spawn(async move {
        info!("Starting JWK updater task");
        let mut provider_jwk_ids: HashMap<OIDCProvider, HashSet<JwkId>> = HashMap::new();
        loop {
            let client = reqwest::Client::new();
            for p in [
                OIDCProvider::Facebook,
                OIDCProvider::Google,
                OIDCProvider::Twitch,
                OIDCProvider::Kakao,
                OIDCProvider::Apple,
                OIDCProvider::Slack,
                OIDCProvider::Playtron,
                OIDCProvider::Onefc,
            ] {
                match fetch_jwks(&p, &client).await {
                    Err(e) => {
                        warn!("Error when fetching JWK with provider {:?} {:?}", p, e);
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                    Ok(keys) => {
                        let mut oauth_provider_jwk = state_clone.jwks.write();
                        let tracked = provider_jwk_ids.entry(p.clone()).or_default();
                        reconcile_provider_jwks(&mut oauth_provider_jwk, tracked, &p, keys);
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });

    let app = Router::new()
        .route("/", get(ping))
        .route("/verify", post(verify))
        .with_state(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], 3000));
    info!("listening on {}", addr);
    axum::Server::bind(&addr)
        .serve(app.into_make_service())
        .await
        .unwrap();
}

async fn ping() -> &'static str {
    "Pong!"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_jwk(n: &str) -> JWK {
        JWK {
            kty: "RSA".to_string(),
            e: "AQAB".to_string(),
            n: n.to_string(),
            alg: "RS256".to_string(),
        }
    }

    #[test]
    fn prunes_retired_jwks_without_affecting_other_providers() {
        let mut jwks = HashMap::new();
        let mut google_ids = HashSet::new();
        let mut apple_ids = HashSet::new();

        let google_k1 = JwkId::new("https://accounts.google.com".to_string(), "k1".to_string());
        let google_k2 = JwkId::new("https://accounts.google.com".to_string(), "k2".to_string());
        let apple_a1 = JwkId::new("https://appleid.apple.com".to_string(), "a1".to_string());

        reconcile_provider_jwks(
            &mut jwks,
            &mut google_ids,
            &OIDCProvider::Google,
            vec![(google_k1.clone(), sample_jwk("n1"))],
        );
        reconcile_provider_jwks(
            &mut jwks,
            &mut apple_ids,
            &OIDCProvider::Apple,
            vec![(apple_a1.clone(), sample_jwk("na1"))],
        );
        assert!(jwks.contains_key(&google_k1));
        assert!(jwks.contains_key(&apple_a1));

        // Rotate Google from k1 -> k2; k1 MUST be pruned while Apple's a1 remains untouched.
        reconcile_provider_jwks(
            &mut jwks,
            &mut google_ids,
            &OIDCProvider::Google,
            vec![(google_k2.clone(), sample_jwk("n2"))],
        );
        assert!(!jwks.contains_key(&google_k1));
        assert_eq!(jwks.get(&google_k2), Some(&sample_jwk("n2")));
        assert!(jwks.contains_key(&apple_a1));

        // Empty upstream response MUST NOT wipe cached keys.
        reconcile_provider_jwks(&mut jwks, &mut google_ids, &OIDCProvider::Google, vec![]);
        assert!(jwks.contains_key(&google_k2));
    }
}
