//! Custom domain ownership for canisters on cloud engines.
//!
//! A cloud engine is a dedicated subnet with an engine-operator canister that keeps,
//! for every canister it runs, the custom domains the canister is served at.
//! When enabled, a custom domain whose `_canister-id` TXT record points to a canister on
//! such a subnet is accepted if the engine's operator maps the domain to that canister,
//! even when the canister's own `/.well-known/ic-domains` does not list it.
//!
//! This only ever adds a way to pass the ownership check: every other check made by the
//! inner validator stays as it is, and any error while asking the engine falls back to
//! the inner validator's verdict.

use std::{fmt, sync::Arc, time::Duration};

use anyhow::{Context, Error, anyhow};
use async_trait::async_trait;
use candid::{CandidType, Decode, Encode, Principal};
use fqdn::FQDN;
use ic_bn_lib::{
    custom_domains::base::traits::validation::{ValidatesDomains, ValidationError},
    ic_agent::Agent,
};
use moka::future::{Cache, CacheBuilder};
use serde::Deserialize;
use tracing::{info, warn};

/// Engine canister on mainnet that maps a subnet to its engine operator.
pub const MAINNET_ENGINE_CANISTER_ID: &str = "q6cfj-fyaaa-aaaar-qb77q-cai";

/// Answers the questions needed to tie a canister to its engine operator.
#[async_trait]
pub trait LooksUpEngines: Send + Sync {
    /// Returns the subnet that the canister is on.
    async fn subnet_of_canister(&self, canister_id: Principal) -> Result<Principal, Error>;

    /// Returns the engine operator of the subnet, `None` if the subnet is not an engine.
    async fn engine_operator_of_subnet(
        &self,
        subnet_id: Principal,
    ) -> Result<Option<Principal>, Error>;

    /// Returns the canister that the engine operator maps the domain to, if any.
    async fn canister_of_domain(
        &self,
        engine_operator_id: Principal,
        domain: &str,
    ) -> Result<Option<Principal>, Error>;
}

#[derive(CandidType, Deserialize)]
struct GetEngineOperatorBySubnetArgs {
    subnet_id: Option<Principal>,
}

#[derive(CandidType, Deserialize)]
struct GetEngineOperatorBySubnetResult {
    engine_operator_id: Option<Principal>,
}

#[derive(CandidType, Deserialize)]
struct CanisterOfDomainArgs {
    domain: Option<String>,
}

#[derive(CandidType, Deserialize)]
struct CanisterOfDomainResult {
    canister_id: Option<Principal>,
}

/// Looks up engines on the IC using an Agent.
pub struct AgentEngineLookup {
    agent: Agent,
    engine_canister_id: Principal,
}

impl AgentEngineLookup {
    pub const fn new(agent: Agent, engine_canister_id: Principal) -> Self {
        Self {
            agent,
            engine_canister_id,
        }
    }
}

#[async_trait]
impl LooksUpEngines for AgentEngineLookup {
    async fn subnet_of_canister(&self, canister_id: Principal) -> Result<Principal, Error> {
        let subnet = self
            .agent
            .get_subnet_by_canister(&canister_id)
            .await
            .context("unable to get the subnet of the canister")?;

        Ok(subnet.id())
    }

    async fn engine_operator_of_subnet(
        &self,
        subnet_id: Principal,
    ) -> Result<Option<Principal>, Error> {
        let arg = Encode!(&GetEngineOperatorBySubnetArgs {
            subnet_id: Some(subnet_id),
        })?;

        let res = self
            .agent
            .query(&self.engine_canister_id, "getEngineOperatorBySubnet")
            .with_arg(arg)
            .call()
            .await
            .context("unable to call getEngineOperatorBySubnet")?;

        let res = Decode!(&res, GetEngineOperatorBySubnetResult)
            .context("unable to decode getEngineOperatorBySubnet response")?;

        Ok(res.engine_operator_id)
    }

    async fn canister_of_domain(
        &self,
        engine_operator_id: Principal,
        domain: &str,
    ) -> Result<Option<Principal>, Error> {
        let arg = Encode!(&CanisterOfDomainArgs {
            domain: Some(domain.to_string()),
        })?;

        let res = self
            .agent
            .query(&engine_operator_id, "canisterOfDomain")
            .with_arg(arg)
            .call()
            .await
            .context("unable to call canisterOfDomain")?;

        let res = Decode!(&res, CanisterOfDomainResult)
            .context("unable to decode canisterOfDomain response")?;

        Ok(res.canister_id)
    }
}

/// Checks custom domains against the engine operators, caching which canister
/// belongs to which engine operator.
pub struct EngineDomains {
    lookup: Arc<dyn LooksUpEngines>,
    // Canister -> engine operator of its subnet (`None` when the subnet is not an engine).
    // Errors are not cached. The domain mapping itself is not cached either, so that a
    // domain set in the operator a moment ago passes on the next try.
    operators: Cache<Principal, Option<Principal>>,
    timeout: Duration,
}

impl fmt::Debug for EngineDomains {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EngineDomains")
    }
}

impl EngineDomains {
    pub fn new(lookup: Arc<dyn LooksUpEngines>, cache_ttl: Duration, timeout: Duration) -> Self {
        Self {
            lookup,
            operators: CacheBuilder::new(100_000).time_to_live(cache_ttl).build(),
            timeout,
        }
    }

    async fn engine_operator_of_canister(
        &self,
        canister_id: Principal,
    ) -> Result<Option<Principal>, Error> {
        self.operators
            .try_get_with(canister_id, async {
                let subnet_id = self.lookup.subnet_of_canister(canister_id).await?;
                self.lookup.engine_operator_of_subnet(subnet_id).await
            })
            .await
            .map_err(|e| anyhow!("{e:#}"))
    }

    async fn check(&self, domain: &FQDN, canister_id: Principal) -> Result<bool, Error> {
        let Some(operator_id) = self.engine_operator_of_canister(canister_id).await? else {
            return Ok(false);
        };

        let mapped = self
            .lookup
            .canister_of_domain(operator_id, &domain.to_string())
            .await?;

        Ok(mapped == Some(canister_id))
    }

    /// Whether the engine operator of the canister's subnet maps the domain to the canister.
    /// Fails closed: `false` on any error or timeout.
    pub async fn confirms(&self, domain: &FQDN, canister_id: Principal) -> bool {
        match tokio::time::timeout(self.timeout, self.check(domain, canister_id)).await {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                warn!(%domain, %canister_id, "engine domain lookup failed: {e:#}");
                false
            }
            Err(_) => {
                warn!(%domain, %canister_id, "engine domain lookup timed out");
                false
            }
        }
    }
}

/// Wraps a validator so that, when the only failing check is the canister's
/// `/.well-known/ic-domains`, the engine operator of the canister can vouch for the domain instead.
pub struct EngineAwareValidator {
    inner: Arc<dyn ValidatesDomains>,
    engines: Arc<EngineDomains>,
}

impl fmt::Debug for EngineAwareValidator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EngineAwareValidator")
    }
}

impl EngineAwareValidator {
    pub fn new(inner: Arc<dyn ValidatesDomains>, engines: Arc<EngineDomains>) -> Self {
        Self { inner, engines }
    }
}

#[async_trait]
impl ValidatesDomains for EngineAwareValidator {
    async fn validate(&self, domain: &FQDN) -> Result<Principal, ValidationError> {
        let err = match self.inner.validate(domain).await {
            Ok(v) => return Ok(v),
            Err(e) => e,
        };

        // The inner validator checks `ic-domains` last, so these two errors mean that
        // every DNS check has passed and the canister ID is the one from `_canister-id`.
        let (ValidationError::MissingKnownDomains { id }
        | ValidationError::KnownDomainsUnavailable { id, .. }) = &err
        else {
            return Err(err);
        };

        let Ok(canister_id) = Principal::from_text(id) else {
            return Err(err);
        };

        if self.engines.confirms(domain, canister_id).await {
            info!(%domain, %canister_id, "domain confirmed by the engine operator");
            Ok(canister_id)
        } else {
            Err(err)
        }
    }

    async fn validate_limited(&self, domain: &FQDN) -> Result<(), ValidationError> {
        self.inner.validate_limited(domain).await
    }

    async fn validate_deletion(&self, domain: &FQDN) -> Result<(), ValidationError> {
        self.inner.validate_deletion(domain).await
    }
}

#[cfg(test)]
mod test {
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use fqdn::fqdn;
    use ic_bn_lib::principal;

    use super::*;

    fn canister() -> Principal {
        principal!("qoctq-giaaa-aaaaa-aaaea-cai")
    }
    fn other_canister() -> Principal {
        principal!("ryjl3-tyaaa-aaaaa-aaaba-cai")
    }
    fn subnet() -> Principal {
        principal!("tdb26-jop6k-aogll-7ltgs-eruif-6kk7m-qpktf-gdiqx-mxtrf-vb5e6-eqe")
    }
    fn operator() -> Principal {
        principal!("rrkah-fqaaa-aaaaa-aaaaq-cai")
    }

    /// Inner validator that always returns the same result.
    struct FixedValidator(fn() -> Result<Principal, ValidationError>);

    #[async_trait]
    impl ValidatesDomains for FixedValidator {
        async fn validate(&self, _: &FQDN) -> Result<Principal, ValidationError> {
            (self.0)()
        }

        async fn validate_limited(&self, _: &FQDN) -> Result<(), ValidationError> {
            Err(ValidationError::MissingDnsCname {
                src: "limited".into(),
                dst: "x".into(),
            })
        }

        async fn validate_deletion(&self, _: &FQDN) -> Result<(), ValidationError> {
            Err(ValidationError::ExistingDnsTxtCanisterId {
                src: "deletion".into(),
            })
        }
    }

    fn missing_known_domains() -> Result<Principal, ValidationError> {
        Err(ValidationError::MissingKnownDomains {
            id: canister().to_string(),
        })
    }

    #[derive(Default)]
    struct MockLookup {
        subnet: Mutex<Option<Result<Principal, String>>>,
        operator: Option<Principal>,
        domains: Vec<(&'static str, Principal)>,
        delay: Option<Duration>,
        subnet_calls: AtomicUsize,
        operator_calls: AtomicUsize,
        domain_calls: AtomicUsize,
    }

    impl MockLookup {
        fn engine() -> Self {
            Self {
                subnet: Mutex::new(Some(Ok(subnet()))),
                operator: Some(operator()),
                domains: vec![("app.example.com", canister())],
                ..Default::default()
            }
        }
    }

    #[async_trait]
    impl LooksUpEngines for MockLookup {
        async fn subnet_of_canister(&self, canister_id: Principal) -> Result<Principal, Error> {
            assert_eq!(canister_id, canister());
            self.subnet_calls.fetch_add(1, Ordering::SeqCst);

            if let Some(v) = self.delay {
                tokio::time::sleep(v).await;
            }

            let subnet = self.subnet.lock().unwrap().clone();
            match subnet {
                Some(Ok(v)) => Ok(v),
                Some(Err(e)) => Err(anyhow!(e)),
                None => Err(anyhow!("unknown canister")),
            }
        }

        async fn engine_operator_of_subnet(
            &self,
            subnet_id: Principal,
        ) -> Result<Option<Principal>, Error> {
            assert_eq!(subnet_id, subnet());
            self.operator_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.operator)
        }

        async fn canister_of_domain(
            &self,
            engine_operator_id: Principal,
            domain: &str,
        ) -> Result<Option<Principal>, Error> {
            assert_eq!(engine_operator_id, operator());
            self.domain_calls.fetch_add(1, Ordering::SeqCst);

            if domain == "error.example.com" {
                return Err(anyhow!("operator unavailable"));
            }

            Ok(self
                .domains
                .iter()
                .find(|(d, _)| *d == domain)
                .map(|(_, c)| *c))
        }
    }

    fn validator(
        inner: fn() -> Result<Principal, ValidationError>,
        lookup: Arc<MockLookup>,
        ttl: Duration,
    ) -> EngineAwareValidator {
        let engines = EngineDomains::new(lookup, ttl, Duration::from_secs(1));
        EngineAwareValidator::new(Arc::new(FixedValidator(inner)), Arc::new(engines))
    }

    #[tokio::test]
    async fn inner_success_skips_the_engine() {
        let lookup = Arc::new(MockLookup::engine());
        let v = validator(
            || Ok(other_canister()),
            lookup.clone(),
            Duration::from_mins(1),
        );

        assert_eq!(
            v.validate(&fqdn!("app.example.com")).await.unwrap(),
            other_canister()
        );
        assert_eq!(lookup.subnet_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn engine_operator_vouches_for_the_domain() {
        let lookup = Arc::new(MockLookup::engine());
        let v = validator(missing_known_domains, lookup, Duration::from_mins(1));

        assert_eq!(
            v.validate(&fqdn!("app.example.com")).await.unwrap(),
            canister()
        );
    }

    #[tokio::test]
    async fn unreachable_ic_domains_also_falls_back_to_the_engine() {
        let lookup = Arc::new(MockLookup::engine());
        let v = validator(
            || {
                Err(ValidationError::KnownDomainsUnavailable {
                    id: canister().to_string(),
                    error: "404".into(),
                })
            },
            lookup,
            Duration::from_mins(1),
        );

        assert_eq!(
            v.validate(&fqdn!("app.example.com")).await.unwrap(),
            canister()
        );
    }

    #[tokio::test]
    async fn domain_mapped_to_another_canister_is_rejected() {
        let lookup = Arc::new(MockLookup {
            domains: vec![("app.example.com", other_canister())],
            ..MockLookup::engine()
        });
        let v = validator(missing_known_domains, lookup, Duration::from_mins(1));

        assert!(matches!(
            v.validate(&fqdn!("app.example.com")).await,
            Err(ValidationError::MissingKnownDomains { .. })
        ));
    }

    #[tokio::test]
    async fn unknown_domain_is_rejected() {
        let lookup = Arc::new(MockLookup::engine());
        let v = validator(missing_known_domains, lookup, Duration::from_mins(1));

        assert!(matches!(
            v.validate(&fqdn!("other.example.com")).await,
            Err(ValidationError::MissingKnownDomains { .. })
        ));
    }

    #[tokio::test]
    async fn subnet_without_engine_keeps_the_original_error() {
        let lookup = Arc::new(MockLookup {
            operator: None,
            ..MockLookup::engine()
        });
        let v = validator(
            missing_known_domains,
            lookup.clone(),
            Duration::from_mins(1),
        );

        assert!(matches!(
            v.validate(&fqdn!("app.example.com")).await,
            Err(ValidationError::MissingKnownDomains { .. })
        ));
        assert_eq!(lookup.domain_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn lookup_errors_fail_closed() {
        // Subnet lookup fails
        let lookup = Arc::new(MockLookup {
            subnet: Mutex::new(Some(Err("boom".into()))),
            ..MockLookup::engine()
        });
        let v = validator(missing_known_domains, lookup, Duration::from_mins(1));
        assert!(matches!(
            v.validate(&fqdn!("app.example.com")).await,
            Err(ValidationError::MissingKnownDomains { .. })
        ));

        // Operator query fails
        let lookup = Arc::new(MockLookup::engine());
        let v = validator(missing_known_domains, lookup, Duration::from_mins(1));
        assert!(matches!(
            v.validate(&fqdn!("error.example.com")).await,
            Err(ValidationError::MissingKnownDomains { .. })
        ));
    }

    #[tokio::test]
    async fn slow_lookup_fails_closed() {
        let lookup = Arc::new(MockLookup {
            delay: Some(Duration::from_secs(5)),
            ..MockLookup::engine()
        });
        let engines = EngineDomains::new(lookup, Duration::from_mins(1), Duration::from_millis(50));
        let v = EngineAwareValidator::new(
            Arc::new(FixedValidator(missing_known_domains)),
            Arc::new(engines),
        );

        assert!(matches!(
            v.validate(&fqdn!("app.example.com")).await,
            Err(ValidationError::MissingKnownDomains { .. })
        ));
    }

    #[tokio::test]
    async fn other_validation_errors_skip_the_engine() {
        let lookup = Arc::new(MockLookup::engine());
        let v = validator(
            || {
                Err(ValidationError::MissingDnsTxtCanisterId {
                    src: "_canister-id.app.example.com".into(),
                })
            },
            lookup.clone(),
            Duration::from_mins(1),
        );

        assert!(matches!(
            v.validate(&fqdn!("app.example.com")).await,
            Err(ValidationError::MissingDnsTxtCanisterId { .. })
        ));
        assert_eq!(lookup.subnet_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn unparseable_canister_id_keeps_the_original_error() {
        let lookup = Arc::new(MockLookup::engine());
        let v = validator(
            || {
                Err(ValidationError::MissingKnownDomains {
                    id: "not-a-principal".into(),
                })
            },
            lookup.clone(),
            Duration::from_mins(1),
        );

        assert!(v.validate(&fqdn!("app.example.com")).await.is_err());
        assert_eq!(lookup.subnet_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn limited_and_deletion_checks_are_passed_through() {
        let lookup = Arc::new(MockLookup::engine());
        let v = validator(
            missing_known_domains,
            lookup.clone(),
            Duration::from_mins(1),
        );

        assert!(matches!(
            v.validate_limited(&fqdn!("app.example.com")).await,
            Err(ValidationError::MissingDnsCname { .. })
        ));
        assert!(matches!(
            v.validate_deletion(&fqdn!("app.example.com")).await,
            Err(ValidationError::ExistingDnsTxtCanisterId { .. })
        ));
        assert_eq!(lookup.subnet_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn engine_operator_is_cached_until_ttl() {
        let lookup = Arc::new(MockLookup::engine());
        let v = validator(
            missing_known_domains,
            lookup.clone(),
            Duration::from_millis(200),
        );

        for _ in 0..3 {
            v.validate(&fqdn!("app.example.com")).await.unwrap();
        }
        assert_eq!(lookup.subnet_calls.load(Ordering::SeqCst), 1);
        assert_eq!(lookup.operator_calls.load(Ordering::SeqCst), 1);
        // The domain mapping is asked every time
        assert_eq!(lookup.domain_calls.load(Ordering::SeqCst), 3);

        tokio::time::sleep(Duration::from_millis(400)).await;
        v.validate(&fqdn!("app.example.com")).await.unwrap();
        assert_eq!(lookup.subnet_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn lookup_errors_are_not_cached() {
        let lookup = Arc::new(MockLookup {
            subnet: Mutex::new(Some(Err("boom".into()))),
            ..MockLookup::engine()
        });
        let v = validator(
            missing_known_domains,
            lookup.clone(),
            Duration::from_mins(1),
        );

        assert!(v.validate(&fqdn!("app.example.com")).await.is_err());

        *lookup.subnet.lock().unwrap() = Some(Ok(subnet()));
        assert_eq!(
            v.validate(&fqdn!("app.example.com")).await.unwrap(),
            canister()
        );
        assert_eq!(lookup.subnet_calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn candid_matches_the_engine_interfaces() {
        // The engine canister's result may grow more fields: decoding must ignore them.
        #[derive(CandidType)]
        struct Wider {
            engine_operator_id: Option<Principal>,
            engine_id: Option<String>,
        }

        let bytes = Encode!(&Wider {
            engine_operator_id: Some(operator()),
            engine_id: Some("e1".into()),
        })
        .unwrap();
        let res = Decode!(&bytes, GetEngineOperatorBySubnetResult).unwrap();
        assert_eq!(res.engine_operator_id, Some(operator()));

        let bytes = Encode!(&CanisterOfDomainResult { canister_id: None }).unwrap();
        assert_eq!(
            Decode!(&bytes, CanisterOfDomainResult).unwrap().canister_id,
            None
        );
    }
}
