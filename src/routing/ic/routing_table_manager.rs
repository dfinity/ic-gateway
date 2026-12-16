#![allow(clippy::significant_drop_tightening)]

use std::{
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use ahash::AHashMap;
use anyhow::{Context, Error, anyhow, bail};
use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use candid::Principal;
use futures::StreamExt;
pub use ic_bn_lib::ic_agent::agent::SubnetType;
use ic_bn_lib::{
    BoolYesNo,
    health::Healthy,
    ic::{AgentExt, CanisterRange, SubnetData},
    ic_agent::{Agent, AgentError, agent_error::TransportError},
    tasks::Run,
};
use prometheus::{
    IntCounterVec, IntGauge, Registry, register_int_counter_vec_with_registry,
    register_int_gauge_with_registry,
};
use tokio::time::{interval, timeout_at};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// Retry interval used when no snapshot has been fetched yet and we are in the
/// aggressive boot-strap loop.
const AGGRESSIVE_RETRY_INTERVAL: Duration = Duration::from_secs(1);

/// Minimal fraction of the total subnets that need to succeed to consider
/// the whole fetch a success.
const SUCCESS_FRACTION: f64 = 2.0 / 3.0;

/// How many subnets' data to fetch at once
const FETCH_CONCURRENCY: usize = 80;

#[derive(Clone)]
pub struct Metrics {
    subnets: IntGauge,
    ranges: IntGauge,
    data_fetches: IntCounterVec,
}

impl Metrics {
    pub fn new(registry: &Registry) -> Self {
        Self {
            subnets: register_int_gauge_with_registry!(
                "routing_table_manager_subnets",
                "How many subnets are there",
                registry
            )
            .unwrap(),

            ranges: register_int_gauge_with_registry!(
                "routing_table_manager_ranges",
                "How many canister ranges are there",
                registry
            )
            .unwrap(),

            data_fetches: register_int_counter_vec_with_registry!(
                "routing_table_manager_data_fetches",
                "Counts number of per-subnet data fetches",
                &["subnet_id", "success"],
                registry
            )
            .unwrap(),
        }
    }
}

pub trait LooksUpSubnetType: Send + Sync {
    /// Looks up the type of the subnet that `canister_id` belongs to.
    fn lookup_subnet_type(&self, canister_id: &Principal) -> Option<SubnetType>;
}

/// A single NNS routing entry: a contiguous canister ID range assigned to a
/// specific subnet, with the subnet's type embedded to avoid a secondary lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RoutingEntry {
    range: CanisterRange,
    subnet_type: SubnetType,
}

/// Snapshot of the NNS routing table and subnet types.
///
/// Populated from the NNS state tree by [`RoutingTableManager`].
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SubnetsRoutingTable {
    /// Must be sorted by `range.start` for binary-search lookups.
    ranges: Vec<RoutingEntry>,
}

impl SubnetsRoutingTable {
    /// Creates a new routing table from a list of per-subnet data
    fn new(subnets_data: Vec<SubnetData>) -> Self {
        let mut ranges = Vec::with_capacity(subnets_data.iter().map(|x| x.ranges.len()).sum());
        for data in subnets_data {
            for range in data.ranges {
                ranges.push(RoutingEntry {
                    range,
                    subnet_type: data.subnet_type.clone(),
                });
            }
        }

        ranges.sort_by(|a, b| a.range.start.as_slice().cmp(b.range.start.as_slice()));
        Self { ranges }
    }
}

impl LooksUpSubnetType for SubnetsRoutingTable {
    fn lookup_subnet_type(&self, canister_id: &Principal) -> Option<SubnetType> {
        let id = canister_id.as_slice();

        let idx = match self
            .ranges
            .binary_search_by(|r| r.range.start.as_slice().cmp(id))
        {
            // Exact match on range_start
            Ok(i) => i,
            // Before all ranges
            Err(0) => return None,
            // Candidate is the range just below the insertion point
            Err(i) => i - 1,
        };

        let r = &self.ranges[idx];
        if id <= r.range.end.as_slice() {
            Some(r.subnet_type.clone())
        } else {
            None
        }
    }
}

/// Fetches the full routing table and subnet types.
pub struct RoutingTableManager {
    subnet_info_fetcher: Arc<dyn AgentExt + Send + Sync + 'static>,
    root_subnet_id: Principal,
    snapshot: Mutex<AHashMap<Principal, SubnetData>>,
    /// `None` until the first successful fetch
    routing_table: Arc<ArcSwapOption<SubnetsRoutingTable>>,
    interval: Duration,
    /// Deadline for fetching the data of all subnets in one refresh cycle
    fetch_timeout: Duration,
    metrics: Metrics,
}

impl fmt::Debug for RoutingTableManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RoutingTableManager")
    }
}

impl fmt::Display for RoutingTableManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RoutingTableManager")
    }
}

impl Healthy for RoutingTableManager {
    fn healthy(&self) -> bool {
        self.routing_table.load().is_some()
    }
}

impl LooksUpSubnetType for RoutingTableManager {
    fn lookup_subnet_type(&self, canister_id: &Principal) -> Option<SubnetType> {
        self.routing_table
            .load_full()?
            .lookup_subnet_type(canister_id)
    }
}

impl RoutingTableManager {
    pub fn new(
        agent: Agent,
        root_subnet_id: Principal,
        interval: Duration,
        fetch_timeout: Duration,
        registry: &Registry,
    ) -> Self {
        Self::new_with_fetcher(
            Arc::new(agent),
            root_subnet_id,
            interval,
            fetch_timeout,
            registry,
        )
    }

    fn new_with_fetcher(
        fetcher: Arc<dyn AgentExt + Send + Sync + 'static>,
        root_subnet_id: Principal,
        interval: Duration,
        fetch_timeout: Duration,
        registry: &Registry,
    ) -> Self {
        assert!(
            interval > Duration::ZERO,
            "Refresh interval should not be zero"
        );

        Self {
            subnet_info_fetcher: fetcher,
            root_subnet_id,
            snapshot: Mutex::new(AHashMap::with_capacity(128)),
            routing_table: Arc::new(ArcSwapOption::empty()),
            interval,
            fetch_timeout,
            metrics: Metrics::new(registry),
        }
    }

    /// Update the local snapshot with the fresh per-subnet data
    #[allow(clippy::cast_possible_wrap)]
    async fn refresh_snapshot(&self) -> Result<usize, Error> {
        // The API boundary nodes are only semi-trusted, and one that never completes its reply
        // would otherwise stall the refresh (and the routing table along with it) for good.
        // So the list of subnets and the data of each of them are fetched by a shared deadline.
        // A subnet whose data doesn't arrive by then counts as failed, like with any other error,
        // so the others' data can still be published.
        let start = Instant::now();
        // A timeout too large to add up is as good as none
        let now = tokio::time::Instant::now();
        let deadline = now
            .checked_add(self.fetch_timeout)
            .unwrap_or_else(|| now + Duration::from_hours(30 * 365 * 24));
        // The deadline is shared by the whole cycle, so a fetch may have waited less than that
        let timed_out = || {
            AgentError::TransportError(TransportError::Generic(format!(
                "the refresh cycle's deadline ({}s) passed",
                self.fetch_timeout.as_secs_f64()
            )))
        };

        let subnet_ids = timeout_at(
            deadline,
            self.subnet_info_fetcher
                .fetch_subnet_ids(self.root_subnet_id),
        )
        .await
        .unwrap_or_else(|_| Err(timed_out()))
        .context("unable to fetch subnet IDs")?;

        let results = futures::stream::iter(subnet_ids)
            .map(|id| async move {
                let res = timeout_at(deadline, self.subnet_info_fetcher.fetch_subnet_data(&id))
                    .await
                    .unwrap_or_else(|_| Err(timed_out()));
                (id, res)
            })
            .buffer_unordered(FETCH_CONCURRENCY)
            .collect::<AHashMap<_, _>>()
            .await;
        let dur = start.elapsed();
        let subnets_count = results.len();
        self.metrics.subnets.set(subnets_count as i64);

        let mut snapshot = self.snapshot.lock().unwrap();
        // Remove any subnets that are already gone from the list
        snapshot.retain(|x, _| results.contains_key(x));

        // Insert/update the new data that was fetched.
        // If there was an error - the older data will stay in the snapshot.
        let mut ok = 0;
        for (subnet_id, res) in results {
            let subnet_id_str = subnet_id.to_string();
            self.metrics
                .data_fetches
                .with_label_values(&[subnet_id_str.as_str(), res.is_ok().yesno()])
                .inc();

            match res {
                Ok(data) => {
                    ok += 1;
                    snapshot.insert(subnet_id, data);
                }
                Err(e) => {
                    warn!("{self}: {subnet_id}: error fetching data: {e:#}");
                }
            }
        }

        info!(
            "{self}: Successfully loaded data for {ok}/{subnets_count} subnets in {}s",
            dur.as_secs_f64()
        );

        Ok(subnets_count)
    }

    /// Tries to update the routing table by refreshing the per-subnet data
    #[allow(clippy::cast_precision_loss)]
    #[allow(clippy::cast_possible_wrap)]
    async fn update_routing_table(&self) -> Result<(), Error> {
        let subnets_count = self
            .refresh_snapshot()
            .await
            .context("unablt to refresh snapshot")?;

        if subnets_count == 0 {
            bail!("No subnets were fetched");
        }

        let snapshot = self.snapshot.lock().unwrap();

        // Check if we already have enough valid subnet data.
        // We consider even the older data, fetched in the previous cycles, good enough.
        // That is, if we have *some* info for at least SUCCESS_FRACTION subnets,
        // then we're good to publish a new routing table.
        // Some info is better than no info in this case, since it anyway changes very rarely.
        let fraction = (snapshot.len() as f64) / (subnets_count as f64);
        if fraction < SUCCESS_FRACTION {
            return Err(anyhow!(
                "Less than {SUCCESS_FRACTION} of the subnets were successfully fetched: {fraction}"
            ));
        }

        // Construct new routing table
        let routing_table = Arc::new(SubnetsRoutingTable::new(
            snapshot.clone().into_values().collect(),
        ));

        // Check if the new table is different
        if let Some(v) = self.routing_table.load_full()
            && routing_table == v
        {
            info!("{self}: Routing table unchanged");
            return Ok(());
        }

        warn!(
            "{self}: New routing table applied ({} ranges)",
            routing_table.ranges.len()
        );

        self.metrics.ranges.set(routing_table.ranges.len() as i64);
        self.routing_table.store(Some(routing_table));
        Ok(())
    }
}

#[async_trait]
impl Run for RoutingTableManager {
    async fn run(&self, token: CancellationToken) -> Result<(), Error> {
        warn!(
            "{self}: Bootstrapping: polling every {}s",
            AGGRESSIVE_RETRY_INTERVAL.as_secs()
        );

        // Initially poll using an aggressive interval
        let mut int = interval(AGGRESSIVE_RETRY_INTERVAL);
        int.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            // Keep watching the token while the update is in progress
            let result = tokio::select! {
                () = token.cancelled() => {
                    warn!("{self}: Shutting down");
                    return Ok(());
                }

                v = self.update_routing_table() => v,
            };

            match result {
                Ok(()) => {
                    // We have bootstrapped - switch to the normal polling interval
                    if int.period() != self.interval {
                        warn!(
                            "{self}: Bootstrapped: got {} subnets, will poll now every {}s",
                            self.snapshot.lock().unwrap().len(),
                            self.interval.as_secs()
                        );

                        int = interval(self.interval);
                        int.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                        int.reset();
                    }
                }

                Err(e) => {
                    warn!("{self}: Update failed: {e:#}");
                }
            }

            tokio::select! {
                () = token.cancelled() => {
                    warn!("{self}: Shutting down");
                    return Ok(());
                }

                _ = int.tick() => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        ops::RangeInclusive,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use ahash::AHashSet;
    use ic_bn_lib::{MAINNET_ROOT_SUBNET_ID, ic_agent::AgentError, principal};

    use super::*;

    fn create_data() -> AHashMap<Principal, SubnetData> {
        AHashMap::from_iter([
            (
                principal!("uqzsh-gqaaa-aaaaq-qaada-cai"),
                SubnetData {
                    ranges: vec![
                        CanisterRange {
                            start: Principal::from_slice(&[0x10]),
                            end: Principal::from_slice(&[0x15]),
                        },
                        CanisterRange {
                            start: Principal::from_slice(&[0x20]),
                            end: Principal::from_slice(&[0x25]),
                        },
                    ],
                    subnet_type: SubnetType::Application,
                },
            ),
            (
                principal!("gjxif-ryaaa-aaaad-ae4ka-cai"),
                SubnetData {
                    ranges: vec![CanisterRange {
                        start: Principal::from_slice(&[0x30]),
                        end: Principal::from_slice(&[0x35]),
                    }],
                    subnet_type: SubnetType::System,
                },
            ),
            (
                principal!("6hsbt-vqaaa-aaaaf-aaafq-cai"),
                SubnetData {
                    ranges: vec![CanisterRange {
                        start: Principal::from_slice(&[0x40]),
                        end: Principal::from_slice(&[0x45]),
                    }],
                    subnet_type: SubnetType::CloudEngine,
                },
            ),
        ])
    }

    #[derive(Default)]
    struct TestAgent(AtomicUsize);

    #[async_trait]
    impl AgentExt for TestAgent {
        // Each call gives the subnets of the next refresh cycle
        async fn fetch_subnet_ids(
            &self,
            _root_subnet_id: Principal,
        ) -> Result<AHashSet<Principal>, AgentError> {
            let v = self.0.fetch_add(1, Ordering::SeqCst);

            Ok(if v == 1 {
                AHashSet::from_iter([
                    principal!("uqzsh-gqaaa-aaaaq-qaada-cai"),
                    principal!("gjxif-ryaaa-aaaad-ae4ka-cai"),
                    principal!("aaaaa-aa"),
                    principal!("lusdn-iiaaa-aaaam-qivpa-cai"),
                ])
            } else if v == 2 {
                AHashSet::from_iter([
                    principal!("uqzsh-gqaaa-aaaaq-qaada-cai"),
                    principal!("gjxif-ryaaa-aaaad-ae4ka-cai"),
                    principal!("6hsbt-vqaaa-aaaaf-aaafq-cai"),
                    principal!("lusdn-iiaaa-aaaam-qivpa-cai"),
                ])
            } else if v == 3 {
                AHashSet::from_iter([
                    principal!("uqzsh-gqaaa-aaaaq-qaada-cai"),
                    principal!("gjxif-ryaaa-aaaad-ae4ka-cai"),
                    principal!("lusdn-iiaaa-aaaam-qivpa-cai"),
                ])
            } else {
                return Err(AgentError::MessageError("foo".into()));
            })
        }

        async fn fetch_subnet_data(&self, subnet_id: &Principal) -> Result<SubnetData, AgentError> {
            create_data()
                .get(subnet_id)
                .cloned()
                .ok_or_else(|| AgentError::MessageError("foo".into()))
        }

        // Not used by `RoutingTableManager`
        async fn fetch_all_subnets_data(
            &self,
            _root_subnet_id: Principal,
            _concurrency: Option<usize>,
        ) -> Result<AHashMap<Principal, Result<SubnetData, AgentError>>, AgentError> {
            unimplemented!()
        }
    }

    #[test]
    fn subnet_type_lookup() {
        // system:  [0x10, 0x17]
        // gap:     [0x18, 0x1F]
        // app:     [0x20, 0x2F]

        let system_low = Principal::from_slice(&[0x10]);
        let system_high = Principal::from_slice(&[0x17]);
        let app_low = Principal::from_slice(&[0x20]);
        let app_high = Principal::from_slice(&[0x2F]);

        let subnets_data = vec![
            SubnetData {
                ranges: vec![CanisterRange {
                    start: system_low,
                    end: system_high,
                }],
                subnet_type: SubnetType::System,
            },
            SubnetData {
                ranges: vec![CanisterRange {
                    start: app_low,
                    end: app_high,
                }],
                subnet_type: SubnetType::Application,
            },
        ];

        let rt = SubnetsRoutingTable::new(subnets_data);

        // mid-range hits
        assert_eq!(
            rt.lookup_subnet_type(&Principal::from_slice(&[0x13])),
            Some(SubnetType::System)
        );
        assert_eq!(
            rt.lookup_subnet_type(&Principal::from_slice(&[0x25])),
            Some(SubnetType::Application)
        );
        // exact boundary hits
        assert_eq!(rt.lookup_subnet_type(&system_low), Some(SubnetType::System));
        assert_eq!(
            rt.lookup_subnet_type(&system_high),
            Some(SubnetType::System)
        );
        assert_eq!(
            rt.lookup_subnet_type(&app_low),
            Some(SubnetType::Application)
        );
        assert_eq!(
            rt.lookup_subnet_type(&app_high),
            Some(SubnetType::Application)
        );
        // outside all ranges
        assert_eq!(rt.lookup_subnet_type(&Principal::from_slice(&[0x05])), None);
        assert_eq!(rt.lookup_subnet_type(&Principal::from_slice(&[0x35])), None);
        // gap between the two ranges
        assert_eq!(rt.lookup_subnet_type(&Principal::from_slice(&[0x19])), None);
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // clippy is stupid
    async fn test_routing_table_manager() {
        let fetcher = TestAgent::default();
        let manager = RoutingTableManager::new_with_fetcher(
            Arc::new(fetcher),
            MAINNET_ROOT_SUBNET_ID,
            Duration::MAX,
            Duration::from_secs(10),
            &Registry::new(),
        );

        // 1st update should fail due to failed fetch_subnet_ids
        assert!(manager.update_routing_table().await.is_err());
        // 2nd update should also fail due to only 50% of subnets data fetched
        assert!(manager.update_routing_table().await.is_err());

        // 3rd should succeed for 3/4 of subnets
        manager.update_routing_table().await.unwrap();

        let data = create_data();

        // Check first that the snapshot is correct
        let snap = manager.snapshot.lock().unwrap();
        assert_eq!(snap.len(), 3);
        assert_eq!(
            snap.get(&principal!("uqzsh-gqaaa-aaaaq-qaada-cai"))
                .unwrap(),
            data.get(&principal!("uqzsh-gqaaa-aaaaq-qaada-cai"))
                .unwrap(),
        );
        assert_eq!(
            snap.get(&principal!("gjxif-ryaaa-aaaad-ae4ka-cai"))
                .unwrap(),
            data.get(&principal!("gjxif-ryaaa-aaaad-ae4ka-cai"))
                .unwrap()
        );
        assert_eq!(
            snap.get(&principal!("6hsbt-vqaaa-aaaaf-aaafq-cai"))
                .unwrap(),
            data.get(&principal!("6hsbt-vqaaa-aaaaf-aaafq-cai"))
                .unwrap()
        );

        // Check that the lookups are ok
        for (canister, typ) in [
            (Principal::from_slice(&[0x09]), None),
            (
                Principal::from_slice(&[0x10]),
                Some(SubnetType::Application),
            ),
            (
                Principal::from_slice(&[0x20]),
                Some(SubnetType::Application),
            ),
            (Principal::from_slice(&[0x30]), Some(SubnetType::System)),
            (
                Principal::from_slice(&[0x40]),
                Some(SubnetType::CloudEngine),
            ),
            (Principal::from_slice(&[0x46]), None),
        ] {
            assert_eq!(manager.lookup_subnet_type(&canister), typ);
        }
        drop(snap);

        // 4th should also succeed, but yields one subnet less
        manager.update_routing_table().await.unwrap();

        // Check first that the snapshot is correct - only 2 subnets
        let snap = manager.snapshot.lock().unwrap();
        assert_eq!(snap.len(), 2);
        assert_eq!(
            snap.get(&principal!("uqzsh-gqaaa-aaaaq-qaada-cai"))
                .unwrap(),
            data.get(&principal!("uqzsh-gqaaa-aaaaq-qaada-cai"))
                .unwrap(),
        );
        assert_eq!(
            snap.get(&principal!("gjxif-ryaaa-aaaad-ae4ka-cai"))
                .unwrap(),
            data.get(&principal!("gjxif-ryaaa-aaaad-ae4ka-cai"))
                .unwrap()
        );

        // Check that the lookups are ok
        for (canister, typ) in [
            (Principal::from_slice(&[0x09]), None),
            (
                Principal::from_slice(&[0x10]),
                Some(SubnetType::Application),
            ),
            (
                Principal::from_slice(&[0x20]),
                Some(SubnetType::Application),
            ),
            (Principal::from_slice(&[0x30]), Some(SubnetType::System)),
            // 3rd subnet is gone
            (Principal::from_slice(&[0x40]), None),
        ] {
            assert_eq!(manager.lookup_subnet_type(&canister), typ);
        }

        drop(snap);

        // 5th update should fail the fetch_subnet_ids,
        // but we should still be able to use the same old data.
        assert!(manager.update_routing_table().await.is_err());

        // Check first that the snapshot is correct - only 2 subnets
        let snap = manager.snapshot.lock().unwrap();
        assert_eq!(snap.len(), 2);
        assert_eq!(
            snap.get(&principal!("uqzsh-gqaaa-aaaaq-qaada-cai"))
                .unwrap(),
            data.get(&principal!("uqzsh-gqaaa-aaaaq-qaada-cai"))
                .unwrap(),
        );
        assert_eq!(
            snap.get(&principal!("gjxif-ryaaa-aaaad-ae4ka-cai"))
                .unwrap(),
            data.get(&principal!("gjxif-ryaaa-aaaad-ae4ka-cai"))
                .unwrap()
        );

        // Check that the lookups are ok
        for (canister, typ) in [
            (Principal::from_slice(&[0x09]), None),
            (
                Principal::from_slice(&[0x10]),
                Some(SubnetType::Application),
            ),
            (
                Principal::from_slice(&[0x20]),
                Some(SubnetType::Application),
            ),
            (Principal::from_slice(&[0x30]), Some(SubnetType::System)),
            // 3rd subnet is gone
            (Principal::from_slice(&[0x40]), None),
        ] {
            assert_eq!(manager.lookup_subnet_type(&canister), typ);
        }

        drop(snap);
    }

    /// What [`StallingAgent`] never completes
    #[derive(Clone, Copy)]
    enum Stall {
        /// The fetch of the subnet list
        SubnetIds,
        /// The fetch of the data of one of the subnets
        SubnetData,
    }

    /// Fetcher of which the given refresh cycles (counted from 1) never complete a fetch,
    /// like an API boundary node that never finishes its reply
    struct StallingAgent {
        stall: Stall,
        cycles: RangeInclusive<usize>,
        calls: AtomicUsize,
    }

    impl StallingAgent {
        fn new(stall: Stall, cycles: RangeInclusive<usize>) -> Self {
            Self {
                stall,
                cycles,
                calls: AtomicUsize::new(0),
            }
        }

        fn stalls(&self) -> bool {
            // One `fetch_subnet_ids` call per cycle
            self.cycles.contains(&self.calls.load(Ordering::SeqCst))
        }
    }

    #[async_trait]
    impl AgentExt for StallingAgent {
        async fn fetch_subnet_ids(
            &self,
            _root_subnet_id: Principal,
        ) -> Result<AHashSet<Principal>, AgentError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if matches!(self.stall, Stall::SubnetIds) && self.stalls() {
                std::future::pending::<()>().await;
            }

            Ok(create_data().into_keys().collect())
        }

        async fn fetch_subnet_data(&self, subnet_id: &Principal) -> Result<SubnetData, AgentError> {
            if matches!(self.stall, Stall::SubnetData)
                && self.stalls()
                && *subnet_id == principal!("uqzsh-gqaaa-aaaaq-qaada-cai")
            {
                std::future::pending::<()>().await;
            }

            Ok(create_data().remove(subnet_id).unwrap())
        }

        async fn fetch_all_subnets_data(
            &self,
            _root_subnet_id: Principal,
            _concurrency: Option<usize>,
        ) -> Result<AHashMap<Principal, Result<SubnetData, AgentError>>, AgentError> {
            unimplemented!()
        }
    }

    fn stalling_manager(stall: Stall, cycles: RangeInclusive<usize>) -> RoutingTableManager {
        RoutingTableManager::new_with_fetcher(
            Arc::new(StallingAgent::new(stall, cycles)),
            MAINNET_ROOT_SUBNET_ID,
            Duration::from_millis(10),
            Duration::from_millis(100),
            &Registry::new(),
        )
    }

    /// A fetch of the subnet list that never completes fails the update at the deadline,
    /// and the next one publishes the table
    #[tokio::test]
    async fn test_routing_table_manager_fetch_timeout() {
        let manager = stalling_manager(Stall::SubnetIds, 1..=1);

        let res = tokio::time::timeout(Duration::from_secs(5), manager.update_routing_table())
            .await
            .expect("the update must end at its deadline");
        assert!(res.is_err());
        assert!(!manager.healthy());

        manager.update_routing_table().await.unwrap();
        assert!(manager.healthy());
        assert_eq!(
            manager.lookup_subnet_type(&Principal::from_slice(&[0x30])),
            Some(SubnetType::System)
        );
    }

    /// Number of fetches of the subnet's data that succeeded (or not)
    fn data_fetches(manager: &RoutingTableManager, subnet: &str, ok: bool) -> u64 {
        manager
            .metrics
            .data_fetches
            .with_label_values(&[subnet, ok.yesno()])
            .get()
    }

    const STALLED: &str = "uqzsh-gqaaa-aaaaq-qaada-cai";

    /// A subnet whose data doesn't arrive by the deadline fails alone: the data of the others
    /// is still published, and the subnet's is added once it arrives
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn test_routing_table_manager_subnet_fetch_timeout() {
        let manager = stalling_manager(Stall::SubnetData, 1..=1);

        let res = tokio::time::timeout(Duration::from_secs(5), manager.update_routing_table())
            .await
            .expect("the update must end at its deadline");
        // 2 of the 3 subnets is enough to publish the table
        res.unwrap();
        assert!(manager.healthy());
        // The timed out subnet still counts among the listed ones, as a failed fetch
        assert_eq!(manager.metrics.subnets.get(), 3);
        assert_eq!(data_fetches(&manager, STALLED, false), 1);
        assert_eq!(data_fetches(&manager, STALLED, true), 0);
        assert_eq!(manager.snapshot.lock().unwrap().len(), 2);
        assert!(
            !manager
                .snapshot
                .lock()
                .unwrap()
                .contains_key(&principal!("uqzsh-gqaaa-aaaaq-qaada-cai"))
        );

        manager.update_routing_table().await.unwrap();
        assert_eq!(manager.snapshot.lock().unwrap().len(), 3);
        assert_eq!(data_fetches(&manager, STALLED, true), 1);
    }

    /// A subnet whose data doesn't arrive by the deadline keeps the data from earlier cycles
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn test_routing_table_manager_subnet_fetch_timeout_keeps_data() {
        let manager = stalling_manager(Stall::SubnetData, 2..=2);
        let stalled = Principal::from_text(STALLED).unwrap();

        manager.update_routing_table().await.unwrap();
        assert_eq!(manager.snapshot.lock().unwrap().len(), 3);

        tokio::time::timeout(Duration::from_secs(5), manager.update_routing_table())
            .await
            .expect("the update must end at its deadline")
            .unwrap();
        assert_eq!(manager.metrics.subnets.get(), 3);
        assert_eq!(data_fetches(&manager, STALLED, false), 1);
        assert_eq!(
            manager.snapshot.lock().unwrap().get(&stalled),
            create_data().get(&stalled)
        );
    }

    /// The loop keeps refreshing after a stalled fetch, and stops on cancellation
    /// even while a fetch is in progress
    #[tokio::test]
    async fn test_routing_table_manager_run() {
        let manager = Arc::new(stalling_manager(Stall::SubnetIds, 1..=2));
        let token = CancellationToken::new();
        let task = tokio::spawn({
            let (manager, token) = (manager.clone(), token.clone());
            async move { manager.run(token).await }
        });

        // Bootstraps despite the first fetches stalling (polled every 1s then)
        tokio::time::timeout(Duration::from_secs(10), async {
            while !manager.healthy() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the routing table must be published");
        token.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        // Cancelled while stuck in a fetch that never completes
        let manager = Arc::new(RoutingTableManager::new_with_fetcher(
            Arc::new(StallingAgent::new(Stall::SubnetIds, 1..=usize::MAX)),
            MAINNET_ROOT_SUBNET_ID,
            Duration::from_millis(10),
            Duration::MAX,
            &Registry::new(),
        ));
        let token = CancellationToken::new();
        let task = tokio::spawn({
            let (manager, token) = (manager.clone(), token.clone());
            async move { manager.run(token).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        token.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("the loop must stop while a fetch is in progress")
            .unwrap()
            .unwrap();
    }
}
