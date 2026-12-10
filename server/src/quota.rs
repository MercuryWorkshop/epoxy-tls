//! Turning away users who are over quota, as the usage receiver decides. Its answers are cached
//! per user, and connections of one user waiting on the same answer share a single check, so
//! most connections do not ask at all.

use std::{
	collections::HashMap,
	sync::{Arc, Mutex, MutexGuard, OnceLock},
	time::Duration,
};

use anyhow::anyhow;
use futures_util::future::BoxFuture;
use log::{debug, info, warn};
use tokio::{
	sync::OnceCell,
	time::{timeout, Instant},
};

use crate::{
	config::{CheckErrorPolicy, StatsPushConfig},
	push::wire::{CheckResponse, Disconnect},
	registry::{self, ClientEntry, Kick, DEFAULT_KICK_REASON},
	user::UserId,
};

/// How long the verdict of a failed check is reused, so an unreachable receiver costs each user
/// one check timeout this often rather than one per connection.
const ERROR_CACHE: Duration = Duration::from_secs(10);
/// The longest any answer is reused, whatever the receiver asks for.
const MAX_CACHE: Duration = Duration::from_hours(24);
const CHECK_FAILED_REASON: &str = "quota check failed";

/// Asks the receiver whether a user is blocked.
pub trait Checker: Send + Sync {
	fn check<'a>(&'a self, user: &'a UserId) -> BoxFuture<'a, anyhow::Result<CheckResponse>>;
}

pub struct Settings {
	pub check_timeout: Duration,
	pub allowed_cache: Duration,
	pub blocked_cache: Duration,
	pub on_error: CheckErrorPolicy,
}

impl From<&StatsPushConfig> for Settings {
	fn from(cfg: &StatsPushConfig) -> Self {
		Self {
			check_timeout: Duration::from_secs(cfg.check_timeout),
			allowed_cache: Duration::from_secs(cfg.allowed_cache),
			blocked_cache: Duration::from_secs(cfg.blocked_cache),
			on_error: cfg.on_check_error,
		}
	}
}

enum Verdict {
	Allowed,
	Blocked(Arc<str>),
}

struct Resolved {
	verdict: Verdict,
	expires: Instant,
}

/// A user's answer, or the check that will give it, which every connection of the user waits on.
type Cell = Arc<OnceCell<Resolved>>;

/// A cell is used until it expires; one still being checked has not.
fn is_fresh(cell: &Cell, now: Instant) -> bool {
	cell.get().is_none_or(|x| x.expires > now)
}

fn expiry(now: Instant, ttl: Duration) -> Instant {
	now + ttl.min(MAX_CACHE)
}

pub struct Quota {
	checker: Option<Box<dyn Checker>>,
	settings: Settings,
	cache: Mutex<HashMap<UserId, Cell>>,
}

static QUOTA: OnceLock<Quota> = OnceLock::new();

/// Turns on quota checks for new connections.
pub fn install(quota: Quota) -> &'static Quota {
	QUOTA.get_or_init(|| quota)
}

/// Whether `client` may go on. A client that may not is kicked, and the reason returned.
pub async fn admit(client: &ClientEntry) -> Result<(), Arc<str>> {
	match QUOTA.get() {
		Some(quota) => quota.admit(client).await,
		None => Ok(()),
	}
}

impl Quota {
	/// Without a checker, only users named by [`disconnect`](Self::disconnect) are turned away.
	pub fn new(checker: Option<Box<dyn Checker>>, settings: Settings) -> Self {
		Self {
			checker,
			settings,
			cache: Mutex::default(),
		}
	}

	fn cache(&self) -> MutexGuard<'_, HashMap<UserId, Cell>> {
		self.cache.lock().expect("quota cache lock was poisoned")
	}

	/// See [`admit`]. Must be called after the client's user is attached.
	pub async fn admit(&self, client: &ClientEntry) -> Result<(), Arc<str>> {
		let Some(user) = client.user() else {
			return Ok(());
		};
		let id = &user.id;
		// a client that is its own user is new to the receiver
		if matches!(id, UserId::Client(_)) {
			return Ok(());
		}

		let cell = {
			let mut cache = self.cache();
			match cache.get(id) {
				Some(cell) if is_fresh(cell, Instant::now()) => cell.clone(),
				_ if self.checker.is_none() => return Ok(()),
				_ => {
					let cell = Cell::default();
					cache.insert(id.clone(), cell.clone());
					cell
				}
			}
		};

		match &cell.get_or_init(|| self.query(id)).await.verdict {
			Verdict::Allowed => Ok(()),
			Verdict::Blocked(reason) => {
				debug!(
					"turning away client {} of blocked user {id}: {reason}",
					client.id
				);
				client.kick(Kick::Blocked(reason.clone()));
				Err(reason.clone())
			}
		}
	}

	async fn query(&self, id: &UserId) -> Resolved {
		let Some(checker) = &self.checker else {
			return Resolved {
				verdict: Verdict::Allowed,
				expires: Instant::now(),
			};
		};

		let answer = match timeout(self.settings.check_timeout, checker.check(id)).await {
			Ok(answer) => answer,
			Err(_) => Err(anyhow!("timed out after {:?}", self.settings.check_timeout)),
		};
		let ttl = |secs: Option<u64>, default| secs.map_or(default, Duration::from_secs);
		let (verdict, ttl) = match answer {
			Ok(CheckResponse {
				blocked: false,
				cache_secs,
				..
			}) => (
				Verdict::Allowed,
				ttl(cache_secs, self.settings.allowed_cache),
			),
			Ok(CheckResponse {
				blocked: true,
				reason,
				cache_secs,
			}) => (
				Verdict::Blocked(reason.as_deref().unwrap_or(DEFAULT_KICK_REASON).into()),
				ttl(cache_secs, self.settings.blocked_cache),
			),
			Err(err) => {
				warn!("quota check for user {id} failed: {err:?}");
				let verdict = match self.settings.on_error {
					CheckErrorPolicy::Allow => Verdict::Allowed,
					CheckErrorPolicy::Deny => Verdict::Blocked(CHECK_FAILED_REASON.into()),
				};
				(verdict, ERROR_CACHE)
			}
		};

		Resolved {
			verdict,
			expires: expiry(Instant::now(), ttl),
		}
	}

	/// Kicks the connected clients of users the receiver says are over quota, and turns the
	/// users away without asking until their answer expires.
	///
	/// A client of one of them that is being admitted concurrently is either turned away by the
	/// cache or, having attached its user before the cache was updated, kicked here.
	pub fn disconnect(&self, users: Vec<Disconnect>) {
		if users.is_empty() {
			return;
		}

		let now = Instant::now();
		let mut kicks = HashMap::with_capacity(users.len());
		{
			let mut cache = self.cache();
			for Disconnect {
				user,
				reason,
				cache_secs,
			} in users
			{
				if !matches!(user, UserId::Client(_)) {
					let resolved = Resolved {
						verdict: Verdict::Blocked(reason.clone()),
						expires: expiry(
							now,
							cache_secs.map_or(self.settings.blocked_cache, Duration::from_secs),
						),
					};
					cache.insert(user.clone(), Arc::new(OnceCell::from(resolved)));
				}
				kicks.insert(user, reason);
			}
		}

		let kicked = registry::kick_users(&kicks);
		info!(
			"usage receiver blocked {} users; kicked {kicked} of their clients",
			kicks.len()
		);
		debug!(
			"blocked users: {:?}",
			kicks.keys().map(ToString::to_string).collect::<Vec<_>>()
		);
	}

	/// Forgets expired answers.
	pub fn sweep(&self) {
		let now = Instant::now();
		self.cache().retain(|_, cell| is_fresh(cell, now));
	}
}

#[cfg(test)]
mod tests {
	use std::sync::atomic::{AtomicUsize, Ordering};

	use tokio::sync::Notify;

	use super::*;
	use crate::{
		listener::PeerAddr,
		registry::{
			register_client,
			tests::{client, unique_user},
			ClientKind,
		},
	};

	/// Answers with what `answer` gives, after `delay` or once `gate` is notified.
	struct FakeChecker {
		calls: AtomicUsize,
		delay: Duration,
		gate: Option<Arc<Notify>>,
		answer: fn() -> anyhow::Result<CheckResponse>,
	}

	impl Checker for Arc<FakeChecker> {
		fn check<'a>(&'a self, _: &'a UserId) -> BoxFuture<'a, anyhow::Result<CheckResponse>> {
			Box::pin(async move {
				self.calls.fetch_add(1, Ordering::SeqCst);
				if let Some(gate) = &self.gate {
					gate.notified().await;
				}
				tokio::time::sleep(self.delay).await;
				(self.answer)()
			})
		}
	}

	// these are `fn() -> anyhow::Result<_>` answers for `FakeChecker`
	#[allow(clippy::unnecessary_wraps)]
	fn allowed() -> anyhow::Result<CheckResponse> {
		Ok(CheckResponse {
			blocked: false,
			reason: None,
			cache_secs: None,
		})
	}

	#[allow(clippy::unnecessary_wraps)]
	fn blocked() -> anyhow::Result<CheckResponse> {
		Ok(CheckResponse {
			blocked: true,
			reason: Some("over".into()),
			cache_secs: None,
		})
	}

	fn failed() -> anyhow::Result<CheckResponse> {
		Err(anyhow!("receiver is down"))
	}

	fn checker(answer: fn() -> anyhow::Result<CheckResponse>) -> Arc<FakeChecker> {
		Arc::new(FakeChecker {
			calls: AtomicUsize::new(0),
			delay: Duration::from_millis(100),
			gate: None,
			answer,
		})
	}

	fn settings(on_error: CheckErrorPolicy) -> Settings {
		Settings {
			check_timeout: Duration::from_secs(2),
			allowed_cache: Duration::from_secs(60),
			blocked_cache: Duration::from_secs(30),
			on_error,
		}
	}

	fn quota(checker: &Arc<FakeChecker>, on_error: CheckErrorPolicy) -> Quota {
		Quota::new(Some(Box::new(checker.clone())), settings(on_error))
	}

	fn calls(checker: &FakeChecker) -> usize {
		checker.calls.load(Ordering::SeqCst)
	}

	#[tokio::test(start_paused = true)]
	async fn concurrent_connections_of_a_user_share_one_check() {
		let checker = checker(allowed);
		let quota = quota(&checker, CheckErrorPolicy::Allow);
		let user = unique_user();
		let guards: Vec<_> = (0..50).map(|_| client(&user)).collect();

		let results =
			futures_util::future::join_all(guards.iter().map(|x| quota.admit(x.entry()))).await;
		assert!(results.iter().all(Result::is_ok));
		assert_eq!(calls(&checker), 1);
	}

	#[tokio::test(start_paused = true)]
	async fn answers_are_reused_until_they_expire() {
		let checker = checker(allowed);
		let quota = quota(&checker, CheckErrorPolicy::Allow);
		let guard = client(&unique_user());

		assert!(quota.admit(guard.entry()).await.is_ok());
		tokio::time::advance(Duration::from_secs(59)).await;
		assert!(quota.admit(guard.entry()).await.is_ok());
		assert_eq!(calls(&checker), 1);

		tokio::time::advance(Duration::from_secs(2)).await;
		assert!(quota.admit(guard.entry()).await.is_ok());
		assert_eq!(calls(&checker), 2);
	}

	#[tokio::test(start_paused = true)]
	async fn blocked_users_are_kicked_and_turned_away_for_blocked_cache() {
		let checker = checker(blocked);
		let quota = quota(&checker, CheckErrorPolicy::Allow);
		let user = unique_user();
		let first = client(&user);

		assert_eq!(
			quota.admit(first.entry()).await.unwrap_err().as_ref(),
			"over"
		);
		assert!(first.entry().is_kicked());

		let second = client(&user);
		assert!(quota.admit(second.entry()).await.is_err());
		assert_eq!(calls(&checker), 1);

		tokio::time::advance(Duration::from_secs(31)).await;
		assert!(quota.admit(client(&user).entry()).await.is_err());
		assert_eq!(calls(&checker), 2);
	}

	#[tokio::test(start_paused = true)]
	async fn cache_secs_overrides_the_default() {
		let checker = checker(|| {
			Ok(CheckResponse {
				blocked: false,
				reason: None,
				cache_secs: Some(5),
			})
		});
		let quota = quota(&checker, CheckErrorPolicy::Allow);
		let guard = client(&unique_user());

		quota.admit(guard.entry()).await.unwrap();
		tokio::time::advance(Duration::from_secs(6)).await;
		quota.admit(guard.entry()).await.unwrap();
		assert_eq!(calls(&checker), 2);
	}

	#[tokio::test(start_paused = true)]
	async fn clients_that_are_their_own_user_are_never_checked() {
		let checker = checker(blocked);
		let quota = quota(&checker, CheckErrorPolicy::Allow);
		let guard = register_client(ClientKind::Wisp, PeerAddr::Unix(None), None);
		guard.entry().attach_user(None);
		assert!(matches!(
			guard.entry().user().unwrap().id,
			UserId::Client(_)
		));

		assert!(quota.admit(guard.entry()).await.is_ok());
		assert_eq!(calls(&checker), 0);
	}

	#[tokio::test(start_paused = true)]
	async fn failed_checks_follow_the_policy_and_are_cached_briefly() {
		let checker_allow = checker(failed);
		let quota_allow = quota(&checker_allow, CheckErrorPolicy::Allow);
		let guard = client(&unique_user());
		assert!(quota_allow.admit(guard.entry()).await.is_ok());
		assert!(!guard.entry().is_kicked());

		let checker_deny = checker(failed);
		let quota_deny = quota(&checker_deny, CheckErrorPolicy::Deny);
		let user = unique_user();
		assert_eq!(
			quota_deny
				.admit(client(&user).entry())
				.await
				.unwrap_err()
				.as_ref(),
			CHECK_FAILED_REASON
		);
		assert!(quota_deny.admit(client(&user).entry()).await.is_err());
		assert_eq!(calls(&checker_deny), 1);

		tokio::time::advance(ERROR_CACHE + Duration::from_secs(1)).await;
		assert!(quota_deny.admit(client(&user).entry()).await.is_err());
		assert_eq!(calls(&checker_deny), 2);
	}

	#[tokio::test(start_paused = true)]
	async fn slow_checks_time_out_into_the_policy() {
		let checker = Arc::new(FakeChecker {
			calls: AtomicUsize::new(0),
			delay: Duration::from_secs(10),
			gate: None,
			answer: allowed,
		});
		let quota = quota(&checker, CheckErrorPolicy::Deny);
		let start = Instant::now();
		assert!(quota.admit(client(&unique_user()).entry()).await.is_err());
		assert_eq!(start.elapsed(), Duration::from_secs(2));
	}

	fn disconnect(user: &str) -> Vec<Disconnect> {
		vec![Disconnect {
			user: UserId::Password(user.to_string()),
			reason: "over quota".into(),
			cache_secs: None,
		}]
	}

	#[tokio::test(start_paused = true)]
	async fn disconnect_kicks_and_turns_away_without_asking() {
		let checker = checker(allowed);
		let quota = quota(&checker, CheckErrorPolicy::Allow);
		let (alice, bob) = (unique_user(), unique_user());
		let a = client(&alice);
		let b = client(&bob);

		quota.disconnect(disconnect(&alice));
		assert!(a.entry().is_kicked());
		assert_eq!(a.entry().kick_reason(), Kick::Blocked("over quota".into()));
		assert!(!b.entry().is_kicked());

		assert_eq!(
			quota
				.admit(client(&alice).entry())
				.await
				.unwrap_err()
				.as_ref(),
			"over quota"
		);
		assert_eq!(calls(&checker), 0);

		// the check after the block expires decides again
		tokio::time::advance(Duration::from_secs(31)).await;
		assert!(quota.admit(client(&alice).entry()).await.is_ok());
		assert_eq!(calls(&checker), 1);
	}

	#[tokio::test(start_paused = true)]
	async fn without_a_checker_only_disconnected_users_are_turned_away() {
		let quota = Quota::new(None, settings(CheckErrorPolicy::Deny));
		let user = unique_user();
		assert!(quota.admit(client(&user).entry()).await.is_ok());
		assert!(quota.cache().is_empty());

		quota.disconnect(disconnect(&user));
		assert!(quota.admit(client(&user).entry()).await.is_err());
		tokio::time::advance(Duration::from_secs(31)).await;
		assert!(quota.admit(client(&user).entry()).await.is_ok());
	}

	#[tokio::test(start_paused = true)]
	async fn disconnect_during_a_check_still_kicks_the_client() {
		let gate = Arc::new(Notify::new());
		let checker = Arc::new(FakeChecker {
			calls: AtomicUsize::new(0),
			delay: Duration::ZERO,
			gate: Some(gate.clone()),
			answer: allowed,
		});
		let quota = quota(&checker, CheckErrorPolicy::Allow);
		let user = unique_user();
		let guard = client(&user);

		let admit = quota.admit(guard.entry());
		tokio::pin!(admit);
		// start the check, which waits on the gate
		assert!(futures_util::poll!(&mut admit).is_pending());
		assert_eq!(calls(&checker), 1);

		quota.disconnect(disconnect(&user));
		gate.notify_one();
		// the stale check lets it through, but it was kicked meanwhile
		assert!(admit.await.is_ok());
		assert!(guard.entry().is_kicked());
		// and the stale answer did not replace the block
		assert!(quota.admit(client(&user).entry()).await.is_err());
	}

	#[tokio::test(start_paused = true)]
	async fn sweep_forgets_expired_answers() {
		let checker = checker(allowed);
		let quota = quota(&checker, CheckErrorPolicy::Allow);
		quota.admit(client(&unique_user()).entry()).await.unwrap();
		quota.disconnect(disconnect(&unique_user()));
		assert_eq!(quota.cache().len(), 2);

		tokio::time::advance(Duration::from_secs(31)).await;
		quota.sweep();
		assert_eq!(quota.cache().len(), 1);
		tokio::time::advance(Duration::from_secs(30)).await;
		quota.sweep();
		assert!(quota.cache().is_empty());
	}

	#[test]
	fn huge_cache_secs_do_not_overflow() {
		let now = Instant::now();
		assert_eq!(expiry(now, Duration::from_secs(u64::MAX)), now + MAX_CACHE);
	}
}
