//! Running a connection's futures inside the connection's own task.
//!
//! A wisp connection is one multiplexor and one future per stream, and packets go back and forth
//! between them all the time. As separate tasks they land on different worker threads: every
//! packet then costs a wake-up across threads and moves its bytes from one core's cache to
//! another's. A [`TaskSet`] polls them all from the task that owns it, so a connection is worked
//! on by one thread at a time, while the runtime still moves whole connections between threads.
//!
//! Unlike `FuturesUnordered`, a future woken while the set is being polled does not wake the
//! owning task as well, as the set is about to look at what is ready anyway. Waking a task that
//! is running makes the runtime put it back on its queue and call another worker over for it,
//! which is the traffic between threads this is here to avoid.

use std::{
	collections::HashMap,
	future::{poll_fn, Future},
	mem,
	pin::Pin,
	sync::{
		atomic::{AtomicBool, Ordering},
		Arc, Mutex, MutexGuard,
	},
	task::{Context, Poll, Wake, Waker},
};

use tokio::task::coop::has_budget_remaining;

type BoxFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Most passes over the ready futures in one poll of the set before it yields to the runtime.
/// Futures that wait on the runtime's own resources use up its budget long before this; the
/// limit is for ones that only keep each other busy.
const MAX_ROUNDS: usize = 64;

#[derive(Default)]
struct State {
	/// Ids of the futures to poll.
	ready: Vec<u64>,
	/// Futures to add.
	spawned: Vec<BoxFuture>,
	/// Whether the set is inside `poll`, where it picks up `ready` and `spawned` by itself.
	polling: bool,
	/// The owning task, to wake when something comes in outside of `poll`.
	owner: Option<Waker>,
	/// The set is gone, and so is everything given to it from now on.
	closed: bool,
}

#[derive(Default)]
struct Shared(Mutex<State>);

impl Shared {
	fn lock(&self) -> MutexGuard<'_, State> {
		self.0.lock().expect("task set lock was poisoned")
	}

	/// Changes the state, then wakes the owner unless it is polling.
	fn notify(&self, change: impl FnOnce(&mut State)) {
		let owner = {
			let mut state = self.lock();
			change(&mut state);
			if state.polling {
				None
			} else {
				state.owner.take()
			}
		};
		if let Some(owner) = owner {
			owner.wake();
		}
	}
}

struct TaskWaker {
	id: u64,
	/// Set while the id is in `ready`, so that it is in there once.
	queued: AtomicBool,
	shared: Arc<Shared>,
}

impl Wake for TaskWaker {
	fn wake(self: Arc<Self>) {
		self.wake_by_ref();
	}

	fn wake_by_ref(self: &Arc<Self>) {
		if !self.queued.swap(true, Ordering::AcqRel) {
			self.shared.notify(|state| state.ready.push(self.id));
		}
	}
}

struct Task {
	future: BoxFuture,
	handle: Arc<TaskWaker>,
	waker: Waker,
}

/// Adds futures to a [`TaskSet`] from anywhere, including from the futures it runs.
#[derive(Clone)]
pub struct Spawner(Arc<Shared>);

impl Spawner {
	pub fn spawn(&self, future: impl Future<Output = ()> + Send + 'static) {
		let future: BoxFuture = Box::pin(future);
		self.0.notify(|state| {
			if !state.closed {
				state.spawned.push(future);
			}
		});
	}
}

/// Futures that run inside the task that owns the set.
pub struct TaskSet {
	tasks: HashMap<u64, Task>,
	next_id: u64,
	/// `ready`, taken out so that its futures are polled without the lock held.
	batch: Vec<u64>,
	shared: Arc<Shared>,
}

impl TaskSet {
	pub fn new() -> Self {
		Self {
			tasks: HashMap::new(),
			next_id: 0,
			batch: Vec::new(),
			shared: Arc::default(),
		}
	}

	pub fn spawner(&self) -> Spawner {
		Spawner(self.shared.clone())
	}

	pub fn spawn(&self, future: impl Future<Output = ()> + Send + 'static) {
		self.spawner().spawn(future);
	}

	/// Runs the futures until all of them, and all that were spawned meanwhile, have finished.
	pub async fn run(&mut self) {
		poll_fn(|cx| self.poll(cx)).await;
	}

	fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
		self.shared.lock().polling = true;

		let mut rounds = 0;
		loop {
			{
				let mut state = self.shared.lock();
				let state = &mut *state;

				for future in state.spawned.drain(..) {
					let id = self.next_id;
					self.next_id += 1;
					let handle = Arc::new(TaskWaker {
						id,
						queued: AtomicBool::new(true),
						shared: self.shared.clone(),
					});
					let waker = Waker::from(handle.clone());
					self.tasks.insert(
						id,
						Task {
							future,
							handle,
							waker,
						},
					);
					state.ready.push(id);
				}

				if state.ready.is_empty() {
					state.polling = false;
					if self.tasks.is_empty() {
						return Poll::Ready(());
					}
					if !state
						.owner
						.as_ref()
						.is_some_and(|owner| owner.will_wake(cx.waker()))
					{
						state.owner = Some(cx.waker().clone());
					}
					return Poll::Pending;
				}

				if rounds == MAX_ROUNDS || !has_budget_remaining() {
					// what is ready stays for the next poll, after other tasks had their turn
					state.polling = false;
					state.owner = None;
					cx.waker().wake_by_ref();
					return Poll::Pending;
				}

				mem::swap(&mut self.batch, &mut state.ready);
			}

			for id in self.batch.drain(..) {
				// a future that woke itself in the poll it finished in is gone by now
				let Some(task) = self.tasks.get_mut(&id) else {
					continue;
				};
				task.handle.queued.store(false, Ordering::Release);
				let mut cx = Context::from_waker(&task.waker);
				if task.future.as_mut().poll(&mut cx).is_ready() {
					self.tasks.remove(&id);
				}
			}
			rounds += 1;
		}
	}
}

impl Drop for TaskSet {
	fn drop(&mut self) {
		// spawned futures may hold a `Spawner`, which holds what they are stored in
		let spawned = {
			let mut state = self.shared.lock();
			state.closed = true;
			state.owner = None;
			mem::take(&mut state.spawned)
		};
		drop(spawned);
	}
}

#[cfg(test)]
mod tests {
	use std::{pin::pin, sync::atomic::AtomicUsize, time::Duration};

	use tokio::sync::{mpsc, oneshot};

	use super::*;

	struct CountWakes(AtomicUsize);

	impl Wake for CountWakes {
		fn wake(self: Arc<Self>) {
			self.0.fetch_add(1, Ordering::SeqCst);
		}
	}

	#[tokio::test]
	async fn runs_futures_spawned_before_and_during() {
		let done = Arc::new(AtomicUsize::new(0));
		let mut set = TaskSet::new();

		let spawner = set.spawner();
		let counter = done.clone();
		set.spawn(async move {
			for _ in 0..3 {
				let counter = counter.clone();
				spawner.spawn(async move {
					tokio::task::yield_now().await;
					counter.fetch_add(1, Ordering::SeqCst);
				});
			}
			counter.fetch_add(1, Ordering::SeqCst);
		});

		set.run().await;
		assert_eq!(done.load(Ordering::SeqCst), 4);
		// an empty set is done at once
		set.run().await;
	}

	#[test]
	fn a_wake_during_the_poll_does_not_wake_the_owner() {
		let (tx, mut rx) = mpsc::unbounded_channel::<u32>();
		let (done_tx, mut done_rx) = oneshot::channel::<u32>();
		let mut set = TaskSet::new();

		// polled first and finds nothing, then is woken by the second future in the same poll
		set.spawn(async move {
			let _ = done_tx.send(rx.recv().await.unwrap());
		});
		set.spawn(async move {
			tx.send(7).unwrap();
		});

		let owner = Arc::new(CountWakes(AtomicUsize::new(0)));
		let waker = Waker::from(owner.clone());
		let mut run = pin!(set.run());
		assert!(run
			.as_mut()
			.poll(&mut Context::from_waker(&waker))
			.is_ready());
		assert_eq!(done_rx.try_recv(), Ok(7));
		assert_eq!(owner.0.load(Ordering::SeqCst), 0);
	}

	#[test]
	fn a_wake_between_polls_wakes_the_owner_once() {
		let (tx, rx) = oneshot::channel::<()>();
		let (tx2, rx2) = oneshot::channel::<()>();
		let mut set = TaskSet::new();
		set.spawn(async move {
			let _ = rx.await;
		});
		set.spawn(async move {
			let _ = rx2.await;
		});

		let owner = Arc::new(CountWakes(AtomicUsize::new(0)));
		let waker = Waker::from(owner.clone());
		let mut run = pin!(set.run());
		assert!(run
			.as_mut()
			.poll(&mut Context::from_waker(&waker))
			.is_pending());
		assert_eq!(owner.0.load(Ordering::SeqCst), 0);

		tx.send(()).unwrap();
		tx2.send(()).unwrap();
		assert_eq!(owner.0.load(Ordering::SeqCst), 1);
		assert!(run
			.as_mut()
			.poll(&mut Context::from_waker(&waker))
			.is_ready());
	}

	#[test]
	fn yields_to_the_runtime_when_futures_never_wait() {
		let mut set = TaskSet::new();
		set.spawn(async {
			for _ in 0..MAX_ROUNDS * 3 {
				// wakes itself and returns pending, without touching the runtime
				let mut yielded = false;
				poll_fn(|cx| {
					if yielded {
						Poll::Ready(())
					} else {
						yielded = true;
						cx.waker().wake_by_ref();
						Poll::Pending
					}
				})
				.await;
			}
		});

		let owner = Arc::new(CountWakes(AtomicUsize::new(0)));
		let waker = Waker::from(owner.clone());
		let mut run = pin!(set.run());
		let mut polls = 1;
		while run
			.as_mut()
			.poll(&mut Context::from_waker(&waker))
			.is_pending()
		{
			// it asked to be polled again each time it gave up its turn
			assert_eq!(owner.0.load(Ordering::SeqCst), polls);
			polls += 1;
		}
		assert!(polls > 2);
	}

	#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
	async fn wakes_from_other_threads_are_not_lost() {
		const ROUNDS: usize = 2000;
		const FUTURES: usize = 8;

		let mut set = TaskSet::new();
		let mut senders = Vec::new();
		let total = Arc::new(AtomicUsize::new(0));
		for _ in 0..FUTURES {
			let (tx, mut rx) = mpsc::unbounded_channel::<usize>();
			senders.push(tx);
			let total = total.clone();
			set.spawn(async move {
				while let Some(n) = rx.recv().await {
					total.fetch_add(n, Ordering::SeqCst);
				}
			});
		}

		// another task, on another thread, feeds them one message at a time
		let feeder = tokio::spawn(async move {
			for round in 0..ROUNDS {
				for tx in &senders {
					tx.send(1).unwrap();
				}
				if round % 16 == 0 {
					tokio::task::yield_now().await;
				}
			}
		});

		tokio::time::timeout(Duration::from_secs(30), set.run())
			.await
			.expect("the set stopped being polled with messages left");
		feeder.await.unwrap();
		assert_eq!(total.load(Ordering::SeqCst), ROUNDS * FUTURES);
	}

	#[tokio::test]
	async fn dropping_the_set_drops_its_futures() {
		let alive = Arc::new(());
		let mut set = TaskSet::new();
		let spawner = set.spawner();

		let held = alive.clone();
		let inner = spawner.clone();
		set.spawn(async move {
			std::future::pending::<()>().await;
			drop((held, inner));
		});
		let _ = tokio::time::timeout(Duration::from_millis(20), set.run()).await;

		// one that is never polled, and one that comes after the set is gone
		let held = alive.clone();
		let inner = spawner.clone();
		set.spawn(async move {
			drop((held, inner));
		});
		drop(set);
		let held = alive.clone();
		spawner.spawn(async move {
			drop(held);
		});

		assert_eq!(Arc::strong_count(&alive), 1);
	}
}
