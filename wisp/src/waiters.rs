use std::{
	collections::BTreeMap,
	task::{Context, Waker},
};

pub(crate) enum Waiter {
	Sleeping(Waker),
	Woken,
}

impl Waiter {
	pub fn new(cx: &mut Context<'_>) -> Self {
		Self::Sleeping(cx.waker().clone())
	}

	pub fn register(&mut self, cx: &mut Context<'_>) {
		match self {
			Self::Sleeping(x) => x.clone_from(cx.waker()),
			Self::Woken => *self = Self::Sleeping(cx.waker().clone()),
		}
	}

	pub fn take(&mut self) -> Option<Waker> {
		match std::mem::replace(self, Self::Woken) {
			Self::Sleeping(x) => Some(x),
			Self::Woken => None,
		}
	}
}

/// Wakes in the order the waiters were added, so that whoever waited longest goes first.
pub struct WaiterList {
	inner: BTreeMap<u64, Waiter>,
	next_key: u64,
}

impl WaiterList {
	pub fn new() -> Self {
		Self {
			inner: BTreeMap::new(),
			next_key: 0,
		}
	}

	pub fn add(&mut self, cx: &mut Context<'_>) -> u64 {
		let key = self.next_key;
		self.next_key += 1;
		self.inner.insert(key, Waiter::new(cx));
		key
	}

	pub fn update(&mut self, key: u64, cx: &mut Context<'_>) {
		self.inner
			.get_mut(&key)
			.expect("task should never have invalid key")
			.register(cx);
	}

	pub fn remove(&mut self, key: u64) {
		self.inner.remove(&key);
	}

	pub fn take_and_remove(&mut self, key: &mut Option<u64>) {
		if let Some(key) = key.take() {
			self.remove(key);
		}
	}

	pub fn take_all(&mut self) -> Vec<Waker> {
		self.inner.values_mut().filter_map(Waiter::take).collect()
	}
}
