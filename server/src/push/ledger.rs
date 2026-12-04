//! Turning per-client byte counters into per-user usage since the last push.

use std::collections::HashMap;

use uuid::Uuid;

use crate::{registry::Departed, user::UserId};

/// A connected client's counters as read at one tick.
pub struct Sample {
	pub id: Uuid,
	/// Unset until the client's identity is settled; such a client is counted once it is.
	pub user: Option<UserId>,
	pub traffic: (u64, u64),
}

/// Usage that has not been put into a batch yet.
#[derive(Default)]
pub struct Open {
	pub users: HashMap<UserId, (u64, u64)>,
	/// When the newest usage in here was read, in Unix epoch ms.
	pub end_ms: u64,
}

impl Open {
	fn add(&mut self, user: UserId, (up, down): (u64, u64)) {
		if up == 0 && down == 0 {
			return;
		}
		let total = self.users.entry(user).or_default();
		total.0 += up;
		total.1 += down;
	}
}

/// What has been counted of each connected client so far. A client's counters only grow, so
/// what it has transferred since the last tick is its counters minus what was counted.
#[derive(Default)]
pub struct Ledger {
	counted: HashMap<Uuid, (u64, u64)>,
}

impl Ledger {
	/// Adds what each client transferred since the last call to its user in `open`. A client
	/// must not be in `live` after it was in `departed`.
	pub fn collect(
		&mut self,
		live: impl IntoIterator<Item = Sample>,
		departed: impl IntoIterator<Item = Departed>,
		open: &mut Open,
	) {
		for sample in live {
			let Some(user) = sample.user else {
				continue;
			};
			let counted = self.counted.entry(sample.id).or_default();
			open.add(user, delta(sample.traffic, *counted));
			*counted = sample.traffic;
		}

		for client in departed {
			let counted = self.counted.remove(&client.id).unwrap_or_default();
			let user = client.user.unwrap_or(UserId::Client(client.id));
			open.add(user, delta(client.traffic, counted));
		}
	}

	#[cfg(test)]
	fn tracked(&self) -> usize {
		self.counted.len()
	}
}

fn delta((up, down): (u64, u64), (counted_up, counted_down): (u64, u64)) -> (u64, u64) {
	(
		up.saturating_sub(counted_up),
		down.saturating_sub(counted_down),
	)
}

#[cfg(test)]
mod tests {
	use super::*;

	fn alice() -> UserId {
		UserId::Password("alice".into())
	}

	fn bob() -> UserId {
		UserId::Password("bob".into())
	}

	fn live(id: Uuid, user: &UserId, traffic: (u64, u64)) -> Sample {
		Sample {
			id,
			user: Some(user.clone()),
			traffic,
		}
	}

	fn departed(id: Uuid, user: &UserId, traffic: (u64, u64)) -> Departed {
		Departed {
			id,
			user: Some(user.clone()),
			traffic,
		}
	}

	fn tick(
		ledger: &mut Ledger,
		samples: Vec<Sample>,
		gone: Vec<Departed>,
	) -> HashMap<UserId, (u64, u64)> {
		let mut open = Open::default();
		ledger.collect(samples, gone, &mut open);
		open.users
	}

	#[test]
	fn counts_only_what_is_new() {
		let mut ledger = Ledger::default();
		let id = Uuid::new_v4();
		assert_eq!(
			tick(&mut ledger, vec![live(id, &alice(), (10, 100))], vec![]),
			HashMap::from([(alice(), (10, 100))])
		);
		assert_eq!(
			tick(&mut ledger, vec![live(id, &alice(), (15, 100))], vec![]),
			HashMap::from([(alice(), (5, 0))])
		);
		// nothing new: the user is left out
		assert!(tick(&mut ledger, vec![live(id, &alice(), (15, 100))], vec![]).is_empty());
	}

	#[test]
	fn departure_counts_the_remainder_and_forgets_the_client() {
		let mut ledger = Ledger::default();
		let id = Uuid::new_v4();
		tick(&mut ledger, vec![live(id, &alice(), (10, 100))], vec![]);
		assert_eq!(
			tick(&mut ledger, vec![], vec![departed(id, &alice(), (12, 150))]),
			HashMap::from([(alice(), (2, 50))])
		);
		assert_eq!(ledger.tracked(), 0);
	}

	#[test]
	fn client_that_came_and_went_between_ticks_counts_in_full() {
		let mut ledger = Ledger::default();
		assert_eq!(
			tick(
				&mut ledger,
				vec![],
				vec![departed(Uuid::new_v4(), &alice(), (3, 4))]
			),
			HashMap::from([(alice(), (3, 4))])
		);
	}

	#[test]
	fn client_without_a_user_is_counted_once_it_has_one() {
		let mut ledger = Ledger::default();
		let id = Uuid::new_v4();
		let pending = Sample {
			id,
			user: None,
			traffic: (0, 0),
		};
		assert!(tick(&mut ledger, vec![pending], vec![]).is_empty());
		assert_eq!(ledger.tracked(), 0);
		assert_eq!(
			tick(&mut ledger, vec![live(id, &alice(), (7, 8))], vec![]),
			HashMap::from([(alice(), (7, 8))])
		);
	}

	#[test]
	fn departed_client_without_a_user_is_its_own_user() {
		let mut ledger = Ledger::default();
		let id = Uuid::new_v4();
		let gone = Departed {
			id,
			user: None,
			traffic: (1, 1),
		};
		assert_eq!(
			tick(&mut ledger, vec![], vec![gone]),
			HashMap::from([(UserId::Client(id), (1, 1))])
		);
	}

	#[test]
	fn clients_of_one_user_are_summed() {
		let mut ledger = Ledger::default();
		assert_eq!(
			tick(
				&mut ledger,
				vec![
					live(Uuid::new_v4(), &alice(), (1, 2)),
					live(Uuid::new_v4(), &alice(), (10, 20)),
					live(Uuid::new_v4(), &bob(), (5, 5)),
				],
				vec![]
			),
			HashMap::from([(alice(), (11, 22)), (bob(), (5, 5))])
		);
	}

	/// However the reads fall, everything a client transferred is counted exactly once.
	#[test]
	fn every_byte_is_counted_once() {
		let mut rng = 0x2545_f491_4f6c_dd1d_u64;
		let mut next = move |n: u64| {
			rng ^= rng << 13;
			rng ^= rng >> 7;
			rng ^= rng << 17;
			rng % n
		};

		let users = [alice(), bob()];
		let mut ledger = Ledger::default();
		let mut counted: HashMap<UserId, (u64, u64)> = HashMap::new();
		let mut expected: HashMap<UserId, (u64, u64)> = HashMap::new();
		// (id, user, traffic)
		let mut clients: Vec<(Uuid, UserId, (u64, u64))> = Vec::new();

		for _ in 0..500 {
			if next(3) == 0 {
				clients.push((
					Uuid::new_v4(),
					users[usize::try_from(next(2)).unwrap()].clone(),
					(0, 0),
				));
			}
			for client in &mut clients {
				client.2 .0 += next(1000);
				client.2 .1 += next(1000);
			}

			let mut gone = Vec::new();
			clients.retain(|(id, user, traffic)| {
				if next(5) == 0 {
					gone.push(departed(*id, user, *traffic));
					let total = expected.entry(user.clone()).or_default();
					total.0 += traffic.0;
					total.1 += traffic.1;
					false
				} else {
					true
				}
			});
			let samples = clients
				.iter()
				.map(|(id, user, traffic)| live(*id, user, *traffic))
				.collect();

			for (user, (up, down)) in tick(&mut ledger, samples, gone) {
				let total = counted.entry(user).or_default();
				total.0 += up;
				total.1 += down;
			}
		}

		// what the clients still connected have transferred
		let samples = clients
			.iter()
			.map(|(id, user, traffic)| {
				let total = expected.entry(user.clone()).or_default();
				total.0 += traffic.0;
				total.1 += traffic.1;
				live(*id, user, *traffic)
			})
			.collect();
		for (user, (up, down)) in tick(&mut ledger, samples, vec![]) {
			let total = counted.entry(user).or_default();
			total.0 += up;
			total.1 += down;
		}

		assert_eq!(counted, expected);
	}
}
