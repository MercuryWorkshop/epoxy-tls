// Similar to `futures-util` `StreamExt::unfold` and `SinkExt::unfold`

use std::{
	future::Future,
	pin::Pin,
	task::{Context, Poll, ready},
};

use futures::{Sink, Stream};

use crate::WispError;

use super::{Payload, Transport};

/// Create a transport from asynchronous read and write state transitions.
pub fn async_iterator_transport<
	ReadState,
	ReadFunc,
	ReadFut,
	WriteState,
	WriteFunc,
	WriteFut,
	CloseState,
	CloseFunc,
	CloseFut,
>(
	read_init: ReadState,
	read_func: ReadFunc,
	write_init: WriteState,
	write_func: WriteFunc,
	close_init: CloseState,
	close_func: CloseFunc,
) -> AsyncIteratorTransport<
	ReadState,
	ReadFunc,
	ReadFut,
	WriteState,
	WriteFunc,
	WriteFut,
	CloseState,
	CloseFunc,
	CloseFut,
>
where
	ReadFunc: FnMut(ReadState) -> ReadFut,
	ReadFut: Future<Output = Result<Option<(Payload, ReadState)>, WispError>>,
	WriteFunc: FnMut(WriteState, Payload) -> WriteFut,
	WriteFut: Future<Output = Result<WriteState, WispError>>,
	CloseFunc: FnMut(CloseState) -> CloseFut,
	CloseFut: Future<Output = Result<(), WispError>>,
{
	AsyncIteratorTransport {
		read_func,
		read_state: IteratorState::Value(read_init),
		write_func,
		write_state: IteratorState::Value(write_init),
		close_func,
		close_state: IteratorState::Value(close_init),
	}
}

enum IteratorState<S, Fut> {
	Value(S),
	Future(Pin<Box<Fut>>),
	Empty,
}

impl<S, Fut> IteratorState<S, Fut> {
	fn take_state(&mut self) -> Option<S> {
		match std::mem::replace(self, Self::Empty) {
			Self::Value(value) => Some(value),
			state => {
				*self = state;
				None
			}
		}
	}

	fn get_future(&mut self) -> Option<Pin<&mut Fut>> {
		match self {
			Self::Future(future) => Some(future.as_mut()),
			_ => None,
		}
	}
}

pub struct AsyncIteratorTransport<
	ReadState,
	ReadFunc,
	ReadFut,
	WriteState,
	WriteFunc,
	WriteFut,
	CloseState,
	CloseFunc,
	CloseFut,
> where
	ReadFunc: FnMut(ReadState) -> ReadFut,
	ReadFut: Future<Output = Result<Option<(Payload, ReadState)>, WispError>>,
	WriteFunc: FnMut(WriteState, Payload) -> WriteFut,
	WriteFut: Future<Output = Result<WriteState, WispError>>,
	CloseFunc: FnMut(CloseState) -> CloseFut,
	CloseFut: Future<Output = Result<(), WispError>>,
{
	read_func: ReadFunc,
	read_state: IteratorState<ReadState, ReadFut>,

	write_func: WriteFunc,
	write_state: IteratorState<WriteState, WriteFut>,

	close_func: CloseFunc,
	close_state: IteratorState<CloseState, CloseFut>,
}

// The futures are pinned inside boxes, so moving the transport never moves a polled future.
impl<ReadState, ReadFunc, ReadFut, WriteState, WriteFunc, WriteFut, CloseState, CloseFunc, CloseFut>
	Unpin
	for AsyncIteratorTransport<
		ReadState,
		ReadFunc,
		ReadFut,
		WriteState,
		WriteFunc,
		WriteFut,
		CloseState,
		CloseFunc,
		CloseFut,
	>
where
	ReadFunc: FnMut(ReadState) -> ReadFut,
	ReadFut: Future<Output = Result<Option<(Payload, ReadState)>, WispError>>,
	WriteFunc: FnMut(WriteState, Payload) -> WriteFut,
	WriteFut: Future<Output = Result<WriteState, WispError>>,
	CloseFunc: FnMut(CloseState) -> CloseFut,
	CloseFut: Future<Output = Result<(), WispError>>,
{
}

impl<ReadState, ReadFunc, ReadFut, WriteState, WriteFunc, WriteFut, CloseState, CloseFunc, CloseFut>
	Stream
	for AsyncIteratorTransport<
		ReadState,
		ReadFunc,
		ReadFut,
		WriteState,
		WriteFunc,
		WriteFut,
		CloseState,
		CloseFunc,
		CloseFut,
	>
where
	ReadFunc: FnMut(ReadState) -> ReadFut,
	ReadFut: Future<Output = Result<Option<(Payload, ReadState)>, WispError>>,
	WriteFunc: FnMut(WriteState, Payload) -> WriteFut,
	WriteFut: Future<Output = Result<WriteState, WispError>>,
	CloseFunc: FnMut(CloseState) -> CloseFut,
	CloseFut: Future<Output = Result<(), WispError>>,
{
	type Item = Result<Payload, WispError>;

	fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
		let this = self.get_mut();

		if let Some(state) = this.read_state.take_state() {
			this.read_state = IteratorState::Future(Box::pin((this.read_func)(state)));
		}

		let Some(fut) = this.read_state.get_future() else {
			return Poll::Ready(None);
		};

		match ready!(fut.poll(cx)) {
			Ok(Some((packet, state))) => {
				this.read_state = IteratorState::Value(state);
				Poll::Ready(Some(Ok(packet)))
			}
			Ok(None) => {
				this.read_state = IteratorState::Empty;
				Poll::Ready(None)
			}
			Err(error) => {
				this.read_state = IteratorState::Empty;
				Poll::Ready(Some(Err(error)))
			}
		}
	}
}

impl<ReadState, ReadFunc, ReadFut, WriteState, WriteFunc, WriteFut, CloseState, CloseFunc, CloseFut>
	Sink<Payload>
	for AsyncIteratorTransport<
		ReadState,
		ReadFunc,
		ReadFut,
		WriteState,
		WriteFunc,
		WriteFut,
		CloseState,
		CloseFunc,
		CloseFut,
	>
where
	ReadFunc: FnMut(ReadState) -> ReadFut,
	ReadFut: Future<Output = Result<Option<(Payload, ReadState)>, WispError>>,
	WriteFunc: FnMut(WriteState, Payload) -> WriteFut,
	WriteFut: Future<Output = Result<WriteState, WispError>>,
	CloseFunc: FnMut(CloseState) -> CloseFut,
	CloseFut: Future<Output = Result<(), WispError>>,
{
	type Error = WispError;

	fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		self.poll_flush(cx)
	}

	fn start_send(self: Pin<&mut Self>, item: Payload) -> Result<(), Self::Error> {
		let this = self.get_mut();
		let future = match this.write_state.take_state() {
			Some(state) => (this.write_func)(state, item),
			None => panic!("start_send called without a successful poll_ready"),
		};
		this.write_state = IteratorState::Future(Box::pin(future));
		Ok(())
	}

	fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		let this = self.get_mut();
		let Some(future) = this.write_state.get_future() else {
			return Poll::Ready(Ok(()));
		};

		match ready!(future.poll(cx)) {
			Ok(state) => {
				this.write_state = IteratorState::Value(state);
				Poll::Ready(Ok(()))
			}
			Err(error) => {
				this.write_state = IteratorState::Empty;
				Poll::Ready(Err(error))
			}
		}
	}

	fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		ready!(Sink::<Payload>::poll_flush(self.as_mut(), cx))?;
		let this = self.get_mut();

		if let Some(future) = this.close_state.get_future() {
			let result = ready!(future.poll(cx));
			this.close_state = IteratorState::Empty;
			Poll::Ready(result)
		} else {
			let future = match this.close_state.take_state() {
				Some(state) => (this.close_func)(state),
				None => panic!("poll_close called after the transport was closed"),
			};
			this.close_state = IteratorState::Future(Box::pin(future));
			Poll::Pending
		}
	}
}

impl<ReadState, ReadFunc, ReadFut, WriteState, WriteFunc, WriteFut, CloseState, CloseFunc, CloseFut>
	Transport
	for AsyncIteratorTransport<
		ReadState,
		ReadFunc,
		ReadFut,
		WriteState,
		WriteFunc,
		WriteFut,
		CloseState,
		CloseFunc,
		CloseFut,
	>
where
	ReadFunc: FnMut(ReadState) -> ReadFut,
	ReadFut: Future<Output = Result<Option<(Payload, ReadState)>, WispError>>,
	WriteFunc: FnMut(WriteState, Payload) -> WriteFut,
	WriteFut: Future<Output = Result<WriteState, WispError>>,
	CloseFunc: FnMut(CloseState) -> CloseFut,
	CloseFut: Future<Output = Result<(), WispError>>,
	AsyncIteratorTransport<
		ReadState,
		ReadFunc,
		ReadFut,
		WriteState,
		WriteFunc,
		WriteFut,
		CloseState,
		CloseFunc,
		CloseFut,
	>: Send + Unpin + 'static,
{
}
