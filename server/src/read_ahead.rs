//! A read buffer in front of the websocket.

use std::{
	io,
	pin::Pin,
	task::{ready, Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Reads from `S` in large pieces while it is busy.
///
/// The websocket implementation reads into a small buffer of its own, of a size that cannot be
/// set: under load that is a `recv` or two for every frame. This takes up to `capacity` bytes
/// in one `recv` and hands them out from memory, at the price of copying them once more.
///
/// A quiet connection pays nothing for it. Reads pass straight through until one fills the
/// buffer it was given, which says that more is waiting, and the read-ahead buffer is given
/// back when a read finds nothing.
pub struct ReadAhead<S> {
	inner: S,
	capacity: usize,
	/// Bytes read ahead, `pos..filled` of them not handed out yet.
	buf: Option<Box<[u8]>>,
	pos: usize,
	filled: usize,
	/// The last read filled the buffer it was given.
	busy: bool,
}

impl<S> ReadAhead<S> {
	pub fn new(inner: S, capacity: usize) -> Self {
		Self {
			inner,
			capacity,
			buf: None,
			pos: 0,
			filled: 0,
			busy: false,
		}
	}
}

impl<S: AsyncRead + Unpin> AsyncRead for ReadAhead<S> {
	fn poll_read(
		self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		out: &mut ReadBuf<'_>,
	) -> Poll<io::Result<()>> {
		let this = self.get_mut();

		if this.pos == this.filled {
			if !this.busy || out.remaining() >= this.capacity {
				let before = out.filled().len();
				ready!(Pin::new(&mut this.inner).poll_read(cx, out))?;
				this.busy = out.remaining() == 0 && out.filled().len() > before;
				return Poll::Ready(Ok(()));
			}

			let capacity = this.capacity;
			let buf = this
				.buf
				.get_or_insert_with(|| vec![0; capacity].into_boxed_slice());
			let mut ahead = ReadBuf::new(buf);
			match Pin::new(&mut this.inner).poll_read(cx, &mut ahead) {
				Poll::Ready(Ok(())) => {
					this.pos = 0;
					this.filled = ahead.filled().len();
				}
				Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
				Poll::Pending => {
					// caught up with the sender
					this.buf = None;
					this.busy = false;
					return Poll::Pending;
				}
			}
		}

		if let Some(buf) = &this.buf {
			let n = (this.filled - this.pos).min(out.remaining());
			out.put_slice(&buf[this.pos..this.pos + n]);
			this.pos += n;
		}
		Poll::Ready(Ok(()))
	}
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ReadAhead<S> {
	fn poll_write(
		self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		buf: &[u8],
	) -> Poll<io::Result<usize>> {
		Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
	}

	fn poll_write_vectored(
		self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		bufs: &[io::IoSlice<'_>],
	) -> Poll<io::Result<usize>> {
		Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
	}

	fn is_write_vectored(&self) -> bool {
		self.inner.is_write_vectored()
	}

	fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		Pin::new(&mut self.get_mut().inner).poll_flush(cx)
	}

	fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
	}
}

#[cfg(test)]
mod tests {
	use std::collections::VecDeque;

	use tokio::io::AsyncReadExt;

	use super::*;

	/// Hands out what it has, as much as fits per read; an empty piece is one read that would
	/// block.
	struct Source {
		pieces: VecDeque<Vec<u8>>,
		reads: usize,
	}

	impl Source {
		fn new(pieces: impl IntoIterator<Item = Vec<u8>>) -> Self {
			Self {
				pieces: pieces.into_iter().collect(),
				reads: 0,
			}
		}
	}

	impl AsyncRead for Source {
		fn poll_read(
			mut self: Pin<&mut Self>,
			cx: &mut Context<'_>,
			out: &mut ReadBuf<'_>,
		) -> Poll<io::Result<()>> {
			self.reads += 1;
			let Some(mut piece) = self.pieces.pop_front() else {
				return Poll::Ready(Ok(()));
			};
			if piece.is_empty() {
				cx.waker().wake_by_ref();
				return Poll::Pending;
			}
			let n = piece.len().min(out.remaining());
			out.put_slice(&piece[..n]);
			if n < piece.len() {
				self.pieces.push_front(piece.split_off(n));
			}
			Poll::Ready(Ok(()))
		}
	}

	fn pattern(len: usize) -> Vec<u8> {
		(0..=250).cycle().take(len).collect()
	}

	#[tokio::test]
	async fn small_reads_pass_through() {
		let mut reader = ReadAhead::new(Source::new([pattern(100), pattern(60)]), 64 * 1024);
		let mut out = [0u8; 8192];

		assert_eq!(reader.read(&mut out).await.unwrap(), 100);
		assert_eq!(out[..100], pattern(100));
		assert_eq!(reader.read(&mut out).await.unwrap(), 60);
		assert_eq!(reader.read(&mut out).await.unwrap(), 0);

		assert!(reader.buf.is_none());
		assert_eq!(reader.inner.reads, 3);
	}

	#[tokio::test]
	async fn reads_ahead_while_busy_and_lets_go_when_caught_up() {
		const TOTAL: usize = 300 * 1000;
		let data = pattern(TOTAL);
		// everything is there at once, then nothing for a moment, then a little more
		let source = Source::new([data.clone(), Vec::new(), pattern(10)]);
		let mut reader = ReadAhead::new(source, 64 * 1024);

		let mut got = Vec::new();
		let mut out = [0u8; 4096];
		while got.len() < TOTAL {
			let n = reader.read(&mut out).await.unwrap();
			assert!(n > 0);
			got.extend_from_slice(&out[..n]);
		}
		assert_eq!(got, data);
		// one read to notice, then 64 KiB at a time instead of 4 KiB
		assert!(reader.inner.reads <= 2 + TOTAL / (64 * 1024) + 1);
		assert!(reader.buf.is_some());

		// the read that finds nothing gives the buffer back, and the next goes straight through
		assert_eq!(reader.read(&mut out).await.unwrap(), 10);
		assert!(reader.buf.is_none());
		assert!(!reader.busy);
		assert_eq!(reader.read(&mut out).await.unwrap(), 0);
	}

	#[tokio::test]
	async fn large_reads_skip_the_buffer() {
		let data = pattern(200 * 1000);
		let mut reader = ReadAhead::new(Source::new([data.clone()]), 16 * 1024);

		let mut got = Vec::new();
		let mut out = vec![0u8; 32 * 1024];
		loop {
			let n = reader.read(&mut out).await.unwrap();
			if n == 0 {
				break;
			}
			got.extend_from_slice(&out[..n]);
		}
		assert_eq!(got, data);
		assert!(reader.buf.is_none());
	}
}
