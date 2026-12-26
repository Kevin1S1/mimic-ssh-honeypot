use crate::logging::event;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_BANNER_LEN: usize = 255;

/// Logs the first line a client sends, normally its SSH version string.
///
/// russh hands that string only to callbacks that run after a login, but most
/// clients never get that far, and those that do not speak SSH at all fail
/// before any callback runs.
pub(super) struct BannerTap<S> {
    inner: S,
    session_id: u64,
    peer: SocketAddr,
    line: Option<Vec<u8>>,
}

impl<S> BannerTap<S> {
    pub(super) fn new(inner: S, session_id: u64, peer: SocketAddr) -> Self {
        Self {
            inner,
            session_id,
            peer,
            line: Some(Vec::new()),
        }
    }

    fn observe(&mut self, bytes: &[u8]) {
        let Some(line) = self.line.as_mut() else {
            return;
        };
        let end = bytes.iter().position(|&b| b == b'\n');
        let room = MAX_BANNER_LEN - line.len();
        line.extend(bytes[..end.unwrap_or(bytes.len())].iter().take(room));
        if end.is_some() || line.len() == MAX_BANNER_LEN {
            self.log_line();
        }
    }

    fn log_line(&mut self) {
        let line = self.line.take().unwrap_or_default();
        let banner = String::from_utf8_lossy(&line);
        let banner = banner.trim_end();
        if !banner.is_empty() {
            event::client_banner(self.session_id, self.peer, banner);
        }
    }
}

impl<S> Drop for BannerTap<S> {
    fn drop(&mut self) {
        self.log_line();
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for BannerTap<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        self.observe(&buf.filled()[before..]);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for BannerTap<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tap() -> BannerTap<()> {
        BannerTap::new((), 1, "203.0.113.7:54321".parse().unwrap())
    }

    #[test]
    fn a_line_split_across_reads_is_collected_once() {
        let mut tap = tap();
        tap.observe(b"SSH-2.0-");
        assert_eq!(tap.line.as_deref(), Some(&b"SSH-2.0-"[..]));
        tap.observe(b"Go\r\nkexinit bytes");
        assert!(tap.line.is_none(), "logged at the line end");
        tap.observe(b"more\n");
        assert!(tap.line.is_none(), "later data is never collected");
    }

    #[test]
    fn a_client_that_sends_no_line_end_is_bounded() {
        let mut tap = tap();
        tap.observe(&[b'x'; 200]);
        tap.observe(&[b'x'; 5000]);
        assert!(tap.line.is_none());
    }
}
