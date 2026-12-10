//! macOS and Linux: not implemented yet (AGENTS.md §2: compile, return
//! `Unsupported`). Nothing here can be constructed outside this module, and
//! this module never constructs anything, so the I/O below is never reached.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{IpcError, PeerInfo};

fn unsupported() -> io::Error {
    io::Error::from(io::ErrorKind::Unsupported)
}

#[derive(Debug)]
pub struct ServerStream(());
#[derive(Debug)]
pub struct ClientStream(());

macro_rules! unsupported_io {
    ($t:ty) => {
        impl AsyncRead for $t {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Err(unsupported()))
            }
        }
        impl AsyncWrite for $t {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Err(unsupported()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Err(unsupported()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Err(unsupported()))
            }
        }
    };
}
unsupported_io!(ServerStream);
unsupported_io!(ClientStream);

#[derive(Debug)]
pub struct PipeListener(());

impl PipeListener {
    pub fn bind(_name: &str) -> Result<Self, IpcError> {
        Err(IpcError::Unsupported)
    }

    pub fn name(&self) -> &str {
        ""
    }

    pub async fn accept(&mut self) -> io::Result<(ServerStream, Result<PeerInfo, IpcError>)> {
        Err(unsupported())
    }
}

pub async fn connect(_name: &str) -> Result<(ClientStream, PeerInfo), IpcError> {
    Err(IpcError::Unsupported)
}

pub fn current_user_sid() -> io::Result<String> {
    Err(unsupported())
}

pub fn own_session_id() -> io::Result<u32> {
    Err(unsupported())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn everything_says_unsupported() {
        assert!(matches!(
            PipeListener::bind("x"),
            Err(IpcError::Unsupported)
        ));
        assert!(matches!(connect("x").await, Err(IpcError::Unsupported)));
        assert!(current_user_sid().is_err());
        assert!(own_session_id().is_err());
    }
}
