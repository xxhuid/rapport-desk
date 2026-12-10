use rapport_protocol::v1::ErrorCode;

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("frame of {0} bytes is over the limit")]
    TooLarge(usize),
    #[error("malformed: {0}")]
    Malformed(&'static str),
    #[error("timed out")]
    Timeout,
    #[error("connection closed")]
    Closed,
    /// The agent is not running (no pipe with that name).
    #[error("the agent is not running")]
    AgentNotRunning,
    /// Another process already owns the pipe name (design §2.2).
    #[error("the pipe name is taken by another process")]
    NameTaken,
    #[error("unexpected program on the other end: {0}")]
    PeerRejected(String),
    #[error("IPC version {0} is not supported")]
    Version(u32),
    /// The agent answered with an `Error`.
    #[error("refused: {0:?}")]
    Refused(ErrorCode),
    #[error("local IPC is not supported on this platform")]
    Unsupported,
}
