//! Windows named pipes.

use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::AsRawHandle;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, HANDLE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY,
    TOKEN_USER, TokenElevation, TokenUser,
};
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

use crate::{IpcError, MAX_CONNECTIONS, PeerInfo};

pub type ServerStream = NamedPipeServer;
pub type ClientStream = NamedPipeClient;

/// How long [`connect`] keeps trying while every pipe instance is busy.
const BUSY_WAIT: Duration = Duration::from_secs(2);

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by us and is closed exactly once.
        unsafe { CloseHandle(self.0) };
    }
}

fn os_error(what: &str) -> io::Error {
    let e = io::Error::last_os_error();
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// The user SID of an access token, as `S-1-5-...`.
fn token_user_sid(token: HANDLE) -> io::Result<String> {
    let mut len = 0u32;
    // SAFETY: a size query with a null buffer is allowed; it fails with
    // ERROR_INSUFFICIENT_BUFFER and sets `len`.
    unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len) };
    if len == 0 {
        return Err(os_error("GetTokenInformation"));
    }
    // u64 elements: aligned for TOKEN_USER.
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: `buf` holds at least `len` bytes.
    let ok =
        unsafe { GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) };
    if ok == 0 {
        return Err(os_error("GetTokenInformation"));
    }
    // SAFETY: the call filled `buf` with a TOKEN_USER; `buf` is 8-byte
    // aligned and outlives `user`.
    let user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let mut s: *mut u16 = std::ptr::null_mut();
    // SAFETY: the SID points into `buf`; `s` receives a LocalAlloc'd string
    // freed below.
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut s) } == 0 {
        return Err(os_error("ConvertSidToStringSidW"));
    }
    // SAFETY: `s` is a NUL-terminated UTF-16 string from the API.
    let text = unsafe {
        let n = (0..).take_while(|&i| *s.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(s, n))
    };
    // SAFETY: allocated by ConvertSidToStringSidW with LocalAlloc.
    unsafe { LocalFree(s.cast()) };
    Ok(text)
}

/// Whether an access token is elevated (UAC "Run as administrator"). Read
/// from the token itself; a failure counts as not elevated.
fn token_elevated(token: HANDLE) -> bool {
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut len = 0u32;
    let size = u32::try_from(std::mem::size_of::<TOKEN_ELEVATION>()).unwrap_or(4);
    // SAFETY: `elevation` is a TOKEN_ELEVATION of exactly `size` bytes.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut elevation).cast(),
            size,
            &mut len,
        )
    };
    ok != 0 && elevation.TokenIsElevated != 0
}

/// The SID of the user this process runs as.
pub fn current_user_sid() -> io::Result<String> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo handle; `token` is a valid
    // out pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(os_error("OpenProcessToken"));
    }
    let token = Handle(token);
    token_user_sid(token.0)
}

fn session_of(pid: u32) -> io::Result<u32> {
    let mut session = 0u32;
    // SAFETY: `session` is a valid out pointer.
    if unsafe { ProcessIdToSessionId(pid, &mut session) } == 0 {
        return Err(os_error("ProcessIdToSessionId"));
    }
    Ok(session)
}

/// The Windows session this process runs in.
pub fn own_session_id() -> io::Result<u32> {
    // SAFETY: no arguments, cannot fail.
    session_of(unsafe { GetCurrentProcessId() })
}

/// Program path, user and Windows session of process `pid`.
fn process_info(pid: u32) -> io::Result<PeerInfo> {
    // SAFETY: plain call; a null result is checked.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        return Err(os_error("OpenProcess"));
    }
    let process = Handle(raw);
    let mut buf = vec![0u16; 32_768];
    let mut len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    // SAFETY: `buf` holds `len` UTF-16 units; `len` receives the length
    // written, without the NUL.
    let ok = unsafe {
        QueryFullProcessImageNameW(process.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
    };
    if ok == 0 {
        return Err(os_error("QueryFullProcessImageNameW"));
    }
    let exe = PathBuf::from(OsString::from_wide(&buf[..len as usize]));
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `process` is open with query rights; `token` is a valid out
    // pointer.
    if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) } == 0 {
        return Err(os_error("OpenProcessToken"));
    }
    let token = Handle(token);
    Ok(PeerInfo {
        pid,
        exe,
        user_sid: token_user_sid(token.0)?,
        session_id: session_of(pid)?,
        elevated: token_elevated(token.0),
    })
}

/// The pipe's access list (design §2.2): deny NETWORK first, then allow
/// SYSTEM and this user. Protected: nothing inherited. Anonymous, other
/// users and AppContainers are not listed and therefore refused; the
/// default mandatory label keeps low-integrity processes out.
pub fn sddl_for(user_sid: &str) -> String {
    format!("D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;{user_sid})")
}

/// A security descriptor from `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
struct Descriptor(PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is heap memory owned by this value, never changed
// after creation and freed once in `drop`; sharing a read-only pointer
// between threads is sound.
unsafe impl Send for Descriptor {}
// SAFETY: as above.
unsafe impl Sync for Descriptor {}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated with LocalAlloc by the conversion; freed once.
        unsafe { LocalFree(self.0) };
    }
}

impl Descriptor {
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let wide: Vec<u16> = std::ffi::OsStr::new(sddl)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated; `sd` receives a LocalAlloc'd
        // descriptor owned by the returned value.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(os_error(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            ));
        }
        Ok(Self(sd))
    }
}

/// The agent's end: one pipe name, up to [`MAX_CONNECTIONS`] instances.
pub struct PipeListener {
    name: String,
    descriptor: Descriptor,
    next: Option<NamedPipeServer>,
}

impl std::fmt::Debug for PipeListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipeListener")
            .field("name", &self.name)
            .finish()
    }
}

fn create(name: &str, descriptor: &Descriptor, first: bool) -> io::Result<NamedPipeServer> {
    let mut attrs = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // SAFETY: `attrs` is a valid SECURITY_ATTRIBUTES whose descriptor is
    // alive for the call (CreateNamedPipeW copies it).
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .max_instances(MAX_CONNECTIONS)
            .create_with_security_attributes_raw(name, (&raw mut attrs).cast())
    }
}

fn is(e: &io::Error, code: u32) -> bool {
    e.raw_os_error() == i32::try_from(code).ok()
}

impl PipeListener {
    /// Creates the pipe. Fails with [`IpcError::NameTaken`] if another
    /// process created it first.
    pub fn bind(name: &str) -> Result<Self, IpcError> {
        let descriptor = Descriptor::from_sddl(&sddl_for(&current_user_sid()?))?;
        let first = create(name, &descriptor, true).map_err(|e| {
            if is(&e, ERROR_ACCESS_DENIED) || is(&e, ERROR_PIPE_BUSY) {
                IpcError::NameTaken
            } else {
                IpcError::Io(e)
            }
        })?;
        Ok(Self {
            name: name.to_owned(),
            descriptor,
            next: Some(first),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Waits for the next connection. The second value says who connected,
    /// or why that could not be found out (then drop the stream). Only
    /// errors of the listener itself are `Err`.
    ///
    /// One instance always stays free and listening, so at most
    /// [`MAX_CONNECTIONS`]` - 1` clients are connected at once: the pipe
    /// object then never disappears, and nobody can create a pipe of the
    /// same name with their own access list between two of our instances
    /// (`first_pipe_instance` only guards the first; IPC security review
    /// L1). The next instance is always created before the current one
    /// may close.
    pub async fn accept(&mut self) -> io::Result<(ServerStream, Result<PeerInfo, IpcError>)> {
        loop {
            let server = match self.next.take() {
                Some(s) => s,
                // Not reached: every path below leaves a free instance.
                None => create(&self.name, &self.descriptor, false)?,
            };
            let connected = server.connect().await;
            match create(&self.name, &self.descriptor, false) {
                Ok(next) => self.next = Some(next),
                // `server` is the last instance there may be: turn this
                // client away and listen on it again, so one stays free.
                // (Dropping it would not free it while the client still
                // holds its end.)
                Err(e) if is(&e, ERROR_PIPE_BUSY) => {
                    if connected.is_ok() {
                        tracing::warn!("local IPC: too many connections; one refused");
                    }
                    server.disconnect()?;
                    self.next = Some(server);
                    continue;
                }
                Err(e) => return Err(e),
            }
            if let Err(e) = connected {
                // The client went away before we saw it.
                tracing::debug!("pipe connect failed: {e}");
                continue;
            }
            let peer = client_pid(&server)
                .and_then(process_info)
                .map_err(|e| IpcError::PeerRejected(format!("cannot identify the client: {e}")));
            return Ok((server, peer));
        }
    }
}

fn client_pid(server: &NamedPipeServer) -> io::Result<u32> {
    let mut pid = 0u32;
    // SAFETY: the handle is valid while `server` lives; `pid` is a valid out
    // pointer.
    if unsafe { GetNamedPipeClientProcessId(server.as_raw_handle(), &mut pid) } == 0 {
        return Err(os_error("GetNamedPipeClientProcessId"));
    }
    Ok(pid)
}

/// The controller's end: opens the agent's pipe and says who serves it.
/// The client's identity level stays at tokio's default (identification
/// only), so the agent cannot act as this user through the pipe.
pub async fn connect(name: &str) -> Result<(ClientStream, PeerInfo), IpcError> {
    let deadline = Instant::now() + BUSY_WAIT;
    let client = loop {
        match ClientOptions::new().open(name) {
            Ok(c) => break c,
            Err(e) if is(&e, ERROR_FILE_NOT_FOUND) => return Err(IpcError::AgentNotRunning),
            Err(e) if is(&e, ERROR_PIPE_BUSY) && Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => return Err(IpcError::Io(e)),
        }
    };
    let mut pid = 0u32;
    // SAFETY: the handle is valid while `client` lives; `pid` is a valid out
    // pointer.
    if unsafe { GetNamedPipeServerProcessId(client.as_raw_handle(), &mut pid) } == 0 {
        return Err(IpcError::PeerRejected(format!(
            "cannot identify the server: {}",
            os_error("GetNamedPipeServerProcessId")
        )));
    }
    let peer = process_info(pid)
        .map_err(|e| IpcError::PeerRejected(format!("cannot identify the server: {e}")))?;
    Ok((client, peer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{read_frame, write_frame};
    use rapport_protocol::v1::{GetStatus, IpcMessage, IpcOk, ipc_message::Body};

    fn unique_name() -> String {
        format!(
            r"\\.\pipe\rapport-ipc-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )
    }

    #[test]
    fn sddl_denies_network_before_allowing() {
        let s = sddl_for("S-1-5-21-1-2-3-1001");
        assert_eq!(
            s,
            "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;S-1-5-21-1-2-3-1001)"
        );
        assert!(Descriptor::from_sddl(&s).is_ok());
    }

    #[test]
    fn this_process_is_identified() {
        let me = process_info(std::process::id()).unwrap();
        assert_eq!(me.user_sid, current_user_sid().unwrap());
        assert!(me.user_sid.starts_with("S-1-"));
        assert_eq!(me.session_id, own_session_id().unwrap());
        assert_eq!(
            std::fs::canonicalize(&me.exe).unwrap(),
            std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap()
        );
    }

    #[tokio::test]
    async fn both_ends_see_each_other_and_exchange_frames() {
        let name = unique_name();
        let mut listener = PipeListener::bind(&name).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, peer) = listener.accept().await.unwrap();
            let peer = peer.unwrap();
            let msg = read_frame(&mut stream).await.unwrap().unwrap();
            write_frame(
                &mut stream,
                &IpcMessage {
                    request_id: msg.request_id,
                    body: Some(Body::Ok(IpcOk {})),
                },
            )
            .await
            .unwrap();
            peer
        });
        let (mut client, agent) = connect(&name).await.unwrap();
        write_frame(
            &mut client,
            &IpcMessage {
                request_id: 5,
                body: Some(Body::GetStatus(GetStatus {})),
            },
        )
        .await
        .unwrap();
        let reply = read_frame(&mut client).await.unwrap().unwrap();
        assert_eq!(reply.request_id, 5);
        let seen_by_agent = server.await.unwrap();
        // Same process on both ends in this test.
        assert_eq!(agent.pid, std::process::id());
        assert_eq!(seen_by_agent.pid, std::process::id());
        assert_eq!(agent.user_sid, seen_by_agent.user_sid);
    }

    #[tokio::test]
    async fn a_taken_name_and_a_missing_agent_are_reported() {
        let name = unique_name();
        let _first = PipeListener::bind(&name).unwrap();
        assert!(matches!(
            PipeListener::bind(&name),
            Err(IpcError::NameTaken)
        ));
        assert!(matches!(
            connect(&unique_name()).await,
            Err(IpcError::AgentNotRunning)
        ));
    }

    #[tokio::test]
    async fn one_instance_stays_free_so_the_name_is_never_released() {
        use tokio::io::AsyncReadExt;
        let name = unique_name();
        let mut listener = PipeListener::bind(&name).unwrap();
        let (kept_tx, mut kept_rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let (s, peer) = listener.accept().await.unwrap();
                assert!(peer.is_ok());
                if kept_tx.send(s).is_err() {
                    break;
                }
            }
        });
        let mut clients = Vec::new();
        for _ in 0..MAX_CONNECTIONS - 1 {
            clients.push(connect(&name).await.unwrap().0);
        }
        let mut kept = Vec::new();
        for _ in 0..MAX_CONNECTIONS - 1 {
            kept.push(kept_rx.recv().await.unwrap());
        }
        // One too many: connected to the free instance, then turned away.
        let (mut extra, _) = connect(&name).await.unwrap();
        let mut b = [0u8; 1];
        assert!(matches!(extra.read(&mut b).await, Ok(0) | Err(_)));
        // With every client gone, the pipe object still exists: nobody can
        // create a first instance of that name.
        drop(kept);
        drop(clients);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(matches!(
            PipeListener::bind(&name),
            Err(IpcError::NameTaken)
        ));
        // And new clients are served again.
        let _c = connect(&name).await.unwrap();
        assert!(kept_rx.recv().await.is_some());
    }
}
