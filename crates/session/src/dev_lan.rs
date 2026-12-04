//! Stage-1 LAN pairing (`dev-lan` feature): the controller connects to the
//! agent's TCP port, proves it knows the one-time code the agent printed,
//! and the two exchange SDP. Replaced by signaling + PAKE in stage 2.
//!
//! Safety properties, even for a development tool:
//! * without the code nobody on the LAN can connect (constant-time compare,
//!   one attempt per run: the agent stops listening after the first try);
//! * the SDP carries the DTLS fingerprints, which both sides verify after
//!   connecting;
//! * the feature is off by default and never part of a release build.
//!
//! Wire format: frames of `u32` big-endian length + bytes, at most 64 KiB.
//! Controller -> agent: `MAGIC`, code, offer SDP.
//! Agent -> controller: `"A"` + answer SDP, or `"E"` + reason.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::time::Duration;
use subtle::ConstantTimeEq;

pub const DEFAULT_PORT: u16 = 47_600;
const MAGIC: &[u8] = b"rapport-dev-lan/1";
const MAX_FRAME: usize = 64 * 1024;
const CODE_LEN: usize = 8;
/// Unambiguous characters (no 0/O, 1/I), as for temporary passwords.
const ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
/// Error text the agent sends for a wrong code; the controller turns it into
/// `ErrorKind::PermissionDenied` so the UI can say so in the user's language.
const WRONG_CODE: &[u8] = b"wrong pairing code";
const IO_TIMEOUT: Duration = Duration::from_secs(20);

/// A fresh one-time pairing code.
pub fn new_code() -> std::io::Result<String> {
    let mut raw = [0u8; CODE_LEN];
    getrandom::fill(&mut raw).map_err(|e| std::io::Error::other(e.to_string()))?;
    // 256 is a multiple of 32, so `% 32` is unbiased.
    Ok(raw
        .iter()
        .map(|b| char::from(ALPHABET[usize::from(*b) % ALPHABET.len()]))
        .collect())
}

fn normalize(code: &str) -> String {
    code.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_ascii_uppercase()
}

fn write_frame(s: &mut TcpStream, data: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(data.len()).map_err(|_| std::io::Error::other("frame too large"))?;
    s.write_all(&len.to_be_bytes())?;
    s.write_all(data)
}

fn read_frame(s: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(std::io::Error::other("frame too large"));
    }
    let mut buf = vec![0u8; len];
    s.read_exact(&mut buf)?;
    Ok(buf)
}

fn utf8(v: Vec<u8>) -> std::io::Result<String> {
    String::from_utf8(v).map_err(|_| std::io::Error::other("not UTF-8"))
}

/// Agent: accepts exactly one pairing attempt. `answer` turns the offer SDP
/// into the answer SDP. Returns the offer on success.
pub fn agent_accept(
    listener: &TcpListener,
    code: &str,
    answer: impl FnOnce(&str) -> Result<String, String>,
) -> std::io::Result<String> {
    let (mut s, peer) = listener.accept()?;
    s.set_read_timeout(Some(IO_TIMEOUT))?;
    s.set_write_timeout(Some(IO_TIMEOUT))?;
    let magic = read_frame(&mut s)?;
    if magic != MAGIC {
        let _ = write_frame(&mut s, b"Eprotocol mismatch");
        return Err(std::io::Error::other(format!(
            "{peer}: not a rapport dev-lan client"
        )));
    }
    let got = normalize(&utf8(read_frame(&mut s)?)?);
    let offer = utf8(read_frame(&mut s)?)?;
    let want = normalize(code);
    if !bool::from(got.as_bytes().ct_eq(want.as_bytes())) {
        let _ = write_frame(&mut s, &[b"E", WRONG_CODE].concat());
        return Err(std::io::Error::other(format!("{peer}: wrong pairing code")));
    }
    match answer(&offer) {
        Ok(a) => {
            let mut msg = b"A".to_vec();
            msg.extend_from_slice(a.as_bytes());
            write_frame(&mut s, &msg)?;
            Ok(offer)
        }
        Err(e) => {
            let _ = write_frame(&mut s, format!("E{e}").as_bytes());
            Err(std::io::Error::other(e))
        }
    }
}

/// Controller: pairs with the agent at `addr`, returns the answer SDP.
pub fn controller_pair(
    addr: impl ToSocketAddrs,
    code: &str,
    offer: &str,
) -> std::io::Result<String> {
    let addr = addr
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| std::io::Error::other("no address"))?;
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
    s.set_read_timeout(Some(IO_TIMEOUT))?;
    s.set_write_timeout(Some(IO_TIMEOUT))?;
    write_frame(&mut s, MAGIC)?;
    write_frame(&mut s, code.as_bytes())?;
    write_frame(&mut s, offer.as_bytes())?;
    let reply = read_frame(&mut s)?;
    match reply.split_first() {
        Some((b'A', rest)) => utf8(rest.to_vec()),
        Some((b'E', rest)) if rest == WRONG_CODE => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "wrong pairing code",
        )),
        Some((b'E', rest)) => Err(std::io::Error::other(
            String::from_utf8_lossy(rest).into_owned(),
        )),
        _ => Err(std::io::Error::other("malformed reply")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_use_the_alphabet() {
        let c = new_code().unwrap();
        assert_eq!(c.len(), CODE_LEN);
        assert!(c.bytes().all(|b| ALPHABET.contains(&b)));
        assert_ne!(new_code().unwrap(), c);
    }

    fn agent_thread(
        code: &'static str,
    ) -> (
        std::net::SocketAddr,
        std::thread::JoinHandle<std::io::Result<String>>,
    ) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            agent_accept(&l, code, |offer| Ok(format!("answer to {offer}")))
        });
        (addr, h)
    }

    #[test]
    fn pairing_with_the_right_code() {
        let (addr, h) = agent_thread("ABCD2345");
        // Codes are case- and separator-insensitive.
        let answer = controller_pair(addr, "abcd-2345", "OFFER").unwrap();
        assert_eq!(answer, "answer to OFFER");
        assert_eq!(h.join().unwrap().unwrap(), "OFFER");
    }

    #[test]
    fn wrong_code_is_refused() {
        let (addr, h) = agent_thread("ABCD2345");
        let e = controller_pair(addr, "ABCD2346", "OFFER").unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(h.join().unwrap().is_err());
    }

    #[test]
    fn non_rapport_clients_are_refused() {
        let (addr, h) = agent_thread("ABCD2345");
        let mut s = TcpStream::connect(addr).unwrap();
        write_frame(&mut s, b"GET / HTTP/1.1").unwrap();
        assert!(read_frame(&mut s).unwrap().starts_with(b"E"));
        assert!(h.join().unwrap().is_err());
    }
}
