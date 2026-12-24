//! DTLS 1.2 (RFC 6347) and DTLS 1.3 (RFC 9147) over a blocking `std::net::UdpSocket`.
//!
//! The DTLS state machine, record layer and key schedule are dimpl 0.9.0 (pinned, unmodified, see
//! `UPSTREAM.md`). This crate only moves datagrams between the socket and the engine, enforces certificate
//! pinning, and turns every engine event into an explicit result. There is no DTLS logic here.
//!
//! Crypto: the engine currently runs on dimpl's built-in RustCrypto provider, not on NextSSL algorithm
//! crates. That makes this crate a protocol wrapper, not NextSSL crypto (see `UPSTREAM.md`).
//!
//! Peer authentication: dimpl does no PKI validation. This wrapper requires the caller to pin the exact
//! peer leaf certificate (DER); a handshake that presents any other certificate, or none, fails.

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub use dimpl;

/// Largest UDP datagram we accept from the socket.
const MAX_DATAGRAM: usize = 65_535;
/// Initial size of the engine output buffer; grown on `BufferTooSmall`.
const OUT_BUF: usize = 2048;
/// Upper bound for the engine output buffer (one UDP datagram).
const MAX_OUT_BUF: usize = 65_535;

/// The DTLS version an endpoint speaks. No auto-negotiation: both sides must choose the same one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    /// DTLS 1.2, RFC 6347.
    Dtls12,
    /// DTLS 1.3, RFC 9147.
    Dtls13,
}

/// The local certificate (DER) and its private key (PKCS#8 DER, ECDSA P-256 or P-384).
#[derive(Clone)]
pub struct Identity {
    pub certificate_der: Vec<u8>,
    pub private_key_pkcs8_der: Vec<u8>,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("certificate_der", &self.certificate_der.len())
            .field("private_key_pkcs8_der", &"<redacted>")
            .finish()
    }
}

/// Every failure is explicit; nothing is retried or downgraded silently.
#[derive(Debug)]
pub enum Error {
    /// An argument was empty or out of range.
    InvalidArgument(&'static str),
    /// Socket I/O failed.
    Io(io::Error),
    /// The DTLS engine reported an error (handshake, record, alert, config).
    Dtls(dimpl::Error),
    /// The peer presented a certificate that is not the pinned one.
    PeerCertificateMismatch,
    /// The handshake finished without the peer presenting a certificate.
    PeerCertificateMissing,
    /// The deadline passed before the operation finished.
    Timeout,
    /// The peer closed the connection (close_notify).
    Closed,
    /// `send`/`recv` before the handshake completed.
    NotConnected,
    /// The engine accepted fewer bytes than given (the record would not fit).
    ShortWrite { accepted: usize, given: usize },
    /// The engine asked for an output buffer larger than one UDP datagram.
    OutputTooLarge(usize),
    /// The engine produced an event this wrapper does not know (only possible after a dimpl upgrade).
    UnknownEngineOutput,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidArgument(s) => write!(f, "invalid argument: {s}"),
            Error::Io(e) => write!(f, "udp i/o: {e}"),
            Error::Dtls(e) => write!(f, "dtls: {e}"),
            Error::PeerCertificateMismatch => {
                write!(f, "peer certificate does not match the pinned one")
            }
            Error::PeerCertificateMissing => write!(f, "peer presented no certificate"),
            Error::Timeout => write!(f, "timed out"),
            Error::Closed => write!(f, "peer closed the connection"),
            Error::NotConnected => write!(f, "handshake not complete"),
            Error::ShortWrite { accepted, given } => {
                write!(f, "engine accepted {accepted} of {given} bytes")
            }
            Error::OutputTooLarge(n) => write!(f, "engine needs a {n}-byte output buffer"),
            Error::UnknownEngineOutput => write!(f, "unknown dtls engine output"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<dimpl::Error> for Error {
    fn from(e: dimpl::Error) -> Self {
        Error::Dtls(e)
    }
}

/// One DTLS association over one UDP socket and one peer address.
pub struct Endpoint {
    dtls: dimpl::Dtls,
    socket: UdpSocket,
    /// Client: fixed. Server: learned from the first datagram, then fixed.
    peer: Option<SocketAddr>,
    pinned_peer_cert: Vec<u8>,
    peer_cert_ok: bool,
    connected: bool,
    closed: bool,
    next_timer: Option<Instant>,
    inbox: VecDeque<Vec<u8>>,
    out_buf: Vec<u8>,
    in_buf: Vec<u8>,
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint")
            .field("peer", &self.peer)
            .field("connected", &self.connected)
            .field("closed", &self.closed)
            .finish()
    }
}

fn config() -> Result<Arc<dimpl::Config>, Error> {
    let cfg = dimpl::Config::builder()
        .with_crypto_provider(dimpl::crypto::rust_crypto::default_provider())
        .build()?;
    Ok(Arc::new(cfg))
}

impl Endpoint {
    /// A client that will handshake with `peer`. `pinned_peer_cert_der` is the server's exact leaf certificate.
    pub fn client(
        socket: UdpSocket,
        peer: SocketAddr,
        version: Version,
        identity: Identity,
        pinned_peer_cert_der: Vec<u8>,
    ) -> Result<Self, Error> {
        let mut ep = Self::new(socket, Some(peer), version, identity, pinned_peer_cert_der)?;
        ep.dtls.set_active(true);
        Ok(ep)
    }

    /// A server that accepts the first peer that sends it a datagram. `pinned_peer_cert_der` is the client's
    /// exact leaf certificate (DTLS here is always mutually authenticated).
    pub fn server(
        socket: UdpSocket,
        version: Version,
        identity: Identity,
        pinned_peer_cert_der: Vec<u8>,
    ) -> Result<Self, Error> {
        let mut ep = Self::new(socket, None, version, identity, pinned_peer_cert_der)?;
        ep.dtls.set_active(false);
        Ok(ep)
    }

    fn new(
        socket: UdpSocket,
        peer: Option<SocketAddr>,
        version: Version,
        identity: Identity,
        pinned_peer_cert_der: Vec<u8>,
    ) -> Result<Self, Error> {
        if identity.certificate_der.is_empty() {
            return Err(Error::InvalidArgument("empty certificate"));
        }
        if identity.private_key_pkcs8_der.is_empty() {
            return Err(Error::InvalidArgument("empty private key"));
        }
        if pinned_peer_cert_der.is_empty() {
            return Err(Error::InvalidArgument("empty pinned peer certificate"));
        }
        let cert = dimpl::DtlsCertificate {
            certificate: identity.certificate_der,
            private_key: identity.private_key_pkcs8_der,
        };
        let now = Instant::now();
        let cfg = config()?;
        let dtls = match version {
            Version::Dtls12 => dimpl::Dtls::new_12(cfg, cert, now),
            Version::Dtls13 => dimpl::Dtls::new_13(cfg, cert, now),
        };
        Ok(Endpoint {
            dtls,
            socket,
            peer,
            pinned_peer_cert: pinned_peer_cert_der,
            peer_cert_ok: false,
            connected: false,
            closed: false,
            next_timer: None,
            inbox: VecDeque::new(),
            out_buf: vec![0u8; OUT_BUF],
            in_buf: vec![0u8; MAX_DATAGRAM],
        })
    }

    /// The peer address (a server learns it from the first datagram).
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer
    }

    /// True once the handshake completed and the pinned peer certificate was seen.
    pub fn is_connected(&self) -> bool {
        self.connected && self.peer_cert_ok
    }

    /// Run the handshake until it completes or `timeout` passes.
    pub fn handshake(&mut self, timeout: Duration) -> Result<(), Error> {
        let deadline = Instant::now() + timeout;
        self.dtls.handle_timeout(Instant::now())?;
        loop {
            self.drain()?;
            if self.connected {
                return if self.peer_cert_ok {
                    Ok(())
                } else {
                    Err(Error::PeerCertificateMissing)
                };
            }
            if self.closed {
                return Err(Error::Closed);
            }
            self.wait_once(deadline)?;
        }
    }

    /// Send one application record.
    pub fn send(&mut self, data: &[u8]) -> Result<(), Error> {
        if !self.is_connected() {
            return Err(Error::NotConnected);
        }
        if self.closed {
            return Err(Error::Closed);
        }
        if data.is_empty() {
            return Err(Error::InvalidArgument("empty application data"));
        }
        let accepted = self.dtls.send_application_data(data)?;
        if accepted != data.len() {
            return Err(Error::ShortWrite {
                accepted,
                given: data.len(),
            });
        }
        self.drain()
    }

    /// Receive one application record, waiting at most `timeout`.
    pub fn recv(&mut self, timeout: Duration) -> Result<Vec<u8>, Error> {
        if !self.is_connected() {
            return Err(Error::NotConnected);
        }
        let deadline = Instant::now() + timeout;
        loop {
            self.drain()?;
            if let Some(d) = self.inbox.pop_front() {
                return Ok(d);
            }
            if self.closed {
                return Err(Error::Closed);
            }
            self.wait_once(deadline)?;
        }
    }

    /// Wait for one datagram or the next engine timer, whichever is first; `Timeout` past `deadline`.
    fn wait_once(&mut self, deadline: Instant) -> Result<(), Error> {
        let now = Instant::now();
        if now >= deadline {
            return Err(Error::Timeout);
        }
        let until = match self.next_timer {
            Some(t) if t < deadline => t,
            _ => deadline,
        };
        if until <= now {
            self.dtls.handle_timeout(now)?;
            return Ok(());
        }
        // set_read_timeout rejects a zero duration; the wait is at least 1 ms.
        let wait = (until - now).max(Duration::from_millis(1));
        self.socket.set_read_timeout(Some(wait))?;
        match self.socket.recv_from(&mut self.in_buf) {
            Ok((n, from)) => {
                match self.peer {
                    None => self.peer = Some(from),
                    // Datagrams from any other address are not part of this association: drop them.
                    Some(p) if p != from => return Ok(()),
                    Some(_) => {}
                }
                self.dtls.handle_packet(&self.in_buf[..n])?;
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                let now = Instant::now();
                if self.next_timer.is_some_and(|t| t <= now) {
                    self.dtls.handle_timeout(now)?;
                }
            }
            // Windows reports an earlier ICMP port-unreachable as ConnectionReset on the next recv; the
            // association itself is still governed by the engine's retransmission timers.
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
            Err(e) => return Err(Error::Io(e)),
        }
        Ok(())
    }

    /// Poll the engine until it reports its next timer, sending packets and collecting events.
    fn drain(&mut self) -> Result<(), Error> {
        loop {
            let mut grow_to = None;
            match self.dtls.poll_output(&mut self.out_buf) {
                dimpl::Output::Packet(p) => {
                    let peer = self
                        .peer
                        .ok_or(Error::InvalidArgument("no peer address yet"))?;
                    let sent = self.socket.send_to(p, peer)?;
                    if sent != p.len() {
                        return Err(Error::Io(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "partial udp datagram",
                        )));
                    }
                }
                dimpl::Output::BufferTooSmall { needed } => grow_to = Some(needed),
                dimpl::Output::Timeout(t) => {
                    self.next_timer = Some(t);
                    return Ok(());
                }
                dimpl::Output::Connected => self.connected = true,
                dimpl::Output::PeerCert(der) => {
                    if der != self.pinned_peer_cert.as_slice() {
                        return Err(Error::PeerCertificateMismatch);
                    }
                    self.peer_cert_ok = true;
                }
                // DTLS-SRTP keying material is not used by this wrapper.
                dimpl::Output::KeyingMaterial(..) => {}
                dimpl::Output::ApplicationData(d) => self.inbox.push_back(d.to_vec()),
                dimpl::Output::CloseNotify => self.closed = true,
                // `Output` is #[non_exhaustive]; dimpl =0.9.0 has no other variant. A new one after an upgrade
                // must be handled here, never ignored.
                _ => return Err(Error::UnknownEngineOutput),
            }
            if let Some(needed) = grow_to {
                if needed > MAX_OUT_BUF || needed <= self.out_buf.len() {
                    return Err(Error::OutputTooLarge(needed));
                }
                self.out_buf.resize(needed, 0);
            }
        }
    }
}
