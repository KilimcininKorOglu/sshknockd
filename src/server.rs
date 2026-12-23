use crate::config::{AddressFamily, Config, Protocol};
use crate::firewall::{CommandRunner, Firewall, SystemCommandRunner};
use crate::knock::{KnockOutcome, KnockPacket, KnockTracker};
use crate::logger::AuditLogger;
use crate::rate_limit::TokenBucketLimiter;
use anyhow::{Context, Result};
use socket2::{Domain, Protocol as SocketProtocol, Socket, Type};
use std::collections::HashMap;
use std::io::{ErrorKind, Read};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

/// Length of the header of an ICMP or ICMPv6 echo message.
const ICMP_HEADER_LEN: usize = 8;

/// Longest IPv4 header, which a raw IPv4 socket delivers ahead of the message.
const MAX_IPV4_HEADER_LEN: usize = 60;

/// Upper bound for ICMP packets read in one poll, so traffic that is not an echo
/// request is skipped quickly but cannot hold up the other listeners.
const MAX_ICMP_READS_PER_POLL: usize = 64;

/// Upper bound for accepted TCP connections that have not sent a knock yet.
///
/// Each one holds a file descriptor. The bound stays well below the usual limit
/// of 1024, so the daemon can still start `ipset` while the set is full.
const MAX_PENDING_TCP: usize = 256;

#[derive(Debug)]
struct PendingTcp {
    port: u16,
    stream: TcpStream,
    addr: SocketAddr,
    deadline: Instant,
}

#[derive(Debug, Default)]
struct Listeners {
    udp: Vec<(u16, UdpSocket)>,
    tcp: Vec<(u16, TcpListener)>,
    icmp: Option<UdpSocket>,
}

#[derive(Debug)]
struct PollState {
    pending_tcp: Vec<PendingTcp>,
    buffer: Vec<u8>,
}

impl PollState {
    /// Sizes the shared receive buffer for the longest headers, the maximum
    /// payload, and one extra byte, so an oversized payload is still classified
    /// as such.
    fn new(max_payload_size: usize) -> Self {
        let overhead = MAX_IPV4_HEADER_LEN + ICMP_HEADER_LEN + 1;
        Self {
            pending_tcp: Vec::new(),
            buffer: vec![0_u8; max_payload_size.saturating_add(overhead)],
        }
    }
}

#[derive(Debug)]
pub struct Server {
    config: Config,
    tracker: KnockTracker,
    firewall: Firewall,
    logger: AuditLogger,
    source_limiter: TokenBucketLimiter<IpAddr>,
    packet_telemetry_limiter: TokenBucketLimiter<&'static str>,
    banned_sources: HashMap<IpAddr, Instant>,
}

impl Server {
    /// Creates a server from validated configuration.
    ///
    /// # Errors
    ///
    /// Returns an error when firewall configuration is invalid.
    pub fn new(config: Config) -> Result<Self> {
        let tracker = KnockTracker::new(
            config.knock.sequence.clone(),
            Duration::from_secs(config.sequence_window),
            Duration::from_secs(config.partial_state_timeout),
            config.max_partial_states,
            config.max_payload_size,
        );
        let firewall = Firewall::new(
            config.ipset_name.clone(),
            config.ban_ipset_name.clone(),
            config.ip_timeout,
            config.ban_timeout,
            config.firewall_backend.clone(),
            config.address_family.clone(),
        )?;
        let logger = AuditLogger::new(Path::new(&config.log_file))?;
        let source_burst = config.invalid_burst_limit;
        let source_refill = config.invalid_refill_per_minute;
        Ok(Self {
            config,
            tracker,
            firewall,
            logger,
            source_limiter: TokenBucketLimiter::new(
                source_burst,
                source_refill,
                Duration::from_secs(60),
            ),
            packet_telemetry_limiter: TokenBucketLimiter::new(
                source_burst.saturating_mul(10),
                source_refill.saturating_mul(10),
                Duration::from_secs(60),
            ),
            banned_sources: HashMap::new(),
        })
    }

    /// Runs knock listeners for the configured TCP, UDP, and ICMP sequence steps.
    ///
    /// # Errors
    ///
    /// Returns an error when sockets cannot bind or firewall commands fail.
    pub fn run(mut self) -> Result<()> {
        let runner = SystemCommandRunner;
        self.logger.log("daemon_start", "sshknockd starting")?;
        if let Err(error) = self.firewall.preflight(&runner) {
            self.logger
                .log("firewall_preflight_failed", &format!("error={error}"))?;
            return Err(error);
        }
        self.logger.log("firewall_preflight", "completed")?;
        let listeners = self.bind_listeners()?;
        let mut state = PollState::new(self.config.max_payload_size);
        loop {
            self.poll_once(&listeners, &mut state, &runner)?;
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn bind_listeners(&self) -> Result<Listeners> {
        let mut listeners = Listeners::default();
        for step in &self.config.knock.sequence {
            match step.protocol {
                Protocol::Udp => {
                    listeners.udp.push(self.bind_udp_socket(step.port)?);
                    self.logger.log("bind_udp", "status=bound")?;
                }
                Protocol::Tcp => {
                    listeners.tcp.push(self.bind_tcp_listener(step.port)?);
                    self.logger.log("bind_tcp", "status=bound")?;
                }
                Protocol::Icmp if listeners.icmp.is_none() => {
                    listeners.icmp = Some(Self::bind_icmp_socket(&self.config.address_family)?);
                    self.logger.log("bind_icmp", "enabled")?;
                }
                Protocol::Icmp => {}
            }
        }
        Ok(listeners)
    }

    fn bind_udp_socket(&self, port: Option<u16>) -> Result<(u16, UdpSocket)> {
        let port = port.context("validated udp step has port")?;
        let socket = UdpSocket::bind((self.config.listen.as_str(), port))
            .with_context(|| format!("failed to bind UDP knock port {port}"))?;
        socket
            .set_nonblocking(true)
            .context("failed to configure UDP socket")?;
        Ok((port, socket))
    }

    fn bind_tcp_listener(&self, port: Option<u16>) -> Result<(u16, TcpListener)> {
        let port = port.context("validated tcp step has port")?;
        let listener = TcpListener::bind((self.config.listen.as_str(), port))
            .with_context(|| format!("failed to bind TCP knock port {port}"))?;
        listener
            .set_nonblocking(true)
            .context("failed to configure TCP listener")?;
        Ok((port, listener))
    }

    /// Polls every listener once without blocking.
    fn poll_once<R: CommandRunner>(
        &mut self,
        listeners: &Listeners,
        state: &mut PollState,
        runner: &R,
    ) -> Result<()> {
        self.poll_udp(&listeners.udp, &mut state.buffer, runner)?;
        let now = Instant::now();
        self.accept_tcp(&listeners.tcp, &mut state.pending_tcp, now)?;
        self.read_pending_tcp(state, now, runner)?;
        if let Some(socket) = &listeners.icmp {
            self.poll_icmp(socket, &mut state.buffer, runner)?;
        }
        Ok(())
    }

    fn poll_udp<R: CommandRunner>(
        &mut self,
        sockets: &[(u16, UdpSocket)],
        buffer: &mut [u8],
        runner: &R,
    ) -> Result<()> {
        for (port, socket) in sockets {
            match socket.recv_from(buffer) {
                Ok((size, addr)) => {
                    self.process_packet(addr, Protocol::Udp, Some(*port), size, runner)?;
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn accept_tcp(
        &mut self,
        listeners: &[(u16, TcpListener)],
        pending_tcp: &mut Vec<PendingTcp>,
        now: Instant,
    ) -> Result<()> {
        let deadline = now + Duration::from_secs(self.config.partial_state_timeout);
        let limit = self.config.max_partial_states.min(MAX_PENDING_TCP);
        for (port, listener) in listeners {
            for _ in 0..limit {
                match accept_nonblocking(listener) {
                    Ok((stream, addr)) => {
                        // Connections are kept in arrival order. The oldest one
                        // had the most time to send its knock, so it yields.
                        if pending_tcp.len() >= limit {
                            pending_tcp.remove(0);
                        }
                        pending_tcp.push(PendingTcp {
                            port: *port,
                            stream,
                            addr,
                            deadline,
                        });
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                    Err(error) => {
                        self.log_accept_failure(&error, now)?;
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    /// Reports an accept failure without ending the daemon, because clients can
    /// cause one. The entry is rate-limited, because it can repeat on every poll.
    fn log_accept_failure(&mut self, error: &std::io::Error, now: Instant) -> Result<()> {
        if !self
            .packet_telemetry_limiter
            .allow("tcp_accept_failed", now)
        {
            return Ok(());
        }
        self.logger
            .log("tcp_accept_failed", &format!("error={error}"))
    }

    fn read_pending_tcp<R: CommandRunner>(
        &mut self,
        state: &mut PollState,
        now: Instant,
        runner: &R,
    ) -> Result<()> {
        let mut index = 0;
        while index < state.pending_tcp.len() {
            let pending = &mut state.pending_tcp[index];
            // A client can make its own read fail, for example with a reset. That
            // is a knock without a payload, so it is rejected and rate-limited
            // like any other invalid knock instead of ending the daemon.
            let received =
                read_tcp_knock(&mut pending.stream, &mut state.buffer).unwrap_or(Some(0));
            match received {
                Some(size) => {
                    let (port, addr) = (pending.port, pending.addr);
                    state.pending_tcp.remove(index);
                    self.process_packet(addr, Protocol::Tcp, Some(port), size, runner)?;
                }
                None if now >= pending.deadline => {
                    state.pending_tcp.remove(index);
                }
                None => index += 1,
            }
        }
        Ok(())
    }

    fn poll_icmp<R: CommandRunner>(
        &mut self,
        socket: &UdpSocket,
        buffer: &mut [u8],
        runner: &R,
    ) -> Result<()> {
        for _ in 0..MAX_ICMP_READS_PER_POLL {
            let (size, addr) = match socket.recv_from(buffer) {
                Ok(received) => received,
                Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(error) => return Err(error.into()),
            };
            let payload_size = icmp_echo_payload_size(&buffer[..size], &self.config.address_family);
            if let Some(payload_size) = payload_size {
                return self.process_packet(addr, Protocol::Icmp, None, payload_size, runner);
            }
        }
        Ok(())
    }

    /// Opens a raw ICMP socket, because a datagram ICMP socket receives only the
    /// replies to its own requests. The `UdpSocket` wrapper only provides
    /// `recv_from`; no UDP traffic is involved.
    fn bind_icmp_socket(address_family: &AddressFamily) -> Result<UdpSocket> {
        let (domain, protocol) = match address_family {
            AddressFamily::Ipv4 => (Domain::IPV4, SocketProtocol::ICMPV4),
            AddressFamily::Ipv6 => (Domain::IPV6, SocketProtocol::ICMPV6),
        };
        let socket = Socket::new(domain, Type::RAW, Some(protocol))
            .context("failed to create ICMP raw socket")?;
        socket
            .set_nonblocking(true)
            .context("failed to configure ICMP raw socket")?;
        Ok(socket.into())
    }

    fn expire_banned_sources(&mut self, now: Instant) {
        self.banned_sources
            .retain(|_, expires_at| *expires_at > now);
    }

    fn is_source_banned(&mut self, source_ip: IpAddr, now: Instant) -> bool {
        self.expire_banned_sources(now);
        self.banned_sources.contains_key(&source_ip)
    }

    fn remember_banned_source(&mut self, source_ip: IpAddr, now: Instant) {
        // Reclaim expired entries first, then bound the map by the same limit
        // used for partial states so a spoofed-source flood cannot grow it
        // without limit. An already-tracked source is always refreshed.
        self.expire_banned_sources(now);
        if self.banned_sources.len() >= self.config.max_partial_states
            && !self.banned_sources.contains_key(&source_ip)
        {
            return;
        }
        let expires_at = now + Duration::from_secs(self.config.ban_timeout);
        self.banned_sources.insert(source_ip, expires_at);
    }

    fn packet_telemetry_enabled(&self) -> bool {
        self.config.log_level.eq_ignore_ascii_case("debug")
            || self.config.log_level.eq_ignore_ascii_case("trace")
    }

    fn redacted_outcome(outcome: &KnockOutcome) -> &'static str {
        match outcome {
            KnockOutcome::Accepted => "accepted",
            KnockOutcome::Progress { .. } => "progress",
            KnockOutcome::Rejected => "rejected",
            KnockOutcome::Oversized => "oversized",
        }
    }

    fn log_packet_telemetry(
        &mut self,
        source_ip: IpAddr,
        outcome: &KnockOutcome,
        now: Instant,
    ) -> Result<()> {
        if !self.packet_telemetry_enabled() || !self.packet_telemetry_limiter.allow("packet", now) {
            return Ok(());
        }
        self.logger.log(
            "packet_seen",
            &format!("source_ip={source_ip} observed=true"),
        )?;
        self.logger.log(
            "knock_outcome",
            &format!(
                "source_ip={source_ip} outcome={}",
                Self::redacted_outcome(outcome)
            ),
        )?;
        Ok(())
    }

    fn process_packet<R: CommandRunner>(
        &mut self,
        addr: SocketAddr,
        protocol: Protocol,
        port: Option<u16>,
        payload_size: usize,
        runner: &R,
    ) -> Result<()> {
        let source_ip: IpAddr = addr.ip();
        let now = Instant::now();
        if self.is_source_banned(source_ip, now) {
            return Ok(());
        }
        let outcome = self.tracker.process(
            KnockPacket {
                source_ip,
                protocol: protocol.clone(),
                port,
                payload_size,
            },
            now,
        );
        if matches!(outcome, KnockOutcome::Rejected | KnockOutcome::Oversized)
            && !self.source_limiter.allow(source_ip, now)
        {
            return self.ban_source(source_ip, now, runner);
        }
        self.log_packet_telemetry(source_ip, &outcome, now)?;
        if outcome == KnockOutcome::Accepted {
            self.allow_source(source_ip, runner)?;
        }
        Ok(())
    }

    fn ban_source<R: CommandRunner>(
        &mut self,
        source_ip: IpAddr,
        now: Instant,
        runner: &R,
    ) -> Result<()> {
        // Record the in-memory ban first so the daemon still short-circuits
        // this source even if the kernel ban set cannot accept the entry.
        self.remember_banned_source(source_ip, now);
        match self.firewall.ban_ip(runner, source_ip) {
            Ok(()) => self.logger.log(
                "rate_limit_ban",
                &format!(
                    "source_ip={source_ip} ban_timeout_seconds={}",
                    self.config.ban_timeout
                ),
            ),
            // Banning is a defense-in-depth optimization: the source is
            // already rate-limited and tracked in memory. A full or failing
            // ban set must not crash the daemon (fail-open on the ban path).
            Err(error) => self.logger.log(
                "firewall_ban_failed",
                &format!("source_ip={source_ip} error={error}"),
            ),
        }
    }

    fn allow_source<R: CommandRunner>(&self, source_ip: IpAddr, runner: &R) -> Result<()> {
        if let Err(error) = self.firewall.add_ip(runner, source_ip) {
            self.logger.log(
                "firewall_allow_failed",
                &format!("source_ip={source_ip} error={error}"),
            )?;
            return Err(error);
        }
        self.logger.log(
            "ssh_allow",
            &format!(
                "source_ip={source_ip} allow_timeout_seconds={}",
                self.config.ip_timeout
            ),
        )
    }
}

/// Returns the payload size of an ICMP echo request, or `None` for any other packet.
///
/// A raw IPv4 socket delivers the IP header, whose length varies, ahead of the
/// ICMP message. A raw IPv6 socket delivers only the ICMPv6 message. Both also
/// receive replies, errors, and neighbor discovery, which are not knocks.
fn icmp_echo_payload_size(packet: &[u8], address_family: &AddressFamily) -> Option<usize> {
    let (ip_header_len, echo_request) = match address_family {
        AddressFamily::Ipv4 => (usize::from(packet.first()? & 0x0f) * 4, 8),
        AddressFamily::Ipv6 => (0, 128),
    };
    let message = packet.get(ip_header_len..)?;
    if *message.first()? != echo_request {
        return None;
    }
    message.len().checked_sub(ICMP_HEADER_LEN)
}

fn accept_nonblocking(listener: &TcpListener) -> std::io::Result<(TcpStream, SocketAddr)> {
    let (stream, addr) = listener.accept()?;
    stream.set_nonblocking(true)?;
    Ok((stream, addr))
}

/// Performs one non-blocking read of a TCP knock payload.
///
/// The stream must already be in non-blocking mode. Returns `Ok(None)` when no
/// data is available yet, so the caller can poll again without blocking.
///
/// # Errors
///
/// Returns an error when the read fails for a reason other than would-block.
pub fn read_tcp_knock(
    stream: &mut std::net::TcpStream,
    buffer: &mut [u8],
) -> std::io::Result<Option<usize>> {
    match stream.read(buffer) {
        Ok(size) => Ok(Some(size)),
        Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AddressFamily, FirewallBackend, KnockSection, KnockStep};
    use crate::firewall::{CommandSpec, CommandStatus};
    use std::cell::RefCell;
    use std::fs;
    use std::io::Write;

    fn test_server(ban_timeout: u64) -> Result<Server> {
        let (server, _log_file) = test_server_with_log_level("info", ban_timeout)?;
        Ok(server)
    }

    fn test_server_with_log_level(
        log_level: &str,
        ban_timeout: u64,
    ) -> Result<(Server, tempfile::NamedTempFile)> {
        let log_file = tempfile::NamedTempFile::new()?;
        let config = Config {
            listen: "127.0.0.1".to_string(),
            ssh_port: 22,
            ipset_name: "ssh_allow".to_string(),
            firewall_backend: FirewallBackend::Iptables,
            address_family: AddressFamily::Ipv4,
            sequence_window: 5,
            ip_timeout: 10,
            partial_state_timeout: 10,
            max_partial_states: 4096,
            max_payload_size: 512,
            log_level: log_level.to_string(),
            log_file: log_file.path().to_string_lossy().into_owned(),
            invalid_burst_limit: 1,
            invalid_refill_per_minute: 1,
            ban_timeout,
            ban_ipset_name: "ssh_ban".to_string(),
            knock: KnockSection {
                sequence: vec![
                    KnockStep {
                        protocol: Protocol::Tcp,
                        port: Some(7001),
                        size: 1,
                    },
                    KnockStep {
                        protocol: Protocol::Udp,
                        port: Some(7002),
                        size: 2,
                    },
                    KnockStep {
                        protocol: Protocol::Tcp,
                        port: Some(7003),
                        size: 3,
                    },
                ],
            },
        };

        Ok((Server::new(config)?, log_file))
    }

    #[derive(Debug, Default)]
    struct RecordingRunner {
        commands: RefCell<Vec<CommandSpec>>,
    }

    impl CommandRunner for RecordingRunner {
        fn run_status(&self, spec: &CommandSpec) -> Result<CommandStatus> {
            self.commands.borrow_mut().push(spec.clone());
            Ok(CommandStatus {
                success: true,
                code: Some(0),
                diagnostics: String::new(),
            })
        }
    }

    fn process_partial_knock(server: &mut Server, source_ip: &str) -> Result<()> {
        let addr = SocketAddr::new(source_ip.parse()?, 12_345);
        let runner = SystemCommandRunner;
        server.process_packet(addr, Protocol::Tcp, Some(7001), 1, &runner)
    }

    fn process_oversized_knock(
        server: &mut Server,
        runner: &RecordingRunner,
        source_ip: &str,
    ) -> Result<()> {
        let addr = SocketAddr::new(source_ip.parse()?, 12_345);
        server.process_packet(addr, Protocol::Tcp, Some(7001), 513, runner)
    }

    fn count_packet_telemetry(content: &str) -> usize {
        content
            .lines()
            .filter(|line| {
                line.contains("event=packet_seen") || line.contains("event=knock_outcome")
            })
            .count()
    }

    #[test]
    fn accepts_complete_knock_sequence_because_valid_runtime_flow_must_open_ssh_and_audit()
    -> Result<()> {
        let (mut server, log_file) = test_server_with_log_level("info", 2)?;
        let runner = RecordingRunner::default();
        let source_ip = "192.0.2.30";
        let addr = SocketAddr::new(source_ip.parse()?, 12_345);

        server.process_packet(addr, Protocol::Tcp, Some(7001), 1, &runner)?;
        server.process_packet(addr, Protocol::Udp, Some(7002), 2, &runner)?;
        server.process_packet(addr, Protocol::Tcp, Some(7003), 3, &runner)?;

        let commands = runner.commands.borrow();
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0].program, "ipset");
        assert_eq!(
            commands[0].args,
            vec![
                "add".to_string(),
                "ssh_allow".to_string(),
                source_ip.to_string(),
                "timeout".to_string(),
                "10".to_string(),
                "-exist".to_string(),
            ]
        );

        let content = fs::read_to_string(log_file.path())?;
        assert!(content.contains("event=ssh_allow"));
        assert!(content.contains("source_ip=192.0.2.30"));
        Ok(())
    }

    #[test]
    fn info_suppresses_packet_telemetry_because_default_logs_must_not_be_high_volume() -> Result<()>
    {
        let (mut server, log_file) = test_server_with_log_level("info", 2)?;

        process_partial_knock(&mut server, "192.0.2.10")?;

        let content = fs::read_to_string(log_file.path())?;
        assert!(!content.contains("event=packet_seen"));
        assert!(!content.contains("event=knock_outcome"));
        Ok(())
    }

    #[test]
    fn debug_writes_packet_telemetry_because_verbose_logs_need_packet_observability() -> Result<()>
    {
        let (mut server, log_file) = test_server_with_log_level("debug", 2)?;

        process_partial_knock(&mut server, "192.0.2.11")?;

        let content = fs::read_to_string(log_file.path())?;
        assert!(content.contains("event=packet_seen"));
        assert!(content.contains("event=knock_outcome"));
        assert!(content.contains("outcome=progress"));
        assert!(!content.contains("protocol="));
        assert!(!content.contains("port=7001"));
        assert!(!content.contains("size=1"));
        assert!(!content.contains("next_step"));
        assert!(!content.contains("Progress {"));
        Ok(())
    }

    #[test]
    fn trace_writes_packet_telemetry_because_trace_uses_the_verbose_packet_path() -> Result<()> {
        let (mut server, log_file) = test_server_with_log_level("trace", 2)?;

        process_partial_knock(&mut server, "192.0.2.12")?;

        let content = fs::read_to_string(log_file.path())?;
        assert!(content.contains("event=packet_seen"));
        assert!(content.contains("event=knock_outcome"));
        Ok(())
    }

    #[test]
    fn debug_packet_telemetry_is_bounded_because_packet_logs_must_not_grow_unbounded() -> Result<()>
    {
        let (mut server, log_file) = test_server_with_log_level("debug", 2)?;

        for offset in 0..12 {
            process_partial_knock(&mut server, &format!("192.0.2.{}", 20 + offset))?;
        }

        let content = fs::read_to_string(log_file.path())?;
        assert_eq!(count_packet_telemetry(&content), 20);
        Ok(())
    }

    #[test]
    fn does_not_ban_unrelated_sources_when_aggregate_invalid_traffic_is_high_because_bans_are_per_source()
    -> Result<()> {
        let mut server = test_server(2)?;
        let runner = RecordingRunner::default();

        for offset in 1..=12 {
            process_oversized_knock(&mut server, &runner, &format!("192.0.2.{offset}"))?;
        }

        assert!(server.banned_sources.is_empty());
        assert!(runner.commands.borrow().is_empty());
        Ok(())
    }

    #[test]
    fn bans_source_after_its_own_invalid_limit_is_exceeded_because_rate_limits_are_per_source()
    -> Result<()> {
        let mut server = test_server(2)?;
        let runner = RecordingRunner::default();
        let source_ip = "192.0.2.20";

        process_oversized_knock(&mut server, &runner, source_ip)?;
        process_oversized_knock(&mut server, &runner, source_ip)?;

        let parsed_source_ip = source_ip.parse()?;
        let commands = runner.commands.borrow();
        assert!(server.banned_sources.contains_key(&parsed_source_ip));
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0].program, "ipset");
        assert_eq!(
            commands[0].args,
            vec![
                "add".to_string(),
                "ssh_ban".to_string(),
                source_ip.to_string(),
                "timeout".to_string(),
                "2".to_string(),
                "-exist".to_string(),
            ]
        );
        Ok(())
    }

    #[test]
    fn keeps_source_banned_before_timeout_because_rate_limit_bans_must_fail_closed() -> Result<()> {
        let mut server = test_server(2)?;
        let source_ip = "192.0.2.10".parse()?;
        let now = Instant::now();

        server.remember_banned_source(source_ip, now);

        assert!(server.is_source_banned(source_ip, now + Duration::from_secs(1)));
        Ok(())
    }

    #[test]
    fn expires_source_ban_at_timeout_because_configured_ban_duration_is_finite() -> Result<()> {
        let mut server = test_server(2)?;
        let source_ip = "192.0.2.10".parse()?;
        let now = Instant::now();

        server.remember_banned_source(source_ip, now);

        assert!(!server.is_source_banned(source_ip, now + Duration::from_secs(2)));
        Ok(())
    }

    #[test]
    fn removes_expired_source_ban_because_stale_memory_must_not_extend_ipset_timeout() -> Result<()>
    {
        let mut server = test_server(2)?;
        let source_ip = "192.0.2.10".parse()?;
        let now = Instant::now();

        server.remember_banned_source(source_ip, now);
        server.expire_banned_sources(now + Duration::from_secs(2));

        assert!(!server.banned_sources.contains_key(&source_ip));
        Ok(())
    }

    /// Binds loopback listeners on free ports and labels them with the
    /// configured knock ports, so a test needs no fixed port.
    fn loopback_tcp_listeners(ports: &[u16]) -> Result<(Listeners, Vec<SocketAddr>)> {
        let mut listeners = Listeners::default();
        let mut addrs = Vec::new();
        for port in ports {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            listener.set_nonblocking(true)?;
            addrs.push(listener.local_addr()?);
            listeners.tcp.push((*port, listener));
        }
        Ok((listeners, addrs))
    }

    fn poll_for(
        server: &mut Server,
        listeners: &Listeners,
        state: &mut PollState,
        runner: &RecordingRunner,
    ) -> Result<()> {
        for _ in 0..20 {
            server.poll_once(listeners, state, runner)?;
            thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    }

    /// Connects, waits until the daemon holds the connection, then resets it.
    fn connect_and_reset(
        addr: SocketAddr,
        server: &mut Server,
        listeners: &Listeners,
        state: &mut PollState,
        runner: &RecordingRunner,
    ) -> Result<()> {
        let client = Socket::from(TcpStream::connect(addr)?);
        poll_for(server, listeners, state, runner)?;
        client.set_linger(Some(Duration::ZERO))?;
        drop(client);
        poll_for(server, listeners, state, runner)
    }

    #[test]
    fn keeps_polling_after_tcp_reset_because_one_client_must_not_stop_the_daemon() -> Result<()> {
        let mut server = test_server(2)?;
        let runner = RecordingRunner::default();
        let (listeners, addrs) = loopback_tcp_listeners(&[7001])?;
        let mut state = PollState::new(server.config.max_payload_size);

        connect_and_reset(addrs[0], &mut server, &listeners, &mut state, &runner)?;

        assert!(state.pending_tcp.is_empty());
        assert!(server.tracker.is_empty());
        assert!(runner.commands.borrow().is_empty());

        let mut client = TcpStream::connect(addrs[0])?;
        client.write_all(b"a")?;
        poll_for(&mut server, &listeners, &mut state, &runner)?;
        assert_eq!(server.tracker.len(), 1);
        Ok(())
    }

    #[test]
    fn bans_source_that_keeps_resetting_because_resets_are_failed_knocks() -> Result<()> {
        let mut server = test_server(2)?;
        let runner = RecordingRunner::default();
        let (listeners, addrs) = loopback_tcp_listeners(&[7001])?;
        let mut state = PollState::new(server.config.max_payload_size);

        for _ in 0..2 {
            connect_and_reset(addrs[0], &mut server, &listeners, &mut state, &runner)?;
        }

        let commands = runner.commands.borrow();
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0].args[..2], ["add", "ssh_ban"]);
        assert!(server.tracker.is_empty());
        Ok(())
    }

    #[test]
    fn admits_knock_while_idle_connections_fill_the_limit_because_idle_clients_must_not_block_access()
    -> Result<()> {
        let mut server = test_server(2)?;
        server.config.max_partial_states = 2;
        let runner = RecordingRunner::default();
        let (listeners, addrs) = loopback_tcp_listeners(&[7001])?;
        let mut state = PollState::new(server.config.max_payload_size);

        let idle_clients = (0..3)
            .map(|_| TcpStream::connect(addrs[0]))
            .collect::<std::io::Result<Vec<_>>>()?;
        poll_for(&mut server, &listeners, &mut state, &runner)?;
        let mut client = TcpStream::connect(addrs[0])?;
        client.write_all(b"a")?;
        poll_for(&mut server, &listeners, &mut state, &runner)?;

        assert_eq!(server.tracker.len(), 1);
        assert!(state.pending_tcp.len() <= 2);
        drop(idle_clients);
        Ok(())
    }

    /// Builds an ICMP message with an 8-byte header (RFC 792, RFC 4443).
    fn icmp_message(message_type: u8, payload_size: usize) -> Vec<u8> {
        let mut message = vec![0_u8; ICMP_HEADER_LEN + payload_size];
        message[0] = message_type;
        message
    }

    /// Prepends an IPv4 header of the given length in 32-bit words (RFC 791).
    fn ipv4_packet(header_words: u8, message: &[u8]) -> Vec<u8> {
        let mut packet = vec![0_u8; usize::from(header_words) * 4];
        packet[0] = 0x40 | header_words;
        packet.extend_from_slice(message);
        packet
    }

    #[test]
    fn measures_echo_request_payload_because_operators_configure_the_ping_size() {
        let ipv4 = AddressFamily::Ipv4;
        let ipv6 = AddressFamily::Ipv6;

        let plain = ipv4_packet(5, &icmp_message(8, 100));
        let with_options = ipv4_packet(15, &icmp_message(8, 100));
        assert_eq!(icmp_echo_payload_size(&plain, &ipv4), Some(100));
        assert_eq!(icmp_echo_payload_size(&with_options, &ipv4), Some(100));
        assert_eq!(
            icmp_echo_payload_size(&icmp_message(128, 100), &ipv6),
            Some(100)
        );
    }

    #[test]
    fn ignores_other_icmp_types_because_network_control_traffic_must_not_ban_its_sender() {
        for message_type in [0, 3, 11] {
            let packet = ipv4_packet(5, &icmp_message(message_type, 100));
            assert_eq!(icmp_echo_payload_size(&packet, &AddressFamily::Ipv4), None);
        }
        for message_type in [1, 129, 135, 136] {
            let packet = icmp_message(message_type, 100);
            assert_eq!(icmp_echo_payload_size(&packet, &AddressFamily::Ipv6), None);
        }
    }

    #[test]
    fn ignores_truncated_icmp_because_raw_packets_come_from_untrusted_hosts() {
        let packet = ipv4_packet(5, &icmp_message(8, 0));
        for length in 0..packet.len() {
            assert_eq!(
                icmp_echo_payload_size(&packet[..length], &AddressFamily::Ipv4),
                None
            );
        }
        let message = icmp_message(128, 0);
        for length in 0..message.len() {
            assert_eq!(
                icmp_echo_payload_size(&message[..length], &AddressFamily::Ipv6),
                None
            );
        }
    }

    #[derive(Debug, Default)]
    struct FailingBanRunner;

    impl CommandRunner for FailingBanRunner {
        fn run_status(&self, _spec: &CommandSpec) -> Result<CommandStatus> {
            Ok(CommandStatus {
                success: false,
                code: Some(1),
                diagnostics: "ipset add failed: set is full".to_string(),
            })
        }
    }

    #[test]
    fn caps_banned_sources_map_because_a_spoofed_flood_must_not_exhaust_memory() -> Result<()> {
        let mut server = test_server(60)?;
        let cap = server.config.max_partial_states;
        let now = Instant::now();

        // Insert more distinct sources than the cap within the ban window.
        for index in 0..(cap as u32 + 500) {
            let source_ip = IpAddr::V4(std::net::Ipv4Addr::from(index));
            server.remember_banned_source(source_ip, now);
        }

        assert_eq!(server.banned_sources.len(), cap);
        Ok(())
    }

    #[test]
    fn keeps_running_when_ban_ipset_add_fails_because_a_full_ban_set_must_not_crash_the_daemon()
    -> Result<()> {
        let (mut server, log_file) = test_server_with_log_level("info", 2)?;
        let runner = FailingBanRunner;
        let source_ip = "192.0.2.40";
        let parsed_source_ip = source_ip.parse()?;
        let addr = SocketAddr::new(parsed_source_ip, 12_345);

        // First oversized knock consumes the single invalid token; the second
        // exceeds the per-source limit and triggers the (failing) ban.
        server.process_packet(addr, Protocol::Tcp, Some(7001), 513, &runner)?;
        let result = server.process_packet(addr, Protocol::Tcp, Some(7001), 513, &runner);

        assert!(
            result.is_ok(),
            "a failing ban_ip must not propagate an error that crashes the daemon"
        );
        assert!(server.banned_sources.contains_key(&parsed_source_ip));
        let content = fs::read_to_string(log_file.path())?;
        assert!(content.contains("event=firewall_ban_failed"));
        Ok(())
    }
}
