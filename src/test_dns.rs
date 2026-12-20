//! Loopback listeners for tests that exercise both DNS transports.

use std::net::{SocketAddr, TcpListener, UdpSocket};

pub fn bind(local: &str) -> (SocketAddr, UdpSocket, TcpListener) {
    // An ephemeral TCP port can already be in use by a UDP socket. Keep
    // both sockets bound once a pair succeeds, even during test setup.
    for _ in 0..16 {
        let tcp = TcpListener::bind(local).unwrap();
        let addr = tcp.local_addr().unwrap();
        match UdpSocket::bind(addr) {
            Ok(udp) => return (addr, udp, tcp),
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(err) => panic!("bind UDP on {addr}: {err}"),
        }
    }
    panic!("could not reserve a shared UDP and TCP port on {local}");
}

pub fn bind_tokio(local: &str) -> (SocketAddr, tokio::net::UdpSocket, tokio::net::TcpListener) {
    let (addr, udp, tcp) = bind(local);
    udp.set_nonblocking(true).unwrap();
    tcp.set_nonblocking(true).unwrap();
    (
        addr,
        tokio::net::UdpSocket::from_std(udp).unwrap(),
        tokio::net::TcpListener::from_std(tcp).unwrap(),
    )
}
