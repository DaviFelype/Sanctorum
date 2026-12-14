use std::net::{TcpListener, TcpStream, UdpSocket};

fn bad_network() {
    // ruleid: rust-no-network
    let _ = TcpListener::bind("127.0.0.1:8080");
    // ruleid: rust-no-network
    let _ = TcpStream::connect("127.0.0.1:8080");
    // ruleid: rust-no-network
    let _ = UdpSocket::bind("127.0.0.1:8080");
}

fn good_offline() {
    // ok: rust-no-network
    let _addr = "offline";
}
