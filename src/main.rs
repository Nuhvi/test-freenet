use std::net::UdpSocket;
use std::time::Duration;

fn main() -> std::io::Result<()> {
    // gw1.freenet.org
    let gateway: std::net::SocketAddr = "5.9.111.215:31337".parse().unwrap();
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(Duration::from_secs(5)))?;

    // Simplest possible UDP message: just some bytes.
    let msg = b"hello freenet gateway";
    let n = sock.send_to(msg, gateway)?;
    println!("sent {} bytes to {}", n, gateway);

    let mut buf = [0u8; 1500];
    match sock.recv_from(&mut buf) {
        Ok((n, from)) => {
            println!("received {} bytes from {}", n, from);
            println!(
                "hex: {}",
                buf[..n].iter().map(|b| format!("{:02x}", b)).collect::<String>()
            );
            println!("ascii: {:?}", String::from_utf8_lossy(&buf[..n]));
        }
        Err(e) => {
            println!("no response: {e}");
        }
    }
    Ok(())
}
