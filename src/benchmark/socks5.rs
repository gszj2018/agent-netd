//! Minimal no-authentication CONNECT handshake, independent of the proxy's TCP backends.

use std::io::{self, Read, Write};

use crate::{
    destination::Destination,
    socks5::{
        address::{MAX_ADDRESS_LEN, decode_address, encode_address},
        reply::Reply,
    },
};

#[cfg(test)]
#[path = "../unit_tests/benchmark/socks5_tests.rs"]
mod tests;

pub(super) fn handshake(stream: &mut (impl Read + Write), target: &Destination) -> io::Result<()> {
    stream.write_all(&[5, 1, 0])?;
    let mut method = [0; 2];
    stream.read_exact(&mut method)?;
    if method != [5, 0] {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "expected SOCKS5 NO AUTH"));
    }

    let mut message = [0; 3 + MAX_ADDRESS_LEN];
    message[..3].copy_from_slice(&[5, 1, 0]);
    let length = encode_address(&target.host, target.port.get(), &mut message[3..]);
    stream.write_all(&message[..3 + length])?;

    let mut header = [0; 4];
    stream.read_exact(&mut header)?;
    let [5, code, 0, atyp] = header else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SOCKS5 reply header",
        ));
    };
    if Reply::from_byte(code) != Some(Reply::Succeeded) {
        return Err(io::Error::other(format!(
            "SOCKS5 CONNECT failed with reply code {code}"
        )));
    }

    // The first benchmark bytes may arrive in the same packet as the bound address.
    message[0] = atyp;
    let (start, length) = match atyp {
        1 => (1, 4),
        4 => (1, 16),
        3 => {
            stream.read_exact(&mut message[1..2])?;
            (2, usize::from(message[1]))
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SOCKS5 address type",
            ));
        }
    };
    let end = start + length + 2;
    stream.read_exact(&mut message[start..end])?;
    if decode_address(&message[..end]).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SOCKS5 bound address",
        ));
    }
    Ok(())
}
