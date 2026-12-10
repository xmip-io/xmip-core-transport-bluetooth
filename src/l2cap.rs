//! Xmip's own L2CAP on an ACL link: the basic frame — a little-endian
//! length, a channel identifier and the payload — and the signaling on
//! channel 1 that opens and closes a connection-oriented channel to a
//! protocol's PSM. RFCOMM listens on PSM 3.
//!
//! Over a radio (`transport::line::Line`) it is a channel both ways
//! (`channel`): the one a
//! client opens through the signaling ([`Opened`]), and the one a [`Server`]
//! answers a peer's opening of ([`Served`]). The in-process radio runs the
//! same [`Server`] as it is spoken to (`radio`).

mod channel;
mod server;

pub use channel::{Opened, Served};
pub use server::{Handled, Server};

use transport::error::{Result, protocol_error};

/// The signaling channel every ACL link has.
pub const SIGNALING: u16 = 0x0001;
/// The PSM RFCOMM listens on.
pub const RFCOMM_PSM: u16 = 0x0003;
/// The first dynamically allocated channel identifier.
pub const FIRST_DYNAMIC: u16 = 0x0040;
/// The most a basic frame carries: the length is sixteen bits.
pub const MAX_PAYLOAD: usize = 65_535;

/// The connection was opened.
pub const SUCCESS: u16 = 0;
/// Nobody listens on that PSM.
pub const PSM_NOT_SUPPORTED: u16 = 2;

/// A basic frame's length and channel, and a signal's code, identifier and
/// length: four bytes each.
const HEADER: usize = 4;

const CONNECTION_REQUEST: u8 = 0x02;
const CONNECTION_RESPONSE: u8 = 0x03;
const DISCONNECTION_REQUEST: u8 = 0x06;
const DISCONNECTION_RESPONSE: u8 = 0x07;

/// One basic frame on one channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub cid: u16,
    pub payload: Vec<u8>,
}

impl Frame {
    /// A frame, refusing the null identifier and more than the length says.
    ///
    /// # Errors
    /// Channel 0, or a payload over [`MAX_PAYLOAD`].
    pub fn new(cid: u16, payload: &[u8]) -> Result<Self> {
        framed(cid, payload)?;
        Ok(Self {
            cid,
            payload: payload.to_vec(),
        })
    }

    /// The frame as the link carries it.
    ///
    /// # Errors
    /// A payload over [`MAX_PAYLOAD`], which [`Frame::new`] refuses: a frame
    /// built around it.
    pub fn encode(&self) -> Result<Vec<u8>> {
        written(self.cid, &self.payload)
    }

    /// Exactly one frame.
    ///
    /// # Errors
    /// A frame cut off inside its header, or a length the bytes do not match.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let (cid, payload) = decoded(bytes)?;
        Ok(Self {
            cid,
            payload: payload.to_vec(),
        })
    }
}

/// The channel and payload of exactly one frame, checked as
/// [`Frame::decode`] checks it, the payload borrowed from `bytes`: what a
/// frame that is read and not kept is.
///
/// # Errors
/// A frame cut off inside its header, a length the bytes do not match, or
/// channel 0.
pub fn decoded(bytes: &[u8]) -> Result<(u16, &[u8])> {
    let Some((&[length_low, length_high, cid_low, cid_high], payload)) =
        bytes.split_first_chunk::<HEADER>()
    else {
        return Err(protocol_error("a frame cut off inside its header"));
    };
    let length = usize::from(u16::from_le_bytes([length_low, length_high]));
    if payload.len() != length {
        return Err(protocol_error(format!(
            "a length of {length} over {} bytes",
            payload.len()
        )));
    }
    let cid = u16::from_le_bytes([cid_low, cid_high]);
    framed(cid, payload)?;
    Ok((cid, payload))
}

/// `payload` on channel `cid` as the link carries it, checked as
/// [`Frame::new`] checks it and written once: a frame that is sent is not
/// kept, so no [`Frame`] holds a copy of what it carries.
///
/// # Errors
/// Channel 0, or a payload over [`MAX_PAYLOAD`].
pub fn encoded(cid: u16, payload: &[u8]) -> Result<Vec<u8>> {
    framed(cid, payload)?;
    written(cid, payload)
}

/// Whether `cid` and `payload` make a frame: [`Frame::new`]'s checks.
fn framed(cid: u16, payload: &[u8]) -> Result<()> {
    if cid == 0 {
        return Err(protocol_error("the null channel identifier"));
    }
    if payload.len() > MAX_PAYLOAD {
        return Err(protocol_error("more than one L2CAP basic frame carries"));
    }
    Ok(())
}

/// The frame as the link carries it: its length, its channel, its payload.
fn written(cid: u16, payload: &[u8]) -> Result<Vec<u8>> {
    let length = u16::try_from(payload.len())
        .map_err(|e| protocol_error(format!("more than one L2CAP basic frame carries: {e}")))?;
    Ok([&length.to_le_bytes()[..], &cid.to_le_bytes(), payload].concat())
}

/// A command on the signaling channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signal {
    /// Open a channel to `psm`; `source` is the requester's identifier for it.
    ConnectionRequest {
        identifier: u8,
        psm: u16,
        source: u16,
    },
    /// The channel is open at `destination` on the responder — or not, per
    /// `result`.
    ConnectionResponse {
        identifier: u8,
        destination: u16,
        source: u16,
        result: u16,
    },
    DisconnectionRequest {
        identifier: u8,
        destination: u16,
        source: u16,
    },
    DisconnectionResponse {
        identifier: u8,
        destination: u16,
        source: u16,
    },
}

impl Signal {
    /// The command as channel 1 carries it: code, identifier, length, data.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let (code, identifier, words): (u8, u8, Vec<u16>) = match *self {
            Self::ConnectionRequest {
                identifier,
                psm,
                source,
            } => (CONNECTION_REQUEST, identifier, vec![psm, source]),
            Self::ConnectionResponse {
                identifier,
                destination,
                source,
                result,
            } => (
                CONNECTION_RESPONSE,
                identifier,
                vec![destination, source, result, 0],
            ),
            Self::DisconnectionRequest {
                identifier,
                destination,
                source,
            } => (DISCONNECTION_REQUEST, identifier, vec![destination, source]),
            Self::DisconnectionResponse {
                identifier,
                destination,
                source,
            } => (
                DISCONNECTION_RESPONSE,
                identifier,
                vec![destination, source],
            ),
        };
        let data: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a signal carries at most four words, eight bytes"
        )]
        let length = data.len() as u16;
        [&[code, identifier][..], &length.to_le_bytes(), &data].concat()
    }

    /// The command at the start of a signaling payload.
    ///
    /// # Errors
    /// A code this crate does not signal, or data shorter than the code needs.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let Some((&[code, identifier, _, _], data)) = bytes.split_first_chunk::<HEADER>() else {
            return Err(protocol_error("a signal cut off inside its header"));
        };
        let (pairs, _) = data.as_chunks::<2>();
        let word = |at: usize| -> Result<u16> {
            pairs
                .get(at)
                .map(|&pair| u16::from_le_bytes(pair))
                .ok_or_else(|| protocol_error("a signal shorter than its code needs"))
        };
        match code {
            CONNECTION_REQUEST => Ok(Self::ConnectionRequest {
                identifier,
                psm: word(0)?,
                source: word(1)?,
            }),
            CONNECTION_RESPONSE => Ok(Self::ConnectionResponse {
                identifier,
                destination: word(0)?,
                source: word(1)?,
                result: word(2)?,
            }),
            DISCONNECTION_REQUEST => Ok(Self::DisconnectionRequest {
                identifier,
                destination: word(0)?,
                source: word(1)?,
            }),
            DISCONNECTION_RESPONSE => Ok(Self::DisconnectionResponse {
                identifier,
                destination: word(0)?,
                source: word(1)?,
            }),
            other => Err(protocol_error(format!(
                "a signaling code this crate does not carry: {other:#04x}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn a_basic_frame_is_length_channel_and_payload_little_endian() {
        let frame = Frame::new(0x0040, b"hello").expect("frame");
        let bytes = frame.encode().expect("encoded");
        assert_eq!(bytes.first_chunk(), Some(&[5, 0, 0x40, 0]));
        assert_eq!(Frame::decode(&bytes).expect("decode"), frame);
        assert_matches!(Frame::decode(&bytes[..3]), Err(_), "cut off");
        assert_matches!(Frame::decode(&bytes[..8]), Err(_), "length mismatch");
        assert_matches!(Frame::new(0, b""), Err(_), "null identifier");
        assert_matches!(Frame::new(1, &vec![0; MAX_PAYLOAD + 1]), Err(_));
        assert_matches!(Frame::new(1, &vec![0; MAX_PAYLOAD]), Ok(_));
        let built = Frame {
            cid: 1,
            payload: vec![0; MAX_PAYLOAD + 1],
        };
        assert_matches!(built.encode(), Err(_), "a frame built around new");
    }

    #[test]
    fn every_signal_reads_back_as_it_was_written() {
        let signals = [
            Signal::ConnectionRequest {
                identifier: 1,
                psm: RFCOMM_PSM,
                source: 0x0040,
            },
            Signal::ConnectionResponse {
                identifier: 1,
                destination: 0x0041,
                source: 0x0040,
                result: SUCCESS,
            },
            Signal::DisconnectionRequest {
                identifier: 2,
                destination: 0x0041,
                source: 0x0040,
            },
            Signal::DisconnectionResponse {
                identifier: 2,
                destination: 0x0041,
                source: 0x0040,
            },
        ];
        for signal in signals {
            let bytes = signal.encode();
            assert_eq!(Signal::decode(&bytes).expect("decode"), signal);
            assert_matches!(
                Signal::decode(&bytes[..5]),
                Err(_),
                "cut inside the first word"
            );
        }
        assert_eq!(
            Signal::ConnectionRequest {
                identifier: 1,
                psm: 3,
                source: 0x40
            }
            .encode(),
            [0x02, 0x01, 0x04, 0x00, 0x03, 0x00, 0x40, 0x00]
        );
        assert_matches!(Signal::decode(&[0x01, 0, 0, 0]), Err(_), "command reject");
        assert_matches!(Signal::decode(&[0x02]), Err(_), "cut off");
    }
}
