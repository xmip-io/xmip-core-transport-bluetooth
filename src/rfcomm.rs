//! The RFCOMM frame, TS 07.10 as Bluetooth takes it: an address byte naming
//! the data link connection, a control byte, one or two length bytes, the
//! information and a frame check sequence. DLCI 0 is the multiplexer's
//! control channel; a server channel `n` is DLCI `2n` seen from the side
//! that started the multiplexer.
//!
//! The frame check sequence is TS 27.010's CRC-8, codec's: over the address
//! and control bytes of a UIH frame, and the length bytes too of any other.

use codec::crc::CRC_8_TS_27_010;
use transport::error::{Result, protocol_error};

/// The default maximum frame size, N1: what a UIH frame carries unless the
/// parameters were negotiated.
pub const N1: usize = 127;
/// The most a frame can say it carries: the length is fifteen bits.
pub const MAX_FRAME: usize = 32_767;
/// The highest DLCI: six bits, and 62 and 63 are reserved.
const MAX_DLCI: u8 = 61;

/// Address byte: extension bit set, command/response bit set.
const EA_CR: u8 = 0x03;
/// The poll/final bit in the control byte.
const POLL_FINAL: u8 = 0x10;
/// What a frame carries beside its information: the address and control
/// bytes, two length octets at most, and the check sequence.
const OVERHEAD: usize = 5;

/// The control byte's meaning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control {
    /// Set asynchronous balanced mode: open the DLC.
    Sabm,
    /// Unnumbered acknowledgement: the answer to SABM and DISC.
    Ua,
    /// Disconnected mode: the DLC is not, and will not be, open.
    Dm,
    /// Disconnect: close the DLC.
    Disc,
    /// Unnumbered information with header check: the data.
    Uih,
}

impl Control {
    const fn byte(self) -> u8 {
        match self {
            Self::Sabm => 0x2f | POLL_FINAL,
            Self::Ua => 0x63 | POLL_FINAL,
            Self::Dm => 0x0f | POLL_FINAL,
            Self::Disc => 0x43 | POLL_FINAL,
            Self::Uih => 0xef,
        }
    }

    fn from_byte(byte: u8) -> Result<Self> {
        match byte & !POLL_FINAL {
            0x2f => Ok(Self::Sabm),
            0x63 => Ok(Self::Ua),
            0x0f => Ok(Self::Dm),
            0x43 => Ok(Self::Disc),
            0xef => Ok(Self::Uih),
            other => Err(protocol_error(format!(
                "a control byte RFCOMM does not use: {other:#04x}"
            ))),
        }
    }
}

/// One frame on one DLCI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub dlci: u8,
    pub control: Control,
    pub information: Vec<u8>,
}

impl Frame {
    /// A frame, refusing a DLCI the six bits do not name and more
    /// information than the length can say.
    ///
    /// # Errors
    /// A DLCI over [`MAX_DLCI`], or information over [`MAX_FRAME`].
    pub fn new(dlci: u8, control: Control, information: &[u8]) -> Result<Self> {
        framed(dlci, information)?;
        Ok(Self {
            dlci,
            control,
            information: information.to_vec(),
        })
    }

    /// A frame with no information: SABM, UA, DM, DISC.
    ///
    /// # Errors
    /// A DLCI over [`MAX_DLCI`].
    pub fn command(dlci: u8, control: Control) -> Result<Self> {
        Self::new(dlci, control, &[])
    }

    /// The frame as the L2CAP channel carries it.
    ///
    /// # Errors
    /// Information over [`MAX_FRAME`], which [`Frame::new`] refuses: a frame
    /// built around it.
    pub fn encode(&self) -> Result<Vec<u8>> {
        written(self.dlci, self.control, &self.information)
    }

    /// Exactly one frame, its check sequence checked.
    ///
    /// # Errors
    /// A frame cut off, a control byte RFCOMM does not use, a length the
    /// bytes do not match, or a check sequence that does not check.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let (dlci, control, information) = decoded(bytes)?;
        Ok(Self {
            dlci,
            control,
            information: information.to_vec(),
        })
    }
}

/// The DLCI, control and information of exactly one frame, its check
/// sequence checked as [`Frame::decode`] checks it, the information borrowed
/// from `bytes`: what a frame that is read and not kept is.
///
/// # Errors
/// A frame cut off, a control byte RFCOMM does not use, a length the bytes
/// do not match, a check sequence that does not check, or a DLCI over
/// [`MAX_DLCI`].
pub fn decoded(bytes: &[u8]) -> Result<(u8, Control, &[u8])> {
    let cut = || protocol_error("a frame cut off before its check sequence");
    let Some((&opening, after)) = bytes.split_first_chunk::<2>() else {
        return Err(cut());
    };
    let [address, byte] = opening;
    let control = Control::from_byte(byte)?;
    let (&first, after) = after.split_first().ok_or_else(cut)?;
    let (length, at) = if first & 1 != 0 {
        (usize::from(first >> 1), 3)
    } else {
        let &second = after.first().ok_or_else(cut)?;
        (usize::from(first >> 1) | (usize::from(second) << 7), 4)
    };
    let (head, rest) = bytes.split_at_checked(at).ok_or_else(cut)?;
    let (information, rest) = rest.split_at_checked(length).ok_or_else(cut)?;
    let check = match *rest {
        [check] => check,
        [] => return Err(cut()),
        _ => return Err(protocol_error("bytes after the check sequence")),
    };
    let checked = if control == Control::Uih {
        opening.as_slice()
    } else {
        head
    };
    if CRC_8_TS_27_010.checksum(checked) != check {
        return Err(protocol_error("a check sequence that does not check"));
    }
    let dlci = address >> 2;
    framed(dlci, information)?;
    Ok((dlci, control, information))
}

/// `information` on `dlci` as the L2CAP channel carries it, checked as
/// [`Frame::new`] checks it and written once: a frame that is sent is not
/// kept, so no [`Frame`] holds a copy of what it carries.
///
/// # Errors
/// A DLCI over [`MAX_DLCI`], or information over [`MAX_FRAME`].
pub fn encoded(dlci: u8, control: Control, information: &[u8]) -> Result<Vec<u8>> {
    framed(dlci, information)?;
    written(dlci, control, information)
}

/// Whether `dlci` and `information` make a frame: [`Frame::new`]'s checks.
fn framed(dlci: u8, information: &[u8]) -> Result<()> {
    if dlci > MAX_DLCI {
        return Err(protocol_error("a DLCI over 61"));
    }
    if information.len() > MAX_FRAME {
        return Err(protocol_error("more than one RFCOMM frame can say"));
    }
    Ok(())
}

/// The frame as the L2CAP channel carries it, written into one buffer: the
/// address and control bytes, the length, the information and the check
/// sequence.
fn written(dlci: u8, control: Control, information: &[u8]) -> Result<Vec<u8>> {
    let length = u16::try_from(information.len())
        .ok()
        .and_then(|length| length.checked_mul(2))
        .ok_or_else(|| protocol_error("more than one RFCOMM frame can say"))?;
    let opening = [(dlci << 2) | EA_CR, control.byte()];
    let mut frame = Vec::with_capacity(information.len().saturating_add(OVERHEAD));
    frame.extend_from_slice(&opening);
    // The length shifted past its extension bit, least significant octet
    // first: one octet, the bit set, where seven bits hold it.
    match length.to_le_bytes() {
        [low, 0] => frame.push(low | 1),
        both => frame.extend_from_slice(&both),
    }
    let checked = if control == Control::Uih {
        opening.as_slice()
    } else {
        frame.as_slice()
    };
    let check = CRC_8_TS_27_010.checksum(checked);
    frame.extend_from_slice(information);
    frame.push(check);
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    fn encoded(frame: &Frame) -> Vec<u8> {
        frame.encode().expect("encoded")
    }

    #[test]
    fn a_sabm_on_the_control_channel_is_the_four_bytes_the_specification_shows() {
        let sabm = Frame::command(0, Control::Sabm).expect("frame");
        assert_eq!(encoded(&sabm), [0x03, 0x3f, 0x01, 0x1c]);
        let ua = Frame::command(0, Control::Ua).expect("frame");
        assert_eq!(encoded(&ua), [0x03, 0x73, 0x01, 0xd7]);
        assert_eq!(Frame::decode(&encoded(&sabm)).expect("decode"), sabm);
    }

    #[test]
    fn a_uih_frame_checks_only_its_address_and_control() {
        let uih = Frame::new(2, Control::Uih, b"data").expect("frame");
        let bytes = encoded(&uih);
        assert_eq!(bytes.first_chunk(), Some(&[0x0b, 0xef, 0x09]));
        assert_eq!(bytes.last(), Some(&CRC_8_TS_27_010.checksum(&[0x0b, 0xef])));
        assert_eq!(Frame::decode(&bytes).expect("decode"), uih);
        let long = Frame::new(2, Control::Uih, &[7; 300]).expect("frame");
        let bytes = encoded(&long);
        assert_eq!(
            &bytes[2..4],
            &[0x58, 0x02],
            "two length bytes: 300 = 44 + 2 * 128"
        );
        assert_eq!(Frame::decode(&bytes).expect("decode"), long);
    }

    #[test]
    fn what_is_not_a_frame_is_refused() {
        let bytes = encoded(&Frame::new(4, Control::Uih, b"x").expect("frame"));
        assert_matches!(Frame::decode(&bytes[..2]), Err(_), "cut off");
        let mut bad = bytes.clone();
        bad[1] = 0x00;
        assert_matches!(Frame::decode(&bad), Err(_), "control byte");
        let mut bad = bytes.clone();
        if let Some(last) = bad.last_mut() {
            *last ^= 1;
        }
        assert_matches!(Frame::decode(&bad), Err(_), "check sequence");
        let mut trailing = bytes;
        trailing.push(0);
        assert_matches!(Frame::decode(&trailing), Err(_), "bytes after");
        assert_matches!(Frame::command(62, Control::Sabm), Err(_), "reserved DLCI");
        assert_matches!(Frame::new(2, Control::Uih, &vec![0; MAX_FRAME + 1]), Err(_));
        let built = Frame {
            dlci: 2,
            control: Control::Uih,
            information: vec![0; MAX_FRAME + 1],
        };
        assert_matches!(built.encode(), Err(_), "a frame built around new");
    }
}
