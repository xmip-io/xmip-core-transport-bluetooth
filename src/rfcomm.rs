//! The RFCOMM frame, TS 07.10 as Bluetooth takes it: an address byte naming
//! the data link connection, a control byte, one or two length bytes, the
//! information and a frame check sequence. DLCI 0 is the multiplexer's
//! control channel; a server channel `n` is DLCI `2n` seen from the side
//! that started the multiplexer. A UIH frame on a data link whose control
//! byte has the poll/final bit set carries a credit octet before its
//! information, which its length does not count (`flow`).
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
/// bytes, two length octets at most, a credit octet and the check sequence.
const OVERHEAD: usize = 6;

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
    /// The frames its sender grants the other end, on a UIH frame alone.
    pub credits: Option<u8>,
    pub information: Vec<u8>,
}

/// One frame as it is read and not kept, its information borrowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decoded<'a> {
    pub dlci: u8,
    pub control: Control,
    pub credits: Option<u8>,
    pub information: &'a [u8],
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
            credits: None,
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
        written(self.dlci, self.control, self.credits, &self.information)
    }

    /// Exactly one frame, its check sequence checked.
    ///
    /// # Errors
    /// A frame cut off, a control byte RFCOMM does not use, a length the
    /// bytes do not match, or a check sequence that does not check.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let Decoded {
            dlci,
            control,
            credits,
            information,
        } = decoded(bytes)?;
        Ok(Self {
            dlci,
            control,
            credits,
            information: information.to_vec(),
        })
    }
}

/// Exactly one frame, its check sequence checked as [`Frame::decode`] checks
/// it, the information borrowed from `bytes`.
///
/// # Errors
/// A frame cut off, a control byte RFCOMM does not use, a length the bytes
/// do not match, a check sequence that does not check, or a DLCI over
/// [`MAX_DLCI`].
pub fn decoded(bytes: &[u8]) -> Result<Decoded<'_>> {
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
    let dlci = address >> 2;
    let granting = control == Control::Uih && dlci != 0 && byte & POLL_FINAL != 0;
    let (credits, rest) = if granting {
        let (&credits, rest) = rest.split_first().ok_or_else(cut)?;
        (Some(credits), rest)
    } else {
        (None, rest)
    };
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
    framed(dlci, information)?;
    Ok(Decoded {
        dlci,
        control,
        credits,
        information,
    })
}

/// `information` on `dlci` as the L2CAP channel carries it, checked as
/// [`Frame::new`] checks it and written once: a frame that is sent is not
/// kept, so no [`Frame`] holds a copy of what it carries.
///
/// # Errors
/// A DLCI over [`MAX_DLCI`], or information over [`MAX_FRAME`].
pub fn encoded(dlci: u8, control: Control, information: &[u8]) -> Result<Vec<u8>> {
    framed(dlci, information)?;
    written(dlci, control, None, information)
}

/// A frame on `dlci` that grants the other end `credits` more frames and
/// carries nothing else.
///
/// # Errors
/// A DLCI over [`MAX_DLCI`].
pub fn granting(dlci: u8, credits: u8) -> Result<Vec<u8>> {
    framed(dlci, &[])?;
    written(dlci, Control::Uih, Some(credits), &[])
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
/// address and control bytes, the length, the credits it grants, the
/// information and the check sequence.
fn written(dlci: u8, control: Control, credits: Option<u8>, information: &[u8]) -> Result<Vec<u8>> {
    let length = u16::try_from(information.len())
        .ok()
        .and_then(|length| length.checked_mul(2))
        .ok_or_else(|| protocol_error("more than one RFCOMM frame can say"))?;
    let poll = credits.map_or(0, |_| POLL_FINAL);
    let opening = [(dlci << 2) | EA_CR, control.byte() | poll];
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
    frame.extend(credits);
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
    fn a_frame_that_grants_carries_its_credits_before_its_information() {
        let bytes = granting(6, 33).expect("frame");
        let check = CRC_8_TS_27_010.checksum(&[0x1b, 0xff]);
        assert_eq!(bytes, [0x1b, 0xff, 0x01, 33, check]);
        let both = Frame {
            credits: Some(2),
            ..Frame::new(6, Control::Uih, b"data").expect("frame")
        };
        let bytes = encoded(&both);
        assert_eq!(bytes.get(2..8), Some(&b"\x09\x02data"[..]), "not counted");
        assert_eq!(Frame::decode(&bytes).expect("decode"), both);
        assert_matches!(Frame::decode(&[0x1b, 0xff, 0x01]), Err(_), "cut off");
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
            credits: None,
            information: vec![0; MAX_FRAME + 1],
        };
        assert_matches!(built.encode(), Err(_), "a frame built around new");
    }
}
