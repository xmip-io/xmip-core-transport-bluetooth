//! RFCOMM's credit-based flow control: a data link's sender writes as many
//! frames as its receiver granted and no more, so none finds the receiver's
//! buffer full. L2CAP's basic mode has no flow control of its own, and the
//! kernel drops an SDU that does not fit (open problem 722, 2026-12-28).
//!
//! The two ends agree on it before the data link opens, with a parameter
//! negotiation on the multiplexer's control channel ([`Parameters`]), which
//! also grants the first [`FIRST`] frames. The receiver grants the rest as it
//! takes them ([`Granted`]), in a frame whose control byte has the poll/final
//! bit set (`rfcomm::Frame::credits`).

use transport::error::{Result, protocol_error};

use crate::rfcomm::N1;

/// N1 as the negotiation's two octets carry it.
const N1_OCTETS: u16 = 127;
const _: () = assert!(N1_OCTETS as usize == N1);

/// The most frames a receiver has granted and not taken: what its L2CAP
/// channel holds unread.
pub const WINDOW: u8 = 40;
/// The frames the negotiation itself grants: the most its three bits say.
pub const FIRST: u8 = 7;
/// Where a receiver grants again: a quarter of the window left.
const LOW: u8 = WINDOW / 4;

/// The multiplexer's parameter negotiation: its type octet with the
/// extension bit set, as a command and as the response.
const COMMAND: u8 = 0x83;
const RESPONSE: u8 = 0x81;
/// Its value's length, eight octets, past the extension bit.
const LENGTH: u8 = 0x11;
/// The convergence layer that asks for credit-based flow control, and the
/// one that takes it; UIH frames in the low four bits, which are 0.
const ASKED: u8 = 0xf0;
const TAKEN: u8 = 0xe0;

/// What the two ends of a data link agree on before it opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parameters {
    /// The data link they are for.
    pub dlci: u8,
    /// The most information one frame carries.
    pub n1: u16,
    /// The frames whoever says this grants the other end to begin with.
    pub credits: u8,
}

impl Parameters {
    /// The command that asks for credit-based flow control on `dlci`,
    /// granting nothing: a client takes no data.
    #[must_use]
    pub const fn asked(dlci: u8) -> [u8; 10] {
        Self::offered(dlci, 0).encoded(COMMAND, ASKED)
    }

    /// The answer to `command`, a client's: its data link, the shorter of the
    /// two ends' frames and the first [`FIRST`] of them granted.
    ///
    /// # Errors
    /// Not a parameter negotiation, or one that does not ask for credit-based
    /// flow control or allows no information in a frame.
    pub fn answered(command: &[u8]) -> Result<(Self, Vec<u8>)> {
        let asked = Self::decoded(command, COMMAND, ASKED)?;
        let ours = Self::offered(asked.dlci, FIRST);
        let agreed = Self {
            n1: asked.n1.min(ours.n1),
            ..ours
        };
        Ok((agreed, agreed.encoded(RESPONSE, TAKEN).to_vec()))
    }

    /// What the server agreed to for `dlci`, read from its answer.
    ///
    /// # Errors
    /// Not a parameter negotiation's response for `dlci`, one that does not
    /// take credit-based flow control, or longer frames than were asked for.
    pub fn agreed(response: &[u8], dlci: u8) -> Result<Self> {
        let agreed = Self::decoded(response, RESPONSE, TAKEN)?;
        if agreed.dlci != dlci {
            return Err(protocol_error("parameters for another data link"));
        }
        if agreed.n1 > N1_OCTETS {
            return Err(protocol_error("longer frames than were asked for"));
        }
        Ok(agreed)
    }

    const fn offered(dlci: u8, credits: u8) -> Self {
        Self {
            dlci,
            n1: N1_OCTETS,
            credits,
        }
    }

    /// The message: no priority, no acknowledgement timer and no
    /// retransmissions, none of which RFCOMM uses.
    const fn encoded(self, kind: u8, convergence: u8) -> [u8; 10] {
        let [low, high] = self.n1.to_le_bytes();
        let Self { dlci, credits, .. } = self;
        [kind, LENGTH, dlci, convergence, 0, 0, low, high, 0, credits]
    }

    fn decoded(message: &[u8], kind: u8, convergence: u8) -> Result<Self> {
        let &[said, LENGTH, dlci, layer, _, _, low, high, _, credits] = message else {
            return Err(protocol_error("not a parameter negotiation"));
        };
        if said != kind {
            return Err(protocol_error("not the parameter negotiation due"));
        }
        if layer & 0xf0 != convergence {
            return Err(protocol_error(
                "a peer without credit-based flow control, whose frames could be lost",
            ));
        }
        let n1 = u16::from_le_bytes([low, high]);
        if n1 == 0 {
            return Err(protocol_error("frames that carry nothing"));
        }
        Ok(Self {
            dlci: dlci & 0x3f,
            n1,
            credits: credits & 0x07,
        })
    }
}

/// The frames a receiver has granted and not taken yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Granted(u8);

impl Default for Granted {
    /// What the negotiation granted.
    fn default() -> Self {
        Self(FIRST)
    }
}

impl Granted {
    /// One frame taken; the credits to grant now, back up to [`WINDOW`],
    /// where a quarter of it or less is left.
    ///
    /// # Errors
    /// A frame that was not granted.
    pub fn taken(&mut self) -> Result<Option<u8>> {
        let left = self
            .0
            .checked_sub(1)
            .ok_or_else(|| protocol_error("a frame past what was granted"))?;
        let granted = (left <= LOW).then(|| WINDOW.saturating_sub(left));
        self.0 = left.saturating_add(granted.unwrap_or(0));
        Ok(granted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn the_two_ends_agree_on_the_shorter_frame_and_the_first_credits() {
        let asked = Parameters::asked(6);
        assert_eq!(asked, [0x83, 0x11, 6, 0xf0, 0, 0, 127, 0, 0, 0]);
        let (server, answer) = Parameters::answered(&asked).expect("answered");
        assert_eq!(answer, [0x81, 0x11, 6, 0xe0, 0, 0, 127, 0, 0, 7]);
        assert_eq!(Parameters::agreed(&answer, 6).expect("agreed"), server);
        let mut short = asked;
        short[6] = 23;
        let (server, _) = Parameters::answered(&short).expect("answered");
        assert_eq!((server.n1, server.credits), (23, FIRST));
    }

    #[test]
    fn a_peer_without_credits_is_refused() {
        let mut asked = Parameters::asked(6);
        let (_, mut answer) = Parameters::answered(&asked).expect("answered");
        assert_matches!(Parameters::agreed(&answer, 4), Err(_), "another link");
        assert_matches!(Parameters::agreed(&asked, 6), Err(_), "no response");
        answer[7] = 1;
        assert_matches!(Parameters::agreed(&answer, 6), Err(_), "longer frames");
        answer[7] = 0;
        answer[3] = 0;
        assert_matches!(Parameters::agreed(&answer, 6), Err(_), "not taken");
        asked[3] = 0;
        assert_matches!(Parameters::answered(&asked), Err(_), "not asked for");
        assert_matches!(Parameters::answered(b"other"), Err(_), "another message");
    }

    #[test]
    fn what_is_granted_never_passes_the_window() {
        let mut granted = Granted::default();
        let mut may = FIRST;
        for _ in 0..1000 {
            may -= 1;
            may += granted.taken().expect("granted").unwrap_or(0);
            assert!((LOW + 1..=WINDOW).contains(&may), "{may}");
        }
        let mut spent = Granted(0);
        assert_matches!(spent.taken(), Err(_), "past what was granted");
    }
}
