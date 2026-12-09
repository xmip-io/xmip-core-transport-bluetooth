//! The air between two virtual controllers: each controller's `/dev/vhci`,
//! read on a thread of its own, and every packet the kernel writes to one
//! answered as a controller answers it (`hci`) — a command with its
//! completion or its status and the events after, a page carried to the
//! other controller, ACL data handed to the other host on its own handle
//! for the link and counted done to the sender's.

use std::fs::{File, OpenOptions};
use std::io::{self, PipeReader, Read, Write};
use std::ops::{Index, IndexMut};
use std::sync::{Condvar, Mutex};

use rustix::fd::AsFd;
use transport::error::{Result, classify};
use transport::socket::ready;
use xcore::lock::Locked;

use super::hci::{self, PAGE_SCAN, SUCCESS};
use crate::address::Address;

/// The kernel's virtual controller driver.
pub(super) const VHCI: &str = "/dev/vhci";

/// One of the two controllers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Side {
    First,
    Second,
}

impl Side {
    /// Both, the first first.
    pub(super) const BOTH: [Self; 2] = [Self::First, Self::Second];

    /// The controller across the air from this one.
    const fn other(self) -> Self {
        match self {
            Self::First => Self::Second,
            Self::Second => Self::First,
        }
    }
}

/// What each of the two controllers has, read by its [`Side`]: an index
/// always in range.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Pair<T>(pub(super) [T; 2]);

impl<T> Index<Side> for Pair<T> {
    type Output = T;

    fn index(&self, side: Side) -> &T {
        let [first, second] = &self.0;
        match side {
            Side::First => first,
            Side::Second => second,
        }
    }
}

impl<T> IndexMut<Side> for Pair<T> {
    fn index_mut(&mut self, side: Side) -> &mut T {
        let [first, second] = &mut self.0;
        match side {
            Side::First => first,
            Side::Second => second,
        }
    }
}

/// Two controllers, what is known of them, and a wake for whoever waits on
/// it.
#[derive(Debug)]
pub(super) struct Air {
    pub(super) ends: Pair<End>,
    pub(super) state: Mutex<State>,
    pub(super) changed: Condvar,
}

/// One controller: the driver's file the kernel speaks to it on, and the
/// address drawn for it.
#[derive(Debug)]
pub(super) struct End {
    file: File,
    pub(super) address: Address,
}

#[derive(Debug, Default)]
pub(super) struct State {
    /// Each controller's index, `hci<index>`, once the kernel said it.
    pub(super) index: Pair<Option<u16>>,
    /// Whether the kernel powered each on: it wrote the controller's name.
    pub(super) powered: Pair<bool>,
    /// Each controller's scan, as the kernel last wrote it.
    pub(super) scan: Pair<u8>,
    /// Each ACL link: its handle on each controller.
    links: Vec<Pair<u16>>,
    handles: u16,
    /// Commands answered as unknown, for a failure to name.
    pub(super) unknown: Vec<u16>,
    /// Why the air stopped.
    pub(super) failed: Option<String>,
}

/// What one packet from the kernel calls for: each packet to send, with the
/// controller it goes to, in order.
type Answers = Vec<(Side, Vec<u8>)>;

impl End {
    /// A controller the kernel makes, at an address drawn for it.
    pub(super) fn made() -> Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(VHCI)
            .map_err(|error| classify(&format!("opening {VHCI}"), &error))?;
        file.write_all(&[hci::VENDOR, 0x00])
            .map_err(|error| classify("asking for a primary controller", &error))?;
        let address = Address::new(codec::random::array());
        Ok(Self { file, address })
    }
}

impl Air {
    /// What the kernel says to controller `side`, answered until `stopped`
    /// is closed.
    pub(super) fn carry(&self, side: Side, stopped: &PipeReader) {
        let mut buffer = vec![0; 4096];
        let mut file = &self.ends[side].file;
        loop {
            match ready(&[file.as_fd(), stopped.as_fd()], None) {
                Ok(woke) if woke.get(1).copied().unwrap_or(true) => return,
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return self.fail(format!("waiting on {VHCI}: {error}")),
            }
            let read = match file.read(&mut buffer) {
                Ok(0) => return self.fail(format!("{VHCI} closed")),
                Ok(read) => read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return self.fail(format!("reading {VHCI}: {error}")),
            };
            let Some(packet) = buffer.get(..read) else {
                return self.fail(format!("{VHCI} read past its buffer"));
            };
            if let Err(error) = self.heard(side, packet) {
                return self.fail(format!("answering the kernel: {error}"));
            }
        }
    }

    fn fail(&self, why: String) {
        self.state.locked().failed.get_or_insert(why);
        self.changed.notify_all();
    }

    fn send(&self, side: Side, packet: &[u8]) -> io::Result<()> {
        let mut file = &self.ends[side].file;
        file.write_all(packet)
    }

    /// One packet the kernel wrote to `side`, taken into the state under its
    /// lock, and what it calls for written once the lock is let go: a write
    /// to the driver is no wait the other controller's thread should share.
    /// Whoever waits on the state is woken once the answers are out.
    fn heard(&self, side: Side, packet: &[u8]) -> io::Result<()> {
        let mut state = self.state.locked();
        let answers = match packet {
            [hci::VENDOR, _, low, high] => {
                state.index[side] = Some(u16::from_le_bytes([*low, *high]));
                Vec::new()
            }
            [hci::COMMAND, low, high, _, parameters @ ..] => {
                let opcode = u16::from_le_bytes([*low, *high]);
                self.command(&mut state, side, opcode, parameters)?
            }
            [hci::ACL, data @ ..] => Self::acl(&state, side, data)?,
            _ => Vec::new(),
        };
        drop(state);
        for (to, answer) in answers {
            self.send(to, &answer)?;
        }
        self.changed.notify_all();
        Ok(())
    }

    fn command(
        &self,
        state: &mut State,
        side: Side,
        opcode: u16,
        parameters: &[u8],
    ) -> io::Result<Answers> {
        let other = side.other();
        let begun = (side, hci::status(opcode, SUCCESS));
        Ok(match opcode {
            hci::CREATE_CONNECTION => self.page(state, side, parameters)?,
            hci::ACCEPT_CONNECTION => self.connect(state, side)?,
            hci::REJECT_CONNECTION => {
                let reason = parameters.get(6).copied();
                let reason = reason.unwrap_or(hci::LIMITED_RESOURCES);
                let refused = connection_complete(reason, 0, self.ends[side].address)?;
                vec![begun, (other, refused)]
            }
            hci::DISCONNECT => Self::disconnect(state, side, parameters)?,
            hci::READ_REMOTE_FEATURES | hci::READ_CLOCK_OFFSET => {
                let (code, zeros) = if opcode == hci::READ_REMOTE_FEATURES {
                    (hci::REMOTE_FEATURES_COMPLETE, 8)
                } else {
                    (hci::CLOCK_OFFSET_COMPLETE, 2)
                };
                let mut done = vec![SUCCESS];
                done.extend(parameters.get(..2).unwrap_or(&[0, 0]));
                done.extend(std::iter::repeat_n(0, zeros));
                vec![begun, (side, hci::event(code, &done)?)]
            }
            hci::REMOTE_NAME_REQUEST => {
                let asked = parameters.get(..6).unwrap_or(&[0; 6]);
                let known = asked == self.ends[other].address.wire();
                let mut done = vec![if known { SUCCESS } else { hci::PAGE_TIMEOUT }];
                done.extend(asked);
                done.extend(hci::name());
                vec![begun, (side, hci::event(hci::REMOTE_NAME_COMPLETE, &done)?)]
            }
            hci::WRITE_SCAN_ENABLE | hci::WRITE_LOCAL_NAME => {
                if opcode == hci::WRITE_SCAN_ENABLE {
                    state.scan[side] = parameters.first().copied().unwrap_or(0);
                } else {
                    state.powered[side] = true;
                }
                vec![(side, hci::complete(opcode, &[SUCCESS])?)]
            }
            _ if hci::group(opcode) == hci::LINK_CONTROL => {
                state.unknown.push(opcode);
                vec![(side, hci::status(opcode, hci::UNKNOWN_COMMAND))]
            }
            _ => {
                let wire = self.ends[side].address.wire();
                let returned = match hci::read(opcode, wire, parameters) {
                    Some(read) => [&[SUCCESS][..], &read].concat(),
                    // Link policy's and the controller's settings: taken.
                    None if matches!(hci::group(opcode), 0x02 | 0x03) => vec![SUCCESS],
                    None => {
                        state.unknown.push(opcode);
                        vec![hci::UNKNOWN_COMMAND]
                    }
                };
                vec![(side, hci::complete(opcode, &returned)?)]
            }
        })
    }

    /// A page from `side`: a connection request on the other controller
    /// where it is the device paged and answers pages, a page timeout else.
    fn page(&self, state: &State, side: Side, parameters: &[u8]) -> io::Result<Answers> {
        let other = side.other();
        let begun = (side, hci::status(hci::CREATE_CONNECTION, SUCCESS));
        let paged: [u8; 6] = parameters.first_chunk().copied().unwrap_or([0; 6]);
        if paged == self.ends[other].address.wire() && state.scan[other] & PAGE_SCAN != 0 {
            let request = [
                &self.ends[side].address.wire()[..],
                &[0, 0, 0, hci::ACL_LINK],
            ]
            .concat();
            let request = hci::event(hci::CONNECTION_REQUEST, &request)?;
            return Ok(vec![begun, (other, request)]);
        }
        let timed_out = connection_complete(hci::PAGE_TIMEOUT, 0, Address::from_wire(paged))?;
        Ok(vec![begun, (side, timed_out)])
    }

    /// The page `side` accepted: an ACL link, a handle on each controller.
    fn connect(&self, state: &mut State, side: Side) -> io::Result<Answers> {
        let other = side.other();
        let mut link = Pair::default();
        for at in [side, other] {
            state.handles = state
                .handles
                .checked_add(1)
                .ok_or_else(|| io::Error::other("every connection handle is spent"))?;
            link[at] = state.handles;
        }
        state.links.push(link);
        let (here, there) = (self.ends[side].address, self.ends[other].address);
        Ok(vec![
            (side, hci::status(hci::ACCEPT_CONNECTION, SUCCESS)),
            (side, connection_complete(SUCCESS, link[side], there)?),
            (other, connection_complete(SUCCESS, link[other], here)?),
        ])
    }

    fn disconnect(state: &mut State, side: Side, parameters: &[u8]) -> io::Result<Answers> {
        let begun = (side, hci::status(hci::DISCONNECT, SUCCESS));
        let handle = handle_of(parameters);
        let reason = parameters.get(2).copied();
        let reason = reason.unwrap_or(hci::LOCAL_HOST_TERMINATED);
        let Some(at) = state.links.iter().position(|link| link[side] == handle) else {
            return Ok(vec![begun]);
        };
        let link = state.links.remove(at);
        let local = disconnection_complete(link[side], hci::LOCAL_HOST_TERMINATED)?;
        let other = side.other();
        Ok(vec![
            begun,
            (side, local),
            (other, disconnection_complete(link[other], reason)?),
        ])
    }

    /// An ACL packet from `side`'s host: to the other host on its handle for
    /// the link, and the packet counted done to `side`'s.
    fn acl(state: &State, side: Side, data: &[u8]) -> io::Result<Answers> {
        let [low, high, rest @ ..] = data else {
            return Ok(Vec::new());
        };
        let head = u16::from_le_bytes([*low, *high]);
        let handle = head & 0x0fff;
        let Some(link) = state.links.iter().find(|link| link[side] == handle) else {
            return Ok(Vec::new());
        };
        // A host's first packet that is not to be flushed reaches the other
        // host as a first packet; a continuing one as it was.
        let boundary = match (head >> 12) & 0x3 {
            0 => 2,
            other => other,
        };
        let other = side.other();
        let head = link[other] | (boundary << 12) | (head & 0xc000);
        let forwarded = [&[hci::ACL][..], &head.to_le_bytes(), rest].concat();
        let [handle_low, handle_high] = handle.to_le_bytes();
        // One handle, one packet done on it.
        let done = hci::event(hci::COMPLETED_PACKETS, &[1, handle_low, handle_high, 1, 0])?;
        Ok(vec![(other, forwarded), (side, done)])
    }
}

/// The connection handle the first two octets of `parameters` carry.
fn handle_of(parameters: &[u8]) -> u16 {
    match parameters {
        [low, high, ..] => u16::from_le_bytes([*low, *high]) & 0x0fff,
        _ => 0,
    }
}

fn connection_complete(status: u8, handle: u16, peer: Address) -> io::Result<Vec<u8>> {
    let [low, high] = handle.to_le_bytes();
    let parameters = [&[status, low, high][..], &peer.wire(), &[hci::ACL_LINK, 0]].concat();
    hci::event(hci::CONNECTION_COMPLETE, &parameters)
}

fn disconnection_complete(handle: u16, reason: u8) -> io::Result<Vec<u8>> {
    let [low, high] = handle.to_le_bytes();
    hci::event(hci::DISCONNECTION_COMPLETE, &[SUCCESS, low, high, reason])
}
