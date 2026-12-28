//! A Stream many times a chunk's size is written as one data link, its UIH
//! frames of N1 bytes written as it is read: it arrives whole and in order
//! at a far end that digests each frame as it comes, and what the send held
//! stays a few pieces of it, whatever its length (open problem 38,
//! 2026-12-02; the runtime's byte budget charges a send that streams six
//! chunks, not the Message). The far end is in this process, on a link of
//! the test's own, so it runs wherever the crate builds; a controller's
//! link is Linux's, and its tests are the crate's own.
//!
//! One test in a program of its own: the allocator's count is the whole
//! process's, so nothing runs beside it.

use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use transport::error::{Result, classify, protocol_error};
use transport::made::{Digested, Made};
use transport::{Transport, Waiting};
use xcore::lock::Locked;
use xmip_core_transport_bluetooth::flow::{Granted, Parameters};
use xmip_core_transport_bluetooth::rfcomm::{self, Control, Frame};
use xmip_core_transport_bluetooth::{BluetoothTransport, Channel, Link, Peer};

#[global_allocator]
static HELD: xcore::held::Counted = xcore::held::Counted;

/// The Stream written: 16 MiB, in frames of N1 bytes.
const LENGTH: u64 = 16 * 1024 * 1024;

/// What the send and the far end may hold together, however long the
/// Stream: a piece, a frame and the answers.
const BOUND: usize = 256 * 1024;

/// What the far end took of the data link it saw closed: the length and
/// SHA-256 of its information, and how many UIH frames carried it.
type Taken = Arc<Mutex<Option<((u64, [u8; 32]), usize)>>>;

/// A link whose channel is a far end in this process.
struct Air(Taken);

/// The far end: every command answered UA, the link's flow control agreed,
/// every UIH frame's information digested as it comes, never held, and the
/// next ones granted.
struct Digesting {
    answers: VecDeque<Vec<u8>>,
    digested: Digested,
    frames: usize,
    granted: Granted,
    taken: Taken,
}

impl Channel for Digesting {
    fn send(&mut self, sdu: &[u8]) -> Result<()> {
        let frame = Frame::decode(sdu)?;
        if frame.control == Control::Uih && frame.dlci == 0 {
            let (_, answer) = Parameters::answered(&frame.information)?;
            let answer = rfcomm::encoded(0, Control::Uih, &answer)?;
            self.answers.push_back(answer);
            return Ok(());
        }
        if frame.control == Control::Uih {
            if frame.information.len() > rfcomm::N1 {
                return Err(protocol_error("a UIH frame over N1"));
            }
            self.digested
                .write_all(&frame.information)
                .map_err(|e| classify("digested", &e))?;
            self.frames += 1;
            if let Some(credits) = self.granted.taken()? {
                let granting = rfcomm::granting(frame.dlci, credits)?;
                self.answers.push_back(granting);
            }
            return Ok(());
        }
        if frame.control == Control::Disc && frame.dlci != 0 {
            let digested = std::mem::take(&mut self.digested).finish();
            *self.taken.locked() = Some((digested, self.frames));
        }
        self.answers
            .push_back(Frame::command(frame.dlci, Control::Ua)?.encode()?);
        Ok(())
    }

    fn receive(&mut self) -> Result<Option<Vec<u8>>> {
        Ok(self.answers.pop_front())
    }

    fn close(self: Box<Self>) -> Result<()> {
        Ok(())
    }
}

impl Link for Air {
    fn name(&self) -> &'static str {
        "bounded"
    }

    fn open(&self, _timeout: Duration) -> Result<Box<dyn Channel>> {
        Ok(Box::new(Digesting {
            answers: VecDeque::new(),
            digested: Digested::default(),
            frames: 0,
            granted: Granted::default(),
            taken: Arc::clone(&self.0),
        }))
    }

    fn accept(&self, _timeout: Duration) -> Result<Option<(Peer, Box<dyn Channel>)>> {
        Ok(None)
    }

    fn waiting(&self) -> Waiting {
        Waiting::Polled("a test's link sends only")
    }
}

#[test]
fn a_stream_far_larger_than_a_chunk_is_written_in_uih_frames_as_it_is_read_in_bounded_memory() {
    let taken: Taken = Arc::default();
    let transport = BluetoothTransport::on(Arc::new(Air(Arc::clone(&taken))), 3);
    assert!(!transport.sending().gathered(), "{:?}", transport.sending());
    let opens = AtomicUsize::new(0);
    let (held, sent) =
        xcore::held::above(|| transport.send_from("", Made::outgoing(LENGTH, &opens)));
    sent.expect("sent");
    println!("bluetooth: {LENGTH} bytes written, {held} bytes held at most");
    let (digested, frames) = taken.locked().take().expect("a link closed");
    assert_eq!(digested, Made::digest(LENGTH), "whole and in order");
    let n1 = rfcomm::N1 as u64;
    assert_eq!(frames as u64, LENGTH.div_ceil(n1), "N1 bytes a frame");
    assert!(held < BOUND, "{held} bytes held while {LENGTH} were sent");
}
