//! An ACL link Xmip's own L2CAP is spoken on (`l2cap`): a radio, which is
//! the capability's line (`transport::line::Line`) — where its packets go
//! and come from — the in-process one every test and every box with no
//! controller drives ([`LoopbackRadio`]), the way can-bus drives its
//! loopback bus, and the [`Link`] over any of them ([`OnRadio`]). This crate
//! declared a `Radio` trait of the line's shape for itself until 2026-12-09.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use transport::Waiting;
use transport::error::Result;
use transport::line::Line;
use xcore::lock::Locked;

use crate::l2cap::{self, Opened, Served};
use crate::link::{Channel, Link, Peer};
use crate::session::Session;

/// The server on an in-process link: what the client transmits, Xmip's
/// L2CAP server and an RFCOMM session answer, and the answer is what the
/// client receives next.
#[derive(Debug, Default)]
pub struct LoopbackRadio {
    server: Mutex<l2cap::Server>,
    session: Mutex<Session>,
    to_client: Mutex<VecDeque<Vec<u8>>>,
    arrived: Mutex<VecDeque<(u8, Vec<u8>)>>,
}

impl LoopbackRadio {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The next Stream a data link delivered whole: its DLCI and bytes.
    #[must_use]
    pub fn take(&self) -> Option<(u8, Vec<u8>)> {
        self.arrived.locked().pop_front()
    }
}

impl Line for LoopbackRadio {
    fn name(&self) -> String {
        "loopback".to_string()
    }

    fn transmit(&self, packet: &[u8]) -> Result<()> {
        let mut server = self.server.locked();
        let handled = server.handle(packet)?;
        let mut answers = handled.answers;
        if let Some(sdu) = handled.sdu {
            let answered = self.session.locked().answer(&sdu)?;
            for frame in &answered.answers {
                answers.push(server.carried(frame)?);
            }
            self.arrived.locked().extend(answered.complete);
        }
        drop(server);
        if handled.closed {
            *self.session.locked() = Session::new();
        }
        self.to_client.locked().extend(answers);
        Ok(())
    }

    fn receive(&self, _timeout: Duration) -> Result<Option<Vec<u8>>> {
        Ok(self.to_client.locked().pop_front())
    }
}

/// Xmip's own L2CAP on a radio: a channel opened through its signaling,
/// and one a peer opened served as its signaling asks.
pub struct OnRadio {
    radio: Arc<dyn Line>,
    /// The radio's name, read once: what the origin URI names it by.
    name: String,
}

impl OnRadio {
    /// Xmip's own L2CAP on `radio`.
    #[must_use]
    pub fn new(radio: Arc<dyn Line>) -> Self {
        let name = radio.name();
        Self { radio, name }
    }
}

impl fmt::Debug for OnRadio {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OnRadio")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl Link for OnRadio {
    fn name(&self) -> &str {
        &self.name
    }

    fn open(&self, timeout: Duration) -> Result<Box<dyn Channel>> {
        Ok(Box::new(Opened::open(Arc::clone(&self.radio), timeout)?))
    }

    fn accept(&self, timeout: Duration) -> Result<Option<(Peer, Box<dyn Channel>)>> {
        let served = Served::accept(Arc::clone(&self.radio), timeout)?;
        Ok(served.map(|served| {
            let channel: Box<dyn Channel> = Box::new(served);
            (Peer::Radio(self.name.clone()), channel)
        }))
    }

    fn waiting(&self) -> Waiting {
        Waiting::Polled("a read of the loopback radio returns at once")
    }
}
