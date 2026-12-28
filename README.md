# xmip-core-transport-bluetooth

Bluetooth's serial port, RFCOMM over the Logical Link Control and Adaptation Protocol (L2CAP): one data link connection is one Stream, what was said between its SABM (set asynchronous balanced mode) and its DISC (disconnect), carried in UIH (unnumbered information with header check) frames. A Send Location opens the link to a peer and writes the Stream; a Receive Location serves the link and takes it. A controller is reached through Linux's L2CAP sockets, and `bt://loopback` is a radio in process. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

## A controller

A Location's address names a device: `bt://70:a8:d3:36:de:ad`, the peer a Send Location connects to, or the controller of this machine a Receive Location listens on, `bt://00:00:00:00:00:00` for any. A target may name a server channel, `bt://70:a8:d3:36:de:ad/3`, and the origin URI names the peer and the channel the same way.

- **On Linux** a controller is reached through the kernel's L2CAP sockets (`src/socket.rs`), with no privilege: a `SOCK_SEQPACKET` socket, each service data unit one RFCOMM frame, on a dynamic protocol/service multiplexer (PSM), 4097 (0x1001) unless `psm` names another, which a process binds without `CAP_NET_BIND_SERVICE`. The kernel pages the peer, opens the link and the channel, and segments it; RFCOMM above it is Xmip's own (`src/session.rs`).
- RFCOMM's own PSM, 3, is the kernel's RFCOMM's, so a peer reaching this transport is one speaking Xmip's RFCOMM on the PSM its Location names (open problem 229).
- A Receive Location's listener is bound as its transport is opened (`Configured::listening`), and its receive waits on it.
- Every call on the socket is rustix's; the address it takes, `struct sockaddr_l2`, is the crate's one file of unsafe code (`src/system.rs`; ADR-0050, amendment 2026-09-25).
- **On Windows and macOS** a device address is refused as the Location is opened, saying so. `xmip-service` links this transport on Linux alone (ADR-0015, amendment 2026-11-27; open problem 230).
- **Over `bt://loopback`**, and over any `Radio` handed in, L2CAP is Xmip's own too (`src/l2cap.rs`): the basic frame and the signaling that opens and closes a channel to PSM 3.

## Two controllers on one machine

A test stands both ends on one Linux machine (`src/controller.rs`, behind `test-support`). The kernel makes a virtual controller for whoever opens `/dev/vhci`, and that one answers every Host Controller Interface command the kernel sends it. This crate opens two and is both, answering as a Basic Rate/Enhanced Data Rate (BR/EDR) controller with no Secure Simple Pairing and no Low Energy, and carrying pages and link data between them; the kernel's stack, BlueZ's `bluetoothd` and every L2CAP socket on them are the real ones. The second controller is made discoverable through `bluetoothd` over D-Bus (`busctl`), since a controller under the kernel's connection control answers a page only from a device it knows or while discoverable; the far end listens there (`controller::Paired`), and a near end connects from the first.

What a machine gives it, none of it root's at run time:

- the `hci_vhci` module loaded, and `/dev/vhci` read and written by the user the tests run as: a `modules-load.d` entry naming the module, and a udev rule such as `KERNEL=="vhci", GROUP="<group>", MODE="0660"`;
- `bluetoothd` on the system bus, powering a controller as it comes (`AutoEnable=true` in its `main.conf`).

Where either is missing the tests say SKIPPED, and why. The crate's tests carry a Stream of 64 KiB across the kernel's L2CAP between the two, and hold a page no controller answers refused, naming the device. The estate's service test carries a file through a node to the far end on the second (`.src/test/service/far_ends/controller.rs`). No real radio and no independent RFCOMM stack is driven (open problem 229).

## Flow control

A sender writes as many frames as the receiver granted and no more (`src/flow.rs`). L2CAP's basic mode has no flow control, and Linux drops a data unit that finds the receiving socket's buffer full, so a Stream arrived short and was taken as whole (open problem 722, 2026-12-28).

- Before the data link opens, the two ends agree on RFCOMM's credit-based flow control with a parameter negotiation (PN) on the multiplexer's control channel. It grants the first 7 frames.
- The receiver grants more as it takes frames, up to 40 not yet taken, in a frame that carries a credit octet. The kernel's socket holds that many several times over.
- A client that did not agree to it is answered that the link is not open, and a server that does not take it is refused, since its frames could be lost.
- A sender granted nothing within `timeout` fails and is tried again; its link was never closed, so the receiver takes nothing of it.

## Acknowledgement

Acceptance is at most once (`AT_MOST_ONCE`). RFCOMM carries data in UIH frames that nothing acknowledges above the radio's own link, and the client's DISC is answered as it closes the link: nobody is left to tell how the receive cycle ended. Each data link's Stream arrives whole.

## What a send holds

A send writes the Stream in UIH frames of N1 bytes as it is read from Xmip Storage (`Sending::Streamed`; `session::sent` over `Outgoing::pieces`), never gathered, so it holds a frame's worth of the Message (open problem 38). A Stream that could not be read whole leaves its data link open, never closed with DISC, so the server takes nothing of it. `tests/bounded.rs` writes 16 MiB as one data link to a far end that digests each frame as it comes, the process holding under 256 KiB meanwhile.

## Security

- **The wire.** Unpaired, both ways: the L2CAP sockets ask for no security level (`src/socket.rs`), so a channel opens at the kernel's low security, with no pairing and no encryption. Over `bt://loopback`, the process's own memory.
- **What it presents.** Nothing. A Location naming a secret is refused as its node starts.
- **Not spoken yet.** Pairing and link encryption, and a Location's security level through `bluetoothd`'s agent (open problems 278 and 229).

## The declaration

`src/declaration.rs` declares the settings and the scheme `bt`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration). The default wait, `TIMEOUT`, and the default PSM, `PSM`, are declared there, and the code reads them from there. The declaration is the same on every platform, one without a controller included.

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `channel` | both | required | the RFCOMM server channel, 1 to 30 |
| `psm` | both | 4097 | the dynamic L2CAP PSM connected to or listened on |
| `controller` | send | optional | the local controller's address a send leaves from |
| `timeout` | both | 5 s | how long a silent peer is waited on |

## Not built yet

- Reaching PSM 3, the RFCOMM a phone, scanner or laptop serves, and reading or offering its Service Discovery Protocol record (open problem 229).
- A controller on Windows or macOS (open problem 230).

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
