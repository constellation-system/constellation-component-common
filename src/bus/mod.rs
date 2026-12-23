// Copyright © 2024-26 The Johns Hopkins Applied Physics Laboratory LLC.
//
// This program is free software: you can redistribute it and/or
// modify it under the terms of the GNU Affero General Public License,
// version 3, as published by the Free Software Foundation.  If you
// would like to purchase a commercial license for this software, please
// contact APL’s Tech Transfer at 240-592-0817 or
// techtransfer@jhuapl.edu.
//
// This program is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
// Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public
// License along with this program.  If not, see
// <https://www.gnu.org/licenses/>.

//! Bus abstraction for communications.
//!
//! The bus abstraction is the top-level networking abstraction for
//! the Constellation distributed systems platform.  It is meant to
//! provide a configurable interface with a relatively simple
//! interface at the application layer.
//!
//! # Bus Abstraction
//!
//! The bus abstraction requires only that applications provide a
//! high-level message outbox
//! ([`PrivateMsgs`](constellation_common::net::PrivateMsgs) or
//! [`SharedMsgs`](constellation_common::net::SharedMsgs)) and
//! receiver
//! ([`AuthNMsgRecv`](constellation_auth::authn::AuthNMsgRecv)).  In
//! the case of a dynamically-dispatched application, a
//! [`SessionDispatch`](crate::bus::dispatch::SessionDispatch)
//! instance is provided, which in turn provides the message outbox
//! and receiver for each session.  The application then only needs to
//! worry about managing communications with *counterparties* (not
//! network addresses) through these interfaces.
//!
//! Creation, authentication, and management of sessions, dynamic
//! selection of low-level channels for delivering messages, and
//! delivery retries will all be handled by the stream and channel
//! abstractions from which the bus abstraction is built.  All aspects
//! of this, including the options for contacting each counterparty
//! are fully-configurable.
//!
//! ## Types of Buses
//!
//! Buses fall into three families, each of which has a datagram and
//! large-object protocol variant:
//!
//! - [`dispatch`]: Buses that use a
//!   [`Dispatch`](constellation_streams::threads::dispatch::Dispatch)
//!   instance to generate a new session for each unique counterparties
//!   (principal) when the first channel-level session is fully
//!   negotiated and authenticated.  Thereafter, any additional
//!   channel-level sessions will transparently be added and managed
//!   as options for sending and receiving messages.
//!
//! - [`multicast`]: Buses that manage communication with a set of
//!   counterparties, each of which may have multiple options for
//!   sending and receiving messages.
//!
//! - [`unicast`]: Buses that manage communication with a single
//!   counterparty, which may have multiple options for sending and
//!   receiving messages.

pub mod dispatch;
pub mod multicast;
pub mod types;
pub mod unicast;
