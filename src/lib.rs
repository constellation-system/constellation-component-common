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

//! Mid-level abstractions for the Constellation distributed systems
//! platform.
//!
//! This module provides tools for building the component layer of
//! Constellation.  It provides the [`bus`] abstraction and two
//! protocols used for communication between the various components.
//!
//! # The Bus Abstraction
//!
//! The [`bus`] abstraction represents the highest-level communication
//! abstraction, which hides most of the detail of lower-level
//! communications abstractions.
//!
//! # Protocols
//!
//! Message structures and codecs are provided for the following two
//! protocols:
//!
//! - **Transaction Protocol** ([`xact`]): The protocol used to
//!   communicate transactions and notifications between peers,
//!   clients, and processors.
//!
//! - **Consensus Control Protocol** ([`consensus_ctl`]): The protocol
//!   used to submit transactions to a consensus pool and receive
//!   committed rounds.

#![allow(clippy::redundant_field_names)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::type_complexity)]
#![allow(clippy::upper_case_acronyms)]

pub mod bus;
pub mod config;
pub mod consensus_ctl;
pub mod xact;

#[allow(clippy::all)]
#[allow(warnings)]
#[rustfmt::skip]
mod generated;
