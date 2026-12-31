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

//! Unicast buses.
//!
//! This module provides datagram and large object unicast buses.
//! These provide a high-level interface for communication at the
//! application layer that requires only a
//! [`PrivateMsgs`](constellation_common::net::PrivateMsgs) and
//! [`AuthNMsgRecv`](constellation_auth::authn::AuthNMsgRecv).
//!
//! The details of communication, such as session management,
//! selecting low-level channels, and retries are handled
//! transparently by the bus internals.

use std::fmt::Debug;
use std::fmt::Display;
use std::fmt::Formatter;
use std::io::Error;
use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::Mutex;
use std::thread::JoinHandle;

use constellation_auth::authn::MsgAuthNTypes;
use constellation_channels::channels::UnsafeModeCtx;
use constellation_channels::far::types::CompoundFarChannelsDatagramSelectorPollTypes;
use constellation_channels::far::types::CompoundFarChannelsLargeObjSelectorPollTypes;
use constellation_channels::resolve::cache::NSNameCachesCtx;
use constellation_common::codec::Decoder;
use constellation_common::config::Create;
use constellation_common::notify::Notify;
use constellation_common::shutdown::ShutdownFlag;
use constellation_streams::config::LargeObjProtoConfig;
use constellation_streams::large_obj::LargeObjProto;
use constellation_streams::large_obj::LargeObjProtoCreateError;
use constellation_streams::large_obj::LargeObjProtoTypes;
use constellation_streams::threads::poll::PollThreadStartError;
use constellation_streams::threads::poll::PollThreadStarter;
use log::debug;
use log::error;
use log::info;

use crate::bus::types::UnicastDatagramBusTypes;
use crate::bus::types::UnicastLargeObjBusTypes;
use crate::config::UnicastDatagramBusConfig;
use crate::config::UnicastLargeObjBusConfig;

/// Startup representation of a unicast datagram bus.
///
/// This is a unicast bus that sends and receives single-datagram
/// messages.
pub struct UnicastDatagramBusStarter<Types, Ctx>
where
    Types: 'static + UnicastDatagramBusTypes<Ctx> + Send,
    Ctx: 'static + NSNameCachesCtx + UnsafeModeCtx + Send {
    starter: PollThreadStarter<
        Ctx,
        CompoundFarChannelsDatagramSelectorPollTypes<
            Types::InMsg,
            Types::OutMsg,
            Types::Wrapper,
            Types::Encoder,
            Types::Decoder,
            Types::AuthNChan,
            Types::SessionAuth,
            Types::MsgAuth,
            Types::Unix,
            Types::UDP,
            Types::Epochs,
            Types::Resolver,
            Types::Msgs,
            Types::Recv,
            Ctx
        >
    >
}

/// Runtime presence of a unicast datagram bus.
///
/// This permits the underlying thread to be joined.
pub struct UnicastDatagramBus<Types, Ctx>
where
    Types: UnicastDatagramBusTypes<Ctx>,
    Ctx: 'static + NSNameCachesCtx + UnsafeModeCtx + Send {
    types: PhantomData<Types>,
    ctx: PhantomData<Ctx>,
    poll_join: JoinHandle<()>
}

/// Startup representation of a unicast large-object bus.
///
/// This is a unicast bus that sends and receives large-object
/// messages.
pub struct UnicastLargeObjBusStarter<Types, Ctx>
where
    Types: 'static + UnicastLargeObjBusTypes<Ctx> + Send,
    Ctx: 'static + NSNameCachesCtx + UnsafeModeCtx + Send {
    starter: PollThreadStarter<
        Ctx,
        CompoundFarChannelsLargeObjSelectorPollTypes<
            Types::InMsg,
            Types::OutMsg,
            Types::LargeObjWrapper,
            Types::LargeObjMsgAuth,
            Types::AuthNChan,
            Types::SessionAuth,
            Types::Unix,
            Types::UDP,
            Types::Epochs,
            Types::Resolver,
            BusLargeObjTypes<Types, Ctx>,
            Ctx
        >
    >,
    large_obj_config: LargeObjProtoConfig<
        Types::EncoderConfig,
        Types::DecoderConfig,
        Types::IDsConfig
    >,
    proto_auth_config: Types::MsgAuthConfig,
    hash_config: Types::HashConfig,
    notify: Notify
}

/// Runtime presence of a unicast large-object bus.
///
/// This permits the underlying thread to be joined.
pub struct UnicastLargeObjBus<Types, Ctx>
where
    Types: UnicastLargeObjBusTypes<Ctx>,
    Ctx: 'static + NSNameCachesCtx + UnsafeModeCtx + Send {
    types: PhantomData<Types>,
    ctx: PhantomData<Ctx>,
    poll_join: JoinHandle<()>
}

struct BusMsgAuthNTypes<Types, Ctx>
where
    Types: UnicastLargeObjBusTypes<Ctx>,
    Ctx: 'static + NSNameCachesCtx + UnsafeModeCtx + Send {
    types: PhantomData<Types>,
    ctx: PhantomData<Ctx>
}

struct BusLargeObjTypes<Types, Ctx>
where
    Types: UnicastLargeObjBusTypes<Ctx>,
    Ctx: 'static + NSNameCachesCtx + UnsafeModeCtx + Send {
    types: PhantomData<Types>,
    ctx: PhantomData<Ctx>
}

/// Errors that can occur starting a [`UnicastLargeObjBus`].
#[derive(Debug)]
pub enum UnicastLargeObjBusCreateError<Hash, Auth, Proto> {
    /// Error occurred creating the hasher.
    Hash {
        /// The error that occurred creating the hasher.
        err: Hash
    },
    /// Error occurred starting the polling thread.
    Start {
        /// The error that occurred creating the polling thread.
        err: PollThreadStartError
    },
    /// Error occurred creating the authenticator.
    Auth {
        /// The error that occurred creating the authenticator.
        err: Auth
    },
    /// Error occurred creating the large object protocol instance.
    Proto {
        /// The error that occurred creating the large object protocol
        /// instance.
        err: Proto
    }
}

impl<Types, Ctx> MsgAuthNTypes<Types::InMsg> for BusMsgAuthNTypes<Types, Ctx>
where
    Types: UnicastLargeObjBusTypes<Ctx>,
    Ctx: 'static + NSNameCachesCtx + UnsafeModeCtx + Send
{
    type AuthNError = Types::MsgAuthError;
    type DecodeError = <Types::Decoder as Decoder<Types::Wrapper>>::DecodeError;
    type Decoder = Types::Decoder;
    type DecoderConfig = Types::DecoderConfig;
    type MsgAuthN = Types::MsgAuth;
    type Prin = Types::MsgPrin;
    type SessionPrin = Types::SessionPrin;
    type Wrapper = Types::Wrapper;
}

impl<Types, Ctx> LargeObjProtoTypes<Types::InMsg, Types::OutMsg>
    for BusLargeObjTypes<Types, Ctx>
where
    Types: UnicastLargeObjBusTypes<Ctx>,
    Ctx: 'static + NSNameCachesCtx + UnsafeModeCtx + Send
{
    type AuthNError = Types::MsgAuthError;
    type AuthNMsg = Types::AuthNMsg;
    type AuthNTypes = BusMsgAuthNTypes<Types, Ctx>;
    type DecodeError = <Types::Decoder as Decoder<Types::Wrapper>>::DecodeError;
    type Decoder = Types::Decoder;
    type DecoderConfig = Types::DecoderConfig;
    type EncodeError = Types::EncodeError;
    type Encoder = Types::Encoder;
    type EncoderConfig = Types::EncoderConfig;
    type Hash = Types::Hash;
    type HashID = Types::HashID;
    type IDs = Types::IDs;
    type IDsConfig = Types::IDsConfig;
    type MsgAuthN = Types::MsgAuth;
    type Msgs = Types::Msgs;
    type Prin = Types::MsgPrin;
    type Recv = Types::Recv;
    type SessionPrin = Types::SessionPrin;
    type Wrapper = Types::Wrapper;
}

impl<Types, Ctx> UnicastDatagramBusStarter<Types, Ctx>
where
    Types: 'static + UnicastDatagramBusTypes<Ctx> + Send,
    Ctx: 'static + NSNameCachesCtx + UnsafeModeCtx + Send
{
    /// Create a `UnicastDatagramBusStarter`.
    ///
    /// # Parameters
    ///
    /// - `config`: The configuration object.
    ///
    /// - `ctx`: The context.
    ///
    /// # Return Value
    ///
    /// A tuple consisting of the following:
    ///
    /// 1. The new `UnicastDatagramBusStarter`.
    ///
    /// 1. The [`Notify`] to be used to alert the underlying thread of available
    ///    messages.
    pub fn create(
        config: UnicastDatagramBusConfig<
            Types::SessionAuthConfig,
            Types::UnixConfig,
            Types::UDPConfig,
            Types::EncoderConfig,
            Types::DecoderConfig,
            Types::ResolverConfig,
            Types::EpochsConfig,
            Types::MsgAuthConfig
        >,
        ctx: Ctx
    ) -> Result<(Self, Notify), Error> {
        let poll_config = config.take();
        let (starter, notify) = PollThreadStarter::<
            Ctx,
            CompoundFarChannelsDatagramSelectorPollTypes<
                Types::InMsg,
                Types::OutMsg,
                Types::Wrapper,
                Types::Encoder,
                Types::Decoder,
                Types::AuthNChan,
                Types::SessionAuth,
                Types::MsgAuth,
                Types::Unix,
                Types::UDP,
                Types::Epochs,
                Types::Resolver,
                Types::Msgs,
                Types::Recv,
                Ctx
            >
        >::create(poll_config, None, ctx)?;

        Ok((UnicastDatagramBusStarter { starter: starter }, notify))
    }

    /// Start the bus.
    ///
    /// # Parameters
    ///
    /// - `recv`: The message receiver.
    ///
    /// - `msgs`: The message outbox.
    ///
    /// - `shutdown`: The [`ShutdownFlag`] to use to signal shutdown.
    pub fn start(
        self,
        recv: Types::Recv,
        msgs: Types::Msgs,
        shutdown: ShutdownFlag
    ) -> Result<UnicastDatagramBus<Types, Ctx>, PollThreadStartError> {
        info!(target: "unicast-datagram-bus",
              "creating unicast datagram bus");

        let UnicastDatagramBusStarter { starter } = self;
        let poll_join = starter.start(recv, msgs, shutdown)?;

        Ok(UnicastDatagramBus {
            types: PhantomData,
            ctx: PhantomData,
            poll_join: poll_join
        })
    }
}

impl<Types, Ctx> UnicastDatagramBus<Types, Ctx>
where
    Types: 'static + UnicastDatagramBusTypes<Ctx>,
    Ctx: 'static + NSNameCachesCtx + UnsafeModeCtx + Send
{
    /// Join the underlying thread.
    pub fn cleanup(self) {
        debug!(target: "unicast-datagram-bus-cleanup",
               "joining poll thread");

        if self.poll_join.join().is_err() {
            error!(target: "unicast-datagram-bus-cleanup",
                   "error joining poll thread")
        }
    }
}

impl<Types, Ctx> UnicastLargeObjBusStarter<Types, Ctx>
where
    Types: 'static + UnicastLargeObjBusTypes<Ctx> + Send,
    Ctx: 'static + NSNameCachesCtx + UnsafeModeCtx + Send
{
    /// Create a `UnicastLargeObjBusStarter`.
    ///
    /// # Parameters
    ///
    /// - `config`: The configuration object.
    ///
    /// - `ctx`: The context.
    ///
    /// # Return Value
    ///
    /// A tuple consisting of the following:
    ///
    /// 1. The new `UnicastLargeObjBusStarter`.
    ///
    /// 1. The [`Notify`] to be used to alert the underlying thread of available
    ///    messages.
    pub fn create(
        config: UnicastLargeObjBusConfig<
            Types::HashConfig,
            Types::SessionAuthConfig,
            Types::LargeObjMsgAuthConfig,
            Types::UnixConfig,
            Types::UDPConfig,
            Types::EncoderConfig,
            Types::DecoderConfig,
            Types::IDsConfig,
            Types::ResolverConfig,
            Types::EpochsConfig,
            Types::MsgAuthConfig
        >,
        ctx: Ctx
    ) -> Result<(Self, Notify), Error> {
        let (poll_config, large_obj_config, proto_auth_config, hash_config) =
            config.take();
        let (starter, notify) = PollThreadStarter::<
            Ctx,
            CompoundFarChannelsLargeObjSelectorPollTypes<
                Types::InMsg,
                Types::OutMsg,
                Types::LargeObjWrapper,
                Types::LargeObjMsgAuth,
                Types::AuthNChan,
                Types::SessionAuth,
                Types::Unix,
                Types::UDP,
                Types::Epochs,
                Types::Resolver,
                BusLargeObjTypes<Types, Ctx>,
                Ctx
            >
        >::create(poll_config, None, ctx)?;

        Ok((
            UnicastLargeObjBusStarter {
                proto_auth_config: proto_auth_config,
                large_obj_config: large_obj_config,
                hash_config: hash_config,
                starter: starter,
                notify: notify.clone()
            },
            notify
        ))
    }

    /// Start the bus.
    ///
    /// # Parameters
    ///
    /// - `recv`: The message receiver.
    ///
    /// - `msgs`: The message outbox.
    ///
    /// - `shutdown`: The [`ShutdownFlag`] to use to signal shutdown.
    pub fn start(
        self,
        recv: Types::Recv,
        msgs: Types::Msgs,
        shutdown: ShutdownFlag
    ) -> Result<
        UnicastLargeObjBus<Types, Ctx>,
        UnicastLargeObjBusCreateError<
            Types::HashCreateError,
            Types::MsgAuthCreateError,
            LargeObjProtoCreateError<
                Types::EncoderCreateError,
                Types::DecoderCreateError,
                Types::IDsCreateError
            >
        >
    > {
        info!(target: "unicast-large-obj-bus",
              "creating unicast large object bus");

        let UnicastLargeObjBusStarter {
            proto_auth_config,
            large_obj_config,
            hash_config,
            starter,
            notify
        } = self;
        let hash = Types::Hash::create(hash_config)
            .map_err(|err| UnicastLargeObjBusCreateError::Hash { err: err })?;
        let msgauth = Types::MsgAuth::create(proto_auth_config)
            .map_err(|err| UnicastLargeObjBusCreateError::Auth { err: err })?;
        let large_obj = LargeObjProto::create(
            large_obj_config,
            recv,
            msgs,
            msgauth,
            hash,
            notify
        )
        .map_err(|err| UnicastLargeObjBusCreateError::Proto { err: err })?;
        let large_obj = Arc::new(Mutex::new(large_obj));
        let poll_join = starter
            .start(large_obj.clone(), large_obj, shutdown)
            .map_err(|err| {
            UnicastLargeObjBusCreateError::Start { err: err }
        })?;

        Ok(UnicastLargeObjBus {
            types: PhantomData,
            ctx: PhantomData,
            poll_join: poll_join
        })
    }
}

impl<Types, Ctx> UnicastLargeObjBus<Types, Ctx>
where
    Types: 'static + UnicastLargeObjBusTypes<Ctx>,
    Ctx: 'static + NSNameCachesCtx + UnsafeModeCtx + Send
{
    /// Join the underlying thread.
    pub fn cleanup(self) {
        debug!(target: "unicast-large-obj-bus-cleanup",
               "joining poll thread");

        if self.poll_join.join().is_err() {
            error!(target: "unicast-large-obj-bus-cleanup",
                   "error joining poll thread")
        }
    }
}

impl<Hash, Auth, Proto> Display
    for UnicastLargeObjBusCreateError<Hash, Auth, Proto>
where
    Proto: Display,
    Auth: Display,
    Hash: Display
{
    fn fmt(
        &self,
        f: &mut Formatter<'_>
    ) -> Result<(), std::fmt::Error> {
        match self {
            UnicastLargeObjBusCreateError::Proto { err } => err.fmt(f),
            UnicastLargeObjBusCreateError::Auth { err } => err.fmt(f),
            UnicastLargeObjBusCreateError::Hash { err } => err.fmt(f),
            UnicastLargeObjBusCreateError::Start { err } => write!(f, "{}", err)
        }
    }
}
