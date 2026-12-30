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

//! Type traits for buses.
//!
//! This module defines type traits for managing the large number of
//! type parameters and the complex relationships among them that
//! would otherwise be required for buses.

use std::convert::Infallible;
use std::fmt::Debug;
use std::fmt::Display;
use std::hash::Hash;
use std::io::Error;
use std::io::Read;
use std::io::Write;
use std::net::SocketAddr;

use constellation_auth::authn::AuthNMsgRecv;
use constellation_auth::authn::AuthNed;
use constellation_auth::authn::AuthNedDestruct;
use constellation_auth::authn::AuthNedMap;
use constellation_auth::authn::MsgAuthN;
use constellation_auth::authn::SessionAuthN;
use constellation_channels::config::CompoundFarChannelXfrmPeerAddr;
use constellation_channels::config::CompoundFarEndpoint;
use constellation_channels::far::channels::CompoundFarChannels;
use constellation_channels::far::compound::CompoundFarChannelAddr;
use constellation_channels::far::compound::CompoundFlow;
use constellation_channels::far::types::CompoundFarChannelsDatagramChan;
use constellation_channels::far::types::CompoundFarChannelsLargeObjChan;
use constellation_channels::resolve::cache::NSNameCachesCtx;
use constellation_common::codec::Decoder;
use constellation_common::codec::Encoder;
use constellation_common::config::Create;
use constellation_common::config::CreateWithParam;
use constellation_common::error::CodecStreamError;
use constellation_common::error::ScopedError;
use constellation_common::hashid::HashAlgo;
use constellation_common::hashid::HashID;
use constellation_common::net::DatagramXfrmCreate;
use constellation_common::net::PrivateMsgs;
use constellation_common::net::Session;
use constellation_common::net::SharedMsgs;
use constellation_common::unix::UnixSocketPath;
use constellation_streams::addrs::AddrsCreate;
use constellation_streams::codec::CodecBatchID;
use constellation_streams::codec::DatagramCodecFragError;
use constellation_streams::frags::OutboundFrags;
use constellation_streams::large_obj::LargeObjID;
use constellation_streams::large_obj::LargeObjMsg;
use constellation_streams::large_obj::LargeObjMsgCodec;
use constellation_streams::large_obj::LargeObjMsgEncodeError;
use constellation_streams::large_obj::LargeObjMsgs;
use constellation_streams::multicast::MulticastStreamIdx;
use constellation_streams::stream::LargeObjOfferStream;
use constellation_streams::stream::PullStream;
use constellation_streams::stream::PushStreamAdd;
use constellation_streams::stream::PushStreamPrivate;
use constellation_streams::stream::RefCellStreamError;
use constellation_streams::threads::dispatch::DispatchThreadCtx;
use constellation_streams::threads::poll::PollThreadCtx;

/// Type trait for unicast datagram bus types.
///
/// # Type Parameters
///
/// - `Ctx`: Type of contexts.
pub trait UnicastDatagramBusTypes<Ctx>
where
    Ctx: 'static + NSNameCachesCtx + Send {
    /// Type of outbound messages.
    type OutMsg: Clone;
    /// Type of inbound messages.
    type InMsg;
    /// Type of wrapped inbound messages.
    type Wrapper;
    /// Type of message principals.
    type MsgPrin: Clone + Display + Eq + Hash;
    /// Type of session principals.
    type SessionPrin: Display + Send + Sync;
    /// Type of authenticated messages.
    type AuthNMsg: AuthNed<Self::MsgPrin>;
    /// Type of session authenticators.
    type SessionAuth: CreateWithParam<bool, Config = Self::SessionAuthConfig>
        + SessionAuthN<
            CompoundFlow<Self::Unix, Self::UDP>,
            Prin = Self::SessionPrin,
            AuthNSession = Self::AuthNSession,
            Param = (),
            NegotiateError = Self::SessionAuthNError
        >;
    /// Type of configuration objects for
    /// [`SessionAuth`](UnicastDatagramBusTypes::SessionAuth).
    type SessionAuthConfig: Clone + Send;
    /// Type of errors that can occur in session authentication.
    type SessionAuthNError: ScopedError;
    /// Type of authenticated sessions produced by
    /// [`SessionAuth`](UnicastDatagramBusTypes::SessionAuth).
    type AuthNSession: AuthNedMap<
            Self::SessionPrin,
            CompoundFlow<Self::Unix, Self::UDP>,
            CompoundFarChannelsDatagramChan<
                Self::Wrapper,
                Self::OutMsg,
                Self::Unix,
                Self::UDP,
                Self::Encoder,
                Self::Decoder
            >,
            Self::AuthNChan
        > + Session<
            PeerAddr = CompoundFarChannelXfrmPeerAddr,
            LocalAddr = CompoundFarChannelAddr
        > + Read
        + Write;
    /// Type of authenticated channels produced by
    /// [`SessionAuth`](UnicastDatagramBusTypes::SessionAuth).
    type AuthNChan: Clone
        + AuthNed<Self::SessionPrin>
        + AuthNedDestruct<
            Self::SessionPrin,
            CompoundFarChannelsDatagramChan<
                Self::Wrapper,
                Self::OutMsg,
                Self::Unix,
                Self::UDP,
                Self::Encoder,
                Self::Decoder
            >
        > + PushStreamAdd<
            Self::OutMsg,
            PollThreadCtx<
                Self::SessionPrin,
                CompoundFarChannels<
                    Self::SessionAuth,
                    Self::AuthNChan,
                    Self::Unix,
                    Self::UDP,
                    Self::OutMsg,
                    Self::Wrapper,
                    Self::Encoder,
                    Self::Decoder
                >,
                Ctx
            >,
            BatchID = CodecBatchID,
            AddError = RefCellStreamError<
                CodecStreamError<Self::EncodeError, std::io::Error>
            >
        > + PushStreamPrivate<
            PollThreadCtx<
                Self::SessionPrin,
                CompoundFarChannels<
                    Self::SessionAuth,
                    Self::AuthNChan,
                    Self::Unix,
                    Self::UDP,
                    Self::OutMsg,
                    Self::Wrapper,
                    Self::Encoder,
                    Self::Decoder
                >,
                Ctx
            >,
            StartBatchError = RefCellStreamError<Infallible>,
            CancelBatchError = RefCellStreamError<Infallible>,
            FinishBatchError = RefCellStreamError<Infallible>
        > + PullStream<Self::Wrapper>;
    /// Type of message authenticators.
    type MsgAuth: Create<Config = Self::MsgAuthConfig>
        + MsgAuthN<
            Self::InMsg,
            Self::Wrapper,
            Prin = Self::MsgPrin,
            AuthNMsg = Self::AuthNMsg,
            SessionPrin = Self::SessionPrin
        >;
    /// Type of configuration objects for
    /// [`MsgAuth`](UnicastDatagramBusTypes::MsgAuth).
    type MsgAuthConfig: Send;
    /// Type of message encoders.
    type Encoder: Create<
            Config = Self::EncoderConfig,
            CreateError = Self::EncoderCreateError
        > + Encoder<Self::OutMsg>;
    /// Type of configuration objects for
    /// [`Encoder`](UnicastDatagramBusTypes::Encoder).
    type EncoderConfig: Clone + Default + Send;
    /// Type of errors that can occur encoding messages.
    type EncodeError: Debug + Display + ScopedError;
    /// Type of errors that can occur creating an
    /// [`Encoder`](UnicastDatagramBusTypes::Encoder).
    type EncoderCreateError: Debug + Display + ScopedError;
    /// Type of message decoders.
    type Decoder: Create<
            Config = Self::DecoderConfig,
            CreateError = Self::DecoderCreateError
        > + Decoder<Self::Wrapper>;
    /// Type of configuration objects for
    /// [`Decoder`](UnicastDatagramBusTypes::Decoder).
    type DecoderConfig: Clone + Default + Send;
    /// Type of errors that can occur creating an
    /// [`Decoder`](UnicastDatagramBusTypes::Decoder).
    type DecoderCreateError: Debug + Display + ScopedError;
    /// Type of
    /// [`DatagramXfrm`](constellation_common::net::DatagramXfrm)s for
    /// Unix sockets.
    type Unix: DatagramXfrmCreate<
            Config = UnixSocketPath,
            CreateError = Infallible,
            CreateParam = Self::UnixConfig,
            Error = Self::UnixError,
            PeerAddr = UnixSocketPath,
            LocalAddr = UnixSocketPath
        >;
    /// Type of configuration objects for
    /// [`Unix`](UnicastDatagramBusTypes::Unix).
    type UnixConfig: Clone + Default + Send;
    /// Type of errors that can occur transforming datagrams with
    /// [`Unix`](UnicastDatagramBusTypes::Unix).
    type UnixError: Debug + Display + ScopedError;
    /// Type of
    /// [`DatagramXfrm`](constellation_common::net::DatagramXfrm)s for
    /// UDP sockets.
    type UDP: DatagramXfrmCreate<
            Config = SocketAddr,
            CreateError = Infallible,
            CreateParam = Self::UDPConfig,
            Error = Self::UDPError,
            PeerAddr = SocketAddr,
            LocalAddr = SocketAddr
        >;
    /// Type of configuration objects for
    /// [`UDP`](UnicastDatagramBusTypes::UDP).
    type UDPConfig: Clone + Default + Send;
    /// Type of errors that can occur transforming datagrams with
    /// [`UDP`](UnicastDatagramBusTypes::UDP).
    type UDPError: Debug + Display + ScopedError;
    /// Type of epoch IDs.
    type Epoch: Clone + Debug + Default + Display + Eq + Hash;
    /// Type of epoch ID generators.
    type Epochs: Create<Config = Self::EpochsConfig>
        + Iterator<Item = Self::Epoch>;
    /// Type of configuration objects for
    /// [`Epochs`](UnicastDatagramBusTypes::Epochs).
    type EpochsConfig: Default + Send;
    /// Type of resolvable names.
    type Origin: Clone + Debug + Display + Eq + Hash;
    /// Type of name resolvers.
    type Resolver: AddrsCreate<
            PollThreadCtx<
                Self::SessionPrin,
                CompoundFarChannels<
                    Self::SessionAuth,
                    Self::AuthNChan,
                    Self::Unix,
                    Self::UDP,
                    Self::OutMsg,
                    Self::Wrapper,
                    Self::Encoder,
                    Self::Decoder
                >,
                Ctx
            >,
            Addr = CompoundFarChannelXfrmPeerAddr,
            Origin = Self::Origin,
            OriginConfig = CompoundFarEndpoint,
            Config = Self::ResolverConfig
        >;
    /// Type of configuration objects for
    /// [`Resolver`](UnicastDatagramBusTypes::Resolver).
    type ResolverConfig: Clone + Default + Send;
    /// Type of message receivers.
    type Recv: AuthNMsgRecv<Self::MsgPrin, Self::AuthNMsg> + Send;
    /// Type of message outboxes.
    type Msgs: PrivateMsgs<Self::OutMsg> + Send;
}

/// Type trait for unicast large object bus types.
///
/// # Type Parameters
///
/// - `Ctx`: Type of contexts.
pub trait UnicastLargeObjBusTypes<Ctx>
where
    Ctx: 'static + NSNameCachesCtx + Send {
    /// Type of outbound messages.
    type OutMsg: Clone + Send;
    /// Type of inbound messages.
    type InMsg: Send;
    /// Type of wrapped inbound messages.
    type Wrapper;
    /// Type of message principals.
    type MsgPrin: Clone + Debug + Display + Eq + Hash;
    /// Type of session principals.
    type SessionPrin: Clone + Debug + Display + Eq + Hash + Send + Sync;
    /// Type of authenticated messages.
    type AuthNMsg: AuthNed<Self::MsgPrin>
        + AuthNedDestruct<Self::MsgPrin, Self::InMsg>;
    /// Type of hash algorithm.
    type Hash: Clone
        + Default
        + Create<Config = Self::HashConfig, CreateError = Self::HashCreateError>
        + HashAlgo<HashID = Self::HashID>
        + Send;
    /// Type of hash IDs.
    type HashID: Clone + Debug + Display + Eq + Hash + HashID + Send;
    /// Type of configuration objects for
    /// [`Hash`](UnicastLargeObjBusTypes::Hash).
    type HashConfig: Default;
    /// Type of errors that can occur creating a
    /// [`Hash`](UnicastLargeObjBusTypes::Hash).
    type HashCreateError: Debug + Display;
    /// Type of ID generators.
    type IDs: Create<Config = Self::IDsConfig, CreateError = Self::IDsCreateError>
        + Iterator<Item = LargeObjID>
        + Send;
    /// Type of configuration objects for
    /// [`IDs`](UnicastLargeObjBusTypes::IDs).
    type IDsConfig: Default + Send;
    /// Type of errors that can occur creating an
    /// [`IDs`](UnicastLargeObjBusTypes::IDs).
    type IDsCreateError: Debug + Display;
    /// Type of wrapped large object messages.
    type LargeObjWrapper;
    /// Type of authenticated large object messages.
    type LargeObjAuthNMsg: AuthNed<Self::MsgPrin>;
    /// Type of message authenticators for large object protocol messages.
    type LargeObjMsgAuth: Create<Config = Self::LargeObjMsgAuthConfig>
        + MsgAuthN<
            LargeObjMsg<Self::HashID>,
            Self::LargeObjWrapper,
            Prin = Self::SessionPrin,
            AuthNMsg = Self::LargeObjAuthNMsg,
            SessionPrin = Self::SessionPrin
        >;
    /// Type of configuration objects for
    /// [`LargeObjMsgAuth`](UnicastLargeObjBusTypes::LargeObjMsgAuth).
    type LargeObjMsgAuthConfig: Send;
    /// Type of session authenticators.
    type SessionAuth: CreateWithParam<bool, Config = Self::SessionAuthConfig>
        + SessionAuthN<
            CompoundFlow<Self::Unix, Self::UDP>,
            Prin = Self::SessionPrin,
            AuthNSession = Self::AuthNSession,
            Param = (),
            NegotiateError = Self::SessionAuthNError
        >;
    /// Type of configuration objects for
    /// [`SessionAuth`](UnicastLargeObjBusTypes::SessionAuth).
    type SessionAuthConfig: Clone + Send;
    /// Type of errors that can occur in session authentication.
    type SessionAuthNError: ScopedError;
    /// Type of authenticated sessions produced by
    /// [`SessionAuth`](UnicastLargeObjBusTypes::SessionAuth).
    type AuthNSession: AuthNedMap<
            Self::SessionPrin,
            CompoundFlow<Self::Unix, Self::UDP>,
            CompoundFarChannelsLargeObjChan<Self::Hash, Self::Unix, Self::UDP>,
            Self::AuthNChan
        > + Session<
            PeerAddr = CompoundFarChannelXfrmPeerAddr,
            LocalAddr = CompoundFarChannelAddr
        > + Read
        + Write;
    /// Type of authenticated channels produced by
    /// [`SessionAuth`](UnicastLargeObjBusTypes::SessionAuth).
    type AuthNChan: Clone
        + AuthNed<Self::SessionPrin>
        + AuthNedDestruct<
            Self::SessionPrin,
            CompoundFarChannelsLargeObjChan<Self::Hash, Self::Unix, Self::UDP>
        > + PushStreamAdd<
            LargeObjMsg<Self::HashID>,
            PollThreadCtx<
                Self::SessionPrin,
                CompoundFarChannels<
                    Self::SessionAuth,
                    Self::AuthNChan,
                    Self::Unix,
                    Self::UDP,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsgCodec<Self::Hash>,
                    LargeObjMsgCodec<Self::Hash>
                >,
                Ctx
            >,
            BatchID = CodecBatchID,
            AddError = RefCellStreamError<
                CodecStreamError<LargeObjMsgEncodeError, std::io::Error>
            >
        > + PushStreamPrivate<
            PollThreadCtx<
                Self::SessionPrin,
                CompoundFarChannels<
                    Self::SessionAuth,
                    Self::AuthNChan,
                    Self::Unix,
                    Self::UDP,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsgCodec<Self::Hash>,
                    LargeObjMsgCodec<Self::Hash>
                >,
                Ctx
            >,
            BatchID = CodecBatchID,
            StartBatchError = RefCellStreamError<Infallible>,
            CancelBatchError = RefCellStreamError<Infallible>,
            FinishBatchError = RefCellStreamError<Infallible>
        > + LargeObjOfferStream<
            Self::HashID,
            PollThreadCtx<
                Self::SessionPrin,
                CompoundFarChannels<
                    Self::SessionAuth,
                    Self::AuthNChan,
                    Self::Unix,
                    Self::UDP,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsgCodec<Self::Hash>,
                    LargeObjMsgCodec<Self::Hash>
                >,
                Ctx
            >,
            Frags = OutboundFrags,
            PushFragError = RefCellStreamError<
                DatagramCodecFragError<
                    CodecStreamError<LargeObjMsgEncodeError, Error>
                >
            >,
            PushOfferError = RefCellStreamError<
                DatagramCodecFragError<
                    CodecStreamError<LargeObjMsgEncodeError, Error>
                >
            >
        > + PullStream<Self::LargeObjWrapper>;
    /// Type of message authenticators.
    type MsgAuth: Create<
            Config = Self::MsgAuthConfig,
            CreateError = Self::MsgAuthCreateError
        > + MsgAuthN<
            Self::InMsg,
            Self::Wrapper,
            Prin = Self::MsgPrin,
            AuthNMsg = Self::AuthNMsg,
            SessionPrin = Self::SessionPrin,
            Error = Self::MsgAuthError
        > + Send;
    /// Type of message authentication errors for
    /// [`MsgAuth`](UnicastLargeObjBusTypes::MsgAuth).
    type MsgAuthError: Debug + Display + ScopedError;
    /// Type of configuration objects for
    /// [`MsgAuth`](UnicastLargeObjBusTypes::MsgAuth).
    type MsgAuthConfig: Send;
    /// Type of errors that can occur creating a
    /// [`MsgAuth`](UnicastLargeObjBusTypes::MsgAuth).
    type MsgAuthCreateError: Debug + Display;
    /// Type of message encoders.
    type Encoder: Clone
        + Create<
            Config = Self::EncoderConfig,
            CreateError = Self::EncoderCreateError
        > + Encoder<Self::OutMsg, EncodeError = Self::EncodeError>
        + Send;
    /// Type of configuration objects for
    /// [`Encoder`](UnicastLargeObjBusTypes::Encoder).
    type EncoderConfig: Clone + Default + Send;
    /// Type of errors that can occur encoding messages.
    type EncodeError: Debug + Display + ScopedError;
    /// Type of errors that can occur encoding messages.
    type EncoderCreateError: Debug + Display + ScopedError;
    /// Type of message decoders.
    type Decoder: Create<
            Config = Self::DecoderConfig,
            CreateError = Self::DecoderCreateError
        > + Decoder<Self::Wrapper>
        + Send;
    /// Type of configuration objects for
    /// [`Decoder`](UnicastLargeObjBusTypes::Decoder).
    type DecoderConfig: Clone + Default + Send;
    /// Type of errors that can occur creating an
    /// [`Decoder`](UnicastLargeObjBusTypes::Decoder).
    type DecoderCreateError: Debug + Display + ScopedError;
    /// Type of
    /// [`DatagramXfrm`](constellation_common::net::DatagramXfrm)s for
    /// Unix sockets.
    type Unix: DatagramXfrmCreate<
            Config = UnixSocketPath,
            CreateError = Infallible,
            CreateParam = Self::UnixConfig,
            Error = Self::UnixError,
            PeerAddr = UnixSocketPath,
            LocalAddr = UnixSocketPath
        >;
    /// Type of configuration objects for
    /// [`Unix`](UnicastLargeObjBusTypes::Unix).
    type UnixConfig: Clone + Default + Send;
    /// Type of errors that can occur transforming datagrams with
    /// [`Unix`](UnicastLargeObjBusTypes::Unix).
    type UnixError: Debug + Display + ScopedError;
    /// Type of
    /// [`DatagramXfrm`](constellation_common::net::DatagramXfrm)s for
    /// UDP sockets.
    type UDP: DatagramXfrmCreate<
            Config = SocketAddr,
            CreateError = Infallible,
            CreateParam = Self::UDPConfig,
            Error = Self::UDPError,
            PeerAddr = SocketAddr,
            LocalAddr = SocketAddr
        >;
    /// Type of configuration objects for
    /// [`UDP`](UnicastLargeObjBusTypes::Unix).
    type UDPConfig: Clone + Default + Send;
    /// Type of errors that can occur transforming datagrams with
    /// [`UDP`](UnicastLargeObjBusTypes::UDP).
    type UDPError: Debug + Display + ScopedError;
    /// Type of epoch IDs.
    type Epoch: Clone + Debug + Default + Display + Eq + Hash;
    /// Type of epoch ID generators.
    type Epochs: Create<Config = Self::EpochsConfig>
        + Iterator<Item = Self::Epoch>;
    /// Type of configuration objects for
    /// [`Epochs`](UnicastLargeObjBusTypes::Epochs).
    type EpochsConfig: Default + Send;
    /// Type of resolvable names.
    type Origin: Clone + Debug + Display + Eq + Hash;
    /// Type of name resolvers.
    type Resolver: AddrsCreate<
            PollThreadCtx<
                Self::SessionPrin,
                CompoundFarChannels<
                    Self::SessionAuth,
                    Self::AuthNChan,
                    Self::Unix,
                    Self::UDP,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsgCodec<Self::Hash>,
                    LargeObjMsgCodec<Self::Hash>
                >,
                Ctx
            >,
            Addr = CompoundFarChannelXfrmPeerAddr,
            Origin = Self::Origin,
            OriginConfig = CompoundFarEndpoint,
            Config = Self::ResolverConfig
        >;
    /// Type of configuration objects for
    /// [`Resolver`](UnicastLargeObjBusTypes::Resolver).
    type ResolverConfig: Clone + Default + Send;
    /// Type of message receivers.
    type Recv: Clone + AuthNMsgRecv<Self::MsgPrin, Self::AuthNMsg> + Send;
    /// Type of message outboxes.
    type Msgs: LargeObjMsgs<Self::Hash, Self::OutMsg> + Send;
}

/// Type trait for multicast datagram bus types.
///
/// # Type Parameters
///
/// - `Ctx`: Type of contexts.
pub trait MulticastDatagramBusTypes<Ctx>
where
    Ctx: 'static + NSNameCachesCtx + Send {
    /// Type of outbound messages.
    type OutMsg: Clone;
    /// Type of inbound messages.
    type InMsg;
    /// Type of wrapped inbound messages.
    type Wrapper;
    /// Type of message principals.
    type MsgPrin: Clone + Display + Eq + Hash;
    /// Type of session principals.
    type SessionPrin: Display + Send + Sync;
    /// Type of authenticated messages.
    type AuthNMsg: AuthNed<Self::MsgPrin>;
    /// Type of session authenticators.
    type SessionAuth: CreateWithParam<bool, Config = Self::SessionAuthConfig>
        + SessionAuthN<
            CompoundFlow<Self::Unix, Self::UDP>,
            Prin = Self::SessionPrin,
            AuthNSession = Self::AuthNSession,
            Param = (),
            NegotiateError = Self::SessionAuthNError
        >;
    /// Type of configuration objects for
    /// [`SessionAuth`](MulticastDatagramBusTypes::SessionAuth).
    type SessionAuthConfig: Clone + Send;
    /// Type of errors that can occur in session authentication.
    type SessionAuthNError: ScopedError;
    /// Type of authenticated sessions produced by
    /// [`SessionAuth`](MulticastDatagramBusTypes::SessionAuth).
    type AuthNSession: AuthNedMap<
            Self::SessionPrin,
            CompoundFlow<Self::Unix, Self::UDP>,
            CompoundFarChannelsDatagramChan<
                Self::Wrapper,
                Self::OutMsg,
                Self::Unix,
                Self::UDP,
                Self::Encoder,
                Self::Decoder
            >,
            Self::AuthNChan
        > + Session<
            PeerAddr = CompoundFarChannelXfrmPeerAddr,
            LocalAddr = CompoundFarChannelAddr
        > + Read
        + Write;
    /// Type of authenticated channels produced by
    /// [`SessionAuth`](MulticastDatagramBusTypes::SessionAuth).
    type AuthNChan: Clone
        + AuthNed<Self::SessionPrin>
        + AuthNedDestruct<
            Self::SessionPrin,
            CompoundFarChannelsDatagramChan<
                Self::Wrapper,
                Self::OutMsg,
                Self::Unix,
                Self::UDP,
                Self::Encoder,
                Self::Decoder
            >
        > + PushStreamAdd<
            Self::OutMsg,
            PollThreadCtx<
                Self::SessionPrin,
                CompoundFarChannels<
                    Self::SessionAuth,
                    Self::AuthNChan,
                    Self::Unix,
                    Self::UDP,
                    Self::OutMsg,
                    Self::Wrapper,
                    Self::Encoder,
                    Self::Decoder
                >,
                Ctx
            >,
            BatchID = CodecBatchID,
            AddError = RefCellStreamError<
                CodecStreamError<Self::EncodeError, std::io::Error>
            >
        > + PushStreamPrivate<
            PollThreadCtx<
                Self::SessionPrin,
                CompoundFarChannels<
                    Self::SessionAuth,
                    Self::AuthNChan,
                    Self::Unix,
                    Self::UDP,
                    Self::OutMsg,
                    Self::Wrapper,
                    Self::Encoder,
                    Self::Decoder
                >,
                Ctx
            >,
            SelectError = RefCellStreamError<Infallible>,
            CreateBatchError = RefCellStreamError<Infallible>,
            StartBatchError = RefCellStreamError<Infallible>,
            CancelBatchError = RefCellStreamError<Infallible>,
            FinishBatchError = RefCellStreamError<Infallible>
        > + PullStream<Self::Wrapper>;
    /// Type of message authenticators.
    type MsgAuth: Create<Config = Self::MsgAuthConfig>
        + MsgAuthN<
            Self::InMsg,
            Self::Wrapper,
            Prin = Self::MsgPrin,
            AuthNMsg = Self::AuthNMsg,
            SessionPrin = Self::SessionPrin
        >;
    /// Type of configuration objects for
    /// [`MsgAuth`](MulticastDatagramBusTypes::MsgAuth).
    type MsgAuthConfig: Send;
    /// Type of message encoders.
    type Encoder: Create<
            Config = Self::EncoderConfig,
            CreateError = Self::EncoderCreateError
        > + Encoder<Self::OutMsg>;
    /// Type of configuration objects for
    /// [`Encoder`](MulticastDatagramBusTypes::Encoder).
    type EncoderConfig: Clone + Default + Send;
    /// Type of errors that can occur encoding messages.
    type EncodeError: Debug + Display + ScopedError;
    /// Type of errors that can occur creating an
    /// [`Encoder`](MulticastDatagramBusTypes::Encoder).
    type EncoderCreateError: Debug + Display + ScopedError;
    /// Type of message decoders.
    type Decoder: Create<
            Config = Self::DecoderConfig,
            CreateError = Self::DecoderCreateError
        > + Decoder<Self::Wrapper>;
    /// Type of configuration objects for
    /// [`Decoder`](MulticastDatagramBusTypes::Decoder).
    type DecoderConfig: Clone + Default + Send;
    /// Type of errors that can occur creating an
    /// [`Decoder`](MulticastDatagramBusTypes::Decoder).
    type DecoderCreateError: Debug + Display + ScopedError;
    /// Type of
    /// [`DatagramXfrm`](constellation_common::net::DatagramXfrm)s for
    /// Unix sockets.
    type Unix: DatagramXfrmCreate<
            Config = UnixSocketPath,
            CreateError = Infallible,
            CreateParam = Self::UnixConfig,
            Error = Self::UnixError,
            PeerAddr = UnixSocketPath,
            LocalAddr = UnixSocketPath
        >;
    /// Type of configuration objects for
    /// [`Unix`](MulticastDatagramBusTypes::Unix).
    type UnixConfig: Clone + Default + Send;
    /// Type of errors that can occur transforming datagrams with
    /// [`Unix`](MulticastDatagramBusTypes::Unix).
    type UnixError: Debug + Display + ScopedError;
    /// Type of
    /// [`DatagramXfrm`](constellation_common::net::DatagramXfrm)s for
    /// UDP sockets.
    type UDP: DatagramXfrmCreate<
            Config = SocketAddr,
            CreateError = Infallible,
            CreateParam = Self::UDPConfig,
            Error = Self::UDPError,
            PeerAddr = SocketAddr,
            LocalAddr = SocketAddr
        >;
    /// Type of configuration objects for
    /// [`UDP`](MulticastDatagramBusTypes::UDP).
    type UDPConfig: Clone + Default + Send;
    /// Type of errors that can occur transforming datagrams with
    /// [`UDP`](MulticastDatagramBusTypes::UDP).
    type UDPError: Debug + Display + ScopedError;
    /// Type of epoch IDs.
    type Epoch: Clone + Debug + Default + Display + Eq + Hash;
    /// Type of epoch ID generators.
    type Epochs: Create<Config = Self::EpochsConfig>
        + Iterator<Item = Self::Epoch>;
    /// Type of configuration objects for
    /// [`Epochs`](MulticastDatagramBusTypes::Epochs).
    type EpochsConfig: Default + Send;
    /// Type of resolvable names.
    type Origin: Clone + Debug + Display + Eq + Hash;
    /// Type of name resolvers.
    type Resolver: AddrsCreate<
            PollThreadCtx<
                Self::SessionPrin,
                CompoundFarChannels<
                    Self::SessionAuth,
                    Self::AuthNChan,
                    Self::Unix,
                    Self::UDP,
                    Self::OutMsg,
                    Self::Wrapper,
                    Self::Encoder,
                    Self::Decoder
                >,
                Ctx
            >,
            Addr = CompoundFarChannelXfrmPeerAddr,
            Origin = Self::Origin,
            OriginConfig = CompoundFarEndpoint,
            Config = Self::ResolverConfig
        >;
    /// Type of configuration objects for
    /// [`Resolver`](MulticastDatagramBusTypes::Resolver).
    type ResolverConfig: Clone + Default + Send;
    /// Type of message receivers.
    type Recv: AuthNMsgRecv<Self::MsgPrin, Self::AuthNMsg> + Send;
    /// Type of message outboxes.
    type Msgs: SharedMsgs<MulticastStreamIdx, Self::OutMsg> + Send;
}

/// Type trait for multicast large object bus types.
///
/// # Type Parameters
///
/// - `Ctx`: Type of contexts.
pub trait MulticastLargeObjBusTypes<Ctx>
where
    Ctx: 'static + NSNameCachesCtx + Send {
    /// Type of outbound messages.
    type OutMsg: Clone + Send;
    /// Type of inbound messages.
    type InMsg: Send;
    /// Type of wrapped inbound messages.
    type Wrapper;
    /// Type of message principals.
    type MsgPrin: Clone + Debug + Display + Eq + Hash;
    /// Type of session principals.
    type SessionPrin: Clone + Debug + Display + Eq + Hash + Send + Sync;
    /// Type of authenticated messages.
    type AuthNMsg: AuthNed<Self::MsgPrin>
        + AuthNedDestruct<Self::MsgPrin, Self::InMsg>;
    /// Type of hash algorithm.
    type Hash: Clone
        + Default
        + Create<Config = Self::HashConfig, CreateError = Self::HashCreateError>
        + HashAlgo<HashID = Self::HashID>
        + Send;
    /// Type of hash IDs.
    type HashID: Clone + Debug + Display + Eq + Hash + HashID + Send;
    /// Type of configuration objects for
    /// [`Hash`](MulticastLargeObjBusTypes::Hash).
    type HashConfig: Default;
    /// Type of errors that can occur creating a
    /// [`Hash`](MulticastLargeObjBusTypes::Hash).
    type HashCreateError: Debug + Display;
    /// Type of ID generators.
    type IDs: Create<Config = Self::IDsConfig, CreateError = Self::IDsCreateError>
        + Iterator<Item = LargeObjID>
        + Send;
    /// Type of configuration objects for
    /// [`IDs`](MulticastLargeObjBusTypes::IDs).
    type IDsConfig: Default + Send;
    /// Type of errors that can occur creating an
    /// [`IDs`](MulticastLargeObjBusTypes::IDs).
    type IDsCreateError: Debug + Display;
    /// Type of wrapped large object messages.
    type LargeObjWrapper;
    /// Type of authenticated large object messages.
    type LargeObjAuthNMsg: AuthNed<Self::MsgPrin>;
    /// Type of message authenticators for large object protocol messages.
    type LargeObjMsgAuth: Create<Config = Self::LargeObjMsgAuthConfig>
        + MsgAuthN<
            LargeObjMsg<Self::HashID>,
            Self::LargeObjWrapper,
            Prin = Self::SessionPrin,
            AuthNMsg = Self::LargeObjAuthNMsg,
            SessionPrin = Self::SessionPrin
        >;
    /// Type of configuration objects for
    /// [`LargeObjMsgAuth`](MulticastLargeObjBusTypes::LargeObjMsgAuth).
    type LargeObjMsgAuthConfig: Send;
    /// Type of session authenticators.
    type SessionAuth: CreateWithParam<bool, Config = Self::SessionAuthConfig>
        + SessionAuthN<
            CompoundFlow<Self::Unix, Self::UDP>,
            Prin = Self::SessionPrin,
            AuthNSession = Self::AuthNSession,
            Param = (),
            NegotiateError = Self::SessionAuthNError
        >;
    /// Type of configuration objects for
    /// [`SessionAuth`](MulticastLargeObjBusTypes::SessionAuth).
    type SessionAuthConfig: Clone + Send;
    /// Type of errors that can occur in session authentication.
    type SessionAuthNError: ScopedError;
    /// Type of authenticated sessions produced by
    /// [`SessionAuth`](MulticastLargeObjBusTypes::SessionAuth).
    type AuthNSession: AuthNedMap<
            Self::SessionPrin,
            CompoundFlow<Self::Unix, Self::UDP>,
            CompoundFarChannelsLargeObjChan<Self::Hash, Self::Unix, Self::UDP>,
            Self::AuthNChan
        > + Session<
            PeerAddr = CompoundFarChannelXfrmPeerAddr,
            LocalAddr = CompoundFarChannelAddr
        > + Read
        + Write;
    /// Type of authenticated channels produced by
    /// [`SessionAuth`](MulticastLargeObjBusTypes::SessionAuth).
    type AuthNChan: Clone
        + AuthNed<Self::SessionPrin>
        + AuthNedDestruct<
            Self::SessionPrin,
            CompoundFarChannelsLargeObjChan<Self::Hash, Self::Unix, Self::UDP>
        > + PushStreamAdd<
            LargeObjMsg<Self::HashID>,
            PollThreadCtx<
                Self::SessionPrin,
                CompoundFarChannels<
                    Self::SessionAuth,
                    Self::AuthNChan,
                    Self::Unix,
                    Self::UDP,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsgCodec<Self::Hash>,
                    LargeObjMsgCodec<Self::Hash>
                >,
                Ctx
            >,
            BatchID = CodecBatchID,
            AddError = RefCellStreamError<
                CodecStreamError<LargeObjMsgEncodeError, std::io::Error>
            >
        > + PushStreamPrivate<
            PollThreadCtx<
                Self::SessionPrin,
                CompoundFarChannels<
                    Self::SessionAuth,
                    Self::AuthNChan,
                    Self::Unix,
                    Self::UDP,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsgCodec<Self::Hash>,
                    LargeObjMsgCodec<Self::Hash>
                >,
                Ctx
            >,
            BatchID = CodecBatchID,
            SelectError = RefCellStreamError<Infallible>,
            CreateBatchError = RefCellStreamError<Infallible>,
            StartBatchError = RefCellStreamError<Infallible>,
            CancelBatchError = RefCellStreamError<Infallible>,
            FinishBatchError = RefCellStreamError<Infallible>
        > + LargeObjOfferStream<
            Self::HashID,
            PollThreadCtx<
                Self::SessionPrin,
                CompoundFarChannels<
                    Self::SessionAuth,
                    Self::AuthNChan,
                    Self::Unix,
                    Self::UDP,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsgCodec<Self::Hash>,
                    LargeObjMsgCodec<Self::Hash>
                >,
                Ctx
            >,
            Frags = OutboundFrags,
            PushFragError = RefCellStreamError<
                DatagramCodecFragError<
                    CodecStreamError<LargeObjMsgEncodeError, Error>
                >
            >,
            PushOfferError = RefCellStreamError<
                DatagramCodecFragError<
                    CodecStreamError<LargeObjMsgEncodeError, Error>
                >
            >
        > + PullStream<Self::LargeObjWrapper>;
    /// Type of message authenticators.
    type MsgAuth: Create<
            Config = Self::MsgAuthConfig,
            CreateError = Self::MsgAuthCreateError
        > + MsgAuthN<
            Self::InMsg,
            Self::Wrapper,
            Prin = Self::MsgPrin,
            AuthNMsg = Self::AuthNMsg,
            SessionPrin = Self::SessionPrin,
            Error = Self::MsgAuthError
        > + Send;
    /// Type of message authentication errors for
    /// [`MsgAuth`](MulticastLargeObjBusTypes::MsgAuth).
    type MsgAuthError: Debug + Display + ScopedError;
    /// Type of configuration objects for
    /// [`MsgAuth`](MulticastLargeObjBusTypes::MsgAuth).
    type MsgAuthConfig: Send;
    /// Type of errors that can occur creating a
    /// [`MsgAuth`](MulticastLargeObjBusTypes::MsgAuth).
    type MsgAuthCreateError: Debug + Display;
    /// Type of message encoders.
    type Encoder: Clone
        + Create<
            Config = Self::EncoderConfig,
            CreateError = Self::EncoderCreateError
        > + Encoder<Self::OutMsg, EncodeError = Self::EncodeError>
        + Send;
    /// Type of configuration objects for
    /// [`Encoder`](MulticastLargeObjBusTypes::Encoder).
    type EncoderConfig: Clone + Default + Send;
    /// Type of errors that can occur encoding messages.
    type EncodeError: Debug + Display + ScopedError;
    /// Type of errors that can occur encoding messages.
    type EncoderCreateError: Debug + Display + ScopedError;
    /// Type of message decoders.
    type Decoder: Create<
            Config = Self::DecoderConfig,
            CreateError = Self::DecoderCreateError
        > + Decoder<Self::Wrapper>
        + Send;
    /// Type of configuration objects for
    /// [`Decoder`](MulticastLargeObjBusTypes::Decoder).
    type DecoderConfig: Clone + Default + Send;
    /// Type of errors that can occur decoding messages.
    type DecoderCreateError: Debug + Display + ScopedError;
    /// Type of
    /// [`DatagramXfrm`](constellation_common::net::DatagramXfrm)s for
    /// Unix sockets.
    type Unix: DatagramXfrmCreate<
            Config = UnixSocketPath,
            CreateError = Infallible,
            CreateParam = Self::UnixConfig,
            Error = Self::UnixError,
            PeerAddr = UnixSocketPath,
            LocalAddr = UnixSocketPath
        >;
    /// Type of configuration objects for
    /// [`Unix`](MulticastLargeObjBusTypes::Unix).
    type UnixConfig: Clone + Default + Send;
    /// Type of errors that can occur transforming datagrams with
    /// [`Unix`](MulticastLargeObjBusTypes::Unix).
    type UnixError: Debug + Display + ScopedError;
    /// Type of
    /// [`DatagramXfrm`](constellation_common::net::DatagramXfrm)s for
    /// UDP sockets.
    type UDP: DatagramXfrmCreate<
            Config = SocketAddr,
            CreateError = Infallible,
            CreateParam = Self::UDPConfig,
            Error = Self::UDPError,
            PeerAddr = SocketAddr,
            LocalAddr = SocketAddr
        >;
    /// Type of configuration objects for
    /// [`UDP`](MulticastLargeObjBusTypes::Unix).
    type UDPConfig: Clone + Default + Send;
    /// Type of errors that can occur transforming datagrams with
    /// [`UDP`](MulticastLargeObjBusTypes::UDP).
    type UDPError: Debug + Display + ScopedError;
    /// Type of epoch IDs.
    type Epoch: Clone + Debug + Default + Display + Eq + Hash;
    /// Type of epoch ID generators.
    type Epochs: Create<Config = Self::EpochsConfig>
        + Iterator<Item = Self::Epoch>;
    /// Type of configuration objects for
    /// [`Epochs`](MulticastLargeObjBusTypes::Epochs).
    type EpochsConfig: Default + Send;
    /// Type of resolvable names.
    type Origin: Clone + Debug + Display + Eq + Hash + Send;
    /// Type of name resolvers.
    type Resolver: AddrsCreate<
            PollThreadCtx<
                Self::SessionPrin,
                CompoundFarChannels<
                    Self::SessionAuth,
                    Self::AuthNChan,
                    Self::Unix,
                    Self::UDP,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsgCodec<Self::Hash>,
                    LargeObjMsgCodec<Self::Hash>
                >,
                Ctx
            >,
            Addr = CompoundFarChannelXfrmPeerAddr,
            Origin = Self::Origin,
            OriginConfig = CompoundFarEndpoint,
            Config = Self::ResolverConfig
        >;
    /// Type of configuration objects for
    /// [`Resolver`](MulticastLargeObjBusTypes::Resolver).
    type ResolverConfig: Clone + Default + Send;
    /// Type of message receivers.
    type Recv: Clone + AuthNMsgRecv<Self::MsgPrin, Self::AuthNMsg> + Send;
    /// Type of message outboxes.
    type Msgs: LargeObjMsgs<Self::Hash, Self::OutMsg> + Send;
}

/// Type trait for
/// [`SessionDispatch`](crate::bus::dispatch::SessionDispatch).
pub trait SessionDispatchTypes {
    /// Type of session principals.
    type SessionPrin: Display + Send + Sync;
    /// Type of message outboxes.
    type Msgs: Send;
    /// Type of message receivers.
    type Recv: Send;
}

/// Type trait for dispatch datagram bus types.
///
/// # Type Parameters
///
/// - `Ctx`: Type of contexts.
pub trait DispatchDatagramBusTypes<Ctx>
where
    Ctx: 'static + NSNameCachesCtx + Send {
    /// Type of outbound messages.
    type InMsg: Send;
    /// Type of inbound messages.
    type OutMsg: Clone + Send;
    /// Type of wrapped inbound messages.
    type Wrapper;
    /// Type of message principals.
    type MsgPrin: Clone + Display + Eq + Hash;
    /// Type of session principals.
    type SessionPrin: Display + Send + Sync;
    /// Type of authenticated messages.
    type AuthNMsg: AuthNed<Self::MsgPrin>;
    /// Type of session authenticators.
    type SessionAuth: CreateWithParam<bool, Config = Self::SessionAuthConfig>
        + SessionAuthN<
            CompoundFlow<Self::Unix, Self::UDP>,
            Prin = Self::SessionPrin,
            AuthNSession = Self::AuthNSession,
            Param = (),
            NegotiateError = Self::SessionAuthNError
        >;
    /// Type of configuration objects for
    /// [`SessionAuth`](DispatchDatagramBusTypes::SessionAuth).
    type SessionAuthConfig: Clone + Send;
    /// Type of errors that can occur in session authentication.
    type SessionAuthNError: ScopedError;
    /// Type of authenticated sessions produced by
    /// [`SessionAuth`](DispatchDatagramBusTypes::SessionAuth).
    type AuthNSession: AuthNedMap<
            Self::SessionPrin,
            CompoundFlow<Self::Unix, Self::UDP>,
            CompoundFarChannelsDatagramChan<
                Self::Wrapper,
                Self::OutMsg,
                Self::Unix,
                Self::UDP,
                Self::Encoder,
                Self::Decoder
            >,
            Self::AuthNChan
        > + Session<
            PeerAddr = CompoundFarChannelXfrmPeerAddr,
            LocalAddr = CompoundFarChannelAddr
        > + Read
        + Write;
    /// Type of authenticated channels produced by
    /// [`SessionAuth`](DispatchDatagramBusTypes::SessionAuth).
    type AuthNChan: Clone
        + AuthNed<Self::SessionPrin>
        + AuthNedDestruct<
            Self::SessionPrin,
            CompoundFarChannelsDatagramChan<
                Self::Wrapper,
                Self::OutMsg,
                Self::Unix,
                Self::UDP,
                Self::Encoder,
                Self::Decoder
            >
        > + PushStreamAdd<
            Self::OutMsg,
            DispatchThreadCtx<
                CompoundFarChannels<
                    Self::SessionAuth,
                    Self::AuthNChan,
                    Self::Unix,
                    Self::UDP,
                    Self::OutMsg,
                    Self::Wrapper,
                    Self::Encoder,
                    Self::Decoder
                >,
                Ctx
            >,
            BatchID = CodecBatchID,
            AddError = RefCellStreamError<
                CodecStreamError<Self::EncodeError, std::io::Error>
            >
        > + PushStreamPrivate<
            DispatchThreadCtx<
                CompoundFarChannels<
                    Self::SessionAuth,
                    Self::AuthNChan,
                    Self::Unix,
                    Self::UDP,
                    Self::OutMsg,
                    Self::Wrapper,
                    Self::Encoder,
                    Self::Decoder
                >,
                Ctx
            >,
            StartBatchError = RefCellStreamError<Infallible>,
            CancelBatchError = RefCellStreamError<Infallible>,
            FinishBatchError = RefCellStreamError<Infallible>
        > + PullStream<Self::Wrapper>;
    /// Type of message authenticators.
    type MsgAuth: Clone
        + Create<
            Config = Self::MsgAuthConfig,
            CreateError = Self::MsgAuthCreateError
        > + MsgAuthN<
            Self::InMsg,
            Self::Wrapper,
            Prin = Self::MsgPrin,
            AuthNMsg = Self::AuthNMsg,
            SessionPrin = Self::SessionPrin
        >;
    /// Type of configuration objects for
    /// [`MsgAuth`](DispatchDatagramBusTypes::MsgAuth).
    type MsgAuthConfig: Clone + Send;
    /// Type of errors that can occur creating a
    /// [`MsgAuth`](DispatchDatagramBusTypes::MsgAuth).
    type MsgAuthCreateError: Debug + Display + ScopedError;
    /// Type of message encoders.
    type Encoder: Create<
            Config = Self::EncoderConfig,
            CreateError = Self::EncoderCreateError
        > + Encoder<Self::OutMsg>;
    /// Type of configuration objects for
    /// [`Encoder`](DispatchDatagramBusTypes::Encoder).
    type EncoderConfig: Clone + Default + Send;
    /// Type of errors that can occur encoding messages.
    type EncodeError: Debug + Display + ScopedError;
    /// Type of errors that can occur creating an
    /// [`Encoder`](DispatchDatagramBusTypes::Encoder).
    type EncoderCreateError: Debug + Display + ScopedError;
    /// Type of message decoders.
    type Decoder: Create<
            Config = Self::DecoderConfig,
            CreateError = Self::DecoderCreateError
        > + Decoder<Self::Wrapper>;
    /// Type of configuration objects for
    /// [`Decoder`](DispatchDatagramBusTypes::Decoder).
    type DecoderConfig: Clone + Default + Send;
    /// [`Decoder`](DispatchDatagramBusTypes::Decoder).
    type DecoderCreateError: Debug + Display + ScopedError;
    /// Type of
    /// [`DatagramXfrm`](constellation_common::net::DatagramXfrm)s for
    /// Unix sockets.
    type Unix: DatagramXfrmCreate<
            Config = UnixSocketPath,
            CreateError = Infallible,
            CreateParam = Self::UnixConfig,
            Error = Self::UnixError,
            PeerAddr = UnixSocketPath,
            LocalAddr = UnixSocketPath
        >;
    /// Type of configuration objects for
    /// [`Unix`](DispatchDatagramBusTypes::Unix).
    type UnixConfig: Clone + Default + Send;
    /// Type of errors that can occur transforming datagrams with
    /// [`Unix`](DispatchDatagramBusTypes::Unix).
    type UnixError: Debug + Display + ScopedError;
    /// Type of
    /// [`DatagramXfrm`](constellation_common::net::DatagramXfrm)s for
    /// UDP sockets.
    type UDP: DatagramXfrmCreate<
            Config = SocketAddr,
            CreateError = Infallible,
            CreateParam = Self::UDPConfig,
            Error = Self::UDPError,
            PeerAddr = SocketAddr,
            LocalAddr = SocketAddr
        >;
    /// Type of configuration objects for
    /// [`UDP`](DispatchDatagramBusTypes::UDP).
    type UDPConfig: Clone + Default + Send;
    /// Type of errors that can occur transforming datagrams with
    /// [`UDP`](DispatchDatagramBusTypes::UDP).
    type UDPError: Debug + Display + ScopedError;
    /// Type of epoch IDs.
    type Epoch: Clone + Debug + Default + Display + Eq + Hash;
    /// Type of epoch ID generators.
    type Epochs: Create<
            Config = Self::EpochsConfig,
            CreateError = Self::EpochsCreateError
        > + Iterator<Item = Self::Epoch>;
    /// Type of configuration objects for
    /// [`Epochs`](DispatchDatagramBusTypes::Epochs).
    type EpochsConfig: Clone + Default + Send;
    /// Type of errors that can occur creating an
    /// [`Epochs`](DispatchDatagramBusTypes::Epochs).
    type EpochsCreateError: Debug + Display + ScopedError;
    /// Type of resolvable names.
    type Origin: Clone + Debug + Display + Eq + Hash;
    /// Type of name resolvers.
    type Resolver: AddrsCreate<
            DispatchThreadCtx<
                CompoundFarChannels<
                    Self::SessionAuth,
                    Self::AuthNChan,
                    Self::Unix,
                    Self::UDP,
                    Self::OutMsg,
                    Self::Wrapper,
                    Self::Encoder,
                    Self::Decoder
                >,
                Ctx
            >,
            Addr = CompoundFarChannelXfrmPeerAddr,
            Origin = Self::Origin,
            OriginConfig = CompoundFarEndpoint,
            Config = Self::ResolverConfig
        >;
    /// Type of configuration objects for
    /// [`Resolver`](DispatchDatagramBusTypes::Resolver).
    type ResolverConfig: Clone + Default + Send;
    /// Type of message outboxes.
    type Msgs: PrivateMsgs<Self::OutMsg> + Send;
    /// Type of errors that can occur receiving messages.
    type RecvError: Debug + Display + ScopedError;
    /// Type of message receivers.
    type Recv: 'static
        + AuthNMsgRecv<Self::MsgPrin, Self::AuthNMsg, RecvError = Self::RecvError>
        + Send;
    /// Type trait for the dispatcher.
    type DispTypes: SessionDispatchTypes<
            SessionPrin = Self::SessionPrin,
            Msgs = Self::Msgs,
            Recv = Self::Recv
        >;
}

/// Type trait for dispatch large-object bus types.
///
/// # Type Parameters
///
/// - `Ctx`: Type of contexts.
pub trait DispatchLargeObjBusTypes<Ctx>
where
    Ctx: 'static + NSNameCachesCtx + Send {
    /// Type of outbound messages.
    type InMsg: Send;
    /// Type of inbound messages.
    type OutMsg: Clone + Send;
    /// Type of wrapped inbound messages.
    type Wrapper;
    /// Type of message principals.
    type MsgPrin: Clone + Debug + Display + Eq + Hash;
    /// Type of session principals.
    type SessionPrin: Clone + Debug + Display + Eq + Hash + Send + Sync;
    /// Type of authenticated messages.
    type AuthNMsg: AuthNed<Self::MsgPrin>
        + AuthNedDestruct<Self::MsgPrin, Self::InMsg>;
    /// Type of hash algorithm.
    type Hash: Clone
        + Default
        + Create<Config = Self::HashConfig, CreateError = Self::HashCreateError>
        + HashAlgo<HashID = Self::HashID>
        + Send;
    /// Type of hash IDs.
    type HashID: Clone + Debug + Display + Eq + Hash + HashID + Send;
    /// Type of configuration objects for
    /// [`Hash`](DispatchLargeObjBusTypes::Hash).
    type HashConfig: Clone + Default + Send;
    /// Type of errors that can occur creating a
    /// [`Hash`](DispatchLargeObjBusTypes::Hash).
    type HashCreateError: Debug + Display + ScopedError;
    /// Type of ID generators.
    type IDs: Create<Config = Self::IDsConfig, CreateError = Self::IDsCreateError>
        + Iterator<Item = LargeObjID>
        + Send;
    /// Type of configuration objects for
    /// [`IDs`](DispatchLargeObjBusTypes::IDs).
    type IDsConfig: Clone + Default + Send;
    /// Type of errors that can occur creating an
    /// [`IDs`](DispatchLargeObjBusTypes::IDs).
    type IDsCreateError: Debug + Display + ScopedError;
    /// Type of wrapped large object messages.
    type LargeObjWrapper;
    /// Type of authenticated large object messages.
    type LargeObjAuthNMsg: AuthNed<Self::MsgPrin>;
    /// Type of message authenticators for large object protocol messages.
    type LargeObjMsgAuth: Create<
            Config = Self::LargeObjMsgAuthConfig,
            CreateError = Self::LargeObjMsgAuthCreateError
        > + MsgAuthN<
            LargeObjMsg<Self::HashID>,
            Self::LargeObjWrapper,
            Prin = Self::SessionPrin,
            AuthNMsg = Self::LargeObjAuthNMsg,
            SessionPrin = Self::SessionPrin
        >;
    /// Type of configuration objects for
    /// [`LargeObjMsgAuth`](DispatchLargeObjBusTypes::LargeObjMsgAuth).
    type LargeObjMsgAuthConfig: Clone + Send;
    /// Type of errors that can occur creating a
    /// [`LargeObjMsgAuth`](DispatchLargeObjBusTypes::LargeObjMsgAuth).
    type LargeObjMsgAuthCreateError: Debug + Display + ScopedError;
    /// Type of session authenticators.
    type SessionAuth: CreateWithParam<bool, Config = Self::SessionAuthConfig>
        + SessionAuthN<
            CompoundFlow<Self::Unix, Self::UDP>,
            Prin = Self::SessionPrin,
            AuthNSession = Self::AuthNSession,
            Param = (),
            NegotiateError = Self::SessionAuthNError
        >;
    /// Type of configuration objects for
    /// [`SessionAuth`](DispatchLargeObjBusTypes::SessionAuth).
    type SessionAuthConfig: Clone + Send;
    /// Type of errors that can occur in session authentication.
    type SessionAuthNError: ScopedError;
    /// Type of authenticated sessions produced by
    /// [`SessionAuth`](DispatchLargeObjBusTypes::SessionAuth).
    type AuthNSession: AuthNedMap<
            Self::SessionPrin,
            CompoundFlow<Self::Unix, Self::UDP>,
            CompoundFarChannelsLargeObjChan<Self::Hash, Self::Unix, Self::UDP>,
            Self::AuthNChan
        > + Session<
            PeerAddr = CompoundFarChannelXfrmPeerAddr,
            LocalAddr = CompoundFarChannelAddr
        > + Read
        + Write;
    /// Type of authenticated channels produced by
    /// [`SessionAuth`](DispatchLargeObjBusTypes::SessionAuth).
    type AuthNChan: Clone
        + AuthNed<Self::SessionPrin>
        + AuthNedDestruct<
            Self::SessionPrin,
            CompoundFarChannelsLargeObjChan<Self::Hash, Self::Unix, Self::UDP>
        > + PushStreamAdd<
            LargeObjMsg<Self::HashID>,
            DispatchThreadCtx<
                CompoundFarChannels<
                    Self::SessionAuth,
                    Self::AuthNChan,
                    Self::Unix,
                    Self::UDP,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsgCodec<Self::Hash>,
                    LargeObjMsgCodec<Self::Hash>
                >,
                Ctx
            >,
            BatchID = CodecBatchID,
            AddError = RefCellStreamError<
                CodecStreamError<LargeObjMsgEncodeError, std::io::Error>
            >
        > + PushStreamPrivate<
            DispatchThreadCtx<
                CompoundFarChannels<
                    Self::SessionAuth,
                    Self::AuthNChan,
                    Self::Unix,
                    Self::UDP,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsgCodec<Self::Hash>,
                    LargeObjMsgCodec<Self::Hash>
                >,
                Ctx
            >,
            BatchID = CodecBatchID,
            StartBatchError = RefCellStreamError<Infallible>,
            CancelBatchError = RefCellStreamError<Infallible>,
            FinishBatchError = RefCellStreamError<Infallible>
        > + LargeObjOfferStream<
            Self::HashID,
            DispatchThreadCtx<
                CompoundFarChannels<
                    Self::SessionAuth,
                    Self::AuthNChan,
                    Self::Unix,
                    Self::UDP,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsgCodec<Self::Hash>,
                    LargeObjMsgCodec<Self::Hash>
                >,
                Ctx
            >,
            Frags = OutboundFrags,
            PushFragError = RefCellStreamError<
                DatagramCodecFragError<
                    CodecStreamError<LargeObjMsgEncodeError, Error>
                >
            >,
            PushOfferError = RefCellStreamError<
                DatagramCodecFragError<
                    CodecStreamError<LargeObjMsgEncodeError, Error>
                >
            >
        > + PullStream<Self::LargeObjWrapper>;
    /// Type of message authenticators.
    type MsgAuth: Clone
        + Create<
            Config = Self::MsgAuthConfig,
            CreateError = Self::MsgAuthCreateError
        > + MsgAuthN<
            Self::InMsg,
            Self::Wrapper,
            Prin = Self::MsgPrin,
            AuthNMsg = Self::AuthNMsg,
            SessionPrin = Self::SessionPrin,
            Error = Self::MsgAuthError
        > + Send;
    /// Type of message authentication errors for
    /// [`MsgAuth`](DispatchLargeObjBusTypes::MsgAuth).
    type MsgAuthError: Debug + Display + ScopedError;
    /// Type of configuration objects for
    /// [`MsgAuth`](DispatchLargeObjBusTypes::MsgAuth).
    type MsgAuthConfig: Clone + Send;
    /// Type of errors that can occur creating a
    /// [`MsgAuth`](DispatchLargeObjBusTypes::MsgAuth).
    type MsgAuthCreateError: Debug + Display + ScopedError;
    /// Type of message encoders.
    type Encoder: Clone
        + Create<
            Config = Self::EncoderConfig,
            CreateError = Self::EncoderCreateError
        > + Encoder<Self::OutMsg, EncodeError = Self::EncodeError>
        + Send;
    /// Type of configuration objects for
    /// [`Encoder`](DispatchLargeObjBusTypes::Encoder).
    type EncoderConfig: Clone + Default + Send;
    /// Type of errors that can occur encoding messages.
    type EncodeError: Debug + Display + ScopedError;
    /// Type of errors that can occur encoding messages.
    type EncoderCreateError: Debug + Display + ScopedError;
    /// Type of message decoders.
    type Decoder: Create<
            Config = Self::DecoderConfig,
            CreateError = Self::DecoderCreateError
        > + Decoder<Self::Wrapper>
        + Send;
    /// Type of configuration objects for
    /// [`Decoder`](DispatchLargeObjBusTypes::Decoder).
    type DecoderConfig: Clone + Default + Send;
    /// Type of errors that can occur creating an
    /// [`Decoder`](DispatchLargeObjBusTypes::Decoder).
    type DecoderCreateError: Debug + Display + ScopedError;
    /// Type of
    /// [`DatagramXfrm`](constellation_common::net::DatagramXfrm)s for
    /// Unix sockets.
    type Unix: DatagramXfrmCreate<
            Config = UnixSocketPath,
            CreateError = Infallible,
            CreateParam = Self::UnixConfig,
            Error = Self::UnixError,
            PeerAddr = UnixSocketPath,
            LocalAddr = UnixSocketPath
        >;
    /// Type of configuration objects for
    /// [`Unix`](DispatchLargeObjBusTypes::Unix).
    type UnixConfig: Clone + Default + Send;
    /// Type of errors that can occur transforming datagrams with
    /// [`Unix`](DispatchLargeObjBusTypes::Unix).
    type UnixError: Debug + Display + ScopedError;
    /// Type of
    /// [`DatagramXfrm`](constellation_common::net::DatagramXfrm)s for
    /// UDP sockets.
    type UDP: DatagramXfrmCreate<
            Config = SocketAddr,
            CreateError = Infallible,
            CreateParam = Self::UDPConfig,
            Error = Self::UDPError,
            PeerAddr = SocketAddr,
            LocalAddr = SocketAddr
        >;
    /// Type of configuration objects for
    /// [`UDP`](DispatchLargeObjBusTypes::Unix).
    type UDPConfig: Clone + Default + Send;
    /// Type of errors that can occur transforming datagrams with
    /// [`UDP`](DispatchLargeObjBusTypes::UDP).
    type UDPError: Debug + Display + ScopedError;
    /// Type of epoch IDs.
    type Epoch: Clone + Debug + Default + Display + Eq + Hash;
    /// Type of epoch ID generators.
    type Epochs: Create<
            Config = Self::EpochsConfig,
            CreateError = Self::EpochsCreateError
        > + Iterator<Item = Self::Epoch>;
    /// Type of configuration objects for
    /// [`Epochs`](DispatchLargeObjBusTypes::Epochs).
    type EpochsConfig: Clone + Default + Send;
    /// Type of errors that can occur creating an
    /// [`Epochs`](DispatchLargeObjBusTypes::Epochs).
    type EpochsCreateError: Debug + Display + ScopedError;
    /// Type of resolvable names.
    type Origin: Clone + Debug + Display + Eq + Hash;
    /// Type of name resolvers.
    type Resolver: AddrsCreate<
            DispatchThreadCtx<
                CompoundFarChannels<
                    Self::SessionAuth,
                    Self::AuthNChan,
                    Self::Unix,
                    Self::UDP,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsg<Self::HashID>,
                    LargeObjMsgCodec<Self::Hash>,
                    LargeObjMsgCodec<Self::Hash>
                >,
                Ctx
            >,
            Addr = CompoundFarChannelXfrmPeerAddr,
            Origin = Self::Origin,
            OriginConfig = CompoundFarEndpoint,
            Config = Self::ResolverConfig
        >;
    /// Type of configuration objects for
    /// [`Resolver`](DispatchLargeObjBusTypes::Resolver).
    type ResolverConfig: Clone + Default + Send;
    /// Type of message outboxes.
    type Msgs: LargeObjMsgs<Self::Hash, Self::OutMsg> + Send;
    /// Type of errors that can occur receiving messages.
    type RecvError: Debug + Display + ScopedError;
    /// Type of message receivers.
    type Recv: 'static
        + Clone
        + AuthNMsgRecv<Self::MsgPrin, Self::AuthNMsg, RecvError = Self::RecvError>
        + Send;
    /// Type trait for the dispatcher.
    type DispTypes: SessionDispatchTypes<
            SessionPrin = Self::SessionPrin,
            Msgs = Self::Msgs,
            Recv = Self::Recv
        >;
}
