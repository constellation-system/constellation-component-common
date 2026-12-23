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

//! Configuration objects.
//!
//! This module provides configuration objects for creating various
//! types in this crate.  Configuration objects support
//! serialization/deserialization through [`serde`], and are designed
//! specifically to be serialized and deserialized as YAML using
//! `yaml_serde`.

use constellation_channels::config::CompoundFarDispatchThreadConfig;
use constellation_channels::config::CompoundFarMulticastPollThreadConfig;
use constellation_channels::config::CompoundFarSelectorPollThreadConfig;
use constellation_channels::config::ResolverConfig;
use constellation_streams::config::DispatchConfig;
use constellation_streams::config::LargeObjProtoConfig;
use constellation_streams::config::PartyConfig;
use constellation_streams::config::PrivateDatagramModeConfig;
use constellation_streams::config::PrivateLargeObjModeConfig;
use constellation_streams::config::SharedDatagramModeConfig;
use constellation_streams::config::SharedLargeObjModeConfig;
use serde::Deserialize;
use serde::Serialize;

/// Configuration object for
/// [`XactBatchCodec`](crate::xact::XactBatchCodec).
///
/// # YAML Format
///
/// The YAML format has the following fields, all of which are optional:
///
/// - `seal-codec`: Codec configuration for the seal datatype.
///
/// - `payload-codec`: Codec configuration for the payload datatype.
///
/// - `effect-codec`: Codec configuration for the effect datatype.
///
/// - `res-codec`: Codec configuration for the result datatype.
///
/// - `err-codec`: Codec configuration for the error datatype.
#[derive(
    Clone, Debug, Default, Deserialize, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename = "xact-batch-codec")]
#[serde(rename_all = "kebab-case")]
#[serde(default)]
pub struct XactBatchCodecConfig<Seal, Payload, Effect, Res, Err>
where
    Seal: Default,
    Payload: Default,
    Effect: Default,
    Res: Default,
    Err: Default {
    #[serde(default)]
    seal_codec: Seal,
    #[serde(default)]
    payload_codec: Payload,
    #[serde(default)]
    effect_codec: Effect,
    #[serde(default)]
    res_codec: Res,
    #[serde(default)]
    err_codec: Err
}

/// Configuration object for
/// [`DispatchDatagramBus`](crate::bus::dispatch::DispatchDatagramBus).
///
/// YAML Format
///
/// The YAML format has the following fields:
///
/// - `msg-auth`: Configuration for the message authenticator.
///
/// Additionally, the YAML format incorporates fields from a
/// [`DispatchConfig`] and [`CompoundFarDispatchThreadConfig`].
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename = "unicast-datagram-bus")]
#[serde(rename_all = "kebab-case")]
pub struct DispatchDatagramBusConfig<
    SessAuth,
    MsgAuth,
    Unix,
    UDP,
    Enc,
    Dec,
    Epochs
> where
    Epochs: Default,
    Enc: Default,
    Dec: Default,
    Unix: Default,
    UDP: Default {
    msg_authn: MsgAuth,
    #[serde(default)]
    #[serde(flatten)]
    dispatch: DispatchConfig<Epochs>,
    #[serde(flatten)]
    thread: CompoundFarDispatchThreadConfig<
        SessAuth,
        Unix,
        UDP,
        Enc,
        Dec,
        PrivateDatagramModeConfig
    >
}

/// Configuration object for
/// [`DispatchLargeObjBus`](crate::bus::dispatch::DispatchLargeObjBus).
///
/// YAML Format
///
/// The YAML format has the following fields:
///
/// - `msg-auth`: Configuration for the message authenticator.
///
/// - `large-obj-msg-authn`: Configuration for the large object
///   protocol-level message authenticator
///
/// - `hash`: Configuration for the hash algorithm.
///
/// Additionally, the YAML format incorporates fields from a
/// [`DispatchConfig`], [`CompoundFarDispatchThreadConfig`],
/// [`LargeObjProtoConfig`].
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename = "unicast-large-obj-bus")]
#[serde(rename_all = "kebab-case")]
pub struct DispatchLargeObjBusConfig<
    Hash,
    SessAuth,
    MsgAuth,
    ProtoAuth,
    Unix,
    UDP,
    Enc,
    Dec,
    IDs,
    Epochs
> where
    Epochs: Default,
    Enc: Default,
    Dec: Default,
    Unix: Default,
    Hash: Default,
    IDs: Default,
    UDP: Default {
    msg_authn: MsgAuth,
    #[serde(flatten)]
    dispatch: DispatchConfig<Epochs>,
    #[serde(flatten)]
    thread: CompoundFarDispatchThreadConfig<
        SessAuth,
        Unix,
        UDP,
        (),
        (),
        PrivateLargeObjModeConfig
    >,
    #[serde(flatten)]
    large_obj: LargeObjProtoConfig<Enc, Dec, IDs>,
    large_obj_msg_authn: ProtoAuth,
    #[serde(default)]
    hash: Hash
}

/// Configuration object for
/// [`MulticastDatagramBus`](crate::bus::multicast::MulticastDatagramBus).
///
/// # YAML Format
///
/// The YAML Format has the following fields:
///
/// - `self`: The party ID representing this node.
///
/// Additionally, the YAML format incorporates the fields from a
/// [`CompoundFarMulticastPollThreadConfig`].
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename = "multicast-datagram-bus")]
#[serde(rename_all = "kebab-case")]
pub struct MulticastDatagramBusConfig<
    Party,
    AuthN,
    Unix,
    UDP,
    Enc,
    Dec,
    Resolver,
    Epochs,
    MsgAuthN
> where
    Epochs: Default,
    Resolver: Default,
    Enc: Default,
    Dec: Default,
    Unix: Default,
    UDP: Default {
    #[serde(flatten)]
    thread: CompoundFarMulticastPollThreadConfig<
        AuthN,
        Unix,
        UDP,
        Enc,
        Dec,
        SharedDatagramModeConfig,
        Party,
        Resolver,
        Epochs,
        String,
        MsgAuthN
    >,
    #[serde(rename = "self")]
    self_party: Party
}

/// Configuration object for
/// [`MulticastLargeObjBus`](crate::bus::multicast::MulticastLargeObjBus).
///
/// # YAML Format
///
/// The YAML Format has the following fields:
///
/// - `self`: The party ID representing this node.
///
/// - `large-obj-msg-authn`: Configuration for the large object
///   protocol-level message authenticator
///
/// - `hash`: Configuration for the hash algorithm.
///
/// Additionally, the YAML format incorporates the fields from a
/// [`CompoundFarMulticastPollThreadConfig`] and a
/// [`LargeObjProtoConfig`].
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename = "multicast-large-obj-bus")]
#[serde(rename_all = "kebab-case")]
pub struct MulticastLargeObjBusConfig<
    Party,
    Hash,
    AuthN,
    ProtoAuthN,
    Unix,
    UDP,
    Enc,
    Dec,
    IDs,
    Resolver,
    Epochs,
    MsgAuthN
> where
    Epochs: Default,
    Resolver: Default,
    Hash: Default,
    Enc: Default,
    Dec: Default,
    IDs: Default,
    Unix: Default,
    UDP: Default {
    #[serde(flatten)]
    thread: CompoundFarMulticastPollThreadConfig<
        AuthN,
        Unix,
        UDP,
        (),
        (),
        SharedLargeObjModeConfig,
        Party,
        Resolver,
        Epochs,
        String,
        ProtoAuthN
    >,
    #[serde(flatten)]
    large_obj: LargeObjProtoConfig<Enc, Dec, IDs>,
    large_obj_msg_authn: MsgAuthN,
    #[serde(default)]
    hash: Hash,
    #[serde(rename = "self")]
    self_party: Party
}

/// Configuration object for
/// [`UnicastDatagramBus`](crate::bus::unicast::UnicastDatagramBus).
///
/// # YAML Format
///
/// The YAML format is the same as for a
/// [`CompoundFarSelectorPollThreadConfig`].
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename = "unicast-datagram-bus")]
#[serde(rename_all = "kebab-case")]
pub struct UnicastDatagramBusConfig<
    AuthN,
    Unix,
    UDP,
    Enc,
    Dec,
    Resolver,
    Epochs,
    MsgAuthN
> where
    Epochs: Default,
    Resolver: Default,
    Enc: Default,
    Dec: Default,
    Unix: Default,
    UDP: Default {
    #[serde(flatten)]
    thread: CompoundFarSelectorPollThreadConfig<
        AuthN,
        Unix,
        UDP,
        Enc,
        Dec,
        PrivateDatagramModeConfig,
        Resolver,
        Epochs,
        String,
        MsgAuthN
    >
}

/// Configuration object for
/// [`UnicastLargeObjBus`](crate::bus::unicast::UnicastLargeObjBus).
///
/// # YAML Format
///
/// The YAML format contains the following fields:
///
/// - `large-obj-msg-authn`: Configuration for the large object
///   protocol-level message authenticator
///
/// - `hash`: Configuration for the hash algorithm.
///
/// The YAML format is the same as for a
/// [`CompoundFarSelectorPollThreadConfig`] and a
/// [`LargeObjProtoConfig`].
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename = "unicast-large-obj-bus")]
#[serde(rename_all = "kebab-case")]
pub struct UnicastLargeObjBusConfig<
    Hash,
    AuthN,
    ProtoAuthN,
    Unix,
    UDP,
    Enc,
    Dec,
    IDs,
    Resolver,
    Epochs,
    MsgAuthN
> where
    Epochs: Default,
    Resolver: Default,
    Hash: Default,
    Enc: Default,
    Dec: Default,
    IDs: Default,
    Unix: Default,
    UDP: Default {
    #[serde(flatten)]
    thread: CompoundFarSelectorPollThreadConfig<
        AuthN,
        Unix,
        UDP,
        (),
        (),
        PrivateLargeObjModeConfig,
        Resolver,
        Epochs,
        String,
        ProtoAuthN
    >,
    #[serde(flatten)]
    large_obj: LargeObjProtoConfig<Enc, Dec, IDs>,
    large_obj_msg_authn: MsgAuthN,
    #[serde(default)]
    hash: Hash
}

/// Configuration object for a single party.
///
/// # YAML Format
///
/// The YAML format contains the following fields:
///
/// - `party`: The party name.
///
/// - `frags`: The configuration for the
///   [`Frags`](constellation_streams::frags::Frags) instance.  This
///   field is optional.
///
/// Additionally, the YAML format incorporates fields from a [`PartyConfig`].
#[derive(Clone, Debug, Deserialize, PartialEq, PartialOrd, Serialize)]
#[serde(rename = "static-parties")]
#[serde(rename_all = "kebab-case")]
pub struct StaticPartyConfig<PartyID, Epochs, Frags, Verify, Endpoint>
where
    Verify: Default,
    Epochs: Default,
    Frags: Default {
    party: PartyID,
    #[serde(flatten)]
    config: PartyConfig<ResolverConfig, Epochs, String, Verify, Endpoint>,
    #[serde(default)]
    frags: Frags
}

/// Configuration object for a set of parties.
///
/// # YAML Format
///
/// The YAML format has the following variants:
///
/// - `static`: Contains an array of [`StaticPartyConfig`]s.
#[derive(Clone, Debug, Deserialize, PartialEq, PartialOrd, Serialize)]
#[serde(untagged)]
pub enum PartiesConfig<PartyID, Epochs, Frags, Verify, Endpoint>
where
    Verify: Default,
    Epochs: Default,
    Frags: Default {
    /// Configuration for a static set of parties.
    Static {
        /// The set of parties.
        #[serde(rename = "static")]
        stat: Vec<StaticPartyConfig<PartyID, Epochs, Frags, Verify, Endpoint>>
    }
}

impl<Seal, Payload, Effect, Res, Err>
    XactBatchCodecConfig<Seal, Payload, Effect, Res, Err>
where
    Seal: Default,
    Payload: Default,
    Effect: Default,
    Res: Default,
    Err: Default
{
    /// Create an `XactBatchCodecConfig` from its components.
    ///
    /// # Parameters
    ///
    /// - `seal_codec`: Codec configuration for the seal datatype.
    ///
    /// - `payload_codec`: Codec configuration for the payload datatype.
    ///
    /// - `effect_codec`: Codec configuration for the effect datatype.
    ///
    /// - `res_codec`: Codec configuration for the result datatype.
    ///
    /// - `err_codec`: Codec configuration for the error datatype.
    #[inline]
    pub fn new(
        seal_codec: Seal,
        payload_codec: Payload,
        effect_codec: Effect,
        res_codec: Res,
        err_codec: Err
    ) -> Self {
        XactBatchCodecConfig {
            seal_codec: seal_codec,
            payload_codec: payload_codec,
            effect_codec: effect_codec,
            res_codec: res_codec,
            err_codec: err_codec
        }
    }

    /// Decompose this `XactBatchCodecConfig` into its components.
    ///
    /// # Return Values
    ///
    /// Returns a tuple consisting of the following:
    ///
    /// 1. Codec configuration for the seal datatype.
    ///
    /// 1. Codec configuration for the payload datatype.
    ///
    /// 1. Codec configuration for the effect datatype.
    ///
    /// 1. Codec configuration for the result datatype.
    ///
    /// 1. Codec configuration for the error datatype.
    #[inline]
    pub fn take(self) -> (Seal, Payload, Effect, Res, Err) {
        (
            self.seal_codec,
            self.payload_codec,
            self.effect_codec,
            self.res_codec,
            self.err_codec
        )
    }
}

impl<SessAuth, MsgAuth, Unix, UDP, Enc, Dec, Epochs>
    DispatchDatagramBusConfig<SessAuth, MsgAuth, Unix, UDP, Enc, Dec, Epochs>
where
    Epochs: Default,
    Enc: Default,
    Dec: Default,
    Unix: Default,
    UDP: Default
{
    /// Decompose this `DispatchDatagramBusConfig` into its components.
    ///
    /// # Return Value
    ///
    /// Returns a tuple consisting of the following:
    ///
    /// 1. The message authenticator configuration.
    ///
    /// 1. The dispatch configuration.
    ///
    /// 1. The dispatch thread configuration.
    #[inline]
    pub fn take(
        self
    ) -> (
        MsgAuth,
        DispatchConfig<Epochs>,
        CompoundFarDispatchThreadConfig<
            SessAuth,
            Unix,
            UDP,
            Enc,
            Dec,
            PrivateDatagramModeConfig
        >
    ) {
        (self.msg_authn, self.dispatch, self.thread)
    }
}

impl<Hash, SessAuth, MsgAuth, ProtoAuth, Unix, UDP, Enc, Dec, IDs, Epochs>
    DispatchLargeObjBusConfig<
        Hash,
        SessAuth,
        MsgAuth,
        ProtoAuth,
        Unix,
        UDP,
        Enc,
        Dec,
        IDs,
        Epochs
    >
where
    Epochs: Default,
    Enc: Default,
    Dec: Default,
    Unix: Default,
    Hash: Default,
    IDs: Default,
    UDP: Default
{
    /// Decompose this `DispatchDatagramBusConfig` into its components.
    ///
    /// # Return Value
    ///
    /// Returns a tuple consisting of the following:
    ///
    /// 1. The message authenticator configuration.
    ///
    /// 1. The dispatch configuration.
    ///
    /// 1. The dispatch thread configuration.
    ///
    /// 1. The large object protocol configuration.
    ///
    /// 1. The large object protocol message authenticator configuration.
    ///
    /// 1. The hash algorithm configuration.
    #[inline]
    pub fn take(
        self
    ) -> (
        MsgAuth,
        DispatchConfig<Epochs>,
        CompoundFarDispatchThreadConfig<
            SessAuth,
            Unix,
            UDP,
            (),
            (),
            PrivateLargeObjModeConfig
        >,
        LargeObjProtoConfig<Enc, Dec, IDs>,
        ProtoAuth,
        Hash
    ) {
        (
            self.msg_authn,
            self.dispatch,
            self.thread,
            self.large_obj,
            self.large_obj_msg_authn,
            self.hash
        )
    }
}

impl<AuthN, Unix, UDP, Enc, Dec, Resolver, Epochs, MsgAuthN>
    UnicastDatagramBusConfig<
        AuthN,
        Unix,
        UDP,
        Enc,
        Dec,
        Resolver,
        Epochs,
        MsgAuthN
    >
where
    Epochs: Default,
    Resolver: Default,
    Enc: Default,
    Dec: Default,
    Unix: Default,
    UDP: Default
{
    /// Decompose this `UnicastDatagramBusConfig` into its components.
    ///
    /// # Return Value
    ///
    /// Returns a `CompoundFarSelectorPollThreadConfig`.
    #[inline]
    pub fn take(
        self
    ) -> CompoundFarSelectorPollThreadConfig<
        AuthN,
        Unix,
        UDP,
        Enc,
        Dec,
        PrivateDatagramModeConfig,
        Resolver,
        Epochs,
        String,
        MsgAuthN
    > {
        self.thread
    }
}

impl<
    Hash,
    AuthN,
    ProtoAuthN,
    Unix,
    UDP,
    Enc,
    Dec,
    IDs,
    Resolver,
    Epochs,
    MsgAuthN
>
    UnicastLargeObjBusConfig<
        Hash,
        AuthN,
        ProtoAuthN,
        Unix,
        UDP,
        Enc,
        Dec,
        IDs,
        Resolver,
        Epochs,
        MsgAuthN
    >
where
    Epochs: Default,
    Resolver: Default,
    Hash: Default,
    IDs: Default,
    Enc: Default,
    Dec: Default,
    Unix: Default,
    UDP: Default
{
    /// Decompose this `DispatchDatagramBusConfig` into its components.
    ///
    /// # Return Value
    ///
    /// Returns a tuple consisting of the following:
    ///
    /// 1. The poll thread configuration.
    ///
    /// 1. The large object protocol configuration.
    ///
    /// 1. The large object protocol message authenticator configuration.
    ///
    /// 1. The hash algorithm configuration.
    #[inline]
    pub fn take(
        self
    ) -> (
        CompoundFarSelectorPollThreadConfig<
            AuthN,
            Unix,
            UDP,
            (),
            (),
            PrivateLargeObjModeConfig,
            Resolver,
            Epochs,
            String,
            ProtoAuthN
        >,
        LargeObjProtoConfig<Enc, Dec, IDs>,
        MsgAuthN,
        Hash
    ) {
        (
            self.thread,
            self.large_obj,
            self.large_obj_msg_authn,
            self.hash
        )
    }
}

impl<Party, AuthN, Unix, UDP, Enc, Dec, Resolver, Epochs, MsgAuthN>
    MulticastDatagramBusConfig<
        Party,
        AuthN,
        Unix,
        UDP,
        Enc,
        Dec,
        Resolver,
        Epochs,
        MsgAuthN
    >
where
    Epochs: Default,
    Resolver: Default,
    Enc: Default,
    Dec: Default,
    Unix: Default,
    UDP: Default
{
    /// Get the poll thread configuration.
    #[inline]
    pub fn thread(
        &self
    ) -> &CompoundFarMulticastPollThreadConfig<
        AuthN,
        Unix,
        UDP,
        Enc,
        Dec,
        SharedDatagramModeConfig,
        Party,
        Resolver,
        Epochs,
        String,
        MsgAuthN
    > {
        &self.thread
    }

    /// Get the party ID for this node.
    #[inline]
    pub fn self_party(&self) -> &Party {
        &self.self_party
    }

    /// Decompose this `MulticastDatagramBusConfig` into its components.
    ///
    /// # Return Value
    ///
    /// Returns a tuple consisting of the following:
    ///
    /// 1. The poll thread configuration.
    ///
    /// 1. The self-party ID.
    #[inline]
    pub fn take(
        self
    ) -> (
        CompoundFarMulticastPollThreadConfig<
            AuthN,
            Unix,
            UDP,
            Enc,
            Dec,
            SharedDatagramModeConfig,
            Party,
            Resolver,
            Epochs,
            String,
            MsgAuthN
        >,
        Party
    ) {
        (self.thread, self.self_party)
    }
}

impl<
    Party,
    Hash,
    AuthN,
    ProtoAuthN,
    Unix,
    UDP,
    Enc,
    Dec,
    IDs,
    Resolver,
    Epochs,
    MsgAuthN
>
    MulticastLargeObjBusConfig<
        Party,
        Hash,
        AuthN,
        ProtoAuthN,
        Unix,
        UDP,
        Enc,
        Dec,
        IDs,
        Resolver,
        Epochs,
        MsgAuthN
    >
where
    Epochs: Default,
    Resolver: Default,
    Hash: Default,
    IDs: Default,
    Enc: Default,
    Dec: Default,
    Unix: Default,
    UDP: Default
{
    /// Get the party ID for this node.
    #[inline]
    pub fn self_party(&self) -> &Party {
        &self.self_party
    }

    /// Decompose this `DispatchDatagramBusConfig` into its components.
    ///
    /// # Return Value
    ///
    /// Returns a tuple consisting of the following:
    ///
    /// 1. The poll thread configuration.
    ///
    /// 1. The large object protocol configuration.
    ///
    /// 1. The large object protocol message authenticator configuration.
    ///
    /// 1. The hash algorithm configuration.
    ///
    /// 1. The self-party ID.
    #[inline]
    pub fn take(
        self
    ) -> (
        CompoundFarMulticastPollThreadConfig<
            AuthN,
            Unix,
            UDP,
            (),
            (),
            SharedLargeObjModeConfig,
            Party,
            Resolver,
            Epochs,
            String,
            ProtoAuthN
        >,
        LargeObjProtoConfig<Enc, Dec, IDs>,
        MsgAuthN,
        Hash,
        Party
    ) {
        (
            self.thread,
            self.large_obj,
            self.large_obj_msg_authn,
            self.hash,
            self.self_party
        )
    }
}

impl<PartyID, Epochs, Frags, Verify, Endpoint>
    StaticPartyConfig<PartyID, Epochs, Frags, Verify, Endpoint>
where
    Verify: Default,
    Epochs: Default,
    Frags: Default
{
    /// Create a `StaticPartyConfig` from its components.
    ///
    /// # Parameters
    ///
    /// - `party`: The party ID.
    ///
    /// - `frags`: The [`Frags`](constellation_streams::frags::Frags)
    ///   configuration.
    ///
    /// - `config`: The party configuration.
    #[inline]
    pub fn create(
        party: PartyID,
        frags: Frags,
        config: PartyConfig<ResolverConfig, Epochs, String, Verify, Endpoint>
    ) -> StaticPartyConfig<PartyID, Epochs, Frags, Verify, Endpoint> {
        StaticPartyConfig {
            party: party,
            frags: frags,
            config: config
        }
    }

    /// Get the party ID.
    #[inline]
    pub fn party(&self) -> &PartyID {
        &self.party
    }

    /// Get the [`Frags`](constellation_streams::frags::Frags)
    /// configuration.
    #[inline]
    pub fn frags(&self) -> &Frags {
        &self.frags
    }

    /// Get the party configuration.
    #[inline]
    pub fn party_config(
        &self
    ) -> &PartyConfig<ResolverConfig, Epochs, String, Verify, Endpoint> {
        &self.config
    }

    /// Decompose this `StaticPartyConfig` into its components.
    ///
    /// # Return Value
    ///
    /// Returns a tuple consisting of the following:
    ///
    /// 1. The party ID.
    ///
    /// 1. The [`Frags`](constellation_streams::frags::Frags)
    ///    configuration.
    ///
    /// 1. The party configuration.
    #[inline]
    pub fn take(
        self
    ) -> (
        PartyID,
        Frags,
        PartyConfig<ResolverConfig, Epochs, String, Verify, Endpoint>
    ) {
        (self.party, self.frags, self.config)
    }
}
