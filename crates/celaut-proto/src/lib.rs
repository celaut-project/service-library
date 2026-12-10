//! Protobuf types of the Celaut node `Gateway`.
//!
//! The `.proto` files in `protos/` are copied from
//! [celaut-project/nodo](https://github.com/celaut-project/nodo) (`contract/`). The commit
//! is in `contract.lock`, at the root of the repository. The Rust code in `src/gen/` is generated from them with
//! `prost-build` and committed, so a build needs no `protoc`.

#![allow(clippy::all, missing_docs)]

pub mod buffer {
    include!("gen/buffer.rs");
}

pub mod celaut {
    include!("gen/celaut.rs");

    /// The optional chat protocol of a node (`protos/extensions/chat.proto`, package
    /// `celaut.chat`): a text chat between a client and the operator of the node.
    pub mod chat {
        include!("gen/celaut.chat.rs");
    }

    /// The optional observation protocol of a node (`protos/extensions/observe.proto`,
    /// package `celaut.observe`).
    pub mod observe {
        include!("gen/celaut.observe.rs");
    }
}

pub use prost::Message;

/// The bytes of `protos/celaut.proto`: the schema of a signed content is built from them.
pub const CELAUT_PROTO: &[u8] = include_bytes!("../protos/celaut.proto");

/// The bytes of `protos/buffer.proto`, which `celaut.proto` imports.
pub const BUFFER_PROTO: &[u8] = include_bytes!("../protos/buffer.proto");

/// The bytes of `protos/extensions/chat.proto`.
pub const CHAT_PROTO: &[u8] = include_bytes!("../protos/extensions/chat.proto");

/// The bytes of `protos/extensions/observe.proto`.
pub const OBSERVE_PROTO: &[u8] = include_bytes!("../protos/extensions/observe.proto");
