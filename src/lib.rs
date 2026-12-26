//! burnlist: which keys could a bad program on this computer take, and which do you cancel
//! first? This is the library behind the command. It never writes to what it looks at, never
//! shows a key, and has no code that uses the network.

pub mod app;
pub mod case;
mod chats;
mod formats;
mod keyfile;
mod known;
pub mod look;
pub mod machine;
mod names;
pub mod page;
pub mod plan;
pub mod scan;
pub mod secret;
pub mod service;
pub mod session;
pub mod token;
pub mod traps;
pub mod view;
pub mod walk;
