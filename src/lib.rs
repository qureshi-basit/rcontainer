//! rcontainer library: the parts of the runtime that are pure logic and unit-testable
//! without root. The `rcontainer` binary (`src/main.rs`) drives the namespaces.

pub mod auth;
pub mod digest;
pub mod gzip;
pub mod http;
pub mod json;
pub mod layer;
pub mod manifest;
pub mod reference;
pub mod registry;
pub mod unpack;
