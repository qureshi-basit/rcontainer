//! rcontainer library: the parts of the runtime that are pure logic and unit-testable
//! without root. The `rcontainer` binary (`src/main.rs`) drives the namespaces.

pub mod auth;
pub mod gzip;
pub mod layer;
pub mod reference;
pub mod unpack;
