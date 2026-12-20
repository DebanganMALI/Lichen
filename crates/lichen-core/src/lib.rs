#![no_std]
#![forbid(unsafe_code)]

mod error;
mod params;

pub use error::{Error, Result};
pub use params::*;
