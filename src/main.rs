mod app;
mod cli;
mod config;
mod dial;
mod gateway;
mod log;
mod macros;
mod message;
mod operations;
mod output;
mod query;
mod ring;
mod term;
mod transport;

pub(crate) use macros::{clog, vlog};

use transport::BoxError;

fn main() -> Result<(), BoxError> {
    app::run()
}
