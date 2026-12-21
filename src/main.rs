mod app;
mod cli;
mod config;
mod dial;
mod gateway;
mod log;
mod macros;
mod message;
mod node;
mod operations;
mod output;
mod query;
mod ring;
mod term;
mod transport;

pub(crate) use macros::{clog, vlog};

use transport::BoxError;

fn main() -> Result<(), BoxError> {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some("node") {
        return node::run(args.collect());
    }
    app::run()
}
