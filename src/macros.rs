macro_rules! vlog {
    ($($t:tt)*) => {
        $crate::log::emit_vlog(format_args!($($t)*))
    };
}

macro_rules! clog {
    ($($t:tt)*) => {
        $crate::log::emit_clog(format_args!($($t)*))
    };
}

pub(crate) use clog;
pub(crate) use vlog;
