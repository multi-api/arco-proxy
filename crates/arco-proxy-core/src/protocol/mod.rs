//! PostgreSQL wire protocol framing (v3.x): reading, writing and building messages.

mod build;
mod codec;

pub use build::{
    backend_key_data, close_complete, command_complete, error_response, parameter_status,
    parse_complete, ready_for_query,
};
pub use codec::{
    CodecError, MAX_MESSAGE_LEN, MAX_STARTUP_LEN, Message, Startup, read_message,
    read_message_limited, read_startup, write_message,
};
