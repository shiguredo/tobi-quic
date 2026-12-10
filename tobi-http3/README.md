# tobi_http3

This crate provides the HTTP/3 client and server wiring for tobi-quic: it connects QUIC streams to the Sans I/O HTTP/3 implementation in `shiguredo_http3`. It handles requests, responses, and streaming bodies.

## Received body limit

The HTTP/3 state machine accumulates received body bytes per stream. It closes the connection with `H3_EXCESSIVE_LOAD` when a stream exceeds the limit. The default limit is 16 MiB. Pass `Some(size)` as the `max_received_body_size` argument of `Connection::client` or `Connection::server` to change it, or `None` to keep the default.

## Stream errors

When a malformed request or response is detected, `Connection::next_event` returns `Error::Http3StreamError`. The affected stream is closed with RESET_STREAM and STOP_SENDING, and the connection stays open for other streams. A stream error detected later while unblocking QPACK carries the affected stream ID and is returned as `Error::Http3StreamError` in the same way.

## License

This project is licensed under the [Apache-2.0 License][license-url].

[license-url]: https://www.apache.org/licenses/LICENSE-2.0
