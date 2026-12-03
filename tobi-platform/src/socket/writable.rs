// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! UDP ソケットの送信可能通知を待つ。

use std::io;

use tokio::net::UdpSocket;

/// ソケットが送信可能になるまで待つ。
pub(super) async fn wait_writable(socket: &UdpSocket) -> io::Result<()> {
    socket.writable().await
}
