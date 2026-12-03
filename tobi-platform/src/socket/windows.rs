// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! Windows の UDP 入出力とソケット設定を行う。

use std::ffi::CStr;
use std::io;
use std::net::SocketAddr;
use std::os::windows::io::AsRawSocket;

use tobi_core::connection::EcnCodepoint;
use tokio::net::UdpSocket;
use windows_sys::Win32::NetworkManagement::IpHelper::if_nametoindex;
use windows_sys::Win32::Networking::WinSock::{
    IP_DONTFRAGMENT, IPPROTO_IP, IPPROTO_IPV6, IPV6_DONTFRAG, SOCKET_ERROR, WSAECONNRESET,
    WSAEMSGSIZE, WSAGetLastError, setsockopt,
};

use super::{ReceivedDatagram, RecvBuffer, windows_source_matches, windows_unsupported};

pub(super) const UDP_MESSAGE_TOO_LARGE: i32 = WSAEMSGSIZE;

/// IPv4 / IPv6 で送信時の IP 断片化を禁止する。
pub(super) fn disable_fragmentation(socket: &socket2::Socket, ipv6: bool) -> io::Result<()> {
    // RFC 9000 Section 14 / RFC 8899 Section 3: UDP データグラムを断片化しない。
    // Windows ではソケットのファミリごとに対応する Winsock option を使う。
    let (level, option) = if ipv6 {
        (IPPROTO_IPV6, IPV6_DONTFRAG)
    } else {
        (IPPROTO_IP, IP_DONTFRAGMENT)
    };
    let enabled: i32 = 1;
    // SAFETY: socket は有効な UDP ソケットであり、enabled は呼び出し中に有効な
    // 4 バイトの Winsock BOOL 値である。
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            level,
            option,
            (&raw const enabled).cast(),
            size_of::<i32>() as i32,
        )
    };
    if result == SOCKET_ERROR {
        // SAFETY: 失敗した Winsock 呼び出し直後に同じスレッドのエラーを取得する。
        Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
    } else {
        Ok(())
    }
}

/// IPv6 リンクローカルアドレスの scope ID に使うインターフェース番号を取得する。
pub(super) fn interface_index(name: &CStr) -> u32 {
    // SAFETY: name は NUL 終端された有効な C 文字列である。
    unsafe { if_nametoindex(name.as_ptr().cast()) }
}

/// 制御メッセージを付けずに 1 データグラムを送信する。
pub(super) async fn send_datagram(
    socket: &UdpSocket,
    data: &[u8],
    remote: SocketAddr,
    local: SocketAddr,
) -> io::Result<usize> {
    let bound = socket.local_addr()?;
    if !windows_source_matches(bound, local) || bound.is_ipv6() != remote.is_ipv6() {
        return Err(windows_unsupported(
            "sending with the requested local or remote address",
        ));
    }
    socket.send_to(data, remote).await
}

/// 受信先にはソケットのバインドアドレスを使い、1 データグラムを受信する。
pub(super) async fn recv_datagram(
    socket: &UdpSocket,
    buffer: &mut RecvBuffer,
) -> io::Result<ReceivedDatagram> {
    let local_addr = socket.local_addr()?;
    loop {
        match socket.recv_from(&mut buffer.data).await {
            Ok((len, remote)) => {
                return Ok(ReceivedDatagram {
                    data: buffer.data[..len].to_vec(),
                    remote,
                    local_addr,
                    ecn: EcnCodepoint::NotEct,
                    segment_size: None,
                });
            }
            // UDP の WSAECONNRESET は以前の送信への ICMP Port Unreachable を示す。
            // WSAEMSGSIZE の場合は切り詰められたデータグラムを接続へ渡さない。
            Err(error) if matches!(error.raw_os_error(), Some(WSAECONNRESET | WSAEMSGSIZE)) => {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
}
