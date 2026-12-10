// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! サーバー向け: クライアントの最初の Initial から互換バージョンを選ぶ
//!
//! RFC 9368 Section 2.3 の互換バージョン交渉では、サーバーはクライアントの
//! 最初の flight を Chosen Version で復号し、ClientHello の
//! `version_information` トランスポートパラメータを読んでネゴシエートする
//! バージョンを決める。本モジュールは接続状態を持たずにそれを実行する
//! Sans I/O ヘルパーで、platform のルーターが接続を生成する前に使う。
//!
//! 本実装は rustls の QUIC セッションがバージョンに束縛されるため接続内で
//! バージョンを切り替えない。選択結果が Chosen Version と異なる場合は、
//! ルーターが選択されたバージョンで接続を生成し、サーバーは最初の flight を
//! Chosen Version のまま受信してネゴシエート済みバージョンで応答する。

use tobi_core::connection::select_server_negotiated_version;
use tobi_core::error::Error;
use tobi_core::frame::Frame;
use tobi_core::nonce;
use tobi_core::packet::header::LongHeader;
use tobi_core::packet::number;
use tobi_core::packet::{LongPacketType, version_negotiation::MIN_INITIAL_DATAGRAM_SIZE};
use tobi_core::role::Role;
use tobi_core::transport_params::TransportParams;
use tobi_core::varint::VarInt;
use tobi_crypto::keys as crypto;
use tobi_crypto::protection;

/// ClientHello として受け付ける最大バイト数
///
/// CRYPTO フレームのオフセットは可変長整数で任意に大きくできるため、
/// 受信データをそのまま確保するとメモリ枯渇攻撃になる。接続側の Initial
/// CRYPTO 受信バッファと同じ 16 KiB を上限にする。
const MAX_CLIENT_HELLO_BYTES: usize = 16 * 1024;

/// 複数の Initial データグラムから互換バージョン交渉の結果を返す
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompatibleVersionSelection {
    /// Chosen Version と異なる互換バージョンを選択した
    Selected(u32),
    /// ClientHello がまだ揃っていない。後続の Initial を待つ
    Incomplete,
    /// 互換バージョン交渉の対象外、または選択できるバージョンがない
    NotSelected,
}

/// クライアントの最初の flight から互換バージョンを選ぶ
///
/// ClientHello は ML-KEM の鍵共有を含むと 1 つの Initial データグラムに
/// 収まらないことがある。`datagrams` には同じ flight の Initial を到着順で
/// 渡す。ClientHello がまだ揃っていない場合は
/// [`CompatibleVersionSelection::Incomplete`] を返す。
///
/// 次の場合は [`CompatibleVersionSelection::NotSelected`] を返し、呼び出し側は
/// Chosen Version で接続する。
///
/// - Long Header が Initial でない、またはデータグラムが 1200 バイト未満
/// - Initial を復号できない
/// - `version_information` が無い、または互換バージョンが選択されない
///
/// `server_versions` はサーバーが対応するバージョンの一覧で、優先順でもある。
pub fn select_compatible_version_from_flight(
    datagrams: &[&[u8]],
    server_versions: &[u32],
) -> CompatibleVersionSelection {
    let Some(first_datagram) = datagrams.first() else {
        return CompatibleVersionSelection::NotSelected;
    };
    // RFC 9000 Section 14.1: サーバーは 1200 バイト未満の Initial を破棄する。
    // 破棄するパケットのために復号処理をしない。
    if first_datagram.len() < MIN_INITIAL_DATAGRAM_SIZE {
        return CompatibleVersionSelection::NotSelected;
    }
    let first = match LongHeader::decode_allow_zero_quic_bit(first_datagram) {
        Ok(first) => first,
        Err(_) => return CompatibleVersionSelection::NotSelected,
    };
    if first.packet_type != LongPacketType::Initial {
        return CompatibleVersionSelection::NotSelected;
    }
    let chosen_version = first.version;
    // 予約バージョンや未対応バージョンはサーバーが受理しないため対象外。
    if !tobi_core::packet::is_supported_version(chosen_version)
        || !server_versions.contains(&chosen_version)
    {
        return CompatibleVersionSelection::NotSelected;
    }

    // RFC 9001 Section 5.2: Initial 鍵はクライアントの最初の Initial の DCID から
    // 導出する。サーバーから見た remote がクライアントの送信鍵になる。
    let keys = match crypto::derive_initial_keys(chosen_version, &first.dcid, Role::Server) {
        Ok(keys) => keys,
        Err(_) => return CompatibleVersionSelection::NotSelected,
    };
    let mut crypto_data = CryptoData::default();
    let mut saw_initial = false;
    for datagram in datagrams {
        let mut offset = 0;
        while offset < datagram.len() {
            let hdr = match LongHeader::decode_allow_zero_quic_bit(&datagram[offset..]) {
                Ok(hdr) => hdr,
                Err(_) => break,
            };
            // コアレスされたパケットは同じバージョンの Initial だけを読む。
            // Handshake 以降は Initial の復号対象ではない。
            if hdr.version != chosen_version || hdr.packet_type != LongPacketType::Initial {
                break;
            }
            let consumed =
                match decrypt_initial(&datagram[offset..], &hdr, &keys.remote, &mut crypto_data) {
                    Ok(consumed) => consumed,
                    Err(_) => return CompatibleVersionSelection::NotSelected,
                };
            if consumed == 0 {
                break;
            }
            saw_initial = true;
            offset += consumed;
            match crypto_data.client_hello_status() {
                ClientHelloStatus::Incomplete => {}
                ClientHelloStatus::Invalid => return CompatibleVersionSelection::NotSelected,
                ClientHelloStatus::Complete(params) => {
                    let Some(version_information) = params.version_information.as_ref() else {
                        return CompatibleVersionSelection::NotSelected;
                    };
                    let Some(selected) = select_server_negotiated_version(
                        version_information,
                        server_versions,
                        server_versions,
                    ) else {
                        return CompatibleVersionSelection::NotSelected;
                    };
                    if selected == chosen_version {
                        return CompatibleVersionSelection::NotSelected;
                    }
                    return CompatibleVersionSelection::Selected(selected);
                }
            }
        }
    }
    if saw_initial && crypto_data.has_data() {
        CompatibleVersionSelection::Incomplete
    } else {
        CompatibleVersionSelection::NotSelected
    }
}

/// 単一の Initial データグラムから互換バージョンを選ぶ
///
/// 戻り値は Chosen Version と異なる、サーバーが選んだバージョン。
/// 次の場合は `None` を返し、呼び出し側は Chosen Version で接続する。
///
/// - Long Header が Initial でない、またはデータグラムが 1200 バイト未満
/// - Initial を復号できない
/// - ClientHello が 1 つのデータグラムに収まっていない
/// - `version_information` が無い、または互換バージョンが選択されない
pub fn select_compatible_version(datagram: &[u8], server_versions: &[u32]) -> Option<u32> {
    match select_compatible_version_from_flight(&[datagram], server_versions) {
        CompatibleVersionSelection::Selected(version) => Some(version),
        _ => None,
    }
}

/// Initial パケットを復号し、CRYPTO フレームのデータを収集する
///
/// 戻り値は消費したバイト数 (パケットの末尾まで)。
fn decrypt_initial(
    packet: &[u8],
    hdr: &LongHeader,
    keys: &crypto::DirectionalKeys,
    crypto_data: &mut CryptoData,
) -> Result<usize, Error> {
    // Token Length と Length は Header Protection の対象外なので平文で読める
    // (RFC 9000 Section 17.2.2)。
    let mut pos = hdr.header_len;
    let (token_length, read) = VarInt::decode(&packet[pos..])?;
    pos += read;
    let token_len = usize::try_from(token_length.as_u64())
        .map_err(|_| Error::InvalidData("Initial token length exceeds usize".into()))?;
    if token_len > packet.len() - pos {
        return Err(Error::Incomplete {
            needed: token_len - (packet.len() - pos),
        });
    }
    pos += token_len;
    let (payload_length, read) = VarInt::decode(&packet[pos..])?;
    pos += read;
    let payload_len = usize::try_from(payload_length.as_u64())
        .map_err(|_| Error::InvalidData("Initial payload length exceeds usize".into()))?;
    let packet_end = pos
        .checked_add(payload_len)
        .ok_or_else(|| Error::InvalidData("initial packet length overflow".into()))?;
    if packet.len() < packet_end {
        return Err(Error::Incomplete {
            needed: packet_end - packet.len(),
        });
    }

    // Header Protection 除去とパケット番号復元
    let pn_offset = pos;
    let mut protected = packet[..packet_end].to_vec();
    let pn_len = protection::remove_header_protection(&mut protected, pn_offset, &keys.hp)?;
    let (truncated, _) = number::decode_truncated(&protected[pn_offset..], pn_len)?;
    let packet_number = number::decode_full(None, u64::from(truncated), u32::from(pn_len) * 8);
    let header_end = pn_offset + pn_len as usize;
    let aad = protected[..header_end].to_vec();

    // AEAD 復号
    let packet_nonce = nonce::compute_nonce(keys.aead.iv(), packet_number);
    let mut payload = protected[header_end..].to_vec();
    let plaintext_len = protection::decrypt_payload(&keys.aead, &packet_nonce, &aad, &mut payload)?;

    // CRYPTO フレームだけを集める。他のフレームは接続生成後に改めて処理される。
    let mut frame_pos = 0;
    while frame_pos < plaintext_len {
        let (frame, size) = Frame::decode(&payload[frame_pos..plaintext_len])?;
        if size == 0 {
            return Err(Error::InvalidData(
                "zero-length frame in initial packet".into(),
            ));
        }
        if let Frame::Crypto(crypto) = frame {
            crypto_data.push(crypto.offset.as_u64(), &crypto.data);
        }
        frame_pos += size;
    }
    Ok(packet_end)
}

/// 受信した CRYPTO データをオフセット付きで保持する
#[derive(Default)]
struct CryptoData {
    /// (オフセット, データ) の一覧
    chunks: Vec<(u64, Vec<u8>)>,
}

impl CryptoData {
    fn push(&mut self, offset: u64, data: &[u8]) {
        self.chunks.push((offset, data.to_vec()));
    }

    fn has_data(&self) -> bool {
        !self.chunks.is_empty()
    }

    /// ClientHello の再構成状態を返す
    ///
    /// CRYPTO データの先頭から TLS ハンドシェイクメッセージを組み立て、
    /// ClientHello が揃っていればトランスポートパラメータを復号する。
    fn client_hello_status(&self) -> ClientHelloStatus {
        if self.chunks.is_empty() {
            return ClientHelloStatus::Incomplete;
        }
        let Some(max_end) = self
            .chunks
            .iter()
            .map(|(offset, data)| offset.saturating_add(data.len() as u64))
            .max()
        else {
            return ClientHelloStatus::Invalid;
        };
        // 攻撃者が CRYPTO のオフセットを大きくして大量のメモリを確保させるのを防ぐ。
        if max_end > MAX_CLIENT_HELLO_BYTES as u64 {
            return ClientHelloStatus::Invalid;
        }
        let Ok(size) = usize::try_from(max_end) else {
            return ClientHelloStatus::Invalid;
        };
        let mut buffer = vec![0u8; size];
        let mut received = vec![false; buffer.len()];
        for (offset, data) in &self.chunks {
            let Ok(start) = usize::try_from(*offset) else {
                return ClientHelloStatus::Invalid;
            };
            let Some(end) = start.checked_add(data.len()) else {
                return ClientHelloStatus::Invalid;
            };
            if end > buffer.len() {
                return ClientHelloStatus::Invalid;
            }
            buffer[start..end].copy_from_slice(data);
            received[start..end].fill(true);
        }

        // TLS ハンドシェイクメッセージ: type(1) + length(3) + body
        if buffer.len() < 4 {
            return ClientHelloStatus::Incomplete;
        }
        if buffer[0] != 0x01 {
            return ClientHelloStatus::Invalid;
        }
        let length = u32::from_be_bytes([0, buffer[1], buffer[2], buffer[3]]) as usize;
        let Some(message_end) = 4usize.checked_add(length) else {
            return ClientHelloStatus::Invalid;
        };
        if buffer.len() < message_end || received[..message_end].iter().any(|ok| !ok) {
            return ClientHelloStatus::Incomplete;
        }
        let Some(transport_params) = client_hello_transport_parameters(&buffer[4..message_end])
        else {
            return ClientHelloStatus::Invalid;
        };
        match TransportParams::decode(transport_params) {
            Ok(params) => ClientHelloStatus::Complete(Box::new(params)),
            Err(_) => ClientHelloStatus::Invalid,
        }
    }
}

/// ClientHello の再構成状態
enum ClientHelloStatus {
    /// まだ ClientHello の全体が揃っていない
    Incomplete,
    /// ClientHello として解釈できない
    Invalid,
    /// ClientHello が揃っており、トランスポートパラメータを復号できた
    Complete(Box<TransportParams>),
}

/// ClientHello の body から quic_transport_parameters 拡張を取り出す
///
/// RFC 9001 Section 8.2: QUIC のトランスポートパラメータは TLS の
/// `quic_transport_parameters` 拡張 (type 0x0039) で運ばれる。
fn client_hello_transport_parameters(body: &[u8]) -> Option<&[u8]> {
    const QUIC_TRANSPORT_PARAMETERS_EXTENSION: u16 = 0x0039;

    // legacy_version(2) + random(32)
    let mut pos = 2 + 32;
    // session_id
    let session_id_len = usize::from(*body.get(pos)?);
    pos = pos.checked_add(1 + session_id_len)?;
    // cipher_suites
    let cipher_suites_len = usize::from(u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]));
    pos = pos.checked_add(2 + cipher_suites_len)?;
    // compression_methods
    let compression_methods_len = usize::from(*body.get(pos)?);
    pos = pos.checked_add(1 + compression_methods_len)?;
    // extensions
    let extensions_len = usize::from(u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]));
    pos = pos.checked_add(2)?;
    let extensions_end = pos.checked_add(extensions_len)?;
    if extensions_end > body.len() {
        return None;
    }

    while pos + 4 <= extensions_end {
        let extension_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let extension_len = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
        pos += 4;
        let extension_end = pos.checked_add(extension_len)?;
        if extension_end > extensions_end {
            return None;
        }
        if extension_type == QUIC_TRANSPORT_PARAMETERS_EXTENSION {
            return Some(&body[pos..extension_end]);
        }
        pos = extension_end;
    }
    None
}
