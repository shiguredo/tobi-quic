// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! PATH_ACK フレーム (RFC 10069 Section 4.1)
//!
//! ACK フレームに Path Identifier を追加したもの。

use alloc::vec::Vec;

use crate::error::Error;
use crate::frame::ack::{Ack, AckRange, EcnCounts};
use crate::varint::VarInt;

#[derive(Debug, Clone, PartialEq)]
pub struct PathAck {
    pub path_id: u32,
    pub largest_acknowledged: VarInt,
    pub ack_delay: VarInt,
    pub first_ack_range: VarInt,
    pub ack_ranges: Vec<AckRange>,
    pub ecn_counts: Option<EcnCounts>,
}

impl PathAck {
    /// PATH_ACK のフィールド部分 (フレームタイプを除く) をデコードする
    ///
    /// path ID を読んだ後は ACK と同じフィールド列が続くため、
    /// `Ack::decode_fields` に残りを渡す (RFC 10069 Section 4.1)。
    pub fn decode_payload(buf: &[u8], has_ecn: bool) -> Result<(Self, usize), Error> {
        let (path_id, n) = VarInt::decode(buf)?;

        // RFC 10069 Section 2.4: path ID は nonce 計算で 32 ビットとして
        // 扱うため最大 2^32-1。超過は silent truncation せず PROTOCOL_VIOLATION とする。
        let path_id_u64 = path_id.as_u64();
        if path_id_u64 > u64::from(u32::MAX) {
            return Err(Error::Protocol {
                code: crate::error::TransportErrorCode::PROTOCOL_VIOLATION,
                reason: format!("PATH_ACK path_id {path_id_u64} exceeds u32"),
            });
        }

        let (ack, rest) = Ack::decode_fields(&buf[n..], has_ecn)?;
        Ok((
            Self {
                path_id: path_id_u64 as u32,
                largest_acknowledged: ack.largest_acknowledged,
                ack_delay: ack.ack_delay,
                first_ack_range: ack.first_ack_range,
                ack_ranges: ack.ack_ranges,
                ecn_counts: ack.ecn_counts,
            },
            n + rest,
        ))
    }

    /// PATH_ACK 範囲を明示的な区間へ展開する
    ///
    /// 戻り値は `(smallest, largest)` のタプル配列で、`largest_acknowledged` を
    /// 起点に降順に並ぶ (先頭要素が最も新しいレンジ)。
    ///
    /// PATH_ACK は ACK の拡張であり、First ACK Range / Gap / ACK Range Length
    /// の復元規則は ACK と同じである
    /// (RFC 10069 Section 4.1 / RFC 9000 Section 19.3)。
    /// 復元処理は [`crate::frame::ack::Ack::expand_ack_ranges`] と共通の
    /// 実装を使う。
    ///
    /// 不正な入力でも panic せず飽和減算で継続する。負値検出は受信側の
    /// フレーム処理が別途 FRAME_ENCODING_ERROR として扱う。
    pub fn expand_ack_ranges(&self) -> Vec<(u64, u64)> {
        crate::frame::ack::expand_ranges(
            self.largest_acknowledged.as_u64(),
            self.first_ack_range.as_u64(),
            &self.ack_ranges,
        )
    }

    pub fn encode(&self, buf: &mut Vec<u8>) {
        let ft = if self.ecn_counts.is_some() {
            super::frame_type::PATH_ACK_ECN
        } else {
            super::frame_type::PATH_ACK
        };
        VarInt::try_from(ft)
            .expect("PATH_ACK frame type fits in 62-bit varint")
            .encode_to_vec(buf);
        VarInt::from(self.path_id).encode_to_vec(buf);
        // path ID の後は ACK と同じフィールド列である (RFC 10069 Section 4.1)
        self.as_ack().encode_fields(buf);
    }

    /// ACK と同じフィールド部分を取り出す
    fn as_ack(&self) -> Ack {
        Ack {
            largest_acknowledged: self.largest_acknowledged,
            ack_delay: self.ack_delay,
            first_ack_range: self.first_ack_range,
            ack_ranges: self.ack_ranges.clone(),
            ecn_counts: self.ecn_counts,
        }
    }
}
