// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! 損失回復全体を取り消せるか判断するため、未確認の損失を追跡する。

use hashbrown::HashSet;

use crate::recovery::congestion::LostPacketInfo;
use crate::recovery::loss_detection::PacketNumberSpace;
use crate::recovery::sent_packets::MAX_RECENTLY_LOST_PACKETS;
use crate::time::Timestamp;

// 遅延 ACK と照合できる送信履歴は空間ごとに有界である。追跡上限を超えた場合は、
// 古い項目を捨てて「全件確認済み」と判定せず、この回復全体の取り消しを見送る。
const MAX_TRACKED_PACKETS: usize = MAX_RECENTLY_LOST_PACKETS * PacketNumberSpace::ALL.len();

/// 最新の損失回復だけを対象にする。
#[derive(Debug, Default)]
pub(super) struct Packets {
    tracking: bool,
    pending: Option<(Timestamp, u64)>,
    unresolved: HashSet<(PacketNumberSpace, u64)>,
}

impl Packets {
    /// 新しい回復に切り替える。前の回復の遅延 ACK は以後照合しない。
    pub(super) fn start(&mut self) {
        self.clear();
        self.tracking = true;
    }

    /// 取り消しに必要な証拠が揃わない場合は次の回復まで照合を停止する。
    pub(super) fn clear(&mut self) {
        self.tracking = false;
        self.pending = None;
        self.unresolved.clear();
    }

    /// 損失の集計通知を受ける。個別の詳細が届くまでは取り消せない。
    pub(super) fn note_bytes(&mut self, lost_bytes: u64, now: Timestamp) {
        if self.tracking && self.pending.replace((now, lost_bytes)).is_some() {
            // 詳細が付かなかった先の集計を、後の別バッチで照合しない。
            self.clear();
        }
    }

    /// 同じ損失イベントの詳細を受け、集計と一致する場合だけ記録する。
    pub(super) fn note_details(&mut self, lost_packets: &[LostPacketInfo], now: Timestamp) {
        if !self.tracking {
            return;
        }
        let Some((_, mut remaining)) = self.pending.take().filter(|&(stamp, _)| stamp == now)
        else {
            self.clear();
            return;
        };
        for packet in lost_packets {
            let Some(bytes) = remaining.checked_sub(packet.sent_bytes) else {
                self.clear();
                return;
            };
            if self.unresolved.len() == MAX_TRACKED_PACKETS
                || !self.unresolved.insert((packet.space, packet.pn))
            {
                self.clear();
                return;
            }
            remaining = bytes;
        }
        if remaining != 0 {
            self.clear();
        }
    }

    /// 現在の回復に属する最後の損失が確認できたときだけ真を返す。
    pub(super) fn confirm(&mut self, space: PacketNumberSpace, pn: u64) -> bool {
        self.tracking
            && self.unresolved.remove(&(space, pn))
            && self.unresolved.is_empty()
            && self.pending.is_none()
    }
}
