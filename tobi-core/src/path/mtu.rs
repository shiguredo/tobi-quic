// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! DPLPMTUD (Datagram Packetization Layer PMTU Discovery)
//!
//! RFC 8899 に基づく Path MTU Discovery の状態機械。
//! パスごとに独立したインスタンスを持つ。
//! ICMP に依存せず、QUIC の ACK/Loss フィードバックで PMTU をプローブする。

use alloc::format;

use crate::error::Error;
use crate::time::{Duration, Timestamp};

/// DPLPMTUD の絶対下限 MTU (RFC 9000 Section 14: QUIC 最低保証)
///
/// RFC 9000 Section 14 は network path が 1200 バイト以上の最大 datagram size を
/// 支えられなければ QUIC を使ってはならない (MUST NOT) とする。`base_mtu` の
/// 下限として使う。
pub const BASE_MTU: u16 = 1200;

/// デフォルトの最大 MTU (Ethernet フレーム想定)
///
/// IPv6 40 + UDP 8 を引いた QUIC ペイロード上限相当。
pub const DEFAULT_MAX_MTU: u16 = 1452;

/// UDP ペイロードの最大サイズ (RFC 9000 Section 18.2)
///
/// `max_udp_payload_size` の既定値であり、UDP データグラムとして送受信できる
/// ペイロードの上限。IP ヘッダと UDP ヘッダは含まない。
pub const MAX_UDP_PAYLOAD: u16 = 65_527;

/// 探索停止条件: プローブサイズと現在 MTU の差がこの値未満なら探索完了
const SEARCH_THRESHOLD: u16 = 20;

/// 同一プローブサイズの最大リトライ回数
const MAX_PROBES: u8 = 3;

/// ブラックホール検出の連続ロスト閾値
const BLACK_HOLE_THRESHOLD: u8 = 3;

/// ブラックホール検出を確定するまでの確認時間
///
/// 再順序が起きた経路では、1 つの ACK 処理で base MTU 超のパケットが 3 個以上
/// まとめてロストと判定される。その後、遅れて届いた ACK によってそのロストは
/// spurious loss として取り消されるため、ロストが 3 回通知されただけでは真の
/// ブラックホールと区別できない。
///
/// 接続層は誤検出との照合に必要な損失履歴を 3 × PTO の間保持する。
/// DPLPMTUD は RTT を参照しないため、遅れて届く ACK を待つ確認時間を
/// 1 秒に固定する。RFC 8899 Section 5.1.1 の `PROBE_TIMER` の下限と同じ値で
/// ある。RTT が大きい経路では照合用の保持期間が 1 秒を超え得るため、
/// 確認時間を動的に決めるには接続層から RTT を受け取る必要がある。
const BLACK_HOLE_CONFIRMATION_WINDOW: Duration = Duration::from_secs(1);

/// 再プローブ間隔 (秒)
const PMTU_RAISE_TIMER_SECS: u64 = 600;

/// BASE フェーズの確認プローブがロストした後の再試行間隔 (秒)
const BLACK_HOLE_COOLOFF_SECS: u64 = 60;

/// DPLPMTUD の状態
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MtuState {
    /// 初期状態: プローブ未開始
    Disabled,
    /// プローブ送信待ち (次の emit_packets でプローブを送信する)
    SearchRequested,
    /// プローブ送信済み: ACK または Loss 待ち
    Searching {
        /// プローブパケットのパケット番号
        probe_pn: u64,
        /// プローブ送信時刻
        sent_at: Timestamp,
        /// 実際に送信したデータグラム長 (バイト)
        ///
        /// `set_max_mtu` / `set_max_udp_payload_size` で探索サイズが変わっても、
        /// ACK / ロストの判定は送信時のサイズで行う。
        sent_bytes: u16,
    },
    /// BASE フェーズ: ブラックホール検出後の base MTU 確認プローブ待ち
    ///
    /// `probe_size == base_mtu` で、確認プローブを即座に送る。
    BaseRequested,
    /// BASE フェーズ: base MTU 確認プローブ送信済み
    ///
    /// `probe_size == base_mtu`。確認プローブの ACK で探索を再開し、ロストで
    /// [`MtuState::BaseConfirmFailed`] へ遷移する。
    BaseSearching {
        /// プローブパケットのパケット番号
        probe_pn: u64,
        /// プローブ送信時刻
        sent_at: Timestamp,
        /// 実際に送信したデータグラム長 (バイト)
        sent_bytes: u16,
    },
    /// BASE フェーズ: 確認プローブがロストし、再試行待ち
    ///
    /// `current_mtu` を `base_mtu` に維持し、探索を進めない。一定時間
    /// (実装は 60 秒) 後に base MTU の確認プローブからやり直す。
    /// RFC 8899 Section 5.2 の PROBE_COUNT / MAX_PROBES と ERROR 状態は実装
    /// していない簡略化であり、確認に失敗し続ける限り同じ再試行を繰り返す。
    BaseConfirmFailed,
    /// 探索完了: 確定 MTU で運用中
    SearchComplete,
}

/// DPLPMTUD コントローラ
///
/// パスごとに 1 インスタンス。Path 構造体に保持する。
///
/// 常に次の不変条件を保つ。
///
/// `base_mtu <= current_mtu <= max_mtu <= configured_max_mtu <= max_udp_payload_size <= MAX_UDP_PAYLOAD`
///
/// 探索中 (`MtuState::Searching` / `MtuState::SearchRequested`) と
/// BASE フェーズ (`MtuState::BaseSearching` / `MtuState::BaseRequested`) は、
/// 加えて `probe_size <= max_mtu` を保つ。`MtuState::BaseConfirmFailed` は
/// プローブを予約しないため `probe_size` は base MTU に置く。
///
/// ロスト確定後に遅延 ACK されたプローブを反映する
/// ([`MtuController::on_pmtu_probe_spuriously_acked`]) と、確認済み MTU が
/// 直近に送ったプローブサイズを上回ったまま探索を続けることがある。その場合も
/// プローブサイズは次に送るプローブのサイズとして扱い、ACK / ロストの判定は
/// 状態が保持する実送信サイズで行う。
///
/// 各 setter は変更したい値と状態遷移に固有の判断だけを行い、境界の整合は
/// `normalize_bounds` に一本化する。private フィールドの直接操作などで不整合が
/// 生じた場合も、`normalize_bounds` が上限を超える送信をしない側へ揃える。
///
/// `base_mtu` は設定時の下限であるが、経路から観測された PMTU がそれを下回る
/// 場合だけ [`MtuController::on_path_mtu_decreased`] が実効下限を引き下げる。
/// 経路が QUIC の最小 MTU を支えられない状況でも、その経路で送れる最大サイズを
/// 超えないようにするためである。
#[derive(Debug)]
pub struct MtuController {
    /// 現在の状態
    state: MtuState,
    /// 確認済みの MTU (プローブ成功で更新)
    current_mtu: u16,
    /// 探索対象のプローブサイズ
    ///
    /// 直近に送った、または次に送るプローブのサイズである。ロスト確定後に
    /// 遅延 ACK されたプローブを反映すると、確認済み MTU (`current_mtu`) が
    /// この値を上回る状態になり得る。
    probe_size: u16,
    /// 設定された最大 MTU (ユーザー設定とピア上限の小さい方)
    ///
    /// 探索の失敗で一時的に縮小される場合は `max_mtu` を変更し、
    /// 再プローブ時はこの値へ戻す。
    configured_max_mtu: u16,
    /// 現在の探索上限 (探索の失敗で縮小され得る)
    max_mtu: u16,
    /// ピアが広告した受信上限
    ///
    /// RFC 9000 Section 18.2: ピアの `max_udp_payload_size` を超える UDP
    /// データグラムは受信されない可能性がある。値は引き下げのみ行う。
    max_udp_payload_size: u16,
    /// DPLPMTUD が下回らない最小 MTU (RFC 8899 Section 5.1.2 の MIN_PLPMTU 相当)
    base_mtu: u16,
    /// 現在のプローブサイズでの試行回数
    probe_count: u8,
    /// base_mtu 超のパケットの連続ロスト数 (ブラックホール検出)
    large_packet_loss_count: u8,
    /// 連続ロストの 1 回目を通知された時刻 (ブラックホール検出の確認時間の起点)
    ///
    /// 同一の損失検出機会で複数のパケットがロストしても、そのすべてが同じ
    /// 時刻で通知される。この時刻からの経過時間で、ロストが単発の再順序
    /// バーストなのか、時間をかけて続く真のブラックホールなのかを区別する。
    large_packet_loss_first_at: Option<Timestamp>,
    /// 次の再プローブ時刻
    next_reprobe_at: Option<Timestamp>,
}

impl Default for MtuController {
    fn default() -> Self {
        Self::new()
    }
}

impl MtuController {
    /// 新しい MTU コントローラを作成する (既定設定)
    pub fn new() -> Self {
        Self {
            state: MtuState::Disabled,
            current_mtu: BASE_MTU,
            probe_size: 0,
            configured_max_mtu: DEFAULT_MAX_MTU,
            max_mtu: DEFAULT_MAX_MTU,
            max_udp_payload_size: MAX_UDP_PAYLOAD,
            base_mtu: BASE_MTU,
            probe_count: 0,
            large_packet_loss_count: 0,
            large_packet_loss_first_at: None,
            next_reprobe_at: None,
        }
    }

    /// 設定を指定して MTU コントローラを作成する
    ///
    /// - `initial_mtu`: 探索開始時点の確認済み MTU (RFC 8899 Section 4.4 の MPS 初期値)
    /// - `base_mtu`: 下回らない最小 MTU (RFC 8899 Section 5.1.2 の MIN_PLPMTU)
    /// - `max_mtu`: 探索の上限
    ///
    /// RFC 9000 Section 14 により `base_mtu` は 1200 以上でなければならない。
    /// `initial_mtu` は `base_mtu` 以上 `max_mtu` 以下でなければならない。
    /// RFC 9000 Section 18.2 により `max_mtu` は 65,527 以下でなければならない。
    pub fn new_with_config(initial_mtu: u16, base_mtu: u16, max_mtu: u16) -> Result<Self, Error> {
        if base_mtu < BASE_MTU {
            return Err(Error::InvalidData(format!(
                "base_mtu {base_mtu} is below the QUIC minimum MTU {BASE_MTU}"
            )));
        }
        if initial_mtu < base_mtu {
            return Err(Error::InvalidData(format!(
                "initial_mtu {initial_mtu} is below base_mtu {base_mtu}"
            )));
        }
        if max_mtu < initial_mtu {
            return Err(Error::InvalidData(format!(
                "max_mtu {max_mtu} is below initial_mtu {initial_mtu}"
            )));
        }
        if max_mtu > MAX_UDP_PAYLOAD {
            return Err(Error::InvalidData(format!(
                "max_mtu {max_mtu} exceeds the maximum UDP payload {MAX_UDP_PAYLOAD}"
            )));
        }
        Ok(Self {
            state: MtuState::Disabled,
            current_mtu: initial_mtu,
            probe_size: 0,
            configured_max_mtu: max_mtu,
            max_mtu,
            max_udp_payload_size: MAX_UDP_PAYLOAD,
            base_mtu,
            probe_count: 0,
            large_packet_loss_count: 0,
            large_packet_loss_first_at: None,
            next_reprobe_at: None,
        })
    }

    /// 設定された最大 MTU を返す
    ///
    /// ユーザー設定の `max_mtu` とピアの `max_udp_payload_size` の小さい方で
    /// ある。探索の失敗で一時的に縮小された現在の探索上限 (`max_mtu`) ではない。
    pub fn configured_max_mtu(&self) -> u16 {
        self.configured_max_mtu
    }

    /// DPLPMTUD が下回らない最小 MTU を返す
    ///
    /// ピアの `max_udp_payload_size` が設定された `base_mtu` を下回る場合は、
    /// 受信上限まで引き下げられた実効値を返す。経路から観測された PMTU が
    /// 設定値より小さい場合は、[`Self::on_path_mtu_decreased`] が実効値を
    /// 観測値まで引き下げる。
    pub fn base_mtu(&self) -> u16 {
        self.base_mtu
    }

    /// 探索上限を一時的に変更する
    ///
    /// 要求値は `base_mtu` と `current_mtu` 以上、`configured_max_mtu` 以下に
    /// 丸める。`current_mtu` は確認済みの MTU であるため、要求値が小さくても
    /// 引き下げない。これにより `current_mtu <= max_mtu` を維持し、二分探索の
    /// 減算が underflow しないようにする。
    ///
    /// `current_mtu` はロスト確定後に遅延 ACK されたプローブの実送信サイズまで
    /// 進むため、`probe_size` を上回ることがある。それでも `probe_size` は
    /// 次に送るプローブのサイズとして上限以下に揃える。
    pub fn set_max_mtu(&mut self, max_mtu: u16) {
        // 要求値をそのまま書き、丸めは `normalize_bounds` に委ねる。
        self.max_mtu = max_mtu;
        self.normalize_bounds();
        // 送信済みまたは予約済みのプローブサイズが新しい上限を超える場合は揃える。
        // 探索中に上限だけを下げても、次の二分探索の前提 (current <= probe <= max)
        // が崩れないようにするためである。ACK / ロスト時は状態が保持する実送信
        // サイズを `max_mtu` で clamp して採用するので、実際に送ったサイズより
        // 大きい MTU を確認済みにはしない。
        if self.probe_size > self.max_mtu {
            self.probe_size = self.max_mtu;
        }
    }

    /// ピアの受信上限 (`max_udp_payload_size`) を反映する
    ///
    /// RFC 9000 Section 18.2: ピアが広告した `max_udp_payload_size` を超える
    /// UDP データグラムは受信されない可能性がある。`limit` は `BASE_MTU` 未満を
    /// 引き上げ、現在値以下にのみ引き下げる。ピアの受信上限はハンドシェイクで
    /// 確定するため、後から大きい値を設定しても引き上げない。
    ///
    /// 上限の引き下げは `base_mtu` / `configured_max_mtu` / `current_mtu` /
    /// `max_mtu` のすべてに波及する。探索フェーズでは、送信済みのプローブの
    /// 実送信サイズが新しい探索上限以下なら ACK を待ち続け、超える場合だけ
    /// 探索をやり直す。BASE フェーズでは確認プローブのサイズを新しい base MTU
    /// に揃え、確認をやり直す。
    pub fn set_max_udp_payload_size(&mut self, limit: u16) {
        // 保持値は `MAX_UDP_PAYLOAD` で初期化し、引き下げのみ行う。そのため
        // `u16` の入力が上限を超えても、現在値以下に丸めるだけで足りる。
        // 上限方向の clamp は不要である。`BASE_MTU` 未満は RFC 9000 Section 14
        // に反するため、下限まで引き上げてから比較する。
        let limit = limit.max(BASE_MTU);
        if limit >= self.max_udp_payload_size {
            return;
        }
        self.max_udp_payload_size = limit;
        // ピア上限は `base_mtu` (RFC 8899 Section 5.1.2 の MIN_PLPMTU) と
        // `configured_max_mtu` の上限でもあるため、不変条件に沿って波及させる。
        self.normalize_bounds();

        // BASE フェーズでは確認プローブのサイズを新しい base MTU に揃える。
        // 飛行中だった場合も、確認はやり直す必要があるため予約へ戻す。
        if matches!(
            self.state,
            MtuState::BaseRequested | MtuState::BaseSearching { .. } | MtuState::BaseConfirmFailed
        ) {
            self.probe_size = self.base_mtu;
            if matches!(self.state, MtuState::BaseSearching { .. }) {
                self.state = MtuState::BaseRequested;
            }
            self.probe_count = 0;
            return;
        }
        // 送信済みのプローブの実送信サイズ、または予約済みのプローブサイズが
        // 新しい上限を超えている場合だけ探索を作り直す。上限以下なら送信済みの
        // ACK を待ち、無駄な再送を避ける。`probe_size` は直近に送ったプローブの
        // サイズと一致しないことがあるため、送信済みの場合は実送信サイズで判定する。
        let probe_too_large = match self.state {
            MtuState::Searching { sent_bytes, .. } => sent_bytes > self.max_mtu,
            MtuState::SearchRequested => self.probe_size > self.max_mtu,
            _ => false,
        };
        if probe_too_large {
            self.probe_count = 0;
            let next = self.next_probe_size();
            self.probe_size = next;
            if next.saturating_sub(self.current_mtu) < SEARCH_THRESHOLD {
                self.state = MtuState::SearchComplete;
            } else {
                self.state = MtuState::SearchRequested;
            }
        }
    }

    /// 不変条件に沿って各フィールドを整える
    ///
    /// 各 setter は変更したい値と状態遷移に固有の判断だけを行い、このメソッドが
    /// `base_mtu <= current_mtu <= max_mtu <= configured_max_mtu <=
    /// max_udp_payload_size <= MAX_UDP_PAYLOAD` を満たすように境界を揃える。
    /// 境界の正本はこのメソッドであり、各 setter の事前 clamp には依存しない。
    ///
    /// private フィールドの直接操作など、公開 API から到達しない不整合に対する
    /// 防御でもある。不整合時は、確認済み MTU と探索上限を
    /// `base_mtu..=configured_max_mtu` の範囲へ収める。上限を超える送信を続ける
    /// より、小さい MTU で送る方が安全である。
    fn normalize_bounds(&mut self) {
        // configured_max_mtu はユーザー設定とピア上限の小さい方である。
        self.configured_max_mtu = self.configured_max_mtu.min(self.max_udp_payload_size);
        // base_mtu は configured_max_mtu を超えない。
        self.base_mtu = self.base_mtu.min(self.configured_max_mtu);
        // current_mtu は base_mtu 以上 configured_max_mtu 以下に収める。
        self.current_mtu = self
            .current_mtu
            .clamp(self.base_mtu, self.configured_max_mtu);
        // max_mtu は current_mtu 以上 configured_max_mtu 以下に収める。
        self.max_mtu = self
            .max_mtu
            .clamp(self.current_mtu, self.configured_max_mtu);
    }

    /// DPLPMTUD を有効にして探索を開始する
    ///
    /// ハンドシェイク完了後に呼び出す。
    pub fn enable(&mut self) {
        if self.state != MtuState::Disabled {
            return;
        }
        // base_mtu == max_mtu なら探索不要
        if self.max_mtu <= self.base_mtu {
            return;
        }
        self.probe_size = self.next_probe_size();
        if self.probe_size.saturating_sub(self.current_mtu) < SEARCH_THRESHOLD {
            // 探索余地がなければ完了
            self.state = MtuState::SearchComplete;
        } else {
            self.state = MtuState::SearchRequested;
        }
    }

    /// 当該パスの MTU 状態を 4-tuple 移行に合わせて保守的な値へ戻す
    ///
    /// RFC 9000 Section 14.2 / Section 14.3: 最大データグラムサイズを IP ペアごと
    /// に維持することが求められる。新 4-tuple はまだ未確認であるため、旧 4-tuple
    /// で確認したサイズを確認済み値として引き継ぐべきではない。探索の上限
    /// (`configured_max_mtu` / `max_udp_payload_size`) と下限 (`base_mtu`) は
    /// 接続設定として維持し、確認済みサイズだけを `base_mtu` に戻す。
    ///
    /// RFC 10069 Section 5.8: PMTU は IP ペアごとに扱う。
    /// RFC 8899 Section 5.2 の BASE 状態への再入と同様に、プローブサイズと
    /// プローブ回数は初期化する。旧 4-tuple でのプローブロスト回数を新 4-tuple
    /// へ持ち越さない。探索上限は旧 4-tuple での loss 履歴ではないため
    /// `configured_max_mtu` へ戻し、新 4-tuple で探索を再開する。
    pub fn reset_for_migration(&mut self) {
        self.current_mtu = self.base_mtu;
        // 探索を再開するまでの仮置き。探索を再開する場合は enable() が
        // `next_probe_size()` で上書きする。
        self.probe_size = self.base_mtu;
        self.probe_count = 0;
        self.reset_large_packet_loss();
        self.max_mtu = self.configured_max_mtu;
        self.next_reprobe_at = None;
        self.state = MtuState::Disabled;
        self.normalize_bounds();
        // base_mtu == max_mtu (探索余地なし) でも SearchComplete へ進め、
        // 将来の再探索 (`check_reprobe`) を可能にする。
        if self.max_mtu <= self.base_mtu {
            self.state = MtuState::SearchComplete;
            return;
        }
        self.enable();
    }

    /// 現在の状態を返す
    pub fn state(&self) -> MtuState {
        self.state
    }

    /// 確認済みの MTU を返す
    pub fn current_mtu(&self) -> u16 {
        self.current_mtu
    }

    /// プローブ送信が必要か
    pub fn needs_probe(&self) -> bool {
        matches!(
            self.state,
            MtuState::SearchRequested | MtuState::BaseRequested
        )
    }

    /// プローブパケットのサイズを返す
    pub fn probe_size(&self) -> u16 {
        self.probe_size
    }

    /// プローブパケットを送信したことを記録する
    ///
    /// `sent_bytes` は実際に送信したデータグラム長である。後の ACK / ロストで
    /// `probe_size` が変わっていても、送信時のサイズで判定できるよう状態に保持する。
    ///
    /// `SearchRequested` / `BaseRequested` 以外の状態では何もしない。探索の
    /// 開始要求から送信記録までの間に状態が変わる呼び出し (探索の完了、
    /// リセットなど) では、送信済みのプローブを新しい探索へ計上しない。
    pub fn on_probe_sent(&mut self, pn: u64, sent_bytes: u16, now: Timestamp) {
        match self.state {
            MtuState::SearchRequested => {
                self.state = MtuState::Searching {
                    probe_pn: pn,
                    sent_at: now,
                    sent_bytes,
                };
                self.probe_count += 1;
            }
            MtuState::BaseRequested => {
                self.state = MtuState::BaseSearching {
                    probe_pn: pn,
                    sent_at: now,
                    sent_bytes,
                };
                self.probe_count += 1;
            }
            _ => {}
        }
    }

    /// プローブパケットが ACK された (MTU 確認成功)
    ///
    /// BASE フェーズの確認プローブなら探索を再開する。確認済み MTU は
    /// `probe_size` ではなく送信時の実データグラム長を使う。
    pub fn on_probe_acked(&mut self, pn: u64, now: Timestamp) {
        // BASE フェーズの確認プローブは、base MTU が経路で通ることを確認できた
        // ものとして探索を再開する (RFC 8899 Section 5.2)。
        let sent_bytes = match self.state {
            MtuState::BaseSearching {
                probe_pn,
                sent_bytes,
                ..
            } if pn == probe_pn => {
                // 確認成功後は探索上限を設定上限へ戻して二分探索をやり直す。
                self.max_mtu = self.configured_max_mtu;
                sent_bytes
            }
            MtuState::Searching {
                probe_pn,
                sent_bytes,
                ..
            } if pn == probe_pn => sent_bytes,
            _ => return,
        };
        self.apply_probe_acked(sent_bytes, now);
    }

    /// プローブが確認できたときの探索状態の更新
    ///
    /// 実送信サイズを確認済み MTU として採用し、次のプローブを予約するか
    /// 探索を完了する。BASE フェーズの確認成功からも同じ処理を通す。
    fn apply_probe_acked(&mut self, sent_bytes: u16, now: Timestamp) {
        // 実送信サイズを確認済み MTU として採用する。古いプローブの ACK や
        // 遅延 ACK で現在値を下げないよう単調増加にする。探索上限が実送信
        // サイズを下回る不整合状態では、上限を超える MTU を確認済みにしない。
        // `current_mtu + max_mtu` の関係から、この結果が `base_mtu` を下回る
        // ことはない。
        self.current_mtu = self.current_mtu.max(sent_bytes.min(self.max_mtu));
        self.normalize_bounds();
        self.probe_count = 0;
        self.reset_large_packet_loss();
        self.resume_search(now);
    }

    /// 確認済み MTU から次のプローブを予約するか、探索を完了する
    ///
    /// プローブの確認成功と、探索フェーズのリトライで同じサイズを送る意味が
    /// 無くなった場合に共通で使う。
    fn resume_search(&mut self, now: Timestamp) {
        // 確認済み MTU が 1,200 バイト未満の間は、探索の差分が
        // `SEARCH_THRESHOLD` 未満でも 1,200 バイト以上を狙うプローブを予約する。
        // RFC 9000 Section 14.2 により、その状態の経路では通常の QUIC パケットを
        // 送れないため、通常送信を再開できるサイズへの回復を優先する。
        if let Some(probe_size) = self.recovery_probe_size() {
            self.prepare_recovery_probe(probe_size);
            self.state = MtuState::SearchRequested;
            return;
        }
        let next = self.next_probe_size();
        if next.saturating_sub(self.current_mtu) < SEARCH_THRESHOLD {
            self.state = MtuState::SearchComplete;
            self.next_reprobe_at =
                Some(now + Duration::from_micros(PMTU_RAISE_TIMER_SECS * 1_000_000));
        } else {
            self.probe_size = next;
            self.state = MtuState::SearchRequested;
        }
    }

    /// プローブパケットがロストした
    ///
    /// BASE フェーズの確認プローブなら PLPMTU を base MTU に維持し、探索を
    /// 進めずに再試行待ちへ遷移する。
    ///
    /// 探索フェーズで最大リトライに達した場合は `max_mtu` を実送信サイズ - 1 に
    /// 縮小する。戻り値はこのロストで探索上限を縮小したかどうかであり、
    /// 遅延 ACK が届いたときに探索上限を戻すか判断するために使う。
    pub fn on_probe_lost(&mut self, pn: u64, now: Timestamp) -> bool {
        // BASE フェーズの確認プローブがロストした場合は、PLPMTU を base MTU に
        // 維持して探索を進めない (RFC 8899 Section 5.2 の Error 相当)。
        if let MtuState::BaseSearching { probe_pn, .. } = self.state {
            if pn != probe_pn {
                return false;
            }
            let shrunk_upper_bound = self.max_mtu > self.base_mtu;
            self.current_mtu = self.base_mtu;
            self.max_mtu = self.base_mtu;
            self.probe_size = self.base_mtu;
            self.probe_count = 0;
            self.normalize_bounds();
            self.state = MtuState::BaseConfirmFailed;
            self.next_reprobe_at =
                Some(now + Duration::from_micros(BLACK_HOLE_COOLOFF_SECS * 1_000_000));
            return shrunk_upper_bound;
        }
        let sent_bytes = match self.state {
            MtuState::Searching {
                probe_pn,
                sent_bytes,
                ..
            } if pn == probe_pn => sent_bytes,
            _ => return false,
        };

        if self.probe_count >= MAX_PROBES {
            // 同一サイズでの最大リトライ到達: 実送信サイズを基準に探索範囲を
            // 縮小する。`set_max_mtu` などで送信後に探索上限が下がっている
            // 場合があるため、現在の上限より広げないよう小さい方を使う。
            // `sent_bytes - 1` が確認済み MTU を下回る場合や設定上限を超える
            // 場合は、`normalize_bounds` が `current_mtu..=configured_max_mtu`
            // に丸める。
            let before = self.max_mtu;
            self.max_mtu = before.min(sent_bytes.saturating_sub(1));
            self.normalize_bounds();
            self.probe_count = 0;
            let shrunk_upper_bound = self.max_mtu < before;
            self.resume_search(now);
            shrunk_upper_bound
        } else {
            // 同一サイズでリトライする。ただし実送信サイズが既に確認済み MTU
            // 以下なら、同じサイズを送り直しても確認済み MTU を進められないため、
            // 次のサイズへ進む。遅延 ACK で確認済み MTU が進んだ場合に起きる。
            if sent_bytes <= self.current_mtu {
                self.resume_search(now);
            } else {
                self.state = MtuState::SearchRequested;
            }
            false
        }
    }

    /// ロスト確定後に遅延 ACK されたプローブを探索へ反映する
    ///
    /// PROBE_TIMER 満了でロストを確定したプローブが後から ACK された場合、
    /// 遅延 ACK を探索状態の前進として扱う (RFC 9002 Section 6.1 / RFC 8899
    /// Section 3 の要件 7)。プローブのロストは輻輳の兆候ではないため、通常
    /// パケットの spurious loss とは別の経路で処理する。
    ///
    /// `sent_bytes` は実際に送信したデータグラム長、`shrunk_upper_bound` は
    /// このロストで探索上限を縮小したかどうかである。探索上限を縮小したロスト
    /// だった場合だけ、プローブが通った証拠として `configured_max_mtu` へ戻す。
    pub fn on_pmtu_probe_spuriously_acked(
        &mut self,
        sent_bytes: u16,
        shrunk_upper_bound: bool,
        now: Timestamp,
    ) {
        // DPLPMTUD が無効な接続へ遅延 ACK が届いても探索を始めない。
        if self.state == MtuState::Disabled {
            return;
        }
        // 縮小していないロストでは、別のロストで縮小した探索上限を戻さない。
        if shrunk_upper_bound {
            self.max_mtu = self.configured_max_mtu;
        }
        // 探索上限を復元した後に clamp し、古いプローブの ACK で確認済み MTU を
        // 下げないよう単調増加にする。
        let confirmed = sent_bytes.min(self.max_mtu);
        self.current_mtu = self.current_mtu.max(confirmed);
        self.normalize_bounds();
        // プローブが通った証拠があるため、探索の試行回数とブラックホール検出の
        // 連続ロスト数・確認時間の起点を戻す。
        self.probe_count = 0;
        self.reset_large_packet_loss();
        // 探索完了中は再プローブ時刻を維持する。それ以外は、探索完了へ遷移する
        // 場合だけ再プローブ時刻を設定する。
        if self.state != MtuState::SearchComplete {
            self.next_reprobe_at = None;
        }

        match self.state {
            // 飛行中のプローブの ACK を待つ。状態とプローブサイズを維持する。
            MtuState::Searching { .. } => {}
            // 次の探索サイズを決め、探索を続けるか完了する。
            MtuState::SearchRequested => self.resume_search(now),
            // base MTU の確認成功として探索を再開する
            // (BaseSearching の ACK と同じ扱い)。
            MtuState::BaseRequested | MtuState::BaseConfirmFailed => {
                self.max_mtu = self.configured_max_mtu;
                self.resume_search(now);
            }
            // より新しい base 確認プローブが飛行中なら、その ACK を待つ。
            MtuState::BaseSearching { .. } => {}
            // 確認済み MTU の更新だけを行う。
            MtuState::SearchComplete => {}
            MtuState::Disabled => {}
        }
    }

    /// base_mtu 超のパケットのロストを通知する (ブラックホール検出)
    ///
    /// 閾値回数のロストが通知されただけでは縮小しない。最初のロストから
    /// `BLACK_HOLE_CONFIRMATION_WINDOW` 以上が経過するまで待ち、その間も
    /// ロストが続いた場合だけブラックホールと判定する。
    ///
    /// 再順序が起きた経路では、1 つの ACK 処理で 3 個以上のロストが同時に
    /// 確定する。再順序で遅れて届くパケットは、接続層の spurious loss 検出で
    /// [`Self::on_large_packet_acked`] として通知される。確認時間の間に
    /// その通知が 1 回でもあれば連続ロストは途切れるため、単発の再順序
    /// バーストで PMTU を下げることはない。
    ///
    /// 真のブラックホールでは base MTU 超のパケットの ACK が届かないため、
    /// 確認時間を超えてロストが続き、base MTU へ戻す判定に到達する
    /// (RFC 8899 Section 4.3 の 3 番目の指標と Section 5.2 の BASE 遷移)。
    pub fn on_large_packet_lost(&mut self, now: Timestamp) {
        // base MTU 以下しか確認できていない場合は、これ以上下げる余地がない。
        if self.current_mtu <= self.base_mtu {
            return;
        }
        // 同じ損失検出機会で複数のパケットがロストしても、確認時間の起点は
        // その最初の 1 回である。飽和加算にして大量のロスト通知でも
        // オーバーフローしないようにする。
        self.large_packet_loss_count = self.large_packet_loss_count.saturating_add(1);
        if self.large_packet_loss_count == 1 {
            self.large_packet_loss_first_at = Some(now);
        }
        if self.large_packet_loss_count < BLACK_HOLE_THRESHOLD {
            return;
        }
        let first_lost_at = self.large_packet_loss_first_at.unwrap_or(now);
        if now.saturating_duration_since(first_lost_at) < BLACK_HOLE_CONFIRMATION_WINDOW {
            return;
        }
        // ブラックホール検出: MTU を base_mtu にリセットし、BASE フェーズへ
        // 遷移する。base MTU の確認プローブで経路が通ることを確認してから
        // 探索を再開する (RFC 8899 Section 5.2)。
        self.current_mtu = self.base_mtu;
        self.normalize_bounds();
        self.reset_large_packet_loss();
        self.probe_size = self.base_mtu;
        self.probe_count = 0;
        self.next_reprobe_at = None;
        self.state = MtuState::BaseRequested;
    }

    /// base_mtu 超のパケットが ACK された (ブラックホールカウンタをリセット)
    ///
    /// 再順序でロストと誤判定されたパケットが後から ACK された場合も、
    /// 接続層はこのメソッドを呼ぶ。ACK は base MTU 超のパケットが現在の
    /// PLPMTU で通った証拠であるため、連続ロスト数だけでなく確認時間の
    /// 起点も戻し、次のロストから改めて数え直す。
    pub fn on_large_packet_acked(&mut self) {
        self.reset_large_packet_loss();
    }

    /// ブラックホール検出の連続ロスト数と確認時間の起点を戻す
    fn reset_large_packet_loss(&mut self) {
        self.large_packet_loss_count = 0;
        self.large_packet_loss_first_at = None;
    }

    /// 経路から報告された PLPMTU まで確認済み MTU を即座に引き下げる
    ///
    /// `reported_mtu` は I/O 層が `IP_MTU` / `IPV6_MTU` から求めた PLPMTU
    /// (IP ヘッダと UDP ヘッダを引いた UDP ペイロードの最大サイズ) である。
    /// RFC 8899 Section 4.6.2 が PTB メッセージに適用する処理を、ローカルの
    /// IP 層が観測した経路 MTU に適用したものとみなす。RFC 10069 Section 5.8 の
    /// とおり PMTU は 4-tuple (パス) ごとに管理するため、対象は呼び出し元が
    /// 選んだパスのインスタンスだけである。
    ///
    /// - 報告値が現在の確認済み MTU 以上なら、探索中のプローブが通る可能性を
    ///   残すため何も変更しない。
    /// - 小さい場合は確認済み MTU を報告値へ引き下げる。設定された `base_mtu`
    ///   より小さい報告値もそのまま採用する。経路が QUIC の最小 MTU
    ///   (RFC 9000 Section 14) を支えられない場合、その経路では 1200 バイトの
    ///   データグラムを送れない。base MTU に丸めると送信が失敗し続けるため、
    ///   観測した実効上限まで下げて退避し、設定された base MTU は再探索で
    ///   経路が回復したときの下限として残す。
    /// - 探索上限 (`max_mtu`) を報告値に揃え、探索を完了状態にして
    ///   `PMTU_RAISE_TIMER_SECS` 後の再プローブを予約する。報告値は経路の
    ///   実 MTU を超えない観測値であり、直後にその上を探査するとカーネルに
    ///   拒否されるだけになるため、探査は再プローブに回す。飛行中のプローブは
    ///   経路の実 MTU を超えている可能性があるため、呼び出し側が
    ///   `pmtu_probe_pns` から破棄する。
    ///
    /// 戻り値は確認済み MTU を引き下げたかどうか。
    pub fn on_path_mtu_decreased(&mut self, reported_mtu: u16, now: Timestamp) -> bool {
        // 0 は経路 MTU として無効である。IP 層の取得結果が壊れている場合でも
        // 送信サイズを 0 にしないよう、変更しない。
        if reported_mtu == 0 || reported_mtu >= self.current_mtu {
            return false;
        }
        let confirmed = reported_mtu;
        self.current_mtu = confirmed;
        // 実効下限も観測値まで下げる。経路が QUIC の最小 MTU を支えない場合でも、
        // その経路で送れる大きさに揃えるためである。
        self.base_mtu = self.base_mtu.min(confirmed);
        // 観測値より大きい探査は経路の実 MTU を超えるため行わない。
        self.max_mtu = confirmed;
        self.probe_size = confirmed;
        self.probe_count = 0;
        self.reset_large_packet_loss();
        self.normalize_bounds();
        // 直後の探査は経路の実 MTU を超えるため、再プローブ時刻まで待つ。
        self.state = MtuState::SearchComplete;
        self.next_reprobe_at = Some(now + Duration::from_micros(PMTU_RAISE_TIMER_SECS * 1_000_000));
        true
    }

    /// 再プローブ時刻を確認し、必要なら探索を再開する
    ///
    /// BASE フェーズの確認に失敗している場合は、クールオフ後に base MTU の
    /// 確認プローブからやり直す。
    pub fn check_reprobe(&mut self, now: Timestamp) {
        // BASE フェーズの確認に失敗した場合は、クールオフ後に base MTU の
        // 確認プローブからやり直す (探索は進めない)。
        if let Some(reprobe_at) = self.next_reprobe_at
            && now.has_elapsed(reprobe_at)
            && self.state == MtuState::BaseConfirmFailed
        {
            self.next_reprobe_at = None;
            self.probe_size = self.base_mtu;
            self.probe_count = 0;
            self.state = MtuState::BaseRequested;
            return;
        }
        if let Some(reprobe_at) = self.next_reprobe_at
            && now.has_elapsed(reprobe_at)
            && self.state == MtuState::SearchComplete
        {
            self.next_reprobe_at = None;
            // 探索上限を設定上限 (ピア上限で引き下げ済み) に戻して再探索する。
            self.max_mtu = self.configured_max_mtu;
            // 防御的: `current_mtu` が設定上限を超える不整合状態では、
            // `normalize_bounds` が現在値と探索上限を揃える。
            self.normalize_bounds();
            // 確認済み MTU が 1,200 バイト未満なら、通常送信を再開できるサイズへ
            // 回復するプローブを予約する (RFC 9000 Section 14.2)。
            if let Some(probe_size) = self.recovery_probe_size() {
                self.prepare_recovery_probe(probe_size);
                self.state = MtuState::SearchRequested;
                return;
            }
            let next = self.next_probe_size();
            if next.saturating_sub(self.current_mtu) >= SEARCH_THRESHOLD {
                self.probe_size = next;
                self.probe_count = 0;
                self.state = MtuState::SearchRequested;
            }
        }
    }

    /// 再プローブタイマーのデッドラインを返す
    pub fn reprobe_deadline(&self) -> Option<Timestamp> {
        self.next_reprobe_at
    }

    /// 1,200 バイト未満の確認済み MTU から回復するためのプローブサイズを返す
    ///
    /// RFC 9000 Section 14.2 により、確認済み MTU が 1,200 バイト未満の経路では
    /// 通常の QUIC パケットを送れない。`next_probe_size` は二分探索の途中経過を
    /// 返すため、差分が `SEARCH_THRESHOLD` 未満になり得る。その場合でも通常送信を
    /// 再開できる 1,200 バイト以上を狙うプローブを予約する。
    /// 1,200 バイト以上の確認済み MTU がある場合は `None` を返す。
    /// 探索上限が 1,200 バイト未満へ縮んだ場合は、それ以上を狙うプローブを
    /// 予約せず通常の探索完了へ委ねる。回復できない経路へプローブを送り続けない。
    fn recovery_probe_size(&self) -> Option<u16> {
        if self.current_mtu >= BASE_MTU || self.max_mtu < BASE_MTU {
            return None;
        }
        Some(
            self.next_probe_size()
                .max(BASE_MTU)
                .min(self.configured_max_mtu),
        )
    }

    /// 回復プローブのサイズを探索上限と探索回数へ反映する
    ///
    /// 回復プローブが通る可能性を残すため、`max_mtu` をプローブサイズ以上へ
    /// 広げる。不変条件 (`current_mtu <= probe_size <= max_mtu`) を保つために
    /// `normalize_bounds` を通してから設定する。探索回数は回復プローブの
    /// 試行として 0 から数え直す。
    fn prepare_recovery_probe(&mut self, probe_size: u16) {
        self.max_mtu = self.max_mtu.max(probe_size);
        self.normalize_bounds();
        self.probe_size = probe_size.min(self.max_mtu);
        self.probe_count = 0;
    }

    /// 二分探索で次のプローブサイズを計算する
    ///
    /// 不変条件 `current_mtu <= max_mtu` が成り立つ限り飽和は発生しないが、
    /// 不整合時にも panic しないよう減算と加算に飽和演算を使う。
    fn next_probe_size(&self) -> u16 {
        self.current_mtu
            .saturating_add(self.max_mtu.saturating_sub(self.current_mtu) / 2)
    }
}
