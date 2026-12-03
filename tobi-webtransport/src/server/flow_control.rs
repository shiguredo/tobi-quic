// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! サーバー側 WebTransport セッションのフロー制御
//!
//! `shiguredo_http3::webtransport::Session` の Sans I/O な状態機械を保持し、
//! 受信量とストリーム数の検証、WT_MAX_DATA / WT_MAX_STREAMS の生成、ピアが
//! 通知した送信クレジットの管理を行う。
//! 生成されたカプセルの送信は CONNECT 専用タスクが一手に行う。ここでは
//! カプセルを取り出せる状態にするとともに、送信が必要なことを通知するだけに
//! とどめる。(draft-ietf-webtrans-http3-15 Section 5.1 / 5.5 / 5.6)

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex as StdMutex, MutexGuard};

use shiguredo_http3::webtransport::FlowControlLimits;
use shiguredo_http3::webtransport::capsule::{Capsule, MAX_STREAMS_LIMIT};
use shiguredo_http3::webtransport::session::Session as WtFlowSession;
use tokio::sync::Notify;

use super::SessionAbort;

/// サーバー側セッションの WebTransport フロー制御
///
/// 受信データはアプリケーションへ渡した時点で消費済みとして扱う。この実装は
/// アプリケーション向けの受信バッファを持たないため、配送と消費が同時に起きる。
pub(super) struct SessionFlowControl {
    // CONNECT タスクが反映する上限と、各ストリームのクレジット確保を
    // アトミックに扱うため、await をまたがないロックで同じ状態を共有する。
    inner: StdMutex<FlowState>,
    /// フロー制御違反でセッションを終了した理由
    abort: StdMutex<Option<SessionAbort>>,
    /// CONNECT ストリームを終了済みか
    closed: AtomicBool,
    /// 送信クレジットの変化を待機中の送信・ストリーム開設へ通知する
    credit_notify: Notify,
    /// カプセル送信が必要なことを CONNECT タスクへ通知する
    flow_notify: Notify,
}

struct FlowState {
    session: WtFlowSession,
    // 各種類で最初の MAX カプセルに限り再通知を許す初期上限。0 は再通知を許さない。
    repeatable_initial_limits: FlowControlLimits,
}

impl FlowState {
    fn take_legacy_initial_limit_repetition(&mut self, capsule: &Capsule) -> bool {
        // draft-ietf-webtrans-http3-14 Section 5.6.2 / 5.6.4 は同値を禁止していない。
        // 互換用の初期カプセルは非ゼロの上限だけを通知するため、SETTINGS と同じ
        // 非ゼロ値を種類ごとに一度だけ許す。ただしストリーム数の値域検証は省かない。
        // 将来のドラフトで変更される可能性がある。
        let (initial, maximum) = match *capsule {
            Capsule::MaxData { maximum } => (&mut self.repeatable_initial_limits.max_data, maximum),
            Capsule::MaxStreams {
                bidirectional,
                maximum,
            } if maximum <= MAX_STREAMS_LIMIT => {
                let initial = if bidirectional {
                    &mut self.repeatable_initial_limits.max_streams_bidi
                } else {
                    &mut self.repeatable_initial_limits.max_streams_uni
                };
                (initial, maximum)
            }
            _ => return false,
        };
        // 最初の MAX を受け取った種類は、値が増加した場合も再通知の対象外にする。
        let initial = std::mem::take(initial);
        initial != 0 && maximum == initial
    }
}

impl SessionFlowControl {
    /// フロー制御を作成して初期上限を設定する
    ///
    /// `allow_repeated_initial_limits` は、ピアとの旧版互換で初期カプセルが必要な
    /// 場合だけ指定する。
    pub(super) fn new(
        session_id: u64,
        local_limits: FlowControlLimits,
        remote_limits: FlowControlLimits,
        allow_repeated_initial_limits: bool,
    ) -> Self {
        let mut session = WtFlowSession::new(session_id);
        session.set_flow_control_enabled(true);
        session.initialize_local_limits(local_limits);
        session.initialize_remote_limits(remote_limits);
        session.set_established();
        Self {
            inner: StdMutex::new(FlowState {
                session,
                repeatable_initial_limits: if allow_repeated_initial_limits {
                    remote_limits
                } else {
                    FlowControlLimits::default()
                },
            }),
            abort: StdMutex::new(None),
            closed: AtomicBool::new(false),
            credit_notify: Notify::new(),
            flow_notify: Notify::new(),
        }
    }

    pub(super) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    /// セッション終了を記録し、待機中の送信・開設・CONNECT タスクを起こす
    pub(super) fn mark_closed(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.credit_notify.notify_waiters();
    }

    /// フロー制御違反でセッションを終了した理由を返す
    pub(super) fn abort_reason(&self) -> Option<SessionAbort> {
        self.abort.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// フロー制御違反を記録し、CONNECT タスクへ RESET_STREAM を促す
    ///
    /// セッションエラーはアプリケーションエラーコード空間の WT_CLOSE_SESSION
    /// では通知できないため、CONNECT ストリームの RESET_STREAM で伝える
    /// (draft-ietf-webtrans-http3-15 Section 5.6 / 6)。
    fn fail(&self, abort: SessionAbort) {
        {
            let mut slot = self.abort.lock().unwrap_or_else(|e| e.into_inner());
            if slot.is_some() {
                return;
            }
            *slot = Some(abort);
        }
        self.mark_closed();
        self.flow_notify.notify_waiters();
    }

    /// ピアが開いたストリームを計上し、上限を超えていればセッションを終了する
    ///
    /// `pending_bytes` はこのストリームで既に受信済みのペイロード長である。
    pub(super) fn on_peer_stream_opened(
        &self,
        bidirectional: bool,
        pending_bytes: usize,
    ) -> std::result::Result<(), SessionAbort> {
        let violation = {
            let inner = &mut self.lock_state().session;
            if !inner.check_received_stream(bidirectional) {
                true
            } else {
                inner.add_received_stream(bidirectional);
                if pending_bytes > 0 && !inner.check_received_data(pending_bytes as u64) {
                    true
                } else {
                    inner.add_received_data(pending_bytes as u64);
                    false
                }
            }
        };
        if violation {
            let abort = Self::flow_control_violation(
                "peer exceeded the advertised stream or data flow control limit",
            );
            self.fail(abort.clone());
            return Err(abort);
        }
        Ok(())
    }

    /// 受信データを計上し、アプリケーションへ渡した分を消費済みとして扱う
    pub(super) fn deliver_data(&self, bytes: usize) -> std::result::Result<(), SessionAbort> {
        let violation = {
            let inner = &mut self.lock_state().session;
            if !inner.check_received_data(bytes as u64) {
                true
            } else {
                inner.add_received_data(bytes as u64);
                inner.on_data_consumed(bytes as u64);
                false
            }
        };
        if violation {
            let abort = Self::flow_control_violation(
                "peer exceeded the advertised data flow control limit",
            );
            self.fail(abort.clone());
            return Err(abort);
        }
        self.flow_notify.notify_waiters();
        Ok(())
    }

    /// 受信済みのデータをアプリケーションへ渡したことを計上する
    pub(super) fn consume_pending_data(&self, bytes: usize) {
        self.lock_state().session.on_data_consumed(bytes as u64);
        self.flow_notify.notify_waiters();
    }

    /// ピアの送信方向が終了したときのデータ量を計上する
    ///
    /// `final_size` は RESET_STREAM の Final Size であり、FIN の場合は `None`。
    /// RESET されたデータもストリームの最終サイズまでは送信済みとして扱い、
    /// 消費済みにしてデータ枠を回復する (RFC 9000 Section 4.5 / 19.4)。
    pub(super) fn on_stream_data_end(
        &self,
        header_len: u64,
        final_size: Option<u64>,
        received: u64,
    ) -> std::result::Result<(), SessionAbort> {
        let violation = {
            let inner = &mut self.lock_state().session;
            let mut violation = false;
            if let Some(final_size) = final_size {
                let residual = final_size
                    .saturating_sub(header_len)
                    .saturating_sub(received);
                if !inner.check_received_data(residual) {
                    violation = true;
                } else {
                    inner.add_received_data(residual);
                    inner.on_data_consumed(residual);
                }
            }
            violation
        };
        if violation {
            let abort = Self::flow_control_violation(
                "peer exceeded the advertised data flow control limit on a reset stream",
            );
            self.fail(abort.clone());
            return Err(abort);
        }
        self.flow_notify.notify_waiters();
        Ok(())
    }

    /// ピアが開いたストリームが完全に閉じたことを計上し、ストリーム枠を回復する
    ///
    /// 双方向ストリームは両方向が終了したときだけ呼ぶ。片側の FIN だけで枠を
    /// 返すと、同時に開けるストリーム数の制限を早く緩めてしまう。
    pub(super) fn on_stream_closed(&self, bidirectional: bool) {
        self.lock_state()
            .session
            .on_remote_stream_closed(bidirectional);
        self.flow_notify.notify_waiters();
    }

    /// ピアから受信したフロー制御カプセルを反映し、送信クレジットを更新する
    ///
    /// 増加しない上限はセッションエラーとする。旧版との互換に必要な場合に限り、
    /// 種類ごとに最初のカプセルでの非ゼロ初期値の再通知は無視する。
    pub(super) fn process_peer_capsule(
        &self,
        capsule: &Capsule,
    ) -> std::result::Result<(), SessionAbort> {
        let violation = {
            let mut inner = self.lock_state();
            if inner.take_legacy_initial_limit_repetition(capsule) {
                return Ok(());
            }
            // draft-ietf-webtrans-http3-17 Section 5.6.2 / 5.6.4 は、初期値を含めて
            // 上限を増やさないカプセルを WT_FLOW_CONTROL_ERROR とする。draft-15 は
            // draft-16 と SETTINGS ID を共有するため、依存クレートと同じ規則で扱う。
            // 将来のドラフトで変更される可能性がある。
            inner.session.process_capsule(capsule).is_err()
        };
        if violation {
            let abort = Self::flow_control_violation(
                "peer sent an invalid or non-increasing flow control capsule",
            );
            // CONNECT タスクが RESET_STREAM を送る。
            self.fail(abort.clone());
            return Err(abort);
        }
        if matches!(
            capsule,
            Capsule::MaxData { .. } | Capsule::MaxStreams { .. }
        ) {
            self.credit_notify.notify_waiters();
        }
        Ok(())
    }

    /// 送信データのクレジットを確保する
    ///
    /// 戻り値は受理してよいバイト数である。上限に達している場合は、ピアの
    /// WT_MAX_DATA またはセッション終了まで待つ。
    pub(super) async fn reserve_send_data(
        &self,
        bytes: u64,
    ) -> std::result::Result<u64, SessionAbort> {
        loop {
            // 待機 future を先に作る。状態確認後に close やクレジット更新が
            // 起きても、通知を取りこぼさない。
            let notified = self.credit_notify.notified();
            if let Some(abort) = self.abort_reason() {
                return Err(abort);
            }
            if self.is_closed() {
                return Err(Self::flow_control_violation("session is closed"));
            }
            let granted = {
                let inner = &mut self.lock_state().session;
                let available = inner
                    .remote_limits()
                    .max_data
                    .saturating_sub(inner.flow_state().data_sent);
                // 空きがなければ正の要求量をそのまま渡し、依存クレートに
                // 同じ上限につき一度だけ WT_DATA_BLOCKED を生成させる。
                // draft-ietf-webtrans-http3-17 Section 5.6.5 (将来変更される可能性がある)。
                let attempted = if available == 0 {
                    bytes
                } else {
                    bytes.min(available)
                };
                inner.try_send_data(attempted).then_some(attempted)
            };
            if let Some(granted) = granted {
                return Ok(granted);
            }
            // ブロックしたことをピアへ通知するカプセルを送らせる。
            self.flow_notify.notify_waiters();
            notified.await;
        }
    }

    /// 送信しなかったデータのクレジットを返す
    pub(super) fn release_send_data(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let inner = &mut self.lock_state().session;
        let sent = &mut inner.flow_state_mut().data_sent;
        *sent = sent.saturating_sub(bytes);
        self.credit_notify.notify_waiters();
    }

    /// ストリーム開設のクレジットを確保する
    pub(super) async fn reserve_stream_open(
        &self,
        bidirectional: bool,
    ) -> std::result::Result<(), SessionAbort> {
        loop {
            let notified = self.credit_notify.notified();
            if let Some(abort) = self.abort_reason() {
                return Err(abort);
            }
            if self.is_closed() {
                return Err(Self::flow_control_violation("session is closed"));
            }
            let opened = self.lock_state().session.try_open_stream(bidirectional);
            if opened {
                return Ok(());
            }
            // ブロックしたことをピアへ通知するカプセルを送らせる。
            self.flow_notify.notify_waiters();
            notified.await;
        }
    }

    /// 開設できなかったストリームのクレジットを返す
    pub(super) fn release_stream_open(&self, bidirectional: bool) {
        let inner = &mut self.lock_state().session;
        let opened = if bidirectional {
            &mut inner.flow_state_mut().streams_bidi_opened
        } else {
            &mut inner.flow_state_mut().streams_uni_opened
        };
        *opened = opened.saturating_sub(1);
        self.credit_notify.notify_waiters();
    }

    /// CONNECT タスクが送信すべきカプセルを取り出す
    ///
    /// 呼び出し側の CONNECT タスクは単一の writer であり、キャンセルされない。
    pub(super) fn take_pending_capsules(&self) -> Vec<Capsule> {
        self.lock_state().session.take_pending_capsules()
    }

    /// カプセル送信または違反処理が必要になるまで待つ
    pub(super) async fn wait_flow_change(&self) {
        loop {
            let notified = self.flow_notify.notified();
            // ローカルから閉じた後は、カプセルを送る必要はない。
            let has_work =
                self.abort_reason().is_some() || (!self.is_closed() && self.has_pending_capsules());
            if has_work {
                return;
            }
            notified.await;
        }
    }

    /// CONNECT の書き込みが止まっていても、フロー制御違反で終了できるようにする。
    pub(super) async fn wait_abort(&self) -> SessionAbort {
        loop {
            let changed = self.flow_notify.notified();
            if let Some(abort) = self.abort_reason() {
                return abort;
            }
            changed.await;
        }
    }

    fn has_pending_capsules(&self) -> bool {
        !self.lock_state().session.pending_capsules().is_empty()
    }

    fn lock_state(&self) -> MutexGuard<'_, FlowState> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn flow_control_violation(message: &str) -> SessionAbort {
        SessionAbort::ProtocolViolation {
            message: message.to_string(),
        }
    }
}
