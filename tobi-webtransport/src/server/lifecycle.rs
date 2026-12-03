// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! サーバーセッションの終了と、所属するストリーム方向の追跡。

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};

use shiguredo_http3::webtransport::error::ErrorCode as WtErrorCode;
use tobi_quic::Connection;
use tokio::sync::Notify;

use super::{
    Error, Result, SessionEnd, SessionFlowControl, normal_close_info, session_end_as_receive_error,
};

/// 関連付けたストリームのうち、終了処理が必要な方向。
#[derive(Clone, Copy)]
pub(super) struct StreamDirections {
    /// ローカル送信方向に書いた WT ヘッダー長。送信方向がなければ `None`。
    send_header: Option<u64>,
    receive: bool,
    /// ピア起点かつ受信会計を放棄していないストリームだけ、閉じたときに枠を返す。
    return_credit: bool,
    bidirectional: bool,
}

impl StreamDirections {
    pub(super) fn local(send_header: u64, bidirectional: bool) -> Self {
        Self {
            send_header: Some(send_header),
            receive: bidirectional,
            return_credit: false,
            bidirectional,
        }
    }

    pub(super) fn peer(bidirectional: bool) -> Self {
        Self {
            // ピア起点の双方向ストリームでは、ローカル送信方向に WT ヘッダーはない。
            send_header: bidirectional.then_some(0),
            receive: true,
            return_credit: true,
            bidirectional,
        }
    }
}

/// セッションの操作開始、方向別の終端、セッション終了の順序を決める。
pub(super) struct SessionLifecycle {
    // 複数タスクに分離した送受信方向を同期的に更新する。短い状態更新だけを
    // ロックし、チャネルの往復や Drop からの非同期タスク起動を必要としない。
    state: Mutex<State>,
    changed: Notify,
    connection: Connection,
    pub(super) flow: Option<Arc<SessionFlowControl>>,
    pub(super) reliable_reset: bool,
}

#[derive(Default)]
struct State {
    end: Option<SessionEnd>,
    settled: bool,
    /// 所有者の Drop は新規操作を同期的に禁止する。実際の中断は CONNECT タスクが行う。
    drop_requested: bool,
    streams: HashMap<u64, StreamDirections>,
}

impl SessionLifecycle {
    pub(super) fn new(
        connection: Connection,
        flow: Option<Arc<SessionFlowControl>>,
        reliable_reset: bool,
    ) -> Self {
        Self {
            state: Mutex::new(State::default()),
            changed: Notify::new(),
            connection,
            flow,
            reliable_reset,
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn is_closing(&self) -> bool {
        self.state().end.is_some()
    }

    pub(super) fn check_active(&self) -> Result<()> {
        let state = self.state();
        state.check_active()
    }

    pub(super) fn request_drop(&self) {
        self.state().drop_requested = true;
        self.changed.notify_waiters();
    }

    /// 終了を開始したら、未完了の操作を待たず、受信済みの結果もアプリへ渡さない。
    /// QUIC ドライバーへ既に渡った操作そのものを取り消すわけではない。
    pub(super) async fn while_active<T>(
        &self,
        operation: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        self.check_active()?;
        tokio::select! {
            biased;
            end = self.wait_end(false) => Err(session_end_as_receive_error(end)),
            result = operation => {
                self.check_active()?;
                result
            }
        }
    }

    pub(super) fn register(&self, id: u64, directions: StreamDirections) -> Result<()> {
        let mut state = self.state();
        state.check_active()?;
        match state.streams.entry(id) {
            Entry::Vacant(entry) => {
                entry.insert(directions);
                Ok(())
            }
            Entry::Occupied(_) => Err(Error::Internal("stream was registered twice".into())),
        }
    }

    /// 送信方向を終端し、終端前にセッションが先に閉じていたかを返す。
    pub(super) fn mark_send_ended(&self, id: u64) -> bool {
        self.finish_direction(id, false, true)
    }

    /// 受信方向を終端し、終端前にセッションが先に閉じていたかを返す。
    pub(super) fn mark_recv_ended(&self, id: u64, consumed: bool) -> bool {
        self.finish_direction(id, true, consumed)
    }

    fn finish_direction(&self, id: u64, receive: bool, consumed: bool) -> bool {
        let credit = {
            let mut state = self.state();
            if state.end.is_some() || state.drop_requested {
                return true;
            }
            let Some(stream) = state.streams.get_mut(&id) else {
                return false;
            };
            if receive {
                if !stream.receive {
                    return false;
                }
                stream.receive = false;
                stream.return_credit &= consumed;
            } else {
                stream.send_header = None;
            }
            if stream.receive || stream.send_header.is_some() {
                return false;
            }
            let credit = stream.return_credit.then_some(stream.bidirectional);
            state.streams.remove(&id);
            credit
        };
        if let (Some(bidirectional), Some(flow)) = (credit, &self.flow) {
            flow.on_stream_closed(bidirectional);
        }
        false
    }

    /// 終了理由を確定して登録を閉じ、同じ更新で残りの方向を一度だけ引き取る。
    pub(super) fn begin_close(&self, end: SessionEnd) -> Option<HashMap<u64, StreamDirections>> {
        let streams = {
            let mut state = self.state();
            if state.end.is_some() {
                return None;
            }
            state.end = Some(end);
            std::mem::take(&mut state.streams)
        };
        if let Some(flow) = &self.flow {
            flow.mark_closed();
        }
        self.changed.notify_waiters();
        Some(streams)
    }

    /// 必要な QUIC 終端を送信キューに積んだ。ピアによる受領は待たない。
    pub(super) fn settle(&self) {
        self.settle_with(None);
    }

    /// CONNECT で観測した最終結果があれば、終了開始時の仮の理由を置き換える。
    pub(super) fn settle_with(&self, end: Option<SessionEnd>) {
        {
            let mut state = self.state();
            if state.settled {
                return;
            }
            if let Some(end) = end {
                state.end = Some(end);
            }
            state.settled = true;
        }
        self.changed.notify_waiters();
    }

    pub(super) async fn wait_end(&self, wait_for_settlement: bool) -> SessionEnd {
        loop {
            let changed = self.changed.notified();
            {
                let state = self.state();
                if let Some(end) = &state.end
                    && (!wait_for_settlement || state.settled)
                {
                    return end.clone();
                }
                if state.drop_requested && !wait_for_settlement {
                    return SessionEnd::Closed(normal_close_info());
                }
            }
            changed.await;
        }
    }

    /// CONNECT 自身を除く関連方向を中断する。
    /// (draft-ietf-webtrans-http3-17 Section 4.4 / 6、将来変更される可能性がある)
    pub(super) async fn stop_stream(&self, id: u64, directions: StreamDirections) {
        let code = WtErrorCode::SessionGone as u64;
        if let Some(header) = directions.send_header {
            let result = if self.reliable_reset {
                self.connection.reset_stream_at(id, code, header).await
            } else {
                // 信頼できるリセットを交渉しなかった旧ドラフトだけ通常の RESET を使う。
                self.connection.reset_stream(id, code).await
            };
            if let Err(error) = result {
                tracing::debug!(
                    stream_id = id,
                    "WebTransport stream already ended or reset failed: {error}"
                );
            }
        }
        if directions.receive
            && let Err(error) = self.connection.stop_sending(id, code).await
        {
            tracing::debug!(
                stream_id = id,
                "WebTransport stream already ended or stop failed: {error}"
            );
        }
    }

    pub(super) async fn stop_streams(&self, streams: HashMap<u64, StreamDirections>) {
        for (id, directions) in streams {
            self.stop_stream(id, directions).await;
        }
    }
}

impl State {
    fn check_active(&self) -> Result<()> {
        match &self.end {
            Some(end) => Err(session_end_as_receive_error(end.clone())),
            None if self.drop_requested => Err(Error::SessionClosed),
            None => Ok(()),
        }
    }
}
