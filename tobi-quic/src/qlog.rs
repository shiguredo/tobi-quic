// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! qlog JSON-SEQ writer (draft-ietf-quic-qlog-main-schema-15)
//!
//! `tobi_qlog::QlogWriter` トレイトの std 依存実装。
//! `std::io::Write` を受け取る writer 実体は本体クレート側で提供する。

use std::io::Write;

use tobi_qlog::{
    PacketHeader, ParametersSet, QlogFrame, QlogFrames, QlogWriter, TransportParametersSet,
};

/// JSON-SEQ (RFC 7464) 形式で qlog を出力する
///
/// draft-ietf-quic-qlog-main-schema-15 の QlogFileSeq スキーマに準拠。
///
/// 各イベントは `writer` へ同期的に書き込む。`writer` がブロッキングすると
/// 接続処理が遅延するため、ファイルやパイプにはバッファリングや別スレッド
/// への委譲を検討すること (tobi_qlog::QlogWriter の実装上の注意を参照)。
pub struct JsonSeqQlogWriter {
    writer: Box<dyn Write + Send>,
}

impl JsonSeqQlogWriter {
    /// 新しい JsonSeqQlogWriter を作成し、ヘッダーを出力する
    pub fn new(
        mut writer: Box<dyn Write + Send>,
        title: &str,
        vantage_type: &str,
    ) -> std::io::Result<Self> {
        // JSON-SEQ ヘッダー (最初のレコード)
        let header = nojson::object(|f| {
            // ファイルスキーマとシリアライズ形式は
            // draft-ietf-quic-qlog-main-schema-15 に従う
            // (Section 5 の JSON-SEQ 例、Section 15.1.2 の Media Type)
            f.member("file_schema", "urn:ietf:params:qlog:file:sequential")?;
            f.member("serialization_format", "application/qlog+json-seq")?;
            f.member("title", title)?;
            f.member(
                "trace",
                nojson::object(|f| {
                    f.member(
                        "vantage_point",
                        nojson::object(|f| f.member("type", vantage_type)),
                    )?;
                    // draft 版のイベントスキーマ URI は URI の末尾に draft 番号を
                    // 付ける MUST がある
                    // (draft-ietf-quic-qlog-quic-events-14 Section 2.1)。
                    // 本実装はイベント定義の draft 14 のスキーマを宣言している
                    // (datagram_dropped は未出力)。
                    //
                    // multipath 拡張 (draft-huitema-quic-qlog-multipath-00 Section 3.1)
                    // も RFC 発行まで unversioned URN を名乗ることを禁じており、
                    // draft 版には draft 番号を付ける MUST があるため、
                    // multipath-00 の URN を宣言する。
                    f.member(
                        "event_schemas",
                        nojson::array(|f| {
                            f.element("urn:ietf:params:qlog:events:quic-14")?;
                            f.element("urn:ietf:params:qlog:events:quic#multipath-00")
                        }),
                    )
                }),
            )
        });
        writeln!(writer, "\x1e{header}")?;
        Ok(Self { writer })
    }

    /// イベントを JSON-SEQ レコードとして出力する
    ///
    /// `path_id` は Event 直下の拡張フィールドとして書き出す
    /// (draft-huitema-quic-qlog-multipath-00 Section 4)。`None` の場合は、
    /// multipath 未ネゴシエート、接続全体のイベント、1-RTT 以外のパケット
    /// イベント、またはパスを特定できないイベントとして省略する。
    fn write_event(
        &mut self,
        time_ms: f64,
        name: &str,
        path_id: Option<u32>,
        data: impl nojson::DisplayJson,
    ) {
        let event = nojson::object(|f| {
            f.member("time", time_ms)?;
            f.member("name", name)?;
            if let Some(path_id) = path_id {
                f.member("path_id", path_id)?;
            }
            f.member("data", &data)
        });
        let _ = writeln!(self.writer, "\x1e{event}");
    }

    /// writer をフラッシュする
    pub fn flush(&mut self) -> std::io::Result<()> {
        self.writer.flush()
    }
}

impl QlogWriter for JsonSeqQlogWriter {
    fn on_packet_sent(
        &mut self,
        time_ms: f64,
        path_id: Option<u32>,
        header: &PacketHeader,
        frames: &[QlogFrame],
        raw_length: usize,
    ) {
        self.write_event(
            time_ms,
            "quic:packet_sent",
            path_id,
            nojson::object(|f| {
                f.member("header", header)?;
                f.member("frames", QlogFrames(frames))?;
                f.member("raw", nojson::object(|f| f.member("length", raw_length)))
            }),
        );
    }

    fn on_packet_received(
        &mut self,
        time_ms: f64,
        path_id: Option<u32>,
        header: &PacketHeader,
        frames: &[QlogFrame],
        raw_length: usize,
    ) {
        self.write_event(
            time_ms,
            "quic:packet_received",
            path_id,
            nojson::object(|f| {
                f.member("header", header)?;
                f.member("frames", QlogFrames(frames))?;
                f.member("raw", nojson::object(|f| f.member("length", raw_length)))
            }),
        );
    }

    fn on_path_created(&mut self, time_ms: f64, path_id: u32) {
        self.write_event(
            time_ms,
            "quic:path_created",
            Some(path_id),
            nojson::object(|_f| Ok(())),
        );
    }

    fn on_path_abandoned(
        &mut self,
        time_ms: f64,
        path_id: u32,
        initiator: &str,
        error_code: Option<u64>,
    ) {
        self.write_event(
            time_ms,
            "quic:path_abandoned",
            Some(path_id),
            nojson::object(|f| {
                f.member("initiator", initiator)?;
                if let Some(error_code) = error_code {
                    f.member("error_code", error_code)?;
                }
                Ok(())
            }),
        );
    }

    fn on_path_status_updated(
        &mut self,
        time_ms: f64,
        path_id: u32,
        initiator: &str,
        old: Option<&str>,
        new: &str,
        sequence_number: Option<u64>,
    ) {
        self.write_event(
            time_ms,
            "quic:path_status_updated",
            Some(path_id),
            nojson::object(|f| {
                f.member("initiator", initiator)?;
                if let Some(old) = old {
                    f.member("old", old)?;
                }
                f.member("new", new)?;
                if let Some(sequence_number) = sequence_number {
                    f.member("sequence_number", sequence_number)?;
                }
                Ok(())
            }),
        );
    }

    fn on_connection_state_updated(&mut self, time_ms: f64, old: &str, new: &str) {
        self.write_event(
            time_ms,
            "quic:connection_state_updated",
            None,
            nojson::object(|f| {
                f.member("old", old)?;
                f.member("new", new)
            }),
        );
    }

    fn on_parameters_set(
        &mut self,
        time_ms: f64,
        initiator: &str,
        params: &TransportParametersSet,
    ) {
        // qlog-quic-events-14 Section 5.3: initiator とパラメータを同じ階層に置く。
        self.write_event(
            time_ms,
            "quic:parameters_set",
            None,
            ParametersSet {
                initiator,
                transport_parameters: params,
            },
        );
    }

    fn on_packet_lost(&mut self, time_ms: f64, path_id: Option<u32>, header: &PacketHeader) {
        self.write_event(
            time_ms,
            "quic:packet_lost",
            path_id,
            nojson::object(|f| f.member("header", header)),
        );
    }

    fn on_recovery_metrics_updated(
        &mut self,
        time_ms: f64,
        path_id: Option<u32>,
        min_rtt_ms: f64,
        smoothed_rtt_ms: f64,
        latest_rtt_ms: f64,
        congestion_window: u64,
    ) {
        self.write_event(
            time_ms,
            "quic:recovery_metrics_updated",
            path_id,
            nojson::object(|f| {
                f.member("min_rtt", min_rtt_ms)?;
                f.member("smoothed_rtt", smoothed_rtt_ms)?;
                f.member("latest_rtt", latest_rtt_ms)?;
                f.member("congestion_window", congestion_window)
            }),
        );
    }

    fn on_key_updated(
        &mut self,
        time_ms: f64,
        key_type: &str,
        key_phase: Option<u64>,
        trigger: &str,
    ) {
        self.write_event(
            time_ms,
            "quic:key_updated",
            None,
            nojson::object(|f| {
                f.member("key_type", key_type)?;
                if let Some(key_phase) = key_phase {
                    f.member("key_phase", key_phase)?;
                }
                f.member("trigger", trigger)
            }),
        );
    }

    fn on_ecn_state_updated(&mut self, time_ms: f64, path_id: Option<u32>, old: &str, new: &str) {
        self.write_event(
            time_ms,
            "quic:ecn_state_updated",
            path_id,
            nojson::object(|f| {
                f.member("old", old)?;
                f.member("new", new)
            }),
        );
    }

    fn on_mtu_updated(
        &mut self,
        time_ms: f64,
        path_id: Option<u32>,
        old: u32,
        new: u32,
        done: bool,
    ) {
        self.write_event(
            time_ms,
            "quic:mtu_updated",
            path_id,
            nojson::object(|f| {
                f.member("old", old)?;
                f.member("new", new)?;
                f.member("done", done)
            }),
        );
    }

    fn on_version_information(
        &mut self,
        time_ms: f64,
        client_versions: &[u32],
        server_versions: &[u32],
        chosen_version: Option<u32>,
    ) {
        // QuicVersion は hexstring なので 8 桁の 16 進で出力する
        let to_hex = |v: u32| format!("{v:08x}");
        self.write_event(
            time_ms,
            "quic:version_information",
            None,
            nojson::object(|f| {
                f.member(
                    "client_versions",
                    nojson::array(|f| {
                        for v in client_versions {
                            f.element(to_hex(*v))?;
                        }
                        Ok(())
                    }),
                )?;
                f.member(
                    "server_versions",
                    nojson::array(|f| {
                        for v in server_versions {
                            f.element(to_hex(*v))?;
                        }
                        Ok(())
                    }),
                )?;
                if let Some(chosen) = chosen_version {
                    f.member("chosen_version", to_hex(chosen))?;
                }
                Ok(())
            }),
        );
    }

    fn on_connection_closed(
        &mut self,
        time_ms: f64,
        error_code: Option<u64>,
        reason: Option<&str>,
        trigger: &str,
    ) {
        self.write_event(
            time_ms,
            "quic:connection_closed",
            None,
            nojson::object(|f| {
                if let Some(error_code) = error_code {
                    f.member("error_code", error_code)?;
                }
                if let Some(reason) = reason {
                    f.member("reason", reason)?;
                }
                f.member("trigger", trigger)
            }),
        );
    }

    fn on_packet_dropped(
        &mut self,
        time_ms: f64,
        path_id: Option<u32>,
        trigger: &str,
        details: Option<&str>,
    ) {
        self.write_event(
            time_ms,
            "quic:packet_dropped",
            path_id,
            nojson::object(|f| {
                if let Some(details) = details {
                    f.member("details", nojson::object(|f| f.member("reason", details)))?;
                }
                f.member("trigger", trigger)
            }),
        );
    }
}
