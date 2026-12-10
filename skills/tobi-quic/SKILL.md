---
name: tobi-quic
description: 時雨堂の Multipath QUIC ライブラリ tobi_quic と関連クレートをクライアントとして使うための使い方リファレンス。TLS 設定、接続、ストリーム、DATAGRAM、Multipath QUIC (パスの追加、モード、スケジューラー、ネットワーク監視)、0-RTT、輻輳制御の選択、統計と qlog、HTTP/3 (tobi_http3)、WebTransport (tobi_webtransport) に関する質問時に使用。
---

# tobi_quic

Multipath QUIC (RFC 10069) に対応した Rust 製の QUIC ライブラリ。Tokio の上で動く。

このスキルは、クライアントとして使う方法を扱う。

## 特徴

- **Multipath QUIC**: 1 つの接続で複数のネットワークパスを使う。回線が切れても接続を維持でき、複数の回線で同時に送ることもできる
- **ストリームと DATAGRAM**: 双方向ストリーム、単方向ストリーム、DATAGRAM を使える
- **0-RTT**: 再接続時に、ハンドシェイクの完了を待たずにデータを送れる
- **輻輳制御の選択**: 主な選択肢は NewReno / CUBIC / CUBACK / BBRv2 / BBRv3 / LIA / BALM
- **統計と qlog**: 接続ごと、パスごとの統計を取得でき、qlog を出力できる
- **HTTP/3 と WebTransport**: `tobi_http3` と `tobi_webtransport` で使える
- **対応プラットフォーム**: Linux / macOS / iOS / iPadOS 18.0 以降 (arm64) / Android (arm64、API レベル 24 以上) / Windows x64 (MSVC)。Rust 1.95 以降。Windows では Multipath QUIC を使えない

## 依存

| 用途 | 追加するクレート |
| --- | --- |
| QUIC | `tobi_quic` |
| HTTP/3 | `tobi_quic` / `tobi_http3` / `shiguredo_http3` |
| WebTransport | `tobi_quic` / `tobi_webtransport` / `shiguredo_http3` |

どの用途でも `tokio` (非同期ランタイム) と `rustls` (TLS 設定の構築) を追加する。
0-RTT のセッションストア (`SessionTicketStore` / `VersionedSessionStore`) を使う場合は
`tobi_rustls` も追加する。

```console
cargo add tobi_quic
cargo add tokio --features macros,rt-multi-thread,io-util,time
cargo add rustls@0.23 --no-default-features --features aws_lc_rs,std
```

- `rustls` は `tobi_quic` が、`shiguredo_http3` は `tobi_http3` / `tobi_webtransport` が依存しているものと同じバージョンに揃える。食い違うと型が一致せずコンパイルできない。`cargo tree -d` で重複がないことを確認する
- `tobi_quic` の API は Tokio ランタイムの中で呼ぶ

`tobi_quic` のルートにない型は、次のパスから使う。

| 型 | パス |
| --- | --- |
| `ConnectionConfig` / `ConnectionState` | `tobi_quic::core::connection` |
| `TransportParams` | `tobi_quic::core::transport_params` |
| `Duration` (keep-alive の間隔などに使う時間型) | `tobi_quic::core::time` |
| `BbrV3RobustEstimators` | `tobi_quic::core::recovery` |
| `QUIC_VERSION_1` / `QUIC_VERSION_2` | `tobi_quic::core::packet` |
| `SessionTicketStore` / `VersionedSessionStore` | `tobi_rustls::session` |
| `JsonSeqQlogWriter` | `tobi_quic::qlog` |

## 基本の使い方

接続し、双方向ストリームで 1 往復して閉じるまでの流れ。

1. rustls の `ClientConfig` から `ClientTlsConfig` を作る
2. `Client::builder()` に TLS 設定と I/O 設定を渡し、`start()` で `Client` を得る
3. `Client::connect` で接続し、`Connection` を得る
4. ストリームを開いて送受信する
5. `Connection::close` で閉じる

```rust
use std::net::SocketAddr;
use std::sync::Arc;

use tobi_quic::{Client, ClientTlsConfig, Connect, IoConfig};

/// ルート証明書と ALPN からクライアントの TLS 設定を作る
fn client_tls(roots: rustls::RootCertStore, alpn: &[u8]) -> Result<ClientTlsConfig, rustls::Error> {
    // 暗号プロバイダーには aws-lc-rs を使う
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    // QUIC は TLS 1.3 を使う
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // ALPN はサーバーと同じ値を設定する
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(ClientTlsConfig::new(Arc::new(config)))
}

/// サーバーへ接続し、双方向ストリームで要求を送って応答を受け取る
async fn request(
    tls: ClientTlsConfig,
    remote_addr: SocketAddr,
    server_name: &str,
    body: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    // バインドするアドレスは接続先と同じアドレスファミリにする。ポート 0 は OS に選ばせる
    let bind_addr: SocketAddr = if remote_addr.is_ipv4() {
        "0.0.0.0:0".parse()?
    } else {
        "[::]:0".parse()?
    };
    let client = Client::builder()
        .with_tls(tls)
        .with_io(IoConfig::new(bind_addr))
        // 接続を操作していない間も受信とタイマーを処理する
        .with_background_driver(true)
        .start()?;

    // 接続先のアドレスと、証明書の検証に使うサーバー名を指定する
    let conn = client.connect(Connect::new(remote_addr, server_name)).await?;

    let (mut send, mut recv) = conn.open_bidirectional_stream_split().await?;
    // send は一部しか受理しないことがあるため send_all を使う
    send.send_all(body).await?;
    // FIN を送って送信側を終端する
    send.finish().await?;

    // fin が真になるまで読む
    let mut response = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let read = recv.receive(&mut buf).await?;
        response.extend_from_slice(&buf[..read.len]);
        if read.fin {
            break;
        }
    }

    // ピアに終了を通知するため、接続を明示的に閉じる
    conn.close(0, b"").await?;
    Ok(response)
}
```

- 信頼するルート証明書は `rustls::RootCertStore` に追加して渡す
- ALPN は必ず設定する。合意した値は `Connection::application_protocol()` で取得できる
- `IoConfig` のポートには 0 を指定する。1 つの `Client` から複数の接続を作れる
- `Connection` は `Clone` できる。複製を別のタスクへ渡して同じ接続を操作できる

## クライアントの設定

`Client::builder()` のメソッドで設定し、`start()` で `Result<Client, Error>` を得る。`with_tls` と `with_io` は必須。

| メソッド | 既定 | 用途 |
| --- | --- | --- |
| `with_tls(ClientTlsConfig)` | 必須 | TLS 設定 |
| `with_io(IoConfig)` | 必須 | バインドするアドレス |
| `with_background_driver(bool)` | `false` | 接続を操作していない間も受信とタイマーを処理する |
| `with_handshake_timeout(Option<Duration>)` | 10 秒 | ハンドシェイクのタイムアウト。`None` で無効 |
| `with_datagram(DatagramConfig)` | 無効 | DATAGRAM を受信できるようにする |
| `with_multipath(MultipathConfig)` | 有効 | Multipath のモードやパス数を変える |
| `with_scheduler(SchedulerConfig)` | `MinRtt` など | 複数のパスがあるときの送信パスの選び方を変える |
| `with_network_monitor(Duration)` | 無効 | ネットワークの変化に応じてパスを自動で開閉する |
| `with_congestion_control(CongestionControlAlgorithm)` | `Cubic` | 輻輳制御を選ぶ |
| `with_mtu(MtuConfig)` | 1200 / 1200 / 1452 | MTU の初期値、下限、上限を変える |
| `with_transport(ConnectionConfig)` | 既定の設定 | アイドルタイムアウトなどの接続設定を直接指定する |
| `with_versions(Vec<u32>)` | v1 のみ | 使う QUIC バージョンを優先順に指定する |
| `with_qlog_writer_factory(Arc<dyn QlogWriterFactory>)` | 無効 | qlog を出力する |
| `with_connection_close_formatter(..)` | そのまま送る | 接続を閉じるときの理由の文字列を整形する。`SilentConnectionCloseFormatter` は空にする |

- `with_transport` と個別のメソッドを併用した場合は、呼び出し順に関係なく個別のメソッドの設定が使われる
- `with_transport` に渡した `ConnectionConfig` の `version` と `supported_versions` は使われない。バージョンは `with_versions` で指定する (未指定なら v1)
- `CongestionControlAlgorithm` の主な選択肢は `NewReno` / `Cubic` / `Cuback` / `BbrV2` / `BbrV3` / `Lia` / `Balm { .. }`。`Lia` と `Balm` は複数のパスを使うときのもので、[multipath.md](multipath.md) で扱う
- QUIC v2 を使うには `with_versions(vec![QUIC_VERSION_2, QUIC_VERSION_1])` のように指定する

### 主な既定値

| 項目 | 既定 | 変更方法 |
| --- | --- | --- |
| 受信とタイマーの処理 | API を呼んでいる間だけ | `with_background_driver(true)` |
| ハンドシェイクタイムアウト | 10 秒 | `with_handshake_timeout` |
| アイドルタイムアウト | 無効 | `transport_params.max_idle_timeout` (ミリ秒) |
| keep-alive | 無効 | `Connection::keep_alive(true)` と `keep_alive_interval` |
| Multipath | 有効 (Windows を除く) | `with_multipath` |
| DATAGRAM | 無効 | `with_datagram` |
| 輻輳制御 | CUBIC | `with_congestion_control` |
| ピアが開けるストリーム数 | 双方向 100、単方向 100 | `transport_params.initial_max_streams_bidi` / `initial_max_streams_uni` |
| 受信ウィンドウの初期値 | 接続 1 MiB、ストリーム 256 KiB | `transport_params.initial_max_data` / `initial_max_stream_data_*` |

### 接続設定を変える

アイドルタイムアウトや keep-alive の間隔は、`ConnectionConfig` を `with_transport` に渡して変える。

```rust
use std::time::Duration;

use tobi_quic::core::connection::ConnectionConfig;
use tobi_quic::{Client, ClientTlsConfig, CongestionControlAlgorithm, Connect, Connection, IoConfig};

/// アイドルタイムアウト、keep-alive、輻輳制御を設定して接続する
async fn connect_with_tuning(
    tls: ClientTlsConfig,
    remote_addr: std::net::SocketAddr,
    server_name: &str,
) -> Result<Connection, Box<dyn std::error::Error>> {
    let mut transport = ConnectionConfig::default();
    // アイドルタイムアウトは既定で無効。ミリ秒で指定する
    transport.transport_params.max_idle_timeout = 30_000;
    // keep-alive の送信間隔を明示する
    transport.keep_alive_interval = Some(tobi_quic::core::time::Duration::from_secs(10));
    // ConnectionConfig::default() は Multipath QUIC が有効。Windows では使えないため無効にする
    if cfg!(windows) {
        transport.transport_params.initial_max_path_id = None;
    }

    let client = Client::builder()
        .with_tls(tls)
        .with_io(IoConfig::new("0.0.0.0:0".parse()?))
        .with_transport(transport)
        .with_congestion_control(CongestionControlAlgorithm::BbrV3)
        .with_handshake_timeout(Some(Duration::from_secs(5)))
        // keep-alive とアイドルタイムアウトを動かすために必要
        .with_background_driver(true)
        .start()?;

    let conn = client.connect(Connect::new(remote_addr, server_name)).await?;
    // keep-alive は既定で無効なので有効にする
    conn.keep_alive(true).await?;
    Ok(conn)
}
```

keep-alive は `Connection::keep_alive(true)` で有効にする。`keep_alive_interval` を指定しない場合、接続の実効アイドルタイムアウトと初期パスの実効 PTO (Probe Timeout) の 3 倍を比べ、大きい方の 3/4 を送信間隔にする。アイドルタイムアウトが無効な接続では、間隔を明示しないと keep-alive は動作しない。

### 拡張を有効にする

拡張は `ConnectionConfig` の `transport_params` で有効にする。DATAGRAM は `with_datagram` を使う。

| 拡張 | 有効にする方法 |
| --- | --- |
| DATAGRAM | `with_datagram(DatagramConfig::default())` |
| Reliable Stream Reset | `reset_stream_at` を `true` にする |
| ACK Frequency | `min_ack_delay` を `Some(マイクロ秒)` にする |
| Receive Timestamps | `max_receive_timestamps_per_ack` と `receive_timestamps_exponent` を `Some` にする |
| Address Discovery | `address_discovery` を `Some(0)` (提供のみ) / `Some(1)` (受信のみ) / `Some(2)` (両方) にする |

## 接続する

| API | 用途 |
| --- | --- |
| `Connect::new(remote_addr, server_name)` | 接続先のアドレスと、証明書の検証に使うサーバー名を指定する |
| `Client::connect(Connect)` | 接続する。ハンドシェイクが完了してから `Connection` を返す |
| `Client::connect_early(Connect)` | 0-RTT で接続する。ハンドシェイクの完了を待たずに `Connection` を返す |
| `Client::wait_idle()` | この `Client` から作った接続がすべて終了するまで待つ。この future は接続を進めないため、background driver か別タスクの駆動が必要 |
| `IoConfig::new(bind_addr)` | バインドするローカルアドレスを指定する。Linux / Android では UDP バッチ I/O も既定で有効にする |
| `IoConfig::with_udp_batch(UdpBatchConfig)` | UDP バッチ I/O の設定を上書きする |
| `IoConfig::without_udp_batch()` | UDP バッチ I/O を無効にし、1 データグラムずつ送受信する |

`UdpBatchConfig` は `UdpBatchConfig { syscalls: true, offload: true, ..Default::default() }` のように必要な項目だけを変更する。既定では Linux / Android で `syscalls` と `offload` が有効になり、未対応のプラットフォームでは 1 データグラムずつ送受信する。

## 接続を動かし続ける

既定では、アプリケーションが API を呼んでいない間は受信とタイマーが止まる。止まっている間は、ピアからの切断、keep-alive、アイドルタイムアウト、Multipath のパスの切り替えが処理されない。

常時動かす場合は、次のいずれかを使う。

| 方法 | 用途 |
| --- | --- |
| `ClientBuilder::with_background_driver(true)` | 接続を作った時点から常に動かす。迷ったらこれを使う |
| `Connection::enable_background_driver()` | 接続を得た後で有効にする |
| `Connection::drive()` | 自分のループから 1 回ずつ進める |

`connect_early` と `with_background_driver(true)` を併用すると、0-RTT データを送る前にハンドシェイクが完了することがある。0-RTT で確実に送りたい場合は、送信した後に `enable_background_driver()` を呼ぶ。

## ストリーム

### 開く、受け入れる

| `Connection` のメソッド | 戻り値 | 用途 |
| --- | --- | --- |
| `open_bidirectional_stream()` | `BidirectionalStream` | 双方向ストリームを開く |
| `open_bidirectional_stream_split()` | `(SendStream, ReceiveStream)` | 開いて、送信側と受信側に分けて受け取る |
| `open_send_stream()` | `SendStream` | 単方向ストリームを開く |
| `open_bidirectional_stream_wait()` / `open_send_stream_wait()` | 同上 | ピアが許可するストリーム数に達しているとき、空くまで待って開く |
| `accept_bidirectional_stream()` / `accept_bidirectional_stream_split()` | 同上 | サーバーが開いた双方向ストリームを受け入れる |
| `accept_receive_stream()` | `ReceiveStream` | サーバーが開いた単方向ストリームを受け入れる |
| `accept_stream()` | `PeerStream` | 種別を問わず受け入れる。`Bidirectional` / `Receive` のどちらかが返る |
| `remaining_bidirectional_streams()` / `remaining_unidirectional_streams()` | `u64` | あと何本開けるかを調べる |

戻り値は `Result<_, Error>` で包まれる (`remaining_*` を除く)。ピアが許可する数に達していると、`open_*` は `Error::StreamLimitReached` を返す。接続は閉じないので、後で再試行するか `*_wait` を使う。

### 送受信する

| メソッド | 用途 |
| --- | --- |
| `send_all(&[u8])` | 全量を送る |
| `send_all_fin(&[u8])` | 全量を送り、送信側を終端する (FIN も送る) |
| `send(&[u8])` | 送れた分のバイト数を返す。一部しか送れないことがある |
| `send_fin(&[u8])` | 送って、全量を送れたときだけ送信側を終端する |
| `finish()` | 送信側を終端する (FIN を送る) |
| `receive(&mut [u8])` | 受信する。`StreamRead { len, fin }` を返し、`fin` が真なら最後まで読み切っている |
| `receive_vec(max_len)` | 受信したデータを `Vec` で受け取る。`StreamChunk { data, fin }` を返す |
| `reset_stream(error_code)` | 送信を中断する |
| `stop_sending(error_code)` | 受信をやめ、ピアに送信の中止を求める |
| `reset_stream_at(error_code, reliable_size)` | 先頭から `reliable_size` バイトの配送を保証したうえで送信を中断する |
| `set_drop_error_code(error_code)` | drop で中断するときのエラーコードを指定する |
| `split()` | `BidirectionalStream` を `(SendStream, ReceiveStream)` に分ける |

- 送り終えたら必ず `finish()` か `send_all_fin()` で終端する。`send_all` と `send` は終端しない。`send_fin` は全量を送れたときだけ終端する
- `SendStream` を終端せずに drop すると、送信は中断される。`ReceiveStream` を読み切らずに drop すると、ピアに送信の中止を求める
- `BidirectionalStream` は drop しても何も送らない。`finish` か `reset_stream` を呼ぶ
- ピアが送信を中断した場合、受信済みのデータを読み切った後に `Error::Stream(StreamError::Reset { .. })` が返る
- `reset_stream_at` はピアが対応している場合だけ使える。`Connection::peer_supports_reset_stream_at()` で確認する
- 別々のタスクで送受信する場合は、`split()` で分けてそれぞれのタスクへ渡す

### tokio の I/O トレイトで使う

`SendStream` は `tokio::io::AsyncWrite`、`ReceiveStream` は `tokio::io::AsyncRead` を実装している。`BidirectionalStream` は実装していないので `split()` で分ける。

```rust
use tobi_quic::Connection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// AsyncWrite と AsyncRead で 1 往復する
async fn request_with_tokio_io(conn: &Connection, body: &[u8]) -> std::io::Result<Vec<u8>> {
    let (mut send, mut recv) = conn
        .open_bidirectional_stream_split()
        .await
        .map_err(std::io::Error::other)?;
    send.write_all(body).await?;
    // shutdown で送信側を終端する
    send.shutdown().await?;
    // 最後まで読む
    let mut response = Vec::new();
    recv.read_to_end(&mut response).await?;
    Ok(response)
}
```

エラーは `io::Error` で返る。`io::Error::get_ref()` から `tobi_quic::Error` を取り出せる。

## DATAGRAM

DATAGRAM は既定で無効。受信するには `with_datagram` で有効にする。送信できるかどうかはサーバーの対応で決まる。

| API | 用途 |
| --- | --- |
| `with_datagram(DatagramConfig::default())` | DATAGRAM を受信できるようにする |
| `Connection::max_datagram_size()` | 送れるペイロード長の上限を調べる。サーバーが対応していない場合と、driver が停止している場合は `None`、1,200 バイトを通せるパスがなければ `Some(0)` |
| `Connection::send_datagram(Vec<u8>)` | 送る。送信待ちが満杯なら最も古いものを捨てる。音声のように新しいデータを優先する用途に使う |
| `Connection::send_datagram_wait(Vec<u8>)` | 送る。送信待ちが満杯なら空くまで待つ |
| `Connection::receive_datagram()` | 1 件受信する |

`DatagramConfig` の `send_queue_max` (既定 256 件) と `recv_queue_max` (既定 1024 件) で、保持する件数の上限を変えられる。捨てた件数は `Connection::stats()` の `datagram_send_dropped` / `datagram_recv_dropped` で分かる。

```rust
use tobi_quic::{Client, ClientTlsConfig, Connection, DatagramConfig, IoConfig};

/// DATAGRAM を有効にしたクライアントを起動する
fn datagram_client(tls: ClientTlsConfig) -> Result<Client, Box<dyn std::error::Error>> {
    let client = Client::builder()
        .with_tls(tls)
        .with_io(IoConfig::new("0.0.0.0:0".parse()?))
        // DATAGRAM は既定で無効なので有効にする
        .with_datagram(DatagramConfig::default())
        .with_background_driver(true)
        .start()?;
    Ok(client)
}

/// DATAGRAM を 1 件送り、1 件受け取る
async fn datagram_round_trip(
    conn: &Connection,
    payload: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    // サーバーが DATAGRAM に対応していない場合は None、
    // 1,200 バイトを通せるパスがない場合は Some(0) が返る
    let max_size = conn
        .max_datagram_size()
        .await
        .ok_or("peer does not support DATAGRAM")?;
    if payload.len() > max_size {
        return Err("payload is too large for a DATAGRAM".into());
    }
    // 送信待ちの空きを待って送る。古いものを捨ててよいなら send_datagram を使う
    conn.send_datagram_wait(payload.to_vec()).await?;
    Ok(conn.receive_datagram().await?)
}
```

## 接続の状態と終了

| `Connection` のメソッド | 用途 |
| --- | --- |
| `close(error_code, reason)` | 接続を閉じる。`error_code` に 0 を渡すと正常終了になる |
| `close_application(error_code, reason)` | アプリケーションプロトコルのエラーコードで閉じる |
| `closed()` | 接続の終了を待ち、理由を `Option<ConnectionError>` で受け取る |
| `close_reason()` | 閉じた理由を調べる |
| `state()` | 状態を調べる。`ConnectionState` の `Handshaking` / `Connected` / `Closing` / `Draining` / `Closed` など |
| `local_addr()` / `remote_addr()` | ローカルアドレスとリモートアドレスを調べる |
| `application_protocol()` | 合意した ALPN を調べる |
| `peer_transport_params()` | サーバーの transport parameter を調べる |
| `keep_alive(bool)` | keep-alive を有効または無効にする |
| `update_keys()` | 鍵を更新する |

- `Connection` の複製やストリームなど、driver に操作を送るハンドルがすべて drop されると、ローカルの driver は停止する。drop だけでは `CONNECTION_CLOSE` を送らない。ピアに終了を通知するには `close` または `close_application` を呼ぶ
- `closed()` は接続を進めない。サーバーからの切断を待つ場合は background driver を有効にする

## 0-RTT で再接続する

以前の接続で受け取ったセッションチケットを使い、再接続時にハンドシェイクの完了を待たずにデータを送る。サーバーが 0-RTT を受け付ける設定になっている必要がある。

1. rustls の `ClientConfig::enable_early_data` を `true` にする
2. `ClientTlsConfig::with_session_store` に `SessionTicketStore` を渡す
3. 初回の接続で `ApplicationEvent::SessionTicketReceived` を待ち、`Connection::peer_transport_params()` の値を保存する
4. 再接続では保存した値を `Connect::with_early_peer_params` に渡し、`Client::connect_early` で接続する
5. 返された `Connection` でストリームを開いて送る
6. `Connection::zero_rtt_accepted()` で、サーバーが受け付けたかを確認する

```rust
use std::net::SocketAddr;
use std::sync::Arc;

use tobi_quic::core::transport_params::TransportParams;
use tobi_rustls::session::SessionTicketStore;
use tobi_quic::{ApplicationEvent, Client, ClientTlsConfig, Connect, IoConfig};

/// 0-RTT を使うクライアントを起動する
fn zero_rtt_client(mut config: rustls::ClientConfig) -> Result<Client, Box<dyn std::error::Error>> {
    // 0-RTT を有効にする
    config.enable_early_data = true;
    // セッションチケットを保持するストア。with_session_store は new の直後に呼ぶ
    let store = Arc::new(SessionTicketStore::new());
    let tls = ClientTlsConfig::new(Arc::new(config)).with_session_store(store)?;
    let client = Client::builder()
        .with_tls(tls)
        .with_io(IoConfig::new("0.0.0.0:0".parse()?))
        .start()?;
    Ok(client)
}

/// 初回の接続でセッションチケットを受け取り、サーバーの transport parameter を保存する
async fn first_connection(
    client: &Client,
    remote_addr: SocketAddr,
    server_name: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let conn = client.connect(Connect::new(remote_addr, server_name)).await?;
    // セッションチケットが届くまで待つ
    loop {
        if let ApplicationEvent::SessionTicketReceived = conn.accept_application_event().await? {
            break;
        }
    }
    let params = conn
        .peer_transport_params()
        .await
        .ok_or("handshake is not complete")?;
    // バイト列にして保存する
    let mut saved = Vec::new();
    params.encode(&mut saved);
    conn.close(0, b"").await?;
    Ok(saved)
}

/// 保存した transport parameter を使い、ハンドシェイクの完了を待たずに要求を送る
async fn resumed_connection(
    client: &Client,
    remote_addr: SocketAddr,
    server_name: &str,
    saved: &[u8],
    body: &[u8],
) -> Result<(Vec<u8>, bool), Box<dyn std::error::Error>> {
    let params = TransportParams::decode(saved)?;
    let connect = Connect::new(remote_addr, server_name).with_early_peer_params(params);
    let conn = client.connect_early(connect).await?;

    // 0-RTT で送る要求は、繰り返し実行されても問題のないものにする
    let (mut send, mut recv) = conn.open_bidirectional_stream_split().await?;
    send.send_all(body).await?;
    send.finish().await?;

    let mut response = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let read = recv.receive(&mut buf).await?;
        response.extend_from_slice(&buf[..read.len]);
        if read.fin {
            break;
        }
    }

    // 受け付けられたかは 1-RTT 鍵導入時に確定する
    let accepted = conn.zero_rtt_accepted().await;
    conn.close(0, b"").await?;
    Ok((response, accepted))
}
```

- 0-RTT で送る操作は、繰り返し実行されても問題のないものにする
- サーバーが 0-RTT を拒否すると、送信済みのストリームデータを 1-RTT で自動再送する。拒否は `ApplicationEvent::ZeroRttRejected` で通知される
- DATAGRAM も 0-RTT で送信できる (RFC 9221 Section 3)
- セッションチケットはプロセスの外へ保存できない。同じ `SessionTicketStore` を使っている間だけ再開できる
- 別の `ClientConfig` を作る場合は、`ServerCertVerifier` と `ResolvesClientCert` も同じインスタンスを共有する。rustls は両方が同一インスタンス (`Arc::ptr_eq`) の場合だけ再開を許可する
- QUIC v1 と v2 の両方を使う場合は、`with_session_store` の代わりに `with_versioned_session_store` に `Arc<VersionedSessionStore>` を渡す
- `connect_early` にはハンドシェイクタイムアウトが適用されない
- `connect_early` は Version Negotiation と互換バージョン交渉で自動再試行しない。返された接続が Closed になった場合は `Client::connect` で再接続する

### アドレス検証トークンを使い回す

サーバーが送ってきたトークンを次回の接続で渡すと、接続時のアドレス検証を省ける。

1. `Connection::accept_application_event()` から `ApplicationEvent::NewToken { token }` を受け取る
2. `Connection::version()` の値と一緒に保存する
3. 次回の接続で `Connect::with_address_token(AddressToken::new(token, version))` に渡す

同じ接続先への再接続でだけ使う。

## 統計とイベント

| API | 用途 |
| --- | --- |
| `Connection::stats()` | 接続全体の統計を `ConnectionStats` で取得する |
| `Connection::paths()` | パスごとの往復時間や送受信量を `PathSnapshot` で取得する |
| `Connection::subscribe_events(capacity)` | パケットの送受信やロストを、発生のたびに `ConnectionEvent` で受け取る |

- `ConnectionStats` の主なフィールド: `sent_bytes` / `sent_packets` / `received_bytes` / `received_packets` / `lost_packets` / `retransmitted_packets` / `streams_opened` / `elapsed`
- `ConnectionEvent` のバリアント: `PacketSent` / `PacketReceived` / `PacketLost` / `CongestionStateChanged` / `PathValidated` / `KeyUpdated` / `ConnectionClosed`
- イベントの購読は接続ごとに 1 つまで。受け取りが遅れて満杯になるとイベントは捨てられる
- `subscribe_events` の capacity は 1 以上を指定する。0 や二重購読は `Error::Protocol` を返す
- 既定では、イベントの受信を待つだけでは接続は進まない。ほかのタスクが接続を操作しない場合は、`enable_background_driver()` を呼んで受信とタイマーの処理を継続させる

```rust
use tobi_quic::{Connection, ConnectionEvent};

/// 接続の統計を表示する
async fn print_stats(conn: &Connection) {
    let stats = conn.stats().await;
    println!(
        "sent {} bytes in {} packets, lost {}, retransmitted {}, elapsed {} ms",
        stats.sent_bytes,
        stats.sent_packets,
        stats.lost_packets,
        stats.retransmitted_packets,
        stats.elapsed.as_millis()
    );
}

/// 接続が終了するまでに受け取ったパケット損失イベントを数える
async fn count_lost_packets(conn: &Connection) -> Result<u64, tobi_quic::Error> {
    let mut events = conn.subscribe_events(1024).await?;
    // イベントを待っている間も接続を進める
    conn.enable_background_driver().await?;
    let mut lost = 0;
    while let Some(event) = events.recv().await {
        match event {
            ConnectionEvent::PacketLost { .. } => lost += 1,
            ConnectionEvent::ConnectionClosed { .. } => break,
            _ => {}
        }
    }
    Ok(lost)
}
```

## qlog を出力する

`QlogWriterFactory` を実装して `with_qlog_writer_factory` に渡す。接続ごとに `create` が呼ばれるので、出力先を作って `JsonSeqQlogWriter` を返す。`None` を返した接続では出力しない。

```rust
use std::fs::File;
use std::io::BufWriter;
use std::path::PathBuf;
use std::sync::Arc;

use tobi_quic::qlog::JsonSeqQlogWriter;
use tobi_quic::{Client, ClientTlsConfig, IoConfig, QlogWriter, QlogWriterFactory};

/// 接続ごとに qlog のファイルを作る
struct FileQlogFactory {
    dir: PathBuf,
}

impl QlogWriterFactory for FileQlogFactory {
    fn create(&self, odcid: &[u8]) -> Option<Box<dyn QlogWriter>> {
        // 接続の識別子をファイル名にする
        let name: String = odcid.iter().map(|byte| format!("{byte:02x}")).collect();
        let file = File::create(self.dir.join(format!("{name}.sqlog"))).ok()?;
        // 書き込みの回数を減らすためにバッファリングする。書き込み自体は同期である
        let writer = JsonSeqQlogWriter::new(Box::new(BufWriter::new(file)), "client", "client").ok()?;
        Some(Box::new(writer))
    }
}

/// qlog を出力するクライアントを起動する
fn client_with_qlog(tls: ClientTlsConfig, dir: PathBuf) -> Result<Client, Box<dyn std::error::Error>> {
    let client = Client::builder()
        .with_tls(tls)
        .with_io(IoConfig::new("0.0.0.0:0".parse()?))
        .with_qlog_writer_factory(Arc::new(FileQlogFactory { dir }))
        .start()?;
    Ok(client)
}
```

- `JsonSeqQlogWriter::new` の引数は、出力先、タイトル、視点 (`"client"`) の順
- qlog の書き込みは接続を進めるタスクで同期的に行われる。遅い出力先を指定すると接続の進行が遅れるため、必要なら非同期で書き出す実装を使う
- qlog には接続 ID やフレームの内容が含まれる。出力先のアクセス権と保存期間に注意する
- QUIC の qlog に `path_id` は付かない
- Multipath QUIC の qlog では、1-RTT パケットとパス単位のイベントに `path_id` が付く。ネゴシエート前と 1-RTT 以外のパケットイベントでは省略される

## Multipath QUIC

Multipath QUIC は tobi_quic の中心となる機能である。使い方は [multipath.md](multipath.md) にまとめている。Multipath を扱うときは必ず読む。

要点は次のとおり。

- 既定で有効。`Connection::open_path(NewPath)` で追加パスを開くには、サーバーも対応し、未使用の Path ID が両端の上限に収まっている必要がある
- パスの使い方は `MultipathMode` で選ぶ。既定の `Handover` は最良の 1 本で送り、より良いパスが現れたときと障害時に切り替える。`Aggregate` は利用可能なパスへ振り分けて送る
- `with_network_monitor` を使うと、ネットワークの変化に応じてパスを自動で開閉する
- パスの追加や切り替えは `Connection::accept_path_event()` で受け取る
- Multipath を使うときは `with_background_driver(true)` を指定する
- Windows では使えない
- iOS / iPadOS と Android はビルド確認のみで、複数パスを確立した状態での通信は未確認

## HTTP/3 (tobi_http3)

確立済みの QUIC 接続を `tobi_http3::Connection::client` に渡して使う。QUIC 接続の ALPN は `h3` にする。ヘッダー、設定、イベントには `shiguredo_http3` の `Header` / `Settings` / `Event` を使う。

| API | 用途 |
| --- | --- |
| `Connection::client(quic, Settings::default(), None)` | QUIC 接続を HTTP/3 クライアントにする。第 3 引数はストリームごとの受信ボディ上限で、`None` は既定の 16 MiB |
| `send_request(&[Header], fin)` | 要求ヘッダーを送り、ストリーム ID を受け取る。ボディを送る場合は `fin` を `false` にする |
| `send_body(id, &[u8], fin)` | ボディを送る。同期関数で、`.await` は付けない。最後の呼び出しで `fin` を `true` にする |
| `next_event()` | 送受信を進め、次の `Event` を受け取る |
| `close(code, reason)` | 接続を閉じる。正常終了は `0x100` (H3_NO_ERROR) |
| `tobi_http3::is_graceful_close(&ConnectionError)` | 接続が正常に閉じられたかを調べる |

- `send_request` と `send_body` を呼んだだけでは送られない。`next_event` を呼び続けることで送受信が進む
- 受信ボディの上限は既定で 16 MiB。`Connection::client` / `Connection::server` の第 3 引数に `Some(size)` を渡すと変更でき、上限を超えると `H3_EXCESSIVE_LOAD` の接続エラーになる
- 応答のヘッダーは `Event::Header { stream_id, name, value, .. }`、ボディは `Event::Data { stream_id, data }`、終端は `Event::StreamEnd { stream_id }` で届く
- サーバーが中断すると `Event::StreamReset` が届く
- 接続が閉じると `next_event` は `Error::PeerClosed(ConnectionError)` を返す
- `next_event` が `Error::Http3StreamError` を返した場合は、対象ストリームだけを破棄し、接続は継続できる。`Error::Http3(shiguredo_http3::Error)` は接続を閉じ、それ以外の `Err` は種類ごとに接続を維持するかが異なる

```rust
use shiguredo_http3::{Event, Header, Settings};

/// GET を送り、応答のステータスとボディを受け取る
async fn http3_get(
    quic: tobi_quic::Connection,
    authority: &str,
    path: &str,
) -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
    // QUIC 接続の ALPN は h3 でなければならない
    let mut h3 = tobi_http3::Connection::client(quic, Settings::default(), None).await?;

    let headers = [
        Header::new(":method", "GET")?,
        Header::new(":scheme", "https")?,
        Header::new(":authority", authority)?,
        Header::new(":path", path)?,
    ];
    // fin を true にすると、ボディなしで要求を終える
    let id = h3.send_request(&headers, true).await?;

    let mut status = Vec::new();
    let mut body = Vec::new();
    loop {
        // 送信も next_event の呼び出しで進む
        match h3.next_event().await? {
            Event::Header { stream_id, name, value, .. } if stream_id == id && name == b":status" => {
                status = value;
            }
            Event::Data { stream_id, data } if stream_id == id => body.extend_from_slice(&data),
            Event::StreamEnd { stream_id } if stream_id == id => break,
            Event::StreamReset { stream_id, error_code } if stream_id == id => {
                return Err(format!("stream was reset with code {error_code:#x}").into());
            }
            _ => {}
        }
    }

    // H3_NO_ERROR で閉じる
    h3.close(0x100, b"").await?;
    Ok((status, body))
}
```

## WebTransport (tobi_webtransport)

`tobi_webtransport::client::Client` で接続し、`Session` を得る。1 つの接続に 1 つのセッションを開く。

| API | 用途 |
| --- | --- |
| `Client::builder()` | ビルダーを作る |
| `ClientBuilder::with_tls_config(Arc<rustls::ClientConfig>)` | TLS 設定を渡す。ALPN は自動で `h3` になる |
| `ClientBuilder::with_io(IoConfig)` | バインドするアドレスを指定する |
| `ClientBuilder::with_handshake_timeout(Option<Duration>)` | セッション確立までのタイムアウトを指定する |
| `Client::connect(Connect, ClientConfig)` | 接続してセッションを開く |
| `ClientConfig::new(authority, path)` | 接続先の `:authority` と `:path` を指定する |
| `ClientConfig::with_draft(DraftVersion)` | 使う draft を指定する。既定は `DraftVersion::Draft15` |
| `ClientConfig::with_supported_drafts(&[DraftVersion])` | `Draft15` と `Draft17` の両方を提示し、サーバーと共通する新しい方を使う (`Result` を返す) |
| `ClientConfig::with_origin(..)` | `origin` ヘッダーを指定する |
| `ClientConfig::with_available_protocols(Vec<String>)` | サブプロトコルの候補を指定する。選ばれた値は `Session::protocol()` で分かる |

`DraftVersion` は `shiguredo_http3::webtransport::connect::DraftVersion` で、`Draft02` / `Draft07` / `Draft14` / `Draft15` / `Draft17` がある。draft-16 のサーバーには `Draft15` を指定する。

| `Session` のメソッド | 用途 |
| --- | --- |
| `open_bidirectional_stream()` / `open_unidirectional_stream()` | ストリームを開く |
| `accept_bidirectional_stream()` / `accept_unidirectional_stream()` | サーバーが開いたストリームを受け入れる |
| `receive()` | ストリームか DATAGRAM のうち、先に届いたものを `Incoming` で受け取る |
| `send_datagram(&[u8])` / `receive_datagram()` | DATAGRAM を送受信する |
| `datagram_sender()` | 別のタスクから DATAGRAM を送るためのハンドルを得る |
| `split_receivers()` | 受信を別のタスクで行うために、受信側を `SessionReceivers` として分ける |
| `close(error_code, message)` | セッションを閉じる |
| `wait_closed()` | セッションの終了を待つ。正常終了なら `CloseInfo` を返す |

ストリームは `WtBidirectionalStream` / `WtSendStream` / `WtReceiveStream` で、`send(&[u8])`、`finish()`、`reset(error_code)`、`recv()` を使う。`recv()` は `Option<Vec<u8>>` を返し、`None` で終端を表す。

TLS の証明書検証に使う `server_name` にはポートを含めない。HTTP/3 の `:authority` にポートを指定する場合は、`authority` に含める。

```rust
use std::net::SocketAddr;
use std::sync::Arc;

use tobi_quic::{Connect, IoConfig};
use tobi_webtransport::client::{Client, ClientConfig};

/// セッションを開き、双方向ストリームと DATAGRAM を使って閉じる
async fn webtransport_echo(
    tls: Arc<rustls::ClientConfig>,
    remote_addr: SocketAddr,
    server_name: &str,
    authority: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    // ALPN は自動で h3 になる
    let client = Client::builder()
        .with_tls_config(tls)
        .with_io(IoConfig::new("0.0.0.0:0".parse()?))
        .start()?;

    let mut session = client
        .connect(
            Connect::new(remote_addr, server_name),
            ClientConfig::new(authority, "/"),
        )
        .await?;

    let mut stream = session.open_bidirectional_stream().await?;
    stream.send(b"hello").await?;
    stream.finish().await?;
    // None が返るまで読む
    let mut response = Vec::new();
    while let Some(data) = stream.recv().await? {
        response.extend_from_slice(&data);
    }

    session.send_datagram(b"ping").await?;
    let _datagram = session.receive_datagram().await?;

    session.close(0, "done").await?;
    session.wait_closed().await?;
    Ok(response)
}
```

- ストリームの上限に達していると、開く操作は `Error::StreamsBlocked` を返す。時間をおいて再試行する
- `close` の `message` は 1024 バイトまで

WebTransport クライアントは単一パスで動作し、Multipath QUIC を広告しない。そのため Windows でも単一パスで利用できる。

`wait_closed()` は、正常終了以外を次のように区別する。

| 状況 | 返るエラー |
| --- | --- |
| CONNECT ストリームのリセットなどでセッションが中断した | `Error::SessionAborted` |
| QUIC 接続が終了した | `Error::Quic` (接続の終了理由を保持) |
| driver でエラーが発生した | `Error::DriverFailed` |
| セッションの終了状態を受け取る前に通知チャネルが閉じた | `Error::SessionClosed` |

## エラー型

`tobi_quic` の API は `tobi_quic::Error` を返す。

| 型 | バリアント |
| --- | --- |
| `Error` (設定と入出力) | `Io(std::io::Error)` / `Protocol(String)` / `Internal(String)` |
| `Error` (接続とストリーム) | `Connection(ConnectionError)` / `Stream(StreamError)` / `StreamLimitReached { bidirectional, maximum_streams }` |
| `Error` (バージョンの交渉) | `VersionNegotiation { offered }` / `CompatibleVersionNegotiation { version }` |
| `ConnectionError` | `Closed` / `Transport { code, reason }` / `Application { code, reason }` / `TimedOut` / `Internal(String)` |
| `StreamError` | `Reset { error_code, final_size, reliable_size }` / `Stopped { error_code }` / `ConnectionLost(ConnectionError)` / `FinishedSending` |

| 状況 | 返るエラー |
| --- | --- |
| 設定の誤り | `start()` が `Error::Protocol` か `Error::Internal` を返す |
| Windows で使えない設定 | `start()` が `Error::Io` (`ErrorKind::Unsupported`) を返す |
| ハンドシェイクのタイムアウト | `Error::Connection(ConnectionError::TimedOut)` |
| 接続が正常に閉じた | `Error::Connection(ConnectionError::Closed)` |
| サーバーがエラーコード付きで閉じた | `ConnectionError::Transport { .. }` か `ConnectionError::Application { .. }` |
| サーバーがストリームを中断した | `Error::Stream(StreamError::Reset { .. })` |
| サーバーが送信の中止を求めた | `Error::Stream(StreamError::Stopped { .. })` |
| 開けるストリーム数の上限 | `Error::StreamLimitReached { .. }`。接続は閉じない |

エラーコードは `u64` で指定する。

HTTP/3 と WebTransport は、それぞれのエラー型を返す。

| 型 | 主なバリアント |
| --- | --- |
| `tobi_http3::Error` | `Quic` / `Http3` / `Http3StreamError` / `InvalidAlpn` / `InvalidRole` / `StreamIdMismatch` / `Closed` / `PeerClosed` / `Reader` / `Opener` / `Writer` |
| `tobi_webtransport::error::Error` (接続) | `Quic` / `Http3` / `AlpnMismatch` / `DatagramNotSupported` / `ConnectRejected` / `HandshakeTimeout` / `InvalidConfig` |
| `tobi_webtransport::error::Error` (セッション) | `SessionClosed` / `SessionAborted` / `DriverFailed` / `StreamsBlocked` / `DatagramTooLarge` |
| `tobi_webtransport::error::Error` (ストリーム) | `StreamReset` / `StreamStopped` / `StreamClosed` |

いずれも単一の `tobi_webtransport::error::Error` のバリアントで、発生する段階ごとに主なものを抜粋している。

## 注意点

- **接続を動かし続ける**: 既定では API を呼んでいない間は受信とタイマーが止まる。`with_background_driver(true)` を指定する
- **接続は明示的に閉じる**: drop だけではピアに終了を通知しない。`close` または `close_application` を呼ぶ
- **送り終えたら `finish` を呼ぶ**: `send_all` は終端しない。全量を送るときは `send` ではなく `send_all` を使う
- **アイドルタイムアウトと keep-alive は既定で無効**: 必要なら `max_idle_timeout`、`keep_alive_interval`、`Connection::keep_alive(true)` を設定する
- **DATAGRAM は既定で無効**: `with_datagram` で有効にする
- **ALPN を設定する**: rustls の設定の `alpn_protocols` にサーバーと同じ値を入れる。HTTP/3 は `h3`
- **ポートには 0 を指定する**: `IoConfig` のバインド先は OS にポートを選ばせる
- **Windows**: Multipath QUIC、ネットワーク監視、`IoConfig::with_dual_stack` は使えない。`ConnectionConfig::default()` を `with_transport` に渡す場合は `initial_max_path_id` を `None` にする
- **モバイル**: iOS / iPadOS と Android は arm64 のビルドを確認しているが、複数パスを確立した状態での通信は未確認
- **0-RTT**: 送る操作は繰り返し実行されても問題のないものにする
- **rustls のバージョン**: `tobi_quic` が依存する rustls と揃える
