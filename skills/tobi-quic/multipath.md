# Multipath QUIC の使い方

tobi_quic の Multipath QUIC (RFC 10069) をクライアントから使う方法。接続やストリームなど基本の使い方は [SKILL.md](SKILL.md) を参照する。

Multipath QUIC を使うと、1 つの接続で複数のネットワークパスを同時に持てる。Wi-Fi とモバイル回線のように複数の回線がある端末で、次のことができる。

- 回線が切れても、別の回線へ切り替えて接続を維持する
- 複数の回線で同時に送り、帯域を束ねる
- 予備の回線を待機させておき、障害時だけ使う

## 基本の流れ

1. `Client::builder()` で Multipath の使い方を設定する
2. `Client::connect` で接続する。最初のパスが初期パス (Path ID 0) になる
3. パスを追加する。`Connection::open_path` で自分で追加するか、`with_network_monitor` で自動的に追加させる
4. `Connection::accept_path_event` でパスの追加や切り替えを受け取る
5. データは通常のストリームと DATAGRAM の API で送る
6. 不要になったパスは `Connection::abandon_path` で廃棄する

パスを指定してデータを送る API はない。どのパスで送るかは、モード、スケジューラー、パスの状態の 3 つで決める。

## 前提

- **既定で有効**: 何も設定しなくても Multipath は有効になっている (Windows を除く)
- **サーバーの対応が必要**: `Connection::peer_transport_params()` の `initial_max_path_id` が `Some` なら、サーバーは Multipath に対応している。`Some(0)` は対応を示すが、初期状態では追加パスを開けない
- **background driver を有効にする**: Multipath を使うときは `with_background_driver(true)` を指定する。指定しないと、パスの検証や切り替えが API を呼んだときにしか進まない
- **Windows では使えない**: `with_multipath` や `with_network_monitor` を指定すると `start()` が `Unsupported` を返す。`ConnectionConfig::default()` を `with_transport` に渡す場合も、`initial_max_path_id` を `None` にしないと失敗する

## 目的別の設定

パスの使い方は `MultipathConfig` の `mode` で選ぶ。

| 目的 | `mode` | 動作 |
| --- | --- | --- |
| 回線が切れても接続を維持する | `MultipathMode::Handover` (既定) | 最良の 1 本で送り、ほかは待機させる。より良いパスが現れたときと、使っているパスが使えなくなったときに切り替わる |
| 複数の回線の帯域を束ねる | `MultipathMode::Aggregate` | 利用可能なパスへ振り分けて送る。品質が大きく落ちたパスは待機へ移り、全パスが常に使われるとは限らない |
| 予備の回線を待機させる | `MultipathMode::Backup` | 最初のパスで送り続け、使えなくなったときだけ待機パスへ切り替わる。元のパスが回復しても戻らない |

### 回線が切れても接続を維持する

`Handover` を使う。待機させているパスを維持するために、keep-alive の間隔を指定する。

```rust
use std::net::SocketAddr;

use tobi_quic::core::connection::ConnectionConfig;
use tobi_quic::{
    Client, ClientTlsConfig, Connect, Connection, IoConfig, MultipathConfig, MultipathMode,
};

/// 回線が切れても接続を維持する構成で接続する
async fn connect_with_handover(
    tls: ClientTlsConfig,
    remote_addr: SocketAddr,
    server_name: &str,
) -> Result<Connection, Box<dyn std::error::Error>> {
    let mut transport = ConnectionConfig::default();
    // 待機パスを維持する keep-alive の間隔を指定する
    transport.keep_alive_interval = Some(tobi_quic::core::time::Duration::from_secs(10));

    let client = Client::builder()
        .with_tls(tls)
        .with_io(IoConfig::new("0.0.0.0:0".parse()?))
        .with_transport(transport)
        .with_multipath(MultipathConfig {
            // 最良のパスだけで送り、障害時に切り替える
            mode: MultipathMode::Handover,
            // 接続中に開けるパスの上限を増やす (サーバー側も同程度の上限を広告している必要がある)
            initial_max_path_id: 16,
            ..Default::default()
        })
        // パスの検証と切り替えを常に進める
        .with_background_driver(true)
        .start()?;

    let conn = client.connect(Connect::new(remote_addr, server_name)).await?;

    // サーバーが Multipath に対応しているかを確認する
    let params = conn
        .peer_transport_params()
        .await
        .ok_or("handshake is not complete")?;
    if params.initial_max_path_id.is_none() {
        return Err("server does not support Multipath QUIC".into());
    }
    Ok(conn)
}
```

接続した後、「パスを追加する」か「ネットワークの変化に追従する」の方法で 2 本目のパスを用意する。

### 複数の回線の帯域を束ねる

`Aggregate` を使い、スケジューラーと輻輳制御を帯域の集約に向いたものにする。

```rust
use tobi_quic::core::recovery::BbrV3RobustEstimators;
use tobi_quic::{
    AckPathPolicyKind, Client, ClientTlsConfig, CongestionControlAlgorithm, DataSchedulerKind,
    IoConfig, MultipathConfig, MultipathMode, SchedulerConfig,
};

/// 利用可能なパスへ振り分け、帯域の大きいパスへ多く送るクライアントを起動する
fn aggregate_client(tls: ClientTlsConfig) -> Result<Client, Box<dyn std::error::Error>> {
    let client = Client::builder()
        .with_tls(tls)
        .with_io(IoConfig::new("0.0.0.0:0".parse()?))
        .with_multipath(MultipathConfig {
            // 利用可能なパスへ振り分けて送る
            mode: MultipathMode::Aggregate,
            max_paths: 4,
            initial_max_path_id: 16,
            ..Default::default()
        })
        .with_scheduler(SchedulerConfig {
            // 帯域の大きいパスへ多く振り分ける
            data: DataSchedulerKind::WeightedRoundRobin,
            // ACK は受信したパスで返す
            ack: AckPathPolicyKind::SamePath,
            ..Default::default()
        })
        // 複数のパスを使っても、ほかの通信と帯域を公平に分け合う
        .with_congestion_control(CongestionControlAlgorithm::Balm {
            anchor_bytes_per_second: None,
            robustness: BbrV3RobustEstimators::default(),
        })
        .with_background_driver(true)
        .start()?;
    Ok(client)
}
```

### 予備の回線を待機させる

`Backup` を使う。設定は `Handover` の例の `mode` を `MultipathMode::Backup` に変えるだけでよい。keep-alive の間隔も同じように指定する。

最初に使えるようになったパスが使われ続けるので、主に使いたい回線で接続し、予備の回線のパスを後から追加する。

## 設定項目

`ClientBuilder::with_multipath(MultipathConfig { .. })` で渡す。指定しない項目は `..Default::default()` で埋める。

| フィールド | 既定 | 用途 |
| --- | --- | --- |
| `mode` | `MultipathMode::Handover` | パスの使い方を選ぶ |
| `interface_filter` | `InterfaceFilter::All` | 自動でパスを開くネットワークインターフェースを絞る |
| `max_paths` | 2 | 自動でパスを開くときの、同時に持つパス数の上限 |
| `initial_max_path_id` | 4 | この端点が最初に通知する Path ID の上限 |
| `max_concurrent_validations` | 4 | 同時に検証できるパス数 |

パス数に関わる項目は次のように使い分ける。

- `max_paths` は、ネットワークの変化で自動的に開くパスを制限する。`open_path` で自分で開くパスは制限されない
- 使える Path ID の上限は両端の上限のうち小さい方。追加パスには 1 以上の ID を使うため、一方でも `Some(0)` を通知すると、両端の上限が 1 以上になるまで追加パスを開けない
- 廃棄済みの Path ID は使い回さない。上限が 4 のままなら、接続中に開ける追加パスは合計で最大 4 本
- 上限を増やすには、両端の上限を確認する。自分が通知する上限は、接続前なら `initial_max_path_id`、接続後なら `Connection::set_max_path_id(max_path_id)` で引き上げられる (64 まで)。同値以下を指定しても変わらず、上限は減らせない。サーバー側の上限はサーバーの設定で決まり、クライアントからは変えられない

### 待機パスの keep-alive

`Handover` と `Backup` では、待機させているパスを keep-alive で維持する。keep-alive は間隔が決まっている場合だけ動くので、次のどちらかを設定する。

- `ConnectionConfig::keep_alive_interval` に間隔を指定する
- `transport_params.max_idle_timeout` にアイドルタイムアウトを指定する。`keep_alive_interval` を指定しない場合は、接続の実効アイドルタイムアウトと初期パスの実効 PTO (Probe Timeout) の 3 倍のうち、大きい方の 3/4 を間隔にする

間隔を明示せず、接続のアイドルタイムアウトも無効なら、待機パスの keep-alive は動作しない。その場合、待機中に NAT やファイアウォールの状態が失われ、切り替えた先で通信できないことがある。

## パスを追加する

`Connection::open_path(NewPath)` で追加する。戻り値は `Result<PathHandle, Error>` で、`PathHandle::id()` が Path ID を返す。

| 指定の方法 | 使う場面 |
| --- | --- |
| `NewPath::with_local_addr(local)` | 別の回線から同じサーバーへパスを開く。最もよく使う |
| `NewPath::with_remote_addr(remote)` | 同じ回線からサーバーの別のアドレスへパスを開く |
| `NewPath::with_addrs(local, remote)` | 両方を指定する |
| `NewPath::inherit()` | 初期パスと同じアドレスでパスを開く |

- ローカルアドレスには、使いたい回線のインターフェースが持つ IP アドレスを指定する
- 通常はポートに 0 を指定し、OS が空いているポートを選ぶ。特定のポートに bind する場合は非 0 も指定できるが、既存ソケットの受信範囲と重なると `Error::Io` になる
- `open_path` はパスの検証を始めた時点で返る。使えるようになったかどうかは `PathEvent::Validated` / `PathEvent::ValidationFailed` で受け取る

```rust
use std::net::SocketAddr;

use tobi_quic::{Connection, NewPath, PathEvent, PathHandle};

/// 指定したローカルアドレスから追加パスを開き、使えるようになるまで待つ
async fn add_path(
    conn: &Connection,
    local_addr: SocketAddr,
) -> Result<PathHandle, Box<dyn std::error::Error>> {
    // リモートアドレスは初期パスのものを引き継ぐ
    let path = conn.open_path(NewPath::with_local_addr(local_addr)).await?;

    // 検証の結果をイベントで待つ
    loop {
        match conn.accept_path_event().await? {
            PathEvent::Validated { path: validated } if validated == path => return Ok(path),
            PathEvent::ValidationFailed { path: failed } if failed == path => {
                return Err(format!("validation of path {} failed", path.id()).into());
            }
            PathEvent::Closed { path: closed } if closed == path => {
                return Err(format!("path {} was closed before validation", path.id()).into());
            }
            _ => {}
        }
    }
}
```

パスイベントを受け取るタスクを別に動かしている場合は、この関数のようにイベントを待たず、そのタスクで結果を受け取る。

### 失敗したときの対処

| 状況 | 返るエラー | 対処 |
| --- | --- | --- |
| 接続が確立する前に呼んだ | `Error::Protocol` | `Client::connect` が返ってから呼ぶ |
| 直前に別のパスを開いた | `Error::Protocol` | 前回のパス起動から 1 PTO 以上待って再試行する。続けて開く場合は次の例を使う |
| 開けるパスの上限に達した | `Error::Protocol` | 上限が足りない側で、接続前なら `initial_max_path_id` を大きくし、接続後なら `set_max_path_id` で引き上げる |
| 同時に検証しているパスが上限に達した | `Error::Protocol` | 検証が終わるまで待つ (`max_concurrent_validations` の既定は 4) |
| サーバーが Multipath に対応していない | `Error::Protocol` | 追加パスは使えない |
| 指定したアドレスを使えない | `Error::Io` | インターフェースの IP アドレスとポート 0 を指定する |

### 続けて複数のパスを追加する

パスは短い間隔で続けては開けない。拒否されたら間隔を空けて再試行する。

```rust
use std::net::SocketAddr;
use std::time::Duration;

use tobi_quic::{Connection, Error, NewPath, PathHandle};

/// 拒否されたら 1 PTO 以上空けて再試行する
async fn open_path_with_retry(conn: &Connection, request: NewPath) -> Result<PathHandle, Error> {
    let mut attempts = 0;
    loop {
        match conn.open_path(request).await {
            Err(Error::Protocol(_)) if attempts < 10 => {
                attempts += 1;
                // PTO は RTT に依存する。多くの場合 1 秒待てばレート制限を超えられる
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            result => return result,
        }
    }
}

/// 複数のローカルアドレスからパスを開く
async fn open_paths(conn: &Connection, local_addrs: &[SocketAddr]) -> Result<Vec<PathHandle>, Error> {
    let mut paths = Vec::new();
    for local_addr in local_addrs {
        paths.push(open_path_with_retry(conn, NewPath::with_local_addr(*local_addr)).await?);
    }
    Ok(paths)
}
```

- `Error::Protocol` はレート制限以外でも返る。再試行しても解決しない原因は、前の表で確認する

## ネットワークの変化に追従する

### 自動で追従する

`ClientBuilder::with_network_monitor(interval)` を指定すると、ネットワークインターフェースの増減を `interval` ごとに調べ、パスを自動で開閉する。

- インターフェースにアドレスが現れると、そこからサーバーへのパスを開く。すでにパスで使っているアドレスの場合は開かない
- インターフェースからアドレスが消えると、そのパスを廃棄する
- 開くパスはインターフェースごとに 1 本で、全体で `max_paths` 本まで
- 対象のインターフェースは `interface_filter` で絞る

| `interface_filter` の値 | 対象 |
| --- | --- |
| `InterfaceFilter::All` | すべてのインターフェース |
| `InterfaceFilter::Allow(Vec<String>)` | 指定した名前のインターフェースだけ |
| `InterfaceFilter::Deny(Vec<String>)` | 指定した名前以外のインターフェース |

```rust
use std::time::Duration;

use tobi_quic::core::connection::ConnectionConfig;
use tobi_quic::{Client, ClientTlsConfig, InterfaceFilter, IoConfig, MultipathConfig, MultipathMode};

/// 指定したインターフェースが使えるようになったら、自動でパスを開くクライアントを起動する
fn client_with_network_monitor(
    tls: ClientTlsConfig,
    interfaces: Vec<String>,
) -> Result<Client, Box<dyn std::error::Error>> {
    let mut transport = ConnectionConfig::default();
    transport.keep_alive_interval = Some(tobi_quic::core::time::Duration::from_secs(10));

    let client = Client::builder()
        .with_tls(tls)
        .with_io(IoConfig::new("0.0.0.0:0".parse()?))
        .with_transport(transport)
        .with_multipath(MultipathConfig {
            mode: MultipathMode::Handover,
            // 対象にするインターフェースを名前で絞る
            interface_filter: InterfaceFilter::Allow(interfaces),
            // 同時に持つパス数の上限
            max_paths: 2,
            ..Default::default()
        })
        // インターフェースの増減を 1 秒ごとに調べる
        .with_network_monitor(Duration::from_secs(1))
        // 見つけた変化を処理するために必要
        .with_background_driver(true)
        .start()?;
    Ok(client)
}
```

- 変化が反映されるまで、最大で `interval` の遅れがある
- `interval` に 0 は指定できない
- `connect_early` で接続した場合、ハンドシェイクの完了前に見つけた変化は反映されない

### アプリケーションから変化を伝える

OS のネットワークの変化を自分で受け取れる場合は、`Connection::notify_network_event(NetworkEvent)` で伝える。パスの開閉は、自動で追従する場合と同じように行われる。

| イベント | 伝える内容 |
| --- | --- |
| `NetworkEvent::InterfaceUp { name, addr }` | インターフェースにアドレスが現れた |
| `NetworkEvent::InterfaceDown { name, addr }` | インターフェースからアドレスが消えた |
| `NetworkEvent::AddressChanged { name, old_addr, new_addr }` | インターフェースのアドレスが入れ替わった |

`name` には OS のインターフェース名、`addr` には IP アドレス (`IpAddr`) を指定する。

```rust
use std::net::IpAddr;

use tobi_quic::{Connection, Error, NetworkEvent};

/// OS から受け取ったインターフェースの変化を接続へ伝える
async fn on_interface_changed(
    conn: &Connection,
    name: &str,
    addr: IpAddr,
    up: bool,
) -> Result<(), Error> {
    let event = if up {
        // このアドレスからサーバーへのパスが開かれる。すでに使っているアドレスなら開かれない
        NetworkEvent::InterfaceUp { name: name.to_string(), addr }
    } else {
        // このアドレスで開いたパスが廃棄される
        NetworkEvent::InterfaceDown { name: name.to_string(), addr }
    };
    conn.notify_network_event(event).await
}
```

## パスの変化を受け取る

`Connection::accept_path_event()` でイベントを 1 件ずつ受け取る。

| イベント | 意味 |
| --- | --- |
| `Opened { path, local_addr, remote_addr }` | パスが作られた。まだ使えない |
| `Validated { path }` | パスが使えるようになった |
| `ValidationFailed { path }` | パスの検証に失敗した。このパスは使えない |
| `StatusChanged { path, status }` | パスの状態が変わった。`Available` は送信に使う、`Backup` は待機 |
| `PeerStatusChanged { path, status }` | サーバーがそのパスを使うか待機させるかを通知してきた |
| `Closed { path }` | 自分から廃棄したパスが閉じた |
| `Abandoned { path, error_code }` | サーバーがパスを廃棄した |
| `Blocked { maximum_path_id }` | サーバーが Path ID の上限に達したと通知してきた。`set_max_path_id` で上限を引き上げられる |
| `ObservedAddress { path, addr }` | サーバーから見た自分のアドレス。Address Discovery 拡張を有効にした場合に届く |

接続の間ずっとイベントを受け取るタスクを 1 つ用意する。`Connection` は `Clone` できるので、複製を `tokio::spawn` に渡す。

```rust
use tobi_quic::{Connection, PathEvent};

/// 接続が終了するまでパスイベントを受け取り続ける
async fn watch_path_events(conn: Connection) {
    // 接続が終了すると accept_path_event がエラーを返す
    while let Ok(event) = conn.accept_path_event().await {
        match event {
            PathEvent::Opened { path, local_addr, remote_addr } => {
                println!("path {} opened: {local_addr} -> {remote_addr}", path.id());
            }
            PathEvent::Validated { path } => println!("path {} validated", path.id()),
            PathEvent::ValidationFailed { path } => println!("path {} validation failed", path.id()),
            PathEvent::StatusChanged { path, status } => {
                println!("path {} status changed to {status:?}", path.id());
            }
            PathEvent::PeerStatusChanged { path, status } => {
                println!("path {} peer status changed to {status:?}", path.id());
            }
            PathEvent::Closed { path } => println!("path {} closed", path.id()),
            PathEvent::Abandoned { path, error_code } => {
                println!("path {} abandoned by peer: {error_code}", path.id());
            }
            PathEvent::Blocked { maximum_path_id } => {
                println!("peer is blocked at path id {maximum_path_id}");
            }
            PathEvent::ObservedAddress { path, addr } => {
                println!("path {} observed address {addr}", path.id());
            }
        }
    }
}
```

イベントを待つタスクは 1 つにする。複数のタスクで待つと、どのタスクが受け取るかは決まらない。

## パスの状態を調べる

`Connection::paths()` が全パスの `PathSnapshot` を返す。送信に使えるパスだけが必要なら `Connection::usable_paths()` を使う。

| フィールド | 内容 |
| --- | --- |
| `handle` | パスの識別子。`handle.id()` で Path ID を得る |
| `state` | 進行状況。`PathState` の `Validating` (検証中) / `Active` (検証済み) / `Abandoning` / `Abandoned` など |
| `status` | `PathStatus::Available` (送信に使う) / `PathStatus::Backup` (待機) |
| `peer_path_status` | サーバーが通知してきた状態。通知がなければ `None` |
| `is_usable` | いま送信に使えるか |
| `smoothed_rtt` / `min_rtt` / `latest_rtt` | 往復時間 |
| `congestion_window` / `bytes_in_flight` | 輻輳ウィンドウと送信中のバイト数 |
| `pacing_rate` / `bandwidth_estimate` | 送信レートと帯域推定 (bytes/sec)。値がない場合は `None` |
| `pmtu` | パスの MTU |
| `pto_count` | 連続する PTO の回数 |
| `stats` | `PathStats`。`sent_bytes` / `sent_packets` / `received_bytes` / `received_packets` / `lost_packets` / `retransmitted_packets` |

全パスを合わせた帯域の目安は `Connection::aggregate_bandwidth_estimate()` で取得できる。値が返るのは BBR 系の輻輳制御を使っている場合だけ。

```rust
use tobi_quic::Connection;

/// 全パスの状態と計測値を表示する
async fn print_paths(conn: &Connection) {
    for path in conn.paths().await {
        println!(
            "path {}: state={:?} status={:?} usable={} srtt={}ms cwnd={} sent={} lost={}",
            path.handle.id(),
            path.state,
            path.status,
            path.is_usable,
            path.smoothed_rtt.as_millis(),
            path.congestion_window,
            path.stats.sent_bytes,
            path.stats.lost_packets,
        );
    }
    // BBR 系の輻輳制御を使っている場合だけ値が返る
    if let Some(bandwidth) = conn.aggregate_bandwidth_estimate().await {
        println!("aggregate bandwidth: {bandwidth} bytes/sec");
    }
}
```

## パスの使い方を手動で変える

通常はモードに任せればよい。特定のパスを使わせたくない、または使わせたい場合に、パスの状態を自分で指定する。

| メソッド | 用途 |
| --- | --- |
| `Connection::set_path_status(&path, PathStatus::Backup)` | そのパスを待機に回す |
| `Connection::set_path_status(&path, PathStatus::Available)` | そのパスを送信に使う |
| `Connection::set_path_keep_alive(&path, enabled)` | そのパスの keep-alive を切り替える |
| `Connection::abandon_path(&path, error_code)` | パスを廃棄する。完了は `PathEvent::Closed` で届く |

```rust
use tobi_quic::{Connection, Error, PathHandle, PathStatus};

/// パスを待機に回す
async fn put_on_standby(conn: &Connection, path: &PathHandle) -> Result<(), Error> {
    conn.set_path_status(path, PathStatus::Backup).await?;
    // 状態を指定したパスの keep-alive は自分で有効にする
    conn.set_path_keep_alive(path, true).await
}

/// 待機させていたパスを送信に使う
async fn make_available(conn: &Connection, path: &PathHandle) -> Result<(), Error> {
    conn.set_path_status(path, PathStatus::Available).await
}

/// パスを廃棄する
async fn remove_path(conn: &Connection, path: &PathHandle) -> Result<(), Error> {
    conn.abandon_path(path, 0).await
}
```

- 状態を指定したパスは、以後モードによる自動の切り替えの対象にならない。元に戻す方法はないので、そのパスの状態と keep-alive は自分で管理する
- 待機に回したパスには `set_path_keep_alive(&path, true)` を呼ぶ
- 廃棄したパスが使っていたローカルアドレスは、しばらくの間ほかの用途にバインドできない

## 送信パスの選び方を変える

複数のパスが送信に使えるとき、どのパスで送るかを `ClientBuilder::with_scheduler(SchedulerConfig { .. })` で選ぶ。違いが現れるのは主に `Aggregate` を使うとき。

| フィールド | 決めること | 既定 |
| --- | --- | --- |
| `data` | 新しいデータを送るパス | `DataSchedulerKind::MinRtt` |
| `ack` | ACK を返すパス | `AckPathPolicyKind::ShortestPath` |
| `retx` | 失われたデータを再送するパス | `RetransmissionPolicyKind::SamePathThenCrossPath` |

### データを送るパス

| `DataSchedulerKind` | 使う場面 |
| --- | --- |
| `MinRtt` | 往復時間が最短のパスへ送る。遅延を小さくしたい場合 |
| `MinCompletionTime` | 最も早く届くと見込めるパスへ送る。混雑の度合いも考慮したい場合 |
| `Blest` | 最も早く届くと見込めるパスへ送る。送信待ちの量を重視したい場合 |
| `BlestLike` | 遅いパスが全体の配送を詰まらせそうなときは、遅いパスを使わない |
| `RoundRobin` | 送れるパスへ順番に送る。均等に分けたい場合 |
| `RateAware` | 帯域と往復時間から負荷を分散する。帯域の異なる回線を束ねる場合 |
| `WeightedRoundRobin` | 帯域の大きいパスへ多く送る。帯域の異なる回線を束ねる場合 |
| `WeightedRoundRobinDeliveryRate` | 直近に実際に届いた量の多いパスへ多く送る |
| `Redundant { max_paths }` | 同じデータを複数のパスへ重複して送る。帯域を余分に使ってでも損失と遅延を抑えたい場合 |

- 帯域を使う `RateAware` / `WeightedRoundRobin` / `WeightedRoundRobinDeliveryRate` は、`BbrV3` などの BBR 系の輻輳制御と組み合わせる
- 帯域で振り分けるスケジューラーには `AckPathPolicyKind::SamePath` を組み合わせる
- `Redundant` が重複して送るのはストリームのデータだけで、DATAGRAM は重複させない

### ACK を返すパス

| `AckPathPolicyKind` | 使う場面 |
| --- | --- |
| `ShortestPath` | 往復時間が最短のパスで返す。パスごとの往復時間の差が大きい場合 |
| `SamePath` | データを受信したパスで返す。帯域で振り分けるスケジューラーと組み合わせる場合 |
| `Sticky` | 返すパスをなるべく固定する。往復時間の計測を安定させたい場合 |

### 再送するパス

| `RetransmissionPolicyKind` | 使う場面 |
| --- | --- |
| `SamePathThenCrossPath` | まず元のパスで再送し、だめなら別のパスで再送する。迷ったらこれを使う |
| `CrossPathImmediate` | すぐ別のパスで再送する。回復の速さを優先する場合 |
| `EarliestRecoveryPath` | 最も早く回復できると見込めるパスで再送する |
| `SelectiveDuplicate` | 重要なデータだけ、元のパスと別のパスの両方で再送する |

## 輻輳制御を選ぶ

`ClientBuilder::with_congestion_control` で選んだものが全パスで使われる。主な選択肢は次のとおり。

| `CongestionControlAlgorithm` | 使う場面 |
| --- | --- |
| `Cubic` (既定) / `NewReno` / `Cuback` / `BbrV2` / `BbrV3` | パスごとに独立して制御する |
| `Lia` | 複数のパスを使っても、同じ経路を通るほかの通信より多くの帯域を取らないようにする |
| `Balm { .. }` | `Lia` と同じ目的の、BBRv3 を土台にした時雨堂独自の方式 |

`Balm` は次のように指定する。

- `anchor_bytes_per_second`: `None` はアンカーを自動推定する。`Some(0)` は結合を無効にする。`Some(rate)` で正の値を指定すると、bytes/sec 単位の固定アンカーとして使う
- `robustness`: `BbrV3RobustEstimators::default()` を渡す

## 初期パスを移行する

パスを追加するのではなく、初期パスそのものを別のアドレスへ移す方法もある。パスの本数は増えない。

| メソッド | 用途 |
| --- | --- |
| `Connection::migrate(NewPath)` | 初期パスを新しいアドレスへ移行する |
| `Connection::peer_preferred_address()` | サーバーが案内している移行先を調べる。なければ `None` |
| `Connection::migrate_to_preferred_address()` | サーバーが案内している移行先へ移行する |

- 結果は Path ID 0 の `PathEvent::Validated` / `PathEvent::ValidationFailed` で届く。失敗した場合は元のアドレスのまま通信を続けられる
- 接続直後など、移行に使える未使用のピア CID (Connection ID) がない場合、`migrate` は受信を進めながら最大 1 秒待つ。それでも届かなければ `Error::Protocol` を返す

```rust
use std::net::SocketAddr;

use tobi_quic::{Connection, NewPath, PathEvent};

/// 初期パスのローカルアドレスを切り替え、完了を待つ
async fn migrate_initial_path(
    conn: &Connection,
    new_local_addr: SocketAddr,
) -> Result<(), Box<dyn std::error::Error>> {
    // リモートアドレスは変えない
    conn.migrate(NewPath::with_local_addr(new_local_addr)).await?;
    loop {
        match conn.accept_path_event().await? {
            // 初期パスの Path ID は 0
            PathEvent::Validated { path } if path.id() == 0 => return Ok(()),
            PathEvent::ValidationFailed { path } if path.id() == 0 => {
                return Err("migration failed; the original address is still in use".into());
            }
            _ => {}
        }
    }
}
```

回線を切り替えるだけなら `migrate`、切り替えの前後で両方の回線を持っておきたいなら `open_path` を使う。

## Multipath を無効にする

`with_transport` に渡す `ConnectionConfig` の `transport_params.initial_max_path_id` を `None` にする。`with_multipath` では無効にできない。

```rust
use tobi_quic::core::connection::ConnectionConfig;
use tobi_quic::{Client, ClientTlsConfig, IoConfig};

/// Multipath を使わないクライアントを起動する
fn single_path_client(tls: ClientTlsConfig) -> Result<Client, Box<dyn std::error::Error>> {
    let mut transport = ConnectionConfig::default();
    transport.transport_params.initial_max_path_id = None;
    let client = Client::builder()
        .with_tls(tls)
        .with_io(IoConfig::new("0.0.0.0:0".parse()?))
        .with_transport(transport)
        .start()?;
    Ok(client)
}
```

## 注意点

- **background driver を有効にする**: `with_background_driver(true)` を指定しないと、パスの検証や切り替えが進まない
- **待機パスには keep-alive の間隔を設定する**: `Handover` と `Backup` では `keep_alive_interval` かアイドルタイムアウトを設定する
- **パスを指定して送る API はない**: 送信パスはモード、スケジューラー、パスの状態で決める
- **追加パスのポートは通常 0 にする**: ローカルアドレスはインターフェースの IP アドレスとポート 0 の組にする
- **開けるパスの総数に上限がある**: Path ID は使い回されない。パスを何度も開き直す場合は `initial_max_path_id` を大きくする
- **パスは続けては開けない**: 拒否されたら 1 PTO 以上空けて再試行する
- **`max_paths` は `open_path` を制限しない**: 自動で開くパスの上限として働く
- **状態を指定したパスは自動の切り替えに戻らない**: `set_path_status` を呼んだパスは自分で管理する
- **パスイベントを待つタスクは 1 つにする**: 複数のタスクで待つと、どれが受け取るかは決まらない
- **サーバー側の接続では `open_path` を使えない**: 常に `Error::Protocol` を返す
- **Windows では使えない**: `with_multipath` と `with_network_monitor` は `start()` が `Unsupported` を返す。`IoConfig::with_dual_stack` も使えない
