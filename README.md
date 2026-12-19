# ctwatch

## これは何？

CTログを監視するスクリプト。小規模向け。

## しくみ

1. cron、systemd-timer、github workflowなどからスクリプトを起動
2. `fetcher`が監視対象ドメインの証明書情報をCTログAPIから取得
3. `storage`から復元した前回の状態と証明書`id`で比較し、新規証明書を抽出
4. 新規証明書があれば `notifier`が通知
5. 処理したドメインから順に状態を保存する

同梱のプラグイン:

| 種類 | プラグイン名 | 役割 |
|---|---|---|
| fetcher | `ctlogs-dev` | `ctlogs.dev`のAPIから証明書を取得 |
| storage | `localfile` | 状態をローカルファイル（`state/certs.json`）に保存（デフォルト） |
| storage | `github-artifacts` | GitHub ActionsのArtifactから状態を復元 |
| notifier | `atom-feed` | Atomフィードをファイルに出力（デフォルト） |
| notifier | `slack-webhook` | Slack Incoming Webhookに投稿 |
| notifier | `github-issue` | GitHub Issueを作成/更新 |

## 必要なもの

- Python 3（3.9 で動作確認済み。標準ライブラリのみで動作し、pip は不要）
- `github-issue` / `github-artifacts` を使う場合のみ GitHub の認証情報
  - GitHub Actions 上では `GITHUB_TOKEN` が自動で使われる
  - ローカルでは `CTWATCH_GITHUB_TOKEN` / `GH_TOKEN` / `GITHUB_TOKEN` のいずれかを設定するか、`gh auth login` 済みなら `gh auth token` の結果を使う（`gh` CLI 自体への依存はない）

## 使い方

### 1. 監視対象ドメイン名を設定

```
% vi domains.txt
```

- 1行1ドメイン名、`#` ではじまる行はコメント
- 指定したドメイン名のサブドメインも自動的に監視対象になる
- ASCIIドメイン名のみ対応（IDNドメインはpunycodeに変換して記載）

### 2. 実行用シェルスクリプトを作成

環境変数で利用するプラグインその他を設定して`ctwatch.py`を起動するラッパースクリプトを書く。

```
% cp ctwatch.sh.sample ctwatch.sh
% vi ctwatch.sh
% chmod +x ctwatch.sh
```

スクリプトの中身は以下のような感じ。

```
#!/bin/sh
export CTWATCH_NOTIFIER=...
export CTWATCH_xxx=...
python3 ctwatch.py
```

設定する環境変数については後述。

### 3. 通知を受け取れるよう設定する

`notifier`プラグインごとに適切な設定をする。詳細は後述。

### 4. 定時実行するよう設定する

一般ユーザ権限で動かすべし(root権限不要)。これも詳細は後述。

## 設定（環境変数）

| 変数 | デフォルト | 説明 |
|---|---|---|
| `CTWATCH_FETCHER` | `ctlogs-dev` | 使用する fetcher プラグイン名 |
| `CTWATCH_STORAGE` | `localfile` | 使用する storage プラグイン名 |
| `CTWATCH_NOTIFIER` | `atom-feed` | 使用する notifier プラグイン名 |
| `CTWATCH_DOMAINS_FILE` | `domains.txt` | 監視対象ドメインのファイル |
| `CTWATCH_STATE_FILE` | `state/certs.json` | 状態ファイルのパス |
| `CTWATCH_FEED_FILE` | `ctwatch.atom` | `atom-feed` の出力先ファイル |
| `CTWATCH_FEED_MAX_ENTRIES` | `100` | `atom-feed` に残す最大エントリ数（古いものから削除） |
| `CTWATCH_API_BASE` | `https://api.ctlogs.dev` | CT ログ API のベース URL |
| `CTWATCH_MAX_PAGES` | `10` | 1ドメインあたりの最大取得ページ数 |
| `CTWATCH_MAX_RETRIES` | `4` | API リクエストの最大試行回数 |
| `CTWATCH_TEST_NOTIFY` | `false` | `true` で通知テストモード（状態は変更しない） |
| `CTWATCH_TEST_NOTIFY_DOMAIN` | `ctwatch-notify-test.invalid` | 通知テストで使うドメイン |
| `CTWATCH_REPO` | `$GITHUB_REPOSITORY` | GitHub リポジトリ（`github-issue` / `github-artifacts` で必要） |
| `CTWATCH_ISSUE_LABEL` | `ctwatch` | `github-issue` で使うラベル |
| `CTWATCH_SLACK_WEBHOOK_URL` | （空） | `slack-webhook` で必要 |
| `CTWATCH_GITHUB_TOKEN` | `$GH_TOKEN` / `$GITHUB_TOKEN` | GitHub トークン（未設定なら `gh auth token`） |
| `CTWATCH_GITHUB_API_URL` | `$GITHUB_API_URL` / `https://api.github.com` | GitHub API のベース URL（GHE やテスト用） |

## スケジュール実行の例

以下の例では1時間に1回起動しているが、実行間隔はそれぞれの環境に合わせて修正すべし。なお、`fetcher`で利用している`ctlogs.dev`のAPIは1日200回までの呼び出し制限があることに注意(1時間に1回の実行の場合、8ドメインの監視で192回/日でほぼ上限)。

### cron

```cron
50 * * * * cd /path/to/ctwatch && sh ctwatch.sh
```

- 時刻はマシンのローカルタイムゾーン
- スリープや停止中の実行は取りこぼす（次回の実行で前回状態からの差分をまとめて検出する）

### systemd timer（Linux）

`~/.config/systemd/user/ctwatch.service`:

```ini
[Unit]
Description=ctwatch CT log monitor

[Service]
Type=oneshot
WorkingDirectory=%h/ctwatch
ExecStart=/bin/sh %h/ctwatch/ctwatch.sh
```

`~/.config/systemd/user/ctwatch.timer`:

```ini
[Unit]
Description=Run ctwatch hourly at minute 50

[Timer]
OnCalendar=*-*-* *:50:00
Persistent=true

[Install]
WantedBy=timers.target
```

```sh
systemctl --user daemon-reload
systemctl --user enable --now ctwatch.timer
systemctl --user list-timers ctwatch.timer
loginctl enable-linger "$USER"   # ログインしていなくても実行する
```

- `Persistent=true` で停止中・スリープ中に逃した実行を復帰後にまとめて実行する
- ログは `journalctl --user -u ctwatch.service` で確認する

### launchd（macOS）

`launchd`経由で起動される場合、Homebrewで実行ファイルがインストールされるディレクトリがPATHに含まれないので、`ctwatch.sh`ではpython3をフルパス指定しておくのがよい。

`~/Library/LaunchAgents/com.example.ctwatch.plist`（`/path/to/ctwatch` を実際のディレクトリに置き換える）:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.example.ctwatch</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>/path/to/ctwatch/ctwatch.sh</string>
  </array>
  <key>WorkingDirectory</key>
  <string>/path/to/ctwatch</string>
  <key>StartCalendarInterval</key>
  <dict>
    <key>Minute</key>
    <integer>50</integer>
  </dict>
  <key>StandardOutPath</key>
  <string>/tmp/ctwatch.log</string>
  <key>StandardErrorPath</key>
  <string>/tmp/ctwatch.log</string>
</dict>
</plist>
```

```sh
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.example.ctwatch.plist
launchctl print gui/$(id -u)/com.example.ctwatch
```

- `Minute` だけ指定すると毎時50分に実行する
- スリープ中に逃した実行はスリープ復帰時に実行される
- ログは `/tmp/ctwatch.log` に出力される

### GitHub Actions

後述。

## ユースケースごとの`ctwatch.sh`の記述例

いずれの場合も`domains.txt`を記述しておく。

### ローカルで監視し、RSSリーダーに通知する

環境変数の設定は不要(すべてデフォルトのまま)。生成されたAtomファイルをwebサーバにデプロイする必要がある。

```sh
#!/bin/sh
python3 ctwatch.py
# 生成されたAtomファイルをwebサーバにデプロイ(環境に応じて書き換える)
scp ctwatch.atom webserver:/path/to/atom/
```

`ctwatch.atom`のURLをRSSリーダーで購読すればよい。

### ローカルで監視し、slackに通知する

事前にslack側でincoming webhookを受け取れるように設定して、通知先URLを発行しておく([参考](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/))。

```sh
#!/bin/sh
export CTWATCH_NOTIFIER=slack-webhook
export CTWATCH_SLACK_WEBHOOK_URL='https://hooks.slack.com/services/...'
python3 ctwatch.py
```

この場合、`chmod 700 ctwatch.sh`して他人からの読み取り権限を落としておくべし(URLがバレると赤の他人がslackにメッセージを送信できてしまうので)。

### ローカルで監視し、GitHub Issueで通知する

事前に `gh auth login`で認証トークンをローカルに保存しておく。

```sh
#!/bin/sh
export CTWATCH_NOTIFIER=github-issue
export CTWATCH_REPO=OWNER/REPO
python3 ctwatch.py
```

github側で通知設定しておけばメールやスマホアプリなどで通知を受け取れる。slackbotなども利用可能。

### GitHub Actionsで動かす(サーバレス監視)

このリポジトリをforkし、`domains.txt`を修正してcommit、pushする。

`ctwatch.sh`を作成するかわりに、`.github/workflows/ctwatch.yml`で環境変数を設定する。

```yaml
      - name: Run ctwatch
        env:
          GH_TOKEN: ${{ github.token }}
          CTWATCH_REPO: ${{ github.repository }}
          CTWATCH_STORAGE: github-artifacts
          CTWATCH_NOTIFIER: github-issue
          CTWATCH_TEST_NOTIFY: ${{ inputs.test_notify }}
        run: python3 ctwatch.py
```

github issueではなくslackに通知を飛ばす場合は
```diff
-          CTWATCH_NOTIFIER: github-issue
+          CTWATCH_NOTIFIER: slack-webhook
+          CTWATCH_SLACK_WEBHOOK_URL:  ${{ secrets.SLACK_WEBHOOK_URL }}
```
のように修正し、Settings → Secrets and variables → Actions → New repository secret で `SLACK_WEBHOOK_URL` を設定する。

github actionsでは`atom-feed`は対応していない。

以下のコメント部分を有効にすると、定時実行もgithub actions内で完結する。

```yaml
on:
#  schedule:
#    # 匿名APIは1日200リクエストまでなので監視頻度・件数に注意
#    - cron: '50 * * * *'
```

しかし、現在github actionsのスケジュール実行は指定時刻に起動しないことが常態化しているので、起動だけはローカルのcronから`gh workflow run`で呼び出したほうが確実。

```cron
50 * * * * cd /path/to/ctwatch && gh workflow run ctwatch.yml
```

systemd timerを使う場合は`OnCalendar=*-*-* *:50:00`と`ExecStart=/usr/bin/gh workflow run ctwatch.yml`を設定する。

メモ:
- リポジトリのvisibilityはprivateを推奨
  - publicは60日間動きがないとスケジュール実行が自動停止するため([参考](https://docs.github.com/ja/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule))
  - ローカルのcronから`gh workflow run`する場合は関係ないのでどちらでもよい
- ワークフローには `contents: read` / `actions: read` / `issues: write` 権限が必要


## 通知テスト

状態を変更せず、ダミーの証明書で通知だけを確認できる。

```sh
# Atom フィード（カレントディレクトリの ctwatch.atom にテストエントリが追加される）
CTWATCH_TEST_NOTIFY=true python3 ctwatch.py

# GitHub Issue
CTWATCH_REPO=OWNER/REPO CTWATCH_NOTIFIER=github-issue CTWATCH_TEST_NOTIFY=true python3 ctwatch.py

# Slack
CTWATCH_NOTIFIER=slack-webhook CTWATCH_SLACK_WEBHOOK_URL='https://...' \
  CTWATCH_TEST_NOTIFY=true python3 ctwatch.py
```

GitHub Actions の場合は Actions → `ctlog watch` → Run workflow → `test_notify` にチェックを入れて実行する。

- Atom フィードの場合は `ctwatch-notify-test.invalid` のテストエントリが追加される
- GitHub Issue の場合は `[ctwatch] ctwatch-notify-test.invalid` の issue が作成され、`test-notify-...` のコメントが付く
- Slack webhook の場合はダミーメッセージが投稿される
- 確認後、テスト用の issue やフィード内のテストエントリは削除してよい


## プラグインの追加方法

`ctwatchlib/{fetchers,storages,notifiers}/` に Python モジュールを追加し、環境変数で指定する。プラグイン名のハイフンはアンダースコアに変換されてモジュール名になる（例: `my-notifier` → `notifiers/my_notifier.py`）。

共通の設定オブジェクトは `ctwatchlib.config.Config`、エラーは `ctwatchlib.errors.CtwatchError` 系を使う。

### fetcher

```python
def fetch_domain_certs(domain, config):
    """domain の証明書を {"<cert id>": {id, match, matches, not_before,
    not_after, serial_hex, issuer, key_algo, san_count}, ...} で返す。
    失敗時は CtwatchError を送出する。"""
```

### storage

```python
def restore(config):
    """実行開始時に前回の状態を config.state_file へ復元する。"""

def save(config):
    """状態保存の永続化フック。ファイル書き込みは本体が行う。
    外部保存先へ同期したい場合だけ実装すればよい。"""
```

`localfile` は両方とも何もしない（状態ファイルを直接読み書きするため）。`github-artifacts` は `restore` のみ実装している。

### notifier

```python
def notify_domain(domain, new_certs, config):
    """domain の新規証明書リスト new_certs を通知する。
    失敗時は CtwatchError を送出する。"""
```

複数の通知先を同時に使いたい場合は、`notifiers/multi_notify.py` のようなプラグインを作り、設定された複数の notifier を順番に呼ぶようにすればよい。

GitLab に対応する場合も、`notifiers/gitlab_issue.py` や `storages/gitlab_artifacts.py` を追加して環境変数で選ぶだけでよく、既存プラグインの変更は不要。

## 状態管理

`state/certs.json` の形式:

```json
{
  "domains": {
    "example.com": {
      "checked_at": "2026-01-01T00:00:00Z",
      "certs": {
        "cert-id": { "...": "証明書情報" }
      }
    }
  }
}
```

- 初回に見つけたドメインはベースラインとして記録し、通知しない
- 2回目以降は証明書 `id` の集合を比較し、新しい `id` だけを通知する
- 通知に成功したドメインから順に状態を保存するため、途中で失敗しても通知済みのドメインは次回重複通知されない
- `github-artifacts` の保持期間はワークフローの `retention-days: 90`。90 日以上実行されないと状態が消え、ベースラインから再開する

## Atom フィード通知の仕組み

- 出力先は `CTWATCH_FEED_FILE`（デフォルトはカレントディレクトリの `ctwatch.atom`）
- Atom 1.0 形式。新しい証明書1つにつき1エントリを追記する
- エントリ ID は `urn:ctwatch:cert:{domain}:{cert_id}`。同じドメイン・同じ証明書のエントリは重複追加しない
- 新しいエントリを先頭に追加し、`CTWATCH_FEED_MAX_ENTRIES` を超えた古いエントリから削除する
- 既存のフィードが壊れている場合は警告ログを出して新しいフィードで置き換える
- フィードの Web サーバへの配置や配信設定はスクリプトでは行わないので、必要に応じて cron やデプロイスクリプトを用意する
- フィードは通知の出力であり、監視状態（`state/certs.json`）とは別物。フィードを消しても既知の証明書は再通知されない

## GitHub Issue 通知の仕組み

- `ctwatch` ラベルを自動作成して使う（`CTWATCH_ISSUE_LABEL` で変更可能）
- ドメインごとに issue を1つ作成し、本文の `<!-- ctwatch-domain: example.com -->` で対応付ける
- 2回目以降は同じ issue にコメントを追記する
- 手動で close された issue は reopen してから追記する
- 同じドメインの issue が複数見つかった場合は、最小番号の issue を使い警告ログを出す（削除はしない）
- `domains.txt` から外したドメインの issue はそのまま残る

issue の更新を Slack / メール / GitHub アプリで受け取るには、GitHub 側の通知設定や公式 Slack 連携など一般的な方法が使える。スクリプトから直接 Slack 等へ通知したい場合は `slack-webhook` など別の notifier を使う。

## 注意点

- `ctlogs.dev` の匿名 API は 1日200リクエスト、1時間100リクエスト、同時1リクエスト、1クエリ最大10ページの制限がある。監視ドメイン数と実行頻度はこの範囲に収めること（例: 1時間ごと・8ドメインで 192 リクエスト/日）
- API が 429 / 5xx を返した場合は `Retry-After` ヘッダを尊重してリトライする（最大 `CTWATCH_MAX_RETRIES` 回）
- ドメインは ASCII の通常の DNS 名のみ対応（IDN は punycode 変換して記載）
- GitHub Artifacts へのアップロードは REST API ではできないため、`github-artifacts` の保存はワークフローの `actions/upload-artifact` ステップが担当する

## テスト

```sh
python3 -m unittest discover -s tests -v
```

`tests/mock_server.py` が ctlogs.dev API・GitHub API・Slack webhook を模擬する。標準ライブラリのみで動作する。
