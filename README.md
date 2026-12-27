# ctwatch

## これは何？

CTログを監視するスクリプト。小規模向け。

### できること

- 監視対象ドメイン名についての証明書が発行されたことの検知・通知
- 設定した証明書ポリシーに照らした判定

### できないこと

- リアルタイム監視
  - 一定間隔ごとの監視であり、CTログに登録された瞬間に検知するようなしくみではない
  - [Gungnir](https://github.com/g0ldencybersec/gungnir)、[CertStream](https://certstream.calidog.io/)などが対応しているので、必要ならそちらを利用すべし
- ドメイン名以外の情報（組織名やIPアドレス証明書など）にもとづく証明書発行の検知
- 意図した証明書発行と意図しない証明書発行の区別
  - あくまで「証明書が発行された」という事実を監視するものであって、それが意図されたものかどうかは判断しない
  - 証明書発行ポリシーは設定できるが、ポリシーの範囲内で意図しない証明書の発行もありうるので、最終的な判断はこのツールではなく人間がおこなうことになる
- サーバにインストールした証明書の更新検知
  - あくまで「証明書が発行された」という事実を監視するものであって、それがwebサーバに適切にデプロイされたかどうかを監視するものではない
- 発行されなかった証明書取得試行の検知
  - あくまで「証明書が発行された」という事実を監視するものであって、発行されなかった(失敗した・拒否された)試行を検知するものではない
  - 第三者が不正に取得を試みてポリシー違反になったケースは、DNS CAAレコードにiodefタグを記載しておくと、（CAが対応していれば）通知されることがある
- 証明書の失効・期限切れの検知
  - あくまで「証明書が発行された」という事実を監視するものであって、期限切れやCRL、OCSPなどへの登録を監視するものではない

## しくみ

1. cron、systemd-timer、github workflowなどからスクリプトを起動
2. `fetcher`が監視対象ドメインの証明書情報をCTログAPIから取得
3. `storage`から復元した前回の状態と証明書`id`で比較し、新規証明書を抽出
4. 新規証明書があれば `policy.py` の証明書ポリシーで判定し、`notifier`が通知
5. 処理したドメインから順に状態を保存する

同梱のプラグイン:

| 種類 | プラグイン名 | 役割 |
|---|---|---|
| fetcher | `ctlogs-dev` | `ctlogs.dev`のAPIから証明書を取得（デフォルト） |
| fetcher | `certspotter` | SSLMateのCT Search API v1（Cert Spotter）から証明書を取得 |
| storage | `localfile` | 状態をローカルファイル（`state/certs.json`）に保存（デフォルト） |
| storage | `github-artifacts` | GitHub ActionsのArtifactから状態を復元 |
| notifier | `atom-feed` | Atomフィードをファイルに出力（デフォルト） |
| notifier | `slack-webhook` | Slack Incoming Webhookに投稿 |
| notifier | `github-issue` | GitHub Issueを作成/更新 |
| notifier | `null` | 何も通知しない（動作確認用） |

## 必要なもの

- Python 3（3.9 で動作確認済み。標準ライブラリのみで動作し、pip は不要）
- `github-issue` / `github-artifacts` を使う場合のみ GitHub の認証情報
  - GitHub Actions 上では `GITHUB_TOKEN` が自動で使われる
  - ローカルでは `CTWATCH_GITHUB_TOKEN` / `GH_TOKEN` / `GITHUB_TOKEN` のいずれかを設定するか、`gh auth login` 済みなら `gh auth token` の結果を使う（`gh` CLI 自体への依存はない）

## 使い方

### 1. 証明書監視ポリシーを定義

```console
% cp policy.py.sample policy.py
% vi policy.py
```

最低限の`policy.py`は以下のような内容になる。

```python
{
    "version": 1,
    "domains": [
        {"domain": "example.com"},
        {"domain": "example.net"}
    ]
}
```

詳細な書式については後述。

### 2. 実行用シェルスクリプトを作成

利用するプラグインその他を環境変数で設定して`ctwatch.py`を起動するラッパースクリプトを書く。

```console
% cp ctwatch.sh.sample ctwatch.sh
% vi ctwatch.sh
% chmod +x ctwatch.sh
```

スクリプトの中身は以下のような感じ。

```sh
#!/bin/sh
export CTWATCH_NOTIFIER=...
export CTWATCH_xxx=...
python3 ctwatch.py "$@"
```

設定する環境変数については後述。

### 3. 通知を受け取れるよう設定する

`notifier`プラグインごとに適切な設定をする。詳細は後述。

### 4. 定時実行するよう設定する

一般ユーザ権限で動かすべし(root権限不要)。これも詳細は後述。

## policy.pyの書式

Pythonの辞書・リストリテラルとして記述する。jsonに似ているが少し異なり、`#` によるコメントを記述でき、また配列の末尾要素のうしろに `,` があってもよい。[`ast.literal_eval`](https://docs.python.org/ja/3/library/ast.html#ast.literal_eval) で読み込まれる。

```python
# ctwatch 証明書ポリシー設定
{
    "version": 1,
    "domains": [
        {
            "domain": "example.com",
            # 任意: 許可する issuer（完全一致）
            "issuers": ["Let's Encrypt"],
            # 任意: 監視対象ドメイン配下で許可する SAN（完全一致）
            "sans": ["example.com", "*.example.com"],
        },
        {
            # 任意: このドメインの証明書発行自体を違反扱いにする
            "domain": "brand.example",
            "allow_certificates": False,
        },
    ],
}
```

- `domain`: 監視対象ドメイン名
  - 必須
  - 指定したドメインのサブドメインも自動的に監視対象になる
  - ASCIIドメイン名のみ対応（IDNドメインはpunycodeに変換して記載）
  - 大文字小文字と末尾の `.` は正規化される
- `issuers`: 証明書の発行者
  - オプション(省略時はチェックしない)
  - 証明書の`issuer`と比較(正規化せず完全一致で判定)
  - fetcherやAPIの応答によって表記が異なる可能性がある。最初は設定せず監視し、初回通知や状態ファイルで実際の `issuer` を確認してからあらためて設定しなおすとよい。また、fetcherを変更した場合はこの設定を見直す必要がある
- `sans`: 証明書のSANs (SubjectAltNames)のうち、監視対象ドメイン配下のもの
  - オプション(省略時はチェックしない)
  - 証明書のSANと比較(小文字化と末尾`.`を正規化後、完全一致するかどうかで判定)
  - `*.example.com`は`*.example.com`というSAN(ワイルドカード証明書)だけにマッチし、`example.com`や`foo.example.com`というSANにはマッチしない
    - `*.example.com`というワイルドカード証明書と `foo.example.com`だけの証明書をそれぞれ発行する場合は、両者を併記する必要がある
  - 監視対象ドメイン配下のSANが1つもない証明書は違反扱い
  - 監視対象ドメイン外の名前は書けない（設定エラー）
  - 監視対象ドメインでないSANが含まれていても無視する
- `allow_certificates`: `false`を指定すると、そのドメインの証明書の発行を許容しない(証明書の発行が検知された時点で違反扱い)
  - `issuers` / `sans` との併用は不可
  - 証明書の発行予定がないドメイン名(ブランド保護のために維持していて利用していないドメイン名など)で設定する
- 空の `domains` / `issuers` / `sans` リスト、未知のキー、型違い、`version: 1` 以外は起動時エラーになる
- `domains` 内の重複ドメインは警告を出して無視される

ドメイン名以外の監視には非対応。

## オプションと環境変数

```console
% python3 ctwatch.py [options]
```

現時点で指定可能なオプションはひとつだけ。

- `-v` / `--verbose`: 冗長ログを出力する(無指定時は警告・エラーのみ)

それ以外の設定はすべて環境変数を使っておこなう。

| 変数 | デフォルト | 説明 |
|---|---|---|
| `CTWATCH_FETCHER` | `ctlogs-dev` | 使用する fetcher プラグイン名 |
| `CTWATCH_STORAGE` | `localfile` | 使用する storage プラグイン名 |
| `CTWATCH_NOTIFIER` | `atom-feed` | 使用する notifier プラグイン名 |
| `CTWATCH_POLICY_FILE` | `policy.py` | 証明書監視ポリシーのファイル |
| `CTWATCH_STATE_FILE` | `state/certs.json` | 状態ファイルのパス |
| `CTWATCH_FEED_FILE` | `ctwatch.atom` | `atom-feed` の出力先ファイル |
| `CTWATCH_FEED_MAX_ENTRIES` | `100` | `atom-feed` に残す最大エントリ数（古いものから削除） |
| `CTWATCH_API_BASE` | `https://api.ctlogs.dev` | `ctlogs-dev` fetcher のAPIベース URL |
| `CTWATCH_API_KEY` | （空） | `ctlogs-dev` fetcher のAPIキー（未設定なら匿名、制限あり） |
| `CTWATCH_CERTSPOTTER_API_BASE` | `https://api.certspotter.com` | `certspotter` fetcher のAPIベース URL |
| `CTWATCH_CERTSPOTTER_API_KEY` | （空） | `certspotter` fetcher のAPIキー（未設定なら匿名、制限あり） |
| `CTWATCH_MAX_PAGES` | `10` | 1ドメインあたりの最大取得ページ数 |
| `CTWATCH_MAX_RETRIES` | `4` | API リクエストの最大試行回数 |
| `CTWATCH_TEST_NOTIFY` | `false` | `true` で通知テストモード（状態は変更しない） |
| `CTWATCH_TEST_NOTIFY_DOMAIN` | `ctwatch-notify-test.invalid` | 通知テストで使うドメイン |
| `CTWATCH_NOTIFY_BASELINE` | `true` | 初回検出時（ベースライン）に既存証明書も通知する |
| `CTWATCH_REPO` | `$GITHUB_REPOSITORY` | GitHub リポジトリ（`github-issue` / `github-artifacts` で必要） |
| `CTWATCH_ISSUE_LABEL` | `ctwatch` | `github-issue` で使うラベル |
| `CTWATCH_SLACK_WEBHOOK_URL` | （空） | `slack-webhook` で必要 |
| `CTWATCH_GITHUB_TOKEN` | `$GH_TOKEN` / `$GITHUB_TOKEN` | GitHub トークン（未設定なら `gh auth token`） |
| `CTWATCH_GITHUB_API_URL` | `$GITHUB_API_URL` / `https://api.github.com` | GitHub API のベース URL（GHE やテスト用） |

`CTWATCH_TEST_NOTIFY` と `CTWATCH_NOTIFY_BASELINE` は `true` / `false` / `1` / `0` / `yes` / `no` / `on` / `off`（大文字小文字不問）を受け付け、それ以外の値はエラーになる。

## スケジュール実行の例

以下の例では1時間に1回起動しているが、実行間隔はそれぞれの環境に合わせて修正すべし。

### cron

`crontab -e` して以下を追加。

```cron
50 * * * * cd /path/to/ctwatch && sh ctwatch.sh
```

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

```console
% systemctl --user daemon-reload
% systemctl --user enable --now ctwatch.timer
% systemctl --user list-timers ctwatch.timer
% loginctl enable-linger "$USER"   # ログインしていなくても実行する
```

- `Persistent=true` で停止中・スリープ中に逃した実行を復帰後にまとめて実行する
- ログは `journalctl --user -u ctwatch.service` で確認する

### launchd（macOS）

`launchd`経由で起動される場合、Homebrewで実行ファイルがインストールされるディレクトリ(`/opt/homebrew/bin`)がPATHに含まれないので、`ctwatch.sh`ではpython3をフルパス指定しておくのがよい。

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

```console
% launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.example.ctwatch.plist
% launchctl print gui/$(id -u)/com.example.ctwatch
```

- `Minute` だけ指定すると毎時50分に実行する
- スリープ中に逃した実行はスリープ復帰時に実行される
- ログは `/tmp/ctwatch.log` に出力される

### GitHub Actions

後述。


### 実行頻度について

`fetcher`がデフォルトで利用する`ctlogs.dev`は、APIキーなしの匿名アクセスの場合1日200回までの呼び出し制限がある。1時間に1回の実行の場合、8ドメインの監視で192回/日でほぼ上限に達する。ひとつのドメイン名で多数の証明書が発行されている場合、ページネーションされて複数回のAPI呼び出しが必要になることがあり、その場合は1時間ごとに8ドメインでも上限を越える可能性がある。有料/無料のAPIキーを取得・設定することで制限を緩和できる。[詳細](https://api.ctlogs.dev/#auth)。

また、`CTWATCH_FETCHER=certspotter` に設定してSSLMate [Cert Spotter API ](https://sslmate.com/help/reference/ct_search_api_v1)を使う場合も、APIキーなしの問い合わせには上限が設定されていると思われる(具体的な上限は公開されていない)。こちらも有料/無料のAPIキーで上限を緩和できる。無料APIキーで1時間あたり10回(=10ドメイン)まで(full-domain queries)。[詳細](https://sslmate.com/pricing/ct_search_api)。

## ユースケースごとの設定例

いずれの場合も`policy.py`を記述しておく。

### ローカルで監視し、RSSリーダーに通知する

環境変数の設定は不要(すべてデフォルトのまま)。初回実行で既存証明書のエントリが入った`ctwatch.atom`が作成される。生成されたAtomファイルをwebサーバにデプロイする必要がある。

```sh
#!/bin/sh
python3 ctwatch.py "$@"
# 生成されたAtomファイルをwebサーバにデプロイ(環境に応じて書き換える)
scp ctwatch.atom webserver:/path/to/atom/
```

`ctwatch.atom`のURLをRSSリーダーで購読すればよい。

### ローカルで監視し、slackに通知する

事前にslack側でincoming webhookを受け取れるように設定し、通知先URLを発行しておく([参考](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/))。

```sh
#!/bin/sh
export CTWATCH_NOTIFIER=slack-webhook
export CTWATCH_SLACK_WEBHOOK_URL='https://hooks.slack.com/services/...'
python3 ctwatch.py "$@"
```

初回実行時は各ドメインの既存証明書が通知される（`export CTWATCH_NOTIFY_BASELINE=false` で抑制可能）。

この場合、`chmod 700 ctwatch.sh`して他人からの読み取り権限を落としておくべし(URLがバレると赤の他人がslackにメッセージを送信できてしまうので)。

### ローカルで監視し、GitHubでissueを更新する

事前に `gh auth login`で認証トークンをローカルに保存しておく。

```sh
#!/bin/sh
export CTWATCH_NOTIFIER=github-issue
export CTWATCH_REPO=OWNER/REPO
python3 ctwatch.py "$@"
```

さらに、issueが更新されたことを通知する設定をしておくとよい。

#### メールやスマホアプリで通知

[公式ドキュメント参照](https://docs.github.com/ja/subscriptions-and-notifications/get-started/configuring-notifications)。

#### slackで通知

githubの公式slack bot を通知先チャンネルに招待し、リポジトリをsubscribeする。

```
/invite @github
/github subscribe OWNER/REPO issues comments:"#ctwatch-alerts" +label:"ctwatch"
```

- `issues` … issue作成時のカードを出す（コメントのスレッドの親になる）
- `comments` … issueコメントを通知
- `comments:"#ctwatch-alerts"` … スレッドだけでなくチャンネルにもブロードキャスト
- `+label:"ctwatch"` … `ctwatch`ラベルのissueだけに限定

`/github subscribe list features` で反映を確認。

[参考](https://docs.github.com/ja/integrations/how-tos/slack)

#### AIエージェントで通知

1. お手元のMuseくん(あるいはその他の常駐型AIエージェント)をgithubと連携する
2. 「作成したリポジトリのissueが更新されてたら教えて」とお願いする

詳しい方法はMuseくんに聞けば教えてくれるはず。

### GitHub Actionsで動かす(サーバレス監視)

1. 監視用のリポジトリを作成する
2. `policy.py`と`.github/workflows/ctwatch.yml`をcommit、pushする
    - `policy.py`は前述の形式で監視ポリシーを記述して作成
    - `ctwatch.yml`はこのリポジトリ(`chigumaya/ctwatch`)に含まれるものを自分の環境にあわせて修正
    - `ctwatch.py`や`ctwatchlib/`などのスクリプト類は実行時に取得されるので不要、`ctwatch.sh`も不要

`ctwatch.yml`の 修正ポイントは以下のとおり。

#### 実行スクリプトの取得元

```yaml
      - name: Checkout ctwatch
        uses: actions/checkout@v4
        with:
          repository: chigumaya/ctwatch
          ref: v0.1
          path: ctwatch
```

スクリプトを取得するリポジトリを`repository:`で、タグやコミットSHAを`ref:`で指定する。

この例のままだと `chigumaya/ctwatch` にバグ修正があったり機能追加があったりしても追従しないので適宜更新する必要がある。`ref: main`にすると最新のものに自動で追従するが、意図しないタイミングで更新されることがあるので注意すること。

#### 通知設定

```yaml
      - name: Run ctwatch
        working-directory: monitor
        env:
          GH_TOKEN: ${{ github.token }}
          CTWATCH_REPO: ${{ github.repository }}
          CTWATCH_STORAGE: github-artifacts
          CTWATCH_NOTIFIER: github-issue
          CTWATCH_TEST_NOTIFY: ${{ inputs.test_notify }}
        run: python3 ../ctwatch/ctwatch.py
```

github issueではなくslackに通知を飛ばす場合は、

```diff
-          CTWATCH_NOTIFIER: github-issue
+          CTWATCH_NOTIFIER: slack-webhook
+          CTWATCH_SLACK_WEBHOOK_URL: ${{ secrets.SLACK_WEBHOOK_URL }}
```
のように修正し、Settings → Secrets and variables → Actions → New repository secret で `SLACK_WEBHOOK_URL` を設定する。

初回実行時は各ドメインの既存証明書が通知される。`CTWATCH_NOTIFY_BASELINE: "false"` を追加すると、初回実行時の通知は抑制され、更新が検知されたときにはじめて通知される。

`atom-feed`は対応していない。

#### スケジュール実行

以下のコメント部分を有効にすると、定時実行もgithub actions内で完結する。

```yaml
on:
#  schedule:
#    - cron: '50 * * * *'
```

しかし、現在github actionsのスケジュール実行は指定時刻に起動しないことが常態化しているので、起動だけはローカルのcronから`gh workflow run`で呼び出すほうが確実。

```cron
50 * * * * cd /path/to/monitor-repo && gh workflow run ctwatch.yml
```

systemd timerを使う場合は`OnCalendar=*-*-* *:50:00`と`ExecStart=/usr/bin/gh workflow run ctwatch.yml`を設定する。

メモ:
- 以下の理由により、privateリポジトリを推奨
  - publicリポジトリは60日間動きがないとスケジュール実行が自動停止する([参考](https://docs.github.com/ja/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule))
  - publicだと第三者にissueが更新されて無用な通知が発生する可能性がある
- `ctwatch.yml`を変更していない場合、artifactの保存期間は90日
  - この期間が過ぎると状態が削除され、次は初回実行と同じ扱いになる
  - 変更する場合は`retention-days:`で設定

### Muse Secure VMで動かす

以下のテキストをmuseにプロンプトとして与える。監視対象ドメインは適宜修正すること。

```text
ctlog監視ツール ctwatch（https://github.com/chigumaya/ctwatch ）を、
あなたのVM内で定期実行して、新規証明書を検出したらこのチャットに
通知するように設定してください。

監視対象ドメイン:
- example.com
- example.net

構成:
1. 公開リポジトリ chigumaya/ctwatch をワークスペース内にcloneする
2. 監視対象ドメインと証明書ポリシーを書いた policy.py と、状態ファイル
   state/certs.json をワークスペース内に置く
3. hook（ポーリングスクリプト）で30分おきに ctwatch.py を実行する。
   環境変数は CTWATCH_NOTIFIER=null（何もしないnotifier）、
   CTWATCH_NOTIFY_BASELINE=false、CTWATCH_POLICY_FILE と
   CTWATCH_STATE_FILE で上記ファイルを指定する
4. hookは実行前後の state/certs.json の証明書ID集合を比較し、
   増えた証明書があればその詳細（ドメイン、SAN、issuer、
   有効期間、鍵アルゴリズム、https://ctlogs.dev/cert/<id> への
   リンク、状態に保存された policy_violations の有無と内容）を
   チャットに通知する。policy_violations が空でなければ
   ポリシー違反であることも明記する。増えていなければ無言で終わる
   （エージェントを起こさない）
5. 差分は「前回stateに存在したドメイン」についてだけ取る。
   初回実行や監視ドメイン追加直後はベースラインとして通知しない
6. ctwatchの実行が失敗しても差分確認とスナップショット更新は行い、
   連続6回失敗したら監視が止まっている可能性がある旨を通知する

注意:
- 証明書取得API（api.ctlogs.dev）には匿名で200リクエスト/日の
  上限がある。リクエスト数は「ドメイン数 × 1日の実行回数」なので、
  実行間隔は上限に余裕を持って決めること（2ドメインなら30分おきで
  約96/日）。ドメインが多い場合は間隔を延ばすこと
- リポジトリ自体は変更・コミットしないこと
- 設定後、ベースラインの件数と、通常ポーリングで通知が出ないことを
  確認して報告すること。通知経路のテストをする場合は、既存証明書を
  意図的に検出させる方法でよいが、テストであることを明示すること
```

このプロンプトはMuse固有のアーキテクチャ(hookや永続ワークスペースなど)を前提にしているので、他のAIエージェントにそのまま与えても「そんなしくみはない」と怒られたり、おかしな動作をするような設定をするかもしれない。追加プロンプトとして以下の2点を与えると適切に動作する可能性が高まると思われる。

- hookが使えない場合は定時タスクで代替して適切な間隔で実行すること
- stateが実行をまたいで保持されるのを確認すること


## 通知テスト

状態を変更せず、ダミーの証明書で通知だけを確認できる。

```console
# Atom フィード（カレントディレクトリの ctwatch.atom にテストエントリが追加される）
% CTWATCH_TEST_NOTIFY=true python3 ctwatch.py

# GitHub Issue
% CTWATCH_REPO=OWNER/REPO CTWATCH_NOTIFIER=github-issue CTWATCH_TEST_NOTIFY=true python3 ctwatch.py

# Slack
% CTWATCH_NOTIFIER=slack-webhook CTWATCH_SLACK_WEBHOOK_URL='https://...' \
  CTWATCH_TEST_NOTIFY=true python3 ctwatch.py
```

GitHub Actions の場合は Actions → `ctlog watch` → Run workflow → `test_notify` にチェックを入れて実行する。

- Atom フィードの場合は `ctwatch-notify-test.invalid` のテストエントリが追加される
- GitHub Issue の場合は `[ctwatch] ctwatch-notify-test.invalid` の issue が作成され、`test-notify-...` のコメントが付く
- Slack webhook の場合はダミーメッセージが投稿される
- 確認後、テスト用の issue やフィード内のテストエントリは削除してよい

## 内部仕様
### プラグインの追加方法

`ctwatchlib/{fetchers,storages,notifiers}/` に Python モジュールを追加し、環境変数で指定する。プラグイン名のハイフンはアンダースコアに変換されてモジュール名になる（例: `my-notifier` → `notifiers/my_notifier.py`）。

共通の設定オブジェクトは `ctwatchlib.config.Config`、エラーは `ctwatchlib.errors.CtwatchError` 系を使う。

#### fetcher

```python
def fetch_domain_certs(domain, config):
    """domain の証明書を {"<cert id>": {id, match, matches, not_before,
    not_after, serial_hex, issuer, key_algo, san_count, url(任意)}, ...} で返す。
    失敗時は CtwatchError を送出する。url が空なら通知にリンクを載せない。"""
```

#### storage

```python
def restore(config):
    """実行開始時に前回の状態を config.state_file へ復元する。"""

def save(config):
    """状態保存の永続化フック。ファイル書き込みは本体が行う。
    外部保存先へ同期したい場合だけ実装すればよい。"""
```

`localfile` は両方とも何もしない（状態ファイルを直接読み書きするため）。`github-artifacts` は `restore` のみ実装している。

#### notifier

```python
def notify_domain(domain, new_certs, config):
    """domain の新規証明書リスト new_certs を通知する。
    ポリシー設定がある場合、各証明書 dict のコピーに
    policy_violations（違反オブジェクトのリスト、適合なら空リスト）が付く。
    要素は {"code": ...} 形式のオブジェクトなので、表示用の日本語文言は
    ctwatchlib.policy.format_violation で変換すること。
    失敗時は CtwatchError を送出する。"""

def notify_failure(domain, error, config):  # 任意
    """fetcher の取得失敗を通知する。
    失敗時は CtwatchError を送出する。"""

def notify_recovery(domain, config):  # 任意
    """取得失敗からの回復を通知する。
    失敗時は CtwatchError を送出する。"""

def prepare(config):  # 任意
    """実行開始時に通知先を初期化する（例: atom-feed の空フィード作成）。
    失敗時は CtwatchError を送出する。"""
```

複数の通知先を同時に使いたい場合は、`notifiers/multi_notify.py` のようなプラグインを作り、設定された複数の notifier を順番に呼ぶようにすればよい。

GitLab に対応する場合も、`notifiers/gitlab_issue.py` や `storages/gitlab_artifacts.py` を追加して環境変数で選ぶだけでよく、既存プラグインの変更は不要。

### 状態管理

`state/certs.json` の形式:

```json
{
  "domains": {
    "example.com": {
      "checked_at": "2026-01-01T00:00:00Z",
      "certs": {
        "cert-id": { "...": "証明書情報" }
      }
    },
    "failed.example.com": {
      "fetch_error": {
        "message": "HTTP 500 ...",
        "since": "2026-01-02T00:00:00Z",
        "notified": true
      }
    }
  }
}
```

- 初回に見つけたドメインはベースラインとして記録する。`CTWATCH_NOTIFY_BASELINE=true`（デフォルト）なら既存証明書を1回通知し、`false` なら通知しない（証明書が0件のときは通知しない）
- 2回目以降は証明書 `id` の集合を比較し、新しい `id` だけを通知する
- 状態には過去に確認した証明書を保持するため、API が一時的に不完全な結果を返しても既知の証明書が再通知されることはない
- API から返されなくなった証明書は、有効期限切れから90日後に状態から削除される（API から返されている証明書は期限切れでも保持する）
- 通知に成功したドメインから順に状態を保存するため、途中で失敗しても通知済みのドメインは次回重複通知されない
- ポリシー設定ドメインで判定した新規証明書には、検知時の判定結果 `policy_violations` も状態に保存される。`null` notifier と組み合わせて、状態ファイルの差分を読むフックなどから利用できる。判定結果は検知時点のもので、ポリシー変更後も再計算しない
- `github-artifacts` の保持期間はワークフローの `retention-days: 90`。90 日以上実行されないと状態が消え、ベースラインから再開する

### 証明書ポリシー判定

- `policy.py` は起動時に `ctwatchlib/policy.py` で構文・型・キーを検証し、不正なら取得や通知の前にエラー終了する
- `CTWATCH_TEST_NOTIFY=true` の通知テストでは `policy.py` の読み込み・検証は行わない（`policy.py` がなくても実行できる）
- 判定対象は新規に検知した証明書（初回のベースライン通知を含む）だけ。状態に保存済みの証明書はポリシーを変更しても再判定・再通知しない
- `CTWATCH_NOTIFY_BASELINE=false` の場合、初回の既存証明書は通知もポリシー判定もされず、状態に記録されるだけになる
- ポリシーが設定されたドメイン（`issuers` / `sans` のいずれか、または `allow_certificates: false`）で判定した新規証明書には、通知用の証明書 dict のコピーと状態に保存する証明書の両方に `policy_violations` を付ける。適合なら空リスト
- `policy_violations` の要素は以下の構造化オブジェクト（自然言語は入れない）
  - `{"code": "certificates_not_allowed"}`: `allow_certificates: false` による違反
  - `{"code": "issuer_not_allowed"}`: issuer が許可されていない
  - `{"code": "san_not_allowed", "san": "<SAN>"}`: 監視対象ドメイン配下にあるが許可されていない SAN
  - `{"code": "no_domain_san"}`: 監視対象ドメイン配下の SAN がない
- `allow_certificates: false` はそのドメインの証明書をすべて違反とする
- `issuers` は完全一致、`sans` は監視対象ドメイン配下の SAN と完全一致。`sans` を設定して監視対象ドメイン配下の SAN が1つもない場合も違反
- ポリシーに適合しても違反しても新規証明書は必ず通知し、notifier が判定結果（「ポリシー: 適合」または違反理由）を表示する。通知表示では `code` を日本語に整形し、状態ファイルには `code` のまま保存する
- `-v` 指定時はドメインごとに新規証明書件数と違反件数(ポリシー設定時のみ)をログ出力する

### 証明書取得失敗・回復の通知

- `fetcher` がドメインの取得に失敗したとき、`fetch_error` を状態に保存する
- 失敗通知は障害の初回のみ。設定した notifier の `notify_failure` で1回通知し、失敗が続く間は stderr のログだけで再通知しない
- 取得に成功したら `fetch_error` を消し、失敗を通知済みだった場合は `notify_recovery` で回復を1回通知する
- 失敗通知の送信自体に失敗した場合は `notified: false` のまま残し、次回の失敗時に再試行する。元の取得エラーは隠さず終了コード1になる
- 通知先が `notify_failure` を実装していない場合は警告、`notify_recovery` を実装していない場合は無視される
- 対象は `fetcher` の取得失敗のみで、notifier や storage の失敗は失敗通知の対象外
- GitHub Issue への失敗・回復通知は、証明書用のドメイン issue とは別に `[ctwatch] fetch errors` issue を1つ作成してコメントする
- Atom フィードには失敗・回復それぞれのエントリを追記する

### Atom フィード通知のしくみ

- 出力先は `CTWATCH_FEED_FILE`（デフォルトはカレントディレクトリの `ctwatch.atom`）
- Atom 1.0 形式。新しい証明書1つにつき1エントリを追記する
- 実行開始時に `ctwatch.atom` がなければ、エントリ0件の有効な Atom フィードを作成する（証明書が0件でも URL を購読できる）
- 初回実行時は既存証明書がベースラインとしてエントリ出力される（`CTWATCH_NOTIFY_BASELINE=false` の場合はエントリを追加しない）
- エントリ ID は `urn:ctwatch:cert:{domain}:{cert_id}`。同じドメイン・同じ証明書のエントリは重複追加しない
- ポリシー違反が検知された場合、タイトルに「（ポリシー違反）」を付け、summary に判定結果と違反理由を表示する
- 新しいエントリを先頭に追加し、`CTWATCH_FEED_MAX_ENTRIES` を超えた古いエントリから削除する
- 既存のフィードが壊れている場合は警告ログを出して新しいフィードで置き換える
- フィードの Web サーバへの配置や配信設定はスクリプトでは行わないので、必要に応じて cron やデプロイスクリプトを用意する
- フィードは通知の出力であり、監視状態（`state/certs.json`）とは別物。フィードを消しても既知の証明書は再通知されない

### GitHub Issue 通知のしくみ

- `ctwatch` ラベルを自動作成して使う（`CTWATCH_ISSUE_LABEL` で変更可能）
- ドメインごとに issue を1つ作成し、本文の `<!-- ctwatch-domain: example.com -->` で対応付ける
- 2回目以降は同じ issue にコメントを追記する
- 手動で close された issue は reopen してから追記する
- 同じドメインの issue が複数見つかった場合は、最小番号の issue を使い警告ログを出す（削除はしない）
- 取得失敗・回復の通知は同じラベルの `[ctwatch] fetch errors` issue にまとめてコメントする
- ポリシー設定があるドメインでは、コメントにポリシー判定（適合 / 違反理由）を追記する
- `policy.py` から外したドメインの issue はそのまま残る

issue の更新を Slack / メール / GitHub アプリで受け取るには、GitHub 側の通知設定や公式 Slack 連携など一般的な方法が使える。スクリプトから直接 Slack 等へ通知したい場合は `slack-webhook` など別の notifier を使う。

## テスト

```sh
python3 -m unittest discover -s tests -v
```

`tests/mock_server.py` が ctlogs.dev API・Cert Spotter API・GitHub API・Slack webhook を模擬する。標準ライブラリのみで動作する。

## ライセンス

MIT
