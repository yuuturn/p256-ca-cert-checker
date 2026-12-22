# P-256 CA Certificate Checker

ホスト名を入力して、HTTPS 443番でサーバーが提示する証明書チェーンに ECDSA P-256 の CA 公開鍵が含まれているか確認する Cloudflare Workers サイトです。Hono を Worker/API に、Vite+ を開発・テスト・ビルドのツールチェーンに使用します。

## 着想元

このチェッカーは、以下の Qiita 記事に着想を得ています。

- [2027年3月に主要ブラウザで警告になる前に証明書チェーンのP-256 CAを確認する - Qiita](https://qiita.com/belgianbeer/items/ba670ef591090475b33b)（belgianbeer）
- [belgianbeer/check-p256-ca](https://github.com/belgianbeer/check-p256-ca) — opensslとローカルのCAバンドルで証明書チェーンを確認するPOSIX sh実装

## 検査方法

Cloudflare Worker の標準 `fetch()` では接続先のTLS証明書チェーンを読めないため、`cloudflare:sockets` でTCPソケットを開き、最小限のTLSクライアントで Certificate メッセージを取得します。TLS 1.2 は平文の Certificate メッセージを解析し、TLS 1.3 は一時P-256 ECDH key_shareからハンドシェイク鍵を導出して、暗号化された Certificate メッセージを復号します。フレーミングとTLS処理の参考: [chek-certificate-secom-revoke](https://github.com/yuuturn/chek-certificate-secom-revoke)。

各DER証明書を Workers の `node:crypto` `X509Certificate` で読み、CA拡張と**公開鍵**のアルゴリズム・曲線を確認します。ECDSA と `prime256v1` / `secp256r1` / `P-256` の組合せを P-256 CA 鍵として判定します。署名アルゴリズムやTLS 1.3の一時key_shareだけからCA鍵の曲線を推定しません。

ルートCAがサーバーから提示されない場合は、最上位CA証明書の発行者DNを同梱の公開ルートCAストアと照合し、最上位CA証明書の署名をルートCAの公開鍵で検証します。最上位にルートCAのクロス署名版が提示されている場合は、同梱のルートCAとsubject・公開鍵が一致するかを確認します。照合したルートCAの公開鍵がP-256なら検出、P-384/P-521/RSAなどならP-256なしと判定します。ストアにない、または確認できない場合は「ルートCAを確認できません」として、P-256かどうかを断定しません。

## ルートCAストア

サーバーがルートCAを提示しない場合やクロス署名版を提示する場合の照合に使うため、[curl.se が配布する Mozilla CA bundle](https://curl.se/docs/caextract.html)（2026-12-03時点の113ルート）から生成したスナップショットを `src/shared/root-ca-store.json` に同梱しています。各ルートのsubjectとPEMを保持し、最上位CA証明書の発行者DN・subjectの照合と署名・公開鍵の検証に使います。

ルートCAストアは `scripts/generate-root-ca-store.mjs` で更新できます。手元のCAバンドルを使う場合は、パスを引数に渡します。

```sh
node scripts/generate-root-ca-store.mjs
node scripts/generate-root-ca-store.mjs /path/to/cacert.pem
```

## 結果の読み方と制約

- **ECDSA P-256 のCA鍵を検出** — サーバーが提示したCA:TRUEの証明書の公開鍵がP-256です。提示された証明書をCA:TRUEかどうかで分類しており、実際の信頼経路に含まれることは検証していません。
- **P-256ルートCAを検出** — サーバーはルートCAを提示していませんが、最上位CA証明書の発行者DNが同梱のルートCAストアのsubjectと一致し、そのルートCAの公開鍵で最上位CA証明書の署名を検証できました。ルートCAの公開鍵がP-256です。ルートCAストアはMozilla CA bundleのスナップショットであり、すべてのブラウザのルートストアを反映したものではありません。
- **ルートCAを確認できません** — 最上位CA証明書の発行者に対応するルートCAがストアにない、または署名を検証できませんでした。P-256ルートCAかどうか判定できないため「要確認」として扱います。
- **P-256 CA鍵は未検出** — 提示されたCA証明書と確認できたルートCAにP-256を確認しませんでした。確認できた範囲の結果であり、信頼パス全体やブラウザでの信頼を保証しません。
- **CA証明書を確認できません** — サーバーがCA:TRUEの証明書を提示せず、ルートCAも確認できませんでした。

このプローブは証明書を取得するところで終了します。サーバーの `CertificateVerify` / Finished、ホスト名、OCSP/CRL、各ブラウザ固有のルートストアは検証しません。証明書の署名は、最上位CA証明書と照合したルートCAの間だけ検証し（クロス署名版はルートCAとのsubject・公開鍵の一致で確認）、提示チェーン全体の署名検証や信頼パス構築は行いません。また、通常のサーバー証明書（CA:FALSE）のP-256鍵は判定対象外ですが、CA:TRUEの証明書はチェーン中の位置に関わらずCA鍵として扱います。ブラウザの最終的な信頼判断の代替ではありません。

TLS 1.2 / TLS 1.3 に対応しますが、鍵交換グループは P-256 (secp256r1) のみです。TLS 1.2 でも P-384 や X25519 など P-256 以外だけを選ぶサーバーは検査できません。TLS 1.3 は一時key_shareとして P-256 のみを送り、cipher suiteは AES-GCM/SHA-256 または AES-GCM/SHA-384 に対応します。TLS 1.3 の HelloRetryRequest や未対応cipher suiteのサーバーは検査できません。ハンドシェイクは最大8秒、サーバー提示チェーンは最大10枚、DER証明書ごとに最大32KiB、合計受信256KiBに制限しています。

- 入力は公開FQDNのみです。IPアドレス、ローカル向けホスト名、任意ポート、パスは受け付けず、443番にのみ接続します。FQDNの文字列検査であり、DNS解決後の接続先IPアドレスが公開アドレスかまでは検証しません。Cloudflare公式の [TCP sockets](https://developers.cloudflare.com/workers/runtime-apis/tcp-sockets/) は、Cloudflare IP範囲、localhost、プライベートネットワークIPへの接続を拒否すると記載しています。管理版Workersではこのプラットフォーム制限に依存します。
- CDNやリバースプロキシがTLSを終端する場合、その公開エンドポイントの証明書を調べます。オリジン証明書とは限りません。Cloudflareでプロキシされたホストは、Workerのoutbound TCP制限で検査できない場合があります。
- 入力したホスト名を第三者の検査APIへ送信しません。ブラウザから同一オリジンのWorkerへ送り、Workerが接続します。
- このアプリ自体はレート制限を持ちません。公開前に、Cloudflareの [Rate limiting rules](https://developers.cloudflare.com/waf/rate-limiting-rules/) や [Workers Rate Limiting binding](https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/) などで `/api/check` のレート制限を設定してください。独自ドメインでWAFを使う場合も、`workers.dev` やプレビュー経路が未保護にならないようにしてください。WAFやbindingは厳密な全体上限を保証しないため、必要に応じて認証や追加の制限を検討してください。
- ローカル開発サーバー（Miniflare/workerd）は本番環境と同じ宛先制限を保証しません。外部に公開しないでください。

## ローカル開発

必要なツールは Node.js 26.15.1、pnpm 12.15.0、Vite+ 1.11.1、Cloudflare CLI (`cf`) 1.3.0 です。Nodeのバージョンは `.node-version` に固定しています。

```sh
pnpm install
pnpm dev
```

```sh
pnpm test
pnpm typecheck
pnpm build
pnpm deploy:dry-run
```

`pnpm dev` は Vite+ と Cloudflare Vite plugin で Workers ランタイム上の開発サーバーを起動します。`pnpm deploy` は Cloudflareへデプロイします。デプロイする場合はCloudflareのアカウント・認証情報が必要です。公開前に上記のレート制限設定も行ってください。

TLS統合テストの証明書と秘密鍵はテスト専用のローカル生成fixtureです。実在するCAや公開証明書とは無関係で、`leaf-p256.key` はテスト以外に再利用しないでください。

## ブラウザ各社の案内

- [Google Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/) — Chrome Root Store に連なるチェーンが対象です。ローカルで信頼されたプライベートPKIは対象外と告知されています。
- [Microsoft Edge](https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/) — 公開信頼チェーンのCA鍵についての案内です。
- [Apple Root Program Policy §1.7.1](https://github.com/apple/apple-root-program/blob/main/policy.md) — CA証明書のECDSA P-256鍵の要件を記載しています。
- [Mozilla dev-security-policy](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c?pli=1) — Firefoxの公開信頼チェーンに関する案内です。

適用範囲や実際の信頼判断はブラウザおよびルートプログラムにより異なります。最新の公式案内を確認してください。

## Git運用

変更は `main` から作業ブランチを切って行い、Conventional Commits でコミットします。`main` へ直接 push せず、作業ブランチから Pull Request 経由で取り込みます。
