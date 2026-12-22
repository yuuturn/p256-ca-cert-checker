# P-256 CA Certificate Checker

ホスト名を入力して、HTTPS 443番でサーバーが提示する証明書チェーンに ECDSA P-256 の CA 公開鍵が含まれているか確認する Cloudflare Workers サイトです。Hono を Worker/API に、Vite+ を開発・テスト・ビルドのツールチェーンに使用します。

## 着想元

このチェッカーは、以下の Qiita 記事に着想を得ています。

- [2027年3月に主要ブラウザで警告になる前に証明書チェーンのP-256 CAを確認する - Qiita](https://qiita.com/belgianbeer/items/ba670ef591090475b33b)（belgianbeer）

## 検査方法

Cloudflare Worker の標準 `fetch()` では接続先のTLS証明書チェーンを読めないため、`cloudflare:sockets` でTCPソケットを開き、最小限のTLSクライアントで Certificate メッセージを取得します。TLS 1.2 は平文の Certificate メッセージを解析し、TLS 1.3 は一時P-256 ECDH key_shareからハンドシェイク鍵を導出して、暗号化された Certificate メッセージを復号します。フレーミングとTLS処理の参考: [chek-certificate-secom-revoke](https://github.com/yuuturn/chek-certificate-secom-revoke)。

各DER証明書を Workers の `node:crypto` `X509Certificate` で読み、CA拡張と**公開鍵**のアルゴリズム・曲線を確認します。ECDSA と `prime256v1` / `secp256r1` / `P-256` の組合せを P-256 CA 鍵として判定します。署名アルゴリズムやTLS 1.3の一時key_shareだけからCA鍵の曲線を推定しません。

## 結果の読み方と制約

- **ECDSA P-256 のCA鍵を検出** — サーバーが提示したCA:TRUEの証明書の公開鍵がP-256です。提示された証明書をCA:TRUEかどうかで分類しており、実際の信頼経路に含まれることは検証していません。
- **P-256ルートCAの可能性** — サーバーが通常送らないルートについて、最上位提示証明書の issuer を既知のP-256ルート候補名と照合しました。照合はCN/O（GlobalSign候補はOUも）の限定リストに対する文字列一致だけで、証明書のフィンガープリント、DN全体、署名、実際の証明書パスは検証していません。
- **提示されたCA証明書では未検出** — 提示されたCA証明書ではP-256を確認しませんでした。ルートが省略されることがあるため、陰性結果は安全性やブラウザでの信頼を保証しません。
- **CA証明書を確認できません** — チェーンが不足しているなど、CA鍵を判定できませんでした。

このプローブは証明書を取得するところで終了します。サーバーの `CertificateVerify` / Finished、証明書署名、ホスト名、信頼経路、OCSP/CRL、各ブラウザのルートストアは検証しません。また、通常のサーバー証明書（CA:FALSE）のP-256鍵は判定対象外ですが、CA:TRUEの証明書はチェーン中の位置に関わらずCA鍵として扱います。ブラウザの最終的な信頼判断の代替ではありません。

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

`pnpm dev` は Vite+ と Cloudflare Vite plugin で Workers ランタイム上の開発サーバーを起動します。`pnpm deploy` は Cloudflareへデプロイしますが、この作業では実行していません。デプロイする場合はCloudflareのアカウント・認証情報が必要です。公開前に上記のレート制限設定も行ってください。

TLS統合テストの証明書と秘密鍵はテスト専用のローカル生成fixtureです。実在するCAや公開証明書とは無関係で、`leaf-p256.key` はテスト以外に再利用しないでください。

## ブラウザ各社の案内

- [Google Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/) — Chrome Root Store に連なるチェーンが対象です。ローカルで信頼されたプライベートPKIは対象外と告知されています。
- [Microsoft Edge](https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/) — 公開信頼チェーンのCA鍵についての案内です。
- [Apple Root Program Policy §1.7.1](https://github.com/apple/apple-root-program/blob/main/policy.md) — CA証明書のECDSA P-256鍵の要件を記載しています。
- [Mozilla dev-security-policy](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c?pli=1) — Firefoxの公開信頼チェーンに関する案内です。

適用範囲や実際の信頼判断はブラウザおよびルートプログラムにより異なります。最新の公式案内を確認してください。

## Git運用

変更は `main` から作業ブランチを切って行い、Conventional Commits でコミットします。`main` へ直接 push せず、作業ブランチから Pull Request 経由で取り込みます。
