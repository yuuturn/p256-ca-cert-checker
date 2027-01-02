# AGENTS.md

## 言語

- ユーザーとのやり取りは日本語で行う。
- コード、コメント、コミットメッセージは英語で書いてよい。

## プロジェクト

`p256-ca-cert-checker` は、HTTPS接続で提示されたTLS証明書チェーンを調べ、CA証明書の公開鍵が ECDSA P-256 (secp256r1) かどうかを判定するCloudflare Workersサイトです。

- GitHub: https://github.com/yuuturn/p256-ca-cert-checker
- 公開URL: https://p256-ca-cert-checker.yfujii.net/（カスタムドメイン）
- 予備URL: https://p256-ca-cert-checker.yuuturn5.workers.dev
- スタック: Hono 5 / Vite+ 1.11.1 / Cloudflare Vite plugin 2.2.3 / `cf` 1.3.0 / TypeScript 7.1.2
- 実行環境: Node.js 26.15.1（`.node-version`）、pnpm 12.15.0（`package.json` の `packageManager`）
- 着想元: [Qiita記事](https://qiita.com/belgianbeer/items/ba670ef591090475b33b) と [belgianbeer/check-p256-ca](https://github.com/belgianbeer/check-p256-ca)

## コマンド

```sh
pnpm install
pnpm run check:biome
pnpm dev
pnpm test
pnpm typecheck
pnpm run check
pnpm build
pnpm run deploy:dry-run
```

- `pnpm run check` はBiomeによるチェックと `pnpm run typecheck`（Workers型定義の生成と `tsc --noEmit`）を実行する。
- `pnpm run check:biome` はBiomeのlint・formatを検査する。`pnpm run lint` はlintのみ、`pnpm run fmt` はformatの書き込みを行う。生成済みのルートCAストアとpnpmロックファイルはBiomeの対象外。
- `pnpm install` 時にlefthookがGit hookを設定する。未設定の場合は `pnpm exec lefthook install` を実行する。pre-commitではステージ済みのパスを対象とするBiomeのlint・formatチェックと、Vitestの全テストを実行する。フックは自動修正や再ステージを行わない。
- GitHub ActionsのCIは `main` 向けのPull Requestと `main` へのpushでリポジトリ全体のBiomeチェック、テスト、typecheck、buildを実行する。CIからのデプロイは行わない。
- `pnpm dev` は Vite+ と Cloudflare Vite plugin で Workers ランタイム上の開発サーバーを起動する。
- `pnpm test` は Vite+ に同梱のVitestを使う。HOMEが書き込み不可のサンドボックスでは Cloudflare Vite plugin の dev-registry 作成に失敗することがあるため、その場合は書き込み可能な一時ディレクトリを `HOME` に設定して実行する。
- `pnpm build` は `.cloudflare/output/v1/workers/default/bundle/index.js` を生成する。
- 通常のデプロイは `main` へのマージを契機に Cloudflare Workers Builds が行う（Build: `npx cf build`、Deploy: `npx cf deploy --prebuilt`）。`pnpm deploy` は Cloudflare への手動デプロイ用で、実行には Cloudflare のアカウント・認証情報が必要。通常は自動デプロイを使い、手動実行前に本当に必要かを確認する。
- ルートCAストアの更新: `node scripts/generate-root-ca-store.mjs`（引数なしで https://curl.se/ca/cacert.pem を取得。手元のバンドルを使う場合はパスを渡す）。生成された `src/shared/root-ca-store.json` はコミットし、手で編集しない。

## アーキテクチャ

- `src/worker/index.ts`: Workerのエントリーポイント。`connectCloudflareSocket` を `createApp` に注入する。
- `src/worker/app.ts`: Honoアプリ。`/`、`/favicon.svg`、`/app.js`、`/api/health`、`/api/check` と入力検証・本文サイズ制限・セキュリティヘッダー（CSPを含む）を提供する。
- `src/worker/check-core.ts`: ホスト名検証、TLSプローブ、エラー応答への変換。
- `src/worker/tls/client.ts`: `cloudflare:sockets` 上で最小限のTLS 1.2/1.3クライアントを実装し、Certificateメッセージを取得する。
- `src/worker/certificate-analysis.ts`: `node:crypto` の `X509Certificate` で証明書を解析し、CA証明書のP-256鍵、ルートCA照合、署名検証、判定と注記を組み立てる。
- `src/shared/root-ca-lookup.ts`: 同梱ルートCAストアのDNインデックスと照合。
- `src/shared/root-ca-store.json`: Mozilla CA bundle（2026-12-03時点、113ルート）から生成したルートCAストア。
- `src/shared/dn.ts`: Distinguished Nameの解析・正規化。OIDと属性名の表記差を吸収する。
- `src/shared/types.ts`: APIの入出力型、判定（verdict）と理由（reason）。
- `src/worker/page.ts`: ページHTMLとスタイル。
- `src/worker/favicon.ts`: チェックボックス型のSVG favicon。
- `src/worker/client.ts`: ブラウザ側スクリプト。結果は `textContent` で描画する。
- `tests/checker.test.ts` / `tests/fixtures/`: ローカルTLSサーバーを使う結合テストとテスト専用fixture。

## 判定ロジック

- サーバーが提示した `CA:TRUE` 証明書の公開鍵が ECDSA `prime256v1` / `secp256r1` なら `p256-ca-detected`。
- ルートCAが省略されている場合は、最上位CA証明書の発行者DNを同梱ルートCAストアと照合し、最上位CA証明書の署名をルートCAの公開鍵で検証する。
- 最上位にルートCAのクロス署名版が提示されている場合は、ストアのルートCAとsubject・公開鍵が一致するかで確認する。
- 確認したルートCAの鍵がP-256なら `p256-root-detected`、P-384/P-521/RSAなどならP-256なし。
- 提示されたCA証明書にP-256がなく、ルートCAも確認できない場合は `root-check-needed`。CA:TRUEの証明書がなくルートCAも確認できない場合は `incomplete-chain`。
- サーバー証明書（leaf、CA:FALSE）のP-256鍵はCA判定に含めない。`leafUsesP256` として参考情報のみ返す。
- 判定を変更するときは、少なくとも `src/shared/types.ts`、`src/worker/certificate-analysis.ts`、`src/worker/client.ts`、`src/worker/page.ts`、README、テストを同じPRで更新する。
- ルートCAの確認はMozilla CA bundleのスナップショットに基づく。各ブラウザ固有のルートストア照合や、提示チェーン全体の信頼パス構築ではないため、READMEやUIで「ブラウザでの信頼を保証する」と書かない。

## 制約

- TLS 1.2 / TLS 1.3 に対応するが、鍵交換グループはP-256のみ。TLS 1.3のHelloRetryRequestやP-256以外のkey_shareには未対応。
- 接続先は公開FQDNのTCPポート（1〜65535、省略時は443番）。`https://` / `http://` プレフィックスと `:port` 指定を許可する（`https://github.com/`、`github.com:8080` など）。IPアドレス、ローカル向けホスト名、パス・クエリ、範囲外ポートは拒否する。SNIにはホスト名のみを送る。
- Cloudflare Workersのoutbound TCP制限により、Cloudflareでプロキシされたホストは本番で検査できない場合がある（`www.example.com` はその代表例）。UIの入力例には本番で検査できるホストを使う。
- サーバーの `CertificateVerify` / Finished、ホスト名検証、提示チェーン全体の署名検証、OCSP/CRL、各ブラウザ固有のルートストア照合は行わない。
- 入力したホスト名を第三者の検査APIへ送信しない。
- レート制限はアプリ自体に実装されていない。公開時の保護にはCloudflareのRate limiting rulesやWorkers Rate Limiting bindingが必要である。
- ローカル開発サーバー（Miniflare/workerd）は本番環境と同じ宛先制限を保証しない。外部に公開しない。
- TLS統合テストの証明書と秘密鍵はテスト専用のローカル生成fixture。実在するCAや公開証明書とは無関係で、`tests/fixtures/leaf-p256.key` はテスト以外に再利用しない。
- CloudflareのAPIトークン、OAuth認証情報、秘密鍵などをリポジトリへコミットしない。

## ブランチ戦略

- `main` への直接 commit/push は禁止。変更は必ず作業ブランチで行い、Pull Request 経由で取り込む。
- ブランチ名は `<type>/<description>` とする（`feat/`、`fix/`、`docs/`、`refactor/`、`style/`、`test/`、`chore/`）。
- コミットメッセージは Conventional Commits 形式（例: `feat: add root CA verification`、`fix: use reachable example host`、`docs: add AGENTS.md`）。
- Pull Request は `gh pr create` で作成する。**マージはユーザーが行う**。エージェントはPRをマージしたり、`main` へ直接pushしたりしない。
- `main` へマージされると Cloudflare Workers Builds が自動ビルド・デプロイする。デプロイ後の確認を求められた場合は、https://p256-ca-cert-checker.yfujii.net/ と https://p256-ca-cert-checker.yuuturn5.workers.dev の両方を確認する。

## 注意事項

- UIの結果表示はXSSを避けるため `textContent` を使う。CSPの `script-src 'self'` を緩めない。
- UIの囲い（カード、入力欄、ボタン、バッジ、出典カード等）は角丸にしない（`border-radius` は0）。
- 入力ホスト名・ポートの検証を socket 接続前に行う。公開FQDNとポート1〜65535の制約を外さない。
- `src/shared/root-ca-store.json` を更新した場合は、スナップショット日付とルート数をREADMEに反映し、テストを実行する。
- OGP画像（`src/worker/ogp-image.png`）は `node scripts/generate-ogp.mjs` で再生成する。Slackの正方形切り抜きで文字が欠けないよう中央の安全領域（x=346〜854）を守り、入力例のドメイン名などを画像に直接入れない。デザインを差し替えた場合はXのURLキャッシュ対策として配信パスも新しくし（例: `/ogp-v2.png` → `/ogp-v3.png`）、`src/worker/app.ts`・`src/worker/page.ts`・テストを更新する。旧パスでも同じ最新画像を返し続ける。
- README.md はプロジェクトと実装の説明、AGENTS.md は開発・テスト・デプロイ・Git運用など開発者向け情報を置く。挙動を変えたらREADMEも更新する。
