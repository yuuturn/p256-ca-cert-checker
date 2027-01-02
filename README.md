# P-256 CA Certificate Checker

ホスト名やURLを入力して、指定したポート（省略時は HTTPS 443番）でサーバーが提示する証明書チェーンに ECDSA P-256 の CA 公開鍵が含まれているか確認する Cloudflare Workers サイトです。Hono を Worker/API に、Vite+ を開発・テスト・ビルドのツールチェーンに使用します。

## SNS共有

トップページには、Web UIと同じ配色と太字タイポグラフィで構成した1200×630のOGP画像を設定しています。`og:image`・`twitter:image` では `/ogp-v2.png` として配信し（`/ogp.png` でも同じ画像を返します）、Open GraphとX (Twitter) の大きな画像カードに対応します。

- Slackなどのリンクプレビューは画像の中央を正方形に切り抜いてサムネイル表示するため、文字やタグなどの要素はすべて中央の安全領域（x=346〜854）に収めています。左右の余白には飾りや文字を置かず、背景と細い罫線のみを通しています。
- 特定のドメイン名（入力例など）は画像に含めず、入力例のドメインを変更してもOGP画像の再生成が不要なようにしています。
- OGP画像のソースは `scripts/generate-ogp.mjs` です。変更するときはスクリプトを編集し、次のコマンドで `src/worker/ogp-image.png` を再生成してコミットします（サイズは1200×630のPNGを維持してください）。実行にはImageMagick（`magick`）と Noto Sans CJK・DejaVu Sans/Mono フォントが必要です（フォントパスはスクリプト内の定数を参照）。

  ```sh
  node scripts/generate-ogp.mjs
  ```

- XはページURLと `og:image` の画像URLのそれぞれをキーにカードを長期間（約7日間の報告が多い）キャッシュし、公式のキャッシュ更新ツールもありません。このため同じURLで画像の中身だけを差し替えても古い画像が出続けます。**OGP画像のデザインを変更したときは、クエリではなく新しいパス名（例: `/ogp-v2.png` → `/ogp-v3.png`）を用意して `src/worker/app.ts` と `src/worker/page.ts`（`og:image`・`og:image:secure_url`・`twitter:image`）・テストを更新し、古いパスでも同じ最新画像を返し続ける**ようにしてください。
- 反映後もページURLのキャッシュが残っている間は、`https://p256-ca-cert-checker.yfujii.net/?v=2` のようにページURLへクエリを付けたURLを新規投稿に貼ると、ページ側のキャッシュを回避してすぐに確認できます（既に投稿済みのポストのカードは更新されません）。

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

## 結果の読み方と制約

- **ECDSA P-256 のCA鍵を検出** — サーバーが提示したCA:TRUEの証明書の公開鍵がP-256です。提示された証明書をCA:TRUEかどうかで分類しており、実際の信頼経路に含まれることは検証していません。
- **P-256ルートCAを検出** — サーバーはルートCAを提示していませんが、最上位CA証明書の発行者DNが同梱のルートCAストアのsubjectと一致し、そのルートCAの公開鍵で最上位CA証明書の署名を検証できました。ルートCAの公開鍵がP-256です。ルートCAストアはMozilla CA bundleのスナップショットであり、すべてのブラウザのルートストアを反映したものではありません。
- **ルートCAを確認できません** — 最上位CA証明書の発行者に対応するルートCAがストアにない、または署名を検証できませんでした。P-256ルートCAかどうか判定できないため「要確認」として扱います。
- **P-256 CA鍵は未検出** — 提示されたCA証明書と確認できたルートCAにP-256を確認しませんでした。確認できた範囲の結果であり、信頼パス全体やブラウザでの信頼を保証しません。
- **CA証明書を確認できません** — サーバーがCA:TRUEの証明書を提示せず、ルートCAも確認できませんでした。

このプローブは証明書を取得するところで終了します。サーバーの `CertificateVerify` / Finished、ホスト名、OCSP/CRL、各ブラウザ固有のルートストアは検証しません。証明書の署名は、最上位CA証明書と照合したルートCAの間だけ検証し（クロス署名版はルートCAとのsubject・公開鍵の一致で確認）、提示チェーン全体の署名検証や信頼パス構築は行いません。また、通常のサーバー証明書（CA:FALSE）のP-256鍵は判定対象外ですが、CA:TRUEの証明書はチェーン中の位置に関わらずCA鍵として扱います。ブラウザの最終的な信頼判断の代替ではありません。

TLS 1.2 / TLS 1.3 に対応しますが、鍵交換グループは P-256 (secp256r1) のみです。TLS 1.2 でも P-384 や X25519 など P-256 以外だけを選ぶサーバーは検査できません。TLS 1.3 は一時key_shareとして P-256 のみを送り、cipher suiteは AES-GCM/SHA-256 または AES-GCM/SHA-384 に対応します。TLS 1.3 の HelloRetryRequest や未対応cipher suiteのサーバーは検査できません。ハンドシェイクは最大8秒、サーバー提示チェーンは最大10枚、DER証明書ごとに最大32KiB、合計受信256KiBに制限しています。

- 入力は公開FQDN（FQDNのみ、`https://` などのスキーム付き、`:port` のポート指定付き）を受け付けます。例: `github.com`、`https://github.com/`、`github.com:8443`、`https://github.com:8443`（ルートの `/` のみ許可）。スキームは `https://` と `http://` を受け付け、接続は常にTLSで行います。ポートは1〜65535の整数を指定でき、省略時は443番に接続します。TLSのSNI（Server Name Indication）にはポートを含まないホスト名のみを送ります。
- IPアドレス（IPv4/IPv6）、ローカル向けホスト名、パス・クエリ・フラグメント、ユーザー情報（`user@host`）、1〜65535以外のポートは受け付けず、socket接続前に拒否します。FQDNの文字列検査であり、DNS解決後の接続先IPアドレスが公開アドレスかまでは検証しません。Cloudflare公式の [TCP sockets](https://developers.cloudflare.com/workers/runtime-apis/tcp-sockets/) は、Cloudflare IP範囲、localhost、プライベートネットワークIP、25番（SMTP）ポートへの接続を拒否すると記載しています。管理版Workersではこのプラットフォーム制限に依存します。
- CDNやリバースプロキシがTLSを終端する場合、その公開エンドポイントの証明書を調べます。オリジン証明書とは限りません。Cloudflareでプロキシされたホストは、Workerのoutbound TCP制限で検査できない場合があります。
- 入力したホスト名を第三者の検査APIへ送信しません。ブラウザから同一オリジンのWorkerへ送り、Workerが接続します。
- このアプリ自体はレート制限を持ちません。公開前に、Cloudflareの [Rate limiting rules](https://developers.cloudflare.com/waf/rate-limiting-rules/) や [Workers Rate Limiting binding](https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/) などで `/api/check` のレート制限を設定してください。独自ドメインでWAFを使う場合も、`workers.dev` やプレビュー経路が未保護にならないようにしてください。WAFやbindingは厳密な全体上限を保証しないため、必要に応じて認証や追加の制限を検討してください。

## 政府・標準化機関の案内

- [NSA: USG Follow-Up Joint Statement on Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/)（2026年12月30日） — ODNI、ONCD、NSA、CISA、NISTの共同声明です。DSA、非推奨のDiffie-Hellmanグループ、楕円曲線ペアリング暗号、P-384/P-521以外の素数体楕円曲線（P-256、Ed25519など）を、優先的にPQCへ移行すべき対象として挙げています。P-256やEd25519は「直ちに緩和」の対象ではなく、NSAのCSAとNIST/CISAの指針に従って速やかに移行するよう求めています。
- [NIST CSRC: Cryptographic Algorithm Transition Timelines](https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition)（2026年12月30日） — P-256やEd25519を含む384bit未満の楕円曲線は現在非推奨で、2027年12月31日を過ぎると既存の保護情報の署名検証・鍵再計算を除き許可されません。RSAやP-384以上の楕円曲線などの量子脆弱な公開鍵アルゴリズムは2028年12月31日を過ぎると非推奨、2032年12月31日を過ぎると原則許可されない予定です。
- [CISA: USG Follow-Up Joint Statement on Post Quantum Cryptography](https://www.cisa.gov/news-events/news/usg-follow-joint-statement-post-quantum-cryptography)（2026年12月30日） — CISAも同じ共同声明を掲載しています。P-256やEd25519などのアルゴリズムを、優先的にPQCへ移行すべき対象として挙げています。

## ブラウザ各社の案内

主要ブラウザは、2027年3月15日をめどに、公開信頼チェーンにECDSA P-256のCA鍵を含むTLSサーバー証明書の信頼を停止する予定です。適用範囲は各社で異なります。

- [Google Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/) — 2027年3月15日（00:00 UTC）から、Chrome Root Storeに連なるチェーンでCA証明書（ルート、中間、クロス署名）にECDSA P-256鍵を含むものを信頼停止予定です。Chrome 164以降で適用予定で、ローカルで信頼されたプライベートPKIとリーフ証明書のP-256鍵は対象外です。詳細は[Chrome Root Programの告知](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o)にあります。
- [Microsoft Edge](https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/) — 2027年3月15日までに、公開信頼チェーンにECDSA P-256 CA鍵を含むサイト証明書の信頼を停止予定です。WebView2にも適用されます。Windowsのルートストアは2027年2月23日にP-256ルートCAの信頼を削除予定です（[Microsoft Trusted Root Programの告知](https://github.com/TrustedRootProgram/Program-Requirements/blob/main/Announcements.md#december-4-2026)）。サイト運営者向けの手順は[Microsoft Learn](https://learn.microsoft.com/en-us/microsoft-edge/web-platform/post-quantum-cryptography)にあります。
- [Apple Root Program Policy §1.7.1](https://github.com/apple/apple-root-program/blob/main/policy.md) — P-256鍵を持つ下位CA証明書（クロス署名を含む）への署名を禁止し、2027年1月15日以降はP-256鍵でサブスクライバー証明書・precertificateに署名することを禁止しています。2027年3月15日にはApple Root Program内のP-256鍵を持つCA証明書を全Trust Purposeでブロック予定です。
- [Mozilla dev-security-policy](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c?pli=1) — 2027年3月15日から、Firefoxは公開信頼されるTLS証明書チェーンでP-256署名を含むものの受け入れを停止予定です。P-256鍵を持つ中間CA・ルートCAが対象で、リーフ証明書のP-256鍵は対象外です。

適用範囲や実際の信頼判断はブラウザおよびルートプログラムにより異なります。最新の公式案内を確認してください。

## 開発者向け情報

開発・テスト・デプロイ・Git運用の手順は [AGENTS.md](AGENTS.md) を参照してください。pre-commitではlefthookがBiomeのlint・formatとVitestを実行し、GitHub Actionsでは同じチェックに加えてtypecheckとbuildを実行します。
