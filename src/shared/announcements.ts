export interface BrowserAnnouncement {
  vendor: string;
  title: string;
  url: string;
  summary: string;
}

export const BROWSER_ANNOUNCEMENTS: readonly BrowserAnnouncement[] = [
  {
    vendor: "Google Chrome",
    title: "Keeping HTTPS Connections Safe in Chrome",
    url: "https://blog.google/security/keeping-https-connections-safe-in-chrome/",
    summary:
      "2027年3月15日より、Chrome Root Storeに連なるチェーンでECDSA P-256 CA鍵（ルート・中間・クロス署名）を含むものの信頼を停止予定。ローカルで信頼されたプライベートPKIとリーフ証明書のP-256鍵は対象外です。",
  },
  {
    vendor: "Microsoft Edge",
    title: "Post-quantum certificate changes coming to Microsoft Edge",
    url: "https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/",
    summary:
      "2027年3月15日までに、公開信頼チェーンにECDSA P-256 CA鍵を含むサイト証明書の信頼を停止予定。WebView2にも適用されます。",
  },
  {
    vendor: "Apple Root Program Policy",
    title: "Apple Root Program Policy (§1.7.1)",
    url: "https://github.com/apple/apple-root-program/blob/main/policy.md",
    summary:
      "P-256鍵を持つ下位CA証明書（クロス署名を含む）への署名を禁止し、2027年1月15日以降はP-256鍵でサブスクライバー証明書・precertificateに署名することを禁止。2027年3月15日にApple Root Program内のP-256 CA証明書を全Trust Purposeでブロック予定です。",
  },
  {
    vendor: "Mozilla Firefox",
    title: "Mozilla dev-security-policy announcement",
    url: "https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c?pli=1",
    summary:
      "2027年3月15日より、Firefoxは公開信頼されるTLS証明書チェーンでP-256署名を含むものの受け入れを停止予定。P-256鍵を持つ中間CA・ルートCAが対象で、リーフ証明書のP-256鍵は対象外です。",
  },
];
