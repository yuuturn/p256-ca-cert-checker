export interface BrowserAnnouncement {
  vendor: string;
  title: string;
  url: string;
  summary: string;
}

export const BROWSER_ANNOUNCEMENTS: readonly BrowserAnnouncement[] = [
  {
    vendor: "Chrome",
    title: "Keeping HTTPS Connections Safe in Chrome",
    url: "https://blog.google/security/keeping-https-connections-safe-in-chrome/",
    summary:
      "2027年3月15日より、Chrome Root Storeに連鎖する証明書チェーンでECDSA P-256 CA鍵を含むものを信頼停止（プライベートPKIは対象外）。",
  },
  {
    vendor: "Microsoft Edge",
    title: "Post-quantum certificate changes coming to Microsoft Edge",
    url: "https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/",
    summary:
      "2027年3月15日までに、公開信頼チェーンにECDSA P-256 CA鍵を含むサイト証明書の信頼を停止。",
  },
  {
    vendor: "Apple",
    title: "Apple Root Program Policy (§1.7.1)",
    url: "https://github.com/apple/apple-root-program/blob/main/policy.md",
    summary:
      "2027年1月15日よりP-256 CA鍵での新規署名を禁止し、2027年3月15日にApple Root Program内の全P-256 CA証明書をブロック。",
  },
  {
    vendor: "Firefox",
    title: "Mozilla dev-security-policy announcement",
    url: "https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c?pli=1",
    summary:
      "2027年3月15日より、公開信頼されるTLS証明書チェーンでP-256の中間・ルートCA鍵を含むものの受け入れを停止。",
  },
];
