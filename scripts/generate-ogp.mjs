import { execFileSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const projectRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const outputPath = resolve(projectRoot, "src/worker/ogp-image.png");

// Fonts (Noto Sans CJK JP weights + DejaVu Sans/Mono for Latin and code labels).
const FONT_BOLD = "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc";
const FONT_REGULAR = "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc";
const FONT_SANS_BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf";
const FONT_MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf";
const FONT_MONO_BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf";

const COLOR = {
  navy: "#10243a",
  blue: "#1769aa",
  mint: "#168f79",
  paper: "#f4f7fa",
  white: "#ffffff",
  muted: "#5f7184",
  line: "#d8e2eb",
  tagBorder: "#b8c8d8",
};

const widthCache = new Map();

// Measure visible glyph width so centered/right-aligned labels align precisely.
function measureText(text, font, size, kerning = 0) {
  const key = `${text}|${font}|${size}|${kerning}`;
  const cached = widthCache.get(key);
  if (cached !== undefined) return cached;
  const out = execFileSync(
    "magick",
    [
      "-background",
      "none",
      "-font",
      font,
      "-pointsize",
      String(size),
      "-kerning",
      String(kerning),
      `label:${text}`,
      "-trim",
      "+repage",
      "-format",
      "%w",
      "info:",
    ],
    { encoding: "utf8" },
  ).trim();
  const width = Number(out);
  widthCache.set(key, width);
  return width;
}

class Poster {
  constructor(background) {
    this.args = ["-size", "1200x630", `xc:${background}`];
  }

  draw(drawArgs, fill = "none", stroke = "none", strokeWidth = 0) {
    this.args.push(
      "-fill",
      fill,
      "-stroke",
      stroke,
      "-strokewidth",
      String(strokeWidth),
      "-draw",
      drawArgs,
    );
  }

  rect(x1, y1, x2, y2, fill, stroke = "none", strokeWidth = 0) {
    this.draw(`rectangle ${x1},${y1} ${x2},${y2}`, fill, stroke, strokeWidth);
  }

  line(x1, y1, x2, y2, stroke, strokeWidth = 1) {
    this.draw(`line ${x1},${y1} ${x2},${y2}`, "none", stroke, strokeWidth);
  }

  // Text is drawn with -annotate (not MVG "text") to keep Japanese kana spacing exact.
  // align: "left" | "center" | "right"; y is the baseline in canvas pixels.
  text(str, { x, y, font = FONT_BOLD, size = 24, fill = COLOR.navy, kerning = 0, align = "left" }) {
    const width = measureText(str, font, size, kerning);
    let tx = x;
    if (align === "center") tx = x - width / 2;
    else if (align === "right") tx = x - width;
    this.args.push(
      "-font",
      font,
      "-pointsize",
      String(size),
      "-kerning",
      String(kerning),
      "-fill",
      fill,
      "-stroke",
      "none",
      "-annotate",
      `+${tx.toFixed(1)}+${y.toFixed(1)}`,
      str,
    );
    return width;
  }

  textMiddle(str, { cy, size = 24, ...rest }) {
    return this.text(str, { ...rest, size, y: cy + size * 0.35 });
  }

  save(filePath) {
    execFileSync("magick", [...this.args, "-depth", "8", "-strip", `PNG24:${filePath}`]);
  }
}

function drawCheckBadge(poster, x, y, size) {
  poster.rect(x, y, x + size, y + size, COLOR.blue);
  const k = size / 42;
  poster.draw(
    `path 'M ${x + 10 * k},${y + 21 * k} L ${x + 19 * k},${y + 30 * k} L ${x + 33 * k},${y + 13 * k}'`,
    "none",
    COLOR.white,
    5 * k,
  );
}

// OGP card design ("Editorial"): all text lives inside Slack's center-square crop
// safe area (x = 285..915 on a 1200x630 canvas). Keep every text element within
// x = 340..860, and never hardcode an example domain so the image stays domain-agnostic.
function buildPoster() {
  const poster = new Poster(COLOR.paper);

  // Full-width structural rules (solid bands crop cleanly at any aspect ratio).
  poster.rect(0, 0, 1199, 10, COLOR.navy);
  poster.line(0, 86, 1199, 86, COLOR.line, 2);
  poster.line(0, 544, 1199, 544, COLOR.line, 2);
  poster.rect(0, 620, 1199, 629, COLOR.blue);

  // Brand header row.
  drawCheckBadge(poster, 346, 42, 36);
  poster.text("P-256 CA CHECKER", { x: 396, y: 68, font: FONT_SANS_BOLD, size: 21 });
  poster.text("TLS INSPECTOR", {
    x: 854,
    y: 66,
    font: FONT_MONO,
    size: 14,
    fill: COLOR.muted,
    align: "right",
  });

  // Eyebrow and headline.
  poster.text("CERTIFICATE CHAIN INSPECTOR", {
    x: 346,
    y: 148,
    font: FONT_MONO_BOLD,
    size: 14,
    fill: COLOR.mint,
    kerning: 0.6,
  });
  poster.text("CA証明書の", { x: 346, y: 228, size: 54, kerning: -1.5 });
  const prefixWidth = poster.text("P-256", {
    x: 346,
    y: 306,
    size: 54,
    fill: COLOR.blue,
    kerning: -1.5,
  });
  poster.text("鍵をチェック", { x: 346 + prefixWidth + 6, y: 306, size: 54, kerning: -1.5 });

  // Short description.
  poster.text("HTTPS接続で提示される証明書チェーンを調べ、", {
    x: 346,
    y: 364,
    font: FONT_REGULAR,
    size: 20,
    fill: COLOR.muted,
  });
  poster.text("CA証明書の公開鍵がECDSA P-256かを確認します。", {
    x: 346,
    y: 396,
    font: FONT_REGULAR,
    size: 20,
    fill: COLOR.muted,
  });

  // Sharp-cornered specification tags.
  const tags = [
    { label: "ECDSA P-256", bg: COLOR.navy, fg: COLOR.white, border: COLOR.navy },
    { label: "secp256r1", bg: COLOR.white, fg: COLOR.navy, border: COLOR.tagBorder },
    { label: "X.509", bg: COLOR.white, fg: COLOR.navy, border: COLOR.tagBorder },
  ];
  let tx = 346;
  for (const tag of tags) {
    const width = measureText(tag.label, FONT_MONO_BOLD, 14) + 28;
    poster.rect(tx, 452, tx + width, 490, tag.bg, tag.border, 2);
    poster.textMiddle(tag.label, {
      x: tx + 14,
      cy: 471,
      font: FONT_MONO_BOLD,
      size: 14,
      fill: tag.fg,
    });
    tx += width + 12;
  }

  return poster;
}

buildPoster().save(outputPath);
console.log(`Generated ${outputPath}`);
