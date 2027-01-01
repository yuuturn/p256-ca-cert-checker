import ogImageDataUrl from "./ogp-image.png?inline";

const DATA_URL_PREFIX = "data:image/png;base64,";

if (!ogImageDataUrl.startsWith(DATA_URL_PREFIX)) {
  throw new Error("OGP image must be bundled as an inline PNG data URL.");
}

const imageBinary = atob(ogImageDataUrl.slice(DATA_URL_PREFIX.length));

export const OGP_IMAGE_BYTES = Uint8Array.from(imageBinary, (character) => character.charCodeAt(0));
