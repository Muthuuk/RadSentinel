/* Checks both videos (the RadSentinel guided tour and the shared "Why AI agents?" video) are played from the app's own
   files, so they work on NHS and other networks that block YouTube.
   Run: node tests/test_videos.js */
const assert = require("assert");
const fs = require("fs");
const path = require("path");
const root = path.join(__dirname, "..");
const html = fs.readFileSync(path.join(root, "index.html"), "utf8");
// Every video is a <video> tag pointing at a local MP4 (an optional "#t=" start-time hint is ignored).
const sources = [...html.matchAll(/<source src="([^"]+)" type="video\/mp4">/g)].map((m) => m[1].split("#")[0]);
assert.strictEqual(sources.length, 2, "index.html should contain two <video> MP4 sources (the RadSentinel tour and the shared video)");
sources.forEach((s) => {
  assert.ok(!/^https?:/.test(s), "videos should be local files, not external links: " + s);
  assert.ok(fs.existsSync(path.join(root, s)), "video file should exist (add it to media/): " + s);
});
// Any cover image named in the page must exist.
[...html.matchAll(/poster="([^"]+)"/g)].forEach((m) =>
  assert.ok(fs.existsSync(path.join(root, m[1])), "poster image should exist: " + m[1]));
assert.ok(!html.includes("youtube-nocookie.com/embed"), "no embedded YouTube players should remain");
// The YouTube links remain as a second option.
assert.ok(html.includes("https://youtu.be/k60rONKJUDI"), "keep the shared video's YouTube link as a fallback");
console.log("video tests passed");
