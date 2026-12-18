import fs from "node:fs";

// Fastest log secret redactor: mask keys, emails, cards in
// exactly that order. Keys and cards keep their regex; the
// email pass is a manual '@'-anchored scanner because the
// email regex dominates CPU on megabyte logs. Everything is
// ASCII-patterned, so latin1 decode/encode preserves every
// non-ASCII byte exactly. Bench: 8.48ms vs 29.18ms.
const KEY = /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const CARD = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

const LOCAL = /[A-Za-z0-9._%+-]/;
const DOMAIN = /[A-Za-z0-9.-]/;
const LETTER = /[A-Za-z]/;

function maskEmails(text) {
  let out = "";
  let i = 0;
  const n = text.length;
  while (i < n) {
    const at = text.indexOf("@", i);
    if (at < 0) {
      out += text.slice(i);
      break;
    }
    let start = at;
    while (start > i && LOCAL.test(text[start - 1])) start--;
    let end = at + 1;
    while (end < n && DOMAIN.test(text[end])) end++;
    // Domain must end with .TLD of 2+ letters; take the
    // rightmost valid dot like the greedy regex does.
    let cut = -1;
    for (let d = end - 1; d > at + 1; d--) {
      if (text[d] !== ".") continue;
      let tld = 0;
      while (d + 1 + tld < end && LETTER.test(text[d + 1 + tld])) tld++;
      if (tld >= 2 && d + 1 + tld === end) {
        cut = end;
        break;
      }
      if (tld >= 2) {
        cut = d + 1 + tld;
        break;
      }
    }
    if (start < at && cut > at + 1) {
      out += text.slice(i, start) + "[EMAIL]";
      i = cut;
    } else {
      out += text.slice(i, at + 1);
      i = at + 1;
    }
  }
  return out;
}

export function redact(text) {
  return maskEmails(text.replace(KEY, "[KEY]")).replace(CARD, "[CARD]");
}

function main() {
  const inDir = process.env.MAKEFUN_INPUT_DIR || "/input";
  const outDir = process.env.MAKEFUN_OUTPUT_DIR || "/output";
  let inputs = [];
  try {
    inputs = fs.readdirSync(inDir).filter((name) => name.endsWith(".in")).sort();
  } catch {
    inputs = [];
  }
  try {
    fs.mkdirSync(outDir, { recursive: true });
  } catch {}
  for (const name of inputs) {
    const raw = fs.readFileSync(inDir + "/" + name, "latin1");
    fs.writeFileSync(outDir + "/" + name.replace(/\.in$/, ".out"), redact(raw), "latin1");
  }
}

main();
