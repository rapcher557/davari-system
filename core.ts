import { fromBuffer } from "yauzl";
import { createHash } from "node:crypto";
export function compare(kind: string, a: string, b: string, eps: number) {
  if (kind === "smart") return smartCompare(a, b);
  const norm = (x: string) => x.replace(/\r\n/g, "\n");
  if (kind === "exact") return norm(a) === norm(b);
  if (kind === "lines")
    return (
      norm(a)
        .trimEnd()
        .split("\n")
        .map((l) => l.trimEnd())
        .join("\n") ===
      norm(b)
        .trimEnd()
        .split("\n")
        .map((l) => l.trimEnd())
        .join("\n")
    );
  const tokens = (x: string) => (x.trim() ? x.trim().split(/\s+/) : []);
  const x = tokens(a),
    y = tokens(b),
    num = /^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$/;
  return (
    x.length === y.length &&
    x.every(
      (v, i) =>
        v === y[i] ||
        (kind === "float" &&
          num.test(v) &&
          num.test(y[i]) &&
          Number.isFinite(+v) &&
          Number.isFinite(+y[i]) &&
          Math.abs(+v - +y[i]) <= eps * Math.max(1, Math.abs(+y[i]))),
    )
  );
}
export class Invalid extends Error {}
function check(x: unknown) {
  if (!x) throw new Invalid("ساختار فایل با فهرست فایل‌های مجاز مطابقت ندارد.");
}
function unzip(
  buf: Buffer,
  allowed: string[],
): Promise<Record<string, string>> {
  return new Promise((resolve, reject) =>
    fromBuffer(
      buf,
      { lazyEntries: true, strictFileNames: true, validateEntrySizes: true },
      (error, z) => {
        if (error || !z) return reject(new Invalid("ZIP نامعتبر"));
        let total = 0;
        const files: Record<string, string> = {};
        function fail() {
          z.close();
          reject(
            new Invalid(
              "فقط فایل‌های مجاز در ریشه ZIP و با کدگذاری UTF-8 پذیرفته می‌شوند.",
            ),
          );
        }
        if (z.entryCount !== allowed.length) return fail();
        z.on("error", fail)
          .on("end", () => resolve(files))
          .on("entry", (e) => {
            const n =
                allowed.length === 1 &&
                allowed[0].endsWith(".cpp") &&
                /^[^/\\\x00]+\.cpp$/iu.test(e.fileName)
                  ? allowed[0]
                  : e.fileName,
              mode = (e.externalFileAttributes >>> 16) & 0xf000;
            if (
              (mode && mode !== 0x8000) ||
              !allowed.includes(n) ||
              Object.hasOwn(files, n) ||
              e.isEncrypted() ||
              e.uncompressedSize > 524288 ||
              ![0, 8].includes(e.compressionMethod)
            )
              return fail();
            z.openReadStream(e, (error, stream) => {
              if (error || !stream) return fail();
              const parts: Buffer[] = [];
              stream
                .on("error", fail)
                .on("data", (b: Buffer) => {
                  total += b.length;
                  if (total > 5242880) {
                    stream.destroy();
                    fail();
                  } else parts.push(b);
                })
                .on("end", () => {
                  try {
                    files[n] = new TextDecoder("utf-8", { fatal: true }).decode(
                      Buffer.concat(parts),
                    );
                    z.readEntry();
                  } catch {
                    fail();
                  }
                });
            });
          });
        z.readEntry();
      },
    ),
  );
}
export async function assemble(j: any) {
  const b = Buffer.from(j.source, "base64"),
    s = j.spec,
    allowed: string[] = s.editable;
  if (createHash("sha256").update(b).digest("hex") !== j.digest)
    throw Error("Digest mismatch");
  check(
    b.length <= 1048576 &&
      allowed.length >= 1 &&
      allowed.length <= 30 &&
      allowed.every(
        (k) =>
          /^[\w][\w.-]{0,80}\.(cpp|h|hpp)$/.test(k) &&
          !["judge_driver.cpp", "contract.hpp"].includes(k),
      ),
  );
  let files: Record<string, string>;
  if (j.ext === "zip") files = await unzip(b, allowed);
  else {
    check(
      j.ext === "cpp" &&
        b.length <= 262144 &&
        allowed.length === 1 &&
        allowed[0].endsWith(".cpp"),
    );
    files = { [allowed[0]]: b.toString("utf8") };
  }
  for (const k of allowed)
    check(typeof files[k] === "string" && !files[k].includes("\0"));
  // Only rename the entry point within student translation units.
  if (s.driver && (j.kind === "function" || j.kind === "class")) {
    for (const [index, k] of allowed.entries()) {
      if (!k.endsWith(".cpp")) continue;
      const body = files[k].replace(/^\uFEFF/, "");
      files[k] =
        "#define main nit_unused_main_" +
        index +
        '\n#line 1 "' +
        k +
        '"\n' +
        body +
        "\n#undef main\n";
    }
  }
  Object.assign(files, s.headers ?? {});
  if (s.driver) files["judge_driver.cpp"] = s.driver;
  check(Object.keys(files).some((n) => n.endsWith(".cpp")));
  return files;
}

// Opt-in only. Parse from left to right. Never search for a matching
// subsequence or discard arbitrary text or numbers from a student's output.
const decimal = /^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[+-]?[0-9]{1,6})?$/i;
const flag = /^(?:YES|NO|TRUE|FALSE)$/i;
const numberForm = (s: string) => {
  // Decimal significand and scale, with no rounding through IEEE-754.
  const [mantissa, power = "0"] = s.replace(/^[+-]/, "").toLowerCase().split("e");
  const [whole, fraction = ""] = mantissa.split(".");
  const digits = (whole + fraction).replace(/^0+/, "");
  if (!digits) return "0";
  let end = digits.length;
  while (digits[end - 1] === "0") end--;
  const scale = Number(power) - fraction.length + (digits.length - end);
  return (s[0] === "-" ? "-" : "") + digits.slice(0, end) + "e" + scale;
};
function localDigits(s: string) {
  return s.replace(/[۰-۹٠-٩]/g, c => String(c.charCodeAt(0) & 15))
    .replace(/٫/g, ".").replace(/−/g, "-");
}
// Fixed grammar; optional decorative punctuation is only consumed after prompts.
// No user-defined regexp. Bound the text inspected for each possible prefix.
const enPrompt = /^(?:please\s+)?(?:enter|input|type|give)\s+(?:(?:a|an|the|your|one|two|three|first|second|third|the first|the second|the third)\s+)?(?:numbers?|values? of [abcnmxy]|values?|integers?|inputs?|a and b|x and y|[abcnmxy])(?=\s|[:：?=]|[+\-\d.]|$)\s*[:：?=]?\s*/i;
const faPrompt = /^(?:لطفا[ً]?\s+)?(?:(?:یک|دو|سه|هر دو)\s+)?(?:اعداد|عدد|مقدار|مقادیر|ورودی)(?:\s+(?:اول|دوم|سوم|صحیح|مورد نظر|ورودی|[abcnmxy]))?(?:\s+را)?\s+وارد\s+(?:کنید|کن|شود|نمایید)\s*[:：؟=]?\s*/i;
const inputLabel = /^(?:input|ورودی)\s*[:：=]\s*/i;
const label = /^(?:the answer|the result|answer|result|output|sum|total|product|input|نتیجه|پاسخ|جواب|خروجی|مجموع|حاصل جمع|حاصل|ورودی)(?:\s*[:：=]\s*|\s+is(?:\s*[:=]\s*|\s+)|\s+است\s+)/i;

function smartCompare(actual: string, expected: string): boolean {
  const ref = expected.trim().split(/\s+/);
  const got = actual.trim();
  if (!expected.trim()) return !got;
  // Free-form text and mixed answers retain ordinary token semantics.
  const want = ref.map(localDigits);
  if (!want.every(s => decimal.test(s) || flag.test(s))) {
    const words = got.split(/\s+/);
    return words.length === ref.length && words.every((s, i) => s === ref[i]);
  }
  const text = localDigits(got).replace(/ي/g,"ی").replace(/ك/g,"ک").replace(/\s+/g," ");
  let pos = 0;
  for (const target of want) {
    if (pos >= text.length) return false;
    if (!/[0-9+.\-]/.test(text[pos])) {
      // Up to 8 adjacent input prompts, then one optional output label.
      for (let i=0; i<8; ++i) {
        const head = text.slice(pos,pos+128);
        const prompt = enPrompt.exec(head) ?? faPrompt.exec(head) ?? inputLabel.exec(head);
        if (!prompt) break;
        pos += prompt[0].length;
      }
      pos += label.exec(text.slice(pos,pos+128))?.[0].length ?? 0;
    }
    const space = text.indexOf(" ",pos);
    const value = text.slice(pos,space<0 ? text.length : space);
    if (value !== target && (!decimal.test(value) || !decimal.test(target) ||
        numberForm(value) !== numberForm(target))) return false;
    pos = space < 0 ? text.length : space + 1;
  }
  return pos === text.length;
}
