import { fromBuffer } from "yauzl";
import { createHash } from "node:crypto";
export function compare(kind: string, a: string, b: string, eps: number) {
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
