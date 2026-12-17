import { test } from "node:test";
import assert from "node:assert/strict";
import { compare, assemble, Invalid } from "./core.js";
import { createHash } from "node:crypto";
test("comparison", () => {
  assert(compare("tokens", "1  \n2", "1 2", 0));
  assert(!compare("exact", "1\n", "1", 0));
  assert(compare("lines", "x  \ny\n", "x\ny", 0));
  assert(compare("float", "0.30000001", "0.3", 1e-5));
  for (const x of ["Infinity", "NaN", "0x10", "1e9999", "2 3"])
    assert(!compare("float", x, "16", 0.001));
});
test("contract", async () => {
  const raw = Buffer.from("int f(){return 2;}");
  const j = {
    source: raw.toString("base64"),
    digest: createHash("sha256").update(raw).digest("hex"),
    spec: { editable: ["answer.cpp"], driver: "int main(){}" },
    ext: "cpp",
  };
  assert.equal((await assemble(j))["answer.cpp"], raw.toString());
  j.spec.editable = ["../escape.cpp"];
  await assert.rejects(assemble(j), Invalid);
  j.spec.editable = ["answer.cpp"];
  j.ext = "zip";
  await assert.rejects(assemble(j), Invalid);
});

const smart = (actual:string, expected="42") => compare("smart",actual,expected,0.5);
test("smart: common interactive messages",()=>{
  for (const s of ["42","Answer = 42","Result:42","The answer is 42",
      "Enter a number: 42","Enter a number42","Enter two numbers:Sum = 42",
      "Please enter an integer:\nAnswer: 42","Enter a: Enter b: 42",
      "عدد اول را وارد کنید: عدد دوم را وارد کنید: حاصل جمع = ۴۲",
      "مقادیر را وارد کنید\nپاسخ: ٤٢","ورودی: جواب = 42"])
    assert(smart(s), s);
});
test("smart: no ignored answers, mistakes or garbage",()=>{
  for(const s of ["","\n","Answer:","Answer = 43","Wrong Answer 42","42 0","0 42",
    "42\n42","debug: 42","42.0000000000000001","42x","42%","4 2","4,2","4\u00002",
    "42\nEnter a number:","NaN","-42","Infinity","4e9999999","0x2a","Answer: 41 42",
    "Enter 99: 42","42\nAnswer = 42","۴۳","۴۲ خطا","1".repeat(1048576)])assert(!smart(s),s.slice(0,40));
});
test("smart: ordered lists, multiple prompts, exact decimal scale",()=>{
  assert(smart("Enter n: -1\r\nEnter n: 0\nOutput: ۳٫۵۰","-1 0 3.5"));
  assert(smart(" +004.20E+01 "));
  assert(smart("-0.000","0"));
  assert(!smart("9007199254740993","9007199254740992"));
  assert(!smart("1e-500","0"));
  assert(!smart("42 43","43 42"));
  assert(!smart("42","42 42"));
  assert(smart("Answer: YES\nNO","YES NO"));
  assert(!smart("yes","YES"));
  assert(!smart("YES NO","NO"));
  assert(smart("hello   world","hello world"));
  assert(!smart("Output: hello world","hello world"));
  assert(smart(" \r\n",""));
  assert(!smart("Enter n:",""));
});
test("legacy methods remain opt-in strict about prompts",()=>{
  for(const k of ["tokens","lines","float","exact"])
    assert(!compare(k,"Enter a number: 42","42",1e-6));
});
test("smart: common variations and bounded prompt handling",()=>{
  assert(smart("Enter the value of n: The result is: 42"));
  assert(smart("لطفاً مقادیر ورودی را وارد کنید: ۴۲"));
  assert(!smart("Enter a number: ".repeat(9)+"42"));
  assert(!smart("Enter a number: 12 Answer = 42"));
  assert(!smart("Answer = 42 Answer = 43"));
  assert(!smart("Answer: 4.2e100000","42"));
  assert(!smart("Answer: 42","Answer: 43"));
  assert(!smart("42","Answer: 42"));
});
