import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { consume, encodeFrame, FRAME_BUDGET, FrameStream, type FrameRead } from "../src/stream/framing.js";
import { DISPATCH_BUDGET, dispatchDigest, publishDispatch, readDispatch, verifyDispatch } from "../src/stream/dispatch.js";
import { readDispatchFiles } from "../src/program/files.js";
import { layout, parts } from "../examples/fixtures.js";
import { command } from "../src/main.js";

const tag = "route-a";

function dispatch(chunks: Uint8Array[], name = tag) {
  return consume(name, chunks);
}

test("a cleanly closed stream is certifiable while an empty stream stays open", () => {
  const good = dispatch([layout([{ a: 1 }, { b: 2 }])]);
  const blank = consume("silent", []);
  const release = publishDispatch([good, blank]);
  assert.equal(release.type, "source-dispatch/1");
  const byName = new Map(release.receipts.map(row => [row.source, row]));
  assert.deepEqual(byName.get(tag)!.complete, true);
  assert.deepEqual(byName.get("silent")!.complete, false);
  assert.equal(byName.get(tag)!.frames, 2);
  assert.equal(byName.get("silent")!.frames, 0);
  // the empty stream is never written into a completion receipt
  assert.equal(byName.get("silent")!.proofs.length, 0);
  assert.equal(release.totalFrames, 2);
  assert.deepEqual(readDispatch(JSON.parse(JSON.stringify(release))), release);
});

test("normal end, gap-then-confirmation, and half-character truncation are distinct", () => {
  const normal = encodeFrame({ done: true });
  const gapAndFollowup = Buffer.concat([
    Buffer.from("noise"),
    Buffer.from([30, 55, 124, 34, 120]),
    encodeFrame({ confirmed: "later" }),
  ]);
  const multibyte = Buffer.from(JSON.stringify("山"), "utf-8");
  const half = Buffer.concat([Buffer.from([30]), Buffer.from(multibyte.length + "|"),
    multibyte.subarray(0, multibyte.length - 1)]);

  const clean = consume("clean", [normal]);
  const resumed = consume("resumed", parts(gapAndFollowup, 1));
  const clipped = consume("clipped", parts(half, 1));

  assert.deepEqual(clean.issues, []);
  assert.equal(clean.pending, null);

  assert.equal(resumed.totalIssues, 2);
  assert.deepEqual(resumed.issues.map(row => row.kind), ["unframed", "truncated"]);
  assert.deepEqual(resumed.frames.map(row => row.value), [{ confirmed: "later" }]);
  assert.equal(resumed.pending, null);

  assert.equal(clipped.totalIssues, 1);
  assert.equal(clipped.issues[0]!.kind, "truncated");
  assert.ok(clipped.pending);
  assert.equal(clipped.pending!.stage, "payload");
  assert.equal(clipped.pending!.declared, multibyte.length);
  assert.equal(clipped.pending!.received, multibyte.length - 1);
  // the unfinished half-character frame is never accepted as evidence
  assert.deepEqual(clipped.frames, []);

  const release = publishDispatch([clean, resumed, clipped]);
  const status = new Map(release.receipts.map(row => [row.source, row]));
  assert.equal(status.get("clean")!.complete, true);
  assert.equal(status.get("resumed")!.complete, false);
  assert.equal(status.get("clipped")!.complete, false);
  assert.equal(status.get("clipped")!.pending!.received, multibyte.length - 1);
});

test("a partial source names the exact byte range and ordinal of the original", () => {
  const first = encodeFrame({ kept: 1 });
  const multibyte = Buffer.from(JSON.stringify("岭"), "utf-8");
  const tail = Buffer.concat([Buffer.from([30]), Buffer.from(multibyte.length + "|"),
    multibyte.subarray(0, 2)]);
  const binary = Buffer.concat([first, tail]);
  const packet = consume(tag, parts(binary, 3));
  const pendingAt = first.length;
  assert.deepEqual(packet.pending, {
    ordinal: 2, from: pendingAt, to: binary.length,
    declared: multibyte.length, received: 2, stage: "payload",
  });
  const release = publishDispatch([packet]);
  const receipt = release.receipts[0]!;
  assert.equal(receipt.complete, false);
  assert.equal(receipt.frames, 1);
  assert.deepEqual(receipt.proofs.map(row => row.ordinal), [1]);
  assert.deepEqual(receipt.pending, packet.pending);
});

test("one incomplete source never blocks receipts for independent routes", () => {
  const ready = consume("ready", parts(layout([{ show: 1 }, { show: 2 }]), 2));
  const broken = consume("held", parts(Buffer.concat([encodeFrame({ show: 3 }), Buffer.from([30, 49])]), 1));
  const release = publishDispatch([broken, ready]);
  assert.deepEqual(release.receipts.map(row => row.source), ["held", "ready"]);
  const [held, done] = release.receipts;
  assert.equal(held!.complete, false);
  assert.equal(held!.pending!.ordinal, 2);
  assert.equal(done!.complete, true);
  assert.equal(done!.proofs.length, 2);
  // verification treats each receipt separately
  const check = verifyDispatch([broken, ready], JSON.parse(JSON.stringify(release)));
  assert.equal(check.verified, true);
  const rows = new Map(check.checks.map(row => [row.source, row]));
  assert.equal(rows.get("ready")!.receiptComplete, true);
  assert.equal(rows.get("held")!.receiptComplete, false);
  assert.equal(rows.get("held")!.pendingMatches, true);
});

test("diagnostics are capped at 200 while totals remain exact", () => {
  const bad = Buffer.from([30, 65]);
  const overflow = Buffer.concat(Array.from({ length: 240 }, () => bad));
  const packet = consume(tag, parts(overflow, 7));
  const release = publishDispatch([packet]);
  assert.equal(release.totalIssues, 240);
  assert.equal(release.diagnostics.length, DISPATCH_BUDGET.diagnostics);
  assert.equal(release.diagnosticsCap, 200);
  const verify = verifyDispatch([packet], JSON.parse(JSON.stringify(release)));
  assert.equal(verify.diagnostics.omitted, 40);
  assert.equal(verify.verified, true);
});

test("output and diagnostic ordering are independent of byte chunk scheduling", () => {
  const multibyte = Buffer.from(JSON.stringify("山风"), "utf-8");
  const half = Buffer.concat([Buffer.from([30]), Buffer.from(multibyte.length + "|"),
    multibyte.subarray(0, multibyte.length - 1)]);
  const binary = Buffer.concat([encodeFrame({ a: 1 }), Buffer.from("gap"), half]);
  const reference = publishDispatch([consume(tag, [binary])]);
  for (const size of [1, 2, 3, 5, 17, 64, 4096]) {
    const rerun = publishDispatch([consume(tag, parts(binary, size))]);
    assert.deepEqual(rerun, reference);
    assert.equal(rerun.digest, reference.digest);
    assert.deepEqual(readDispatch(JSON.parse(JSON.stringify(rerun))), reference);
  }
});

test("the shared input budget is 24 MiB", () => {
  assert.equal(DISPATCH_BUDGET.bytes, 24 * 1024 * 1024);
  const small = consume(tag, [encodeFrame({ ok: 1 })]);
  assert.throws(() => publishDispatch([small], DISPATCH_BUDGET.bytes + 1), /byte budget/);
  assert.throws(() => publishDispatch([]), /one through 32/);
  const oversized: FrameRead = { source: tag, frames: [], issues: [], totalIssues: 0,
    bytes: DISPATCH_BUDGET.bytes, capped: false, pending: null };
  const other: FrameRead = { ...oversized, source: "other", bytes: 1 };
  assert.throws(() => publishDispatch([oversized, other]), /budget exceeded/);
  assert.throws(() => publishDispatch([small, small]), /twice/);
});

test("a changed or missing frame fails only the proof that no longer matches", () => {
  const original = consume(tag, parts(layout([{ a: 1 }, { b: 2 }]), 1));
  const release = publishDispatch([original]);
  const alteredDoc = JSON.parse(JSON.stringify(release)) as Record<string, unknown>;
  const alteredReceipts = JSON.parse(JSON.stringify(release.receipts)) as typeof release.receipts;
  alteredReceipts[0]!.proofs[0]!.payloadHash = "a".repeat(64);
  const body = { budgetBytes: release.budgetBytes, diagnosticsCap: release.diagnosticsCap,
    totalBytes: release.totalBytes, totalFrames: release.totalFrames, totalIssues: release.totalIssues,
    diagnostics: release.diagnostics, receipts: alteredReceipts };
  const altered = { type: "source-dispatch/1", ...body, digest: dispatchDigest(body) };
  const result = verifyDispatch([original], altered);
  assert.equal(result.verified, false);
  assert.deepEqual(result.checks[0]!.proofs.map(row => row.state), ["changed", "confirmed"]);

  const missing = verifyDispatch([consume("other", [encodeFrame({ x: 1 })])], release);
  assert.equal(missing.verified, false);
  assert.equal(missing.checks[0]!.proofs.every(row => row.state === "missing"), true);
});

test("readDispatch rejects a complete receipt that hides open material", () => {
  const packet = consume(tag, [encodeFrame({ a: 1 })]);
  const release = publishDispatch([packet]);
  assert.throws(() => readDispatch({ ...release, type: "other/1" }), /schema/);
  const forgedReceipts = JSON.parse(JSON.stringify(release.receipts)) as typeof release.receipts;
  // claim completion while hiding a diagnostic: the structural guard must catch it
  forgedReceipts[0]!.complete = true;
  forgedReceipts[0]!.issueCount = 1;
  const body = { budgetBytes: release.budgetBytes, diagnosticsCap: release.diagnosticsCap,
    totalBytes: release.totalBytes, totalFrames: release.totalFrames, totalIssues: release.totalIssues,
    diagnostics: release.diagnostics, receipts: forgedReceipts };
  assert.throws(() => readDispatch({ type: "source-dispatch/1", ...body, digest: dispatchDigest(body) }),
    /complete receipt/);
});

test("file dispatch reads independent sources under the 24 MiB ceiling", async t => {
  const root = await mkdtemp(join(tmpdir(), "dispatch-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const first = layout([{ route: 1 }]);
  const secondBytes = Buffer.from(JSON.stringify("山"), "utf-8");
  const second = Buffer.concat([Buffer.from([30]), Buffer.from(secondBytes.length + "|"),
    secondBytes.subarray(0, secondBytes.length - 1)]);
  const one = join(root, "one");
  const two = join(root, "two");
  await writeFile(one, first);
  await writeFile(two, second);
  const args = ["one=" + one, "two=" + two];
  for (const size of [1, 7, 4096, 131072]) {
    const packets = await readDispatchFiles(args, size);
    const release = publishDispatch(packets);
    assert.deepEqual(release.receipts.map(row => [row.source, row.complete]),
      [["one", true], ["two", false]]);
    assert.equal(release.receipts[1]!.pending!.stage, "payload");
    const receipt = join(root, "dispatch-" + size + ".json");
    const saved = await command(["dispatch", String(size), receipt, ...args]);
    assert.deepEqual(saved, { saved: true, dispatch: release });
  }
  await assert.rejects(command(["dispatch", "4096", join(root, "x.json")]), /one through 32/);
});

test("the CLI saves and re-verifies a dispatch receipt across chunk schedules", async t => {
  const root = await mkdtemp(join(tmpdir(), "dispatch-cli-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const data = layout([{ a: 1 }, { b: 2 }]);
  const source = join(root, "stream");
  const receipt = join(root, "receipt.json");
  await writeFile(source, data);
  const arg = "stream=" + source;
  const saved = await command(["dispatch", "4096", receipt, arg]);
  assert.equal((saved as { saved: boolean }).saved, true);
  const onDisk = JSON.parse(await readFile(receipt, "utf-8"));
  assert.equal(onDisk.type, "source-dispatch/1");
  for (const size of [1, 3, 65536]) {
    const result = await command(["verify-dispatch", String(size), receipt, arg]);
    assert.equal((result as { verified: boolean }).verified, true);
  }
  await assert.rejects(command(["dispatch", "4096", receipt, arg]), /EEXIST/);
});

test("a per-stream ceiling above 16 MiB is allowed but the aggregate stays bounded", () => {
  assert.doesNotThrow(() => new FrameStream(tag, FRAME_BUDGET.bytes * 1.5));
  assert.throws(() => new FrameStream(tag, FRAME_BUDGET.bytes * 2 + 1), /ceiling/);
});

test("header and missing-terminator tails each report their own pending stage", () => {
  const headerTail = consume("header", parts(Buffer.from([30, 49, 50]), 1));
  assert.deepEqual(headerTail.pending, { ordinal: 1, from: 0, to: 3, declared: 0, received: 0, stage: "length" });
  const full = encodeFrame({ z: 1 });
  const noNewline = consume("terminator", [full.subarray(0, full.length - 1)]);
  assert.equal(noNewline.pending!.stage, "terminator");
  assert.equal(noNewline.pending!.received, noNewline.pending!.declared);
  const release = publishDispatch([headerTail, noNewline]);
  assert.ok(release.receipts.every(row => row.complete === false));
  assert.deepEqual(verifyDispatch([noNewline, headerTail],
    JSON.parse(JSON.stringify(release))).verified, true);
});

test("a stream stopped by its byte ceiling is capped and never marked complete", () => {
  const junk = Buffer.alloc(FRAME_BUDGET.bytes, 32);
  const reader = new FrameStream(tag, FRAME_BUDGET.bytes);
  for (const piece of parts(Buffer.concat([junk, encodeFrame({ late: 1 })]), 65536)) {
    reader.feed(piece);
  }
  const packet = reader.finish();
  assert.equal(packet.capped, true);
  const release = publishDispatch([packet]);
  assert.equal(release.receipts[0]!.complete, false);
  assert.equal(release.receipts[0]!.capped, true);
  assert.ok(release.diagnostics.some(row => row.kind === "budget"));
});

test("replay of every one-byte pivot keeps the same receipt", () => {
  const binary = Buffer.concat([encodeFrame({ a: 1 }), Buffer.from("noise"), encodeFrame({ b: 2 })]);
  const reference = publishDispatch([consume(tag, [binary])]);
  for (let pivot = 0; pivot <= binary.length; pivot++) {
    const rerun = publishDispatch([consume(tag, [binary.subarray(0, pivot), new Uint8Array(), binary.subarray(pivot)])]);
    assert.deepEqual(rerun, reference);
  }
});
