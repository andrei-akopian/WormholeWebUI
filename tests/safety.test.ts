import assert from 'node:assert/strict';
import test from 'node:test';
import {
  BoundedByteBuffer,
  BoundedRecordQueue,
  MAX_FILE_SIZE_BYTES,
  MAX_TRANSIT_BUFFER_SIZE_BYTES,
  MAX_TRANSIT_RECORD_SIZE_BYTES,
  TransitConnection,
  validateFileSize,
  validateTransitRecordLength,
} from '../src/wormhole/transit.ts';

test('file size validation accepts supported boundaries', () => {
  assert.doesNotThrow(() => validateFileSize(0));
  assert.doesNotThrow(() => validateFileSize(MAX_FILE_SIZE_BYTES));
});

test('file size validation rejects malformed and excessive sizes', () => {
  for (const size of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, MAX_FILE_SIZE_BYTES + 1]) {
    assert.throws(() => validateFileSize(size), /file size/i);
  }
});

test('transit record validation enforces the supported record limit', () => {
  assert.doesNotThrow(() => validateTransitRecordLength(MAX_TRANSIT_RECORD_SIZE_BYTES));
  assert.throws(
    () => validateTransitRecordLength(MAX_TRANSIT_RECORD_SIZE_BYTES + 1),
    /record/i,
  );
  assert.throws(() => validateTransitRecordLength(0), /record/i);
});

test('bounded byte buffer preserves fragmented input and enforces its limit', () => {
  const buffer = new BoundedByteBuffer(8);
  buffer.append(new Uint8Array([1, 2, 3]));
  assert.deepEqual(buffer.peek(2), new Uint8Array([1, 2]));
  assert.deepEqual(buffer.consume(2), new Uint8Array([1, 2]));
  buffer.append(new Uint8Array([4, 5, 6, 7, 8, 9, 10]));
  assert.deepEqual(buffer.consume(8), new Uint8Array([3, 4, 5, 6, 7, 8, 9, 10]));
  assert.throws(() => buffer.append(new Uint8Array(9)), /buffer/i);
});

test('oversized WebSocket messages are parsed incrementally before the buffer limit', () => {
  const nativeWebSocket = globalThis.WebSocket;
  class FakeWebSocket {
    binaryType = '';
    addEventListener(): void {}
    send(): void {}
    close(): void {}
  }

  globalThis.WebSocket = FakeWebSocket as unknown as typeof WebSocket;
  try {
    const connection = new TransitConnection('ws://unused', new Uint8Array(32), true);
    void connection.ready.catch(() => {});
    const internals = connection as unknown as {
      onData: (chunk: Uint8Array) => void;
      closedError: Error | null;
    };

    internals.onData(new Uint8Array(MAX_TRANSIT_BUFFER_SIZE_BYTES + 1));

    assert.match(internals.closedError?.message ?? '', /unexpected transit relay response/i);
    connection.close();
  } finally {
    globalThis.WebSocket = nativeWebSocket;
  }
});

test('transit record queue tracks bytes and rejects entries over its limit', () => {
  const queue = new BoundedRecordQueue(8, 2);
  queue.push(new Uint8Array(5));
  queue.push(new Uint8Array(3));
  assert.equal(queue.length, 2);
  assert.equal(queue.byteLength, 8);
  assert.throws(() => queue.push(new Uint8Array(1)), /queue/i);
  assert.equal(queue.shift()?.length, 5);
  assert.equal(queue.length, 1);
  assert.equal(queue.byteLength, 3);
  queue.clear();
  assert.equal(queue.length, 0);
  assert.equal(queue.byteLength, 0);
});

test('transit record queue also limits zero-length records', () => {
  const queue = new BoundedRecordQueue(8, 2);
  queue.push(new Uint8Array(0));
  queue.push(new Uint8Array(0));
  assert.throws(() => queue.push(new Uint8Array(0)), /queue/i);
});
