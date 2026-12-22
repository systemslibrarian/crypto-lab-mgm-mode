import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import { bytesToHex, hexToBytes } from '../cipher/bytes';
import { Magma } from '../cipher/magma';
import { mgmEncrypt } from '../mgm/mgm';
import {
  ICN_BYTES,
  INFO_LIMIT,
  KEY_BYTES,
  RECORDS,
  REF_ALPHABET,
  createReusedIcnChallenge,
  dealLayout,
  dealLog,
  distinctIcns,
  evaluateRecovery,
  explainRecovery,
  readAnswer,
  receiptMessage,
  receiverAccepts,
  recordHeader,
  recordsWithSecretIcn,
  sealLog,
  secretMessage,
  type IcnExercise,
  type SealedLog,
} from './reused-icn';

/** Values made with gostcrypto's Magma and a separate MGM script, which first reproduce RFC 9058 A.2. */
type FixtureRecord = Record<'icn' | 'associated_data' | 'plaintext' | 'ciphertext' | 'tag', string>;
const fixture = JSON.parse(readFileSync(new URL('../../python/fixtures/reused-icn.json', import.meta.url), 'utf8')) as {
  rfc8891_magma: Record<'key' | 'plaintext' | 'ciphertext', string>;
  rfc9058_magma: (FixtureRecord & { key: string })[];
  key: string;
  target: number;
  match: number;
  decoy: [number, number];
  secret: string;
  shared_icn_records: FixtureRecord[];
  fresh_icn_records: FixtureRecord[];
};

const enc = new TextEncoder();
const EXERCISES: readonly IcnExercise[] = ['shared-icn', 'fresh-icn'];

function fixtureLog(exercise: IcnExercise): SealedLog {
  const records = exercise === 'shared-icn' ? fixture.shared_icn_records : fixture.fresh_icn_records;
  return sealLog(exercise, hexToBytes(fixture.key), fixture.target, records.map((record) => ({
    icn: hexToBytes(record.icn), aad: hexToBytes(record.associated_data), plaintext: hexToBytes(record.plaintext),
  })));
}

interface ViewRecord { icn: Uint8Array; associated_data: Uint8Array; ciphertext: Uint8Array; tag: Uint8Array; plaintext: Uint8Array | null }
interface View { target: number; records: ViewRecord[] }

const info = async (game: StudentGame<Uint8Array>): Promise<View> => await game.oracles.info([]) as unknown as View;

/** The worked Python solution, line for line. `sameIcn` false is the control: a record under another ICN. */
function solve(view: View, sameIcn = true): Uint8Array {
  const target = view.records[view.target]!;
  const c = target.ciphertext;
  for (const record of view.records) {
    const known = record.plaintext;
    if (known !== null && (bytesToHex(record.icn) === bytesToHex(target.icn)) === sameIcn && known.length >= c.length) {
      return c.map((byte, index) => byte ^ record.ciphertext[index]! ^ known[index]!);
    }
  }
  return new Uint8Array(c.length);
}

const SECRET = /^Transfer (\d{3,5}) to account (\d{8}), ref ([A-HJ-NP-Z2-9]{6})$/;
const RECEIPT = /^Receipt (\d): account (\d{8}) received (\d{3,5}), ref ([A-HJ-NP-Z2-9]{6})\. Thank you\.$/;
const text = (bytes: Uint8Array): string => new TextDecoder().decode(bytes);

describe('MGM reused-ICN Challenge', () => {
  it('pins the constants and what info() discloses', async () => {
    expect([RECORDS, INFO_LIMIT, KEY_BYTES, ICN_BYTES]).toEqual([8, 8, 32, 8]);
    expect(REF_ALPHABET).toBe('ABCDEFGHJKLMNPQRSTUVWXYZ23456789');
    for (const exercise of EXERCISES) {
      const records = exercise === 'shared-icn' ? fixture.shared_icn_records : fixture.fresh_icn_records;
      const view = await info(createReusedIcnChallenge(exercise, { log: fixtureLog(exercise) }));
      expect(Object.keys(view)).toEqual(['target', 'records']);
      expect(view.target).toBe(fixture.target);
      expect(view.records).toHaveLength(RECORDS);
      view.records.forEach((record, index) => {
        expect(Object.keys(record)).toEqual(['icn', 'associated_data', 'ciphertext', 'tag', 'plaintext']);
        expect(bytesToHex(record.icn)).toBe(records[index]!.icn);
        expect(bytesToHex(record.associated_data)).toBe(records[index]!.associated_data);
        expect(bytesToHex(record.ciphertext)).toBe(records[index]!.ciphertext);
        expect(bytesToHex(record.tag)).toBe(records[index]!.tag);
        if (index === fixture.target) expect(record.plaintext).toBeNull();
        else expect(bytesToHex(record.plaintext!)).toBe(records[index]!.plaintext);
      });
      // Neither the key nor the secret plaintext is anywhere in what the program can read.
      const everything = JSON.stringify(view, (_, value: unknown) => value instanceof Uint8Array ? bytesToHex(value) : value);
      expect(everything).not.toContain(fixture.key.slice(0, 16));
      expect(everything).not.toContain(bytesToHex(enc.encode(fixture.secret)));
    }
  });

  it('seals the fixture records exactly as RFC 9058 and an independent Magma do', () => {
    const magma = new Magma(hexToBytes(fixture.rfc8891_magma.key));
    expect(bytesToHex(magma.encryptBlock(hexToBytes(fixture.rfc8891_magma.plaintext)))).toBe(fixture.rfc8891_magma.ciphertext);
    for (const example of fixture.rfc9058_magma) {
      const sealed = mgmEncrypt(new Magma(hexToBytes(example.key)), hexToBytes(example.icn), hexToBytes(example.associated_data), hexToBytes(example.plaintext));
      expect([bytesToHex(sealed.ciphertext), bytesToHex(sealed.tag)]).toEqual([example.ciphertext, example.tag]);
    }
    for (const exercise of EXERCISES) {
      const records = exercise === 'shared-icn' ? fixture.shared_icn_records : fixture.fresh_icn_records;
      const log = fixtureLog(exercise);
      log.records.forEach((record, index) => {
        expect([bytesToHex(record.ciphertext), bytesToHex(record.tag)]).toEqual([records[index]!.ciphertext, records[index]!.tag]);
        expect(text(record.aad)).toBe(recordHeader(index + 1));
        expect(receiverAccepts(log, index)).toBe(true);
      });
    }
    // The fixed shared-ICN game is won by the worked solution and only by the right answer.
    const log = fixtureLog('shared-icn');
    expect(evaluateRecovery(enc.encode(fixture.secret), log).won).toBe(true);
    expect(text(solve({ target: fixture.target, records: fixture.shared_icn_records.map((r, i) => ({
      icn: hexToBytes(r.icn), associated_data: hexToBytes(r.associated_data), ciphertext: hexToBytes(r.ciphertext), tag: hexToBytes(r.tag),
      plaintext: i === fixture.target ? null : hexToBytes(r.plaintext) })) }))).toBe(fixture.secret);
    expect(recordsWithSecretIcn(log)).toEqual([fixture.match + 1]);
    expect(recordsWithSecretIcn(fixtureLog('fresh-icn'))).toEqual([]);
    // One known record out of seven opens the secret under the shared ICN, and none does under fresh ICNs.
    const opens = (sealed: SealedLog): number[] => sealed.records.flatMap((record, index) => {
      const c = sealed.records[sealed.target]!.ciphertext;
      const guess = c.map((byte, at) => byte ^ record.ciphertext[at]! ^ record.plaintext[at]!);
      return index !== sealed.target && evaluateRecovery(guess, sealed).won ? [index] : [];
    });
    expect(opens(log)).toEqual([fixture.match]);
    expect(opens(fixtureLog('fresh-icn'))).toEqual([]);

    // One changed bit and the receiver refuses the record, so the judge never reads unverified text.
    const records = log.records.map((record) => ({ ...record, ciphertext: record.ciphertext.slice() }));
    records[fixture.target]!.ciphertext[0]! ^= 1;
    const tampered: SealedLog = { ...log, records };
    expect(receiverAccepts(tampered, fixture.target)).toBe(false);
    expect(receiverAccepts(tampered, fixture.match)).toBe(true);
    expect(() => evaluateRecovery(enc.encode(fixture.secret), tampered)).toThrow(`The receiver refused record ${fixture.target + 1} of this game.`);
  });

  it('is won by the ICN match in fresh games, never by the control or against fresh ICNs', async () => {
    for (let trial = 0; trial < 4; trial += 1) {
      const game = createReusedIcnChallenge('shared-icn');
      const won = await game.finish(game.parseResult(solve(await info(game))));
      expect(won).toMatchObject({ won: true, title: 'Secret record recovered' });

      const control = createReusedIcnChallenge('shared-icn');
      const lost = await control.finish(control.parseResult(solve(await info(control), false)));
      expect(lost).toMatchObject({ won: false, title: 'Not the secret plaintext' });

      const fixed = createReusedIcnChallenge('fresh-icn');
      const refused = await fixed.finish(fixed.parseResult(solve(await info(fixed))));
      expect(refused).toMatchObject({ won: false, title: 'Not the secret plaintext' });
      expect(refused.detail).toContain('0 of ');
    }
  });

  it('deals a new key, new positions, new ICNs and new messages in every game', () => {
    const logs = Array.from({ length: 24 }, (_, index) => dealLog(EXERCISES[index % 2]!));
    expect(new Set(logs.map((log) => bytesToHex(log.key))).size).toBe(logs.length);
    expect(logs.every((log) => log.key.length === KEY_BYTES)).toBe(true);
    for (let at = 0; at < KEY_BYTES; at += 1) expect(new Set(logs.map((log) => log.key[at])).size).toBeGreaterThan(1);
    expect(new Set(logs.map((log) => log.target)).size).toBeGreaterThan(1);

    const fields = { amount: new Set<string>(), account: new Set<string>(), ref: new Set<string>(),
      knownAmount: new Set<string>(), knownAccount: new Set<string>(), knownRef: new Set<string>() };
    const icns = new Set<string>();
    for (const log of logs) {
      expect(log.records).toHaveLength(RECORDS);
      log.records.forEach((record, index) => {
        expect(record.icn).toHaveLength(ICN_BYTES);
        expect(record.icn[0]! & 0x80).toBe(0);
        expect(text(record.aad)).toBe(`record header: seq=${index + 1} type=application`);
        expect(record.tag).toHaveLength(8);
        expect(receiverAccepts(log, index)).toBe(true);
        icns.add(bytesToHex(record.icn));
        if (index === log.target) {
          const [, amount, account, ref] = SECRET.exec(text(record.plaintext))!;
          expect(Number(amount)).toBeGreaterThanOrEqual(100);
          fields.amount.add(amount!); fields.account.add(account!); fields.ref.add(ref!);
          expect(record.plaintext.length).toBeGreaterThanOrEqual(44);
          expect(record.plaintext.length).toBeLessThanOrEqual(46);
        } else {
          const [, seq, account, amount, ref] = RECEIPT.exec(text(record.plaintext))!;
          expect(Number(seq)).toBe(index + 1);
          fields.knownAmount.add(amount!); fields.knownAccount.add(account!); fields.knownRef.add(ref!);
          expect(record.plaintext.length).toBeGreaterThanOrEqual(64);
        }
      });
      const counts = new Map<string, number>();
      for (const record of log.records) counts.set(bytesToHex(record.icn), (counts.get(bytesToHex(record.icn)) ?? 0) + 1);
      const secretIcn = bytesToHex(log.records[log.target]!.icn);
      if (log.exercise === 'shared-icn') {
        // The secret's ICN twice, one decoy ICN twice, four ICNs once.
        expect([...counts.values()].sort()).toEqual([1, 1, 1, 1, 2, 2]);
        expect(counts.get(secretIcn)).toBe(2);
      } else {
        expect(counts.size).toBe(RECORDS);
      }
    }
    for (const seen of Object.values(fields)) expect(seen.size).toBeGreaterThan(1);
    expect(icns.size).toBe(12 * 6 + 12 * RECORDS);

    // The messages use the whole range that the page and the README state.
    const secrets = Array.from({ length: 3000 }, () => secretMessage());
    const parts = secrets.map((message) => SECRET.exec(message)!);
    const amounts = parts.map((part) => Number(part[1]));
    expect(Math.min(...amounts)).toBeGreaterThanOrEqual(100);
    expect(Math.min(...amounts)).toBeLessThan(1000);
    expect(Math.max(...amounts)).toBeGreaterThan(90_000);
    expect(new Set(parts.map((part) => part[2])).size).toBeGreaterThan(2950);
    expect(new Set(parts.map((part) => part[3])).size).toBeGreaterThan(2950);
    expect([...new Set(parts.map((part) => part[2]!).join(''))].sort().join('')).toBe('0123456789');
    expect([...new Set(parts.map((part) => part[3]!).join(''))].sort()).toEqual([...REF_ALPHABET].sort());
    expect([...new Set(secrets.map((message) => message.length))].sort()).toEqual([44, 45, 46]);
    expect([...new Set(Array.from({ length: 3000 }, () => receiptMessage(8).length))].sort()).toEqual([64, 65, 66]);

    // Every position is used for the secret record, for its match and for the decoy pair.
    const layouts = Array.from({ length: 200 }, () => dealLayout('shared-icn'));
    for (const pick of [(l: typeof layouts[0]) => l.target, (l: typeof layouts[0]) => l.match!, (l: typeof layouts[0]) => l.decoy![0]]) {
      expect(new Set(layouts.map(pick)).size).toBe(RECORDS);
    }
    for (const layout of layouts) {
      expect(bytesToHex(layout.icns[layout.match!]!)).toBe(bytesToHex(layout.icns[layout.target]!));
      expect(bytesToHex(layout.icns[layout.decoy![0]]!)).toBe(bytesToHex(layout.icns[layout.decoy![1]]!));
      expect(bytesToHex(layout.icns[layout.decoy![0]]!)).not.toBe(bytesToHex(layout.icns[layout.target]!));
      expect(new Set([layout.target, layout.match, ...layout.decoy!]).size).toBe(4);
    }
    // A repeated draw is thrown away, so every ICN that is meant to be new really is new.
    const draws = ['01', '01', '02', '01', '03'].map((byte) => hexToBytes(byte.padEnd(16, '0')));
    expect(distinctIcns(3, () => draws.shift()!).map(bytesToHex)).toEqual(['0100000000000000', '0200000000000000', '0300000000000000']);
  });

  it('needs the right length and every byte right, each on its own', () => {
    const log = fixtureLog('shared-icn');
    const secret = enc.encode(fixture.secret);
    const conditions = (answer: Uint8Array): unknown => {
      const { sameLength, everyByteRight, rightBytes, won } = evaluateRecovery(answer, log);
      return { sameLength, everyByteRight, rightBytes, won };
    };
    const n = secret.length;
    expect(conditions(secret)).toEqual({ sameLength: true, everyByteRight: true, rightBytes: n, won: true });
    expect(conditions(enc.encode(`${fixture.secret}.`))).toEqual({ sameLength: false, everyByteRight: true, rightBytes: n, won: false });
    expect(conditions(secret.slice(0, n - 1))).toEqual({ sameLength: false, everyByteRight: false, rightBytes: n - 1, won: false });
    const flipped = secret.slice(); flipped[n - 1]! ^= 0x20;
    expect(conditions(flipped)).toEqual({ sameLength: true, everyByteRight: false, rightBytes: n - 1, won: false });
    expect(conditions(new Uint8Array(n))).toEqual({ sameLength: true, everyByteRight: false, rightBytes: 0, won: false });
    // The judge reads the secret record and no other one.
    const known = hexToBytes(fixture.shared_icn_records[fixture.match]!.plaintext);
    expect(conditions(known)).toMatchObject({ sameLength: false, everyByteRight: false, won: false });
    expect(conditions(known.slice(0, n))).toMatchObject({ sameLength: true, everyByteRight: false, won: false });
  });

  it('names the first thing that went wrong in plain words', () => {
    const explain = (answer: Uint8Array, exercise: IcnExercise = 'shared-icn'): string => {
      const { title, detail } = explainRecovery(evaluateRecovery(answer, fixtureLog(exercise)), answer, exercise);
      return `${title}: ${detail}`;
    };
    const secret = enc.encode(fixture.secret);
    expect(explain(secret)).toBe(`Secret record recovered: All 46 bytes are right: "${fixture.secret}". The tag of this record is correct, so the receiver accepts it and gives no warning.`);
    expect(explain(enc.encode(`${fixture.secret}!`))).toBe('Wrong length: The secret record holds 46 bytes of plaintext, and you returned 47. In MGM the ciphertext has exactly as many bytes as the plaintext.');
    expect(explain(new Uint8Array(0))).toContain('you returned 0.');
    expect(explain(new Uint8Array(46))).toBe('Not the secret plaintext: 0 of 46 bytes are right. Only a record sealed under the same key and the same ICN shares the secret record’s keystream.');
    expect(explain(new Uint8Array(46), 'fresh-icn')).toBe('Not the secret plaintext: 0 of 46 bytes are right. This sender gives every record its own ICN, so no record shares the secret record’s keystream.');
    const almost = secret.slice(); almost[0]! ^= 1;
    expect(explain(almost)).toContain('45 of 46 bytes are right.');
  });

  it('stops the game on a wrong return type, an argument to info() or too many calls', async () => {
    const secret = enc.encode(fixture.secret);
    const game = createReusedIcnChallenge('shared-icn', { log: fixtureLog('shared-icn') });
    expect(game.parseResult(secret)).toBe(secret);
    expect(() => game.parseResult(fixture.secret)).toThrow('returned text (str). Add .encode()');
    expect(() => game.parseResult([...secret])).toThrow('returned a list or a tuple. Use bytes(...)');
    for (const wrong of [7, null, undefined, true, { plaintext: secret }]) {
      expect(() => game.parseResult(wrong)).toThrow('recover(oracle) must return the secret plaintext as bytes.');
    }
    for (const argument of ['secret', 0, null, [1], [[]]]) {
      const asked = createReusedIcnChallenge('shared-icn', { log: fixtureLog('shared-icn') });
      await expect(asked.oracles.info(argument)).rejects.toThrow('Call oracle.info() with nothing between the parentheses.');
      await expect(asked.oracles.info([])).rejects.toThrow(/ended/);
    }

    const busy = createReusedIcnChallenge('shared-icn', { log: fixtureLog('shared-icn') });
    for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info([]);
    await expect(busy.oracles.info([])).rejects.toThrow('at most 8 calls');

    // The view is a copy: changing it changes nothing in the game.
    const copy = createReusedIcnChallenge('shared-icn', { log: fixtureLog('shared-icn') });
    const view = await info(copy);
    view.records[fixture.target]!.ciphertext.fill(0);
    view.target = 0;
    expect(await info(copy)).toMatchObject({ target: fixture.target });
    expect(bytesToHex((await info(copy)).records[fixture.target]!.ciphertext)).toBe(fixture.shared_icn_records[fixture.target]!.ciphertext);
    expect(readAnswer(new Uint8Array([1, 2]))).toEqual(new Uint8Array([1, 2]));
  });

  it('records the receiver’s verdict and the reused ICN with the result', async () => {
    const won = createReusedIcnChallenge('shared-icn', { log: fixtureLog('shared-icn') });
    const outcome = await won.finish(won.parseResult(enc.encode(fixture.secret)));
    expect(outcome.record).toEqual({
      exercise: 'shared-icn',
      secret_record: fixture.target + 1,
      secret_plaintext: fixture.secret,
      returned_hex: bytesToHex(enc.encode(fixture.secret)),
      right_bytes: 46,
      same_length: true,
      every_byte_right: true,
      records_with_the_secret_icn: [fixture.match + 1],
      receiver_verified_every_record: true,
    });
    const fresh = createReusedIcnChallenge('fresh-icn', { log: fixtureLog('fresh-icn') });
    const lost = await fresh.finish(fresh.parseResult(new Uint8Array([0x54])));
    expect(lost.record).toMatchObject({ exercise: 'fresh-icn', returned_hex: '54', right_bytes: 1, same_length: false, every_byte_right: false, records_with_the_secret_icn: [], receiver_verified_every_record: true });
    expect(lost.queries).toEqual([]);

    // A known record that its receiver would refuse shows up in the record of the game.
    const log = fixtureLog('shared-icn');
    const records = log.records.map((record) => ({ ...record, tag: record.tag.slice() }));
    records[fixture.match]!.tag[7]! ^= 1;
    const broken = createReusedIcnChallenge('shared-icn', { log: { ...log, records } });
    const judged = await broken.finish(broken.parseResult(enc.encode(fixture.secret)));
    expect(judged.record).toMatchObject({ every_byte_right: true, receiver_verified_every_record: false });
    expect(judged.won).toBe(true);
  });
});
