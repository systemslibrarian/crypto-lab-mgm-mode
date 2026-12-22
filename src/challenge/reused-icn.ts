/**
 * Challenge game: one sender seals eight records with MGM over Magma under one key, and its ICN
 * generator is broken, so the secret record shares its ICN with one record whose plaintext you know.
 *
 * Every game makes a new 256-bit key, new ICNs, new positions and new messages, and seals every record
 * with the lab's own `mgmEncrypt` over the lab's own `Magma`. The student's program receives only what an
 * eavesdropper sees (ICN, associated data, ciphertext and tag of each record) plus the plaintexts of the
 * seven records it already knows. It returns the secret record's plaintext. The judge opens the secret
 * record with the lab's own receiver, `mgmDecrypt`, which verifies the tag first, and compares.
 *
 *   shared-icn  the secret record and one known record share an ICN (and two other known records share
 *               another ICN with each other): the keystream repeats, RFC 9058 section 4.1 step 1
 *   fresh-icn   the fixed sender: every record has its own ICN, so no keystream repeats
 *
 * Nothing here re-implements Magma, MGM or the receiver.
 */

import {
  createBudgetedGame,
  hexString,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { Magma } from '../cipher/magma';
import { mgmDecrypt, mgmEncrypt } from '../mgm/mgm';

/** Which sender sealed the records. */
export type IcnExercise = 'shared-icn' | 'fresh-icn';

/** Records sealed in one game. */
export const RECORDS = 8;
/** `oracle.info()` is free and returns the same values every time, up to this many calls per game. */
export const INFO_LIMIT = 8;
/** Magma's key is 256 bits. */
export const KEY_BYTES = 32;
/** Magma's block is 64 bits, and an ICN is one block with its top bit 0 (n - 1 bits). */
export const ICN_BYTES = 8;
/** The characters of a reference code: A to Z and 2 to 9, without I, O, 0 and 1. */
export const REF_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

/** One sealed record and the plaintext it holds. */
export interface SealedRecord {
  readonly icn: Uint8Array;
  readonly aad: Uint8Array;
  readonly plaintext: Uint8Array;
  readonly ciphertext: Uint8Array;
  readonly tag: Uint8Array;
}

/** One game's private state: the key, the records and the position of the secret record. */
export interface SealedLog {
  readonly exercise: IcnExercise;
  readonly key: Uint8Array;
  /** Index (0 to 7) of the secret record. */
  readonly target: number;
  readonly records: readonly SealedRecord[];
}

/** Which records use which ICN in one game. */
export interface IcnLayout {
  readonly target: number;
  /** The known record that shares the secret record's ICN, or null when there is none. */
  readonly match: number | null;
  /** Two known records that share an ICN with each other, or null. */
  readonly decoy: readonly [number, number] | null;
  readonly icns: readonly Uint8Array[];
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function randomBytes(length: number): Uint8Array {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

/** A fair whole number from 0 to limit - 1. */
function randomBelow(limit: number): number {
  const range = 2 ** 32 - (2 ** 32 % limit);
  for (;;) {
    const [value] = globalThis.crypto.getRandomValues(new Uint32Array(1));
    if (value! < range) return value! % limit;
  }
}

function shuffled<T>(items: readonly T[]): T[] {
  const out = [...items];
  for (let last = out.length - 1; last > 0; last -= 1) {
    const other = randomBelow(last + 1);
    [out[last], out[other]] = [out[other]!, out[last]!];
  }
  return out;
}

const digits = (count: number): string => Array.from({ length: count }, () => String(randomBelow(10))).join('');
const amount = (): number => 100 + randomBelow(99_900);
const reference = (): string => Array.from({ length: 6 }, () => REF_ALPHABET[randomBelow(REF_ALPHABET.length)]).join('');

/** The secret record: 44 to 46 bytes of text. */
export function secretMessage(): string {
  return `Transfer ${amount()} to account ${digits(8)}, ref ${reference()}`;
}

/** A known record: 64 to 66 bytes of text, always longer than the secret. */
export function receiptMessage(seq: number): string {
  return `Receipt ${seq}: account ${digits(8)} received ${amount()}, ref ${reference()}. Thank you.`;
}

/** The associated data of record number `seq` (1 to 8): authenticated, not encrypted. */
export function recordHeader(seq: number): string {
  return `record header: seq=${seq} type=application`;
}

/** A random ICN: one Magma block with its top bit 0, because MGM sets that bit itself. */
export function freshIcn(): Uint8Array {
  const icn = randomBytes(ICN_BYTES);
  icn[0]! &= 0x7f;
  return icn;
}

/** `count` ICNs that are all different. A repeated draw is thrown away and drawn again. */
export function distinctIcns(count: number, draw: () => Uint8Array = freshIcn): Uint8Array[] {
  const seen = new Set<string>();
  const out: Uint8Array[] = [];
  while (out.length < count) {
    const icn = draw();
    if (seen.has(hexString(icn))) continue;
    seen.add(hexString(icn));
    out.push(icn);
  }
  return out;
}

const INDICES: readonly number[] = Array.from({ length: RECORDS }, (_, index) => index);

/** New positions and new ICNs. Only the broken sender repeats an ICN, and only where this says so. */
export function dealLayout(exercise: IcnExercise): IcnLayout {
  const order = shuffled(INDICES);
  const target = order[0]!;
  if (exercise === 'fresh-icn') return { target, match: null, decoy: null, icns: distinctIcns(RECORDS) };

  const [match, first, second, ...others] = order.slice(1) as [number, number, number, ...number[]];
  const values = distinctIcns(2 + others.length);
  const icns: Uint8Array[] = new Array<Uint8Array>(RECORDS);
  icns[target] = values[0]!;
  icns[match] = values[0]!.slice();
  icns[first] = values[1]!;
  icns[second] = values[1]!.slice();
  others.forEach((index, k) => { icns[index] = values[2 + k]!; });
  return { target, match, decoy: [first, second], icns };
}

/** Seal every record with the lab's MGM over Magma. Every record has its full 8-byte tag. */
export function sealLog(
  exercise: IcnExercise,
  key: Uint8Array,
  target: number,
  inputs: readonly { readonly icn: Uint8Array; readonly aad: Uint8Array; readonly plaintext: Uint8Array }[],
): SealedLog {
  const cipher = new Magma(key);
  const records = inputs.map(({ icn, aad, plaintext }) => {
    const sealed = mgmEncrypt(cipher, icn, aad, plaintext);
    return { icn, aad, plaintext, ciphertext: sealed.ciphertext, tag: sealed.tag };
  });
  return { exercise, key, target, records };
}

/** A new key, new ICNs, new positions and new messages. */
export function dealLog(exercise: IcnExercise): SealedLog {
  const key = randomBytes(KEY_BYTES);
  const layout = dealLayout(exercise);
  const inputs = INDICES.map((index) => ({
    icn: layout.icns[index]!,
    aad: encoder.encode(recordHeader(index + 1)),
    plaintext: encoder.encode(index === layout.target ? secretMessage() : receiptMessage(index + 1)),
  }));
  return sealLog(exercise, key, layout.target, inputs);
}

/** What `oracle.info()` returns: no key, no keystream, and no plaintext for the secret record. */
export function publicView(log: SealedLog): WireValue {
  return {
    target: log.target,
    records: log.records.map((record, index) => ({
      icn: record.icn.slice(),
      associated_data: record.aad.slice(),
      ciphertext: record.ciphertext.slice(),
      tag: record.tag.slice(),
      plaintext: index === log.target ? null : record.plaintext.slice(),
    })),
  };
}

/** Open one record with the lab's receiver, which checks the tag before it decrypts anything. */
export function openRecord(log: SealedLog, index: number): Uint8Array {
  const record = log.records[index]!;
  const opened = mgmDecrypt(new Magma(log.key), record.icn, record.aad, record.ciphertext, record.tag);
  if (!opened.ok) throw new Error(`The receiver refused record ${index + 1} of this game. This is a fault in the game, not in your program.`);
  return opened.plaintext;
}

/** Whether the lab's receiver accepts one record as sealed: its tag verifies. */
export function receiverAccepts(log: SealedLog, index: number): boolean {
  const record = log.records[index]!;
  return mgmDecrypt(new Magma(log.key), record.icn, record.aad, record.ciphertext, record.tag).ok;
}

/** Positions (1 to 8) of the other records sealed under the secret record's ICN. */
export function recordsWithSecretIcn(log: SealedLog): number[] {
  const icn = hexString(log.records[log.target]!.icn);
  return INDICES.filter((index) => index !== log.target && hexString(log.records[index]!.icn) === icn).map((index) => index + 1);
}

export interface RecoveryEvaluation {
  /** The answer has exactly as many bytes as the secret plaintext. */
  readonly sameLength: boolean;
  /** Every byte of the secret plaintext is at its place in the answer. */
  readonly everyByteRight: boolean;
  /** How many positions of the common length hold the right byte. */
  readonly rightBytes: number;
  readonly won: boolean;
  /** The plaintext that the lab's receiver released for the secret record after it verified the tag. */
  readonly secret: Uint8Array;
}

/** Judge one answer against what the real receiver opens, and state each win condition separately. */
export function evaluateRecovery(answer: Uint8Array, log: SealedLog): RecoveryEvaluation {
  const secret = openRecord(log, log.target);
  let rightBytes = 0;
  for (let index = 0; index < Math.min(answer.length, secret.length); index += 1) {
    if (answer[index] === secret[index]) rightBytes += 1;
  }
  const sameLength = answer.length === secret.length;
  const everyByteRight = rightBytes === secret.length;
  return { sameLength, everyByteRight, rightBytes, won: sameLength && everyByteRight, secret };
}

/** Say what happened in plain words, naming the first condition that failed. */
export function explainRecovery(
  result: RecoveryEvaluation,
  answer: Uint8Array,
  exercise: IcnExercise,
): { readonly title: string; readonly detail: string } {
  const size = result.secret.length;
  if (result.won) {
    return {
      title: 'Secret record recovered',
      detail: `All ${size} bytes are right: "${decoder.decode(result.secret)}". The tag of this record is correct, so the receiver accepts it and gives no warning.`,
    };
  }
  if (!result.sameLength) {
    return {
      title: 'Wrong length',
      detail: `The secret record holds ${size} bytes of plaintext, and you returned ${answer.length}. In MGM the ciphertext has exactly as many bytes as the plaintext.`,
    };
  }
  return {
    title: 'Not the secret plaintext',
    detail: `${result.rightBytes} of ${size} bytes are right. ${exercise === 'fresh-icn'
      ? 'This sender gives every record its own ICN, so no record shares the secret record’s keystream.'
      : 'Only a record sealed under the same key and the same ICN shares the secret record’s keystream.'}`,
  };
}

/** The answer must be bytes. Everything else stops the game as an error. */
export function readAnswer(raw: unknown): Uint8Array {
  if (raw instanceof Uint8Array) return raw;
  if (typeof raw === 'string') {
    throw new Error('recover(oracle) must return bytes, but it returned text (str). Add .encode() to turn the text into bytes.');
  }
  if (Array.isArray(raw)) {
    throw new Error('recover(oracle) must return bytes, but it returned a list or a tuple. Use bytes(...) to turn a list of numbers into bytes.');
  }
  throw new Error('recover(oracle) must return the secret plaintext as bytes.');
}

export interface ReusedIcnOptions {
  /** A fixed game for tests. Real games always deal a new one. */
  readonly log?: SealedLog;
}

/** One fresh game for the browser Challenge. */
export function createReusedIcnChallenge(exercise: IcnExercise, options: ReusedIcnOptions = {}): StudentGame<Uint8Array> {
  const log = options.log ?? dealLog(exercise);
  return createBudgetedGame<Uint8Array>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          // The page sends oracle.info() as an empty list, so it cannot tell info() from info([]).
          if (!Array.isArray(argument) || argument.length !== 0) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return publicView(log);
        },
      },
    },
    parseResult: readAnswer,
    judge(answer: Uint8Array): KitJudgement {
      const result = evaluateRecovery(answer, log);
      return {
        won: result.won,
        ...explainRecovery(result, answer, exercise),
        record: {
          exercise,
          secret_record: log.target + 1,
          secret_plaintext: decoder.decode(result.secret),
          returned_hex: hexString(answer),
          right_bytes: result.rightBytes,
          same_length: result.sameLength,
          every_byte_right: result.everyByteRight,
          records_with_the_secret_icn: recordsWithSecretIcn(log),
          receiver_verified_every_record: INDICES.every((index) => receiverAccepts(log, index)),
        },
      };
    },
  });
}
